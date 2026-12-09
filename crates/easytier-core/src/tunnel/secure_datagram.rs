use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

use anyhow::anyhow;
use atomic_shim::AtomicU64;
use hmac::{Hmac, KeyInit, Mac as _};
use rand::TryRng as _;
use sha2::Sha256;
use zerocopy::FromBytes;

use crate::{
    packet::{StandardAeadTail, ZCPacket},
    tunnel::encrypt::{Encryptor, create_encryptor},
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureDatagramDirection {
    AToB,
    BToA,
}

impl SecureDatagramDirection {
    fn idx(self) -> usize {
        match self {
            Self::AToB => 0,
            Self::BToA => 1,
        }
    }
}

#[derive(Clone)]
struct EpochKeySlot {
    epoch: u32,
    key_version: u32,
    send_cipher: Arc<dyn Encryptor>,
    recv_cipher: Arc<dyn Encryptor>,
}

#[derive(Clone, Default, Debug)]
struct DirectionKeyCache {
    slots: [Option<EpochKeySlot>; 2],
}

impl std::fmt::Debug for EpochKeySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochKeySlot")
            .field("epoch", &self.epoch)
            .field("key_version", &self.key_version)
            .finish()
    }
}

impl EpochKeySlot {
    #[inline]
    fn cipher_ref(&self, is_send: bool) -> &dyn Encryptor {
        if is_send {
            self.send_cipher.as_ref()
        } else {
            self.recv_cipher.as_ref()
        }
    }

    #[inline]
    fn cipher_arc(&self, is_send: bool) -> Arc<dyn Encryptor> {
        if is_send {
            Arc::clone(&self.send_cipher)
        } else {
            Arc::clone(&self.recv_cipher)
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ReplayWindow256 {
    max_seq: u64,
    bitmap: [u64; 4],
    valid: bool,
}

impl ReplayWindow256 {
    #[inline]
    fn test_bit(&self, idx: usize) -> bool {
        let word = idx >> 6;
        let bit = idx & 63;
        (self.bitmap[word] >> bit) & 1 == 1
    }

    #[inline]
    fn set_bit(&mut self, idx: usize) {
        let word = idx >> 6;
        let bit = idx & 63;
        self.bitmap[word] |= 1u64 << bit;
    }

    #[inline]
    fn advance(&mut self, shift: u64) {
        if shift == 0 {
            return;
        }
        if shift >= 256 {
            self.bitmap = [0; 4];
            return;
        }

        let word_shift = (shift >> 6) as usize;
        let bit_shift = shift & 63;

        if word_shift > 0 {
            for i in (0..4).rev() {
                self.bitmap[i] = if i >= word_shift {
                    self.bitmap[i - word_shift]
                } else {
                    0
                };
            }
        }

        if bit_shift > 0 {
            let inv = 64 - bit_shift;
            for i in (1..4).rev() {
                self.bitmap[i] = (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> inv);
            }
            self.bitmap[0] <<= bit_shift;
        }
    }

    fn accept(&mut self, seq: u64) -> bool {
        if !self.valid {
            self.valid = true;
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }

        if seq > self.max_seq {
            self.advance(seq - self.max_seq);
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }

        let delta = self.max_seq - seq;
        if delta >= 256 {
            return false;
        }
        if self.test_bit(delta as usize) {
            return false;
        }
        self.set_bit(delta as usize);
        true
    }

    fn can_accept(&self, seq: u64) -> bool {
        if !self.valid || seq > self.max_seq {
            return true;
        }

        let delta = self.max_seq - seq;
        delta < 256 && !self.test_bit(delta as usize)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct EpochRxSlot {
    epoch: u32,
    window: ReplayWindow256,
    last_rx_ms: u64,
}

impl EpochRxSlot {
    fn new(epoch: u32, now_ms: u64) -> Self {
        Self {
            epoch,
            window: ReplayWindow256::default(),
            last_rx_ms: now_ms,
        }
    }
}

enum RxSlotMatch {
    Grace(usize),
    Active(usize),
    InstallFirst,
    AdvanceActive,
    Reject,
}

#[derive(Debug, Clone, Copy, Default)]
struct DirRxState {
    active: [Option<EpochRxSlot>; 2],
    grace: [Option<EpochRxSlot>; 2],
    grace_expires_at_ms: u64,
    // 同密钥重同步后记录已退役的最大接收 epoch；宽限期结束后即使尚未收到新 epoch 首包，也不允许回放旧 epoch。
    retired_epoch: Option<u32>,
}

impl DirRxState {
    fn max_epoch_in(slots: &[Option<EpochRxSlot>; 2]) -> Option<u32> {
        slots.iter().flatten().map(|slot| slot.epoch).max()
    }

    fn contains_epoch(slots: &[Option<EpochRxSlot>; 2], epoch: u32) -> bool {
        slots.iter().flatten().any(|slot| slot.epoch == epoch)
    }

    fn allows_cached_epoch(&self, epoch: u32) -> bool {
        Self::contains_epoch(&self.active, epoch) || Self::contains_epoch(&self.grace, epoch)
    }

    fn evict_idle_previous(slots: &mut [Option<EpochRxSlot>; 2], now_ms: u64) -> bool {
        // 当前 epoch 的窗口随密钥保留，空闲只能淘汰上一 epoch。
        if slots[1].is_some_and(|prev| {
            now_ms.saturating_sub(prev.last_rx_ms) > SecureDatagramSession::EVICT_IDLE_AFTER_MS
        }) {
            slots[1] = None;
            return true;
        }
        false
    }

    fn maintain(&mut self, now_ms: u64) -> bool {
        let mut changed = Self::evict_idle_previous(&mut self.active, now_ms);
        if self.grace_expires_at_ms != 0 {
            if now_ms >= self.grace_expires_at_ms {
                self.grace = [None, None];
                self.grace_expires_at_ms = 0;
                changed = true;
            } else {
                changed |= Self::evict_idle_previous(&mut self.grace, now_ms);
            }
        }
        changed
    }

    fn retire_active_to_grace(&mut self, deadline: u64) {
        if self.active[0].is_some() {
            self.grace = self.active;
            self.grace_expires_at_ms = deadline;
        }
    }

    fn epoch_within_ahead_limit(&self, send_epoch: u32, epoch: u32, now_ms: u64) -> bool {
        let Some(current) = self.active[0] else {
            return true;
        };
        // 长时间无流量后允许对端已前进多个 epoch。调用方只对更新的 epoch 使用此检查。
        if now_ms.saturating_sub(current.last_rx_ms) > SecureDatagramSession::EVICT_IDLE_AFTER_MS {
            return true;
        }
        let baseline_epoch = self
            .active
            .iter()
            .flatten()
            .fold(send_epoch, |acc, slot| acc.max(slot.epoch));
        epoch <= baseline_epoch.saturating_add(SecureDatagramSession::MAX_ACCEPTED_RX_EPOCH_AHEAD)
    }

    fn classify(&self, epoch: u32, send_epoch: u32, now_ms: u64) -> RxSlotMatch {
        if let Some(idx) = self
            .grace
            .iter()
            .position(|slot| slot.is_some_and(|s| s.epoch == epoch))
        {
            return RxSlotMatch::Grace(idx);
        }
        let Some(current) = self.active[0] else {
            return if self.retired_epoch.is_none_or(|retired| epoch > retired) {
                RxSlotMatch::InstallFirst
            } else {
                RxSlotMatch::Reject
            };
        };
        if let Some(idx) = self
            .active
            .iter()
            .position(|slot| slot.is_some_and(|s| s.epoch == epoch))
        {
            return RxSlotMatch::Active(idx);
        }
        if epoch > current.epoch && self.epoch_within_ahead_limit(send_epoch, epoch, now_ms) {
            RxSlotMatch::AdvanceActive
        } else {
            RxSlotMatch::Reject
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RxReplayState {
    key_version: u32,
    decrypt_fail_count: u32,
    needs_key_cache_prune: bool,
    dirs: [DirRxState; 2],
}

impl RxReplayState {
    fn latest_grace_deadline(&self) -> u64 {
        self.dirs[0]
            .grace_expires_at_ms
            .max(self.dirs[1].grace_expires_at_ms)
    }

    fn maintain(&mut self, now_ms: u64) -> u64 {
        for dir in &mut self.dirs {
            self.needs_key_cache_prune |= dir.maintain(now_ms);
        }
        self.latest_grace_deadline()
    }
}

#[derive(Clone, Copy)]
struct RootKeyState {
    key: [u8; 32],
    version: u32,
}

#[inline]
fn pack_send_state(key_version: u32, send_epoch: u32) -> u64 {
    (u64::from(key_version) << 32) | u64::from(send_epoch)
}

#[inline]
fn unpack_send_state(state: u64) -> (u32, u32) {
    ((state >> 32) as u32, state as u32)
}

pub struct SecureDatagramSession {
    root_key: RwLock<RootKeyState>,
    session_generation: AtomicU32,

    // 高 32 位为 root_key 内部版本号，低 32 位为当前发送 epoch，保证发送路径无锁读取二者一致。
    send_state: AtomicU64,
    send_seq: [AtomicU64; 2],
    send_epoch_started_ms: AtomicU64,
    send_packets_since_epoch: AtomicU64,

    rx_slots: Mutex<RxReplayState>,
    key_cache: [ArcSwap<DirectionKeyCache>; 2],
    key_cache_write_lock: Mutex<()>,
    sync_rx_grace_expires_at_ms: AtomicU64,
    cached_now_ms: AtomicU64,
    rx_packets_count: AtomicU64,

    send_cipher_algorithm: String,
    recv_cipher_algorithm: String,

    invalidated: AtomicBool,
}

impl std::fmt::Debug for SecureDatagramSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (key_version, send_epoch) = unpack_send_state(self.send_state.load(Ordering::Relaxed));
        f.debug_struct("SecureDatagramSession")
            .field("session_generation", &self.session_generation)
            .field("key_version", &key_version)
            .field("send_epoch", &send_epoch)
            .field("send_seq", &self.send_seq)
            .field("send_epoch_started_ms", &self.send_epoch_started_ms)
            .field("send_packets_since_epoch", &self.send_packets_since_epoch)
            .field("rx_slots", &self.rx_slots)
            .field(
                "key_cache",
                &[self.key_cache[0].load(), self.key_cache[1].load()],
            )
            .field(
                "sync_rx_grace_expires_at_ms",
                &self.sync_rx_grace_expires_at_ms,
            )
            .field("send_cipher_algorithm", &self.send_cipher_algorithm)
            .field("recv_cipher_algorithm", &self.recv_cipher_algorithm)
            .finish()
    }
}

impl SecureDatagramSession {
    const EVICT_IDLE_AFTER_MS: u64 = 30_000;
    pub(crate) const SYNC_RX_GRACE_AFTER_MS: u64 = 5_000;
    const ROTATE_AFTER_PACKETS: u64 = 1_000_000;
    const ROTATE_AFTER_MS: u64 = 10 * 60 * 1000;
    const MAX_ACCEPTED_RX_EPOCH_AHEAD: u32 = 3;
    const DECRYPT_FAIL_THRESHOLD: u32 = 10;
    const CLOCK_REFRESH_MASK: u64 = 0x3f;

    pub fn new(
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
    ) -> Self {
        let now_ms = now_ms();
        Self {
            root_key: RwLock::new(RootKeyState {
                key: root_key,
                version: 0,
            }),
            session_generation: AtomicU32::new(session_generation),
            send_state: AtomicU64::new(pack_send_state(0, initial_epoch)),
            send_seq: [AtomicU64::new(0), AtomicU64::new(0)],
            send_epoch_started_ms: AtomicU64::new(now_ms),
            send_packets_since_epoch: AtomicU64::new(0),
            rx_slots: Mutex::new(RxReplayState::default()),
            key_cache: [
                ArcSwap::new(Arc::new(DirectionKeyCache::default())),
                ArcSwap::new(Arc::new(DirectionKeyCache::default())),
            ],
            key_cache_write_lock: Mutex::new(()),
            sync_rx_grace_expires_at_ms: AtomicU64::new(0),
            cached_now_ms: AtomicU64::new(now_ms),
            rx_packets_count: AtomicU64::new(0),
            send_cipher_algorithm,
            recv_cipher_algorithm,
            invalidated: AtomicBool::new(false),
        }
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Relaxed);
    }

    pub fn is_valid(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed)
    }

    pub fn session_generation(&self) -> u32 {
        self.session_generation.load(Ordering::Relaxed)
    }

    pub fn root_key(&self) -> [u8; 32] {
        self.root_key.read().key
    }

    pub fn new_root_key() -> [u8; 32] {
        let mut out = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut out)
            .expect("system entropy unavailable");
        out
    }

    pub fn next_sync_epoch(&self) -> u32 {
        let (_, send_epoch) = unpack_send_state(self.send_state.load(Ordering::Relaxed));
        let rx = self.rx_slots.lock();
        let mut max_epoch = send_epoch;
        for dir in &rx.dirs {
            if let Some(seen) = DirRxState::max_epoch_in(&dir.active) {
                max_epoch = max_epoch.max(seen);
            }
            if let Some(retired) = dir.retired_epoch {
                max_epoch = max_epoch.max(retired);
            }
        }
        max_epoch.wrapping_add(1)
    }

    pub fn check_encrypt_algo_same(
        &self,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<(), anyhow::Error> {
        if self.send_cipher_algorithm != send_algorithm
            || self.recv_cipher_algorithm != recv_algorithm
        {
            return Err(anyhow!("encrypt algorithm not same"));
        }
        Ok(())
    }

    pub fn sync_root_key(
        &self,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        preserve_rx_grace: bool,
    ) {
        // 按固定加锁顺序 rx_slots -> key_cache_write_lock -> root_key 原子切换密钥、缓存与重放状态。
        let mut rx = self.rx_slots.lock();
        let _write_guard = self.key_cache_write_lock.lock();
        let now = now_ms();

        let (same_root_key, key_version) = {
            let mut root = self.root_key.write();
            let same = root.key == root_key;
            if !same {
                root.key = root_key;
                root.version = root.version.wrapping_add(1);
            }
            (same, root.version)
        };
        let can_preserve_rx_grace = preserve_rx_grace && same_root_key;

        self.session_generation
            .store(session_generation, Ordering::Relaxed);
        // 同一会话可能重复同步相同的密钥与 epoch；两个方向的序号都持续递增。
        self.cached_now_ms.store(now, Ordering::Relaxed);
        self.send_epoch_started_ms.store(now, Ordering::Relaxed);
        self.send_packets_since_epoch.store(0, Ordering::Relaxed);

        let grace_deadline = now.saturating_add(Self::SYNC_RX_GRACE_AFTER_MS);
        for dir in &mut rx.dirs {
            dir.maintain(now);
            if same_root_key {
                dir.retired_epoch = [
                    dir.retired_epoch,
                    DirRxState::max_epoch_in(&dir.active),
                    DirRxState::max_epoch_in(&dir.grace),
                ]
                .into_iter()
                .flatten()
                .max();
            } else {
                dir.retired_epoch = None;
            }
            if can_preserve_rx_grace {
                dir.retire_active_to_grace(grace_deadline);
            } else {
                dir.grace = [None, None];
                dir.grace_expires_at_ms = 0;
            }
            dir.active = [None, None];
        }
        if !same_root_key {
            rx.key_version = key_version;
            rx.decrypt_fail_count = 0;
        }
        rx.needs_key_cache_prune = false;
        self.sync_rx_grace_expires_at_ms
            .store(rx.latest_grace_deadline(), Ordering::Relaxed);

        self.key_cache[0].store(Arc::new(DirectionKeyCache::default()));
        self.key_cache[1].store(Arc::new(DirectionKeyCache::default()));
        self.send_state.store(
            pack_send_state(key_version, initial_epoch),
            Ordering::Release,
        );
    }

    fn hkdf_traffic_key(root_key: [u8; 32], epoch: u32, dir: SecureDatagramDirection) -> [u8; 32] {
        let salt = [0u8; 32];
        let mut extract =
            HmacSha256::new_from_slice(&salt).expect("HMAC-SHA256 accepts any key length");
        extract.update(&root_key);
        let prk = extract.finalize().into_bytes();

        let mut info = [0u8; 15];
        info[..10].copy_from_slice(b"et-traffic");
        info[10..14].copy_from_slice(&epoch.to_be_bytes());
        info[14] = dir.idx() as u8;

        let mut expand =
            HmacSha256::new_from_slice(&prk).expect("HMAC-SHA256 accepts any key length");
        expand.update(&info);
        expand.update(&[1u8]);
        let okm = expand.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&okm[..32]);
        key
    }

    #[cold]
    fn populate_encryptor_slot(
        &self,
        epoch: u32,
        dir: SecureDatagramDirection,
        key_version: u32,
        is_send: bool,
    ) -> Option<Arc<dyn Encryptor>> {
        let dir_idx = dir.idx();
        let _write_guard = self.key_cache_write_lock.lock();
        let current = self.key_cache[dir_idx].load_full();
        for slot in current.slots.iter().flatten() {
            if slot.epoch == epoch && slot.key_version == key_version {
                return Some(slot.cipher_arc(is_send));
            }
        }

        let root = *self.root_key.read();
        if root.version != key_version {
            return None;
        }
        let key = Self::hkdf_traffic_key(root.key, epoch, dir);
        let mut key_128 = [0u8; 16];
        key_128.copy_from_slice(&key[..16]);

        let slot = EpochKeySlot {
            epoch,
            key_version,
            send_cipher: create_encryptor(&self.send_cipher_algorithm, key_128, key),
            recv_cipher: create_encryptor(&self.recv_cipher_algorithm, key_128, key),
        };
        let cipher = slot.cipher_arc(is_send);

        let mut next = (*current).clone();
        if next.slots[0]
            .as_ref()
            .is_none_or(|s| s.epoch == epoch || s.key_version != key_version)
        {
            next.slots[0] = Some(slot);
        } else {
            next.slots[1] = Some(slot);
        }
        self.key_cache[dir_idx].store(Arc::new(next));
        Some(cipher)
    }

    #[inline]
    fn with_encryptor<R>(
        &self,
        epoch: u32,
        dir: SecureDatagramDirection,
        key_version: u32,
        is_send: bool,
        f: impl FnOnce(&dyn Encryptor) -> R,
    ) -> Option<R> {
        let dir_idx = dir.idx();
        let guard = self.key_cache[dir_idx].load();
        for slot in guard.slots.iter().flatten() {
            if slot.epoch == epoch && slot.key_version == key_version {
                return Some(f(slot.cipher_ref(is_send)));
            }
        }
        drop(guard);
        let cipher = self.populate_encryptor_slot(epoch, dir, key_version, is_send)?;
        Some(f(cipher.as_ref()))
    }

    #[inline]
    fn coarse_now_ms(&self, refresh: bool) -> u64 {
        if refresh {
            let now = now_ms();
            self.cached_now_ms.store(now, Ordering::Relaxed);
            now
        } else {
            self.cached_now_ms.load(Ordering::Relaxed)
        }
    }

    fn maybe_rotate_epoch(&self, cur_send_state: u64) -> u64 {
        let packets = self
            .send_packets_since_epoch
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        if packets < Self::ROTATE_AFTER_PACKETS && (packets & Self::CLOCK_REFRESH_MASK) != 0 {
            return cur_send_state;
        }
        let now = self.coarse_now_ms(true);
        let started = self.send_epoch_started_ms.load(Ordering::Relaxed);
        if packets < Self::ROTATE_AFTER_PACKETS
            && now.saturating_sub(started) < Self::ROTATE_AFTER_MS
        {
            return cur_send_state;
        }

        let (key_version, cur_epoch) = unpack_send_state(cur_send_state);
        let next = pack_send_state(key_version, cur_epoch.wrapping_add(1));
        if self
            .send_state
            .compare_exchange(cur_send_state, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.send_epoch_started_ms.store(now, Ordering::Relaxed);
            self.send_packets_since_epoch.store(0, Ordering::Relaxed);
            next
        } else {
            self.send_state.load(Ordering::Acquire)
        }
    }

    #[inline]
    fn next_nonce(&self, dir: SecureDatagramDirection) -> (u32, u32, u64, [u8; 12]) {
        let cur = self.send_state.load(Ordering::Acquire);
        let state = self.maybe_rotate_epoch(cur);
        let (key_version, epoch) = unpack_send_state(state);
        let seq = self.send_seq[dir.idx()].fetch_add(1, Ordering::Relaxed);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&epoch.to_be_bytes());
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        (key_version, epoch, seq, nonce)
    }

    #[inline]
    fn parse_tail(payload: &[u8]) -> Option<[u8; 12]> {
        let tail = StandardAeadTail::ref_from_suffix(payload).ok()?.1;
        Some(tail.nonce)
    }

    fn maintain_rx_state(&self, rx: &mut RxReplayState, now_ms: u64) {
        let deadline = rx.maintain(now_ms);
        if self.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed) != deadline {
            self.sync_rx_grace_expires_at_ms
                .store(deadline, Ordering::Relaxed);
        }
    }

    fn flush_key_cache_prune(&self, rx: &mut RxReplayState) {
        if rx.needs_key_cache_prune {
            rx.needs_key_cache_prune = false;
            self.prune_key_cache(rx);
        }
    }

    #[cold]
    fn prune_key_cache(&self, rx: &RxReplayState) {
        let (send_key_version, send_epoch) =
            unpack_send_state(self.send_state.load(Ordering::Relaxed));
        let _write_guard = self.key_cache_write_lock.lock();
        for (d, dir_state) in rx.dirs.iter().enumerate() {
            let current = self.key_cache[d].load();
            let is_allowed = |slot: &EpochKeySlot| {
                (slot.key_version == send_key_version && slot.epoch == send_epoch)
                    || (slot.key_version == rx.key_version
                        && dir_state.allows_cached_epoch(slot.epoch))
            };
            if current.slots.iter().flatten().any(|slot| !is_allowed(slot)) {
                let mut next = (**current).clone();
                for slot in &mut next.slots {
                    if slot.as_ref().is_some_and(|s| !is_allowed(s)) {
                        *slot = None;
                    }
                }
                self.key_cache[d].store(Arc::new(next));
            }
        }
    }

    fn precheck_replay(
        &self,
        epoch: u32,
        seq: u64,
        dir: SecureDatagramDirection,
        now_ms: u64,
    ) -> Option<u32> {
        let mut rx = self.rx_slots.lock();
        self.maintain_rx_state(&mut rx, now_ms);
        let (_, send_epoch) = unpack_send_state(self.send_state.load(Ordering::Relaxed));
        let dir_state = &rx.dirs[dir.idx()];
        let allowed = match dir_state.classify(epoch, send_epoch, now_ms) {
            RxSlotMatch::Grace(idx) => dir_state.grace[idx].unwrap().window.can_accept(seq),
            RxSlotMatch::Active(idx) => dir_state.active[idx].unwrap().window.can_accept(seq),
            RxSlotMatch::InstallFirst | RxSlotMatch::AdvanceActive => true,
            RxSlotMatch::Reject => false,
        };
        let key_version = rx.key_version;
        self.flush_key_cache_prune(&mut rx);
        allowed.then_some(key_version)
    }

    fn commit_replay(
        &self,
        epoch: u32,
        seq: u64,
        dir: SecureDatagramDirection,
        now_ms: u64,
        key_version: u32,
    ) -> bool {
        let mut rx = self.rx_slots.lock();
        if rx.key_version != key_version {
            return false;
        }
        self.maintain_rx_state(&mut rx, now_ms);
        let (_, send_epoch) = unpack_send_state(self.send_state.load(Ordering::Relaxed));
        let dir_state = &mut rx.dirs[dir.idx()];
        let (accepted, installed_new_epoch) = match dir_state.classify(epoch, send_epoch, now_ms) {
            RxSlotMatch::Grace(idx) => {
                let slot = dir_state.grace[idx].as_mut().unwrap();
                slot.last_rx_ms = now_ms;
                (slot.window.accept(seq), false)
            }
            RxSlotMatch::Active(idx) => {
                let slot = dir_state.active[idx].as_mut().unwrap();
                slot.last_rx_ms = now_ms;
                (slot.window.accept(seq), false)
            }
            RxSlotMatch::InstallFirst => {
                let mut slot = EpochRxSlot::new(epoch, now_ms);
                let accepted = slot.window.accept(seq);
                dir_state.active[0] = Some(slot);
                (accepted, true)
            }
            RxSlotMatch::AdvanceActive => {
                dir_state.active[1] = dir_state.active[0];
                let mut slot = EpochRxSlot::new(epoch, now_ms);
                let accepted = slot.window.accept(seq);
                dir_state.active[0] = Some(slot);
                (accepted, true)
            }
            RxSlotMatch::Reject => (false, false),
        };

        if accepted {
            rx.decrypt_fail_count = 0;
        }
        rx.needs_key_cache_prune |= installed_new_epoch;
        self.flush_key_cache_prune(&mut rx);
        accepted
    }

    #[cold]
    fn record_decrypt_failure(&self, key_version: u32) {
        let mut rx = self.rx_slots.lock();
        if rx.key_version != key_version {
            return;
        }
        rx.decrypt_fail_count += 1;
        if rx.decrypt_fail_count >= Self::DECRYPT_FAIL_THRESHOLD {
            self.invalidate();
            tracing::warn!(
                count = rx.decrypt_fail_count,
                "secure datagram session auto-invalidated after consecutive decrypt failures"
            );
        }
    }

    #[cold]
    fn invalidate_if_key_version(&self, key_version: u32) {
        let rx = self.rx_slots.lock();
        if rx.key_version == key_version {
            self.invalidate();
        }
    }

    pub fn encrypt_payload(
        &self,
        dir: SecureDatagramDirection,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        loop {
            if !self.is_valid() {
                return Err(anyhow!("session invalidated"));
            }
            let (key_version, epoch, _seq, nonce_bytes) = self.next_nonce(dir);
            let Some(res) = self.with_encryptor(epoch, dir, key_version, true, |encryptor| {
                encryptor.encrypt_with_nonce(pkt, Some(nonce_bytes.as_slice()))
            }) else {
                // 根密钥在取 nonce 后、填充缓存前发生切换，报文尚未改动，按新根密钥重试。
                continue;
            };
            if let Err(e) = res {
                tracing::warn!(?e, "secure datagram session encrypt failed, invalidating");
                self.invalidate_if_key_version(key_version);
                return Err(e.into());
            }
            return Ok(());
        }
    }

    pub fn decrypt_payload(
        &self,
        dir: SecureDatagramDirection,
        ciphertext_with_tail: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        if !ciphertext_with_tail
            .peer_manager_header()
            .is_some_and(|header| header.is_encrypted())
        {
            return Err(anyhow!("secure datagram is missing the encryption flag"));
        }
        let nonce_bytes =
            Self::parse_tail(ciphertext_with_tail.payload()).ok_or_else(|| anyhow!("no tail"))?;
        let epoch = u32::from_be_bytes([
            nonce_bytes[0],
            nonce_bytes[1],
            nonce_bytes[2],
            nonce_bytes[3],
        ]);
        let seq = u64::from_be_bytes([
            nonce_bytes[4],
            nonce_bytes[5],
            nonce_bytes[6],
            nonce_bytes[7],
            nonce_bytes[8],
            nonce_bytes[9],
            nonce_bytes[10],
            nonce_bytes[11],
        ]);

        let rx_count = self.rx_packets_count.fetch_add(1, Ordering::Relaxed);
        let refresh_clock = (rx_count & Self::CLOCK_REFRESH_MASK) == 0
            || self.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed) != 0;
        let now_ms = self.coarse_now_ms(refresh_clock);
        let Some(key_version) = self.precheck_replay(epoch, seq, dir, now_ms) else {
            return Err(anyhow!("replay rejected"));
        };

        let Some(res) = self.with_encryptor(epoch, dir, key_version, false, |encryptor| {
            encryptor.decrypt(ciphertext_with_tail)
        }) else {
            return Err(anyhow!("session root key rotated"));
        };
        if let Err(e) = res {
            self.record_decrypt_failure(key_version);
            return Err(e.into());
        }

        if !self.commit_replay(epoch, seq, dir, now_ms, key_version) {
            return Err(anyhow!("replay rejected"));
        }

        Ok(())
    }
}

fn now_ms() -> u64 {
    crate::foundation::time::unix_timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(
        any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        ),
        any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )
    ))]
    use crate::packet::PacketType;

    impl SecureDatagramSession {
        fn check_replay_for_test(
            &self,
            epoch: u32,
            seq: u64,
            dir: SecureDatagramDirection,
            now_ms: u64,
        ) -> bool {
            if let Some(key_version) = self.precheck_replay(epoch, seq, dir, now_ms) {
                return self.commit_replay(epoch, seq, dir, now_ms, key_version);
            }

            false
        }
    }

    #[test]
    #[cfg(all(
        any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        ),
        any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )
    ))]
    fn secure_datagram_supports_asymmetric_algorithms() {
        let root_key = SecureDatagramSession::new_root_key();
        let generation = 1u32;
        let initial_epoch = 0u32;

        let ab = SecureDatagramSession::new(
            root_key,
            generation,
            initial_epoch,
            "aes-256-gcm".to_string(),
            "chacha20-poly1305".to_string(),
        );
        let ba = SecureDatagramSession::new(
            root_key,
            generation,
            initial_epoch,
            "chacha20-poly1305".to_string(),
            "aes-256-gcm".to_string(),
        );

        let plaintext1 = b"hello from a";
        let mut pkt1 = ZCPacket::new_with_payload(plaintext1);
        pkt1.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        ab.encrypt_payload(SecureDatagramDirection::AToB, &mut pkt1)
            .unwrap();
        ba.decrypt_payload(SecureDatagramDirection::AToB, &mut pkt1)
            .unwrap();
        assert_eq!(pkt1.payload(), plaintext1);

        let plaintext2 = b"hello from b";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext2);
        pkt2.fill_peer_manager_hdr(20, 10, PacketType::Data as u8);
        ba.encrypt_payload(SecureDatagramDirection::BToA, &mut pkt2)
            .unwrap();
        ab.decrypt_payload(SecureDatagramDirection::BToA, &mut pkt2)
            .unwrap();
        assert_eq!(pkt2.payload(), plaintext2);
    }

    fn test_aes256_session(root_key: [u8; 32]) -> SecureDatagramSession {
        SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        )
    }

    #[test]
    fn replay_rejects_far_future_epoch_without_poisoning_window() {
        let s = test_aes256_session(SecureDatagramSession::new_root_key());

        let now = now_ms();

        assert!(s.check_replay_for_test(0, 1, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(0, 2, SecureDatagramDirection::AToB, now));

        assert!(!s.check_replay_for_test(1000, 1, SecureDatagramDirection::AToB, now));

        assert!(s.check_replay_for_test(1, 1, SecureDatagramDirection::AToB, now + 1));
        assert!(s.check_replay_for_test(1, 2, SecureDatagramDirection::AToB, now + 2));
    }

    #[test]
    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    fn failed_decrypt_does_not_poison_replay_window() {
        use crate::packet::PacketType;

        let root_key = SecureDatagramSession::new_root_key();
        let sender = test_aes256_session(root_key);
        let receiver = test_aes256_session(root_key);

        let mut pkt0 = ZCPacket::new_with_payload(b"pkt0");
        pkt0.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut pkt0)
            .unwrap();
        pkt0.mut_peer_manager_header().unwrap().set_encrypted(false);
        assert!(
            receiver
                .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt0)
                .is_err()
        );
        pkt0.mut_peer_manager_header().unwrap().set_encrypted(true);
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt0)
            .unwrap();

        let mut forged = ZCPacket::new_with_payload(b"forged");
        forged.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut forged)
            .unwrap();

        let mut poisoned_nonce = [0u8; StandardAeadTail::NONCE_SIZE];
        poisoned_nonce[..4].copy_from_slice(&0u32.to_be_bytes());
        poisoned_nonce[4..].copy_from_slice(&500u64.to_be_bytes());

        let payload = forged.mut_payload();
        let nonce_offset = payload.len() - StandardAeadTail::NONCE_SIZE;
        payload[nonce_offset..].copy_from_slice(&poisoned_nonce);

        assert!(
            receiver
                .decrypt_payload(SecureDatagramDirection::AToB, &mut forged)
                .is_err()
        );

        let plaintext = b"pkt2";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext);
        pkt2.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut pkt2)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt2)
            .unwrap();
        assert_eq!(pkt2.payload(), plaintext);
    }

    #[test]
    fn replay_window_preserves_sequence_width() {
        let mut window = ReplayWindow256::default();
        let high = (1u64 << 32) + 5;
        assert!(window.accept(4));
        assert!(window.accept(high));
        assert!(!window.can_accept(3));
        assert!(!window.accept(3));
        assert!(window.can_accept(high - 1));
        assert!(window.accept(high - 1));
    }

    #[test]
    fn idle_session_retains_replay_history_and_can_catch_up() {
        let session = test_aes256_session([1; 32]);
        let dir = SecureDatagramDirection::AToB;
        let later = SecureDatagramSession::EVICT_IDLE_AFTER_MS + 2;
        assert!(session.check_replay_for_test(1, 5, dir, 1));
        assert!(!session.check_replay_for_test(1, 5, dir, later));
        assert!(!session.check_replay_for_test(0, 1, dir, later));
        assert!(session.check_replay_for_test(10, 1, dir, later));
    }

    #[test]
    fn replay_window_shift_preserves_bits() {
        let mut w = ReplayWindow256::default();
        for i in 0..10u64 {
            assert!(w.accept(i), "seq {i} should be accepted");
        }
        assert_eq!(w.max_seq, 9);

        for i in 0..10u64 {
            assert!(!w.accept(i), "seq {i} should be rejected as replay");
        }

        assert!(w.accept(10));
    }

    #[test]
    fn replay_window_out_of_order_within_window() {
        let mut w = ReplayWindow256::default();
        for i in (0..=20u64).step_by(2) {
            assert!(w.accept(i), "seq {i} should be accepted");
        }
        for i in (1..=19u64).step_by(2) {
            assert!(w.accept(i), "seq {i} should be accepted (out of order)");
        }
        for i in 0..=20u64 {
            assert!(!w.accept(i), "seq {i} should be rejected as replay");
        }
    }

    fn session_with_epochs(epochs: &[(u32, u64)], now: u64) -> (SecureDatagramSession, [u8; 32]) {
        let key = SecureDatagramSession::new_root_key();
        let session = test_aes256_session(key);
        for (i, &(epoch, seq)) in epochs.iter().enumerate() {
            assert!(session.check_replay_for_test(
                epoch,
                seq,
                SecureDatagramDirection::AToB,
                now + i as u64,
            ));
        }
        (session, key)
    }

    #[test]
    fn repeated_sync_preserves_nonce_uniqueness() {
        let key = [7; 32];
        let session = test_aes256_session(key);
        let dir = SecureDatagramDirection::AToB;
        let first = session.next_nonce(dir).3;
        session.sync_root_key(key, 1, 0, true);
        assert_ne!(first, session.next_nonce(dir).3);
    }

    #[test]
    fn sync_root_key_grace_and_expiry_enforce_epoch_windows() {
        let dir = SecureDatagramDirection::AToB;
        let now = now_ms();

        // 同密钥重同步宽限期内允许在途旧 epoch（含更早 epoch）与新 epoch 共同接收。
        let (s, key) = session_with_epochs(&[(0, 0), (1, 0)], now);
        s.sync_root_key(key, 2, 2, true);
        let expires_at_ms = s.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed);
        assert!(s.check_replay_for_test(2, 0, dir, expires_at_ms - 1));
        assert!(s.check_replay_for_test(1, 1, dir, expires_at_ms - 1));
        assert!(s.check_replay_for_test(0, 1, dir, expires_at_ms - 1));
        assert!(!s.check_replay_for_test(0, 2, dir, expires_at_ms));

        // 宽限期结束后尚未收到新 epoch 首包，同密钥下的旧 epoch 仍不得被回放；新 epoch 正常接续。
        let (s, key) = session_with_epochs(&[(0, 0), (1, 5)], now);
        s.sync_root_key(key, 2, 2, true);
        let expires_at_ms = s.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed);
        assert!(!s.check_replay_for_test(0, 0, dir, expires_at_ms));
        assert!(!s.check_replay_for_test(1, 5, dir, expires_at_ms));
        assert!(!s.check_replay_for_test(1, 6, dir, expires_at_ms));
        assert!(s.check_replay_for_test(2, 0, dir, expires_at_ms));
    }

    #[test]
    fn retiring_one_direction_preserves_the_other_deadline() {
        let mut rx = RxReplayState::default();
        let slot = Some(EpochRxSlot::new(0, 1));
        rx.dirs[0].active = [slot, None];
        rx.dirs[0].retire_active_to_grace(100);
        rx.dirs[0].active = [None, None];
        rx.dirs[1].active = [slot, None];
        rx.dirs[1].retire_active_to_grace(150);
        rx.dirs[1].active = [None, None];
        rx.dirs[0].retire_active_to_grace(200);
        rx.dirs[1].retire_active_to_grace(200);
        assert_eq!(rx.maintain(100), 150);
        assert!(rx.dirs[0].grace[0].is_none());
        assert!(rx.dirs[1].grace[0].is_some());
        assert!(rx.needs_key_cache_prune);
        assert_eq!(rx.maintain(150), 0);
    }

    #[test]
    fn repeated_same_key_sync_preserves_in_flight_grace_slots() {
        let dir = SecureDatagramDirection::AToB;
        let now = now_ms();
        let (s, key) = session_with_epochs(&[(1, 0)], now);
        s.sync_root_key(key, 2, 2, true);
        // 第二次并发同密钥重同步时当前 active 仍为空，应保留仍在宽限期内的旧窗口。
        s.sync_root_key(key, 2, 3, true);
        let expires_at_ms = s.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed);
        assert!(expires_at_ms > 0);
        assert!(!s.check_replay_for_test(1, 0, dir, expires_at_ms - 1));
        assert!(s.check_replay_for_test(1, 1, dir, expires_at_ms - 1));
        assert!(!s.check_replay_for_test(1, 2, dir, expires_at_ms));
    }

    #[test]
    fn sync_root_key_does_not_preserve_previous_epochs_when_root_key_changes() {
        let dir = SecureDatagramDirection::AToB;
        let now = now_ms();
        let (s, _) = session_with_epochs(&[(0, 0), (1, 0)], now);
        s.sync_root_key(SecureDatagramSession::new_root_key(), 2, 2, true);
        assert!(s.check_replay_for_test(2, 0, dir, now + 2));
        assert!(!s.check_replay_for_test(1, 1, dir, now + 3));
    }

    #[test]
    fn cross_root_key_rotation_rejects_in_flight_commit_without_poisoning_new_window() {
        let dir = SecureDatagramDirection::AToB;
        let receiver = test_aes256_session([0x11; 32]);
        let now = now_ms();

        // 在途旧包已通过 precheck_replay 并完成解密，在 commit_replay 前发生跨根密钥切换。
        let old_key_version = receiver
            .precheck_replay(5, 10, dir, now)
            .expect("precheck should pass before rotation");
        receiver.sync_root_key([0x22; 32], 2, 0, false);

        assert!(
            !receiver.commit_replay(5, 10, dir, now + 1, old_key_version),
            "stale in-flight packet from old root key must not commit into new replay window"
        );
        // 新根密钥下的低 epoch 流量不得被旧密钥在途包污染而拒收。
        assert!(receiver.check_replay_for_test(0, 0, dir, now + 2));
    }

    #[test]
    fn cross_root_key_rotation_does_not_populate_stale_key_cache_slot() {
        let dir = SecureDatagramDirection::AToB;
        let receiver = test_aes256_session([0x33; 32]);
        let now = now_ms();

        let old_key_version = receiver
            .precheck_replay(1, 0, dir, now)
            .expect("precheck should pass before rotation");
        receiver.sync_root_key([0x44; 32], 2, 0, false);

        assert!(
            receiver
                .with_encryptor(1, dir, old_key_version, false, |_| ())
                .is_none()
        );
        let cache = receiver.key_cache[dir.idx()].load();
        assert!(
            cache
                .slots
                .iter()
                .flatten()
                .all(|slot| slot.key_version != old_key_version),
            "stale key_version must not be cached with the rotated root key"
        );
    }

    #[test]
    fn cross_root_key_rotation_isolates_failure_accounting() {
        let dir = SecureDatagramDirection::AToB;
        let session = test_aes256_session([0x55; 32]);
        let now = now_ms();

        let old_key_version = session
            .precheck_replay(1, 0, dir, now)
            .expect("precheck should pass before rotation");
        session.sync_root_key([0x66; 32], 2, 0, false);

        // 旧根密钥的在途加解密失败不得累进新根密钥的失败计数或使其失效。
        for _ in 0..SecureDatagramSession::DECRYPT_FAIL_THRESHOLD {
            session.record_decrypt_failure(old_key_version);
        }
        session.invalidate_if_key_version(old_key_version);
        assert!(session.is_valid());
        assert_eq!(session.rx_slots.lock().decrypt_fail_count, 0);

        // 新根密钥出现失败计数后，旧根密钥的在途提交不得清零该计数。
        let new_key_version = session
            .precheck_replay(0, 0, dir, now + 1)
            .expect("precheck should pass after rotation");
        session.record_decrypt_failure(new_key_version);
        assert_eq!(session.rx_slots.lock().decrypt_fail_count, 1);
        assert!(!session.commit_replay(1, 0, dir, now + 2, old_key_version));
        assert_eq!(session.rx_slots.lock().decrypt_fail_count, 1);

        // 同代合法报文提交后正常清零失败计数。
        assert!(session.commit_replay(0, 0, dir, now + 3, new_key_version));
        assert_eq!(session.rx_slots.lock().decrypt_fail_count, 0);
    }

    #[test]
    fn key_cache_prunes_after_precheck_idle_eviction_and_single_dir_grace_expiry() {
        let dir_a = SecureDatagramDirection::AToB;
        let dir_b = SecureDatagramDirection::BToA;

        // 1. 同一时间戳 precheck 淘汰上一空闲接收 epoch 后，缓存必须立即清除旧 epoch（不依赖 commit 重检）。
        let session = SecureDatagramSession::new(
            [0x77; 32],
            1,
            2,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        assert!(session.check_replay_for_test(0, 0, dir_a, 10));
        assert!(session.check_replay_for_test(1, 0, dir_a, 11));
        assert!(session.with_encryptor(0, dir_a, 0, false, |_| ()).is_some());
        assert!(session.with_encryptor(1, dir_a, 0, false, |_| ()).is_some());

        let later = 10 + SecureDatagramSession::EVICT_IDLE_AFTER_MS + 1;
        let ver = session.precheck_replay(1, 1, dir_a, later).unwrap();
        assert!(session.commit_replay(1, 1, dir_a, later, ver));
        let cached_epochs: Vec<u32> = session.key_cache[dir_a.idx()]
            .load()
            .slots
            .iter()
            .flatten()
            .map(|s| s.epoch)
            .collect();
        assert!(!cached_epochs.contains(&0));
        assert!(cached_epochs.contains(&1));

        // 2. 单方向宽限期到期而另一方向仍存活时，已过期方向的缓存槽位仍须被清理。
        let session = SecureDatagramSession::new(
            [0x88; 32],
            1,
            5,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        {
            let mut rx = session.rx_slots.lock();
            rx.dirs[dir_a.idx()].grace[0] = Some(EpochRxSlot::new(1, 10));
            rx.dirs[dir_a.idx()].grace_expires_at_ms = 100;
            rx.dirs[dir_a.idx()].retired_epoch = Some(1);
            rx.dirs[dir_b.idx()].grace[0] = Some(EpochRxSlot::new(2, 10));
            rx.dirs[dir_b.idx()].grace_expires_at_ms = 200;
            rx.dirs[dir_b.idx()].retired_epoch = Some(2);
            session
                .sync_rx_grace_expires_at_ms
                .store(200, Ordering::Relaxed);
        }
        assert!(session.with_encryptor(1, dir_a, 0, false, |_| ()).is_some());
        assert!(session.with_encryptor(2, dir_b, 0, false, |_| ()).is_some());

        // 即使本次 precheck 被拒，也必须清理已过期的 dir_a 宽限缓存，同时保留 dir_b。
        assert!(session.precheck_replay(1, 0, dir_a, 100).is_none());
        assert!(
            session.key_cache[dir_a.idx()]
                .load()
                .slots
                .iter()
                .all(Option::is_none)
        );
        assert!(
            session.key_cache[dir_b.idx()]
                .load()
                .slots
                .iter()
                .flatten()
                .any(|s| s.epoch == 2)
        );
        assert_eq!(
            session.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed),
            200
        );
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_secure_datagram_tx_rx_1200() {
        let key = SecureDatagramSession::new_root_key();
        let tx =
            SecureDatagramSession::new(key, 1, 0, "aes-gcm".to_string(), "aes-gcm".to_string());
        let rx =
            SecureDatagramSession::new(key, 1, 0, "aes-gcm".to_string(), "aes-gcm".to_string());
        let mut template = ZCPacket::new_with_payload(&vec![0x42u8; 1200]);
        template.fill_peer_manager_hdr(1, 2, 1);

        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..10_000 {
                let mut pkt = template.clone();
                tx.encrypt_payload(SecureDatagramDirection::AToB, &mut pkt)
                    .unwrap();
                rx.decrypt_payload(SecureDatagramDirection::AToB, &mut pkt)
                    .unwrap();
                std::hint::black_box(pkt.payload_len());
            }
            if sample > 0 {
                println!(
                    "secure_datagram_tx_rx_1200_ns {}",
                    start.elapsed().as_nanos() / 10_000
                );
            }
        }
    }
}
