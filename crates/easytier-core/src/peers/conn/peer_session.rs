use parking_lot::RwLock;
use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use dashmap::{DashMap, mapref::entry::Entry};

use crate::foundation::time::{AtomicTimestampMs, CoarseClock};
use crate::peers::util::shrink_dashmap;
use crate::tunnel::encrypt::validate_session_algorithms;
use crate::tunnel::secure_datagram::{SecureDatagramDirection, SecureDatagramSession};
use crate::{config::PeerId, packet::ZCPacket};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// 活跃会话时间戳每 1s 才原子刷新一次，消除热路径缓存行写脏与锁开销。
const SESSION_TOUCH_INTERVAL_MS: u64 = 1_000;

pub struct UpsertResponderSessionReturn {
    pub session: Arc<PeerSession>,
    pub action: PeerSessionAction,
    pub session_generation: u32,
    pub root_key: Option<[u8; 32]>,
    pub initial_epoch: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSessionAction {
    Join,
    Sync,
    Create,
}

impl From<crate::proto::peer_rpc::PeerConnSessionActionPb> for PeerSessionAction {
    fn from(action: crate::proto::peer_rpc::PeerConnSessionActionPb) -> Self {
        match action {
            crate::proto::peer_rpc::PeerConnSessionActionPb::Join => Self::Join,
            crate::proto::peer_rpc::PeerConnSessionActionPb::Sync => Self::Sync,
            crate::proto::peer_rpc::PeerConnSessionActionPb::Create => Self::Create,
        }
    }
}

impl From<PeerSessionAction> for crate::proto::peer_rpc::PeerConnSessionActionPb {
    fn from(action: PeerSessionAction) -> Self {
        match action {
            PeerSessionAction::Join => Self::Join,
            PeerSessionAction::Sync => Self::Sync,
            PeerSessionAction::Create => Self::Create,
        }
    }
}

#[derive(PartialEq, Clone, Eq, Debug)]
pub struct SessionKey {
    network_name: String,
    peer_id: PeerId,
}

impl SessionKey {
    pub fn new(network_name: String, peer_id: PeerId) -> Self {
        Self {
            network_name,
            peer_id,
        }
    }
}

impl Hash for SessionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.network_name.as_str().hash(state);
        self.peer_id.hash(state);
    }
}

trait SessionKeyLookup {
    fn network_name(&self) -> &str;
    fn peer_id(&self) -> PeerId;
}

impl SessionKeyLookup for SessionKey {
    fn network_name(&self) -> &str {
        self.network_name.as_str()
    }

    fn peer_id(&self) -> PeerId {
        self.peer_id
    }
}

struct SessionKeyRef<'a>(&'a str, PeerId);

impl SessionKeyLookup for SessionKeyRef<'_> {
    fn network_name(&self) -> &str {
        self.0
    }

    fn peer_id(&self) -> PeerId {
        self.1
    }
}

impl<'a> Borrow<dyn SessionKeyLookup + 'a> for SessionKey {
    fn borrow(&self) -> &(dyn SessionKeyLookup + 'a) {
        self
    }
}

impl PartialEq for dyn SessionKeyLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.peer_id() == other.peer_id() && self.network_name() == other.network_name()
    }
}

impl Eq for dyn SessionKeyLookup + '_ {}

impl Hash for dyn SessionKeyLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.network_name().hash(state);
        self.peer_id().hash(state);
    }
}

#[derive(Clone)]
pub struct PeerSessionStore {
    sessions: Arc<DashMap<SessionKey, PeerSessionEntry>>,
    clock: CoarseClock,
}

pub(crate) struct NegotiatedPeerSession {
    pub action: PeerSessionAction,
    pub b_session_generation: u32,
    pub root_key_32: Option<[u8; 32]>,
    pub initial_epoch: u32,
    pub send_algorithm: String,
    pub recv_algorithm: String,
    pub peer_static_pubkey: Option<[u8; 32]>,
}

struct PeerSessionEntry {
    session: Arc<PeerSession>,
    last_used_ms: AtomicTimestampMs,
}

impl PeerSessionEntry {
    fn new(session: Arc<PeerSession>, now_ms: u64) -> Self {
        Self {
            session,
            last_used_ms: AtomicTimestampMs::new(now_ms),
        }
    }

    #[inline]
    fn touch(&self, now_ms: u64) {
        self.last_used_ms.touch(now_ms, SESSION_TOUCH_INTERVAL_MS);
    }
}

impl Default for PeerSessionStore {
    fn default() -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            clock: CoarseClock::new(),
        }
    }
}

impl PeerSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn get(&self, key: &SessionKey) -> Option<Arc<PeerSession>> {
        self.get_by_ref(&key.network_name, key.peer_id)
    }

    /// 按借用的网络名称和节点标识查询有效会话，热路径零堆分配。
    pub fn get_by_ref(&self, network_name: &str, peer_id: PeerId) -> Option<Arc<PeerSession>> {
        let lookup = SessionKeyRef(network_name, peer_id);
        let lookup_key: &dyn SessionKeyLookup = &lookup;
        let session = {
            let entry = self.sessions.get(lookup_key)?;
            entry.touch(self.now_ms());
            entry.session.clone()
        };
        if session.is_valid() {
            Some(session)
        } else {
            self.sessions
                .remove_if(lookup_key, |_, entry| Arc::ptr_eq(&entry.session, &session));
            None
        }
    }

    pub fn evict_unused_sessions(&self) {
        self.evict_unused_sessions_idle(SESSION_IDLE_TIMEOUT);
    }

    pub fn evict_unused_sessions_idle(&self, idle: Duration) {
        let now_ms = self.now_ms();
        let idle_ms = idle.as_millis().min(u64::MAX as u128) as u64;
        self.sessions.retain(|_key, entry| {
            entry.session.is_valid()
                && (Arc::strong_count(&entry.session) > 1
                    || (!idle.is_zero()
                        && now_ms.saturating_sub(entry.last_used_ms.load()) < idle_ms))
        });
        shrink_dashmap(&self.sessions, None);
    }

    #[tracing::instrument(skip(self))]
    pub fn upsert_responder_session(
        &self,
        key: &SessionKey,
        a_session_generation: Option<u32>,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<UpsertResponderSessionReturn, anyhow::Error> {
        validate_session_algorithms(&send_algorithm, &recv_algorithm)?;
        tracing::event!(tracing::Level::INFO, ?key, "upsert_responder_session");
        let now_ms = self.now_ms();
        match self.sessions.entry(key.clone()) {
            Entry::Occupied(entry) if entry.get().session.is_valid() => {
                let entry = entry.get();
                entry.touch(now_ms);
                let session = entry.session.clone();
                session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                let local_gen = session.session_generation();
                if a_session_generation.is_some_and(|g| g == local_gen) {
                    Ok(UpsertResponderSessionReturn {
                        session,
                        action: PeerSessionAction::Join,
                        session_generation: local_gen,
                        root_key: None,
                        initial_epoch: 0,
                    })
                } else {
                    let initial_epoch = session.next_sync_epoch();
                    let root_key = session.root_key();
                    Ok(UpsertResponderSessionReturn {
                        session,
                        action: PeerSessionAction::Sync,
                        session_generation: local_gen,
                        root_key: Some(root_key),
                        initial_epoch,
                    })
                }
            }
            entry => {
                let root_key = PeerSession::new_root_key();
                let session_generation = 1u32;
                let initial_epoch = 0u32;
                let session = Arc::new(PeerSession::new(
                    key.peer_id,
                    root_key,
                    session_generation,
                    initial_epoch,
                    send_algorithm,
                    recv_algorithm,
                    peer_static_pubkey,
                ));
                entry.insert(PeerSessionEntry::new(session.clone(), now_ms));
                Ok(UpsertResponderSessionReturn {
                    session,
                    action: PeerSessionAction::Create,
                    session_generation,
                    root_key: Some(root_key),
                    initial_epoch,
                })
            }
        }
    }

    #[tracing::instrument(skip(self, negotiated), fields(action = ?negotiated.action))]
    pub(crate) fn apply_initiator_action(
        &self,
        key: &SessionKey,
        negotiated: NegotiatedPeerSession,
    ) -> Result<Arc<PeerSession>, anyhow::Error> {
        tracing::event!(tracing::Level::INFO, "apply_initiator_action {:?}", key);
        let NegotiatedPeerSession {
            action,
            b_session_generation,
            root_key_32,
            initial_epoch,
            send_algorithm,
            recv_algorithm,
            peer_static_pubkey,
        } = negotiated;
        validate_session_algorithms(&send_algorithm, &recv_algorithm)?;
        match action {
            PeerSessionAction::Join => {
                let Some(session) = self.get(key) else {
                    return Err(anyhow!("no local session for JOIN"));
                };
                session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                if session.session_generation() != b_session_generation {
                    return Err(anyhow!("JOIN generation mismatch"));
                }
                Ok(session)
            }
            PeerSessionAction::Sync | PeerSessionAction::Create => {
                let root_key = root_key_32.ok_or_else(|| anyhow!("missing root_key"))?;
                let now_ms = self.now_ms();
                match self.sessions.entry(key.clone()) {
                    Entry::Occupied(entry) if entry.get().session.is_valid() => {
                        let entry = entry.get();
                        entry.touch(now_ms);
                        let session = &entry.session;
                        session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                        session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                        // 同一握手的 CREATE 可能晚于另一条连接上的 SYNC 到达。
                        if action == PeerSessionAction::Create
                            && session.session_generation() == b_session_generation
                            && session.root_key() == root_key
                        {
                            return Ok(session.clone());
                        }
                        session.sync_root_key(
                            root_key,
                            b_session_generation,
                            initial_epoch,
                            matches!(action, PeerSessionAction::Sync),
                        );
                        Ok(session.clone())
                    }
                    entry => {
                        let session = Arc::new(PeerSession::new(
                            key.peer_id,
                            root_key,
                            b_session_generation,
                            initial_epoch,
                            send_algorithm,
                            recv_algorithm,
                            peer_static_pubkey,
                        ));
                        entry.insert(PeerSessionEntry::new(session.clone(), now_ms));
                        Ok(session)
                    }
                }
            }
        }
    }
}

pub struct PeerSession {
    peer_id: PeerId,
    peer_static_pubkey: RwLock<Option<[u8; 32]>>,
    datagram: SecureDatagramSession,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.peer_id)
            .field("peer_static_pubkey", &self.peer_static_pubkey)
            .field("datagram", &self.datagram)
            .finish()
    }
}

impl crate::packet::RelayEncryptor for PeerSession {
    fn encrypt_payload(
        &self,
        sender: PeerId,
        receiver: PeerId,
        packet: &mut ZCPacket,
    ) -> anyhow::Result<()> {
        PeerSession::encrypt_payload(self, sender, receiver, packet)
    }
}

impl PeerSession {
    pub fn new(
        peer_id: PeerId,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Self {
        Self {
            peer_id,
            peer_static_pubkey: RwLock::new(peer_static_pubkey),
            datagram: SecureDatagramSession::new(
                root_key,
                session_generation,
                initial_epoch,
                send_cipher_algorithm,
                recv_cipher_algorithm,
            ),
        }
    }

    #[cfg(test)]
    pub fn invalidate(&self) {
        self.datagram.invalidate();
    }

    pub fn is_valid(&self) -> bool {
        self.datagram.is_valid()
    }

    pub fn session_generation(&self) -> u32 {
        self.datagram.session_generation()
    }

    pub fn root_key(&self) -> [u8; 32] {
        self.datagram.root_key()
    }

    pub fn new_root_key() -> [u8; 32] {
        SecureDatagramSession::new_root_key()
    }

    pub fn next_sync_epoch(&self) -> u32 {
        self.datagram.next_sync_epoch()
    }

    pub fn check_encrypt_algo_same(
        &self,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<(), anyhow::Error> {
        self.datagram
            .check_encrypt_algo_same(send_algorithm, recv_algorithm)
    }

    pub fn check_or_set_peer_static_pubkey(
        &self,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<(), anyhow::Error> {
        let Some(peer_static_pubkey) = peer_static_pubkey else {
            return Ok(());
        };
        let mut guard = self.peer_static_pubkey.write();
        if let Some(existing) = *guard {
            if existing != peer_static_pubkey {
                return Err(anyhow!("peer static pubkey mismatch"));
            }
            return Ok(());
        }
        *guard = Some(peer_static_pubkey);
        Ok(())
    }

    pub fn sync_root_key(
        &self,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        preserve_rx_grace: bool,
    ) {
        self.datagram.sync_root_key(
            root_key,
            session_generation,
            initial_epoch,
            preserve_rx_grace,
        );
    }

    pub fn dir_for_sender(
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
    ) -> SecureDatagramDirection {
        if sender_peer_id < receiver_peer_id {
            SecureDatagramDirection::AToB
        } else {
            SecureDatagramDirection::BToA
        }
    }

    pub fn encrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        self.datagram
            .encrypt_payload(Self::dir_for_sender(sender_peer_id, receiver_peer_id), pkt)
    }

    pub fn decrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        ciphertext_with_tail: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        self.datagram.decrypt_payload(
            Self::dir_for_sender(sender_peer_id, receiver_peer_id),
            ciphertext_with_tail,
        )
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl PeerSessionStore {
        #[doc(hidden)]
        pub(crate) fn contains_valid(&self, key: &SessionKey) -> bool {
            self.sessions
                .get(key)
                .is_some_and(|entry| entry.session.is_valid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl PeerSessionStore {
        fn insert_session(&self, key: SessionKey, session: Arc<PeerSession>) {
            self.sessions
                .insert(key, PeerSessionEntry::new(session, self.now_ms()));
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
    fn peer_session_supports_asymmetric_algorithms() {
        let a: PeerId = 10;
        let b: PeerId = 20;
        let root_key = PeerSession::new_root_key();
        let generation = 1u32;
        let initial_epoch = 0u32;

        let sa = PeerSession::new(
            b,
            root_key,
            generation,
            initial_epoch,
            "aes-256-gcm".to_string(),
            "chacha20-poly1305".to_string(),
            None,
        );
        let sb = PeerSession::new(
            a,
            root_key,
            generation,
            initial_epoch,
            "chacha20-poly1305".to_string(),
            "aes-256-gcm".to_string(),
            None,
        );

        let plaintext1 = b"hello from a";
        let mut pkt1 = ZCPacket::new_with_payload(plaintext1);
        pkt1.fill_peer_manager_hdr(a as u32, b as u32, 0);
        sa.encrypt_payload(a, b, &mut pkt1).unwrap();
        sb.decrypt_payload(a, b, &mut pkt1).unwrap();
        assert_eq!(pkt1.payload(), plaintext1);

        let plaintext2 = b"hello from b";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext2);
        pkt2.fill_peer_manager_hdr(b as u32, a as u32, 0);
        sb.encrypt_payload(b, a, &mut pkt2).unwrap();
        sa.decrypt_payload(b, a, &mut pkt2).unwrap();
        assert_eq!(pkt2.payload(), plaintext2);
    }

    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn concurrent_responder_handshakes_share_one_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".into(), 20);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store
                            .upsert_responder_session(
                                &key,
                                None,
                                "aes-gcm".into(),
                                "aes-gcm".into(),
                                None,
                            )
                            .unwrap()
                    })
                })
                .collect();
            let results: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();
            assert_eq!(
                results
                    .iter()
                    .filter(|result| result.action == PeerSessionAction::Create)
                    .count(),
                1
            );
            let stored = store.get(&key).unwrap();
            assert!(
                results
                    .iter()
                    .all(|result| Arc::ptr_eq(&result.session, &stored))
            );
        });
    }

    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn delayed_create_preserves_synchronized_epoch() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".into(), 20);
        let negotiated = |action, initial_epoch| NegotiatedPeerSession {
            action,
            b_session_generation: 1,
            root_key_32: Some([7; 32]),
            initial_epoch,
            send_algorithm: "aes-gcm".into(),
            recv_algorithm: "aes-gcm".into(),
            peer_static_pubkey: None,
        };
        let synchronized = store
            .apply_initiator_action(&key, negotiated(PeerSessionAction::Sync, 4))
            .unwrap();
        let created = store
            .apply_initiator_action(&key, negotiated(PeerSessionAction::Create, 0))
            .unwrap();
        assert!(Arc::ptr_eq(&synchronized, &created));
        assert_eq!(created.next_sync_epoch(), 5);
    }

    #[test]
    fn peer_session_store_keeps_recent_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        assert!(store.get(&key).is_some());
        store.evict_unused_sessions();

        assert!(
            store.get(&key).is_some(),
            "recent relay sessions should survive the periodic GC"
        );
    }

    #[test]
    fn peer_session_store_evicts_idle_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        store.evict_unused_sessions_idle(Duration::from_millis(0));

        assert!(
            store.get(&key).is_none(),
            "idle sessions without external users should still be collected"
        );
    }

    #[test]
    fn peer_session_store_evicts_invalid_recent_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        let session = store.get(&key).unwrap();
        session.invalidate();
        drop(session);
        store.evict_unused_sessions();

        assert!(
            !store.sessions.contains_key(&key),
            "invalid sessions should not be kept by recent activity"
        );
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn contains_valid_does_not_refresh_session_activity() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);
        let last_used_ms = store.sessions.get(&key).unwrap().last_used_ms.load();

        assert!(store.contains_valid(&key));

        assert_eq!(
            store.sessions.get(&key).unwrap().last_used_ms.load(),
            last_used_ms
        );
    }
}
