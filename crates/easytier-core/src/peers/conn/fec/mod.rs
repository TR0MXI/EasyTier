//! 在单条 UDP 连接上恢复丢包。支持与原版节点的协商旁路，以及基于单向丢包反馈的 0-RTT 自适应启停与冗余调节。

mod adaptive;
mod codec;
mod io;
mod send;
mod wire;

#[cfg(all(test, not(target_family = "wasm")))]
mod tests;

#[cfg(test)]
mod bench;

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use atomic_shim::AtomicU64;
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use tokio::sync::Notify;

use self::adaptive::{AdaptiveController, RxLossTracker, TxPolicy};
use crate::{
    foundation::time::Instant,
    packet::{PacketType, UDP_TUNNEL_HEADER_SIZE, ZCPacket},
    peers::{conn::selection::LinkQuality, fec_metrics::PeerConnFecMetrics},
    proto::{common::Flags, core_peer::peer::PeerConnFecStats},
    socket::udp::MAX_UDP_SESSION_DATAGRAM_SIZE,
};

pub(crate) use io::PeerConnFecIo;

pub(crate) const FEATURE: &str = "udp-fec-v1";
const AUTO_FEATURE: &str = "udp-fec-auto-v1";
const ENABLED_FEATURE: &str = "udp-fec-enabled";
const KCP_FEATURE: &str = "udp-fec-kcp";
const QUIC_FEATURE: &str = "udp-fec-quic";
// 被动端和转发流量不受本地 TUN MTU 限制，按 UDP 会话可接收的数据报上限校验；此值不保证底层路径的 MTU。
const MAX_SYMBOL_SIZE: usize =
    MAX_UDP_SESSION_DATAGRAM_SIZE - UDP_TUNNEL_HEADER_SIZE - wire::REPAIR_HEADER_SIZE;
const DELIVERY_WINDOW: usize = 1024;
const EARLY_PACKET_LIMIT: usize = 32;

const PHASE_MASK: u8 = 0b111;
const FLAG_ENCODE_KCP: u8 = 0b1000;
const FLAG_ENCODE_QUIC: u8 = 0b1_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    Waiting = 0,
    Active = 1,
    Auto = 2,
    Disabled = 3,
    Closed = 4,
}

impl Phase {
    #[inline]
    fn from_flags(flags: u8) -> Self {
        match flags & PHASE_MASK {
            0 => Self::Waiting,
            1 => Self::Active,
            2 => Self::Auto,
            3 => Self::Disabled,
            _ => Self::Closed,
        }
    }
}

#[derive(Default)]
struct AtomicTxStats {
    tx_sources: AtomicU64,
    tx_source_bytes: AtomicU64,
    tx_repairs: AtomicU64,
    tx_repair_bytes: AtomicU64,
    next_source_id: AtomicU64,
}

struct DeliveryWindow {
    highest: Option<u64>,
    ids: Box<[Option<u64>]>,
}

impl DeliveryWindow {
    fn new() -> Self {
        Self {
            highest: None,
            ids: vec![None; DELIVERY_WINDOW].into_boxed_slice(),
        }
    }

    fn insert(&mut self, id: u64) -> bool {
        if self
            .highest
            .is_some_and(|highest| id < highest.saturating_sub((DELIVERY_WINDOW - 1) as u64))
        {
            return false;
        }
        let slot = id as usize % DELIVERY_WINDOW;
        if self.ids[slot] == Some(id) {
            return false;
        }
        self.ids[slot] = Some(id);
        self.highest = Some(self.highest.map_or(id, |highest| highest.max(id)));
        true
    }
}

struct Rx {
    decoder: codec::Decoder,
    delivered: DeliveryWindow,
    early: VecDeque<(Instant, ZCPacket)>,
    loss_tracker: RxLossTracker,
}

impl Rx {
    fn new() -> Self {
        Self {
            decoder: codec::Decoder::new(MAX_SYMBOL_SIZE),
            delivered: DeliveryWindow::new(),
            early: VecDeque::new(),
            loss_tracker: RxLossTracker::default(),
        }
    }
}

struct State {
    phase: Phase,
    rx: Option<Rx>,
    adaptive: AdaptiveController,
    stats: PeerConnFecStats,
}

impl State {
    fn rx_deadline(&self) -> Option<Instant> {
        let rx = self.rx.as_ref()?;
        rx.decoder
            .deadline()
            .into_iter()
            .chain(
                rx.early
                    .front()
                    .map(|(at, _)| *at + codec::RECOVERY_LIFETIME),
            )
            .chain(
                self.adaptive
                    .supports_feedback()
                    .then(|| rx.loss_tracker.next_feedback_deadline())
                    .flatten(),
            )
            .min()
    }
}

pub(crate) struct PeerConnFec {
    state: Mutex<State>,
    phase_flags: AtomicU8,
    has_pending_rx: AtomicBool,
    tx_stats: AtomicTxStats,
    link_quality: Arc<LinkQuality>,
    metrics: Option<PeerConnFecMetrics>,
    writer_wake: Notify,
    reader_wake: AtomicWaker,
    local_features: Vec<String>,
}

impl PeerConnFec {
    #[inline]
    fn encode_phase_flags(phase: Phase, encode_kcp: bool, encode_quic: bool) -> u8 {
        let mut bits = phase as u8;
        if encode_kcp {
            bits |= FLAG_ENCODE_KCP;
        }
        if encode_quic {
            bits |= FLAG_ENCODE_QUIC;
        }
        bits
    }

    #[cfg(test)]
    pub(crate) fn new(flags: &Flags, metrics: Option<PeerConnFecMetrics>) -> Self {
        Self::new_with_quality(flags, metrics, Arc::new(LinkQuality::new()))
    }

    pub(crate) fn new_with_quality(
        flags: &Flags,
        metrics: Option<PeerConnFecMetrics>,
        link_quality: Arc<LinkQuality>,
    ) -> Self {
        let mut local_features = vec![FEATURE.to_owned(), AUTO_FEATURE.to_owned()];
        for (enabled, feature) in [
            (flags.enable_udp_fec, ENABLED_FEATURE),
            (flags.enable_udp_fec_kcp, KCP_FEATURE),
            (flags.enable_udp_fec_quic, QUIC_FEATURE),
        ] {
            if enabled {
                local_features.push(feature.to_owned());
            }
        }
        let initial_flags = Self::encode_phase_flags(
            Phase::Waiting,
            flags.enable_udp_fec_kcp,
            flags.enable_udp_fec_quic,
        );
        Self {
            state: Mutex::new(State {
                phase: Phase::Waiting,
                // 所有 UDP 连接都可协商 FEC；未激活或处于 AutoStandby 时不分配解码器和交付窗口。
                rx: None,
                adaptive: AdaptiveController::new_waiting(),
                stats: PeerConnFecStats::default(),
            }),
            phase_flags: AtomicU8::new(initial_flags),
            has_pending_rx: AtomicBool::new(false),
            tx_stats: AtomicTxStats::default(),
            link_quality,
            metrics,
            writer_wake: Notify::new(),
            reader_wake: AtomicWaker::new(),
            local_features,
        }
    }

    pub(crate) fn local_features(&self) -> &[String] {
        &self.local_features
    }

    pub(crate) fn set_remote_features(&self, features: &[String]) {
        let mut state = self.state.lock();
        if state.phase != Phase::Waiting {
            return;
        }
        // 兼容矩阵：
        // 1) 对端不支持 udp-fec-v1（原版 EasyTier） -> Disabled（零开销旁路）
        // 2) 任一端显式 enable_udp_fec -> Active（强制自适应，仅对 auto 节点发 0xc0 反馈）
        // 3) 双方均支持 udp-fec-auto-v1 -> Auto（默认 Standby 发 Plain，0 开销、0 解码内存）
        // 4) 对端仅支持旧 udp-fec-v1 且均未开启 -> Disabled
        let supports_v1 = features.iter().any(|feature| feature == FEATURE);
        let supports_auto = features.iter().any(|feature| feature == AUTO_FEATURE);
        let requested = self
            .local_features
            .iter()
            .chain(features)
            .any(|feature| feature == ENABLED_FEATURE);
        let phase = state
            .adaptive
            .configure(supports_v1, supports_auto, requested);
        state.phase = phase;
        let cur_bits = self.phase_flags.load(Ordering::Relaxed);
        let encode_kcp = (cur_bits & FLAG_ENCODE_KCP != 0)
            || features.iter().any(|feature| feature == KCP_FEATURE);
        let encode_quic = (cur_bits & FLAG_ENCODE_QUIC != 0)
            || features.iter().any(|feature| feature == QUIC_FEATURE);
        match phase {
            Phase::Active => {
                state.rx.get_or_insert_with(Rx::new);
                state.stats.active = true;
                if state.rx.as_ref().is_some_and(|rx| !rx.early.is_empty()) {
                    self.has_pending_rx.store(true, Ordering::Release);
                }
            }
            Phase::Auto => {
                // AutoStandby 初始不分配 Rx 解码器，仅在收到早到或首个 Source/Repair 帧时懒初始化。
                if state.rx.as_ref().is_some_and(|rx| !rx.early.is_empty()) {
                    self.has_pending_rx.store(true, Ordering::Release);
                } else {
                    state.rx = None;
                }
                state.stats.active = false;
            }
            Phase::Disabled | Phase::Waiting | Phase::Closed => {
                state.rx = None;
                self.has_pending_rx.store(false, Ordering::Release);
            }
        }
        let bits = Self::encode_phase_flags(state.phase, encode_kcp, encode_quic);
        self.phase_flags.store(bits, Ordering::Release);
        drop(state);
        self.writer_wake.notify_one();
        self.reader_wake.wake();
    }

    pub(crate) fn stats(&self) -> PeerConnFecStats {
        let mut stats = self.state.lock().stats;
        stats.tx_sources = self.tx_stats.tx_sources.load(Ordering::Relaxed);
        stats.tx_source_bytes = self.tx_stats.tx_source_bytes.load(Ordering::Relaxed);
        stats.tx_repairs = self.tx_stats.tx_repairs.load(Ordering::Relaxed);
        stats.tx_repair_bytes = self.tx_stats.tx_repair_bytes.load(Ordering::Relaxed);
        stats
    }

    #[inline]
    fn publish_next_source_id(&self, next_source_id: u64) {
        self.tx_stats
            .next_source_id
            .store(next_source_id, Ordering::Release);
    }

    #[inline]
    fn record_tx_batch(&self, sources: u64, source_bytes: u64, repairs: u64, repair_bytes: u64) {
        if sources > 0 {
            self.tx_stats
                .tx_sources
                .fetch_add(sources, Ordering::Relaxed);
            self.tx_stats
                .tx_source_bytes
                .fetch_add(source_bytes, Ordering::Relaxed);
            if let Some(metrics) = &self.metrics {
                metrics.tx_sources.add(sources);
                metrics.tx_source_bytes.add(source_bytes);
            }
        }
        if repairs > 0 {
            self.tx_stats
                .tx_repairs
                .fetch_add(repairs, Ordering::Relaxed);
            self.tx_stats
                .tx_repair_bytes
                .fetch_add(repair_bytes, Ordering::Relaxed);
            if let Some(metrics) = &self.metrics {
                metrics.tx_repairs.add(repairs);
                metrics.tx_repair_bytes.add(repair_bytes);
            }
        }
    }

    #[inline]
    fn phase(&self) -> Phase {
        Phase::from_flags(self.phase_flags.load(Ordering::Acquire))
    }

    #[inline]
    fn is_disabled(&self) -> bool {
        self.phase() == Phase::Disabled
    }

    #[inline]
    fn has_pending_rx(&self) -> bool {
        self.has_pending_rx.load(Ordering::Acquire)
    }

    #[inline]
    fn packet_eligible_for_encoding(&self, packet: &ZCPacket) -> bool {
        let bits = self.phase_flags.load(Ordering::Acquire);
        let phase = Phase::from_flags(bits);
        if phase != Phase::Active && phase != Phase::Auto {
            return false;
        }
        let Some(header) = packet.peer_manager_header() else {
            return false;
        };
        match header.packet_type {
            kind if kind == PacketType::Data as u8 => true,
            kind if kind == PacketType::KcpSrc as u8 || kind == PacketType::KcpDst as u8 => {
                bits & FLAG_ENCODE_KCP != 0
            }
            kind if kind == PacketType::QuicSrc as u8 || kind == PacketType::QuicDst as u8 => {
                bits & FLAG_ENCODE_QUIC != 0
            }
            _ => false,
        }
    }

    /// 在单次加锁内执行接收端过期清理、发送策略评估与单向反馈帧提取，降低热路径互斥锁频次。
    fn prepare_writer_tick(
        &self,
        now: Instant,
        queue_pressure_permille: u16,
    ) -> (TxPolicy, Option<ZCPacket>, Option<Instant>) {
        let link = self.link_quality.snapshot(queue_pressure_permille);
        let mut state = self.state.lock();
        if let Some(rx) = state.rx.as_mut() {
            rx.decoder.expire(now);
            while rx
                .early
                .front()
                .is_some_and(|(at, _)| *at + codec::RECOVERY_LIFETIME <= now)
            {
                rx.early.pop_front();
            }
            if rx.early.is_empty() && !rx.decoder.has_recovered() {
                self.has_pending_rx.store(false, Ordering::Release);
            }
        }
        if !matches!(state.phase, Phase::Active | Phase::Auto) {
            return (TxPolicy::default(), None, state.rx_deadline());
        }
        let policy = state.adaptive.evaluate(now, link);
        state.stats.active = state.adaptive.is_actively_encoding();
        let feedback = if state.adaptive.supports_feedback() {
            state
                .rx
                .as_mut()
                .and_then(|rx| rx.loss_tracker.poll_feedback(now))
                .map(wire::wrap_feedback)
        } else {
            None
        };
        let deadline = state.rx_deadline();
        (policy, feedback, deadline)
    }

    /// 评估发送策略并按需提取待发送的单向反馈帧。
    fn evaluate_and_take_feedback(
        &self,
        now: Instant,
        queue_pressure_permille: u16,
    ) -> (TxPolicy, Option<ZCPacket>) {
        let link = self.link_quality.snapshot(queue_pressure_permille);
        let mut state = self.state.lock();
        if !matches!(state.phase, Phase::Active | Phase::Auto) {
            return (TxPolicy::default(), None);
        }
        let policy = state.adaptive.evaluate(now, link);
        state.stats.active = state.adaptive.is_actively_encoding();
        let feedback = if state.adaptive.supports_feedback() {
            state
                .rx
                .as_mut()
                .and_then(|rx| rx.loss_tracker.poll_feedback(now))
                .map(wire::wrap_feedback)
        } else {
            None
        };
        (policy, feedback)
    }

    #[inline]
    fn closed(&self) -> bool {
        self.phase() == Phase::Closed
    }

    fn close(&self) {
        let mut state = self.state.lock();
        if state.phase == Phase::Closed {
            return;
        }
        state.phase = Phase::Closed;
        state.stats.active = false;
        state.rx = None;
        self.has_pending_rx.store(false, Ordering::Release);
        self.phase_flags.store(
            Self::encode_phase_flags(Phase::Closed, false, false),
            Ordering::Release,
        );
        drop(state);
        self.reader_wake.wake();
        self.writer_wake.notify_one();
    }

    fn deadline(&self) -> Option<Instant> {
        self.state.lock().rx_deadline()
    }

    fn expire(&self, now: Instant) {
        let mut state = self.state.lock();
        if let Some(rx) = state.rx.as_mut() {
            rx.decoder.expire(now);
            while rx
                .early
                .front()
                .is_some_and(|(at, _)| *at + codec::RECOVERY_LIFETIME <= now)
            {
                rx.early.pop_front();
            }
            if rx.early.is_empty() && !rx.decoder.has_recovered() {
                self.has_pending_rx.store(false, Ordering::Release);
            }
        }
    }

    #[cfg(test)]
    fn receive(&self, packet: ZCPacket, now: Instant) -> Option<ZCPacket> {
        let kind = wire::classify(&packet);
        self.receive_classified(kind, packet, now)
    }

    fn receive_classified(
        &self,
        kind: wire::FrameKind,
        packet: ZCPacket,
        now: Instant,
    ) -> Option<ZCPacket> {
        if kind == wire::FrameKind::Invalid {
            self.state.lock().stats.invalid_packets += 1;
            return None;
        }

        let mut state = self.state.lock();
        if kind == wire::FrameKind::Feedback {
            if !state.adaptive.supports_feedback() {
                state.stats.invalid_packets += 1;
                return None;
            }
            let Some(frame) = wire::parse_feedback(&packet) else {
                state.stats.invalid_packets += 1;
                return None;
            };
            let next_source_id = self.tx_stats.next_source_id.load(Ordering::Acquire);
            let accepted = state.adaptive.on_feedback(frame, next_source_id, now);
            drop(state);
            if accepted {
                self.writer_wake.notify_one();
            }
            return None;
        }

        let previous = state.rx_deadline();
        let result = match state.phase {
            Phase::Active | Phase::Auto => {
                // Auto 模式下直到收到首个 Source/Repair 帧才懒分配解码器，零丢包时占 0 内存。
                state.rx.get_or_insert_with(Rx::new);
                let out = Self::decode(&mut state, self.metrics.as_ref(), kind, packet, now);
                if state
                    .rx
                    .as_ref()
                    .is_some_and(|rx| rx.decoder.has_recovered() || !rx.early.is_empty())
                {
                    self.has_pending_rx.store(true, Ordering::Release);
                }
                out
            }
            Phase::Waiting => {
                // 数据报可能早于最后的握手包到达，暂存于有界队列，并继续放行握手和控制包。
                if packet.tunnel_payload().len()
                    <= MAX_UDP_SESSION_DATAGRAM_SIZE - UDP_TUNNEL_HEADER_SIZE
                {
                    let rx = state.rx.get_or_insert_with(Rx::new);
                    if rx.early.len() < EARLY_PACKET_LIMIT {
                        rx.early.push_back((now, packet));
                    }
                }
                None
            }
            Phase::Disabled | Phase::Closed => return None,
        };
        let feedback_ready = state.adaptive.supports_feedback()
            && state
                .rx
                .as_ref()
                .is_some_and(|rx| rx.loss_tracker.feedback_ready(now));
        let should_wake_writer = state
            .rx_deadline()
            .is_some_and(|next| previous.is_none_or(|old| next < old))
            || feedback_ready;
        drop(state);
        if should_wake_writer {
            self.writer_wake.notify_one();
        }
        result
    }

    fn decode(
        state: &mut State,
        metrics: Option<&PeerConnFecMetrics>,
        kind: wire::FrameKind,
        packet: ZCPacket,
        now: Instant,
    ) -> Option<ZCPacket> {
        let rx = state.rx.as_mut()?;
        rx.decoder.expire(now);
        if kind == wire::FrameKind::Source {
            let Some((id, peer)) = wire::parse_source(&packet, MAX_SYMBOL_SIZE) else {
                state.stats.invalid_packets += 1;
                return None;
            };
            state.stats.rx_sources += 1;
            if let Some(metrics) = metrics {
                metrics.rx_sources.inc();
                metrics
                    .rx_source_bytes
                    .add(packet.tunnel_payload().len() as u64);
            }
            rx.loss_tracker.record_source(id);
            rx.decoder.source(id, peer, now);
            if rx.delivered.insert(id) {
                Some(wire::into_source_peer(packet))
            } else {
                state.stats.duplicates += 1;
                None
            }
        } else {
            let Some((first, count, repair, symbol)) = wire::parse_repair(&packet, MAX_SYMBOL_SIZE)
            else {
                state.stats.invalid_packets += 1;
                return None;
            };
            state.stats.rx_repairs += 1;
            if let Some(metrics) = metrics {
                metrics.rx_repairs.inc();
                metrics
                    .rx_repair_bytes
                    .add(packet.tunnel_payload().len() as u64);
            }
            rx.decoder.repair(first, count, repair, symbol, now);
            None
        }
    }

    fn take_received(&self, now: Instant) -> Option<ZCPacket> {
        let mut state = self.state.lock();
        if !matches!(state.phase, Phase::Active | Phase::Auto) {
            self.has_pending_rx.store(false, Ordering::Release);
            return None;
        }
        let mut wake_writer = false;
        let out = loop {
            let Some(rx) = state.rx.as_mut() else {
                self.has_pending_rx.store(false, Ordering::Release);
                break None;
            };
            rx.decoder.expire(now);
            while let Some((id, peer, _)) = rx.decoder.take_recovered() {
                let Some(packet) = wire::restore_peer(peer) else {
                    continue;
                };
                if rx.delivered.insert(id) {
                    rx.loss_tracker.record_recovered(id);
                    let more = rx.decoder.has_recovered() || !rx.early.is_empty();
                    state.stats.recovered += 1;
                    if let Some(metrics) = &self.metrics {
                        metrics.recovered.inc();
                    }
                    self.has_pending_rx.store(more, Ordering::Release);
                    drop(state);
                    return Some(packet);
                }
            }
            let Some((at, packet)) = rx.early.pop_front() else {
                self.has_pending_rx.store(false, Ordering::Release);
                break None;
            };
            if at + codec::RECOVERY_LIFETIME <= now {
                continue;
            }
            let kind = wire::classify(&packet);
            // 帧到达时，写入端已有的截止时间已覆盖其等待期；但早到源包可能首次使单向反馈就绪。
            if let Some(packet) = Self::decode(&mut state, self.metrics.as_ref(), kind, packet, at)
            {
                let more = state
                    .rx
                    .as_ref()
                    .is_some_and(|rx| rx.decoder.has_recovered() || !rx.early.is_empty());
                self.has_pending_rx.store(more, Ordering::Release);
                wake_writer = state.adaptive.supports_feedback()
                    && state
                        .rx
                        .as_ref()
                        .is_some_and(|rx| rx.loss_tracker.feedback_ready(now));
                break Some(packet);
            }
        };
        drop(state);
        if wake_writer {
            self.writer_wake.notify_one();
        }
        out
    }
}
