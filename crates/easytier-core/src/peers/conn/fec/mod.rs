//! 在单条 UDP 连接上恢复丢包。原始包直接交付，修复帧覆盖大小有界的滑动窗口。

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
    sync::atomic::{AtomicU8, Ordering},
};

use atomic_shim::AtomicU64;
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::{
    foundation::time::Instant,
    packet::{PacketType, UDP_TUNNEL_HEADER_SIZE, ZCPacket},
    peers::fec_metrics::PeerConnFecMetrics,
    proto::{common::Flags, core_peer::peer::PeerConnFecStats},
    socket::udp::MAX_UDP_SESSION_DATAGRAM_SIZE,
};

pub(crate) use io::PeerConnFecIo;

pub(crate) const FEATURE: &str = "udp-fec-v1";
const ENABLED_FEATURE: &str = "udp-fec-enabled";
const KCP_FEATURE: &str = "udp-fec-kcp";
const QUIC_FEATURE: &str = "udp-fec-quic";
// 被动端和转发流量不受本地 TUN MTU 限制，按 UDP 会话可接收的数据报上限校验；此值不保证底层路径的 MTU。
const MAX_SYMBOL_SIZE: usize =
    MAX_UDP_SESSION_DATAGRAM_SIZE - UDP_TUNNEL_HEADER_SIZE - wire::REPAIR_HEADER_SIZE;
const DELIVERY_WINDOW: usize = 1024;
const EARLY_PACKET_LIMIT: usize = 32;

const PHASE_MASK: u8 = 0b11;
const FLAG_ENCODE_KCP: u8 = 0b100;
const FLAG_ENCODE_QUIC: u8 = 0b1000;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    Waiting = 0,
    Active = 1,
    Disabled = 2,
    Closed = 3,
}

impl Phase {
    #[inline]
    fn from_flags(flags: u8) -> Self {
        match flags & PHASE_MASK {
            0 => Self::Waiting,
            1 => Self::Active,
            2 => Self::Disabled,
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
}

impl Rx {
    fn new() -> Self {
        Self {
            decoder: codec::Decoder::new(MAX_SYMBOL_SIZE),
            delivered: DeliveryWindow::new(),
            early: VecDeque::new(),
        }
    }
}

struct State {
    phase: Phase,
    rx: Option<Rx>,
    encode_kcp: bool,
    encode_quic: bool,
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
            .min()
    }
}

pub(crate) struct PeerConnFec {
    state: Mutex<State>,
    phase_flags: AtomicU8,
    tx_stats: AtomicTxStats,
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

    pub(crate) fn new(flags: &Flags, metrics: Option<PeerConnFecMetrics>) -> Self {
        let mut local_features = vec![FEATURE.to_owned()];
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
                // 所有 UDP 连接都可协商 FEC；未启用时无需分配解码器和交付窗口。
                rx: None,
                encode_kcp: flags.enable_udp_fec_kcp,
                encode_quic: flags.enable_udp_fec_quic,
                stats: PeerConnFecStats::default(),
            }),
            phase_flags: AtomicU8::new(initial_flags),
            tx_stats: AtomicTxStats::default(),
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
        // 任一端都可请求双向保护，只有双方都支持 FEC 才能发送封装帧。
        let supports = features.iter().any(|feature| feature == FEATURE);
        let requested = self
            .local_features
            .iter()
            .chain(features)
            .any(|feature| feature == ENABLED_FEATURE);
        if supports && requested {
            state.phase = Phase::Active;
            state.rx.get_or_insert_with(Rx::new);
            state.encode_kcp |= features.iter().any(|feature| feature == KCP_FEATURE);
            state.encode_quic |= features.iter().any(|feature| feature == QUIC_FEATURE);
            state.stats.active = true;
        } else {
            state.phase = Phase::Disabled;
            state.rx = None;
        }
        let bits = Self::encode_phase_flags(state.phase, state.encode_kcp, state.encode_quic);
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
    fn record_tx_source(&self, bytes: u64) {
        self.tx_stats.tx_sources.fetch_add(1, Ordering::Relaxed);
        self.tx_stats
            .tx_source_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        if let Some(metrics) = &self.metrics {
            metrics.tx_sources.inc();
            metrics.tx_source_bytes.add(bytes);
        }
    }

    #[inline]
    fn record_tx_repair(&self, bytes: u64) {
        self.tx_stats.tx_repairs.fetch_add(1, Ordering::Relaxed);
        self.tx_stats
            .tx_repair_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        if let Some(metrics) = &self.metrics {
            metrics.tx_repairs.inc();
            metrics.tx_repair_bytes.add(bytes);
        }
    }

    #[inline]
    fn phase(&self) -> Phase {
        Phase::from_flags(self.phase_flags.load(Ordering::Acquire))
    }

    #[inline]
    fn active(&self) -> bool {
        self.phase() == Phase::Active
    }

    #[inline]
    fn is_disabled(&self) -> bool {
        self.phase() == Phase::Disabled
    }

    #[inline]
    fn should_encode(&self, packet: &ZCPacket) -> bool {
        let bits = self.phase_flags.load(Ordering::Acquire);
        if Phase::from_flags(bits) != Phase::Active {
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
        }
    }

    fn receive(&self, packet: ZCPacket, now: Instant) -> Option<ZCPacket> {
        let mut state = self.state.lock();
        if wire::classify(&packet) == wire::FrameKind::Invalid {
            state.stats.invalid_packets += 1;
            return None;
        }
        let previous = state.rx_deadline();
        let result = match state.phase {
            Phase::Active => Self::decode(&mut state, self.metrics.as_ref(), packet, now),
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
        let wake_writer = state
            .rx_deadline()
            .is_some_and(|next| previous.is_none_or(|old| next < old));
        drop(state);
        if wake_writer {
            self.writer_wake.notify_one();
        }
        result
    }

    fn decode(
        state: &mut State,
        metrics: Option<&PeerConnFecMetrics>,
        packet: ZCPacket,
        now: Instant,
    ) -> Option<ZCPacket> {
        let rx = state.rx.as_mut()?;
        rx.decoder.expire(now);
        if wire::classify(&packet) == wire::FrameKind::Source {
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
        if state.phase != Phase::Active {
            return None;
        }
        loop {
            let rx = state.rx.as_mut()?;
            rx.decoder.expire(now);
            while let Some((id, peer, _)) = rx.decoder.take_recovered() {
                let Some(packet) = wire::restore_peer(peer) else {
                    continue;
                };
                if rx.delivered.insert(id) {
                    state.stats.recovered += 1;
                    if let Some(metrics) = &self.metrics {
                        metrics.recovered.inc();
                    }
                    return Some(packet);
                }
            }
            let (at, packet) = rx.early.pop_front()?;
            if at + codec::RECOVERY_LIFETIME <= now {
                continue;
            }
            // 帧到达时，写入端已有的截止时间已覆盖其等待期。
            if let Some(packet) = Self::decode(&mut state, self.metrics.as_ref(), packet, at) {
                return Some(packet);
            }
        }
    }
}
