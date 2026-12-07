use std::collections::VecDeque;

use crate::{
    foundation::time::{Duration, Instant},
    packet::ZCPacket,
};

use super::{adaptive::TxPolicy, codec, wire};

const BATCH_SIZE: usize = 10;
const BATCH_DELAY: Duration = Duration::from_millis(20);
const SOURCE_LIFETIME: Duration = Duration::from_millis(250);
const RATIO_BPS_SCALE: u32 = 10_000;
const MAX_REPAIRS_PER_TAKE: usize = 5;

struct Source {
    id: u64,
    symbol: Vec<u8>,
    accepted_at: Instant,
}

pub(super) struct Tx {
    max_symbol_len: usize,
    sources: VecDeque<Source>,
    next_source: u64,
    next_repair: u32,
    exhausted: bool,
    batch_sources: usize,
    repair_credit_bps: u32,
    batch_started: Option<Instant>,
}

impl Tx {
    pub(super) fn new(max_symbol_len: usize) -> Self {
        Self {
            max_symbol_len: max_symbol_len.min(u16::MAX as usize + 2),
            sources: VecDeque::with_capacity(codec::WINDOW),
            next_source: 0,
            next_repair: 0,
            exhausted: false,
            batch_sources: 0,
            repair_credit_bps: 0,
            batch_started: None,
        }
    }

    /// 准备源帧时保留编号和修复额度，底层发送端接受该帧后再提交。
    pub(super) fn prepare(&self, packet: &ZCPacket) -> Option<(u64, ZCPacket)> {
        packet.peer_manager_header()?;
        let peer = packet.tunnel_payload();
        if self.exhausted
            || self.next_source == u64::MAX
            || peer.len() + 2 > self.max_symbol_len
            || !wire::eligible_peer(peer)
        {
            return None;
        }
        Some((
            self.next_source,
            wire::wrap_source(self.next_source, packet),
        ))
    }

    pub(super) fn accepted(&mut self, id: u64, peer: &[u8], now: Instant, repair_ratio_bps: u16) {
        debug_assert_eq!(id, self.next_source);
        debug_assert!(self.batch_sources < BATCH_SIZE);
        self.expire(now);
        let mut symbol = if self.sources.len() == codec::WINDOW {
            let mut reused = self.sources.pop_front().expect("window is full").symbol;
            reused.clear();
            reused.reserve(peer.len() + 2);
            reused
        } else {
            Vec::with_capacity(peer.len() + 2)
        };
        symbol.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        symbol.extend_from_slice(peer);
        self.sources.push_back(Source {
            id,
            symbol,
            accepted_at: now,
        });
        self.next_source = id + 1;
        self.batch_sources += 1;
        self.repair_credit_bps = self
            .repair_credit_bps
            .saturating_add(u32::from(repair_ratio_bps));
        self.batch_started.get_or_insert(now);
    }

    #[inline]
    pub(super) fn next_source_id(&self) -> u64 {
        self.next_source
    }

    pub(super) fn repairs_due(&self, now: Instant, policy: TxPolicy) -> bool {
        if self.batch_sources == 0 {
            return false;
        }
        let batch_full = self.batch_sources >= BATCH_SIZE;
        let timed_out = self
            .batch_started
            .is_some_and(|start| start + BATCH_DELAY <= now);
        if batch_full || timed_out {
            return true;
        }
        policy.repair_ratio_bps > 0 && self.repair_credit_bps >= RATIO_BPS_SCALE
    }

    pub(super) fn take_repairs(&mut self, now: Instant, policy: TxPolicy) -> Vec<ZCPacket> {
        self.expire(now);
        if !self.repairs_due(now, policy) {
            return Vec::new();
        }
        let batch_full = self.batch_sources >= BATCH_SIZE;
        let timed_out = self
            .batch_started
            .is_some_and(|start| start + BATCH_DELAY <= now);
        let count = if policy.repair_ratio_bps == 0 {
            self.repair_credit_bps = 0;
            0
        } else {
            let mut due = (self.repair_credit_bps / RATIO_BPS_SCALE) as usize;
            self.repair_credit_bps %= RATIO_BPS_SCALE;
            if timed_out && policy.tail_repair && self.repair_credit_bps > 0 {
                due += 1;
                self.repair_credit_bps = 0;
            }
            due.min(self.batch_sources.min(MAX_REPAIRS_PER_TAKE))
        };
        if batch_full || timed_out {
            self.batch_sources = 0;
            self.batch_started = None;
        }
        if count == 0 {
            return Vec::new();
        }
        let Some(first) = self.sources.front().map(|source| source.id) else {
            return Vec::new();
        };
        let Some(next_repair) = self.next_repair.checked_add(count as u32) else {
            self.exhausted = true;
            self.sources.clear();
            self.batch_sources = 0;
            self.repair_credit_bps = 0;
            self.batch_started = None;
            return Vec::new();
        };
        let max_symbol_len = self
            .sources
            .iter()
            .map(|source| source.symbol.len())
            .max()
            .unwrap_or(0);
        let mut repairs = Vec::with_capacity(count);
        for repair in self.next_repair..next_repair {
            repairs.push(wire::wrap_repair_with(
                first,
                self.sources.len(),
                repair,
                max_symbol_len,
                |out| {
                    codec::encode_repair_into(
                        repair,
                        self.sources.iter().map(|source| source.symbol.as_slice()),
                        out,
                    );
                },
            ));
        }
        self.next_repair = next_repair;
        repairs
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.batch_started
            .map(|start| start + BATCH_DELAY)
            .into_iter()
            .chain(
                self.sources
                    .front()
                    .map(|source| source.accepted_at + SOURCE_LIFETIME),
            )
            .min()
    }

    pub(super) fn expiry_deadline(&self) -> Option<Instant> {
        self.sources
            .front()
            .map(|source| source.accepted_at + SOURCE_LIFETIME)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while self
            .sources
            .front()
            .is_some_and(|source| source.accepted_at + SOURCE_LIFETIME <= now)
        {
            self.sources.pop_front();
        }
    }

    #[cfg(test)]
    pub(super) fn cached_bytes(&self) -> usize {
        self.sources
            .iter()
            .map(|source| source.symbol.capacity())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PacketType;

    fn source(value: u8) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&[value; 32]);
        packet.fill_peer_manager_hdr(11, 22, PacketType::Data as u8);
        packet
    }

    fn accept(tx: &mut Tx, value: u8, now: Instant) {
        let packet = source(value);
        let (id, _) = tx.prepare(&packet).unwrap();
        tx.accepted(id, packet.tunnel_payload(), now, 2_000);
    }

    fn policy_20() -> TxPolicy {
        TxPolicy {
            encode_sources: true,
            repair_ratio_bps: 2_000,
            tail_repair: true,
        }
    }

    #[test]
    fn source_is_immediate_and_batch_deadline_does_not_slide() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        let packet = source(1);
        let (id, frame) = tx.prepare(&packet).unwrap();
        assert_eq!(
            wire::parse_source(&frame, 1400).unwrap(),
            (id, packet.tunnel_payload())
        );
        assert_eq!(tx.deadline(), None);
        assert_eq!(tx.prepare(&packet).unwrap().0, id);
        tx.accepted(id, packet.tunnel_payload(), now, policy.repair_ratio_bps);
        accept(&mut tx, 2, now + Duration::from_millis(19));
        assert_eq!(tx.deadline(), Some(now + BATCH_DELAY));
        assert!(
            tx.take_repairs(now + Duration::from_millis(19), policy)
                .is_empty()
        );
        assert_eq!(tx.take_repairs(now + BATCH_DELAY, policy).len(), 1);
        assert!(tx.take_repairs(now + BATCH_DELAY, policy).is_empty());
        assert!(
            tx.take_repairs(now + Duration::from_millis(99), policy)
                .is_empty()
        );
    }

    #[test]
    fn new_sources_determine_repair_count_while_windows_overlap() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        for batch in 0..3 {
            for index in 0..BATCH_SIZE {
                accept(&mut tx, (batch * BATCH_SIZE + index) as u8, now);
            }
            let repairs = tx.take_repairs(now, policy);
            assert_eq!(repairs.len(), 2);
            for repair in repairs {
                let (first, count, _, _) = wire::parse_repair(&repair, 1400).unwrap();
                assert_eq!(count, ((batch + 1) * BATCH_SIZE).min(codec::WINDOW));
                assert_eq!(
                    first,
                    ((batch + 1) * BATCH_SIZE).saturating_sub(codec::WINDOW) as u64
                );
            }
        }
        accept(&mut tx, 31, now);
        let repairs = tx.take_repairs(now + BATCH_DELAY, policy);
        assert_eq!(repairs.len(), 1);
        assert_eq!(
            wire::parse_repair(&repairs[0], 1400).unwrap().1,
            codec::WINDOW
        );
    }

    #[test]
    fn expiry_limits_history_and_does_not_create_idle_repairs() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        accept(&mut tx, 1, now);
        assert_eq!(tx.take_repairs(now + BATCH_DELAY, policy).len(), 1);
        tx.expire(now + SOURCE_LIFETIME);
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.take_repairs(now + SOURCE_LIFETIME, policy).is_empty());
        accept(&mut tx, 2, now + SOURCE_LIFETIME);
        let repair = tx.take_repairs(now + SOURCE_LIFETIME + BATCH_DELAY, policy);
        assert_eq!(wire::parse_repair(&repair[0], 1400).unwrap().0, 1);
        assert_eq!(wire::parse_repair(&repair[0], 1400).unwrap().1, 1);
    }

    #[test]
    fn repair_recovers_before_the_batch_is_full_at_the_same_total_cost() {
        let mut tx = Tx::new(1400);
        let mut rx = codec::Decoder::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        let mut sent = 0;
        for id in 0..BATCH_SIZE {
            let at = now + Duration::from_millis(id as u64);
            let packet = source(id as u8);
            tx.accepted(
                id as u64,
                packet.tunnel_payload(),
                at,
                policy.repair_ratio_bps,
            );
            if id != 0 {
                rx.source(id as u64, packet.tunnel_payload(), at);
            }
            let repairs = tx.take_repairs(at, policy);
            assert_eq!(repairs.len(), usize::from(id == 4 || id == 9));
            sent += repairs.len();
            for repair in repairs {
                let (first, count, sequence, symbol) = wire::parse_repair(&repair, 1400).unwrap();
                rx.repair(first, count, sequence, symbol, at);
            }
            if id == 4 {
                let (recovered, peer, _) = rx.take_recovered().unwrap();
                assert_eq!(recovered, 0);
                assert_eq!(peer, source(0).tunnel_payload());
            } else {
                assert!(rx.take_recovered().is_none());
            }
        }
        assert_eq!(sent, 2);
        assert!(tx.take_repairs(now + BATCH_DELAY, policy).is_empty());
    }

    #[test]
    fn timeout_only_completes_the_unsent_tail_allowance() {
        let policy = policy_20();
        for sources in 1..BATCH_SIZE {
            let mut tx = Tx::new(1400);
            let now = Instant::now();
            let mut sent = 0;
            for id in 0..sources {
                let at = now + Duration::from_millis(id as u64);
                accept(&mut tx, id as u8, at);
                sent += tx.take_repairs(at, policy).len();
            }
            assert_eq!(sent, sources / 5);
            sent += tx.take_repairs(now + BATCH_DELAY, policy).len();
            assert_eq!(sent, sources.div_ceil(5));
            assert_eq!(tx.batch_sources, 0);
            assert!(tx.take_repairs(now + BATCH_DELAY * 2, policy).is_empty());
        }
    }

    #[test]
    fn early_repair_id_exhaustion_clears_the_pending_batch() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        tx.next_repair = u32::MAX;
        for id in 0..5 {
            accept(&mut tx, id, now);
        }
        assert!(tx.take_repairs(now, policy).is_empty());
        assert!(tx.exhausted);
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.prepare(&source(6)).is_none());
    }

    #[test]
    fn delayed_writer_drops_expired_work_and_never_wraps_source_ids() {
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let policy = policy_20();
        accept(&mut tx, 1, now);
        assert!(tx.take_repairs(now + SOURCE_LIFETIME, policy).is_empty());
        assert_eq!(tx.deadline(), None);
        tx.next_source = u64::MAX - 1;
        accept(&mut tx, 2, now + SOURCE_LIFETIME);
        assert!(tx.prepare(&source(3)).is_none());
        assert_eq!(
            tx.take_repairs(now + SOURCE_LIFETIME + BATCH_DELAY, policy)
                .len(),
            1
        );
    }

    #[test]
    fn partial_batch_rounding_and_exhausted_repair_ids_are_bounded() {
        let now = Instant::now();
        let policy = policy_20();
        let mut tx = Tx::new(1400);
        for value in 0..6 {
            accept(&mut tx, value, now);
        }
        assert_eq!(tx.take_repairs(now + BATCH_DELAY, policy).len(), 2);
        assert!(tx.take_repairs(now + BATCH_DELAY, policy).is_empty());

        tx.next_repair = u32::MAX;
        accept(&mut tx, 7, now + BATCH_DELAY);
        assert!(
            tx.take_repairs(now + BATCH_DELAY + BATCH_DELAY, policy)
                .is_empty()
        );
        assert_eq!(tx.cached_bytes(), 0);
        assert_eq!(tx.deadline(), None);
        assert!(tx.prepare(&source(8)).is_none());
    }

    #[test]
    fn oversized_and_control_packets_do_not_consume_source_ids() {
        let packet = source(1);
        let tx = Tx::new(packet.tunnel_payload().len() + 1);
        assert!(tx.prepare(&packet).is_none());
        let tx = Tx::new(1400);
        let mut control = packet;
        control.mut_peer_manager_header().unwrap().packet_type = PacketType::Ping as u8;
        assert!(tx.prepare(&control).is_none());
        assert_eq!(tx.prepare(&source(2)).unwrap().0, 0);
    }

    #[test]
    fn fractional_credit_delivers_exact_5_and_15_percent_ratios_without_zero_repair_cliff() {
        // 5%（500 bps）且关闭 tail_repair（拥塞限幅场景）必须在连续 20 个源包内准确产出 1 个修复帧。
        let policy_5 = TxPolicy {
            encode_sources: true,
            repair_ratio_bps: 500,
            tail_repair: false,
        };
        let mut tx = Tx::new(1400);
        let now = Instant::now();
        let mut emitted = 0;
        for id in 0..20 {
            let pkt = source(id);
            let (seq, _) = tx.prepare(&pkt).unwrap();
            tx.accepted(seq, pkt.tunnel_payload(), now, policy_5.repair_ratio_bps);
            emitted += tx.take_repairs(now, policy_5).len();
        }
        assert_eq!(emitted, 1);

        // 15%（1500 bps）在连续 20 个源包内准确产出 3 个修复帧。
        let policy_15 = TxPolicy {
            encode_sources: true,
            repair_ratio_bps: 1_500,
            tail_repair: true,
        };
        let mut tx15 = Tx::new(1400);
        let mut emitted15 = 0;
        for id in 0..20 {
            let pkt = source(id);
            let (seq, _) = tx15.prepare(&pkt).unwrap();
            tx15.accepted(seq, pkt.tunnel_payload(), now, policy_15.repair_ratio_bps);
            emitted15 += tx15.take_repairs(now, policy_15).len();
        }
        assert_eq!(emitted15, 3);
    }
}
