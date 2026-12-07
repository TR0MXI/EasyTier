//! 链路质量快照、多连接评分与迟滞切流策略。

use std::sync::atomic::{AtomicU32, Ordering};

/// 丢包断连后重建连接的考察期代价惩罚（毫秒），确保在存在健康备选/中转路径时不抢占流量，
/// 同时在无其它路径时仍可正常通信。
pub(crate) const PROBATION_PENALTY_MS: u64 = 500;

/// 单条连接的无锁链路质量指标，由 `PeerConnPinger` 更新，供多连接选路与自适应 FEC 共享读取。
#[derive(Default, Debug)]
pub(crate) struct LinkQuality {
    srtt_us: AtomicU32,
    rttvar_us: AtomicU32,
    min_rtt_us: AtomicU32,
    consecutive_ping_losses: AtomicU32,
    short_loss_bps: AtomicU32,
    /// 剩余健康考察探测次数（正常连接默认为 0，仅在近期高丢包断连后重建时启用）。
    probation_remaining: AtomicU32,
}

/// 某一时刻的链路质量只读快照。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LinkQualitySnapshot {
    pub(crate) srtt_us: u32,
    pub(crate) rttvar_us: u32,
    pub(crate) min_rtt_us: u32,
    pub(crate) consecutive_ping_losses: u32,
    /// 短窗/EWMA 丢包率，万分比 `0..=10000`（`100` 表示 1%）。
    pub(crate) short_loss_bps: u32,
    /// 发送队列压力千分比 `0..=1000`。
    pub(crate) queue_pressure_permille: u16,
    /// 是否正处于高丢包重连后的健康考察期。
    pub(crate) in_probation: bool,
}

impl LinkQuality {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 按 RFC 6298 更新平滑 RTT 与抖动估计，并同步更新近期最小 RTT 基准；返回最新 `rttvar_us`。
    pub(crate) fn record_rtt_sample(&self, rtt_us: u32, baseline_min_us: u32) -> u32 {
        let rtt_us = rtt_us.max(1);
        let prev_srtt = self.srtt_us.load(Ordering::Relaxed);
        let (next_srtt, next_rttvar) = if prev_srtt == 0 {
            (rtt_us, (rtt_us / 2).max(1))
        } else {
            let prev_var = self.rttvar_us.load(Ordering::Relaxed);
            let diff = u64::from(prev_srtt.abs_diff(rtt_us));
            let next_var = ((u64::from(prev_var) * 3 + diff) / 4).min(u64::from(u32::MAX)) as u32;
            let next_srtt = ((u64::from(prev_srtt) * 7 + u64::from(rtt_us)) / 8)
                .min(u64::from(u32::MAX)) as u32;
            (next_srtt.max(1), next_var)
        };
        // 先写入辅助字段，再以 Release 发布 `srtt_us`，与 `snapshot()` 的 Acquire 形成同步，
        // 避免并发读取者在首次测量时看到 `srtt_us > 0` 而 `rttvar_us`/`min_rtt_us` 仍为 0。
        self.rttvar_us.store(next_rttvar, Ordering::Relaxed);
        if baseline_min_us > 0 {
            self.min_rtt_us.store(baseline_min_us, Ordering::Relaxed);
        }
        self.srtt_us.store(next_srtt, Ordering::Release);
        next_rttvar
    }

    pub(crate) fn record_loss_state(&self, consecutive_losses: u32, short_loss_bps: u32) {
        self.consecutive_ping_losses
            .store(consecutive_losses, Ordering::Relaxed);
        self.short_loss_bps
            .store(short_loss_bps.min(10_000), Ordering::Relaxed);
    }

    /// 将连接置入高丢包重连考察期，需连续通过 `required_probes` 次低丢包探测才解除惩罚。
    pub(crate) fn enter_probation(&self, required_probes: u32) {
        self.probation_remaining
            .store(required_probes, Ordering::Release);
    }

    /// 考察期内收到健康探测回复时递减剩余计数；若短窗丢包仍偏高则暂不毕业。
    pub(crate) fn on_probation_pong(&self, short_loss_bps: u32, clean_threshold_bps: u32) {
        if short_loss_bps >= clean_threshold_bps {
            return;
        }
        let _ = self
            .probation_remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_sub(1)
            });
    }

    /// 考察期内再次出现丢包超时时重置剩余探测次数，防止劣质链路偶发成功即抢占健康中转。
    pub(crate) fn reset_probation_if_active(&self, required_probes: u32) {
        let _ = self
            .probation_remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur > 0).then_some(required_probes)
            });
    }

    #[inline]
    pub(crate) fn in_probation(&self) -> bool {
        self.probation_remaining.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub(crate) fn snapshot(&self, queue_pressure_permille: u16) -> LinkQualitySnapshot {
        let srtt_us = self.srtt_us.load(Ordering::Acquire);
        LinkQualitySnapshot {
            srtt_us,
            rttvar_us: self.rttvar_us.load(Ordering::Relaxed),
            min_rtt_us: self.min_rtt_us.load(Ordering::Relaxed),
            consecutive_ping_losses: self.consecutive_ping_losses.load(Ordering::Relaxed),
            short_loss_bps: self.short_loss_bps.load(Ordering::Relaxed),
            queue_pressure_permille,
            in_probation: self.in_probation(),
        }
    }

    #[inline]
    pub(crate) fn srtt_us(&self) -> u32 {
        self.srtt_us.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn rttvar_us(&self) -> u32 {
        self.rttvar_us.load(Ordering::Relaxed)
    }
}

impl LinkQualitySnapshot {
    #[inline]
    pub(crate) fn is_measured(self) -> bool {
        self.srtt_us > 0
    }

    #[inline]
    pub(crate) fn is_healthy(self) -> bool {
        self.consecutive_ping_losses == 0
    }

    /// 连接健康且已通过考察期（普通新连接始终为 `true`），可安全承载直连快路径流量。
    #[inline]
    pub(crate) fn is_ready(self) -> bool {
        self.is_healthy() && !self.in_probation
    }

    /// 综合考虑 RTT、抖动、短窗丢包与队列压力的有效路径代价（微秒）。
    #[inline]
    pub(crate) fn effective_cost_us(self) -> u64 {
        let base = u64::from(self.srtt_us);
        let jitter_penalty = u64::from(self.rttvar_us).saturating_mul(2);
        // 每 1% (100 bps) 丢包折合 +3ms 代价，使 20ms/35% 丢包链路让位于 28ms 零丢包链路。
        let loss_penalty = u64::from(self.short_loss_bps).saturating_mul(30);
        // 满队列 (1000 permille) 折合 +25ms 拥塞惩罚。
        let queue_penalty = u64::from(self.queue_pressure_permille).saturating_mul(25);
        base.saturating_add(jitter_penalty)
            .saturating_add(loss_penalty)
            .saturating_add(queue_penalty)
    }

    /// 将链路质量折算为原版 `DirectConnectedPeerInfo.latency_ms` 兼容的有效毫秒代价。
    #[inline]
    pub(crate) fn effective_latency_ms(self) -> Option<i32> {
        if !self.is_measured() {
            return None;
        }
        let mut cost_ms = (self.effective_cost_us() / 1_000).max(1);
        if self.in_probation {
            cost_ms = cost_ms.saturating_add(PROBATION_PENALTY_MS);
        }
        if self.consecutive_ping_losses > 0 {
            cost_ms = cost_ms.saturating_add(u64::from(self.consecutive_ping_losses) * 500);
        }
        Some(cost_ms.min(i32::MAX as u64) as i32)
    }
}

/// 连接排序键：
/// - tier 0：健康、已通过考察期且已测得 RTT
/// - tier 1：健康、已通过考察期但未测得 RTT 的普通连接
/// - tier 2：处于重连考察期的连接，或未测得 RTT 的打洞连接
/// - tier 3：正在连续丢失 Ping 的劣化/黑洞连接（首包超时即降级）
#[inline]
pub(crate) fn conn_selection_key(
    snapshot: LinkQualitySnapshot,
    is_hole_punched: bool,
) -> (u8, u32, u64) {
    let tier = if !snapshot.is_healthy() {
        3
    } else if snapshot.in_probation {
        2
    } else if snapshot.is_measured() {
        0
    } else if is_hole_punched {
        2
    } else {
        1
    };
    (
        tier,
        snapshot.consecutive_ping_losses,
        snapshot.effective_cost_us(),
    )
}

/// 判断是否应将默认连接从 `current` 切换至 `candidate`（带迟滞防抖）。
pub(crate) fn should_switch_default(
    current: (LinkQualitySnapshot, bool),
    candidate: (LinkQualitySnapshot, bool),
) -> bool {
    let (cur, cur_punched) = current;
    let (cand, cand_punched) = candidate;

    // 当前连接出现连续 Ping 丢失而候选健康时，立即切换（~2s 故障切换）。
    if !cur.is_healthy() && cand.is_healthy() {
        return true;
    }
    if cur.is_healthy() && !cand.is_healthy() {
        return false;
    }
    if !cur.is_healthy() && !cand.is_healthy() {
        return conn_selection_key(cand, cand_punched) < conn_selection_key(cur, cur_punched);
    }
    if cur.in_probation && !cand.in_probation {
        return true;
    }
    if !cur.in_probation && cand.in_probation {
        return false;
    }
    if !cur.is_measured() && cand.is_measured() {
        return true;
    }
    if cur.is_measured() && !cand.is_measured() {
        return false;
    }
    if !cur.is_measured() && !cand.is_measured() {
        return conn_selection_key(cand, cand_punched) < conn_selection_key(cur, cur_punched);
    }

    let cur_cost = cur.effective_cost_us();
    let cand_cost = cand.effective_cost_us();
    // 迟滞门槛：新候选必须优于当前连接至少 max(15%, 5ms) 才触发切换。
    let hysteresis = (cur_cost.saturating_mul(15) / 100).max(5_000);
    cand_cost.saturating_add(hysteresis) < cur_cost
}

/// 判断活跃流是否应从已绑定的 `bound` 连接迁移至 `best` 连接。
pub(crate) fn should_migrate_flow(
    bound: LinkQualitySnapshot,
    best: LinkQualitySnapshot,
    cooldown_elapsed: bool,
) -> bool {
    if !best.is_ready() {
        return false;
    }
    // 绑定连接首包 Ping 超时即立刻切走，不等 10–14s 断连。
    if !bound.is_healthy() {
        return true;
    }
    if !cooldown_elapsed || !bound.is_measured() || !best.is_measured() {
        return false;
    }
    // 持续严重丢包（>= 10%）或有效延迟恶化超过 3 倍 + 100ms 时允许受控迁流。
    let severe_loss = bound.short_loss_bps >= 1_000
        && best.short_loss_bps.saturating_add(300) < bound.short_loss_bps;
    let severe_bloat = bound.effective_cost_us()
        > best
            .effective_cost_us()
            .saturating_mul(3)
            .saturating_add(100_000);
    severe_loss || severe_bloat
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(srtt_ms: u32, rttvar_ms: u32, loss_bps: u32, consec_loss: u32) -> LinkQualitySnapshot {
        LinkQualitySnapshot {
            srtt_us: srtt_ms * 1_000,
            rttvar_us: rttvar_ms * 1_000,
            min_rtt_us: srtt_ms * 1_000,
            consecutive_ping_losses: consec_loss,
            short_loss_bps: loss_bps,
            queue_pressure_permille: 0,
            in_probation: false,
        }
    }

    #[test]
    fn probation_penalizes_flapping_link_until_graduated() {
        let q = LinkQuality::new();
        q.record_rtt_sample(1_000, 1_000);
        // 首样本 rttvar = srtt / 2 = 500us，有效代价 = 1000 + 2 * 500 = 2000us (2ms)。
        let base_ms = q.snapshot(0).effective_latency_ms().unwrap();
        assert_eq!(base_ms, 2);
        assert!(q.snapshot(0).is_ready());

        q.enter_probation(4);
        assert!(q.in_probation());
        assert!(!q.snapshot(0).is_ready());
        assert_eq!(
            q.snapshot(0).effective_latency_ms(),
            Some(base_ms + PROBATION_PENALTY_MS as i32)
        );

        // 连续 3 次健康探测仍在考察期，遇到 1 次超时重置。
        for _ in 0..3 {
            q.on_probation_pong(0, 500);
        }
        assert!(q.in_probation());
        q.reset_probation_if_active(4);
        for _ in 0..3 {
            q.on_probation_pong(0, 500);
        }
        assert!(q.in_probation());
        q.on_probation_pong(0, 500);
        assert!(!q.in_probation());
        assert!(q.snapshot(0).is_ready());
        assert_eq!(q.snapshot(0).effective_latency_ms(), Some(base_ms));
        // 非考察期调用 on_probation_pong 必须保持为 0 且不触发无符号下溢。
        q.on_probation_pong(0, 500);
        assert!(!q.in_probation());
    }

    #[test]
    fn first_ping_loss_demotes_connection_immediately() {
        let fast_blackhole = snap(15, 1, 500, 1);
        let healthy_backup = snap(40, 2, 0, 0);
        assert!(
            conn_selection_key(healthy_backup, false) < conn_selection_key(fast_blackhole, false)
        );
        assert!(should_switch_default(
            (fast_blackhole, false),
            (healthy_backup, false)
        ));
        assert!(should_migrate_flow(fast_blackhole, healthy_backup, false));
    }

    #[test]
    fn lossless_path_beats_heavily_lossy_lower_rtt_path() {
        let lossy = snap(20, 2, 3_500, 0);
        let clean = snap(28, 2, 0, 0);
        assert!(conn_selection_key(clean, false) < conn_selection_key(lossy, false));
        assert!(should_switch_default((lossy, false), (clean, false)));
    }

    #[test]
    fn hysteresis_prevents_flapping_on_similar_healthy_links() {
        let a = snap(30, 2, 0, 0);
        let b = snap(28, 2, 0, 0);
        assert!(!should_switch_default((a, false), (b, false)));
        let much_faster = snap(15, 1, 0, 0);
        assert!(should_switch_default((a, false), (much_faster, false)));
    }

    #[test]
    fn severe_degradation_migrates_flow_only_after_cooldown() {
        let degraded = snap(50, 5, 1_500, 0);
        let clean = snap(20, 2, 0, 0);
        assert!(!should_migrate_flow(degraded, clean, false));
        assert!(should_migrate_flow(degraded, clean, true));
    }

    #[test]
    fn unhealthy_default_switches_to_less_degraded_candidate() {
        let dying = snap(20, 1, 2_000, 4);
        let single_miss = snap(25, 2, 500, 1);
        assert!(should_switch_default((dying, false), (single_miss, false)));
        assert!(!should_switch_default((single_miss, false), (dying, false)));
    }
}
