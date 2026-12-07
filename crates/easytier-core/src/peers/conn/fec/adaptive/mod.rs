//! 方案 B 自适应 UDP FEC：接收端 O(1) 单向丢包跟踪与发送端拥塞感知状态机。

mod rx_tracker;

pub(super) use rx_tracker::RxLossTracker;

use crate::{
    foundation::time::{Duration, Instant},
    peers::conn::selection::LinkQualitySnapshot,
};

use super::{Phase, wire::FeedbackFrame};

const PROBE_DURATION: Duration = Duration::from_secs(2);
const ASYMMETRIC_PROBE_COOLDOWN: Duration = Duration::from_secs(15);
const HOLD_DOWN_DURATION: Duration = Duration::from_secs(10);
const FEEDBACK_STALE_DURATION: Duration = Duration::from_secs(5);
const RATIO_DECAY_INTERVAL: Duration = Duration::from_millis(300);
const MAX_ACK_LOOKBACK: u64 = 2048;

const DEFAULT_FORCED_RATIO_BPS: u16 = 2_000; // 20%
const PROBE_RATIO_BPS: u16 = 1_000; // 10%
const MIN_ACTIVE_RATIO_BPS: u16 = 500; // 5%
const MAX_ACTIVE_RATIO_BPS: u16 = 5_000; // 50%
const CONGESTION_CAPPED_RATIO_BPS: u16 = 1_000; // 10%

const PING_TRIGGER_LOSS_BPS: u32 = 150; // 1.5%
const DIR_TRIGGER_LOSS_BPS: u16 = 80; // 0.8%
const DIR_CLEAR_LOSS_BPS: u16 = 30; // 0.3%
const CONGESTION_RTT_INFLATION_US: u32 = 40_000;
const CONGESTION_QUEUE_PERMILLE: u16 = 600;

/// 发送端当前生效的 FEC 编码策略。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct TxPolicy {
    pub(super) encode_sources: bool,
    /// 目标修复冗余率（万分比 `0..=5000`，例如 `2000` 表示 20%）。
    pub(super) repair_ratio_bps: u16,
    /// 低速/尾包到达 `BATCH_DELAY` 时是否补发至少 1 个尾包修复帧。
    pub(super) tail_repair: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdaptiveMode {
    Disabled,
    ForcedActive {
        ratio_bps: u16,
    },
    AutoStandby {
        suppress_probe_until: Option<Instant>,
    },
    AutoProbing {
        started_at: Instant,
    },
    AutoActive {
        last_loss_at: Instant,
        ratio_bps: u16,
    },
}

#[derive(Clone, Copy, Debug)]
struct DirectionalReport {
    frame: FeedbackFrame,
    received_at: Instant,
}

/// 发送端自适应 FEC 状态机：融合单向丢包反馈、Ping 丢包与拥塞信号。
pub(super) struct AdaptiveController {
    mode: AdaptiveMode,
    supports_feedback: bool,
    last_report: Option<DirectionalReport>,
    last_decay_at: Option<Instant>,
}

impl AdaptiveController {
    pub(super) fn new_waiting() -> Self {
        Self {
            mode: AdaptiveMode::Disabled,
            supports_feedback: false,
            last_report: None,
            last_decay_at: None,
        }
    }

    /// 根据本端与对端能力协商自适应状态，并返回对应的连接 FEC 阶段。
    pub(super) fn configure(
        &mut self,
        supports_v1: bool,
        supports_auto: bool,
        forced: bool,
    ) -> Phase {
        self.supports_feedback = supports_v1 && supports_auto;
        self.last_report = None;
        self.last_decay_at = None;
        if !supports_v1 {
            self.mode = AdaptiveMode::Disabled;
            Phase::Disabled
        } else if forced {
            self.mode = AdaptiveMode::ForcedActive {
                ratio_bps: DEFAULT_FORCED_RATIO_BPS,
            };
            Phase::Active
        } else if supports_auto {
            self.mode = AdaptiveMode::AutoStandby {
                suppress_probe_until: None,
            };
            Phase::Auto
        } else {
            self.mode = AdaptiveMode::Disabled;
            Phase::Disabled
        }
    }

    #[cfg(test)]
    pub(super) fn mode(&self) -> AdaptiveMode {
        self.mode
    }

    pub(super) fn supports_feedback(&self) -> bool {
        self.supports_feedback
    }

    pub(super) fn is_actively_encoding(&self) -> bool {
        matches!(
            self.mode,
            AdaptiveMode::ForcedActive { .. }
                | AdaptiveMode::AutoProbing { .. }
                | AdaptiveMode::AutoActive { .. }
        )
    }

    /// 校验并吸收对端发回的 16 字节单向丢包反馈，拒绝窗口外与乱序/重放的伪造包。
    pub(super) fn on_feedback(
        &mut self,
        frame: FeedbackFrame,
        next_source_id: u64,
        now: Instant,
    ) -> bool {
        if !self.supports_feedback || next_source_id == 0 {
            return false;
        }
        let latest_sent = next_source_id - 1;
        if frame.rx_acked_id > latest_sent
            || latest_sent.saturating_sub(frame.rx_acked_id) > MAX_ACK_LOOKBACK
        {
            return false;
        }
        // `RxLossTracker::poll_feedback` 每次回报后单调推进 `window_base = highest + 1`，
        // 拒绝 `rx_acked_id <= prev` 可防止乱序或重放的高丢包反馈覆盖最新健康状态。
        if self
            .last_report
            .is_some_and(|prev| frame.rx_acked_id <= prev.frame.rx_acked_id)
        {
            return false;
        }
        self.last_report = Some(DirectionalReport {
            frame,
            received_at: now,
        });
        true
    }

    /// 根据最新单向反馈、链路 RTT/丢包和发送队列压力，推进状态机并输出发送策略。
    pub(super) fn evaluate(&mut self, now: Instant, link: LinkQualitySnapshot) -> TxPolicy {
        let fresh_report = self.last_report.filter(|rep| {
            now.saturating_duration_since(rep.received_at) <= FEEDBACK_STALE_DURATION
        });
        let congestion = is_congestion_dominated(link);
        let ping_loss_detected =
            link.consecutive_ping_losses > 0 || link.short_loss_bps >= PING_TRIGGER_LOSS_BPS;

        match self.mode {
            AdaptiveMode::Disabled => TxPolicy::default(),
            AdaptiveMode::ForcedActive { ratio_bps } => {
                let target = if let Some(rep) = fresh_report {
                    compute_directional_ratio(rep.frame, congestion, true)
                } else if ping_loss_detected {
                    let baseline =
                        compute_ping_ratio(link, congestion, true).max(DEFAULT_FORCED_RATIO_BPS);
                    if congestion {
                        baseline.min(CONGESTION_CAPPED_RATIO_BPS)
                    } else {
                        baseline
                    }
                } else {
                    // 强制模式无单向反馈前保持基线 20%，保证首包丢包即可恢复。
                    DEFAULT_FORCED_RATIO_BPS
                };
                let mut next_ratio = self.smooth_ratio(ratio_bps, target, now);
                if congestion {
                    next_ratio = next_ratio.min(CONGESTION_CAPPED_RATIO_BPS);
                }
                self.mode = AdaptiveMode::ForcedActive {
                    ratio_bps: next_ratio,
                };
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: next_ratio,
                    tail_repair: true,
                }
            }
            AdaptiveMode::AutoStandby {
                mut suppress_probe_until,
            } => {
                if !ping_loss_detected {
                    suppress_probe_until = None;
                }
                let cooled_down = suppress_probe_until.is_none_or(|until| now >= until);
                if ping_loss_detected && cooled_down {
                    self.mode = AdaptiveMode::AutoProbing { started_at: now };
                    self.last_decay_at = None;
                    TxPolicy {
                        encode_sources: true,
                        repair_ratio_bps: probe_ratio(congestion),
                        tail_repair: !congestion,
                    }
                } else {
                    self.mode = AdaptiveMode::AutoStandby {
                        suppress_probe_until,
                    };
                    TxPolicy::default()
                }
            }
            AdaptiveMode::AutoProbing { started_at } => {
                let probe_report = fresh_report.filter(|rep| rep.received_at >= started_at);
                if let Some(rep) = probe_report {
                    if rep.frame.raw_loss_bps >= DIR_TRIGGER_LOSS_BPS
                        || rep.frame.unrecoverable_bps > 0
                    {
                        let target = compute_directional_ratio(rep.frame, congestion, false);
                        self.mode = AdaptiveMode::AutoActive {
                            last_loss_at: now,
                            ratio_bps: target,
                        };
                        self.last_decay_at = Some(now);
                        return TxPolicy {
                            encode_sources: true,
                            repair_ratio_bps: target,
                            tail_repair: !congestion,
                        };
                    }
                    // 单向确认零丢包（如非对称链路的健康方向），试探期满后退回 Plain 并进入冷却避免立即重探。
                    if now.saturating_duration_since(started_at) >= PROBE_DURATION {
                        self.mode = AdaptiveMode::AutoStandby {
                            suppress_probe_until: ping_loss_detected
                                .then_some(now + ASYMMETRIC_PROBE_COOLDOWN),
                        };
                        return TxPolicy::default();
                    }
                } else if now.saturating_duration_since(started_at) >= PROBE_DURATION
                    && !ping_loss_detected
                {
                    self.mode = AdaptiveMode::AutoStandby {
                        suppress_probe_until: None,
                    };
                    return TxPolicy::default();
                }
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: probe_ratio(congestion),
                    tail_repair: !congestion,
                }
            }
            AdaptiveMode::AutoActive {
                last_loss_at,
                ratio_bps,
            } => {
                let mut updated_last_loss = last_loss_at;
                let target = if let Some(rep) = fresh_report {
                    if rep.frame.raw_loss_bps >= DIR_CLEAR_LOSS_BPS
                        || rep.frame.unrecoverable_bps > 0
                    {
                        updated_last_loss = now;
                    }
                    compute_directional_ratio(rep.frame, congestion, false)
                } else {
                    if ping_loss_detected {
                        updated_last_loss = now;
                    }
                    compute_ping_ratio(link, congestion, false)
                };

                let quiet_for = now.saturating_duration_since(updated_last_loss);
                // 存在新鲜单向反馈时以单向确认作为权威退出依据（允许非对称链路健康方向退回 Plain）；
                // 无单向反馈时才要求双向 Ping 也无丢包。
                let can_exit = if let Some(rep) = fresh_report {
                    rep.frame.raw_loss_bps < DIR_CLEAR_LOSS_BPS
                        && rep.frame.unrecoverable_bps == 0
                        && quiet_for >= HOLD_DOWN_DURATION
                } else {
                    !ping_loss_detected && quiet_for >= HOLD_DOWN_DURATION
                };
                if can_exit {
                    self.mode = AdaptiveMode::AutoStandby {
                        suppress_probe_until: ping_loss_detected
                            .then_some(now + ASYMMETRIC_PROBE_COOLDOWN),
                    };
                    self.last_decay_at = None;
                    return TxPolicy::default();
                }

                let mut next_ratio = self.smooth_ratio(ratio_bps, target, now);
                if congestion {
                    next_ratio = next_ratio.min(CONGESTION_CAPPED_RATIO_BPS);
                }
                self.mode = AdaptiveMode::AutoActive {
                    last_loss_at: updated_last_loss,
                    ratio_bps: next_ratio,
                };
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: next_ratio,
                    tail_repair: !congestion && next_ratio >= MIN_ACTIVE_RATIO_BPS,
                }
            }
        }
    }

    fn smooth_ratio(&mut self, current: u16, target: u16, now: Instant) -> u16 {
        if current == 0 || target >= current {
            // 丢包上升时立即拉升，不做慢爬坡。
            self.last_decay_at = Some(now);
            target
        } else if self
            .last_decay_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= RATIO_DECAY_INTERVAL)
        {
            // 按时间节拍平滑回落（每 300ms 向目标收敛 25%），防止高频 evaluate 在毫秒内塌缩冗余。
            self.last_decay_at = Some(now);
            let diff = current - target;
            current - diff.div_ceil(4)
        } else {
            current
        }
    }
}

#[inline]
fn probe_ratio(congestion: bool) -> u16 {
    if congestion {
        MIN_ACTIVE_RATIO_BPS
    } else {
        PROBE_RATIO_BPS
    }
}

fn is_congestion_dominated(link: LinkQualitySnapshot) -> bool {
    let rtt_inflated = link.min_rtt_us > 0
        && link.srtt_us.saturating_sub(link.min_rtt_us) >= CONGESTION_RTT_INFLATION_US;
    rtt_inflated && link.queue_pressure_permille >= CONGESTION_QUEUE_PERMILLE
}

fn compute_directional_ratio(frame: FeedbackFrame, congestion: bool, forced: bool) -> u16 {
    let raw = u32::from(frame.raw_loss_bps);
    let residual = u32::from(frame.unrecoverable_bps);
    let burst_margin = if frame.max_burst >= 3 {
        800
    } else if frame.max_burst == 2 {
        400
    } else {
        0
    };
    let floor = if forced { MIN_ACTIVE_RATIO_BPS } else { 0 };
    if raw < u32::from(DIR_CLEAR_LOSS_BPS) && residual == 0 {
        return floor;
    }
    // 1.4x 原始丢包率 + 突发余量 + 残余不可恢复补偿。
    let desired = (raw * 14 / 10) + burst_margin + residual * 2;
    let max_cap = if congestion {
        CONGESTION_CAPPED_RATIO_BPS
    } else {
        MAX_ACTIVE_RATIO_BPS
    };
    desired.clamp(u32::from(MIN_ACTIVE_RATIO_BPS), u32::from(max_cap)) as u16
}

fn compute_ping_ratio(link: LinkQualitySnapshot, congestion: bool, forced: bool) -> u16 {
    let loss = link
        .short_loss_bps
        .max(if link.consecutive_ping_losses > 0 {
            500
        } else {
            0
        });
    let floor = if forced { MIN_ACTIVE_RATIO_BPS } else { 0 };
    if loss < PING_TRIGGER_LOSS_BPS {
        return floor;
    }
    let desired = (loss * 14 / 10) + 300;
    let max_cap = if congestion {
        CONGESTION_CAPPED_RATIO_BPS
    } else {
        MAX_ACTIVE_RATIO_BPS
    };
    desired.clamp(u32::from(MIN_ACTIVE_RATIO_BPS), u32::from(max_cap)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_link() -> LinkQualitySnapshot {
        LinkQualitySnapshot {
            srtt_us: 20_000,
            rttvar_us: 2_000,
            min_rtt_us: 18_000,
            consecutive_ping_losses: 0,
            short_loss_bps: 0,
            queue_pressure_permille: 0,
            in_probation: false,
        }
    }

    #[test]
    fn auto_mode_stays_plain_when_clean_and_activates_directionally_on_loss() {
        let mut ctrl = AdaptiveController::new_waiting();
        assert_eq!(ctrl.configure(true, true, false), Phase::Auto);
        let t0 = Instant::now();

        // 0% 丢包保持纯 Plain（零编码、零冗余）。
        let policy = ctrl.evaluate(t0, clean_link());
        assert!(!policy.encode_sources);
        assert_eq!(policy.repair_ratio_bps, 0);

        // 触发 Ping 丢包后进入 Probing。
        let mut lossy_ping = clean_link();
        lossy_ping.consecutive_ping_losses = 1;
        let policy = ctrl.evaluate(t0 + Duration::from_millis(500), lossy_ping);
        assert!(policy.encode_sources);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoProbing { .. }));

        // 收到单向 10% 丢包反馈后切入 AutoActive 并拉升冗余。
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 20,
                raw_loss_bps: 1_000,
                unrecoverable_bps: 200,
                max_burst: 2,
                window_packets: 20,
            },
            25,
            t0 + Duration::from_secs(1),
        ));
        let policy = ctrl.evaluate(t0 + Duration::from_secs(1), clean_link());
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoActive { .. }));
        assert!(policy.repair_ratio_bps >= 2_000);

        // 恢复 0% 丢包并经过 20s 保持期后平滑退回 AutoStandby（纯 Plain）。
        let t_clean = t0 + Duration::from_secs(22);
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 40,
                raw_loss_bps: 0,
                unrecoverable_bps: 0,
                max_burst: 0,
                window_packets: 20,
            },
            41,
            t_clean,
        ));
        let policy = ctrl.evaluate(t_clean, clean_link());
        assert!(!policy.encode_sources);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoStandby { .. }));
    }

    #[test]
    fn asymmetric_clean_direction_exits_probe_with_cooldown_and_exits_active() {
        let mut ctrl = AdaptiveController::new_waiting();
        assert_eq!(ctrl.configure(true, true, false), Phase::Auto);
        let t0 = Instant::now();

        let mut ping_loss = clean_link();
        ping_loss.consecutive_ping_losses = 1;
        let _ = ctrl.evaluate(t0, ping_loss);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoProbing { .. }));

        // 对端确认本方向单向 0% 丢包，2s 试探结束后回到 AutoStandby 并抑制立即重探。
        let t1 = t0 + PROBE_DURATION;
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 10,
                raw_loss_bps: 0,
                unrecoverable_bps: 0,
                max_burst: 0,
                window_packets: 10,
            },
            11,
            t1,
        ));
        let policy = ctrl.evaluate(t1, ping_loss);
        assert!(!policy.encode_sources);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoStandby { .. }));

        // 冷却期内持续存在反向 Ping 丢包也不会振荡回 AutoProbing。
        let still_standby = ctrl.evaluate(t1 + Duration::from_secs(5), ping_loss);
        assert!(!still_standby.encode_sources);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoStandby { .. }));

        // 冷却期结束后可再次试探，并验证 AutoActive 在反向 Ping 持续丢包时也能凭单向零丢包退出。
        let t2 = t1 + ASYMMETRIC_PROBE_COOLDOWN;
        assert!(ctrl.evaluate(t2, ping_loss).encode_sources);
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 20,
                raw_loss_bps: 1_000,
                unrecoverable_bps: 0,
                max_burst: 1,
                window_packets: 10,
            },
            25,
            t2 + Duration::from_millis(100),
        ));
        let _ = ctrl.evaluate(t2 + Duration::from_millis(100), ping_loss);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoActive { .. }));

        let t3 = t2 + Duration::from_millis(100) + HOLD_DOWN_DURATION;
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 40,
                raw_loss_bps: 0,
                unrecoverable_bps: 0,
                max_burst: 0,
                window_packets: 20,
            },
            45,
            t3,
        ));
        let exit_policy = ctrl.evaluate(t3, ping_loss);
        assert!(!exit_policy.encode_sources);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoStandby { .. }));
    }

    #[test]
    fn congestion_caps_redundancy_and_spoofed_or_replayed_ack_is_rejected() {
        let mut ctrl = AdaptiveController::new_waiting();
        assert_eq!(ctrl.configure(true, true, true), Phase::Active);
        let t0 = Instant::now();

        // 窗口外伪造 rx_acked_id 必须拒绝。
        assert!(!ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 5_000,
                raw_loss_bps: 5_000,
                unrecoverable_bps: 5_000,
                max_burst: 5,
                window_packets: 20,
            },
            20,
            t0,
        ));

        // 有效反馈 + 拥塞信号（RTT 膨胀 80ms 且队列 80% 满）应将冗余钳制在 <= 10%。
        assert!(ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 19,
                raw_loss_bps: 2_500,
                unrecoverable_bps: 500,
                max_burst: 3,
                window_packets: 20,
            },
            20,
            t0,
        ));
        // 相同或更旧 rx_acked_id 的重放/乱序反馈必须拒绝。
        assert!(!ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 19,
                raw_loss_bps: 0,
                unrecoverable_bps: 0,
                max_burst: 0,
                window_packets: 20,
            },
            25,
            t0 + Duration::from_millis(100),
        ));
        assert!(!ctrl.on_feedback(
            FeedbackFrame {
                rx_acked_id: 10,
                raw_loss_bps: 5_000,
                unrecoverable_bps: 5_000,
                max_burst: 5,
                window_packets: 20,
            },
            25,
            t0 + Duration::from_millis(200),
        ));

        let congested = LinkQualitySnapshot {
            srtt_us: 100_000,
            rttvar_us: 15_000,
            min_rtt_us: 20_000,
            consecutive_ping_losses: 0,
            short_loss_bps: 2_000,
            queue_pressure_permille: 800,
            in_probation: false,
        };
        let policy = ctrl.evaluate(t0, congested);
        assert!(policy.repair_ratio_bps <= CONGESTION_CAPPED_RATIO_BPS);
    }

    #[test]
    fn forced_mode_does_not_drop_below_baseline_on_ping_loss_and_decay_is_time_paced() {
        let mut ctrl = AdaptiveController::new_waiting();
        assert_eq!(ctrl.configure(true, false, true), Phase::Active);
        let t0 = Instant::now();

        let mut mild_ping_loss = clean_link();
        mild_ping_loss.short_loss_bps = 300; // 3% -> ping formula alone would be 720 bps < 2000 bps
        let policy = ctrl.evaluate(t0, mild_ping_loss);
        assert_eq!(policy.repair_ratio_bps, DEFAULT_FORCED_RATIO_BPS);

        // 高频调用 evaluate 不应在数毫秒内将冗余塌缩到目标值。
        let mut high_loss = clean_link();
        high_loss.short_loss_bps = 3_000;
        let peak = ctrl.evaluate(t0 + Duration::from_millis(10), high_loss);
        assert!(peak.repair_ratio_bps >= 4_000);

        let after_5ms = ctrl.evaluate(t0 + Duration::from_millis(15), clean_link());
        assert_eq!(after_5ms.repair_ratio_bps, peak.repair_ratio_bps);

        let after_decay = ctrl.evaluate(
            t0 + Duration::from_millis(10) + RATIO_DECAY_INTERVAL,
            clean_link(),
        );
        assert!(after_decay.repair_ratio_bps < peak.repair_ratio_bps);
        assert!(after_decay.repair_ratio_bps > DEFAULT_FORCED_RATIO_BPS);
    }
}
