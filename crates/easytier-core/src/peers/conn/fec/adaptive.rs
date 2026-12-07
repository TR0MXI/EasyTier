//! 方案 B 自适应 UDP FEC：接收端 O(1) 单向丢包跟踪与发送端拥塞感知状态机。

use crate::{
    foundation::time::{Duration, Instant},
    peers::conn::selection::LinkQualitySnapshot,
};

use super::wire::FeedbackFrame;

const BITMAP_WORDS: usize = 4;
const BITMAP_BITS: u64 = (BITMAP_WORDS * 64) as u64;
const FEEDBACK_REGULAR_INTERVAL: Duration = Duration::from_millis(300);
const FEEDBACK_URGENT_INTERVAL: Duration = Duration::from_millis(100);

const PROBE_DURATION: Duration = Duration::from_secs(2);
const HOLD_DOWN_DURATION: Duration = Duration::from_secs(20);
const FEEDBACK_STALE_DURATION: Duration = Duration::from_secs(5);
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

/// 接收端定长 O(1) 单向丢包与突发长度追踪器（零堆分配）。
#[derive(Default)]
pub(super) struct RxLossTracker {
    seen: [u64; BITMAP_WORDS],
    highest_id: Option<u64>,
    window_base: u64,
    window_received: u32,
    window_recovered: u32,
    last_feedback_at: Option<Instant>,
    dirty: bool,
    urgent: bool,
}

impl RxLossTracker {
    pub(super) fn record_source(&mut self, id: u64) {
        self.dirty = true;
        match self.highest_id {
            None => {
                self.highest_id = Some(id);
                // 发送端源包编号始终从 0 开始，首包丢失也能纳入初始窗口统计。
                self.window_base = if id < BITMAP_BITS { 0 } else { id };
                if id > 0 && id < BITMAP_BITS {
                    self.urgent = true;
                }
                self.seen = [0; BITMAP_WORDS];
                self.set_bit(id);
                self.window_received = 1;
                self.window_recovered = 0;
            }
            Some(highest) if id > highest => {
                let advance = id - highest;
                if advance > 1 {
                    self.urgent = true;
                }
                if advance >= BITMAP_BITS {
                    self.seen = [0; BITMAP_WORDS];
                    self.window_base = id;
                    self.window_received = 1;
                    self.window_recovered = 0;
                } else {
                    for clear_id in (highest + 1)..=id {
                        self.clear_bit(clear_id);
                    }
                    let min_valid = id.saturating_sub(BITMAP_BITS - 1);
                    if self.window_base < min_valid {
                        self.window_base = min_valid;
                    }
                    self.window_received = self.window_received.saturating_add(1);
                }
                self.set_bit(id);
                self.highest_id = Some(id);
            }
            Some(highest) => {
                if id + BITMAP_BITS > highest && !self.get_bit(id) {
                    self.set_bit(id);
                    if id >= self.window_base {
                        self.window_received = self.window_received.saturating_add(1);
                    }
                }
            }
        }
    }

    pub(super) fn record_recovered(&mut self, id: u64) {
        if let Some(highest) = self.highest_id
            && id >= self.window_base
            && id <= highest
        {
            self.window_recovered = self.window_recovered.saturating_add(1);
            self.dirty = true;
        }
    }

    /// 按节拍生成单向丢包反馈帧；无新源帧到达时返回 `None`（空闲零开销）。
    pub(super) fn poll_feedback(&mut self, now: Instant) -> Option<FeedbackFrame> {
        if !self.dirty {
            return None;
        }
        let highest = self.highest_id?;
        let (total, missing, max_burst) = self.scan_window(highest);
        if total == 0 {
            return None;
        }
        let unrecoverable = missing.saturating_sub(self.window_recovered);
        let urgent = max_burst >= 2 || unrecoverable > 0;
        let min_interval = if urgent {
            FEEDBACK_URGENT_INTERVAL
        } else {
            FEEDBACK_REGULAR_INTERVAL
        };
        if let Some(last) = self.last_feedback_at
            && now.saturating_duration_since(last) < min_interval
        {
            return None;
        }

        let raw_loss_bps = ((u64::from(missing) * 10_000) / u64::from(total)).min(10_000) as u16;
        let unrecoverable_bps =
            ((u64::from(unrecoverable) * 10_000) / u64::from(total)).min(10_000) as u16;

        // 推进统计基线，使下一次反馈仅反映最新窗口的实时单向丢包。
        self.window_base = highest.saturating_add(1);
        self.window_received = 0;
        self.window_recovered = 0;
        self.last_feedback_at = Some(now);
        self.dirty = false;
        self.urgent = false;

        Some(FeedbackFrame {
            rx_acked_id: highest,
            raw_loss_bps,
            unrecoverable_bps,
            max_burst,
            window_packets: total.min(u32::from(u8::MAX)) as u8,
        })
    }

    pub(super) fn feedback_ready(&self, now: Instant) -> bool {
        if !self.dirty || self.highest_id.is_none() {
            return false;
        }
        let Some(last) = self.last_feedback_at else {
            return true;
        };
        let min_interval = if self.urgent {
            FEEDBACK_URGENT_INTERVAL
        } else {
            FEEDBACK_REGULAR_INTERVAL
        };
        now.saturating_duration_since(last) >= min_interval
    }

    pub(super) fn next_feedback_deadline(&self) -> Option<Instant> {
        if !self.dirty {
            return None;
        }
        let base = self.last_feedback_at?;
        let interval = if self.urgent {
            FEEDBACK_URGENT_INTERVAL
        } else {
            FEEDBACK_REGULAR_INTERVAL
        };
        Some(base + interval)
    }

    fn scan_window(&self, highest: u64) -> (u32, u32, u8) {
        if highest < self.window_base {
            return (0, 0, 0);
        }
        let span = (highest - self.window_base + 1).min(BITMAP_BITS);
        let start = highest + 1 - span;
        let mut missing = 0u32;
        let mut cur_burst = 0u8;
        let mut max_burst = 0u8;
        for id in start..=highest {
            if self.get_bit(id) {
                cur_burst = 0;
            } else {
                missing += 1;
                cur_burst = cur_burst.saturating_add(1);
                if cur_burst > max_burst {
                    max_burst = cur_burst;
                }
            }
        }
        (span as u32, missing, max_burst)
    }

    #[inline]
    fn set_bit(&mut self, id: u64) {
        let idx = (id % BITMAP_BITS) as usize;
        self.seen[idx / 64] |= 1u64 << (idx % 64);
    }

    #[inline]
    fn clear_bit(&mut self, id: u64) {
        let idx = (id % BITMAP_BITS) as usize;
        self.seen[idx / 64] &= !(1u64 << (idx % 64));
    }

    #[inline]
    fn get_bit(&self, id: u64) -> bool {
        let idx = (id % BITMAP_BITS) as usize;
        (self.seen[idx / 64] & (1u64 << (idx % 64))) != 0
    }
}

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
    ForcedActive,
    AutoStandby,
    AutoProbing { started_at: Instant },
    AutoActive { last_loss_at: Instant },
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
    current_ratio_bps: u16,
}

impl AdaptiveController {
    pub(super) fn new_waiting() -> Self {
        Self {
            mode: AdaptiveMode::Disabled,
            supports_feedback: false,
            last_report: None,
            current_ratio_bps: 0,
        }
    }

    pub(super) fn configure(&mut self, supports_v1: bool, supports_auto: bool, forced: bool) {
        self.supports_feedback = supports_v1 && supports_auto;
        self.last_report = None;
        if !supports_v1 {
            self.mode = AdaptiveMode::Disabled;
            self.current_ratio_bps = 0;
        } else if forced {
            self.mode = AdaptiveMode::ForcedActive;
            self.current_ratio_bps = DEFAULT_FORCED_RATIO_BPS;
        } else if supports_auto {
            self.mode = AdaptiveMode::AutoStandby;
            self.current_ratio_bps = 0;
        } else {
            self.mode = AdaptiveMode::Disabled;
            self.current_ratio_bps = 0;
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
            AdaptiveMode::ForcedActive
                | AdaptiveMode::AutoProbing { .. }
                | AdaptiveMode::AutoActive { .. }
        )
    }

    /// 校验并吸收对端发回的 16 字节单向丢包反馈，拒绝窗口外的伪造包。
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
            AdaptiveMode::ForcedActive => {
                let target = if let Some(rep) = fresh_report {
                    compute_directional_ratio(rep.frame, congestion, true)
                } else if ping_loss_detected {
                    compute_ping_ratio(link, congestion, true)
                } else {
                    // 强制模式无单向反馈前保持基线 20%，保证首包丢包即可恢复。
                    DEFAULT_FORCED_RATIO_BPS
                };
                self.current_ratio_bps = smooth_ratio(self.current_ratio_bps, target);
                if congestion {
                    self.current_ratio_bps =
                        self.current_ratio_bps.min(CONGESTION_CAPPED_RATIO_BPS);
                }
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: self.current_ratio_bps,
                    tail_repair: true,
                }
            }
            AdaptiveMode::AutoStandby => {
                if ping_loss_detected {
                    self.mode = AdaptiveMode::AutoProbing { started_at: now };
                    self.current_ratio_bps = if congestion {
                        MIN_ACTIVE_RATIO_BPS
                    } else {
                        PROBE_RATIO_BPS
                    };
                    TxPolicy {
                        encode_sources: true,
                        repair_ratio_bps: self.current_ratio_bps,
                        tail_repair: !congestion,
                    }
                } else {
                    self.current_ratio_bps = 0;
                    TxPolicy::default()
                }
            }
            AdaptiveMode::AutoProbing { started_at } => {
                if let Some(rep) = fresh_report {
                    if rep.frame.raw_loss_bps >= DIR_TRIGGER_LOSS_BPS
                        || rep.frame.unrecoverable_bps > 0
                    {
                        self.mode = AdaptiveMode::AutoActive { last_loss_at: now };
                        let target = compute_directional_ratio(rep.frame, congestion, false);
                        self.current_ratio_bps = target;
                        return TxPolicy {
                            encode_sources: true,
                            repair_ratio_bps: self.current_ratio_bps,
                            tail_repair: !congestion,
                        };
                    }
                    // 单向确认零丢包（如非对称链路的健康方向），试探期满后立即退回 Plain 省流。
                    if now.saturating_duration_since(started_at) >= PROBE_DURATION {
                        self.mode = AdaptiveMode::AutoStandby;
                        self.current_ratio_bps = 0;
                        return TxPolicy::default();
                    }
                } else if now.saturating_duration_since(started_at) >= PROBE_DURATION
                    && !ping_loss_detected
                {
                    self.mode = AdaptiveMode::AutoStandby;
                    self.current_ratio_bps = 0;
                    return TxPolicy::default();
                }
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: if congestion {
                        MIN_ACTIVE_RATIO_BPS
                    } else {
                        PROBE_RATIO_BPS
                    },
                    tail_repair: !congestion,
                }
            }
            AdaptiveMode::AutoActive { last_loss_at } => {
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
                let dir_clean = fresh_report.is_none_or(|rep| {
                    rep.frame.raw_loss_bps < DIR_CLEAR_LOSS_BPS && rep.frame.unrecoverable_bps == 0
                });
                if dir_clean && !ping_loss_detected && quiet_for >= HOLD_DOWN_DURATION {
                    self.mode = AdaptiveMode::AutoStandby;
                    self.current_ratio_bps = 0;
                    return TxPolicy::default();
                }

                self.mode = AdaptiveMode::AutoActive {
                    last_loss_at: updated_last_loss,
                };
                self.current_ratio_bps = smooth_ratio(self.current_ratio_bps, target);
                if congestion {
                    self.current_ratio_bps =
                        self.current_ratio_bps.min(CONGESTION_CAPPED_RATIO_BPS);
                }
                TxPolicy {
                    encode_sources: true,
                    repair_ratio_bps: self.current_ratio_bps,
                    tail_repair: !congestion && self.current_ratio_bps >= MIN_ACTIVE_RATIO_BPS,
                }
            }
        }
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
    (desired as u16).clamp(MIN_ACTIVE_RATIO_BPS, max_cap)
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
    (desired as u16).clamp(MIN_ACTIVE_RATIO_BPS, max_cap)
}

fn smooth_ratio(current: u16, target: u16) -> u16 {
    if current == 0 || target >= current {
        // 丢包上升时立即拉升，不做慢爬坡。
        target
    } else {
        // 链路转好时平滑回落（每次向目标收敛 25%），避免临界点剧烈震荡。
        let diff = current - target;
        current - diff.div_ceil(4)
    }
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
        }
    }

    #[test]
    fn rx_loss_tracker_measures_gaps_bursts_and_recovery() {
        let mut tracker = RxLossTracker::default();
        let t0 = Instant::now();
        // 发送 0..10，丢掉 3、4、5（3 连丢突发）并恢复其中 1 个。
        for id in [0, 1, 2, 6, 7, 8, 9] {
            tracker.record_source(id);
        }
        tracker.record_recovered(3);

        let fb = tracker.poll_feedback(t0).expect("first feedback emitted");
        assert_eq!(fb.rx_acked_id, 9);
        assert_eq!(fb.window_packets, 10);
        assert_eq!(fb.raw_loss_bps, 3_000);
        assert_eq!(fb.unrecoverable_bps, 2_000);
        assert_eq!(fb.max_burst, 3);
        // 空闲无新包时不再重复生成反馈。
        assert!(tracker.poll_feedback(t0 + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn auto_mode_stays_plain_when_clean_and_activates_directionally_on_loss() {
        let mut ctrl = AdaptiveController::new_waiting();
        ctrl.configure(true, true, false);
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
        assert_eq!(ctrl.mode(), AdaptiveMode::AutoStandby);
    }

    #[test]
    fn asymmetric_clean_direction_exits_probe_back_to_plain() {
        let mut ctrl = AdaptiveController::new_waiting();
        ctrl.configure(true, true, false);
        let t0 = Instant::now();

        let mut ping_loss = clean_link();
        ping_loss.consecutive_ping_losses = 1;
        let _ = ctrl.evaluate(t0, ping_loss);
        assert!(matches!(ctrl.mode(), AdaptiveMode::AutoProbing { .. }));

        // 对端确认本方向单向 0% 丢包，2s 试探结束后立即回到 AutoStandby。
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
        assert_eq!(ctrl.mode(), AdaptiveMode::AutoStandby);
    }

    #[test]
    fn congestion_caps_redundancy_and_spoofed_ack_is_rejected() {
        let mut ctrl = AdaptiveController::new_waiting();
        ctrl.configure(true, true, true);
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
        let congested = LinkQualitySnapshot {
            srtt_us: 100_000,
            rttvar_us: 15_000,
            min_rtt_us: 20_000,
            consecutive_ping_losses: 0,
            short_loss_bps: 2_000,
            queue_pressure_permille: 800,
        };
        let policy = ctrl.evaluate(t0, congested);
        assert!(policy.repair_ratio_bps <= CONGESTION_CAPPED_RATIO_BPS);
    }
}
