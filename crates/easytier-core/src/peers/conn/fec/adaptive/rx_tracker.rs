use crate::foundation::time::{Duration, Instant};

use super::super::wire::FeedbackFrame;

const BITMAP_WORDS: usize = 4;
const BITMAP_BITS: u64 = (BITMAP_WORDS * 64) as u64;
const FEEDBACK_REGULAR_INTERVAL: Duration = Duration::from_millis(300);
const FEEDBACK_URGENT_INTERVAL: Duration = Duration::from_millis(100);

/// 接收端定长 O(1) 单向丢包与突发长度追踪器（零堆分配）。
#[derive(Default)]
pub(in super::super) struct RxLossTracker {
    seen: [u64; BITMAP_WORDS],
    recovered: [u64; BITMAP_WORDS],
    highest_id: Option<u64>,
    window_base: u64,
    last_feedback_at: Option<Instant>,
    dirty: bool,
}

impl RxLossTracker {
    pub(in super::super) fn record_source(&mut self, id: u64) {
        match self.highest_id {
            None => {
                self.highest_id = Some(id);
                // 发送端源包编号始终从 0 开始，首包丢失也能纳入初始窗口统计。
                self.window_base = id.saturating_sub(BITMAP_BITS - 1);
                self.seen = [0; BITMAP_WORDS];
                self.recovered = [0; BITMAP_WORDS];
                Self::set_bit(&mut self.seen, id);
                self.dirty = true;
            }
            Some(highest) if id > highest => {
                let advance = id - highest;
                if advance >= BITMAP_BITS {
                    self.seen = [0; BITMAP_WORDS];
                    self.recovered = [0; BITMAP_WORDS];
                    // 跨过整窗（>=256 连丢）时保留完整 256 槽窗口，使大面积断流如实汇报丢包而非 0%。
                    self.window_base = id.saturating_sub(BITMAP_BITS - 1);
                } else {
                    for clear_id in (highest + 1)..=id {
                        Self::clear_bit(&mut self.seen, clear_id);
                        Self::clear_bit(&mut self.recovered, clear_id);
                    }
                    let min_valid = id.saturating_sub(BITMAP_BITS - 1);
                    if self.window_base < min_valid {
                        self.window_base = min_valid;
                    }
                }
                Self::set_bit(&mut self.seen, id);
                self.highest_id = Some(id);
                self.dirty = true;
            }
            Some(highest) => {
                let min_valid = highest.saturating_sub(BITMAP_BITS - 1);
                if id >= min_valid && !Self::get_bit(&self.seen, id) {
                    Self::set_bit(&mut self.seen, id);
                    // 仅当乱序补齐落在当前未汇报窗口内时标记 dirty；重复包或已过基线的旧包不触发反馈调度。
                    if id >= self.window_base {
                        self.dirty = true;
                    }
                }
            }
        }
    }

    pub(in super::super) fn record_recovered(&mut self, id: u64) {
        if let Some(highest) = self.highest_id
            && id >= self.window_base
            && id <= highest
            && id >= highest.saturating_sub(BITMAP_BITS - 1)
        {
            Self::set_bit(&mut self.recovered, id);
            self.dirty = true;
        }
    }

    /// 按节拍生成单向丢包反馈帧；无新源帧到达时返回 `None`（空闲零开销）。
    pub(in super::super) fn poll_feedback(&mut self, now: Instant) -> Option<FeedbackFrame> {
        if !self.dirty {
            return None;
        }
        let highest = self.highest_id?;
        let (total, missing, unrecoverable, max_burst) = self.scan_window(highest);
        if total == 0 {
            self.dirty = false;
            return None;
        }
        let min_interval = Self::interval_for(unrecoverable, max_burst);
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
        self.last_feedback_at = Some(now);
        self.dirty = false;

        Some(FeedbackFrame {
            rx_acked_id: highest,
            raw_loss_bps,
            unrecoverable_bps,
            max_burst,
            window_packets: total.min(u32::from(u8::MAX)) as u8,
        })
    }

    pub(in super::super) fn feedback_ready(&self, now: Instant) -> bool {
        let Some(min_interval) = self.pending_interval() else {
            return false;
        };
        match self.last_feedback_at {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= min_interval,
        }
    }

    pub(in super::super) fn next_feedback_deadline(&self) -> Option<Instant> {
        let min_interval = self.pending_interval()?;
        let base = self.last_feedback_at?;
        Some(base + min_interval)
    }

    fn pending_interval(&self) -> Option<Duration> {
        if !self.dirty {
            return None;
        }
        let highest = self.highest_id?;
        let (total, _missing, unrecoverable, max_burst) = self.scan_window(highest);
        if total == 0 {
            return None;
        }
        Some(Self::interval_for(unrecoverable, max_burst))
    }

    #[inline]
    fn interval_for(unrecoverable: u32, max_burst: u8) -> Duration {
        if max_burst >= 2 || unrecoverable > 0 {
            FEEDBACK_URGENT_INTERVAL
        } else {
            FEEDBACK_REGULAR_INTERVAL
        }
    }

    fn scan_window(&self, highest: u64) -> (u32, u32, u32, u8) {
        if highest < self.window_base {
            return (0, 0, 0, 0);
        }
        let span = highest
            .saturating_sub(self.window_base)
            .saturating_add(1)
            .min(BITMAP_BITS);
        let start = highest.saturating_sub(span - 1);
        let mut missing = 0u32;
        let mut unrecoverable = 0u32;
        let mut cur_burst = 0u8;
        let mut max_burst = 0u8;
        for id in start..=highest {
            if Self::get_bit(&self.seen, id) {
                cur_burst = 0;
            } else {
                missing += 1;
                if !Self::get_bit(&self.recovered, id) {
                    unrecoverable += 1;
                }
                cur_burst = cur_burst.saturating_add(1);
                if cur_burst > max_burst {
                    max_burst = cur_burst;
                }
            }
        }
        (span as u32, missing, unrecoverable, max_burst)
    }

    #[inline]
    fn set_bit(bits: &mut [u64; BITMAP_WORDS], id: u64) {
        let idx = (id % BITMAP_BITS) as usize;
        bits[idx / 64] |= 1u64 << (idx % 64);
    }

    #[inline]
    fn clear_bit(bits: &mut [u64; BITMAP_WORDS], id: u64) {
        let idx = (id % BITMAP_BITS) as usize;
        bits[idx / 64] &= !(1u64 << (idx % 64));
    }

    #[inline]
    fn get_bit(bits: &[u64; BITMAP_WORDS], id: u64) -> bool {
        let idx = (id % BITMAP_BITS) as usize;
        (bits[idx / 64] & (1u64 << (idx % 64))) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn duplicate_and_late_packets_after_feedback_do_not_trigger_deadline_spin() {
        let mut tracker = RxLossTracker::default();
        let t0 = Instant::now();
        tracker.record_source(0);
        tracker.record_source(1);
        assert!(tracker.poll_feedback(t0).is_some());
        assert_eq!(tracker.next_feedback_deadline(), None);

        // 重复包和落后于 window_base 的迟到包不得产生过期的反馈截止时间。
        tracker.record_source(1);
        tracker.record_source(0);
        assert_eq!(tracker.next_feedback_deadline(), None);
        assert!(!tracker.feedback_ready(t0 + Duration::from_secs(1)));
        assert!(tracker.poll_feedback(t0 + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn filled_single_gap_keeps_deadline_consistent_with_poll_feedback() {
        let mut tracker = RxLossTracker::default();
        let t0 = Instant::now();
        tracker.record_source(0);
        assert!(tracker.poll_feedback(t0).is_some());

        // 乱序到达 2（制造 1 包缺口）后马上补齐 1，此时无丢包，deadline 与 poll_feedback 必须一致为 300ms。
        tracker.record_source(2);
        tracker.record_source(1);
        let deadline = tracker
            .next_feedback_deadline()
            .expect("clean window still schedules regular feedback");
        assert_eq!(deadline, t0 + FEEDBACK_REGULAR_INTERVAL);
        assert!(
            tracker
                .poll_feedback(t0 + FEEDBACK_URGENT_INTERVAL)
                .is_none()
        );
        let fb = tracker
            .poll_feedback(deadline)
            .expect("feedback fires exactly at deadline");
        assert_eq!(fb.raw_loss_bps, 0);
        assert_eq!(fb.unrecoverable_bps, 0);
    }

    #[test]
    fn first_source_after_full_window_loss_reports_initial_gap() {
        let mut tracker = RxLossTracker::default();
        tracker.record_source(BITMAP_BITS);
        let feedback = tracker.poll_feedback(Instant::now()).unwrap();
        assert_eq!(feedback.max_burst, 255);
        assert_eq!(feedback.raw_loss_bps, 9960);
        assert_eq!(feedback.unrecoverable_bps, 9960);
    }

    #[test]
    fn large_outage_and_u64_max_boundary_do_not_overflow_or_report_zero_loss() {
        let mut tracker = RxLossTracker::default();
        let t0 = Instant::now();
        tracker.record_source(0);
        assert!(tracker.poll_feedback(t0).is_some());

        // 跳过 300 个源包（>= 256 槽），必须上报接近 100% 丢包而非 0%。
        tracker.record_source(300);
        let fb = tracker
            .poll_feedback(t0 + FEEDBACK_URGENT_INTERVAL)
            .expect("outage triggers urgent feedback");
        assert_eq!(fb.rx_acked_id, 300);
        assert!(fb.raw_loss_bps >= 9_900);
        assert!(fb.unrecoverable_bps >= 9_900);

        // 接近 u64::MAX - 1 的乱序/重复包不得发生算术溢出。
        let mut near_max = RxLossTracker::default();
        let high = u64::MAX - 1;
        near_max.record_source(high);
        near_max.record_source(high - 1);
        near_max.record_source(high);
        let fb = near_max.poll_feedback(t0).expect("near-max feedback");
        assert_eq!(fb.rx_acked_id, high);
    }

    #[test]
    fn late_original_after_fec_recovery_does_not_mask_other_unrecovered_loss() {
        let mut tracker = RxLossTracker::default();
        let t0 = Instant::now();
        // 丢掉 1 和 2，先由 FEC 恢复 1，随后 1 的原始源包也迟到到达。
        for id in [0, 3] {
            tracker.record_source(id);
        }
        tracker.record_recovered(1);
        tracker.record_source(1);

        let fb = tracker.poll_feedback(t0).expect("feedback emitted");
        // 仅 2 仍缺失且未恢复，raw_loss_bps == unrecoverable_bps == 2500。
        assert_eq!(fb.raw_loss_bps, 2_500);
        assert_eq!(fb.unrecoverable_bps, 2_500);
    }
}
