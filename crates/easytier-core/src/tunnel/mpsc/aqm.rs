use std::time::Duration;

use crate::foundation::time::Instant;

const MIN_CODEL_INTERVAL_US: u64 = 50_000;
const HARD_STALENESS_MULTIPLIER: u64 = 4;

/// CoDel 风格的主动队列管理状态机，附加硬过期上限。
///
/// - 短暂单次抖动（未持续超过 `interval`）不会清空整条队列，避免内层 TCP 触发 RTO；
/// - 持续排队超标时按 `interval / sqrt(drop_count)` 节拍式头部丢包，平滑释放拥塞信号；
/// - 超过 `4 * target` 的陈旧数据包直接丢弃，防止过期包长期占住共享槽位。
#[derive(Default)]
pub(super) struct CodelAqm {
    first_above_time: Option<Instant>,
    dropping: bool,
    drop_count: u32,
    drop_next: Option<Instant>,
}

impl CodelAqm {
    pub(super) fn should_drop(&mut self, now: Instant, sojourn: Duration, target_us: u32) -> bool {
        if target_us == 0 {
            self.reset();
            return false;
        }

        let target_us = u64::from(target_us);
        let sojourn_us = sojourn.as_micros() as u64;
        let interval = Duration::from_micros(target_us.max(MIN_CODEL_INTERVAL_US));

        // 超过硬过期上限的极陈旧包直接丢弃，迅速回收槽位。
        if sojourn_us > target_us.saturating_mul(HARD_STALENESS_MULTIPLIER) {
            if !self.dropping {
                self.dropping = true;
                self.drop_count = 1;
            } else {
                self.drop_count = self.drop_count.saturating_add(1);
            }
            self.drop_next = Some(now + Self::control_law(interval, self.drop_count));
            return true;
        }

        if sojourn_us <= target_us {
            self.first_above_time = None;
            self.dropping = false;
            return false;
        }

        if self.dropping {
            if self.drop_next.is_some_and(|next| now >= next) {
                self.drop_count = self.drop_count.saturating_add(1);
                self.drop_next = Some(now + Self::control_law(interval, self.drop_count));
                return true;
            }
            return false;
        }

        match self.first_above_time {
            None => {
                self.first_above_time = Some(now);
                false
            }
            Some(first_above) if now.saturating_duration_since(first_above) >= interval => {
                self.dropping = true;
                self.drop_count = if self.drop_next.is_some_and(|prev| {
                    now.saturating_duration_since(prev) < interval.saturating_mul(16)
                }) {
                    self.drop_count.saturating_sub(2).max(1)
                } else {
                    1
                };
                self.drop_next = Some(now + Self::control_law(interval, self.drop_count));
                true
            }
            Some(_) => false,
        }
    }

    pub(super) fn reset(&mut self) {
        self.first_above_time = None;
        self.dropping = false;
        self.drop_count = 0;
        self.drop_next = None;
    }

    fn control_law(interval: Duration, drop_count: u32) -> Duration {
        let divisor = (f64::from(drop_count.max(1))).sqrt();
        let micros = (interval.as_micros() as f64 / divisor).max(1_000.0) as u64;
        Duration::from_micros(micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn single_brief_spike_does_not_drop_entire_queue() {
        let mut aqm = CodelAqm::default();
        let t0 = Instant::now();
        // 60ms 轻微越过 50ms target，尚未持续满一个 interval(50ms)，不立即丢包。
        assert!(!aqm.should_drop(t0, Duration::from_millis(60), 50_000));
        assert!(!aqm.should_drop(
            t0 + Duration::from_millis(20),
            Duration::from_millis(60),
            50_000
        ));
        // 回到 target 以下，状态复位。
        assert!(!aqm.should_drop(
            t0 + Duration::from_millis(30),
            Duration::from_millis(20),
            50_000
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_sojourn_paces_drops_and_hard_cap_drops_stale() {
        let mut aqm = CodelAqm::default();
        let t0 = Instant::now();
        assert!(!aqm.should_drop(t0, Duration::from_millis(80), 50_000));
        // 持续 50ms 以上后触发首次丢包。
        let t1 = t0 + Duration::from_millis(55);
        assert!(aqm.should_drop(t1, Duration::from_millis(80), 50_000));
        // 下一个节拍到达前放行，避免一次性清空队列。
        assert!(!aqm.should_drop(
            t1 + Duration::from_millis(10),
            Duration::from_millis(80),
            50_000
        ));
        // 超过 4 * target(200ms) 的极陈旧包直接丢弃。
        assert!(aqm.should_drop(
            t1 + Duration::from_millis(15),
            Duration::from_millis(250),
            50_000
        ));
    }
}
