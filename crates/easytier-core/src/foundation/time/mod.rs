//! 统一的单调时钟、墙上时钟与 Tokio 异步定时接口。原生平台直接使用 Tokio，WASI 记录截止时间供宿主按需推进入站计时任务。

#[cfg(not(any(test, target_os = "wasi")))]
pub use tokio::time::{
    Duration, Instant, Interval, Sleep, error, interval, sleep, sleep_until, timeout,
};

#[doc(hidden)]
#[cfg(any(test, target_os = "wasi", feature = "test-utils"))]
pub mod virtual_clock;
#[cfg(any(test, target_os = "wasi"))]
pub use virtual_clock::{
    Duration, Instant, Interval, Sleep, error, interval, sleep, sleep_until, timeout,
};

#[cfg(target_os = "wasi")]
pub use virtual_clock::clear_domain;
#[cfg(any(test, target_os = "wasi"))]
pub use virtual_clock::{enter_domain, next_deadline_millis};

/// 返回当前墙上时间。
pub fn wall_now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// 返回自 Unix 纪元以来经过的时长；若系统时钟早于纪元则返回零。
pub fn unix_elapsed() -> Duration {
    wall_now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// 返回当前 Unix 时间戳（秒）。
pub fn unix_timestamp() -> u64 {
    unix_elapsed().as_secs()
}

/// 返回当前 Unix 时间戳（毫秒）。
pub fn unix_timestamp_millis() -> u64 {
    u64::try_from(unix_elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// 相对创建时刻的单调毫秒时钟，用于热路径粗粒度超时与活跃时间统计。
#[derive(Debug, Clone, Copy)]
pub(crate) struct CoarseClock {
    origin: Instant,
}

impl Default for CoarseClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CoarseClock {
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    #[inline]
    pub(crate) fn now_ms(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.origin)
            .as_millis()
            .min(u64::MAX as u128) as u64
    }
}

/// 惰性刷新的原子毫秒时间戳，仅在距上次写入超过给定间隔时更新，减少热路径缓存行写脏。
#[derive(Debug)]
pub(crate) struct AtomicTimestampMs(atomic_shim::AtomicU64);

impl AtomicTimestampMs {
    #[inline]
    pub(crate) fn new(now_ms: u64) -> Self {
        Self(atomic_shim::AtomicU64::new(now_ms))
    }

    #[inline]
    pub(crate) fn load(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn touch(&self, now_ms: u64, min_interval_ms: u64) {
        let prev = self.load();
        if now_ms.saturating_sub(prev) >= min_interval_ms {
            self.0.store(now_ms, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
