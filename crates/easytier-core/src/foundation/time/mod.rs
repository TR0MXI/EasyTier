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
