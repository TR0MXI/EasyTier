//! 统一的 Tokio 时间接口。原生平台直接使用 Tokio，WASI 记录截止时间供宿主按需推进入站计时任务。

#[cfg(not(any(test, target_os = "wasi")))]
pub use tokio::time::{Duration, Instant, Interval, error, interval, sleep, sleep_until, timeout};

#[doc(hidden)]
#[cfg(any(test, target_os = "wasi", feature = "test-utils"))]
pub mod virtual_clock;
#[cfg(any(test, target_os = "wasi"))]
pub use virtual_clock::{
    Duration, Instant, Interval, error, interval, sleep, sleep_until, timeout,
};

#[cfg(all(any(test, target_os = "wasi"), feature = "proxy-smoltcp-stack"))]
pub(crate) use virtual_clock::Sleep;
#[cfg(target_os = "wasi")]
pub use virtual_clock::clear_domain;
#[cfg(any(test, target_os = "wasi"))]
pub use virtual_clock::{enter_domain, next_deadline_millis};
