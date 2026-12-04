//! 统一的 Tokio 时间接口。原生平台直接使用 Tokio，WASI 记录截止时间供宿主按需推进入站计时任务。

#[cfg(not(any(test, target_os = "wasi")))]
pub use tokio::time::{Duration, Instant, Interval, error, interval, sleep, sleep_until, timeout};

#[cfg(any(test, target_os = "wasi"))]
pub use crate::wasi::time::{
    Duration, Instant, Interval, error, interval, sleep, sleep_until, timeout,
};

#[cfg(target_os = "wasi")]
pub(crate) use crate::wasi::time::{clear_domain, enter_domain, next_deadline_millis};
