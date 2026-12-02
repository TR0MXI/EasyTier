#[cfg(unix)]
#[path = "unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

#[cfg(not(any(unix, windows)))]
#[path = "fallback.rs"]
mod platform;

pub(crate) use platform::*;
