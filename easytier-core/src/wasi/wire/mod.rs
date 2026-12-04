//! WASI 宿主接口的适配器共用的 ABI 编解码。

pub(crate) mod common;
#[cfg(feature = "proxy-smoltcp-stack")]
pub(crate) mod data_plane;
pub(crate) mod dns;
pub(crate) mod options;
pub(crate) mod socket;
