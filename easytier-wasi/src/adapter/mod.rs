//! 面向 WASI 的可移植宿主能力实现。

/// WASI 宿主 AEAD 加解密卸载适配器。
#[cfg(feature = "wasi-crypto-offload")]
pub mod crypto;
/// WASI 宿主 DNS 查询。
pub mod dns;
pub mod environment;
/// WASI 实例事件交付。
pub mod event;
/// WASI 宿主管理调用。
#[cfg(feature = "management-server")]
pub mod management;
/// WASI 宿主数据包写入。
pub mod packet;
pub mod socket;
#[cfg(feature = "wasm-host-tunnel")]
pub mod tunnel;
