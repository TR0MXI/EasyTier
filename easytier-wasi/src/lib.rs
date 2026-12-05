//! WASI 运行时适配。模块实现 [`easytier_core::host`] 的能力接口、`easytier_host` 导入和供外部运行时驱动实例的来宾生命周期 ABI。

#![deny(missing_docs, clippy::too_many_arguments)]

pub mod abi;

/// 将可移植宿主接口接入 [`abi::HOST_IMPORT_MODULE`] 的 WASI 适配器。
#[cfg(target_os = "wasi")]
pub mod adapter;
#[cfg(target_os = "wasi")]
pub(crate) mod imports;
#[cfg(any(test, target_os = "wasi"))]
mod logger;
#[cfg(target_os = "wasi")]
pub(crate) mod runtime;
#[cfg(any(test, target_os = "wasi"))]
pub(crate) mod runtime_driver;
#[cfg(any(test, target_os = "wasi"))]
pub(crate) mod schema;
#[cfg(all(target_os = "wasi", feature = "management-server"))]
pub(crate) mod web_client;
#[cfg(any(test, target_os = "wasi"))]
pub(crate) mod wire;

#[cfg(any(
    test,
    all(
        target_os = "wasi",
        feature = "wasm-host-tunnel",
        not(feature = "wasm-host-tunnel-outbound")
    )
))]
mod listener_queue;

#[cfg(all(
    feature = "browser-config",
    target_arch = "wasm32",
    target_os = "unknown"
))]
mod browser_config;
