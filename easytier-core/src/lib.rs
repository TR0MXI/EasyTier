//! EasyTier 的可移植组网核心。
//!
//! 宿主通过 [`host`] 提供套接字、DNS 和收发包能力，用 [`instance`] 创建并驱动网络实例。
//! [`connectivity`] 和 [`listener`] 建立连接，[`peers`] 负责对端会话与路由，
//! [`gateway`] 将组网能力提供给代理、端口转发等服务。
//!
//! 公开模块和 API 使用中文 Rustdoc，说明用途、调用条件及返回值；缺少文档的公开项会导致编译失败。

#![deny(missing_docs, clippy::too_many_arguments)]

#[cfg(all(feature = "system-certificates", target_os = "android"))]
compile_error!("the system-certificates feature is not supported on Android");

pub mod config;
pub mod connectivity;
/// 核心向宿主发布的实例事件。
pub mod events;
pub mod foundation;
pub mod gateway;
pub mod host;
pub mod instance;
/// 监听端点的准备、重试和入站处理。
pub mod listener;
#[cfg(feature = "management-rpc")]
pub mod management;
pub mod packet;
/// 节点身份、连接管理、路由和转发。
pub mod peers;
pub mod process_runtime;
/// 节点间 RPC 的传输与分派。
pub mod rpc;
pub mod socket;
pub mod tunnel;

#[cfg(any(test, target_os = "wasi"))]
pub mod wasi;

pub(crate) use easytier_proto as proto;
