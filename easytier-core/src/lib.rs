//! EasyTier 的可移植组网核心。
//!
//! 宿主通过 [`host`] 提供套接字、DNS 和收发包能力，用 [`instance`] 创建并驱动网络实例。
//! [`connectivity`] 和 [`listener`] 建立连接，[`peers`] 负责对端会话与路由，
//! [`gateway`] 将组网能力提供给代理、端口转发等服务。
//!
//! 公开模块和 API 使用中文 Rustdoc，说明用途、调用条件及返回值；缺少文档的公开项会导致编译失败。
//!
//! ## `easytier_proto` 暴露边界
//!
//! 本 crate 内部将 `easytier_proto` 仅作 `pub(crate)` 引入；核心生命周期、配置运行时快照和结构化错误
//! （如 [`instance::InstanceError`]、[`config::runtime::CoreRuntimeConfigStore`]）统一使用原生 Rust 类型。
//! 仅以下场景作为稳定线协议 DTO 显式透传 `easytier_proto` 类型：
//! - 配置文件与管理补丁接口（[`config::toml::Flags`]、[`config::toml::DnsConfig`]、`InstanceConfigPatch`）；
//! - 面向管理 RPC / 遥测的只读诊断快照（[`instance::CoreInstanceDiagnostics`] 中的路由、节点图、ACL 统计与外部网络汇总）；
//! - 节点间 RPC 控制器类型别名（[`rpc::RpcController`]）。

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
pub mod packet;
/// 节点身份、连接管理、路由和转发。
pub mod peers;
pub mod process_runtime;
/// 节点间 RPC 的传输与分派。
pub mod rpc;
pub mod socket;
pub mod tunnel;

pub(crate) use easytier_proto as proto;
