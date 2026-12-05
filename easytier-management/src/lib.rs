//! 通过进程共享的实例集合执行管理操作。

#![deny(missing_docs, clippy::too_many_arguments)]

#[cfg(all(feature = "management-server", any(test, feature = "bound-instance")))]
mod forwarded_rpc;
#[cfg(feature = "web-client")]
mod full;
mod instance_rpc;
mod rpc_server_hook;
mod selector;
mod server;

use std::sync::Arc;

use easytier_core::{
    instance::{CoreInstance, CoreInstanceHost, manager::InstanceFactory},
    rpc::service_registry::ServiceRegistry,
};
#[cfg(all(feature = "management-server", feature = "bound-instance"))]
use easytier_proto::api::config::ConfigRpcServer;
use easytier_proto::api::instance::{ConnectorManageRpcServer, PeerManageRpcServer};

use easytier_core::instance::manager::{
    ConfigFileControl, ConfigFilePermission, DaemonGuard, InstanceManager,
};
#[cfg(all(feature = "management-server", feature = "bound-instance"))]
pub use forwarded_rpc::{ManagementRpcForwarder, register_forwarded_instance_management_rpc};
#[cfg(all(feature = "management-server", feature = "bound-instance"))]
pub use full::WebClientBackend;
#[cfg(all(feature = "web-client", test))]
pub(crate) use full::register_web_client_rpc;
#[cfg(feature = "web-client")]
pub use full::{
    ConfigFileStorage, ConfigServerEndpoint, InstanceMutationHooks, InstanceMutationResult,
    ProcessManagement, ProcessManagementRpc, UnsupportedConfigFileStorage, WebClient,
    WebClientConfig, config_source_from_rpc, config_source_to_rpc,
};
#[cfg(feature = "management-server")]
pub use full::{
    LoggerControl, LoggerManagementRpc, UnsupportedLoggerControl, call_instance_json_rpc,
    call_management_json_rpc, log_level_name, parse_log_level, register_instance_management_rpc,
    register_management_rpc,
};
#[cfg(feature = "management-server")]
pub use full::{application_client, application_snapshot, remote_client};
pub use instance_rpc::InstanceManagementRpc;
pub use rpc_server_hook::ManagementRpcServerHook;
pub use selector::{
    ManagementInstance, ManagementSelector, resolve_instance, resolve_management_instance,
    resolve_optional_instance_by_name,
};
#[cfg(feature = "management-server")]
pub use server::ManagementServer;
pub use server::ReadOnlyManagementServer;
/// 注册精简原生节点使用的只读状态服务。
pub fn register_read_only_management_rpc<F, H>(
    manager: Arc<InstanceManager<F>>,
    registry: &ServiceRegistry,
) where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    let rpc = InstanceManagementRpc::<F>::new(manager);
    registry.register(PeerManageRpcServer::new(rpc.clone()), "");
    registry.register(ConnectorManageRpcServer::new(rpc), "");
}

#[cfg(feature = "bound-instance")]
/// 将管理服务限制在此实例，并在处理请求时校验其选择器。
pub fn register_bound_management_rpc<H>(instance: Arc<CoreInstance<H>>, registry: &ServiceRegistry)
where
    H: CoreInstanceHost,
{
    let rpc = instance_rpc::bound_rpc(instance);
    registry.register(PeerManageRpcServer::new(rpc.clone()), "");
    registry.register(ConnectorManageRpcServer::new(rpc.clone()), "");
    #[cfg(feature = "management-server")]
    registry.register(ConfigRpcServer::new(rpc), "");
}

#[cfg(all(test, feature = "management-server"))]
mod tests;
