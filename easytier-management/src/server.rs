use std::sync::Arc;

use cidr::IpCidr;

use easytier_core::{
    instance::{
        CoreInstance, CoreInstanceHost,
        manager::{InstanceFactory, ProcessRuntimeProvider},
    },
    process_runtime::CoreProcessRuntime,
    rpc::{
        service_registry::ServiceRegistry,
        standalone::{RpcServerHook, StandAloneServer},
    },
    socket::{SocketListener, tcp::ProtectedTcpPortLease},
    tunnel::Tunnel,
};
use easytier_proto::rpc_types::error::Error;

#[cfg(feature = "management-server")]
use super::{ConfigFileStorage, InstanceMutationHooks, LoggerControl, register_management_rpc};
use super::{InstanceManager, ManagementRpcServerHook, register_read_only_management_rpc};

struct ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    server: StandAloneServer<L>,
    process_runtime: Arc<CoreProcessRuntime>,
}

impl<L> ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    fn new(listener: L, process_runtime: Arc<CoreProcessRuntime>) -> Self {
        Self {
            server: StandAloneServer::new(listener),
            process_runtime,
        }
    }

    fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        let hook: Arc<dyn RpcServerHook> = Arc::new(ManagementRpcServerHook::new(whitelist));
        self.server.set_hook(hook);
    }

    async fn serve(&mut self) -> easytier_proto::rpc_types::error::Result<()> {
        let process_runtime = self.process_runtime.clone();
        let binding_guard = protect_tcp_port(&process_runtime, &self.server.listener_url())?;
        self.server
            .serve_with_bound_listener(binding_guard, move |url| {
                protect_tcp_port(&process_runtime, url)
            })
            .await
    }

    fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.server.set_rx_timeout(timeout);
    }

    fn registry(&self) -> &ServiceRegistry {
        self.server.registry()
    }
}

impl<L> Drop for ManagementListener<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    fn drop(&mut self) {
        self.server.registry().unregister_all();
    }
}

fn protect_tcp_port(
    process_runtime: &CoreProcessRuntime,
    url: &url::Url,
) -> Result<Option<ProtectedTcpPortLease>, Error> {
    match (url.scheme(), url.port()) {
        ("tcp", Some(0) | None) => Err(anyhow::anyhow!(
            "management TCP listener requires a concrete protected port before binding"
        )
        .into()),
        ("tcp", Some(port)) => Ok(Some(process_runtime.protect_tcp_port(port))),
        _ => Ok(None),
    }
}

/// 在隧道上提供实例管理 RPC 的服务。
#[cfg(feature = "management-server")]
pub struct ManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    listener: ManagementListener<L>,
}

#[cfg(feature = "management-server")]
impl<L> ManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    /// 使用监听器、实例管理器和宿主控制接口构建管理服务。
    pub fn new<F, H>(
        listener: L,
        instances: Arc<InstanceManager<F>>,
        hooks: Arc<dyn InstanceMutationHooks>,
        storage: Arc<dyn ConfigFileStorage>,
        logger: Arc<dyn LoggerControl>,
    ) -> Self
    where
        F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()> + ProcessRuntimeProvider,
        F::Error: std::fmt::Debug + std::fmt::Display + Send + Sync + 'static,
        H: CoreInstanceHost,
    {
        let server = ManagementListener::new(listener, instances.process_runtime());
        register_management_rpc(instances, server.registry(), hooks, storage, logger);
        Self { listener: server }
    }

    /// 为基于 IP 的管理连接启用 CIDR 授权。本地非 IP 传输沿用服务端默认策略。
    pub fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        self.listener.set_whitelist(whitelist);
    }

    /// 启动管理 RPC 接收循环。
    pub async fn serve(&mut self) -> easytier_proto::rpc_types::error::Result<()> {
        self.listener.serve().await
    }

    /// 在构建时指定接收超时。
    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.listener.set_rx_timeout(timeout);
        self
    }

    /// 更新 RPC 接收超时。
    pub fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.listener.set_rx_timeout(timeout);
    }

    /// 取得可注册管理方法的服务表。
    pub fn registry(&self) -> &ServiceRegistry {
        self.listener.registry()
    }
}

/// 仅允许调用已授权查询方法的管理服务。
pub struct ReadOnlyManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    listener: ManagementListener<L>,
}

impl<L> ReadOnlyManagementServer<L>
where
    L: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    /// 使用监听器和实例管理器构建管理服务。
    pub fn new<F, H>(listener: L, instances: Arc<InstanceManager<F>>) -> Self
    where
        F: InstanceFactory<Instance = CoreInstance<H>> + ProcessRuntimeProvider,
        H: CoreInstanceHost,
    {
        let server = ManagementListener::new(listener, instances.process_runtime());
        register_read_only_management_rpc(instances, server.registry());
        Self { listener: server }
    }

    /// 设置允许调用的方法集合。
    pub fn set_whitelist(&mut self, whitelist: Option<Vec<IpCidr>>) {
        self.listener.set_whitelist(whitelist);
    }

    /// 启动管理 RPC 接收循环。
    pub async fn serve(&mut self) -> easytier_proto::rpc_types::error::Result<()> {
        self.listener.serve().await
    }

    /// 更新 RPC 接收超时。
    pub fn set_rx_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.listener.set_rx_timeout(timeout);
    }
}
