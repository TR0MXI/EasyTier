use async_trait::async_trait;

use crate::peers::PeerConnectionOrigin;
use crate::proto::rpc_types::{controller::BaseController, handler::Handler};
use crate::tunnel::Tunnel;

mod peer_adapters;
pub(crate) mod policy;
/// UDP 网关端口映射的建立、续约与释放。
pub mod port_mapping;
pub(crate) mod tcp;
pub(crate) mod udp;

/// 注册打洞 RPC 服务。引擎用 protobuf 生成的服务端包装端点，由节点适配器选择注册表和网络域。
pub(crate) trait HolePunchRpcRegistry: Send + Sync + 'static {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;
}

#[async_trait]
pub(crate) trait HolePunchTunnelSink: Send + Sync + 'static {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;
}
