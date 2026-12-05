//! 连接器从节点层获取的组网地址信息和手动连接能力。

use std::net::Ipv6Addr;

use crate::{
    foundation::task::ExternalTaskSignal,
    proto::{
        peer_rpc::DirectConnectorRpc,
        rpc_types::{controller::BaseController, handler::Handler},
    },
};
use std::sync::Arc;
use url::Url;

use crate::config::PeerConnId;
use crate::{config::PeerId, tunnel::Tunnel};

pub(crate) trait ManagedIpv6Lookup: Send + Sync {
    /// 查询本地虚拟地址及当前路由通告中的公网 IPv6 地址。
    fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> impl Future<Output = bool> + Send;
}

pub(crate) trait ManualConnectorPeer: ManagedIpv6Lookup {
    /// 查询本网络或外部网络是否仍有通过该 URL 建立的客户端连接。
    fn is_client_url_alive(&self, url: &Url) -> bool;

    /// 以手动拨号来源接入隧道，返回握手确认的节点和连接标识。
    fn admit_manual_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> impl Future<Output = anyhow::Result<(PeerId, PeerConnId)>> + Send;
}

/// 注册连接服务的 RPC 服务。引擎用 protobuf 生成的服务端包装端点，由节点适配器选择注册表和网络域。
pub(crate) trait ConnectorRpcRegistry: Send + Sync + 'static {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;
}

/// 直连调度器需要的节点能力。路由候选、连接准入与所属网络的 RPC 在节点侧解析。
pub(crate) trait DirectConnectorPeer: ManagedIpv6Lookup + ConnectorRpcRegistry {
    fn dial_candidates(
        &self,
        allow_public_server: bool,
    ) -> impl Future<Output = Vec<PeerId>> + Send;
    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;
    fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool;
    fn direct_rpc(
        &self,
        peer_id: PeerId,
    ) -> Box<dyn DirectConnectorRpc<Controller = BaseController> + Send + Sync>;
    fn admit_direct_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        expected: PeerId,
    ) -> impl Future<Output = anyhow::Result<(PeerId, PeerConnId)>> + Send;
    fn close_direct_connection(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

impl ManagedIpv6Lookup for () {
    async fn is_easytier_managed_ipv6(&self, _: &Ipv6Addr) -> bool {
        false
    }
}
