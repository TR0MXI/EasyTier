//! 连接器从节点层获取的组网地址信息和手动连接能力。

use std::net::Ipv6Addr;

use url::Url;

use super::conn::peer_conn::PeerConnId;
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
