//! 节点管理接口返回的只读视图。

use crate::config::PeerConnId;
use crate::{
    config::{PeerId, ProxyNetworkConfig},
    proto::{
        common::{PeerFeatureFlag, StunInfo},
        core_peer::peer::PeerConnInfo,
        peer_rpc::GetIpListResponse,
    },
};
use url::Url;

/// 节点及其当前连接的快照。
#[derive(Debug, Clone)]
pub struct PeerSnapshot {
    /// 节点标识。
    pub peer_id: PeerId,
    /// 默认发送连接的标识。
    pub default_conn_id: Option<PeerConnId>,
    /// 到该节点的直连数。
    pub directly_connected_conns: Vec<PeerConnId>,
    /// 该节点的连接信息集合。
    pub conns: Vec<PeerConnInfo>,
}

/// 本地节点运行状态快照。
#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    /// 节点标识。
    pub peer_id: PeerId,
    /// 本地虚拟 IPv4 地址。
    pub ipv4_addr: Option<cidr::Ipv4Inet>,
    /// 本地虚拟 IPv6 地址。
    pub ipv6_addr: Option<cidr::Ipv6Inet>,
    /// 本节点代理的网段。
    pub proxy_networks: Vec<ProxyNetworkConfig>,
    /// 向对端通告的主机名。
    pub hostname: String,
    /// 当前的 NAT 和 STUN 信息。
    pub stun_info: StunInfo,
    /// 实例标识。
    pub instance_id: uuid::Uuid,
    /// 本地监听端点。
    pub listeners: Vec<Url>,
    /// EasyTier 版本。
    pub version: String,
    /// 本节点支持的协议能力。
    pub feature_flags: PeerFeatureFlag,
    /// 已知接口和公网地址。
    pub ip_list: GetIpListResponse,
    /// 当前公网 IPv6 地址。
    pub public_ipv6_addr: Option<cidr::Ipv6Inet>,
    /// 本节点提供的公网 IPv6 前缀。
    pub ipv6_public_addr_prefix: Option<cidr::Ipv6Inet>,
}
