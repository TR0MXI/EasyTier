use std::sync::Arc;

use cidr::{Ipv4Cidr, Ipv6Inet};
use url::Url;

use crate::{
    config::{PeerId, gateway::PortForwardConfig},
    socket::{IpVersion, ListenerConnectionCounter},
};

/// 可移植核心在运行期间向宿主发布的通知。
#[derive(Debug, Clone)]
pub enum CoreEvent {
    /// 发现新节点。
    PeerAdded(PeerId),
    /// 移除已知节点。
    PeerRemoved(PeerId),
    /// 节点新增一条连接。
    PeerConnAdded(easytier_proto::core_peer::peer::PeerConnInfo),
    /// 节点移除一条连接。
    PeerConnRemoved(easytier_proto::core_peer::peer::PeerConnInfo),
    /// 受管凭证已变更。
    CredentialChanged,

    /// 开始拨号手动端点。
    ManualConnecting {
        /// 本次操作对应的端点地址。
        url: Url,
    },
    /// 手动连接失败。
    ManualConnectError {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 此次拨号使用的 IP 版本。
        ip_version: IpVersion,
        /// 宿主或协议层返回的错误信息。
        error: String,
    },

    /// 无法生成监听计划。
    ListenerPlanFailed {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 宿主或协议层返回的错误信息。
        error: String,
    },
    /// 监听端点已启动。
    ListenerAdded {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 查询该端点当前连接数的计数器。
        connection_counter: Arc<dyn ListenerConnectionCounter>,
    },
    /// 监听端点已移除。
    ListenerRemoved {
        /// 本次操作对应的端点地址。
        url: Url,
    },
    /// 启动监听端点失败。
    ListenerAddFailed {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 宿主或协议层返回的错误信息。
        error: String,
        /// 已进行的重试次数。
        retry_count: usize,
        /// 是否将再次尝试监听。
        will_retry: bool,
    },
    /// 接受新连接失败。
    ListenerAcceptFailed {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 宿主或协议层返回的错误信息。
        error: String,
    },
    /// 监听套接字已接受连接。
    ListenerSocketAccepted {
        /// 本次操作对应的端点地址。
        url: Url,
    },
    /// 处理已接受的套接字失败。
    ListenerAcceptedSocketHandleFailed {
        /// 本次操作对应的端点地址。
        url: Url,
        /// 宿主或协议层返回的错误信息。
        error: String,
    },

    /// 已接受一条隧道。
    TunnelAccepted {
        /// 隧道的本地地址。
        local_url: String,
        /// 隧道的对端地址。
        remote_url: String,
    },
    /// 新隧道未通过接入检查。
    TunnelAdmissionFailed {
        /// 隧道的本地地址。
        local_url: String,
        /// 隧道的对端地址。
        remote_url: String,
        /// 宿主或协议层返回的错误信息。
        error: String,
    },
    /// 已建立 UDP 端口映射。
    UdpPortMappingEstablished {
        /// 本地 UDP 监听地址。
        local_listener: Url,
        /// 网关映射后的外部地址。
        mapped_listener: Url,
        /// 建立映射的协议后端。
        backend: String,
    },

    /// 代理网段集合发生变化。
    ProxyCidrsUpdated {
        /// 此次新增的网段或地址。
        added: Vec<Ipv4Cidr>,
        /// 此次移除的网段或地址。
        removed: Vec<Ipv4Cidr>,
    },
    /// 公网 IPv6 地址租约发生变化。
    PublicIpv6LeaseChanged {
        /// 变更前的地址租约。
        old: Option<Ipv6Inet>,
        /// 变更后的地址租约。
        new: Option<Ipv6Inet>,
    },
    /// 已发布的公网 IPv6 路由发生变化。
    PublicIpv6RoutesChanged {
        /// 此次新增的网段或地址。
        added: Vec<Ipv6Inet>,
        /// 此次移除的网段或地址。
        removed: Vec<Ipv6Inet>,
    },

    /// VPN 入口已启动。
    VpnPortalStarted(String),
    /// 客户端已连接 VPN 入口。
    VpnPortalClientConnected {
        /// 产生该事件的 VPN 入口名称。
        portal: String,
        /// 客户端标识。
        client: String,
    },
    /// 客户端已断开 VPN 入口连接。
    VpnPortalClientDisconnected {
        /// 产生该事件的 VPN 入口名称。
        portal: String,
        /// 客户端标识。
        client: String,
    },
    /// 网关已安装端口转发规则。
    GatewayPortForwardAdded(PortForwardConfig),
}

/// 接收核心运行事件的宿主接口。
pub trait CoreEventSink: Send + Sync + 'static {
    /// 交付一次核心事件。
    fn emit(&self, event: CoreEvent);
}

impl CoreEventSink for () {
    fn emit(&self, _event: CoreEvent) {}
}
