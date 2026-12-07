//! 核心实例的零分配领域子视图句柄。
//!
//! 这些视图按职责分组暴露连接器、受管凭证、只读诊断与数据面能力，避免在
//! [`CoreInstance`] 本体上平铺过多管理与观测方法。

use std::collections::HashMap;
#[cfg(feature = "proxy-smoltcp-stack")]
use std::{net::SocketAddr, sync::Arc, time::Duration};

use url::Url;

use crate::{
    config::{PeerConnId, PeerId, peers::AclWhitelistSnapshot},
    connectivity::manual::ManualConnectorSnapshot,
    foundation::stats::MetricSnapshot,
    peers::{
        ForeignNetworkEntryInfo, NodeSnapshot, PeerSnapshot,
        credential_manager::{
            CredentialCreateOptions, CredentialInfo, CredentialUpsertOptions, GeneratedCredential,
        },
    },
};

#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::{
    tcp_proxy_engine::TcpNatEntrySnapshot,
    wrapped_transport::{WrappedTransportKind, WrappedTransportRole},
};
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalInfoSnapshot;
#[cfg(feature = "proxy-smoltcp-stack")]
use crate::gateway::{
    DataPlaneError, DataPlaneSession, DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket,
};

use super::{CoreInstance, CoreInstanceHost};

/// 核心实例的连接器与监听端点操作视图。
pub struct CoreInstanceConnectors<'a, H: CoreInstanceHost> {
    instance: &'a CoreInstance<H>,
}

impl<H: CoreInstanceHost> Clone for CoreInstanceConnectors<'_, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: CoreInstanceHost> Copy for CoreInstanceConnectors<'_, H> {}

impl<'a, H: CoreInstanceHost> CoreInstanceConnectors<'a, H> {
    pub(super) fn new(instance: &'a CoreInstance<H>) -> Self {
        Self { instance }
    }

    /// 添加需要持续拨号的手动连接端点。
    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        self.instance
            .connectivity
            .manual
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("inbound-only connectivity has no outbound connectors"))?
            .add_connector(url)
    }

    /// 移除指定的手动连接端点。
    pub fn remove_connector(&self, url: &Url) -> bool {
        self.instance
            .connectivity
            .manual
            .as_ref()
            .is_some_and(|manual| manual.remove_connector(url))
    }

    /// 清除全部手动连接端点。
    pub fn clear_connectors(&self) {
        if let Some(manual) = &self.instance.connectivity.manual {
            manual.clear_connectors();
        }
    }

    /// 读取手动连接器的当前状态列表。
    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        self.instance
            .connectivity
            .manual
            .as_ref()
            .map(|manual| manual.list_connectors())
            .unwrap_or_default()
    }

    /// 列出实际运行中的监听端点。
    pub fn running_listeners(&self) -> Vec<Url> {
        self.instance
            .connectivity
            .running_listeners
            .running_listeners()
    }

    /// 关闭指定的节点连接。
    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), crate::peers::error::Error> {
        self.instance
            .peer_manager
            .close_peer_conn(peer_id, conn_id)
            .await
    }
}

/// 核心实例的受管凭证操作视图。
pub struct CoreInstanceCredentials<'a, H: CoreInstanceHost> {
    instance: &'a CoreInstance<H>,
}

impl<H: CoreInstanceHost> Clone for CoreInstanceCredentials<'_, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: CoreInstanceHost> Copy for CoreInstanceCredentials<'_, H> {}

impl<'a, H: CoreInstanceHost> CoreInstanceCredentials<'a, H> {
    pub(super) fn new(instance: &'a CoreInstance<H>) -> Self {
        Self { instance }
    }

    /// 签发新的受管凭证。
    pub fn generate_credential(
        &self,
        options: CredentialCreateOptions,
    ) -> anyhow::Result<GeneratedCredential> {
        if !self.instance.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can generate credentials");
        }
        if options.ttl.is_zero() {
            anyhow::bail!("ttl_seconds must be positive");
        }
        let generated = self
            .instance
            .peer_manager
            .credential_manager()
            .generate_credential_with_options(options)
            .map_err(anyhow::Error::msg)?;
        self.instance.peer_manager.notify_credential_changed();
        Ok(generated)
    }

    /// 撤销指定受管凭证。
    pub fn revoke_credential(&self, credential_id: &str) -> anyhow::Result<bool> {
        if !self.instance.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can revoke credentials");
        }
        let revoked = self
            .instance
            .peer_manager
            .credential_manager()
            .revoke_credential(credential_id)
            .map_err(anyhow::Error::msg)?;
        if revoked {
            self.instance.peer_manager.notify_credential_changed();
        }
        Ok(revoked)
    }

    /// 新增或更新受管凭证。
    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> anyhow::Result<bool> {
        if !self.instance.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can import credentials");
        }
        let changed = self
            .instance
            .peer_manager
            .credential_manager()
            .upsert_credential(options)
            .map_err(anyhow::Error::msg)?;
        if changed {
            self.instance.peer_manager.notify_credential_changed();
        }
        Ok(changed)
    }

    /// 读取当前受管凭证快照列表。
    pub fn credential_snapshots(&self) -> Vec<CredentialInfo> {
        self.instance
            .peer_manager
            .credential_manager()
            .list_credentials()
    }
}

/// 核心实例的只读诊断、快照与指标视图。
///
/// 部分快照方法直接透传 `easytier_proto` 定义的线协议 DTO（例如路由表、全局节点图、
/// ACL 统计和外部网络汇总），以与管理 RPC / 遥测协议保持零拷贝一致。
pub struct CoreInstanceDiagnostics<'a, H: CoreInstanceHost> {
    instance: &'a CoreInstance<H>,
}

impl<H: CoreInstanceHost> Clone for CoreInstanceDiagnostics<'_, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: CoreInstanceHost> Copy for CoreInstanceDiagnostics<'_, H> {}

impl<'a, H: CoreInstanceHost> CoreInstanceDiagnostics<'a, H> {
    pub(super) fn new(instance: &'a CoreInstance<H>) -> Self {
        Self { instance }
    }

    /// 返回宿主为实例提供的可选执行器句柄。
    pub fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.instance.runtime_handle()
    }

    /// 取得实例当前的 TOML 配置文档（若实例由 TOML 创建）。
    #[cfg(feature = "web-client")]
    pub fn toml_config(&self) -> Option<crate::config::toml::TomlConfig> {
        self.instance.toml_config()
    }

    /// 获取宿主记录的实例管理事件列表。
    pub fn management_events(&self) -> Vec<String> {
        self.instance.instance_runtime.management_events()
    }

    /// 读取节点中心的全局连接图快照（线协议 DTO 透传）。
    pub fn global_peer_map_snapshot(&self) -> crate::proto::peer_rpc::GetGlobalPeerMapResponse {
        self.instance.peer_center.global_peer_map_snapshot()
    }

    /// 读取已知节点及连接的快照列表。
    pub async fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        self.instance.peer_manager.list_peer_snapshots().await
    }

    /// 读取本地节点状态快照。
    pub async fn node_snapshot(&self) -> NodeSnapshot {
        let mut snapshot = self
            .instance
            .peer_manager
            .node_snapshot(self.instance.connectors().running_listeners())
            .await;
        if let Some(direct) = &self.instance.connectivity.direct {
            snapshot.ip_list = direct
                .local_address_observations_with_stun(&snapshot.stun_info)
                .await;
        }
        snapshot
    }

    /// 列出当前路由快照（线协议 DTO 透传）。
    pub async fn route_snapshots(&self) -> Vec<crate::proto::core_peer::peer::Route> {
        self.instance.peer_manager.list_route_snapshots().await
    }

    /// 导出可读的路由诊断文本。
    pub async fn dump_route(&self) -> String {
        self.instance.peer_manager.dump_route().await
    }

    /// 读取本节点的公网 IPv6 状态（线协议 DTO 透传）。
    pub async fn local_public_ipv6_info(
        &self,
    ) -> crate::proto::core_peer::peer::ListPublicIpv6InfoResponse {
        self.instance.peer_manager.local_public_ipv6_info().await
    }

    /// 查询外部网络路由详情（线协议 DTO 透传）。
    pub async fn foreign_network_route_infos(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkInfos {
        self.instance
            .peer_manager
            .foreign_network_route_infos()
            .await
    }

    /// 列出外部网络状态快照。
    pub async fn foreign_network_snapshots(
        &self,
        include_trusted_keys: bool,
    ) -> HashMap<String, ForeignNetworkEntryInfo> {
        self.instance
            .peer_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    /// 汇总外部网络可达情况（线协议 DTO 透传）。
    pub async fn foreign_network_route_summary(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkSummary {
        self.instance
            .peer_manager
            .foreign_network_route_summary()
            .await
    }

    /// 读取访问控制统计（线协议 DTO 透传）。
    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.instance.peer_manager.acl_stats()
    }

    /// 读取当前 ACL 端口白名单快照。
    pub fn acl_whitelist_snapshot(&self) -> AclWhitelistSnapshot {
        let config = self.instance.runtime_config.snapshot();
        AclWhitelistSnapshot::from(&config.services.acl)
    }

    /// 收集当前指标采样列表。
    pub fn metric_snapshots(&self) -> Vec<MetricSnapshot> {
        self.instance.peer_manager.stats_manager().get_all_metrics()
    }

    /// 导出 Prometheus 格式的指标文本。
    pub fn prometheus_metrics(&self) -> String {
        self.instance
            .peer_manager
            .stats_manager()
            .export_prometheus()
    }

    /// 读取 TCP 代理映射表快照。
    #[cfg(feature = "proxy-packet")]
    pub fn tcp_proxy_entry_snapshots(&self) -> Vec<TcpNatEntrySnapshot> {
        self.instance
            .gateway
            .packet_proxy
            .module
            .tcp_entry_snapshots()
    }

    /// 读取封装传输的 TCP 代理映射快照。
    #[cfg(feature = "proxy-packet")]
    pub fn wrapped_tcp_proxy_entry_snapshots(
        &self,
        transport: WrappedTransportKind,
        role: WrappedTransportRole,
    ) -> Vec<TcpNatEntrySnapshot> {
        self.instance
            .gateway
            .wrapped_transport
            .module
            .as_ref()
            .map_or_else(Vec::new, |proxy| match role {
                WrappedTransportRole::Source => proxy.source_entry_snapshots(transport),
                WrappedTransportRole::Destination => proxy.destination_entry_snapshots(transport),
            })
    }

    /// 判断指定的封装传输代理是否已启动。
    #[cfg(feature = "proxy-packet")]
    pub fn wrapped_transport_is_started(
        &self,
        transport: WrappedTransportKind,
        role: WrappedTransportRole,
    ) -> bool {
        self.instance
            .gateway
            .wrapped_transport
            .module
            .as_ref()
            .is_some_and(|proxy| match role {
                WrappedTransportRole::Source => proxy.source_is_started(transport),
                WrappedTransportRole::Destination => proxy.destination_is_started(transport),
            })
    }

    /// 读取 VPN 入口及其客户端状态快照。
    #[cfg(feature = "vpn-portal")]
    pub async fn vpn_portal_info(&self) -> PortalInfoSnapshot {
        self.instance.gateway.vpn_portal.info_snapshot().await
    }
}

/// 核心实例的用户态数据面句柄（需启用 `proxy-smoltcp-stack` 特性）。
#[cfg(feature = "proxy-smoltcp-stack")]
pub struct CoreInstanceDataPlane<'a, H: CoreInstanceHost> {
    instance: &'a CoreInstance<H>,
}

#[cfg(feature = "proxy-smoltcp-stack")]
impl<H: CoreInstanceHost> Clone for CoreInstanceDataPlane<'_, H> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(feature = "proxy-smoltcp-stack")]
impl<H: CoreInstanceHost> Copy for CoreInstanceDataPlane<'_, H> {}

#[cfg(feature = "proxy-smoltcp-stack")]
impl<'a, H: CoreInstanceHost> CoreInstanceDataPlane<'a, H> {
    pub(super) fn new(instance: &'a CoreInstance<H>) -> Self {
        Self { instance }
    }

    /// 获取实例的数据面会话对象。
    pub fn session(&self) -> Arc<DataPlaneSession<H>> {
        self.instance.gateway.stack.data_plane_session.clone()
    }

    /// 通过实例数据面连接 TCP 端点。
    pub async fn tcp_connect(
        &self,
        dst_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<DataPlaneTcpStream, DataPlaneError> {
        self.instance
            .gateway
            .stack
            .data_plane_runtime
            .data_plane_tcp_connect(dst_addr, timeout)
            .await
    }

    /// 通过实例数据面绑定 TCP 监听器。
    pub async fn tcp_bind(
        &self,
        local_port: u16,
        timeout: Duration,
    ) -> Result<DataPlaneTcpListener, DataPlaneError> {
        self.instance
            .gateway
            .stack
            .data_plane_runtime
            .data_plane_tcp_bind(local_port, timeout)
            .await
    }

    /// 通过实例数据面绑定 UDP 套接字。
    pub async fn udp_bind(
        &self,
        local_port: u16,
        timeout: Duration,
    ) -> Result<DataPlaneUdpSocket, DataPlaneError> {
        self.instance
            .gateway
            .stack
            .data_plane_runtime
            .data_plane_udp_bind(local_port, timeout)
            .await
    }
}
