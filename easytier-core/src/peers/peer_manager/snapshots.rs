//! 读取本地身份、节点连接、路由和流量快照。
use super::PeerManagerCore;
#[cfg(any(test, feature = "test-utils"))]
use crate::config::PeerId;
use crate::peers::context::PeerStunInfoSource;
use crate::{
    foundation::stats::StatsManager,
    peers::{NodeSnapshot, PeerSnapshot, foreign_network::ForeignNetworkEntryInfo},
    proto::{
        core_peer::peer::{ListPublicIpv6InfoResponse, Route as CoreRoute},
        peer_rpc::{GetIpListResponse, RouteForeignNetworkInfos, RouteForeignNetworkSummary},
    },
};
use std::{collections::BTreeSet, sync::Arc};
use url::Url;

impl PeerManagerCore {
    /// 获取实例共享的指标管理器。
    pub fn stats_manager(&self) -> Arc<StatsManager> {
        self.context.traffic.stats_manager()
    }

    /// 列出节点和直接连接的快照。
    pub async fn list_peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let foreign_peer_map = self.foreign_network_client.get_peer_map();
        let mut peers = self.peers.list_peers();
        peers.extend(foreign_peer_map.list_peers());

        let mut snapshots = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let conns = if let Some(conns) = self.peers.list_peer_conns(peer_id).await {
                conns
            } else {
                foreign_peer_map
                    .list_peer_conns(peer_id)
                    .await
                    .unwrap_or_default()
            };
            snapshots.push(PeerSnapshot {
                peer_id,
                default_conn_id: self.peers.get_peer_default_conn_id(peer_id).await,
                directly_connected_conns: self
                    .peers
                    .get_directly_connections_by_peer_id(peer_id)
                    .into_iter()
                    .collect(),
                conns,
            });
        }
        snapshots
    }

    pub(crate) fn instance_id(&self) -> uuid::Uuid {
        self.context.settings.instance_id()
    }

    pub(crate) async fn node_snapshot(&self, listeners: Vec<Url>) -> NodeSnapshot {
        NodeSnapshot {
            peer_id: self.my_peer_id,
            ipv4_addr: self.context.settings.ipv4(),
            ipv6_addr: self.context.settings.ipv6(),
            proxy_networks: self.context.settings.proxy_networks(),
            hostname: self.context.settings.hostname(),
            stun_info: self.context.settings.stun_info(),
            instance_id: self.context.settings.instance_id(),
            listeners,
            version: self.context.settings.easytier_version(),
            feature_flags: self.context.settings.feature_flags(),
            ip_list: GetIpListResponse::default(),
            public_ipv6_addr: self.get_route().get_my_public_ipv6_addr().await,
            ipv6_public_addr_prefix: self
                .context
                .settings
                .advertised_ipv6_public_addr_prefix()
                .map(|prefix| {
                    cidr::Ipv6Inet::new(prefix.first_address(), prefix.network_length()).unwrap()
                }),
        }
    }

    /// 列出当前路由条目。
    pub async fn list_route_snapshots(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }

    /// 列出通过组网可达的公网 IPv6 路由。
    pub async fn list_public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.get_route().list_public_ipv6_routes().await
    }

    /// 当前公网 IPv6 地址。
    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.get_route().get_my_public_ipv6_addr().await
    }

    /// 导出路由诊断信息。
    pub async fn dump_route(&self) -> String {
        self.get_route().dump().await
    }

    /// 查询本地公网 IPv6 信息。
    pub async fn local_public_ipv6_info(&self) -> ListPublicIpv6InfoResponse {
        self.get_route().get_local_public_ipv6_info().await
    }

    /// 读取外部网络路由详情。
    pub async fn foreign_network_route_infos(&self) -> RouteForeignNetworkInfos {
        self.get_route().list_foreign_network_info().await
    }

    /// 判断外部网络节点表是否有到指定节点的回程路由。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn foreign_network_has_gateway(
        &self,
        network_name: &str,
        peer_id: PeerId,
    ) -> Option<bool> {
        self.foreign_network_manager
            .has_gateway_for_peer(network_name, peer_id)
            .await
    }

    /// 读取外部网络及其节点信息。
    pub async fn list_foreign_network_infos(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, ForeignNetworkEntryInfo> {
        self.foreign_network_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    /// 生成外部网络路由汇总。
    pub async fn foreign_network_route_summary(&self) -> RouteForeignNetworkSummary {
        self.get_route().get_foreign_network_summary().await
    }

    /// 获取 ACL 处理统计。
    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.acl_filter.get_stats()
    }

    /// 读取外部网络转发限速器已计费的字节数；未配置时返回空值。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn foreign_forward_metered_bytes(&self, network_name: &str) -> Option<u64> {
        self.context
            .limits
            .foreign_forward_limiter(network_name)
            .map(|limiter| limiter.metered_bytes())
    }

    /// 读取实例接收限速器已计费的字节数；未配置时返回空值。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn instance_recv_metered_bytes(&self) -> Option<u64> {
        self.context
            .limits
            .recv_limiter("", false)
            .map(|limiter| limiter.metered_bytes())
    }

    pub(crate) fn dns_route_identity(&self) -> (String, Option<crate::proto::common::Ipv4Inet>) {
        (
            self.context.settings.hostname(),
            self.context.settings.ipv4().map(Into::into),
        )
    }
}
