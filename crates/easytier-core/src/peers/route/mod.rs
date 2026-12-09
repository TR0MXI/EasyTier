//! 节点路由接口、OSPF 实现及路径计算所用的图算法。

pub(crate) mod graph_algo;
mod ospf;
pub(crate) use ospf::PeerRoute;
mod route_peer_wire;

#[cfg(feature = "proxy-cidr-monitor")]
use crate::foundation::time::Instant;
use cidr::Ipv4Cidr;
use cidr::Ipv6Inet;
use dashmap::DashMap;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use crate::{
    config::PeerId,
    peers::context::NetworkIdentity,
    proto::{
        core_peer::peer::{ListPublicIpv6InfoResponse, Route as CoreRoute},
        peer_rpc::{
            ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, PeerIdentityType,
            RouteForeignNetworkInfos, RouteForeignNetworkSummary, RoutePeerInfo,
        },
    },
};

#[derive(Clone, Debug, Default)]
pub enum NextHopPolicy {
    #[default]
    LeastHop,
    LeastCost,
}

pub(crate) fn forwarded_next_hop_policy(
    header: Option<&crate::packet::PeerManagerHeader>,
) -> NextHopPolicy {
    if header.is_some_and(|hdr| hdr.is_latency_first() && hdr.forward_counter <= 2) {
        NextHopPolicy::LeastCost
    } else {
        NextHopPolicy::LeastHop
    }
}

pub type ForeignNetworkRouteInfoMap =
    DashMap<ForeignNetworkRouteInfoKey, ForeignNetworkRouteInfoEntry>;

#[async_trait::async_trait]
pub trait RouteInterface {
    async fn list_peers(&self) -> Vec<PeerId>;
    fn need_periodic_requery_peers(&self) -> bool {
        false
    }
    async fn close_peer(&self, _peer_id: PeerId) {}
    async fn get_peer_public_key(&self, _peer_id: PeerId) -> Option<Vec<u8>> {
        None
    }
    async fn get_peer_identity_type(&self, _peer_id: PeerId) -> Option<PeerIdentityType> {
        None
    }
    /// Resolve a current adjacency for inbound route sync. Topology snapshots can lag disconnects.
    async fn route_sync_identity(
        &self,
        peer_id: PeerId,
    ) -> Option<(PeerIdentityType, Option<Vec<u8>>)> {
        if !self.list_peers().await.contains(&peer_id) {
            return None;
        }
        let identity = self
            .get_peer_identity_type(peer_id)
            .await
            .unwrap_or(PeerIdentityType::Admin);
        let key = if identity == PeerIdentityType::Credential {
            self.get_peer_public_key(peer_id).await
        } else {
            None
        };
        Some((identity, key))
    }
    async fn list_foreign_networks(&self) -> ForeignNetworkRouteInfoMap {
        DashMap::new()
    }
}

pub type RouteInterfaceBox = Box<dyn RouteInterface + Send + Sync>;

#[auto_impl::auto_impl(Box , &mut)]
pub trait RouteCostCalculatorInterface: Send + Sync {
    fn begin_update(&mut self) {}

    fn calculate_cost(&self, _src: PeerId, _dst: PeerId) -> i32 {
        1
    }

    /// 指定有向边是否已知处于劣化状态（连续超时或高丢包重连考察期）。
    fn is_edge_degraded(&self, _src: PeerId, _dst: PeerId) -> bool {
        false
    }

    fn need_update(&self) -> bool {
        false
    }
}

#[derive(Clone, Debug, Default)]
pub struct DefaultRouteCostCalculator;

impl RouteCostCalculatorInterface for DefaultRouteCostCalculator {}

pub type RouteCostCalculator = Box<dyn RouteCostCalculatorInterface>;

#[async_trait::async_trait]
#[auto_impl::auto_impl(Box, Arc)]
pub trait Route {
    async fn open(&self, interface: RouteInterfaceBox) -> Result<u8, ()>;
    async fn close(&self);

    fn get_next_hop(&self, peer_id: PeerId) -> Option<PeerId>;
    fn get_next_hop_with_policy(&self, peer_id: PeerId, _policy: NextHopPolicy) -> Option<PeerId> {
        self.get_next_hop(peer_id)
    }
    /// 指示路由表是否已将到 `peer_id` 的直连标记为退化或单向失效（应绕开直连快捷路径优先走路由表）。
    fn should_avoid_direct(&self, _peer_id: PeerId) -> bool {
        false
    }

    async fn list_routes(&self) -> Vec<CoreRoute>;

    fn list_broadcast_peer_ids(&self, _ipv4_only: bool) -> Vec<PeerId> {
        Vec::new()
    }

    fn is_public_server(&self, _peer_id: PeerId) -> Option<bool> {
        None
    }

    /// 返回当前可达非公共服务器节点与本节点中的最小 PeerId；路由表为空时返回 None。
    fn min_non_public_peer_id(&self) -> Option<PeerId> {
        None
    }

    // TODO：重构路由管理时移除此接口。
    async fn list_proxy_cidrs(&self) -> BTreeSet<Ipv4Cidr>;

    async fn list_public_ipv6_routes(&self) -> BTreeSet<Ipv6Inet> {
        BTreeSet::new()
    }

    async fn get_my_public_ipv6_addr(&self) -> Option<Ipv6Inet> {
        None
    }

    fn get_public_ipv6_gateway_peer_id(&self) -> Option<PeerId> {
        None
    }

    async fn get_local_public_ipv6_info(&self) -> ListPublicIpv6InfoResponse {
        ListPublicIpv6InfoResponse::default()
    }

    fn get_peer_id_by_ipv4(&self, _ipv4: &Ipv4Addr) -> Option<PeerId> {
        None
    }

    fn get_peer_id_by_ipv6(&self, _ipv6: &Ipv6Addr) -> Option<PeerId> {
        None
    }

    #[cfg(feature = "proxy-packet")]
    fn get_peer_id_by_ip(&self, ip: &std::net::IpAddr) -> Option<PeerId> {
        match ip {
            std::net::IpAddr::V4(v4) => self.get_peer_id_by_ipv4(v4),
            std::net::IpAddr::V6(v6) => self.get_peer_id_by_ipv6(v6),
        }
    }

    async fn list_peers_own_foreign_network(
        &self,
        _network_identity: &NetworkIdentity,
    ) -> Vec<PeerId> {
        vec![]
    }

    async fn list_foreign_network_info(&self) -> RouteForeignNetworkInfos {
        Default::default()
    }

    async fn get_foreign_network_summary(&self) -> RouteForeignNetworkSummary {
        Default::default()
    }

    // 本节点在外部网络与本地网络使用不同的标识，此处取得本地网络中的标识。
    fn get_origin_my_peer_id(
        &self,
        _network_name: &str,
        _foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        None
    }

    async fn set_route_cost_fn(&self, _cost_fn: RouteCostCalculator) {}

    async fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo>;

    #[cfg(feature = "proxy-cidr-monitor")]
    async fn get_peer_info_last_update_time(&self) -> Instant;

    fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>>;

    async fn refresh_acl_groups(&self) {}

    #[cfg(feature = "proxy-packet")]
    fn get_peer_groups_by_ip(&self, ip: &std::net::IpAddr) -> Arc<Vec<String>> {
        match self.get_peer_id_by_ip(ip) {
            Some(peer_id) => self.get_peer_groups(peer_id),
            None => Arc::new(Vec::new()),
        }
    }

    async fn dump(&self) -> String {
        "this route implementation does not support dump".to_string()
    }
}

pub type ArcRoute = Arc<dyn Route + Send + Sync>;

pub(crate) struct DisabledRoute;

#[async_trait::async_trait]
impl Route for DisabledRoute {
    async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
        panic!("mock route")
    }

    async fn close(&self) {
        panic!("mock route")
    }

    fn get_next_hop(&self, _peer_id: PeerId) -> Option<PeerId> {
        panic!("mock route")
    }

    async fn list_routes(&self) -> Vec<CoreRoute> {
        panic!("mock route")
    }

    async fn list_proxy_cidrs(&self) -> BTreeSet<Ipv4Cidr> {
        unimplemented!()
    }

    async fn list_public_ipv6_routes(&self) -> BTreeSet<Ipv6Inet> {
        unimplemented!()
    }

    async fn get_my_public_ipv6_addr(&self) -> Option<Ipv6Inet> {
        panic!("mock route")
    }

    async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
        panic!("mock route")
    }

    #[cfg(feature = "proxy-cidr-monitor")]
    async fn get_peer_info_last_update_time(&self) -> Instant {
        panic!("mock route")
    }

    fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
        panic!("mock route")
    }
}
