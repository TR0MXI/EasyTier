//! 将本地节点的路由、连接与 RPC 适配为各连接器消费的接口。

use crate::peers::context::PeerContext;
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};
use url::Url;

use async_trait::async_trait;
use quanta::Instant;

use crate::{
    config::{P2pPolicyFlags, PeerId},
    foundation::task::ExternalTaskSignal,
    peers::{PeerConnId, PeerConnectionOrigin, peer_manager::PeerManagerCore},
    proto::{
        common::NatType,
        peer_rpc::{
            DirectConnectorRpc, DirectConnectorRpcClientFactory, TcpHolePunchRpc,
            TcpHolePunchRpcClientFactory, UdpHolePunchRpc, UdpHolePunchRpcClientFactory,
        },
        rpc_types::{controller::BaseController, handler::Handler},
    },
    tunnel::Tunnel,
};

use crate::connectivity::hole_punch::policy::{
    should_background_p2p_with_peer, should_try_p2p_with_peer,
};
use crate::connectivity::hole_punch::{
    HolePunchTunnelSink,
    tcp::{TcpHolePunchPeerSource, TcpPunchCandidate},
    udp::{UdpHolePunchPeerSource, UdpHolePunchRpcSource, UdpPunchCandidate},
};
use crate::connectivity::peer::{
    ConnectorRpcRegistry, DirectConnectorPeer, ManagedIpv6Lookup, ManualConnectorPeer,
};

#[async_trait]
impl UdpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        PeerManagerCore::p2p_policy_flags(self)
    }

    async fn candidates(&self) -> Vec<UdpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        self.list_route_snapshots()
            .await
            .into_iter()
            .filter_map(|route| {
                let udp_nat_type = route
                    .stun_info
                    .as_ref()
                    .map(|info| info.udp_nat_type)
                    .unwrap_or_default();
                let Ok(udp_nat_type) = crate::proto::common::NatType::try_from(udp_nat_type) else {
                    return None;
                };
                Some(UdpPunchCandidate {
                    peer_id: route.peer_id,
                    udp_nat_type,
                    feature_flag: route.feature_flag,
                    has_direct_connection: peer_map.has_peer(route.peer_id),
                    has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
                })
            })
            .collect()
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        PeerManagerCore::is_local_virtual_ip(self, ip)
    }

    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
        ManagedIpv6Lookup::is_easytier_managed_ipv6(self, ip).await
    }
}

impl UdpHolePunchRpcSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[async_trait]
impl HolePunchTunnelSink for PeerManagerCore {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, origin, None)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_tunnel_as_server_with_origin(tunnel, origin)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }
}

#[async_trait]
impl TcpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        PeerManagerCore::p2p_policy_flags(self)
    }

    fn tcp_hole_punching_disabled(&self) -> bool {
        PeerManagerCore::tcp_hole_punching_disabled(self)
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    async fn candidates(&self) -> Vec<TcpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        self.list_route_snapshots()
            .await
            .into_iter()
            .map(|route| TcpPunchCandidate {
                peer_id: route.peer_id,
                tcp_nat_type: route
                    .stun_info
                    .as_ref()
                    .map(|info| info.tcp_nat_type)
                    .and_then(|nat_type| NatType::try_from(nat_type).ok())
                    .unwrap_or(NatType::Unknown),
                feature_flag: route.feature_flag,
                has_direct_connection: peer_map.has_peer(route.peer_id),
                has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
            })
            .collect()
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<TcpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[async_trait]
impl ConnectorRpcRegistry for PeerManagerCore {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .register(service, PeerManagerCore::network_name(self));
    }

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .unregister(service, PeerManagerCore::network_name(self));
    }
}

impl ManagedIpv6Lookup for PeerManagerCore {
    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
        if self.context.is_ip_local_ipv6(ip) {
            return true;
        }
        self.route
            .list_public_ipv6_routes()
            .await
            .iter()
            .any(|route| route.address() == *ip)
    }
}

impl ManualConnectorPeer for PeerManagerCore {
    fn is_client_url_alive(&self, url: &Url) -> bool {
        self.peers.is_client_url_alive(url) || self.foreign_network_client.is_client_url_alive(url)
    }

    async fn admit_manual_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        Ok(self.add_client_tunnel(tunnel).await?)
    }
}

impl DirectConnectorPeer for PeerManagerCore {
    async fn dial_candidates(&self, allow_public_server: bool) -> Vec<PeerId> {
        let my_peer_id = self.my_peer_id();
        let policy = self.p2p_policy_flags();
        let now = Instant::now();
        self.get_route()
            .list_routes()
            .await
            .into_iter()
            .filter(|route| {
                let static_allowed = should_background_p2p_with_peer(
                    route.feature_flag.as_ref(),
                    allow_public_server,
                    policy.lazy_p2p,
                    policy.disable_p2p,
                    policy.need_p2p,
                );
                let dynamic_allowed = should_try_p2p_with_peer(
                    route.feature_flag.as_ref(),
                    allow_public_server,
                    policy.disable_p2p,
                    policy.need_p2p,
                ) && self.has_recent_traffic(route.peer_id, now);
                route.peer_id != my_peer_id
                    && (static_allowed || dynamic_allowed)
                    && !self.has_directly_connected_conn(route.peer_id)
            })
            .map(|route| route.peer_id)
            .collect()
    }
    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.p2p_demand_notify()
    }
    fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        self.has_directly_connected_conn(peer_id)
    }
    fn direct_rpc(
        &self,
        dst: PeerId,
    ) -> Box<dyn DirectConnectorRpc<Controller = BaseController> + Send + Sync> {
        self.get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                self.my_peer_id(),
                dst,
                self.network_name().to_owned(),
            )
    }
    async fn admit_direct_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        expected: PeerId,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        Ok(self
            .add_client_tunnel_with_peer_id_hint(
                tunnel,
                PeerConnectionOrigin::Direct,
                Some(expected),
            )
            .await?)
    }
    async fn close_direct_connection(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> anyhow::Result<()> {
        Ok(self.close_peer_conn(peer_id, conn_id).await?)
    }
}
