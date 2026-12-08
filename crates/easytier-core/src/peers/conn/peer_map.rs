use crate::events::{CoreEvent, CoreEventSink};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use arc_swap::ArcSwap;
use dashmap::{DashMap, DashSet};
use parking_lot::Mutex;

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::ZCPacket,
    peers::{
        context::{CorePeerContext, NetworkIdentity},
        error::Error,
        util::shrink_dashmap,
    },
    proto::{
        core_peer::peer::{PeerConnInfo, Route as CoreRoute},
        peer_rpc::{
            DirectConnectedPeerInfo, PeerIdentityType, PeerInfoForGlobalMap, RoutePeerInfo,
        },
    },
    tunnel::TunnelError,
};

use super::{
    peer::{FlapProbationMap, Peer},
    peer_conn::PeerConn,
    peer_conn_ping::FLAP_PROBATION_PROBES,
};
use crate::config::PeerConnId;
use crate::foundation::{RapidDashMap, time::Instant};
use crate::peers::{
    PacketRecvChan,
    recv_queue::PeerDataWorkers,
    route::{ArcRoute, NextHopPolicy},
};

pub struct PeerMap {
    context: Arc<CorePeerContext>,
    my_peer_id: PeerId,
    peer_map: DashMap<PeerId, Arc<Peer>>,
    packet_send: PacketRecvChan,
    data_workers: Option<Arc<PeerDataWorkers>>,
    // 握手结束后，仅在发布或移除节点时持有此锁。
    membership: Mutex<()>,
    routes: ArcSwap<Vec<ArcRoute>>,
    alive_client_urls: Arc<Mutex<HashMap<url::Url, HashSet<PeerConnId>>>>,
    empty_peer_notify: Arc<tokio::sync::Notify>,
    local_loopback_permits: Arc<tokio::sync::Semaphore>,
    flap_probation: FlapProbationMap,
}

impl PeerMap {
    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> PacketRecvChan {
        self.packet_send.clone()
    }

    pub(crate) fn new(
        packet_send: PacketRecvChan,
        context: Arc<CorePeerContext>,
        my_peer_id: PeerId,
    ) -> Self {
        PeerMap {
            context,
            my_peer_id,
            peer_map: DashMap::with_shard_amount(small_map_shard_amount()),
            packet_send,
            data_workers: None,
            membership: Mutex::new(()),
            routes: ArcSwap::new(Arc::new(Vec::new())),
            alive_client_urls: Arc::new(Mutex::new(HashMap::new())),
            empty_peer_notify: Arc::new(tokio::sync::Notify::new()),
            local_loopback_permits: Arc::new(tokio::sync::Semaphore::new(16)),
            flap_probation: Arc::new(RapidDashMap::with_hasher_and_shard_amount(
                Default::default(),
                small_map_shard_amount(),
            )),
        }
    }

    pub(in crate::peers) fn with_data_workers(mut self, queues: Arc<PeerDataWorkers>) -> Self {
        self.data_workers = Some(queues);
        self
    }

    pub async fn add_new_peer_conn(&self, mut peer_conn: PeerConn) -> Result<(), Error> {
        peer_conn.set_network_queue_slots(self.context.traffic.send_queue_slots());
        peer_conn.set_send_queue_full_counter(self.context.traffic.send_queue_full_counter());
        let _ = self.maintain_alive_client_urls(&peer_conn);
        let peer_id = peer_conn.get_peer_id();
        // 仅对该对端近期因连续超时或高丢包断连后重建的新连接启用考察期；普通健康用户零开销。
        if let Some(until) = self.flap_probation.get(&peer_id).map(|v| *v) {
            if Instant::now() < until {
                peer_conn.start_probation(FLAP_PROBATION_PROBES);
            } else {
                self.flap_probation.remove(&peer_id);
            }
        }
        let _membership = self.membership.lock();
        if let Some(peer) = self.get_peer_by_id(peer_id) {
            peer.add_peer_conn(peer_conn)?;
        } else {
            let peer = Peer::new(
                peer_id,
                self.packet_send.clone(),
                self.data_workers
                    .as_ref()
                    .map(|workers| workers.open_queue()),
                self.context.events.clone(),
                Some(self.empty_peer_notify.clone()),
                Some(self.flap_probation.clone()),
            );
            peer.add_peer_conn(peer_conn)?;
            self.peer_map.insert(peer_id, Arc::new(peer));
            self.context.events.emit(CoreEvent::PeerAdded(peer_id));
        }
        Ok(())
    }

    fn maintain_alive_client_urls(&self, peer_conn: &PeerConn) -> Option<()> {
        let conn_info = peer_conn.get_conn_info();
        if !conn_info.is_client {
            return None;
        }

        let close_notifier = peer_conn.get_close_notifier();
        let alive_conns_weak = Arc::downgrade(&self.alive_client_urls);
        let conn_id = close_notifier.get_conn_id();
        let alive_client_url: url::Url = conn_info.tunnel?.remote_addr?.into();
        self.alive_client_urls
            .lock()
            .entry(alive_client_url.clone())
            .or_default()
            .insert(conn_id);

        tokio::spawn(async move {
            if let Some(mut waiter) = close_notifier.get_waiter() {
                let _ = waiter.recv().await;
            }
            let Some(alive_conns) = alive_conns_weak.upgrade() else {
                return;
            };
            let mut guard = alive_conns.lock();
            if let Some(conn_ids) = guard.get_mut(&alive_client_url) {
                conn_ids.retain(|id| id != &conn_id);
                if conn_ids.is_empty() {
                    guard.remove(&alive_client_url);
                }
            }
            let alive_conn_count = guard.len();
            drop(guard);
            tracing::debug!(
                ?conn_id,
                "peer conn is closed, current alive conns: {}",
                alive_conn_count
            );
        });

        Some(())
    }

    pub fn is_client_url_alive(&self, url: &url::Url) -> bool {
        self.alive_client_urls.lock().contains_key(url)
    }

    pub fn get_peer_by_id(&self, peer_id: PeerId) -> Option<Arc<Peer>> {
        self.peer_map.get(&peer_id).map(|v| v.clone())
    }

    pub fn get_directly_connections_by_peer_id(&self, peer_id: PeerId) -> DashSet<uuid::Uuid> {
        if let Some(peer) = self.get_peer_by_id(peer_id) {
            return peer.get_directly_connections();
        }

        DashSet::new()
    }

    pub fn has_peer(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id || self.peer_map.contains_key(&peer_id)
    }

    /// 无锁快路径检查目标节点是否存在至少一条存活连接（本节点始终返回 `true`）。
    pub fn has_live_peer(&self, peer_id: PeerId) -> bool {
        if peer_id == self.my_peer_id {
            return true;
        }
        self.peer_map
            .get(&peer_id)
            .is_some_and(|peer| peer.has_live_conns())
    }

    pub(crate) async fn wait_empty_peer_notify(&self) {
        self.empty_peer_notify.notified().await;
    }

    pub(crate) fn has_direct_attached_peer(&self, peer_id: PeerId) -> bool {
        self.get_peer_by_id(peer_id)
            .is_some_and(|peer| peer.has_direct_attached_conn())
    }

    pub(crate) fn is_self(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id
    }

    pub(crate) fn send_msg_to_self_with_ingress(
        &self,
        msg: ZCPacket,
        ingress: crate::peers::PeerPacketIngress,
    ) {
        match self.packet_send.try_send_packet_with_ingress(msg, ingress) {
            crate::peers::TrySendPacketResult::Sent => {}
            crate::peers::TrySendPacketResult::Full(msg) => {
                // 控制面已有独立 64 槽通道；仅在极端拥塞下允许最多 16 个有界异步回环任务，防止无界 spawn。
                if let Ok(permit) = self.local_loopback_permits.clone().try_acquire_owned() {
                    let packet_send = self.packet_send.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = packet_send.send_with_ingress(msg, ingress).await {
                            tracing::error!(?err, "send msg to self failed");
                        }
                    });
                } else {
                    tracing::warn!("dropping local loopback packet: queue and fallback saturated");
                }
            }
            crate::peers::TrySendPacketResult::Closed => {
                tracing::error!("send msg to self failed: channel closed");
            }
        }
    }

    pub async fn send_msg_directly(&self, msg: ZCPacket, dst_peer_id: PeerId) -> Result<(), Error> {
        if dst_peer_id == self.my_peer_id {
            self.send_msg_to_self_with_ingress(msg, crate::peers::PeerPacketIngress::Local);
            return Ok(());
        }

        match self.get_peer_by_id(dst_peer_id) {
            Some(peer) => {
                peer.send_msg(msg).await?;
            }
            None => {
                tracing::error!("no peer for dst_peer_id: {}", dst_peer_id);
                return Err(Error::RouteError(Some(format!(
                    "peer map sengmsg directly no connected dst_peer_id: {}",
                    dst_peer_id
                ))));
            }
        }

        Ok(())
    }

    pub fn should_avoid_direct(&self, dst_peer_id: PeerId) -> bool {
        self.routes
            .load()
            .iter()
            .any(|route| route.should_avoid_direct(dst_peer_id))
    }

    pub fn get_gateway_peer_id(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<PeerId> {
        if dst_peer_id == self.my_peer_id {
            return Some(dst_peer_id);
        }

        if matches!(policy, NextHopPolicy::LeastHop)
            && !self.should_avoid_direct(dst_peer_id)
            && self
                .get_peer_by_id(dst_peer_id)
                .is_some_and(|peer| peer.has_healthy_ready_conns())
        {
            return Some(dst_peer_id);
        }

        let routes = self.routes.load();
        for route in routes.iter() {
            if let Some(gateway_peer_id) =
                route.get_next_hop_with_policy(dst_peer_id, policy.clone())
            {
                // 外部网络的网关节点可能没有直连本节点。
                return Some(gateway_peer_id);
            }
        }

        None
    }

    pub async fn list_peers_own_foreign_network(
        &self,
        network_identity: &NetworkIdentity,
    ) -> Vec<PeerId> {
        let routes = self.routes.load_full();
        let mut ret = Vec::new();
        for route in routes.iter() {
            let peers = route.list_peers_own_foreign_network(network_identity).await;
            ret.extend(peers);
        }
        ret
    }

    pub async fn send_msg(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(gateway_peer_id) = self.get_gateway_peer_id(dst_peer_id, policy) else {
            return Err(Error::RouteError(Some(format!(
                "peer map sengmsg no gateway for dst_peer_id: {}",
                dst_peer_id
            ))));
        };

        self.send_msg_directly(msg, gateway_peer_id).await?;
        Ok(())
    }

    pub fn get_peer_id_by_ipv4(&self, ipv4: &Ipv4Addr) -> Option<PeerId> {
        self.routes
            .load()
            .iter()
            .find_map(|route| route.get_peer_id_by_ipv4(ipv4))
    }

    pub fn get_peer_id_by_ipv6(&self, ipv6: &Ipv6Addr) -> Option<PeerId> {
        self.routes
            .load()
            .iter()
            .find_map(|route| route.get_peer_id_by_ipv6(ipv6))
    }

    pub fn is_public_server(&self, peer_id: PeerId) -> Option<bool> {
        self.routes
            .load()
            .iter()
            .find_map(|route| route.is_public_server(peer_id))
    }

    pub fn list_broadcast_peer_ids(&self, ipv4_only: bool) -> Vec<PeerId> {
        self.routes
            .load()
            .first()
            .map(|route| route.list_broadcast_peer_ids(ipv4_only))
            .unwrap_or_default()
    }

    pub async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        let routes = self.routes.load_full();
        for route in routes.iter() {
            if let Some(info) = route.get_peer_info(peer_id).await {
                return Some(info);
            }
        }
        None
    }

    pub fn get_origin_my_peer_id(
        &self,
        network_name: &str,
        foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        self.routes
            .load()
            .iter()
            .find_map(|route| route.get_origin_my_peer_id(network_name, foreign_my_peer_id))
    }

    pub fn is_empty(&self) -> bool {
        self.peer_map.is_empty()
    }

    pub fn list_peers(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            let peer_id = item.key();
            ret.push(*peer_id);
        }
        ret
    }

    pub async fn list_peers_with_conn(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            if item.value().has_live_conns() {
                ret.push(*item.key());
            }
        }
        ret
    }

    pub async fn list_peer_conns(&self, peer_id: PeerId) -> Option<Vec<PeerConnInfo>> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            Some(p.list_peer_conns().await)
        } else {
            None
        }
    }

    pub async fn get_peer_default_conn_id(&self, peer_id: PeerId) -> Option<PeerConnId> {
        self.get_peer_by_id(peer_id)
            .map(|p| p.get_default_conn_id())
    }

    pub fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_identity_type())
    }

    pub fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_public_key())
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            p.close_peer_conn(conn_id).await
        } else {
            Err(Error::NotFound)
        }
    }

    pub async fn close_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        self.remove_peer(peer_id, false);
        Ok(())
    }

    fn remove_peer(&self, peer_id: PeerId, only_if_empty: bool) {
        let membership = self.membership.lock();
        if only_if_empty
            && self
                .get_peer_by_id(peer_id)
                .is_none_or(|peer| peer.has_live_conns())
        {
            return;
        }
        let remove_ret = self.peer_map.remove(&peer_id);
        if let Some((_, peer)) = &remove_ret {
            peer.close_receive_queue();
        }
        self.context.events.emit(CoreEvent::PeerRemoved(peer_id));
        drop(membership);
        // 在成员锁外收缩映射并释放已移除的节点。
        shrink_dashmap(&self.peer_map, None);
        tracing::info!(
            ?peer_id,
            has_old_value = ?remove_ret.is_some(),
            peer_ref_counter = ?remove_ret.map(|v| Arc::strong_count(&v.1)),
            "peer is closed"
        );
    }

    pub async fn add_route(&self, route: ArcRoute) {
        self.routes.rcu(move |existing| {
            let mut next = Vec::with_capacity(existing.len() + 1);
            next.push(route.clone());
            next.extend(existing.iter().cloned());
            next
        });
    }

    pub(crate) async fn clear_resources(&self) {
        for peer_id in self.list_peers() {
            let _ = self.close_peer(peer_id).await;
        }
        let routes = self.routes.swap(Arc::new(Vec::new()));
        for route in routes.iter() {
            route.close().await;
        }
        self.alive_client_urls.lock().clear();
    }

    pub async fn clean_peer_without_conn(&self) {
        for peer_id in self.list_peers() {
            let Some(peer) = self.get_peer_by_id(peer_id) else {
                continue;
            };
            if !peer.prune_closed_conns_and_is_empty().await {
                continue;
            }
            // 异步存活检查后可能有新连接到达。
            self.remove_peer(peer_id, true);
        }
    }

    pub async fn list_route_infos(&self) -> Vec<CoreRoute> {
        let routes = self.routes.load_full();
        if let Some(route) = routes.first() {
            return route.list_routes().await;
        }
        vec![]
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    /// 返回到本地直连对端的实时有效延迟（毫秒，计入丢包、考察期与连续超时惩罚）。
    pub(crate) fn local_direct_cost(&self, dst: PeerId) -> Option<i32> {
        self.get_peer_by_id(dst)
            .and_then(|peer| peer.best_effective_latency_ms())
    }

    /// 本地直连至 `dst` 的全部存活连接是否均已劣化（连续超时或处于高丢包重连考察期）。
    pub(crate) fn is_local_direct_degraded(&self, dst: PeerId) -> bool {
        self.get_peer_by_id(dst)
            .is_some_and(|peer| peer.is_all_conns_degraded())
    }
}

impl Drop for PeerMap {
    fn drop(&mut self) {
        tracing::debug!(
            self.my_peer_id,
            network = ?self.context.settings.network_identity(),
            "PeerMap is dropped"
        );
    }
}

/// 将多个节点表中的直连对端合并为节点中心报告，每个对端保留最低的有效延迟（折算丢包与连续超时惩罚，兼容原版 `latency_ms`）。
pub(crate) async fn direct_peer_info(peer_maps: &[Arc<PeerMap>]) -> PeerInfoForGlobalMap {
    let mut peers = BTreeSet::new();
    for peer_map in peer_maps {
        peers.extend(peer_map.list_peers());
    }

    let mut ret = PeerInfoForGlobalMap::default();
    for peer in peers {
        let mut effective_ms = None;
        for peer_map in peer_maps {
            if let Some(cost_ms) = peer_map.local_direct_cost(peer) {
                effective_ms = Some(effective_ms.map_or(cost_ms, |cur: i32| cur.min(cost_ms)));
            }
        }
        let Some(latency_ms) = effective_ms else {
            continue;
        };

        ret.direct_peers
            .insert(peer, DirectConnectedPeerInfo { latency_ms });
    }
    ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::{FlowKey, PacketType},
        peers::{
            conn::peer_session::PeerSessionStore,
            foreign_network::client::ForeignNetworkClient,
            foreign_network::relay_transport::new_relay_peer_map,
            packet_recv_chan_with_capacity,
            peer_manager::send_msg_internal,
            recv_packet_envelope_from_chan,
            route::{Route, RouteInterfaceBox},
            test_support::TestPeerConfig,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };
    use std::time::Duration;

    struct TestRelayRoute;

    #[async_trait::async_trait]
    impl Route for TestRelayRoute {
        async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }

        async fn close(&self) {}

        fn get_next_hop(&self, peer_id: PeerId) -> Option<PeerId> {
            (peer_id == 2).then_some(3)
        }

        async fn list_routes(&self) -> Vec<CoreRoute> {
            Vec::new()
        }

        async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
            BTreeSet::new()
        }

        async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            None
        }

        async fn get_peer_info_last_update_time(&self) -> crate::foundation::time::Instant {
            crate::foundation::time::Instant::now()
        }

        fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
            Arc::new(Vec::new())
        }
    }

    #[tokio::test]
    async fn empty_peer_uses_relay_before_periodic_cleanup() {
        let context: Arc<CorePeerContext> = Arc::new(TestPeerConfig::default().build());
        let (sender, _receiver) = packet_recv_chan_with_capacity(128);
        let peers = Arc::new(PeerMap::new(sender.clone(), context.clone(), 1));
        let foreign = Arc::new(ForeignNetworkClient::new(context.clone(), sender, 1));
        let sessions = Arc::new(PeerSessionStore::new());
        let relay = new_relay_peer_map(
            peers.clone(),
            Some(foreign.clone()),
            context.clone(),
            1,
            sessions.clone(),
        );
        peers.add_route(Arc::new(TestRelayRoute)).await;

        let (sender, mut receiver) = packet_recv_chan_with_capacity(128);
        let mut remote_conns = Vec::new();
        let mut direct_conn_ids = Vec::new();
        for peer_id in [2, 3] {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
            let mut server = PeerConn::new(peer_id, context.clone(), right, sessions.clone());
            let (left, right) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            left.unwrap();
            right.unwrap();
            server.start_recv_loop(sender.clone()).await;
            direct_conn_ids.push(client.get_conn_id());
            peers.add_new_peer_conn(client).await.unwrap();
            remote_conns.push(server);
        }

        for (direct, next_hop, remote_index) in [(true, 2, 0), (false, 3, 1)] {
            if !direct {
                peers.close_peer_conn(2, &direct_conn_ids[0]).await.unwrap();
                tokio::time::timeout(Duration::from_secs(1), async {
                    while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                // 此处没有定时清理，保留映射中的空节点。
                assert!(peers.has_peer(2));
            }
            assert_eq!(
                peers.get_gateway_peer_id(2, NextHopPolicy::LeastHop),
                Some(next_hop)
            );
            for flow_key in [
                None,
                Some(FlowKey {
                    src: ([10, 0, 0, 1], 1234).into(),
                    dst: ([10, 0, 0, 2], 5000).into(),
                    protocol: 6,
                }),
            ] {
                for p2p_only in [true, false] {
                    let mut packet = ZCPacket::new_with_payload(b"business data");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    packet.flow_key = flow_key;
                    let result =
                        send_msg_internal(&peers, &foreign, &relay, None, packet, 2, p2p_only)
                            .await;
                    if !direct && p2p_only {
                        assert!(matches!(result, Err(Error::PeerNoConnectionError(2))));
                        continue;
                    }
                    result.unwrap();
                    let envelope = tokio::time::timeout(
                        Duration::from_secs(1),
                        recv_packet_envelope_from_chan(&mut receiver),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    let (packet, ingress) = envelope.into_parts();
                    assert_eq!(packet.payload(), b"business data");
                    assert_eq!(
                        ingress.peer_connection().unwrap().1,
                        remote_conns[remote_index].get_conn_id()
                    );
                }
            }
        }
    }

    #[test]
    fn unmeasured_and_sub_millisecond_link_quality_snapshots_report_expected_latency() {
        use crate::peers::conn::selection::LinkQualitySnapshot;

        let unmeasured = LinkQualitySnapshot::default();
        assert_eq!(unmeasured.effective_latency_ms(), None);

        let sub_ms = LinkQualitySnapshot {
            srtt_us: 400,
            rttvar_us: 50,
            min_rtt_us: 400,
            ..Default::default()
        };
        assert_eq!(sub_ms.effective_latency_ms(), Some(1));
    }
}
