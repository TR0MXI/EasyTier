//! 网卡出站和代理流量的目的节点选择、封装与转发。

use super::PeerManagerCore;
#[cfg(any(feature = "vpn-portal", test))]
use super::PeerPacketBinding;
#[cfg(test)]
use super::{BoxNicPacketFilter, PipelineEntry};
use crate::foundation::task::ExternalTaskSignal;
use crate::foundation::time::Instant;
#[cfg(any(feature = "vpn-portal", test))]
use crate::host::packet::HostPacketSender;
use anyhow::Context as _;
use arc_swap::ArcSwap;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

enum DstPeers {
    Empty,
    One(PeerId),
    Many(Vec<PeerId>),
}

impl DstPeers {
    #[inline]
    fn as_slice(&self) -> &[PeerId] {
        match self {
            DstPeers::Empty => &[],
            DstPeers::One(peer) => std::slice::from_ref(peer),
            DstPeers::Many(peers) => peers.as_slice(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            DstPeers::Empty => true,
            DstPeers::One(_) => false,
            DstPeers::Many(peers) => peers.is_empty(),
        }
    }

    #[inline]
    fn push(&mut self, peer: PeerId) {
        match self {
            DstPeers::Empty => *self = DstPeers::One(peer),
            DstPeers::One(first) => *self = DstPeers::Many(vec![*first, peer]),
            DstPeers::Many(peers) => peers.push(peer),
        }
    }

    #[cfg(any(feature = "proxy-smoltcp-stack", feature = "test-utils", test))]
    fn into_vec(self) -> Vec<PeerId> {
        match self {
            DstPeers::Empty => Vec::new(),
            DstPeers::One(peer) => vec![peer],
            DstPeers::Many(peers) => peers,
        }
    }
}

use super::{
    PeerManagerTrafficCounters, RecentTrafficTracker, get_next_hop_policy,
    pipeline::{self, NicPacketPipeline},
    should_mark_recent_traffic_for_fanout,
};
use crate::peers::route::NextHopPolicy;
use crate::{
    config::{PeerId, peers::HostRoutingPolicy},
    packet::{CompressorAlgo, PacketType, ZCPacket, compressor::DefaultCompressor},
    peers::{
        acl::AclFilter,
        conn::peer_map::PeerMap,
        context::{PeerPacketPolicy, PeerSettings},
        error::Error,
        foreign_network::client::ForeignNetworkClient,
        relay_peer_map::RelayPeerMap,
        route::ArcRoute,
        traffic_metrics::TrafficMetricRecorder,
    },
    tunnel::{TunnelError, encrypt::Encryptor},
};

#[derive(Clone)]
pub(super) struct PeerPacketEncoding {
    pub(super) encryptor: Arc<dyn Encryptor>,
    pub(super) data_compress_algo: CompressorAlgo,
    pub(super) is_secure_mode_enabled: bool,
}

impl PeerPacketEncoding {
    pub(super) fn encode(&self, msg: &mut ZCPacket) -> Result<(), Error> {
        let compressor = DefaultCompressor {};
        compressor
            .compress(msg, self.data_compress_algo)
            .with_context(|| "compress failed")?;
        if !self.is_secure_mode_enabled {
            self.encryptor
                .encrypt(msg)
                .with_context(|| "encrypt failed")?;
        }
        Ok(())
    }
}

/// 节点的数据包接口。网关持有此接口时不持有节点管理器、准入服务或维护任务。
pub(crate) struct PeerPacketIo {
    pub(super) peer_packet_process_pipeline: pipeline::PeerPacketPipeline,
    pub(super) nic_channel: crate::host::packet::HostPacketSender,
    pub(super) my_peer_id: PeerId,
    pub(super) settings: Arc<PeerSettings>,
    pub(super) host_routing: HostRoutingPolicy,
    pub(super) peers: Arc<PeerMap>,
    pub(super) route: ArcRoute,
    pub(super) foreign_network_client: Arc<ForeignNetworkClient>,
    pub(super) relay_peer_map: Arc<RelayPeerMap>,
    pub(super) nic_packet_process_pipeline: NicPacketPipeline,
    pub(super) encoding: PeerPacketEncoding,
    pub(super) exit_nodes: Arc<ArcSwap<Vec<IpAddr>>>,
    pub(super) recent_traffic: RecentTrafficTracker,
    pub(super) traffic_metrics: Arc<TrafficMetricRecorder>,
    pub(super) acl_filter: Arc<AclFilter>,
    pub(super) counters: PeerManagerTrafficCounters,
}

impl PeerPacketIo {
    pub(crate) fn register_peer_filter(
        &self,
        filter: Arc<dyn crate::peers::PeerPacketFilter + Send + Sync>,
    ) -> pipeline::PipelineRegistrationGuard {
        pipeline::register(&self.peer_packet_process_pipeline, filter)
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn register_nic_filter(
        &self,
        filter: Arc<dyn crate::peers::NicPacketFilter + Send + Sync>,
    ) -> pipeline::PipelineRegistrationGuard {
        pipeline::register(&self.nic_packet_process_pipeline, filter)
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn nic_sender(&self) -> &crate::host::packet::HostPacketSender {
        &self.nic_channel
    }

    pub(crate) fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    pub(crate) fn effective_overlay_mtu(&self) -> u16 {
        self.settings.effective_overlay_mtu()
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.settings.is_ip_local_virtual_ip(ip)
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) async fn peer_for_ipv4(&self, ip: &Ipv4Addr) -> Option<PeerId> {
        self.peers.get_peer_id_by_ipv4(ip)
    }

    fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    fn mark_recent_traffic_with_policy(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) {
        self.recent_traffic.mark(
            dst_peer_id,
            packet_policy.disable_p2p,
            packet_policy.lazy_p2p,
            |peer_id| self.has_directly_connected_conn(peer_id),
        );
    }

    async fn run_nic_packet_process_pipeline(&self, mut data: ZCPacket) -> Option<ZCPacket> {
        // 本地网卡发出的包也要经过 ACL；拒绝时立即结束处理。
        if !self.acl_filter.process_packet_with_acl(
            &data,
            false,
            || None,
            |_| false,
            self.route.as_ref(),
        ) {
            return None;
        }

        // 对出站 IPv4/IPv6 TCP SYN/SYN-ACK 自动执行 MSS Clamping，防止子网代理/PPPoE/动态 FEC 触发 PMTUD 黑洞。
        crate::packet::mss::clamp_tcp_mss_in_place(
            data.mut_payload(),
            self.effective_overlay_mtu(),
        );

        let mut async_from = None;
        {
            let pipelines = self.nic_packet_process_pipeline.load();
            if pipelines.is_empty() {
                return Some(data);
            }
            for (index, pipeline) in pipelines.iter().enumerate().rev() {
                let Some(filter) = pipeline.filter_if_active() else {
                    continue;
                };
                match pipeline.sync_mode() {
                    crate::peers::FilterSyncMode::SyncOnly => {
                        data = filter.process_nic_packet_sync(data)?;
                    }
                    crate::peers::FilterSyncMode::SkipCheck => {
                        if !filter.should_skip_nic_packet(&data) {
                            async_from = Some((Arc::clone(&*pipelines), index));
                            break;
                        }
                    }
                    crate::peers::FilterSyncMode::Async => {
                        async_from = Some((Arc::clone(&*pipelines), index));
                        break;
                    }
                }
            }
        }

        if let Some((pipelines, start_index)) = async_from {
            for (offset, pipeline) in pipelines[..=start_index].iter().rev().enumerate() {
                let Some(filter) = pipeline.filter_if_active() else {
                    continue;
                };
                if offset == 0 {
                    data = filter.try_process_packet_from_nic(data).await?;
                } else {
                    match pipeline.sync_mode() {
                        crate::peers::FilterSyncMode::SyncOnly => {
                            data = filter.process_nic_packet_sync(data)?;
                        }
                        crate::peers::FilterSyncMode::SkipCheck => {
                            if !filter.should_skip_nic_packet(&data) {
                                data = filter.try_process_packet_from_nic(data).await?;
                            }
                        }
                        crate::peers::FilterSyncMode::Async => {
                            data = filter.try_process_packet_from_nic(data).await?;
                        }
                    }
                }
            }
        }

        Some(data)
    }

    fn check_p2p_only_before_send(
        &self,
        dst_peer_id: PeerId,
        packet_policy: PeerPacketPolicy,
    ) -> Result<(), Error> {
        if packet_policy.p2p_only && !self.peers.has_peer(dst_peer_id) {
            return Err(Error::RouteError(None));
        }
        Ok(())
    }

    #[cfg(feature = "proxy-packet")]
    async fn check_allow_wrapped_proxy_to_dst(
        &self,
        dst_ip: &IpAddr,
        dst_allows_input: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
        next_hop_disables_relay: impl Fn(crate::proto::common::PeerFeatureFlag) -> bool,
    ) -> bool {
        let Some(dst_peer_id) = self.route.get_peer_id_by_ip(dst_ip) else {
            return false;
        };
        let Some(peer_info) = self.route.get_peer_info(dst_peer_id).await else {
            return false;
        };

        if !peer_info
            .feature_flag
            .map(dst_allows_input)
            .unwrap_or(false)
        {
            return false;
        }

        let next_hop_policy = get_next_hop_policy(self.settings.packet_policy().latency_first);
        let Some(next_hop_id) = self
            .route
            .get_next_hop_with_policy(dst_peer_id, next_hop_policy)
        else {
            return false;
        };

        if next_hop_id == dst_peer_id {
            return true;
        }

        let Some(next_hop_info) = self.route.get_peer_info(next_hop_id).await else {
            return false;
        };

        !next_hop_info
            .feature_flag
            .map(next_hop_disables_relay)
            .unwrap_or(false)
    }

    #[cfg(feature = "proxy-packet")]
    pub async fn check_allow_kcp_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.kcp_input,
            |feature_flag| feature_flag.no_relay_kcp,
        )
        .await
    }

    #[cfg(feature = "proxy-packet")]
    pub async fn check_allow_quic_to_dst(&self, dst_ip: &IpAddr) -> bool {
        self.check_allow_wrapped_proxy_to_dst(
            dst_ip,
            |feature_flag| feature_flag.quic_input,
            |feature_flag| feature_flag.no_relay_quic,
        )
        .await
    }

    fn encode_packet_with_metrics(&self, msg: &mut ZCPacket) -> Result<(), Error> {
        self.counters
            .compress_tx_bytes_before
            .add(msg.buf_len() as u64);
        self.encoding.encode(msg)?;
        self.counters
            .compress_tx_bytes_after
            .add(msg.buf_len() as u64);
        Ok(())
    }

    pub async fn send_msg_for_proxy(
        &self,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        let packet_policy = self.settings.packet_policy();
        self.mark_recent_traffic_with_policy(dst_peer_id, packet_policy);
        self.check_p2p_only_before_send(dst_peer_id, packet_policy)?;

        if msg
            .peer_manager_header()
            .is_some_and(|h| h.packet_type == PacketType::Data as u8)
        {
            msg.flow_key = crate::packet::flow::parse_flow_key(&msg);
        }

        self.encode_packet_with_metrics(&mut msg)?;

        let msg_len = msg.buf_len() as u64;
        let result = send_msg_internal(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.relay_peer_map,
            Some(&self.traffic_metrics),
            msg,
            dst_peer_id,
            packet_policy.p2p_only,
        )
        .await;
        if result.is_ok() {
            self.counters.self_tx_bytes.add(msg_len);
            self.counters.self_tx_packets.inc();
        }
        result
    }

    #[cfg(any(feature = "proxy-smoltcp-stack", test))]
    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        match addr {
            IpAddr::V4(ipv4_addr) => self.get_msg_dst_peer_ipv4(ipv4_addr).await,
            IpAddr::V6(ipv6_addr) => self.get_msg_dst_peer_ipv6(ipv6_addr).await,
        }
    }

    pub(super) fn is_all_peers_broadcast_ipv4(&self, ipv4_addr: &Ipv4Addr) -> bool {
        ipv4_addr.is_broadcast()
            || ipv4_addr.is_multicast()
            || self.settings.ipv4().is_some_and(|local| {
                local.network_length() < 31 && *ipv4_addr == local.last_address()
            })
    }

    fn is_all_peers_broadcast_ipv6(&self, ipv6_addr: &Ipv6Addr) -> bool {
        let network_length = self
            .settings
            .ipv6()
            .map(|x| x.network_length())
            .unwrap_or(64);
        let ipv6_inet = cidr::Ipv6Inet::new(*ipv6_addr, network_length).unwrap();
        ipv6_addr.is_multicast() || *ipv6_addr == ipv6_inet.last_address()
    }

    fn resolve_dst_peers_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (DstPeers, bool) {
        let mut is_exit_node = false;
        let mut dst_peers = DstPeers::Empty;
        if self.is_all_peers_broadcast_ipv4(ipv4_addr) {
            let peers = self.peers.list_broadcast_peer_ids(true);
            if !peers.is_empty() {
                dst_peers = DstPeers::Many(peers);
            }
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(ipv4_addr) {
            dst_peers = DstPeers::One(peer_id);
        } else if !self
            .settings
            .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            for exit_node in self.exit_nodes.load().iter() {
                let IpAddr::V4(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv4(exit_node) {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }
        if self.host_routing.local_exit_node_fallback
            && dst_peers.is_empty()
            && !self
                .settings
                .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            tracing::trace!(
                %ipv4_addr,
                "no peer route for external IPv4; use local exit-node fallback"
            );
            dst_peers = DstPeers::One(self.my_peer_id);
            is_exit_node = true;
        }
        (dst_peers, is_exit_node)
    }

    fn resolve_dst_peers_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (DstPeers, bool) {
        let mut is_exit_node = false;
        let mut dst_peers = DstPeers::Empty;
        if self.is_all_peers_broadcast_ipv6(ipv6_addr) {
            let peers = self.peers.list_broadcast_peer_ids(false);
            if !peers.is_empty() {
                dst_peers = DstPeers::Many(peers);
            }
        } else if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(ipv6_addr) {
            dst_peers = DstPeers::One(peer_id);
        } else if !ipv6_addr.is_unicast_link_local()
            && let Some(peer_id) = self.route.get_public_ipv6_gateway_peer_id()
        {
            dst_peers = DstPeers::One(peer_id);
        } else if !ipv6_addr.is_unicast_link_local() {
            // 链路本地地址只能在本链路转发。
            for exit_node in self.exit_nodes.load().iter() {
                let IpAddr::V6(exit_node) = exit_node else {
                    continue;
                };
                if let Some(peer_id) = self.peers.get_peer_id_by_ipv6(exit_node) {
                    dst_peers.push(peer_id);
                    is_exit_node = true;
                    break;
                }
            }
        }

        (dst_peers, is_exit_node)
    }

    #[cfg(any(feature = "proxy-smoltcp-stack", feature = "test-utils", test))]
    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        let (peers, is_exit_node) = self.resolve_dst_peers_ipv4(ipv4_addr);
        (peers.into_vec(), is_exit_node)
    }

    #[cfg(any(feature = "proxy-smoltcp-stack", test))]
    pub async fn get_msg_dst_peer_ipv6(&self, ipv6_addr: &Ipv6Addr) -> (Vec<PeerId>, bool) {
        let (peers, is_exit_node) = self.resolve_dst_peers_ipv6(ipv6_addr);
        (peers.into_vec(), is_exit_node)
    }

    pub async fn send_msg_by_ip(
        &self,
        mut msg: ZCPacket,
        mut ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        tracing::trace!(
            "do send_msg in peer manager, msg: {:?}, ip_addr: {}",
            msg,
            ip_addr
        );

        msg.fill_peer_manager_hdr(self.my_peer_id, 0, PacketType::Data as u8);
        let filters_registered = !self.nic_packet_process_pipeline.load().is_empty();
        let Some(mut msg) = self.run_nic_packet_process_pipeline(msg).await else {
            return Ok(());
        };

        if filters_registered
            && let Ok(meta) = crate::packet::datagram::datagram_endpoints(msg.payload())
            && meta.destination != ip_addr
        {
            tracing::trace!(
                original_dst = %ip_addr,
                new_dst = %meta.destination,
                "destination rewritten by nic packet filter"
            );
            ip_addr = meta.destination;
        }

        msg.flow_key = crate::packet::flow::parse_flow_key(&msg);

        let packet_policy = self.settings.packet_policy();
        let cur_to_peer_id = msg
            .peer_manager_header()
            .ok_or_else(|| Error::from(anyhow::anyhow!("packet missing peer manager header")))?
            .to_peer_id
            .into();
        if cur_to_peer_id != 0 {
            self.mark_recent_traffic_with_policy(cur_to_peer_id, packet_policy);
            return send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                msg,
                cur_to_peer_id,
                packet_policy.p2p_only,
            )
            .await;
        }

        let (dst_peers, is_exit_node) = match ip_addr {
            IpAddr::V4(ipv4_addr) => self.resolve_dst_peers_ipv4(&ipv4_addr),
            IpAddr::V6(ipv6_addr) => self.resolve_dst_peers_ipv6(&ipv6_addr),
        };
        let dst_peers = dst_peers.as_slice();

        if dst_peers.is_empty() {
            tracing::trace!("no peer id for ip: {}", ip_addr);
            return Ok(());
        }

        self.encode_packet_with_metrics(&mut msg)?;

        msg.mut_peer_manager_header()
            .expect("peer manager header verified on entry")
            .set_latency_first(packet_policy.latency_first)
            .set_exit_node(is_exit_node);

        let mut errs: Vec<Error> = vec![];
        let mut msg = Some(msg);
        let total_dst_peers = dst_peers.len();
        let should_mark_recent_traffic = should_mark_recent_traffic_for_fanout(total_dst_peers);
        for (i, peer_id) in dst_peers.iter().enumerate() {
            if should_mark_recent_traffic {
                self.mark_recent_traffic_with_policy(*peer_id, packet_policy);
            }
            if let Err(e) = self.check_p2p_only_before_send(*peer_id, packet_policy) {
                errs.push(e);
                continue;
            }

            let mut msg = if i == total_dst_peers - 1 {
                msg.take()
                    .expect("msg remains Some until the last destination peer")
            } else {
                msg.clone()
                    .expect("msg remains Some for all non-final destination peers")
            };

            let hdr = msg
                .mut_peer_manager_header()
                .expect("peer manager header verified on entry");
            hdr.to_peer_id.set(*peer_id);

            if !self.host_routing.local_exit_node_fallback
                && not_send_to_self
                && *peer_id == self.my_peer_id
                && !self.settings.is_ip_local_virtual_ip(&ip_addr)
            {
                // 代理回送到本节点时，若目的地址并非本节点的虚拟 IP，仍需保留防环标志。
                hdr.set_not_send_to_tun(true);
                hdr.set_no_proxy(true);
            }

            self.counters.self_tx_bytes.add(msg.buf_len() as u64);
            self.counters.self_tx_packets.inc();

            if let Err(e) = send_msg_internal(
                self.peers.as_ref(),
                &self.foreign_network_client,
                &self.relay_peer_map,
                Some(&self.traffic_metrics),
                msg,
                *peer_id,
                packet_policy.p2p_only,
            )
            .await
            {
                errs.push(e);
            }
        }

        tracing::trace!(?dst_peers, "do send_msg in peer manager done");

        if errs.is_empty() {
            Ok(())
        } else {
            tracing::error!(?errs, "send_msg has error");
            if errs
                .iter()
                .all(|error| matches!(error, Error::Tunnel(TunnelError::BufferFull)))
            {
                // 即使多个目的队列同时已满，也要让调用方能区分拥塞与致命发送错误。
                Err(TunnelError::BufferFull.into())
            } else {
                Err(anyhow::anyhow!("send_msg has error: {:?}", errs).into())
            }
        }
    }
}

pub(crate) async fn send_msg_internal(
    peers: &PeerMap,
    foreign_network_client: &Arc<ForeignNetworkClient>,
    relay_peer_map: &Arc<RelayPeerMap>,
    direct_tx_metrics: Option<&Arc<TrafficMetricRecorder>>,
    msg: ZCPacket,
    dst_peer_id: PeerId,
    p2p_only: bool,
) -> Result<(), Error> {
    let hdr = msg
        .peer_manager_header()
        .ok_or_else(|| Error::from(anyhow::anyhow!("packet missing peer manager header")))?;
    let is_latency_first = hdr.is_latency_first();
    let policy = get_next_hop_policy(is_latency_first);
    let packet_type = hdr.packet_type;
    let msg_len = msg.batch_buf_len() as u64;
    let packet_count = msg.batch_len() as u64;
    let preferred_gateway = if p2p_only {
        None
    } else if is_latency_first
        || peers.should_avoid_direct(dst_peer_id)
        || peers
            .get_peer_by_id(dst_peer_id)
            .is_some_and(|peer| !peer.has_healthy_ready_conns())
    {
        // latency-first、OSPF 检测到单向摘除/退化，或本端直连不健康/处于试用期时，
        // 优先经健康中继转发；健康对称直连仍零开销走下方直连快路径。
        peers
            .get_gateway_peer_id(dst_peer_id, policy.clone())
            .filter(|gateway| *gateway != dst_peer_id)
    } else {
        None
    };
    let is_forwarded = !peers.is_self(hdr.from_peer_id.get());
    let send_result = async {
        let msg = if let Some(gateway) = preferred_gateway {
            match try_send_via_gateway(
                peers,
                foreign_network_client,
                relay_peer_map,
                msg,
                gateway,
                dst_peer_id,
                policy.clone(),
                is_forwarded,
            )
            .await
            {
                Ok(res) => return res,
                Err(msg) => msg,
            }
        } else {
            msg
        };
        let msg = if let Some(peer) = peers.get_peer_by_id(dst_peer_id) {
            match peer.try_send_msg(msg).await? {
                None => return Ok(()),
                Some(_) if p2p_only => {
                    return Err(Error::PeerNoConnectionError(dst_peer_id));
                }
                Some(msg) => msg,
            }
        } else {
            msg
        };
        if peers.is_self(dst_peer_id) {
            peers.send_msg_directly(msg, dst_peer_id).await
        } else if foreign_network_client.has_next_hop(dst_peer_id) {
            foreign_network_client.send_msg(msg, dst_peer_id).await
        } else if let Some(gateway) = peers.get_gateway_peer_id(dst_peer_id, policy.clone()) {
            match try_send_via_gateway(
                peers,
                foreign_network_client,
                relay_peer_map,
                msg,
                gateway,
                dst_peer_id,
                policy,
                is_forwarded,
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    tracing::warn!(
                        ?gateway,
                        ?dst_peer_id,
                        "cannot send msg to peer through gateway"
                    );
                    Err(Error::RouteError(None))
                }
            }
        } else {
            tracing::debug!(?dst_peer_id, "no gateway for peer");
            Err(Error::RouteError(None))
        }
    }
    .await;

    if send_result.is_ok()
        && let Some(metrics) = direct_tx_metrics
    {
        metrics
            .record_tx_batch(dst_peer_id, packet_type, msg_len, packet_count)
            .await;
    }

    send_result
}

#[allow(clippy::too_many_arguments)]
async fn try_send_via_gateway(
    peers: &PeerMap,
    foreign_network_client: &Arc<ForeignNetworkClient>,
    relay_peer_map: &Arc<RelayPeerMap>,
    msg: ZCPacket,
    gateway: PeerId,
    dst_peer_id: PeerId,
    policy: NextHopPolicy,
    is_forwarded: bool,
) -> Result<Result<(), Error>, ZCPacket> {
    if !relay_peer_map.is_secure_mode_enabled() || is_forwarded {
        if peers.has_live_peer(gateway) {
            return Ok(peers.send_msg_directly(msg, gateway).await);
        } else if foreign_network_client.has_next_hop(gateway) {
            return Ok(foreign_network_client.send_msg(msg, gateway).await);
        }
    } else if peers.has_live_peer(gateway) || foreign_network_client.has_next_hop(gateway) {
        return Ok(relay_peer_map.send_msg(msg, dst_peer_id, policy).await);
    }
    Err(msg)
}

impl PeerManagerCore {
    /// 判断指定时刻是否仍有近期流量需求。
    pub fn has_recent_traffic(&self, peer_id: PeerId, now: Instant) -> bool {
        self.recent_traffic.has(peer_id, now, |peer_id| {
            self.has_directly_connected_conn(peer_id)
        })
    }

    /// 取得唤醒按需直连任务的信号。
    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.recent_traffic.p2p_demand_notify()
    }

    #[cfg(test)]
    /// 注册处理网卡出站包的过滤器，新注册的过滤器优先执行。
    pub async fn add_nic_packet_process_pipeline(&self, pipeline: BoxNicPacketFilter) {
        pipeline::append(
            &self.packet_io.nic_packet_process_pipeline,
            PipelineEntry::permanent(Arc::from(pipeline)),
        );
    }

    /// 向代理指定的节点发送数据包。
    #[cfg(test)]
    pub async fn send_msg_for_proxy(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        self.packet_io.send_msg_for_proxy(msg, dst_peer_id).await
    }

    /// 查询目标 IP 对应的目的节点，并返回是否经出口节点转发。
    #[cfg(test)]
    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer(addr).await
    }

    /// 查询目标 IPv4 对应的目的节点，并返回是否经出口节点转发。
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer_ipv4(ipv4_addr).await
    }

    #[cfg(test)]
    /// 查询目标 IPv6 对应的目的节点，并返回是否经出口节点转发。
    pub async fn get_msg_dst_peer_ipv6(
        &self,
        ipv6_addr: &std::net::Ipv6Addr,
    ) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer_ipv6(ipv6_addr).await
    }

    /// 根据 IP 地址选路并发送包。
    pub async fn send_msg_by_ip(
        &self,
        msg: ZCPacket,
        ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        self.packet_io
            .send_msg_by_ip(msg, ip_addr, not_send_to_self)
            .await
    }

    /// 替换出口节点地址列表。
    #[cfg(any(feature = "web-client", test))]
    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        self.packet_io.exit_nodes.store(Arc::new(exit_nodes));
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) fn attached_packet_binding(
        &self,
        nic_channel: HostPacketSender,
    ) -> PeerPacketBinding {
        PeerPacketBinding {
            nic_channel,
            exit_nodes: Some(self.packet_io.exit_nodes.clone()),
        }
    }

    #[cfg(any(feature = "wrapped-transport", test))]
    pub(crate) fn packet_io(&self) -> Arc<PeerPacketIo> {
        self.packet_io.clone()
    }
}
