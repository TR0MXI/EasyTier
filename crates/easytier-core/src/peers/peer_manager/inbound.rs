#[cfg(test)]
use super::{BoxPeerPacketFilter, PipelineEntry, pipeline};
use std::{collections::HashMap, sync::Arc};

use super::{
    PeerManagerCore,
    outbound::{PeerPacketEncoding, send_msg_internal},
};
use crate::{
    config::PeerId,
    foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager},
    packet::{
        PacketType, ZCPacket,
        traffic::{TrafficKind, is_relay_data_packet_type, traffic_kind},
    },
    peers::{
        PacketRecvChanReceiver, PeerPacketEnvelope, PeerPacketIngress,
        conn::peer_map::PeerMap,
        context::PeerSettings,
        foreign_network::{ForeignNetworkManager, client::ForeignNetworkClient},
        local_delivery::{LocalPacket, LocalPacketDelivery},
        recv_packet_envelope_from_chan,
        relay_peer_map::RelayPeerMap,
        traffic_metrics::TrafficMetricRecorder,
    },
};

impl PeerManagerCore {
    pub(super) fn start_peer_recv(&self) {
        let packet_recv = self
            .packet_recv
            .lock()
            .take()
            .expect("start_peer_recv is only called once");
        let is_credential_node = self
            .context
            .settings
            .network_identity()
            .network_secret
            .is_none()
            && self.encoding.is_secure_mode_enabled;
        let stats = self.context.traffic.stats_manager();
        let labels =
            LabelSet::new().with_label_type(LabelType::NetworkName(self.network_name.clone()));
        let counter = |name| stats.get_counter(name, labels.clone());
        let local = Arc::new(LocalPacketDelivery {
            decryptor: (!self.encoding.is_secure_mode_enabled)
                .then(|| self.encoding.encryptor.clone()),
            pipeline: self.packet_io.peer_packet_process_pipeline.clone(),
            acl_filter: self.acl_filter.clone(),
            settings: self.context.settings.clone(),
            route: self.route.clone(),
            traffic_metrics: self.traffic_metrics.clone(),
            self_rx_packets: counter(MetricName::TrafficPacketsSelfRx),
            self_rx_bytes: counter(MetricName::TrafficBytesSelfRx),
            compress_rx_bytes_before: counter(MetricName::CompressionBytesRxBefore),
            compress_rx_bytes_after: counter(MetricName::CompressionBytesRxAfter),
        });
        let router = PeerPacketRouter {
            my_peer_id: self.my_peer_id,
            peers: self.peers.clone(),
            local: local.clone(),
            foreign_client: self.foreign_network_client.clone(),
            relay_peer_map: self.relay_peer_map.clone(),
            foreign_network_manager: self.foreign_network_manager.clone(),
            encoding: self.encoding.clone(),
            settings: self.context.settings.clone(),
            is_credential_node,
            traffic_metrics: self.traffic_metrics.clone(),
            counters: PeerPacketRouterCounters {
                self_tx_packets: self.counters.self_tx_packets.clone(),
                self_tx_bytes: self.counters.self_tx_bytes.clone(),
                forward_data_tx_bytes: counter(MetricName::TrafficBytesForwarded),
                forward_data_tx_packets: counter(MetricName::TrafficPacketsForwarded),
                forward_control_tx_bytes: counter(MetricName::TrafficControlBytesForwarded),
                forward_control_tx_packets: counter(MetricName::TrafficControlPacketsForwarded),
                compress_tx_bytes_before: self.counters.compress_tx_bytes_before.clone(),
                compress_tx_bytes_after: self.counters.compress_tx_bytes_after.clone(),
            },
            stats_mgr: stats,
            relay_handshake_permits: Arc::new(tokio::sync::Semaphore::new(16)),
        };

        let mut tasks = self.tasks.lock();
        self.data_workers.start(local);
        tasks.spawn(router.run(packet_recv));
    }
}

const MAX_CACHED_FOREIGN_NETWORK_COUNTERS: usize = 256;

#[derive(Clone)]
struct ForeignForwardCounters {
    rx_bytes: CounterHandle,
    rx_packets: CounterHandle,
    tx_bytes: CounterHandle,
    tx_packets: CounterHandle,
    forwarded_bytes: CounterHandle,
    forwarded_packets: CounterHandle,
}

impl ForeignForwardCounters {
    fn new(stats: &StatsManager, network_name: &str) -> Self {
        let labels =
            LabelSet::new().with_label_type(LabelType::NetworkName(network_name.to_owned()));
        Self {
            rx_bytes: stats.get_counter(MetricName::TrafficBytesForeignForwardRx, labels.clone()),
            rx_packets: stats
                .get_counter(MetricName::TrafficPacketsForeignForwardRx, labels.clone()),
            tx_bytes: stats.get_counter(MetricName::TrafficBytesForeignForwardTx, labels.clone()),
            tx_packets: stats
                .get_counter(MetricName::TrafficPacketsForeignForwardTx, labels.clone()),
            forwarded_bytes: stats.get_counter(
                MetricName::TrafficBytesForeignForwardForwarded,
                labels.clone(),
            ),
            forwarded_packets: stats
                .get_counter(MetricName::TrafficPacketsForeignForwardForwarded, labels),
        }
    }
}

struct PeerPacketRouterCounters {
    self_tx_packets: CounterHandle,
    self_tx_bytes: CounterHandle,
    forward_data_tx_packets: CounterHandle,
    forward_data_tx_bytes: CounterHandle,
    forward_control_tx_packets: CounterHandle,
    forward_control_tx_bytes: CounterHandle,
    compress_tx_bytes_before: CounterHandle,
    compress_tx_bytes_after: CounterHandle,
}

struct PeerPacketRouter {
    my_peer_id: PeerId,
    peers: Arc<PeerMap>,
    local: Arc<LocalPacketDelivery>,
    foreign_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    encoding: PeerPacketEncoding,
    settings: Arc<PeerSettings>,
    is_credential_node: bool,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    stats_mgr: Arc<StatsManager>,
    counters: PeerPacketRouterCounters,
    relay_handshake_permits: Arc<tokio::sync::Semaphore>,
}

impl PeerPacketRouter {
    const CACHE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    async fn run(self, mut packet_recv: PacketRecvChanReceiver) {
        let mut worker = self.local.worker();
        let mut foreign_counters = HashMap::new();
        loop {
            let envelope = if worker.has_cache() {
                match crate::foundation::time::timeout(
                    Self::CACHE_IDLE_TIMEOUT,
                    recv_packet_envelope_from_chan(&mut packet_recv),
                )
                .await
                {
                    Ok(Ok(envelope)) => envelope,
                    Ok(Err(_)) => break,
                    Err(_) => {
                        worker.on_idle();
                        continue;
                    }
                }
            } else {
                match recv_packet_envelope_from_chan(&mut packet_recv).await {
                    Ok(envelope) => envelope,
                    Err(_) => break,
                }
            };
            if let Some((batch, ingress)) = self.route_packet(envelope, &mut foreign_counters).await
            {
                for packet in batch.into_batch() {
                    if let Some(local) = self.handle_relay(LocalPacket::new(packet), ingress).await
                    {
                        worker.deliver(local).await;
                    }
                }
            }
        }
    }

    async fn route_packet(
        &self,
        envelope: PeerPacketEnvelope,
        foreign_counters: &mut HashMap<String, ForeignForwardCounters>,
    ) -> Option<(ZCPacket, PeerPacketIngress)> {
        let (mut ret, ingress) = envelope.into_parts();
        let Some(header) = ret.peer_manager_header() else {
            tracing::warn!(?ret, "invalid packet, skip");
            return None;
        };
        let foreign = header.packet_type == PacketType::ForeignNetworkPacket as u8;
        let to_peer_id = header.to_peer_id.get();
        if foreign || to_peer_id != self.my_peer_id {
            if should_drop_relay_data(self.settings.disable_relay_data(), &ret, ingress, || {
                self.peers.has_direct_attached_peer(to_peer_id)
            }) {
                tracing::debug!(?to_peer_id, connection = ?ingress.peer_connection(), "dropping disabled relay data");
                return None;
            }
            if foreign {
                match try_handle_foreign_network_packet(
                    ret,
                    ingress,
                    self.my_peer_id,
                    &self.peers,
                    &self.foreign_network_manager,
                    self.stats_mgr.as_ref(),
                    foreign_counters,
                )
                .await
                {
                    Ok(()) => return None,
                    Err(packet) => ret = packet,
                }
            }
        }
        if to_peer_id == self.my_peer_id {
            return Some((ret, ingress));
        }
        self.forward_packet(ret).await;
        None
    }

    async fn forward_packet(&self, mut ret: ZCPacket) {
        let buf_len = ret.batch_buf_len();
        let Some(hdr) = ret.mut_peer_manager_header() else {
            tracing::warn!(?ret, "invalid packet in forward_packet, skip");
            return;
        };
        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let packet_type = hdr.packet_type;
        if hdr.forward_counter > 7 {
            tracing::warn!(?hdr, "forward counter exceed, drop packet");
            return;
        }

        // 凭证节点不转发握手包。
        if self.is_credential_node
            && (packet_type == PacketType::HandShake as u8
                || packet_type == PacketType::NoiseHandshakeMsg1 as u8
                || packet_type == PacketType::NoiseHandshakeMsg2 as u8
                || packet_type == PacketType::NoiseHandshakeMsg3 as u8)
        {
            tracing::debug!("credential node dropping forwarded handshake packet");
            return;
        }

        if hdr.forward_counter > 2 && hdr.is_latency_first() {
            tracing::trace!(?hdr, "set_latency_first false because too many hop");
            hdr.set_latency_first(false);
        }

        hdr.forward_counter += 1;
        let forward_counter = hdr.forward_counter;
        let latency_first = hdr.is_latency_first();
        ret.for_each_packet_mut(|packet| {
            if let Some(header) = packet.mut_peer_manager_header() {
                header.forward_counter = forward_counter;
                header.set_latency_first(latency_first);
            }
        });

        if from_peer_id == self.my_peer_id {
            self.counters.compress_tx_bytes_before.add(buf_len as u64);

            if packet_type == PacketType::Data as u8
                || packet_type == PacketType::KcpSrc as u8
                || packet_type == PacketType::KcpDst as u8
            {
                let _ = self.encoding.encode(&mut ret);
            }

            let encoded_len = ret.batch_buf_len() as u64;
            self.counters.compress_tx_bytes_after.add(encoded_len);
            self.counters.self_tx_bytes.add(encoded_len);
            self.counters.self_tx_packets.add(ret.batch_len() as u64);
        } else {
            match traffic_kind(packet_type) {
                TrafficKind::Data => {
                    self.counters.forward_data_tx_bytes.add(buf_len as u64);
                    self.counters
                        .forward_data_tx_packets
                        .add(ret.batch_len() as u64);
                }
                TrafficKind::Control => {
                    self.counters.forward_control_tx_bytes.add(buf_len as u64);
                    self.counters
                        .forward_control_tx_packets
                        .add(ret.batch_len() as u64);
                }
            }
        }

        tracing::trace!(?to_peer_id, my_peer_id = ?self.my_peer_id, "need forward");
        let tx_metrics = if from_peer_id == self.my_peer_id {
            Some(&self.traffic_metrics)
        } else {
            None
        };
        let ret = send_msg_internal(
            self.peers.as_ref(),
            &self.foreign_client,
            &self.relay_peer_map,
            tx_metrics,
            ret,
            to_peer_id,
            false,
        )
        .await;
        if ret.is_err() {
            tracing::error!(?ret, ?to_peer_id, ?from_peer_id, "forward packet error");
        }
    }

    async fn handle_relay(
        &self,
        mut local: LocalPacket,
        ingress: PeerPacketIngress,
    ) -> Option<LocalPacket> {
        let header = local.packet.peer_manager_header()?;
        let from_peer_id = header.from_peer_id.get();
        let packet_type = header.packet_type;
        let is_encrypted = header.is_encrypted();
        if packet_type == PacketType::RelayHandshake as u8 {
            // Msg1 包含 X25519 Noise 握手与挂起包刷出，移交有界异步任务避免阻塞单包路由器。
            if let Ok(permit) = self.relay_handshake_permits.clone().try_acquire_owned() {
                let relay_peer_map = self.relay_peer_map.clone();
                let packet = local.packet;
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = relay_peer_map.handle_handshake_packet(packet).await;
                });
            } else {
                tracing::debug!("dropping relay handshake msg1 because concurrency limit reached");
            }
            return None;
        }
        if packet_type == PacketType::RelayHandshakeAck as u8 {
            let _ = self
                .relay_peer_map
                .handle_handshake_packet(local.packet)
                .await;
            return None;
        }
        if self.encoding.is_secure_mode_enabled {
            if is_encrypted {
                match self
                    .relay_peer_map
                    .decrypt_if_needed(&mut local.packet)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::error!("secure session not found");
                        return None;
                    }
                    Err(e) => {
                        tracing::error!(?e, "secure decrypt failed");
                        return None;
                    }
                }
            } else if requires_end_to_end_relay_decryption(true, ingress, from_peer_id) {
                tracing::warn!(
                    ?from_peer_id,
                    packet_type,
                    connection = ?ingress.peer_connection(),
                    "dropping unencrypted relayed or spoofed packet in secure mode"
                );
                return None;
            }
        }

        Some(local)
    }
}

fn requires_end_to_end_relay_decryption(
    secure_mode_enabled: bool,
    ingress: PeerPacketIngress,
    from_peer_id: PeerId,
) -> bool {
    ingress.requires_end_to_end_relay_decryption(secure_mode_enabled, from_peer_id)
}

pub(super) fn is_relay_data_zc_packet(packet: &ZCPacket) -> bool {
    let Some(hdr) = packet.peer_manager_header() else {
        return false;
    };

    if hdr.packet_type == PacketType::ForeignNetworkPacket as u8 {
        let inner_packet_type = packet.foreign_network_inner_packet_type();
        if inner_packet_type.is_none() {
            tracing::warn!(
                ?hdr,
                "foreign network packet has unparseable inner peer manager header"
            );
        }
        return inner_packet_type.is_none_or(is_relay_data_packet_type);
    }

    is_relay_data_packet_type(hdr.packet_type)
}

// 仅处理外部网络封装或发给其他节点的包。
pub(super) fn should_drop_relay_data(
    disabled: bool,
    packet: &ZCPacket,
    ingress: PeerPacketIngress,
    destination_is_attached: impl FnOnce() -> bool,
) -> bool {
    disabled
        && !ingress.is_attached()
        && is_relay_data_zc_packet(packet)
        && !destination_is_attached()
}

fn get_or_create_foreign_counters(
    stats_manager: &StatsManager,
    foreign_counters: &mut HashMap<String, ForeignForwardCounters>,
    foreign_network_name: &str,
) -> ForeignForwardCounters {
    if let Some(cached) = foreign_counters.get(foreign_network_name) {
        return cached.clone();
    }
    let created = ForeignForwardCounters::new(stats_manager, foreign_network_name);
    if foreign_counters.len() >= MAX_CACHED_FOREIGN_NETWORK_COUNTERS {
        foreign_counters.clear();
    }
    foreign_counters.insert(foreign_network_name.to_owned(), created.clone());
    created
}

fn is_live_parent_admin_ingress(ingress: PeerPacketIngress, peer_map: &PeerMap) -> bool {
    match ingress {
        PeerPacketIngress::Local => true,
        PeerPacketIngress::Peer {
            peer_id: ingress_parent_peer_id,
            ..
        } => peer_map
            .get_peer_by_id(ingress_parent_peer_id)
            .and_then(|peer| peer.live_route_sync_identity())
            .is_some_and(|(identity, _)| {
                identity == crate::proto::peer_rpc::PeerIdentityType::Admin
            }),
        PeerPacketIngress::ForeignParent { .. } => false,
    }
}

fn verified_foreign_parent_peer_id(
    ingress: PeerPacketIngress,
    peer_map: &PeerMap,
    foreign_network_name: &str,
    outer_from_peer_id: PeerId,
) -> Option<PeerId> {
    match ingress {
        PeerPacketIngress::Local => Some(outer_from_peer_id),
        PeerPacketIngress::Peer { .. } => {
            // 仅当外层源 ID 在父网络路由中归属于已知外部网络宿主，且父连接对端是活跃 Admin 节点时，
            // 才将外层源 ID 视为经认证的同级公网服务器；凭证节点或未知来源一律降级为 None，要求内层端到端密文校验。
            peer_map.get_origin_my_peer_id(foreign_network_name, outer_from_peer_id)?;
            is_live_parent_admin_ingress(ingress, peer_map).then_some(outer_from_peer_id)
        }
        PeerPacketIngress::ForeignParent { .. } => None,
    }
}

async fn try_handle_foreign_network_packet(
    mut packet: ZCPacket,
    ingress: PeerPacketIngress,
    my_peer_id: PeerId,
    peer_map: &PeerMap,
    foreign_network_manager: &ForeignNetworkManager,
    stats_manager: &StatsManager,
    foreign_counters: &mut HashMap<String, ForeignForwardCounters>,
) -> Result<(), ZCPacket> {
    let Some(pm_header) = packet.peer_manager_header() else {
        return Err(packet);
    };
    let from_peer_id = pm_header.from_peer_id.get();
    let to_peer_id = pm_header.to_peer_id.get();

    let Some((foreign_hdr, foreign_network_name, _)) = packet.foreign_network_parts() else {
        return Ok(());
    };
    let foreign_peer_id = foreign_hdr.get_dst_peer_id();

    let foreign_network_my_peer_id =
        foreign_network_manager.get_network_peer_id(foreign_network_name);

    let buf_len = packet.batch_buf_len() as u64;
    let packet_count = packet.batch_len() as u64;

    // 源端已将目的标识从外部网络中的本节点标识换为原网络标识。
    if to_peer_id == my_peer_id {
        // 本节点未托管该外部网络时直接丢弃，避免攻击者用随机网络名放大 StatsManager 指标基数。
        if foreign_network_my_peer_id.is_none() {
            tracing::debug!(
                ?foreign_network_name,
                ?foreign_peer_id,
                "drop foreign network packet for unknown local foreign network"
            );
            return Ok(());
        }
        let counters =
            get_or_create_foreign_counters(stats_manager, foreign_counters, foreign_network_name);
        // 解出发给本节点的外层封装，转发内部数据包。
        counters.rx_bytes.add(buf_len);
        counters.rx_packets.add(packet_count);
        let verified_parent_peer_id =
            verified_foreign_parent_peer_id(ingress, peer_map, foreign_network_name, from_peer_id);
        let foreign_network_name = foreign_network_name.to_owned();
        let Some(inner) = packet.try_into_foreign_network_packet() else {
            return Ok(());
        };
        if let Err(e) = foreign_network_manager
            .forward_foreign_network_packet(
                &foreign_network_name,
                verified_parent_peer_id,
                foreign_peer_id,
                inner,
            )
            .await
        {
            tracing::debug!(
                ?e,
                ?foreign_network_name,
                ?foreign_peer_id,
                "foreign network mgr send_msg_to_peer failed"
            );
        }
        Ok(())
    } else if Some(from_peer_id) == foreign_network_my_peer_id {
        if !matches!(ingress, PeerPacketIngress::Local) {
            tracing::warn!(
                ?ingress,
                ?foreign_network_name,
                ?from_peer_id,
                ?to_peer_id,
                "dropping remote foreign network packet spoofing local foreign peer id"
            );
            return Ok(());
        }
        // 将外部网络视角下的目的标识换为原网络的目的标识。
        let Some(to_peer_id) = peer_map.get_origin_my_peer_id(foreign_network_name, to_peer_id)
        else {
            tracing::debug!(
                ?foreign_network_name,
                ?to_peer_id,
                "cannot find origin my peer id for foreign network."
            );
            return Err(packet);
        };

        let counters =
            get_or_create_foreign_counters(stats_manager, foreign_counters, foreign_network_name);
        counters.tx_bytes.add(buf_len);
        counters.tx_packets.add(packet_count);

        // 将外部网络中的本节点标识替换为原网络标识。
        packet.for_each_packet_mut(|packet| {
            if let Some(header) = packet.mut_peer_manager_header() {
                header.to_peer_id.set(to_peer_id);
            }
        });

        // 将外部网络管理器生成的包转发给其他节点。
        let policy = crate::peers::route::forwarded_next_hop_policy(packet.peer_manager_header());
        if let Err(e) = peer_map.send_msg(packet, to_peer_id, policy).await {
            tracing::debug!(
                ?e,
                ?to_peer_id,
                "send_msg_directly failed when forward local generated foreign network packet"
            );
        }
        Ok(())
    } else {
        // 父网络凭证节点不得托管外部网络，也不得借助父网络 Admin 节点中转伪造的 ForeignNetworkPacket。
        if !is_live_parent_admin_ingress(ingress, peer_map) {
            tracing::warn!(
                ?ingress,
                ?foreign_network_name,
                ?from_peer_id,
                ?to_peer_id,
                "dropping transit foreign network packet from non-admin parent peer"
            );
            return Ok(());
        }
        // The envelope retains the source server's foreign peer ID across transit hops.
        let policy = crate::peers::route::forwarded_next_hop_policy(packet.peer_manager_header());
        if (foreign_network_my_peer_id.is_some()
            || peer_map
                .get_origin_my_peer_id(foreign_network_name, from_peer_id)
                .is_some())
            && peer_map.get_gateway_peer_id(to_peer_id, policy).is_some()
        {
            let counters = get_or_create_foreign_counters(
                stats_manager,
                foreign_counters,
                foreign_network_name,
            );
            counters.forwarded_bytes.add(buf_len);
            counters.forwarded_packets.add(packet_count);
        }
        Err(packet)
    }
}

impl PeerManagerCore {
    #[cfg(test)]
    /// 注册处理对端来包的过滤器，新注册的过滤器优先执行。
    pub async fn add_packet_process_pipeline(&self, pipeline: BoxPeerPacketFilter) {
        pipeline::append(
            &self.packet_io.peer_packet_process_pipeline,
            PipelineEntry::permanent(Arc::from(pipeline)),
        );
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> crate::peers::PacketRecvChan {
        self.peers.local_packet_sender()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerConnId, PeerConnectionOrigin};

    #[test]
    fn secure_mode_requires_e2e_decryption_for_relayed_and_spoofed_peer_packets() {
        let relay_ingress = PeerPacketIngress::Peer {
            peer_id: 20,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Listener,
        };
        assert!(!requires_end_to_end_relay_decryption(
            true,
            PeerPacketIngress::Local,
            99
        ));
        assert!(!requires_end_to_end_relay_decryption(
            true,
            relay_ingress,
            20
        ));
        assert!(requires_end_to_end_relay_decryption(
            true,
            relay_ingress,
            10
        ));
        assert!(requires_end_to_end_relay_decryption(true, relay_ingress, 0));
        assert!(!requires_end_to_end_relay_decryption(
            false,
            relay_ingress,
            10
        ));
    }

    #[tokio::test]
    async fn unknown_foreign_network_packet_does_not_allocate_stats_counters() {
        let context = Arc::new(crate::peers::test_support::TestPeerConfig::default().build());
        let (packet_tx, _packet_rx) = crate::peers::packet_recv_chan_with_capacity(8);
        let peer_map = Arc::new(PeerMap::new(packet_tx.clone(), context.clone(), 1));
        let foreign_mgr = ForeignNetworkManager::new(
            Arc::new(()),
            context.clone(),
            Default::default(),
            Arc::new(crate::peers::conn::peer_session::PeerSessionStore::new()),
            packet_tx,
            Arc::downgrade(&peer_map),
        );
        let stats = StatsManager::new();
        let mut foreign_counters = HashMap::new();

        let mut inner = ZCPacket::new_with_payload(b"probe");
        inner.fill_peer_manager_hdr(2, 3, PacketType::Data as u8);
        let unknown_net = "attacker-random-net-1".to_owned();
        let mut forged = ZCPacket::new_for_foreign_network(&unknown_net, 3, &inner);
        forged.fill_peer_manager_hdr(2, 1, PacketType::ForeignNetworkPacket as u8);

        assert!(
            try_handle_foreign_network_packet(
                forged,
                PeerPacketIngress::Local,
                1,
                &peer_map,
                &foreign_mgr,
                &stats,
                &mut foreign_counters,
            )
            .await
            .is_ok()
        );
        assert!(
            foreign_counters.is_empty(),
            "unknown foreign network must not allocate stats counters"
        );
        assert!(stats.get_all_metrics().is_empty());
        // A reachable transit destination alone does not establish a network label.
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        use crate::peers::conn::{peer_conn::PeerConn, peer_session::PeerSessionStore};
        let mut client = PeerConn::new(1, context.clone(), left, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(3, context, right, Arc::new(PeerSessionStore::new()));
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        client_result.unwrap();
        server_result.unwrap();
        peer_map.add_new_peer_conn(client).await.unwrap();
        let mut transit = ZCPacket::new_for_foreign_network(&unknown_net, 3, &inner);
        transit.fill_peer_manager_hdr(2, 3, PacketType::ForeignNetworkPacket as u8);
        assert!(
            try_handle_foreign_network_packet(
                transit,
                PeerPacketIngress::Local,
                1,
                &peer_map,
                &foreign_mgr,
                &stats,
                &mut foreign_counters,
            )
            .await
            .is_err(),
            "normal transit forwarding must continue"
        );
        assert!(stats.get_all_metrics().is_empty());
        foreign_mgr.stop().await;
    }

    #[tokio::test]
    async fn foreign_parent_envelope_authenticates_parent_ingress_before_local_delivery() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
        use easytier_proto::common::{Flags, SecureModeConfig};

        use crate::peers::{
            conn::{peer_conn::PeerConn, peer_session::PeerSessionStore},
            context::{NetworkIdentity, TrustedKeyMetadata, TrustedKeySource},
            route::{NextHopPolicy, Route},
            test_support::TestPeerConfig,
        };
        use crate::proto::peer_rpc::{PeerIdentityType, RoutePeerInfo};

        struct StubSiblingRoute {
            network_name: String,
            sibling_foreign_id: PeerId,
            sibling_parent_id: PeerId,
        }

        #[async_trait::async_trait]
        impl Route for StubSiblingRoute {
            async fn open(
                &self,
                _interface: Box<dyn crate::peers::route::RouteInterface + Send + Sync>,
            ) -> Result<u8, ()> {
                Ok(0)
            }
            async fn close(&self) {}
            fn get_next_hop(&self, _dst_peer_id: PeerId) -> Option<PeerId> {
                None
            }
            fn get_next_hop_with_policy(
                &self,
                _dst_peer_id: PeerId,
                _policy: NextHopPolicy,
            ) -> Option<PeerId> {
                None
            }
            async fn list_routes(&self) -> Vec<crate::proto::core_peer::peer::Route> {
                vec![]
            }
            async fn list_proxy_cidrs(&self) -> std::collections::BTreeSet<cidr::Ipv4Cidr> {
                std::collections::BTreeSet::new()
            }
            async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
                None
            }
            async fn get_peer_info_last_update_time(&self) -> crate::foundation::time::Instant {
                crate::foundation::time::Instant::now()
            }
            fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
                Arc::new(vec![])
            }
            fn get_origin_my_peer_id(
                &self,
                network_name: &str,
                foreign_my_peer_id: PeerId,
            ) -> Option<PeerId> {
                (network_name == self.network_name && foreign_my_peer_id == self.sibling_foreign_id)
                    .then_some(self.sibling_parent_id)
            }
        }

        let params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
        let server_kp = snow::Builder::new(params.clone())
            .generate_keypair()
            .unwrap();
        let admin_kp = snow::Builder::new(params.clone())
            .generate_keypair()
            .unwrap();
        let cred_kp = snow::Builder::new(params).generate_keypair().unwrap();

        let flags = Flags {
            relay_network_whitelist: "*".to_owned(),
            ..Default::default()
        };
        let server_ctx = Arc::new(
            TestPeerConfig::new(NetworkIdentity::new(
                "parent-net".to_owned(),
                "parent-secret".to_owned(),
            ))
            .with_flags(flags)
            .with_secure_mode(SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(&server_kp.private)),
                local_public_key: Some(BASE64_STANDARD.encode(&server_kp.public)),
            })
            .build(),
        );
        server_ctx.trusted_key_manager().update_trusted_keys(
            "parent-net",
            HashMap::from([(
                cred_kp.public.clone(),
                TrustedKeyMetadata {
                    source: TrustedKeySource::OspfCredential,
                    expiry_unix: None,
                },
            )]),
        );

        let (packet_tx, _packet_rx) = crate::peers::packet_recv_chan_with_capacity(16);
        let peer_map = Arc::new(PeerMap::new(packet_tx, server_ctx.clone(), 1));
        peer_map
            .add_route(Arc::new(StubSiblingRoute {
                network_name: "hosted-net".to_owned(),
                sibling_foreign_id: 300,
                sibling_parent_id: 20,
            }))
            .await;

        // 1. 建立父网络 Admin 同级服务器连接 (peer_id = 20)。
        let admin_ctx = Arc::new(
            TestPeerConfig::new(NetworkIdentity::new(
                "parent-net".to_owned(),
                "parent-secret".to_owned(),
            ))
            .with_secure_mode(SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(&admin_kp.private)),
                local_public_key: Some(BASE64_STANDARD.encode(&admin_kp.public)),
            })
            .build(),
        );
        let (a_c, a_s) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut admin_client = PeerConn::new(20, admin_ctx, a_c, Arc::new(PeerSessionStore::new()));
        let mut admin_server = PeerConn::new(
            1,
            server_ctx.clone(),
            a_s,
            Arc::new(PeerSessionStore::new()),
        );
        let (r1, r2) = tokio::join!(
            admin_client.do_handshake_as_client(),
            admin_server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        r1.unwrap();
        r2.unwrap();
        assert_eq!(
            admin_server.get_peer_identity_type(),
            PeerIdentityType::Admin
        );
        peer_map.add_new_peer_conn(admin_server).await.unwrap();

        // 2. 建立父网络 Credential 节点连接 (peer_id = 10)。
        let cred_ctx = Arc::new(
            TestPeerConfig::new(NetworkIdentity::new_credential("parent-net".to_owned()))
                .with_secure_mode(SecureModeConfig {
                    enabled: true,
                    local_private_key: Some(BASE64_STANDARD.encode(&cred_kp.private)),
                    local_public_key: Some(BASE64_STANDARD.encode(&cred_kp.public)),
                })
                .build(),
        );
        let (c_c, c_s) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut cred_client = PeerConn::new(10, cred_ctx, c_c, Arc::new(PeerSessionStore::new()));
        let mut cred_server = PeerConn::new(
            1,
            server_ctx.clone(),
            c_s,
            Arc::new(PeerSessionStore::new()),
        );
        let (r1, r2) = tokio::join!(
            cred_client.do_handshake_as_client(),
            cred_server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        r1.unwrap();
        r2.unwrap();
        assert_eq!(
            cred_server.get_peer_identity_type(),
            PeerIdentityType::Credential
        );
        peer_map.add_new_peer_conn(cred_server).await.unwrap();

        let admin_ingress = PeerPacketIngress::Peer {
            peer_id: 20,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Listener,
        };
        let cred_ingress = PeerPacketIngress::Peer {
            peer_id: 10,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Listener,
        };

        // 父网络凭证节点伪造同级公网服务器外层源 300：不得通过来源认证，须降级为 None（要求内层 E2E 密文）。
        assert_eq!(
            verified_foreign_parent_peer_id(cred_ingress, &peer_map, "hosted-net", 300),
            None
        );
        assert!(
            PeerPacketIngress::ForeignParent { peer_id: None }
                .requires_end_to_end_relay_decryption(true, 300)
        );
        // 父网络活跃 Admin 同级服务器发送未知外层源 999：不得通过来源认证。
        assert_eq!(
            verified_foreign_parent_peer_id(admin_ingress, &peer_map, "hosted-net", 999),
            None
        );
        // 父网络活跃 Admin 同级服务器发送已注册的外部网络宿主 ID 300：通过认证并放行其自身内层包。
        assert_eq!(
            verified_foreign_parent_peer_id(admin_ingress, &peer_map, "hosted-net", 300),
            Some(300)
        );
        assert!(
            !PeerPacketIngress::ForeignParent { peer_id: Some(300) }
                .requires_end_to_end_relay_decryption(true, 300)
        );

        // 中转边界：父网络凭证节点发往其他目标的 ForeignNetworkPacket 必须在中转 Admin 节点被直接丢弃（Ok(())），
        // 不得继续转发给目标公网服务器；活跃 Admin 邻居的合法中转包继续正常转发（Err(packet)）。
        let hosted_net = "hosted-net".to_owned();
        let foreign_mgr = ForeignNetworkManager::new(
            Arc::new(()),
            server_ctx.clone(),
            Flags::default(),
            Arc::new(PeerSessionStore::new()),
            peer_map.local_packet_sender(),
            Arc::downgrade(&peer_map),
        );
        let stats = StatsManager::new();
        let mut foreign_counters = HashMap::new();
        let mut inner = ZCPacket::new_with_payload(b"ospf-spoof");
        inner.fill_peer_manager_hdr(300, 400, PacketType::RpcReq as u8);

        let mut cred_transit = ZCPacket::new_for_foreign_network(&hosted_net, 400, &inner);
        cred_transit.fill_peer_manager_hdr(300, 99, PacketType::ForeignNetworkPacket as u8);
        assert!(
            try_handle_foreign_network_packet(
                cred_transit,
                cred_ingress,
                1,
                &peer_map,
                &foreign_mgr,
                &stats,
                &mut foreign_counters,
            )
            .await
            .is_ok(),
            "transit foreign network packet from credential parent peer must be dropped"
        );

        let mut admin_transit = ZCPacket::new_for_foreign_network(&hosted_net, 400, &inner);
        admin_transit.fill_peer_manager_hdr(300, 99, PacketType::ForeignNetworkPacket as u8);
        assert!(
            try_handle_foreign_network_packet(
                admin_transit,
                admin_ingress,
                1,
                &peer_map,
                &foreign_mgr,
                &stats,
                &mut foreign_counters,
            )
            .await
            .is_err(),
            "transit foreign network packet from live admin parent peer must continue forwarding"
        );

        // 本机托管 hosted-net 后，远端父网络凭证节点冒用本机 foreign_network_my_peer_id (400)
        // 不得进入本地外网出站分支，必须直接丢弃且不分配统计指标。
        let foreign_client_ctx = Arc::new(
            TestPeerConfig::new(NetworkIdentity::new(
                hosted_net.clone(),
                "hosted-secret".to_owned(),
            ))
            .build(),
        );
        let (f_c, f_s) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut foreign_client = PeerConn::new(
            77,
            foreign_client_ctx,
            f_c,
            Arc::new(PeerSessionStore::new()),
        );
        let mut foreign_server =
            PeerConn::new(400, server_ctx, f_s, Arc::new(PeerSessionStore::new()));
        let (r1, r2) = tokio::join!(
            foreign_client.do_handshake_as_client(),
            foreign_server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        r1.unwrap();
        r2.unwrap();
        foreign_mgr.add_peer_conn(foreign_server).await.unwrap();
        assert_eq!(foreign_mgr.get_network_peer_id(&hosted_net), Some(400));

        let spoof_stats = StatsManager::new();
        let mut spoof_counters = HashMap::new();
        let mut spoof_local_foreign = ZCPacket::new_for_foreign_network(&hosted_net, 300, &inner);
        spoof_local_foreign.fill_peer_manager_hdr(400, 300, PacketType::ForeignNetworkPacket as u8);
        assert!(
            try_handle_foreign_network_packet(
                spoof_local_foreign,
                cred_ingress,
                1,
                &peer_map,
                &foreign_mgr,
                &spoof_stats,
                &mut spoof_counters,
            )
            .await
            .is_ok(),
            "remote packet spoofing local foreign_network_my_peer_id must be dropped"
        );
        assert!(
            spoof_counters.is_empty() && spoof_stats.get_all_metrics().is_empty(),
            "spoofed local foreign packet must not enter outbound branch or allocate tx counters"
        );
        foreign_mgr.stop().await;
    }
}
