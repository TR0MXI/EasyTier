#[cfg(test)]
use super::{BoxPeerPacketFilter, PipelineEntry, pipeline};
use std::sync::Arc;

use super::{
    PeerManagerCore,
    outbound::{PeerPacketEncoding, send_msg_internal},
    pipeline::{PeerPacketPipeline, PeerPipelineEntry},
};
use crate::{
    config::PeerId,
    foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager},
    packet::{
        PacketType, ZCPacket,
        compressor::{Compressor as _, DefaultCompressor},
        traffic::{TrafficKind, is_relay_data_packet_type, traffic_kind},
    },
    peers::{
        PacketRecvChanReceiver, PeerPacketFilterResult, PeerPacketIngress,
        acl::AclFilter,
        conn::peer_map::PeerMap,
        context::{ArcPeerContext, PeerContext},
        foreign_network::{ForeignNetworkManager, client::ForeignNetworkClient},
        recv_packet_envelope_from_chan,
        relay_peer_map::RelayPeerMap,
        route::{ArcRoute, NextHopPolicy},
        traffic_metrics::TrafficMetricRecorder,
    },
    tunnel::encrypt::Encryptor,
};

impl PeerManagerCore {
    pub(super) fn start_peer_recv(&self) {
        let packet_recv = self.packet_recv.lock().take().unwrap();
        let is_credential_node = self.context.network_identity().network_secret.is_none()
            && self.encoding.is_secure_mode_enabled;
        let stats = self.context.stats_manager();
        let labels =
            LabelSet::new().with_label_type(LabelType::NetworkName(self.network_name.clone()));
        let counter = |name| stats.get_counter(name, labels.clone());
        let local = Arc::new(LocalPacketDelivery {
            decryptor: (!self.encoding.is_secure_mode_enabled)
                .then(|| self.encoding.encryptor.clone()),
            pipeline: self.packet_io.peer_packet_process_pipeline.clone(),
            acl_filter: self.acl_filter.clone(),
            context: self.context.clone(),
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
            context: self.context.clone(),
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
        };

        let mut tasks = self.tasks.lock();
        self.data_workers.start(local);
        tasks.spawn(router.run(packet_recv));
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

pub(in crate::peers) struct LocalPacketDelivery {
    decryptor: Option<Arc<dyn Encryptor>>,
    pipeline: PeerPacketPipeline,
    acl_filter: Arc<AclFilter>,
    context: ArcPeerContext,
    route: ArcRoute,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    self_rx_bytes: CounterHandle,
    self_rx_packets: CounterHandle,
    compress_rx_bytes_before: CounterHandle,
    compress_rx_bytes_after: CounterHandle,
}

struct PeerPacketRouter {
    my_peer_id: PeerId,
    peers: Arc<PeerMap>,
    local: Arc<LocalPacketDelivery>,
    foreign_client: Arc<ForeignNetworkClient>,
    relay_peer_map: Arc<RelayPeerMap>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    encoding: PeerPacketEncoding,
    context: ArcPeerContext,
    is_credential_node: bool,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    stats_mgr: Arc<StatsManager>,
    counters: PeerPacketRouterCounters,
}

impl PeerPacketRouter {
    async fn run(self, mut packet_recv: PacketRecvChanReceiver) {
        while let Ok(envelope) = recv_packet_envelope_from_chan(&mut packet_recv).await {
            let (packet, ingress) = envelope.into_parts();
            self.handle_packet(packet, ingress).await;
        }
    }

    async fn handle_packet(&self, mut ret: ZCPacket, ingress: PeerPacketIngress) {
        let Some(header) = ret.peer_manager_header() else {
            tracing::warn!(?ret, "invalid packet, skip");
            return;
        };
        let foreign = header.packet_type == PacketType::ForeignNetworkPacket as u8;
        let to_peer_id = header.to_peer_id.get();
        if foreign || to_peer_id != self.my_peer_id {
            if should_drop_relay_data(self.context.disable_relay_data(), &ret, ingress, || {
                self.peers.has_direct_attached_peer(to_peer_id)
            }) {
                tracing::debug!(?to_peer_id, connection = ?ingress.peer_connection(), "dropping disabled relay data");
                return;
            }
            if foreign {
                match try_handle_foreign_network_packet(
                    ret,
                    self.my_peer_id,
                    &self.peers,
                    &self.foreign_network_manager,
                    self.stats_mgr.as_ref(),
                )
                .await
                {
                    Ok(()) => return,
                    Err(packet) => ret = packet,
                }
            }
        }
        if to_peer_id == self.my_peer_id {
            for packet in ret.into_batch() {
                self.handle_local_packet(packet).await;
            }
            return;
        }

        self.forward_packet(ret).await;
    }

    async fn forward_packet(&self, mut ret: ZCPacket) {
        let buf_len = ret.batch_buf_len();
        let hdr = ret.mut_peer_manager_header().unwrap();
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
            let header = packet.mut_peer_manager_header().unwrap();
            header.forward_counter = forward_counter;
            header.set_latency_first(latency_first);
        });

        if from_peer_id == self.my_peer_id {
            self.counters.compress_tx_bytes_before.add(buf_len as u64);

            if packet_type == PacketType::Data as u8
                || packet_type == PacketType::KcpSrc as u8
                || packet_type == PacketType::KcpDst as u8
            {
                let _ = self.encoding.encode(&mut ret).await;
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

    async fn handle_local_packet(&self, mut ret: ZCPacket) {
        let wire_len = ret.buf_len();
        let header = ret.peer_manager_header().unwrap();
        let packet_type = header.packet_type;
        let is_encrypted = header.is_encrypted();
        if packet_type == PacketType::RelayHandshake as u8
            || packet_type == PacketType::RelayHandshakeAck as u8
        {
            let _ = self.relay_peer_map.handle_handshake_packet(ret).await;
            return;
        }
        if self.encoding.is_secure_mode_enabled && is_encrypted {
            match self.relay_peer_map.decrypt_if_needed(&mut ret).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!("secure session not found");
                    return;
                }
                Err(e) => {
                    tracing::error!(?e, "secure decrypt failed");
                    return;
                }
            }
        }

        self.local.deliver(ret, wire_len).await;
    }
}

impl LocalPacketDelivery {
    pub(in crate::peers) async fn deliver(&self, mut ret: ZCPacket, buf_len: usize) {
        let header = ret.peer_manager_header().unwrap();
        let packet_type = header.packet_type;
        let from_peer_id = header.from_peer_id.get();
        if let Some(decryptor) = &self.decryptor
            && let Err(err) = decryptor.decrypt(&mut ret)
        {
            tracing::error!(?err, "decrypt failed");
            return;
        }
        self.self_rx_bytes.add(buf_len as u64);
        self.self_rx_packets.inc();
        self.traffic_metrics
            .record_rx(from_peer_id, packet_type, buf_len as u64)
            .await;
        self.compress_rx_bytes_before.add(buf_len as u64);

        let compressor = DefaultCompressor {};
        if let Err(e) = compressor.decompress(&mut ret).await {
            tracing::error!(?e, "decompress failed");
            return;
        }

        self.compress_rx_bytes_after.add(ret.buf_len() as u64);

        if !self.acl_filter.process_packet_with_acl(
            &ret,
            true,
            self.context.ipv4().map(|x| x.address()),
            |dst| self.context.is_ip_local_ipv6(&dst),
            self.route.as_ref(),
        ) {
            return;
        }

        tracing::trace!(?ret, "try_process_packet_from_peer");
        let pipelines = self.pipeline.load_full();
        process_peer_packet(&pipelines, ret).await;
    }
}

pub(super) async fn process_peer_packet(pipelines: &[PeerPipelineEntry], packet: ZCPacket) {
    let mut first = Some((packet, pipelines.len()));
    // 单包路径不分配此队列。
    let mut pending = Vec::new();
    'packets: while let Some((mut packet, next)) = first.take().or_else(|| pending.pop()) {
        for (index, pipeline) in pipelines[..next].iter().enumerate().rev() {
            let Some(filter) = pipeline.filter_if_active() else {
                continue;
            };
            match filter.try_process_packet_from_peer(packet).await {
                PeerPacketFilterResult::Consumed => continue 'packets,
                PeerPacketFilterResult::Pass(next) => packet = next,
                PeerPacketFilterResult::PassBatch(packets) => {
                    // 每个包从产生它的过滤器之后继续处理。
                    pending.extend(packets.into_iter().rev().map(|packet| (packet, index)));
                    continue 'packets;
                }
            }
        }
        tracing::error!(?packet, "unhandled packet");
    }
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

async fn try_handle_foreign_network_packet(
    mut packet: ZCPacket,
    my_peer_id: PeerId,
    peer_map: &PeerMap,
    foreign_network_manager: &ForeignNetworkManager,
    stats_manager: &StatsManager,
) -> Result<(), ZCPacket> {
    let pm_header = packet.peer_manager_header().unwrap();
    let from_peer_id = pm_header.from_peer_id.get();
    let to_peer_id = pm_header.to_peer_id.get();

    let foreign_hdr = packet.foreign_network_hdr().unwrap();
    let foreign_network_name = foreign_hdr.get_network_name(packet.payload());
    let foreign_peer_id = foreign_hdr.get_dst_peer_id();

    let foreign_network_my_peer_id =
        foreign_network_manager.get_network_peer_id(&foreign_network_name);

    let buf_len = packet.batch_buf_len();
    let packet_count = packet.batch_len() as u64;
    let label_set =
        LabelSet::new().with_label_type(LabelType::NetworkName(foreign_network_name.clone()));
    let add_counter = move |bytes_metric, packets_metric| {
        stats_manager
            .get_counter(bytes_metric, label_set.clone())
            .add(buf_len as u64);
        stats_manager
            .get_counter(packets_metric, label_set)
            .add(packet_count);
    };

    // 源端已将目的标识从外部网络中的本节点标识换为原网络标识。
    if to_peer_id == my_peer_id {
        // 解出发给本节点的外层封装，转发内部数据包。
        add_counter(
            MetricName::TrafficBytesForeignForwardRx,
            MetricName::TrafficPacketsForeignForwardRx,
        );
        if let Err(e) = foreign_network_manager
            .forward_foreign_network_packet(
                &foreign_network_name,
                foreign_peer_id,
                packet.foreign_network_packet(),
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
        // 将外部网络视角下的目的标识换为原网络的目的标识。
        let Some(to_peer_id) = peer_map
            .get_origin_my_peer_id(&foreign_network_name, to_peer_id)
            .await
        else {
            tracing::debug!(
                ?foreign_network_name,
                ?to_peer_id,
                "cannot find origin my peer id for foreign network."
            );
            return Err(packet);
        };

        add_counter(
            MetricName::TrafficBytesForeignForwardTx,
            MetricName::TrafficPacketsForeignForwardTx,
        );

        // 将外部网络中的本节点标识替换为原网络标识。
        packet.for_each_packet_mut(|packet| {
            packet
                .mut_peer_manager_header()
                .unwrap()
                .to_peer_id
                .set(to_peer_id);
        });

        // 将外部网络管理器生成的包转发给其他节点。
        if let Err(e) = peer_map
            .send_msg(packet, to_peer_id, NextHopPolicy::LeastHop)
            .await
        {
            tracing::debug!(
                ?e,
                ?to_peer_id,
                "send_msg_directly failed when forward local generated foreign network packet"
            );
        }
        Ok(())
    } else {
        // 目的节点不是本地，先查询其原网络标识再转发。
        add_counter(
            MetricName::TrafficBytesForeignForwardForwarded,
            MetricName::TrafficPacketsForeignForwardForwarded,
        );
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
