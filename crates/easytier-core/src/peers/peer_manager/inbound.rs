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
    // 安全模式下直连包已由 PeerSessionTunnelFilter 按直连对端会话完成认证解密；
    // 经由其他对端转发而来（from_peer_id != ingress_peer_id，含伪造 from_peer_id = 0）的包必须经端到端中继密文校验。
    secure_mode_enabled
        && matches!(
            ingress,
            PeerPacketIngress::Peer { peer_id, .. } if peer_id != from_peer_id
        )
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
    let counters = if let Some(cached) = foreign_counters.get(foreign_network_name) {
        cached.clone()
    } else {
        let created = ForeignForwardCounters::new(stats_manager, foreign_network_name);
        if foreign_counters.len() >= MAX_CACHED_FOREIGN_NETWORK_COUNTERS {
            foreign_counters.clear();
        }
        foreign_counters.insert(foreign_network_name.to_owned(), created.clone());
        created
    };

    // 源端已将目的标识从外部网络中的本节点标识换为原网络标识。
    if to_peer_id == my_peer_id {
        // 解出发给本节点的外层封装，转发内部数据包。
        counters.rx_bytes.add(buf_len);
        counters.rx_packets.add(packet_count);
        let foreign_network_name = foreign_network_name.to_owned();
        let Some(inner) = packet.try_into_foreign_network_packet() else {
            return Ok(());
        };
        if let Err(e) = foreign_network_manager
            .forward_foreign_network_packet(&foreign_network_name, foreign_peer_id, inner)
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
        let Some(to_peer_id) = peer_map.get_origin_my_peer_id(foreign_network_name, to_peer_id)
        else {
            tracing::debug!(
                ?foreign_network_name,
                ?to_peer_id,
                "cannot find origin my peer id for foreign network."
            );
            return Err(packet);
        };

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
        // 目的节点不是本地，先查询其原网络标识再转发。
        counters.forwarded_bytes.add(buf_len);
        counters.forwarded_packets.add(packet_count);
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
}
