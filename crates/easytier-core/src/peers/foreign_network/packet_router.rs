use super::*;

struct ForeignNetworkForwardCounters {
    forward_data_bytes: CounterHandle,
    forward_data_packets: CounterHandle,
    forward_control_bytes: CounterHandle,
    forward_control_packets: CounterHandle,
    rx_bytes: CounterHandle,
    rx_packets: CounterHandle,
}

pub(super) struct ForeignNetworkPacketRouter {
    my_node_id: PeerId,
    packet_recv: PacketRecvChanReceiver,
    rpc_sender: UnboundedSender<ZCPacket>,
    peer_map: Arc<PeerMap>,
    relay_peer_map: Arc<RelayPeerMap>,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    parent_settings: Arc<PeerSettings>,
    relay_data: bool,
    pm_sender: PacketRecvChan,
    network_name: String,
    bps_limiter: Option<ArcByteLimiter>,
    counters: ForeignNetworkForwardCounters,
}

impl ForeignNetworkPacketRouter {
    pub(super) fn new(
        entry: &ForeignNetworkEntry,
        packet_recv: PacketRecvChanReceiver,
        pm_sender: PacketRecvChan,
    ) -> Self {
        let network_name = entry.network.network_name.clone();
        let stats_mgr = entry.peer_context.traffic.stats_manager();
        let label_set =
            LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone()));
        let counters = ForeignNetworkForwardCounters {
            forward_data_bytes: stats_mgr
                .get_counter(MetricName::TrafficBytesForwarded, label_set.clone()),
            forward_data_packets: stats_mgr
                .get_counter(MetricName::TrafficPacketsForwarded, label_set.clone()),
            forward_control_bytes: stats_mgr
                .get_counter(MetricName::TrafficControlBytesForwarded, label_set.clone()),
            forward_control_packets: stats_mgr.get_counter(
                MetricName::TrafficControlPacketsForwarded,
                label_set.clone(),
            ),
            rx_bytes: stats_mgr.get_counter(MetricName::TrafficBytesSelfRx, label_set.clone()),
            rx_packets: stats_mgr.get_counter(MetricName::TrafficPacketsRx, label_set),
        };

        Self {
            my_node_id: entry.my_peer_id,
            packet_recv,
            rpc_sender: entry.rpc_sender.clone(),
            peer_map: entry.peer_map.clone(),
            relay_peer_map: entry.relay_peer_map.clone(),
            traffic_metrics: entry.traffic_metrics.clone(),
            parent_settings: entry.parent_settings.clone(),
            relay_data: entry.relay_data,
            pm_sender,
            network_name,
            bps_limiter: entry.bps_limiter.clone(),
            counters,
        }
    }

    pub async fn run(self) {
        let Self {
            my_node_id,
            mut packet_recv,
            rpc_sender,
            peer_map,
            relay_peer_map,
            traffic_metrics,
            parent_settings,
            relay_data,
            pm_sender,
            network_name,
            bps_limiter,
            counters,
        } = self;

        while let Ok(zc_packet) = recv_packet_from_chan(&mut packet_recv).await {
            let buf_len = zc_packet.batch_buf_len();
            let packet_count = zc_packet.batch_len() as u64;
            let Some(hdr) = zc_packet.peer_manager_header() else {
                tracing::warn!("invalid packet, skip");
                continue;
            };
            tracing::trace!(?hdr, "recv packet in foreign network manager");
            let from_peer_id = hdr.from_peer_id.get();
            let packet_type = hdr.packet_type;
            let len = hdr.len.get();
            let to_peer_id = hdr.to_peer_id.get();
            let is_local_delivery = to_peer_id == my_node_id;
            let is_locally_originated = from_peer_id == my_node_id;
            if is_local_delivery {
                if packet_type == PacketType::RelayHandshake as u8
                    || packet_type == PacketType::RelayHandshakeAck as u8
                {
                    if !is_locally_originated {
                        traffic_metrics
                            .record_rx(from_peer_id, packet_type, buf_len as u64)
                            .await;
                    }
                    let _ = relay_peer_map.handle_handshake_packet(zc_packet).await;
                    continue;
                }

                for mut zc_packet in zc_packet.into_batch() {
                    let buf_len = zc_packet.buf_len();
                    let Some(item_hdr) = zc_packet.peer_manager_header() else {
                        tracing::warn!("invalid batched packet in foreign network, skip");
                        continue;
                    };
                    let item_from_peer_id = item_hdr.from_peer_id.get();
                    let item_packet_type = item_hdr.packet_type;
                    let item_is_encrypted = item_hdr.is_encrypted();
                    if item_from_peer_id != my_node_id {
                        traffic_metrics
                            .record_rx(item_from_peer_id, item_packet_type, buf_len as u64)
                            .await;
                    }
                    if relay_peer_map.is_secure_mode_enabled() && item_is_encrypted {
                        match relay_peer_map.decrypt_if_needed(&mut zc_packet).await {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::error!("secure session not found");
                                continue;
                            }
                            Err(e) => {
                                tracing::error!(?e, "secure decrypt failed");
                                continue;
                            }
                        }
                    }

                    if item_packet_type == PacketType::TaRpc as u8
                        || item_packet_type == PacketType::RpcReq as u8
                        || item_packet_type == PacketType::RpcResp as u8
                    {
                        counters.rx_bytes.add(buf_len as u64);
                        counters.rx_packets.inc();
                        if rpc_sender.send(zc_packet).is_err() {
                            tracing::debug!(
                                "foreign network rpc receiver closed, dropping rpc packet"
                            );
                        }
                        continue;
                    }
                    tracing::trace!(
                        packet_type = ?item_packet_type,
                        ?len,
                        from_peer_id = ?item_from_peer_id,
                        ?to_peer_id,
                        "ignore packet in foreign network"
                    );
                }
            } else {
                if is_relay_data_packet_type(packet_type) {
                    let disable_relay_data = parent_settings.disable_relay_data();
                    if !relay_data || disable_relay_data {
                        tracing::debug!(
                            ?from_peer_id,
                            ?to_peer_id,
                            packet_type,
                            disable_relay_data,
                            "drop foreign network relay data"
                        );
                        continue;
                    }
                    if let Some(bps_limiter) = &bps_limiter
                        && let Some(payload_len) = data_packet_payload_len(&zc_packet)
                        && !bps_limiter.try_consume(payload_len)
                    {
                        continue;
                    }
                }

                match traffic_kind(packet_type) {
                    TrafficKind::Data => {
                        counters.forward_data_bytes.add(buf_len as u64);
                        counters
                            .forward_data_packets
                            .add(zc_packet.batch_len() as u64);
                    }
                    TrafficKind::Control => {
                        counters.forward_control_bytes.add(buf_len as u64);
                        counters
                            .forward_control_packets
                            .add(zc_packet.batch_len() as u64);
                    }
                }

                let policy = crate::peers::route::forwarded_next_hop_policy(Some(hdr));
                let gateway_peer_id = peer_map.get_gateway_peer_id(to_peer_id, policy.clone());

                match gateway_peer_id {
                    Some(peer_id) if peer_map.has_live_peer(peer_id) => {
                        if peer_id != to_peer_id && hdr.from_peer_id.get() == my_node_id {
                            if let Err(e) =
                                relay_peer_map.send_msg(zc_packet, to_peer_id, policy).await
                            {
                                tracing::error!(
                                    ?e,
                                    "send packet to foreign peer inside relay peer map failed"
                                );
                            } else if is_locally_originated {
                                traffic_metrics
                                    .record_tx_batch(
                                        to_peer_id,
                                        packet_type,
                                        buf_len as u64,
                                        packet_count,
                                    )
                                    .await;
                            }
                        } else if let Err(e) = peer_map.send_msg_directly(zc_packet, peer_id).await
                        {
                            tracing::error!(
                                ?e,
                                "send packet to foreign peer inside peer map failed"
                            );
                        } else if is_locally_originated {
                            traffic_metrics
                                .record_tx_batch(
                                    to_peer_id,
                                    packet_type,
                                    buf_len as u64,
                                    packet_count,
                                )
                                .await;
                        }
                    }
                    _ => {
                        let mut foreign_packet = ZCPacket::new_for_foreign_network(
                            &network_name,
                            to_peer_id,
                            &zc_packet,
                        );
                        let via_peer = gateway_peer_id.unwrap_or(to_peer_id);
                        foreign_packet.fill_peer_manager_hdr(
                            my_node_id,
                            via_peer,
                            PacketType::ForeignNetworkPacket as u8,
                        );
                        if let Err(e) = pm_sender.send(foreign_packet).await {
                            tracing::error!("send packet to peer with pm failed: {:?}", e);
                        } else if is_locally_originated {
                            traffic_metrics
                                .record_tx_batch(
                                    to_peer_id,
                                    packet_type,
                                    buf_len as u64,
                                    packet_count,
                                )
                                .await;
                        }
                    }
                };
            }
        }
    }
}
