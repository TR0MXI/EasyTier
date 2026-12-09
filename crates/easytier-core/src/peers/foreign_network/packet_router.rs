use super::*;

struct ForeignNetworkForwardCounters {
    forward: ForwardTrafficCounters,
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
            forward: ForwardTrafficCounters::new(&stats_mgr, &label_set),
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

        while let Ok(envelope) = recv_packet_envelope_from_chan(&mut packet_recv).await {
            let (mut zc_packet, ingress) = envelope.into_parts();
            let buf_len = zc_packet.batch_buf_len();
            let packet_count = zc_packet.batch_len() as u64;
            let Some(hdr) = zc_packet.peer_manager_header() else {
                tracing::warn!("invalid packet, skip");
                continue;
            };
            tracing::trace!(?hdr, ?ingress, "recv packet in foreign network manager");
            let from_peer_id = hdr.from_peer_id.get();
            let packet_type = hdr.packet_type;
            let len = hdr.len.get();
            let to_peer_id = hdr.to_peer_id.get();
            let is_local_delivery = to_peer_id == my_node_id;
            if !matches!(ingress, PeerPacketIngress::Local) && from_peer_id == my_node_id {
                tracing::warn!(
                    ?ingress,
                    ?from_peer_id,
                    ?to_peer_id,
                    packet_type,
                    "dropping remote foreign network packet spoofing local peer id"
                );
                continue;
            }
            let is_locally_originated =
                matches!(ingress, PeerPacketIngress::Local) && from_peer_id == my_node_id;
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
                    let item_to_peer_id = item_hdr.to_peer_id.get();
                    let item_packet_type = item_hdr.packet_type;
                    if item_to_peer_id != my_node_id {
                        tracing::warn!(
                            ?item_from_peer_id,
                            ?item_to_peer_id,
                            ?my_node_id,
                            "dropping batched foreign packet not addressed to local node"
                        );
                        continue;
                    }
                    if !matches!(ingress, PeerPacketIngress::Local)
                        && item_from_peer_id == my_node_id
                    {
                        tracing::warn!(
                            ?ingress,
                            ?item_from_peer_id,
                            "dropping batched remote foreign packet spoofing local peer id"
                        );
                        continue;
                    }
                    if item_from_peer_id != my_node_id {
                        traffic_metrics
                            .record_rx(item_from_peer_id, item_packet_type, buf_len as u64)
                            .await;
                    }
                    if !relay_peer_map
                        .verify_and_decrypt_local(&mut zc_packet, |from| {
                            !(ingress.requires_end_to_end_relay_decryption(true, from)
                                || (matches!(ingress, PeerPacketIngress::ForeignParent { .. })
                                    && peer_map.has_live_peer(from)))
                        })
                        .await
                    {
                        continue;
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
                if !crate::peers::advance_forward_counter(&mut zc_packet) {
                    continue;
                }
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

                counters
                    .forward
                    .record(packet_type, buf_len as u64, zc_packet.batch_len() as u64);

                let policy =
                    crate::peers::route::forwarded_next_hop_policy(zc_packet.peer_manager_header());
                let gateway_peer_id = peer_map.get_gateway_peer_id(to_peer_id, policy.clone());

                let sent = match gateway_peer_id {
                    Some(peer_id) if peer_map.has_live_peer(peer_id) => {
                        if peer_id != to_peer_id && is_locally_originated {
                            match relay_peer_map.send_msg(zc_packet, to_peer_id, policy).await {
                                Ok(()) => true,
                                Err(e) => {
                                    tracing::error!(
                                        ?e,
                                        "send packet to foreign peer inside relay peer map failed"
                                    );
                                    false
                                }
                            }
                        } else {
                            match peer_map.send_msg_directly(zc_packet, peer_id).await {
                                Ok(()) => true,
                                Err(e) => {
                                    tracing::error!(
                                        ?e,
                                        "send packet to foreign peer inside peer map failed"
                                    );
                                    false
                                }
                            }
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
                        match pm_sender.send(foreign_packet).await {
                            Ok(()) => true,
                            Err(e) => {
                                tracing::error!("send packet to peer with pm failed: {:?}", e);
                                false
                            }
                        }
                    }
                };
                if sent && is_locally_originated {
                    traffic_metrics
                        .record_tx_batch(to_peer_id, packet_type, buf_len as u64, packet_count)
                        .await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::advance_forward_counter;

    #[test]
    fn advance_forward_counter_increments_and_drops_loops() {
        let mut pkt = ZCPacket::new_with_payload(b"payload");
        pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        pkt.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(true);

        // fill_peer_manager_hdr 将 forward_counter 初始化为 1，连续转发后递增至 8，第 9 跳时丢弃。
        for expected in 2..=8u8 {
            assert!(advance_forward_counter(&mut pkt));
            let hdr = pkt.peer_manager_header().unwrap();
            assert_eq!(hdr.forward_counter, expected);
            if expected > 3 {
                assert!(!hdr.is_latency_first());
            }
        }
        assert!(
            !advance_forward_counter(&mut pkt),
            "packet exceeding hop limit must be dropped"
        );
    }

    #[tokio::test]
    async fn secure_mode_router_drops_spoofed_rpc_and_preserves_direct_and_sibling_paths() {
        use crate::config::{PeerConnId, PeerConnectionOrigin};
        use crate::peers::test_support::{TestPeerConfig, secure_mode_config};

        let parent_context = Arc::new(
            TestPeerConfig::default()
                .with_secure_mode(secure_mode_config(1))
                .build(),
        );
        let my_node_id = 100;
        let (packet_tx, packet_rx) = crate::peers::packet_recv_chan_with_capacity(16);
        let (pm_tx, _pm_rx) = crate::peers::packet_recv_chan_with_capacity(16);
        let (rpc_tx, mut rpc_rx) = mpsc::unbounded_channel();

        let entry = ForeignNetworkEntry::new(
            NetworkIdentity::new("net".to_owned(), "secret".to_owned()),
            my_node_id,
            true,
            super::ForeignNetworkResources {
                rpc_registrar: Arc::new(()),
                parent_context,
                foreign_context_default_flags: Flags::default(),
                peer_session_store: Arc::new(PeerSessionStore::new()),
                packet_sender_to_mgr: pm_tx.clone(),
            },
        );
        let mut router = ForeignNetworkPacketRouter::new(&entry, packet_rx, pm_tx);
        router.rpc_sender = rpc_tx;
        let router_task = tokio::spawn(router.run());

        let direct_ingress = PeerPacketIngress::Peer {
            peer_id: 10,
            conn_id: PeerConnId::nil(),
            origin: PeerConnectionOrigin::Listener,
        };
        let sibling_ingress = PeerPacketIngress::ForeignParent { peer_id: Some(30) };
        let unverified_parent = PeerPacketIngress::ForeignParent { peer_id: None };

        // 1) 直连伪造邻居 / 2) 直连伪造本节点 / 3) 同级父网络伪造邻居 / 3b) 未认证父网络：均须丢弃；
        // 4) 直连节点自身 / 5) 已认证同级公网服务器自身：均须放行。
        for (payload, from_peer_id, ingress) in [
            (b"spoofed-20".as_slice(), 20, direct_ingress),
            (b"spoofed-self".as_slice(), my_node_id, direct_ingress),
            (b"spoofed-via-parent".as_slice(), 20, sibling_ingress),
            (b"unverified-parent".as_slice(), 30, unverified_parent),
            (b"direct-10".as_slice(), 10, direct_ingress),
            (b"sibling-30".as_slice(), 30, sibling_ingress),
        ] {
            let mut pkt = ZCPacket::new_with_payload(payload);
            pkt.fill_peer_manager_hdr(from_peer_id, my_node_id, PacketType::RpcReq as u8);
            packet_tx.send_with_ingress(pkt, ingress).await.unwrap();
        }

        drop(packet_tx);
        router_task.await.unwrap();

        let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| rpc_rx.try_recv().ok())
            .map(|pkt| pkt.payload().to_vec())
            .collect();
        assert_eq!(
            delivered,
            vec![b"direct-10".to_vec(), b"sibling-30".to_vec()]
        );
    }
}
