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
                    let item_is_encrypted = item_hdr.is_encrypted();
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
                    if relay_peer_map.is_secure_mode_enabled() {
                        if item_is_encrypted {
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
                        } else if !is_unencrypted_foreign_local_delivery_allowed(
                            true,
                            ingress,
                            item_from_peer_id,
                            peer_map.has_live_peer(item_from_peer_id),
                        ) {
                            tracing::warn!(
                                from_peer_id = item_from_peer_id,
                                packet_type = item_packet_type,
                                ?ingress,
                                "dropping unencrypted relayed or spoofed packet in foreign network secure mode"
                            );
                            continue;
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
                if !advance_forward_counter(&mut zc_packet) {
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

                let policy =
                    crate::peers::route::forwarded_next_hop_policy(zc_packet.peer_manager_header());
                let gateway_peer_id = peer_map.get_gateway_peer_id(to_peer_id, policy.clone());

                match gateway_peer_id {
                    Some(peer_id) if peer_map.has_live_peer(peer_id) => {
                        if peer_id != to_peer_id && is_locally_originated {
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

fn is_unencrypted_foreign_local_delivery_allowed(
    secure_mode_enabled: bool,
    ingress: PeerPacketIngress,
    from_peer_id: PeerId,
    sender_is_live_direct_peer: bool,
) -> bool {
    if ingress.requires_end_to_end_relay_decryption(secure_mode_enabled, from_peer_id) {
        return false;
    }
    if secure_mode_enabled
        && matches!(ingress, PeerPacketIngress::ForeignParent { .. })
        && sender_is_live_direct_peer
    {
        return false;
    }
    true
}

fn advance_forward_counter(packet: &mut ZCPacket) -> bool {
    let Some(hdr) = packet.mut_peer_manager_header() else {
        return false;
    };
    if hdr.forward_counter > 7 {
        tracing::warn!(?hdr, "foreign network forward counter exceed, drop packet");
        return false;
    }
    if hdr.forward_counter > 2 && hdr.is_latency_first() {
        tracing::trace!(
            ?hdr,
            "set_latency_first false in foreign network because too many hop"
        );
        hdr.set_latency_first(false);
    }
    hdr.forward_counter += 1;
    let forward_counter = hdr.forward_counter;
    let latency_first = hdr.is_latency_first();
    packet.for_each_packet_mut(|item| {
        if let Some(header) = item.mut_peer_manager_header() {
            header.forward_counter = forward_counter;
            header.set_latency_first(latency_first);
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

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
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
        use easytier_proto::common::SecureModeConfig;

        use crate::config::{PeerConnId, PeerConnectionOrigin};
        use crate::peers::test_support::TestPeerConfig;

        let params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
        let kp = snow::Builder::new(params).generate_keypair().unwrap();
        let parent_context = Arc::new(
            TestPeerConfig::default()
                .with_secure_mode(SecureModeConfig {
                    enabled: true,
                    local_private_key: Some(BASE64_STANDARD.encode(&kp.private)),
                    local_public_key: Some(BASE64_STANDARD.encode(&kp.public)),
                })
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

        // 1. 直连凭证节点 10 伪造邻居 20 的未加密 RpcReq：必须丢弃。
        let mut spoofed_neighbor = ZCPacket::new_with_payload(b"spoofed-20");
        spoofed_neighbor.fill_peer_manager_hdr(20, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(spoofed_neighbor, direct_ingress)
            .await
            .unwrap();

        // 2. 直连节点 10 伪造本服务器 ID：必须丢弃。
        let mut spoofed_self = ZCPacket::new_with_payload(b"spoofed-self");
        spoofed_self.fill_peer_manager_hdr(my_node_id, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(spoofed_self, direct_ingress)
            .await
            .unwrap();

        // 3. 同级公网服务器 30 经父网络送来伪造内层源 20 的未加密 RpcReq：必须丢弃。
        let mut spoofed_parent = ZCPacket::new_with_payload(b"spoofed-via-parent");
        spoofed_parent.fill_peer_manager_hdr(20, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(
                spoofed_parent,
                PeerPacketIngress::ForeignParent { peer_id: Some(30) },
            )
            .await
            .unwrap();

        // 3b. 父网络未认证来源（ForeignParent { peer_id: None }）送来未加密 RpcReq：必须丢弃。
        let mut unverified_parent = ZCPacket::new_with_payload(b"unverified-parent");
        unverified_parent.fill_peer_manager_hdr(30, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(
                unverified_parent,
                PeerPacketIngress::ForeignParent { peer_id: None },
            )
            .await
            .unwrap();

        // 4. 直连节点 10 发送自身的未加密 RpcReq（如直连或兼容旧节点）：必须放行。
        let mut direct_own = ZCPacket::new_with_payload(b"direct-10");
        direct_own.fill_peer_manager_hdr(10, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(direct_own, direct_ingress)
            .await
            .unwrap();

        // 5. 同级公网服务器 30 发送自身的未加密 RpcReq：必须放行。
        let mut sibling_own = ZCPacket::new_with_payload(b"sibling-30");
        sibling_own.fill_peer_manager_hdr(30, my_node_id, PacketType::RpcReq as u8);
        packet_tx
            .send_with_ingress(
                sibling_own,
                PeerPacketIngress::ForeignParent { peer_id: Some(30) },
            )
            .await
            .unwrap();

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
