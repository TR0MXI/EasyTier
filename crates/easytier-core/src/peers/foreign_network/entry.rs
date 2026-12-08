use super::*;

struct ForeignNetworkRouteInterface {
    my_peer_id: PeerId,
    peer_map: Weak<PeerMap>,
    network_identity: NetworkIdentity,
    global_peer_map: Weak<PeerMap>,
}

#[async_trait::async_trait]
impl RouteInterface for ForeignNetworkRouteInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        let Some(peer_map) = self.peer_map.upgrade() else {
            return vec![];
        };

        let mut global = if let Some(global_peer_map) = self.global_peer_map.upgrade() {
            global_peer_map
                .list_peers_own_foreign_network(&self.network_identity)
                .await
        } else {
            vec![]
        };
        let local = peer_map.list_peers_with_conn().await;
        global.extend(local.iter().cloned());
        global
            .into_iter()
            .filter(|peer_id| *peer_id != self.my_peer_id)
            .collect()
    }

    fn need_periodic_requery_peers(&self) -> bool {
        true
    }

    async fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        let peer_map = self.peer_map.upgrade()?;
        peer_map.get_peer_identity_type(peer_id)
    }

    async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        let peer_map = self.peer_map.upgrade()?;
        peer_map.get_peer_public_key(peer_id)
    }

    async fn route_sync_identity(
        &self,
        peer_id: PeerId,
    ) -> Option<(PeerIdentityType, Option<Vec<u8>>)> {
        if peer_id == self.my_peer_id {
            return None;
        }
        if let Some(identity) = self
            .peer_map
            .upgrade()?
            .get_peer_by_id(peer_id)
            .and_then(|peer| peer.live_route_sync_identity())
        {
            return Some(identity);
        }
        // Sibling public servers are adjacent through the parent network.
        self.global_peer_map
            .upgrade()?
            .list_peers_own_foreign_network(&self.network_identity)
            .await
            .contains(&peer_id)
            .then_some((PeerIdentityType::Admin, None))
    }

    async fn close_peer(&self, peer_id: PeerId) {
        if let Some(peer_map) = self.peer_map.upgrade() {
            let _ = peer_map.close_peer(peer_id).await;
        }
    }
}

struct RpcTransport {
    my_peer_id: PeerId,
    peer_map: Weak<PeerMap>,

    packet_recv: Mutex<UnboundedReceiver<ZCPacket>>,
}

#[async_trait::async_trait]
impl PeerRpcManagerTransport for RpcTransport {
    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn send(&self, msg: ZCPacket, dst_peer_id: PeerId) -> anyhow::Result<()> {
        tracing::debug!(
            "foreign network manager send rpc to peer: {:?}",
            dst_peer_id
        );
        let peer_map = self
            .peer_map
            .upgrade()
            .ok_or(anyhow::anyhow!("peer map is gone"))?;

        // 发回本地，由转发逻辑处理。
        peer_map.send_msg_directly(msg, self.my_peer_id).await?;
        Ok(())
    }

    async fn recv(&self) -> anyhow::Result<ZCPacket> {
        if let Some(packet) = self.packet_recv.lock().await.recv().await {
            tracing::trace!("recv rpc packet in foreign network manager rpc transport");
            Ok(packet)
        } else {
            Err(anyhow::anyhow!("unknown data store error"))
        }
    }
}

impl Drop for RpcTransport {
    fn drop(&mut self) {
        tracing::debug!(
            "drop rpc transport for foreign network manager, my_peer_id: {:?}",
            self.my_peer_id
        );
    }
}

impl ForeignNetworkEntry {
    pub(super) fn new(
        network: NetworkIdentity,
        my_peer_id: PeerId,
        relay_data: bool,
        resources: ForeignNetworkResources,
    ) -> Self {
        let ForeignNetworkResources {
            rpc_registrar,
            parent_context,
            foreign_context_default_flags,
            peer_session_store,
            packet_sender_to_mgr: pm_packet_sender,
        } = resources;
        let peer_context = build_foreign_peer_context(
            &network,
            &parent_context,
            relay_data,
            foreign_context_default_flags,
        );
        let socket_mark = peer_context.settings.flags().socket_mark;
        let stats_mgr = peer_context.traffic.stats_manager();
        let network_name = network.network_name.clone();

        let (packet_sender, packet_recv) = crate::peers::packet_recv_chan_with_capacity(128);

        let peer_map = Arc::new(PeerMap::new(
            packet_sender,
            peer_context.clone(),
            my_peer_id,
        ));
        let traffic_metrics = Arc::new(TrafficMetricRecorder::new(
            my_peer_id,
            Arc::new(crate::peers::traffic_metrics::LogicalTrafficMetrics::new(
                stats_mgr.clone(),
                network_name.clone(),
                MetricName::TrafficBytesTx,
                MetricName::TrafficPacketsTx,
                MetricName::TrafficBytesTxByInstance,
                MetricName::TrafficPacketsTxByInstance,
                crate::peers::traffic_metrics::InstanceLabelKind::To,
            )),
            Arc::new(crate::peers::traffic_metrics::LogicalTrafficMetrics::new(
                stats_mgr.clone(),
                network_name.clone(),
                MetricName::TrafficControlBytesTx,
                MetricName::TrafficControlPacketsTx,
                MetricName::TrafficControlBytesTxByInstance,
                MetricName::TrafficControlPacketsTxByInstance,
                crate::peers::traffic_metrics::InstanceLabelKind::To,
            )),
            Arc::new(crate::peers::traffic_metrics::LogicalTrafficMetrics::new(
                stats_mgr.clone(),
                network_name.clone(),
                MetricName::TrafficBytesRx,
                MetricName::TrafficPacketsRx,
                MetricName::TrafficBytesRxByInstance,
                MetricName::TrafficPacketsRxByInstance,
                crate::peers::traffic_metrics::InstanceLabelKind::From,
            )),
            Arc::new(crate::peers::traffic_metrics::LogicalTrafficMetrics::new(
                stats_mgr.clone(),
                network_name.clone(),
                MetricName::TrafficControlBytesRx,
                MetricName::TrafficControlPacketsRx,
                MetricName::TrafficControlBytesRxByInstance,
                MetricName::TrafficControlPacketsRxByInstance,
                crate::peers::traffic_metrics::InstanceLabelKind::From,
            )),
            {
                let peer_map = Arc::downgrade(&peer_map);
                move |peer_id| {
                    let peer_map = peer_map.clone();
                    async move {
                        let peer_map = peer_map.upgrade()?;
                        peer_map
                            .get_route_peer_info(peer_id)
                            .await
                            .as_ref()
                            .and_then(crate::peers::traffic_metrics::route_peer_info_instance_id)
                    }
                }
            },
        ));
        let relay_peer_map = relay_transport::new_relay_peer_map(
            peer_map.clone(),
            None,
            peer_context.clone(),
            my_peer_id,
            peer_session_store.clone(),
        );

        let (rpc_transport_sender, rpc_packet_recv) = mpsc::unbounded_channel();
        let peer_rpc = Arc::new(PeerRpcManager::new(RpcTransport {
            my_peer_id,
            peer_map: Arc::downgrade(&peer_map),
            packet_recv: Mutex::new(rpc_packet_recv),
        }));

        rpc_registrar.register_peer_rpc_services(
            &peer_rpc,
            &network.network_name,
            SocketContext::default().with_socket_mark(socket_mark),
        );

        let bps_limiter = parent_context
            .limits
            .foreign_forward_limiter(&network.network_name);

        let peer_center = Arc::new(PeerCenterInstance::new(Arc::new(
            PeerMapWithPeerRpcManager {
                peer_map: peer_map.clone(),
                rpc_mgr: peer_rpc.clone(),
                network_name: peer_context.settings.network_name(),
            },
        )));

        Self {
            my_peer_id,

            parent_settings: parent_context.settings.clone(),
            peer_context,
            network,
            peer_map,
            relay_peer_map,
            relay_data,
            pm_packet_sender: Mutex::new(Some(pm_packet_sender)),

            peer_rpc,
            rpc_sender: rpc_transport_sender,

            packet_recv: Mutex::new(Some(packet_recv)),

            bps_limiter,

            traffic_metrics,
            event_handler_started: AtomicBool::new(false),
            indexed_peers: parking_lot::Mutex::new(HashSet::new()),

            tasks: Mutex::new(JoinSet::new()),

            peer_center,

            lock: Mutex::new(()),
        }
    }

    async fn prepare_route(&self, global_peer_map: Weak<PeerMap>) {
        let public_ipv6_runtime: Arc<dyn PublicIpv6Runtime> =
            Arc::new(DisabledPublicIpv6Runtime::new(
                self.peer_context.settings.instance_id(),
                self.network.network_name.clone(),
            ));
        let route = PeerRoute::new(
            self.my_peer_id,
            self.peer_context.clone(),
            public_ipv6_runtime,
            self.peer_rpc.clone(),
        );
        route
            .open(Box::new(ForeignNetworkRouteInterface {
                my_peer_id: self.my_peer_id,
                peer_map: Arc::downgrade(&self.peer_map),
                network_identity: self.network.clone(),
                global_peer_map,
            }))
            .await
            .unwrap();

        route
            .set_route_cost_fn(self.peer_center.get_cost_calculator())
            .await;

        self.peer_map.add_route(route).await;
    }

    async fn start_packet_recv(&self) {
        let packet_recv = self.packet_recv.lock().await.take().unwrap();
        let pm_sender = self.pm_packet_sender.lock().await.take().unwrap();
        let router = ForeignNetworkPacketRouter::new(self, packet_recv, pm_sender);

        self.tasks.lock().await.spawn(router.run());
    }

    async fn run_relay_session_gc_routine(&self) {
        let relay_peer_map = self.relay_peer_map.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                relay_peer_map.evict_idle_sessions(std::time::Duration::from_secs(60));
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    async fn run_parent_feature_flag_sync_routine(&self) {
        let parent_settings = self.parent_settings.clone();
        let foreign_settings = self.peer_context.settings.clone();
        let relay_data = self.relay_data;
        let mut runtime_changes = parent_settings.subscribe_runtime_changes();
        sync_foreign_avoid_relay_data(&parent_settings, &foreign_settings, relay_data);
        self.tasks.lock().await.spawn(async move {
            loop {
                if runtime_changes.changed().await.is_err() {
                    break;
                }
                sync_foreign_avoid_relay_data(&parent_settings, &foreign_settings, relay_data);
            }
        });
    }

    pub(super) async fn prepare(&self, global_peer_map: Weak<PeerMap>) {
        self.prepare_route(global_peer_map).await;
        self.start_packet_recv().await;
        self.run_relay_session_gc_routine().await;
        self.run_parent_feature_flag_sync_routine().await;
        self.peer_rpc.run();
        self.peer_center.init().await;
    }

    pub(super) async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        drop(tasks);
        self.peer_center.stop().await;
        self.peer_rpc.stop().await;
        self.peer_map.clear_resources().await;
        self.peer_context.limits.stop().await;
    }
}

impl Drop for ForeignNetworkEntry {
    fn drop(&mut self) {
        self.peer_rpc
            .rpc_server()
            .registry()
            .unregister_by_domain(&self.network.network_name);
        self.peer_context
            .trust
            .remove_trusted_keys(&self.network.network_name);

        tracing::debug!(self.my_peer_id, ?self.network, "drop foreign network entry");
    }
}
