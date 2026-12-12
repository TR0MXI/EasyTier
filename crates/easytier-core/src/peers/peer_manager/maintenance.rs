//! 与节点管理器共同启停的会话、凭证和流量回收任务。
use super::{NicPacketProcessor, PeerManagerCore, init_packet_process_pipeline};
use super::{RecentTrafficTracker, close_untrusted_credential_peers};
use crate::events::CoreEventSink;
use crate::foundation::time::Instant;
use crate::peers::error::Error;
use crate::peers::{
    conn::{peer_map::PeerMap, peer_session::PeerSessionStore},
    context::CorePeerContext,
    foreign_network::client::ForeignNetworkClient,
    relay_peer_map::RelayPeerMap,
    traffic_metrics::TrafficMetricRecorder,
};
use parking_lot::Mutex as SyncMutex;
use std::sync::Arc;
use tokio::task::JoinSet;

pub(crate) struct PeerMaintenanceTasks {
    pub(super) peer_map: Arc<PeerMap>,
    pub(super) relay_peer_map: Arc<RelayPeerMap>,
    pub(super) recent_traffic: RecentTrafficTracker,
    pub(super) foreign_network_client: Arc<ForeignNetworkClient>,
    pub(super) peer_session_store: Arc<PeerSessionStore>,
    pub(super) context: Arc<CorePeerContext>,
    pub(super) traffic_metrics: Arc<TrafficMetricRecorder>,
}

impl PeerMaintenanceTasks {
    pub fn spawn_into(self, tasks: &SyncMutex<JoinSet<()>>) {
        self.spawn_clean_peer_without_conn_routine(tasks);
        self.spawn_relay_session_gc_routine(tasks);
        self.spawn_recent_traffic_gc_routine(tasks);
        self.spawn_peer_session_gc_routine(tasks);
        self.spawn_credential_gc_routine(tasks);
        self.spawn_traffic_metrics_gc_routine(tasks);
    }

    fn spawn_clean_peer_without_conn_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let peer_map = self.peer_map.clone();
        tasks.lock().spawn(async move {
            loop {
                peer_map.clean_peer_without_conn().await;
                tokio::select! {
                    _ = peer_map.wait_empty_peer_notify() => {}
                    _ = crate::foundation::time::sleep(std::time::Duration::from_secs(3)) => {}
                }
            }
        });
    }

    fn spawn_relay_session_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let relay_peer_map = self.relay_peer_map.clone();
        tasks.lock().spawn(async move {
            loop {
                relay_peer_map.evict_idle_sessions(std::time::Duration::from_secs(60));
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    fn spawn_recent_traffic_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let recent_traffic = self.recent_traffic.clone();
        let peers = self.peer_map.clone();
        let foreign_network_client = self.foreign_network_client.clone();
        tasks.lock().spawn(async move {
            loop {
                recent_traffic.gc(Instant::now(), |peer_id| {
                    super::admission::has_directly_connected_conn(
                        &peers,
                        &foreign_network_client,
                        peer_id,
                    )
                });
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    fn spawn_peer_session_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let peer_session_store = self.peer_session_store.clone();
        tasks.lock().spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(60)).await;
                peer_session_store.evict_unused_sessions();
            }
        });
    }

    fn spawn_credential_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let context = self.context.clone();
        let peer_map = self.peer_map.clone();
        tasks.lock().spawn(async move {
            loop {
                if context.settings.network_identity().network_secret.is_some() {
                    if context.trust.remove_expired_credentials() {
                        context
                            .events
                            .emit(crate::events::CoreEvent::CredentialChanged);
                    }

                    let network_name = context.settings.network_name();
                    close_untrusted_credential_peers(
                        peer_map.as_ref(),
                        &network_name,
                        |pubkey, network_name| {
                            context.trust.is_pubkey_trusted(pubkey, network_name)
                        },
                    )
                    .await;
                }
                crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    fn spawn_traffic_metrics_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let mut event_receiver = self.context.events.subscribe();
        let context = self.context.clone();
        let traffic_metrics = self.traffic_metrics.clone();
        tasks.lock().spawn(async move {
            loop {
                match event_receiver.recv().await {
                    Ok(crate::peers::context::PeerContextEvent::PeerRemoved(peer_id)) => {
                        traffic_metrics.remove_peer(peer_id);
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "traffic metrics GC receiver lagged; clearing peer cache to avoid stale metric attribution"
                        );
                        traffic_metrics.clear_peer_cache();
                        let new_receiver = context.events.subscribe();
                        event_receiver = new_receiver;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

impl PeerManagerCore {
    pub(crate) async fn withdraw_routes_before_stop(&self) -> bool {
        let Some(route) = self.route_algo_inst.ospf_route() else {
            return true;
        };
        route.withdraw_self_conn_info().await
    }

    /// 等待节点管理任务退出。
    pub async fn wait(&self) {
        while !self.tasks.lock().is_empty() {
            crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub(crate) async fn stop(&self) {
        self.data_workers.close();
        let mut tasks = {
            let mut task_slot = self.tasks.lock();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.data_workers.wait_for_workers().await;
        self.foreign_network_manager.stop().await;
        self.route.close().await;
        self.peer_rpc_mgr.stop().await;
        self.context.limits.stop().await;
        self.context
            .traffic
            .stats_manager()
            .stop_cleanup_task()
            .await;
        self.acl_filter.stop_cleanup_task().await;
    }

    pub(crate) async fn clear_resources(&self) {
        self.stop().await;
        self.foreign_network_client.stop();
        self.peers.clear_resources().await;
        self.foreign_network_client
            .get_peer_map()
            .clear_resources()
            .await;
        self.packet_io
            .peer_packet_process_pipeline
            .store(Arc::new(Vec::new()));
        self.packet_io
            .nic_packet_process_pipeline
            .store(Arc::new(Vec::new()));

        self.peer_rpc_mgr.rpc_server().registry().unregister_all();
    }

    pub(crate) async fn run(&self) -> Result<(), Error> {
        self.context.traffic.stats_manager().start_cleanup_task();

        if let Some(route) = self.route_algo_inst.ospf_route() {
            self.add_route(route).await;
        }

        init_packet_process_pipeline(
            &self.packet_io.peer_packet_process_pipeline,
            NicPacketProcessor::new(
                self.packet_io.nic_channel.clone(),
                &self.stats_manager(),
                &self.network_name,
            ),
            self.peer_rpc_tspt.packet_sender(),
        )
        .await;
        self.peer_rpc_mgr.run();

        self.start_peer_recv();
        PeerMaintenanceTasks {
            peer_map: self.peers.clone(),
            relay_peer_map: self.relay_peer_map.clone(),
            recent_traffic: self.recent_traffic.clone(),
            foreign_network_client: self.foreign_network_client.clone(),
            peer_session_store: self.peer_session_store.clone(),
            context: self.context.clone(),
            traffic_metrics: self.traffic_metrics.clone(),
        }
        .spawn_into(&self.tasks);

        self.foreign_network_client.run().await;

        Ok(())
    }
}
