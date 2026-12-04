//! 与节点管理器共同启停的会话、凭证和流量回收任务。
use super::{RecentTrafficTracker, close_untrusted_credential_peers};
use crate::peers::{
    conn::{peer_map::PeerMap, peer_session::PeerSessionStore},
    context::ArcPeerContext,
    foreign_network::client::ForeignNetworkClient,
    relay_peer_map::RelayPeerMap,
    traffic_metrics::TrafficMetricRecorder,
};
use parking_lot::Mutex as SyncMutex;
use quanta::Instant;
use std::sync::Arc;
use tokio::task::JoinSet;

pub(crate) struct PeerMaintenanceTasks {
    pub(super) peer_map: Arc<PeerMap>,
    pub(super) relay_peer_map: Arc<RelayPeerMap>,
    pub(super) recent_traffic: RecentTrafficTracker,
    pub(super) foreign_network_client: Arc<ForeignNetworkClient>,
    pub(super) peer_session_store: Arc<PeerSessionStore>,
    pub(super) context: ArcPeerContext,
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
                crate::foundation::time::sleep(std::time::Duration::from_secs(3)).await;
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
                    if let Some(peer) = peers.get_peer_by_id(peer_id) {
                        peer.has_directly_connected_conn()
                    } else {
                        foreign_network_client.get_peer_map().has_peer(peer_id)
                    }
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
                if context.network_identity().network_secret.is_some() {
                    if context.remove_expired_credentials() {
                        context.issue_credential_changed();
                    }

                    let network_name = context.network_name();
                    close_untrusted_credential_peers(
                        peer_map.as_ref(),
                        &network_name,
                        |pubkey, network_name| context.is_pubkey_trusted(pubkey, network_name),
                    )
                    .await;
                }
                crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    fn spawn_traffic_metrics_gc_routine(&self, tasks: &SyncMutex<JoinSet<()>>) {
        let Some(mut event_receiver) = self.context.subscribe_peer_events() else {
            return;
        };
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
                        let Some(new_receiver) = context.subscribe_peer_events() else {
                            break;
                        };
                        event_receiver = new_receiver;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}
