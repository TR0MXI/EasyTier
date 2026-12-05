#![allow(clippy::field_reassign_with_default)]

use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

use dashmap::DashMap;
use easytier_proto::common::{Flags, PeerFeatureFlag};

use super::{
    ForeignNetworkEntry, ForeignNetworkManager, ForeignNetworkManagerData,
    abort_and_join_persistent_tasks, build_foreign_peer_context, desired_foreign_avoid_relay_data,
    sync_foreign_avoid_relay_data,
};

use crate::peers::whitelist::check_network_in_relay_whitelist;

use crate::{
    config::peers::PeerRuntimeSnapshot,
    config::runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
    foundation::stats::{LabelSet, LabelType, MetricName},
    peers::{
        conn::{peer_map::PeerMap, peer_session::PeerSessionStore},
        context::{
            ArcPeerContext, CorePeerContext, CorePeerContextAdapters, NetworkIdentity, PeerContext,
        },
        error::Error,
        packet_recv_chan_with_capacity,
    },
    proto::common::StunInfo,
};

fn new_test_foreign_entry(network_name: &str) -> Arc<ForeignNetworkEntry> {
    let parent = Arc::new(CorePeerContext::new(
        CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(PeerRuntimeSnapshot::default()),
        ),
        Arc::new(()),
        CorePeerContextAdapters {
            stun_info_source: None,
            events: Arc::new(()),
            credential_storage: None,
        },
    ));
    let (packet_sender, _packet_receiver) = packet_recv_chan_with_capacity(128);
    Arc::new(ForeignNetworkEntry::new(
        NetworkIdentity::new(network_name.to_owned(), "secret".to_owned()),
        1,
        true,
        super::ForeignNetworkResources {
            rpc_registrar: Arc::new(()),
            parent_context: parent,
            foreign_context_default_flags: Flags::default(),
            peer_session_store: Arc::new(PeerSessionStore::new()),
            packet_sender_to_mgr: packet_sender,
        },
    ))
}

fn new_test_manager_data() -> ForeignNetworkManagerData {
    ForeignNetworkManagerData {
        network_peer_maps: DashMap::new(),
        peer_network_map: DashMap::new(),
        network_peer_last_update: DashMap::new(),
        global_peer_map: Weak::<PeerMap>::new(),
        lock: std::sync::Mutex::new(()),
    }
}

#[tokio::test]
async fn lag_reset_waits_for_admission_and_cleans_only_its_indexed_peers() {
    let network_name = "foreign".to_owned();
    let other_network = "other".to_owned();
    let entry = new_test_foreign_entry(&network_name);

    let data = new_test_manager_data();
    data.network_peer_maps
        .insert(network_name.clone(), entry.clone());
    for peer_id in [10, 20] {
        data.peer_network_map
            .entry(peer_id)
            .or_default()
            .insert(network_name.clone());
        entry.indexed_peers.lock().insert(peer_id);
    }
    data.peer_network_map
        .get_mut(&20)
        .unwrap()
        .insert(other_network.clone());

    let entry_for_reset = Arc::downgrade(&entry);
    let entry_lock = entry.lock.lock().await;
    let reset_succeeded = {
        let reset = data.remove_network_and_close_peers(&network_name, &entry_for_reset);
        tokio::pin!(reset);
        assert!(matches!(
            futures::poll!(reset.as_mut()),
            std::task::Poll::Pending
        ));
        drop(entry_lock);
        reset.await
    };
    assert!(reset_succeeded);

    assert!(!data.network_peer_maps.contains_key(&network_name));
    assert!(!data.peer_network_map.contains_key(&10));
    assert_eq!(
        data.peer_network_map
            .get(&20)
            .unwrap()
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        [other_network]
    );
    assert!(entry.indexed_peers.lock().is_empty());
    assert!(!data.network_peer_last_update.contains_key(&network_name));
}

#[tokio::test]
async fn peer_index_commit_rejects_an_entry_that_is_no_longer_current() {
    let network_name = "foreign".to_owned();
    let old_entry = new_test_foreign_entry(&network_name);
    let current_entry = new_test_foreign_entry(&network_name);
    let data = new_test_manager_data();
    data.network_peer_maps
        .insert(network_name.clone(), current_entry.clone());

    data.remove_empty_network_if_current(&network_name, &Arc::downgrade(&old_entry));
    assert!(
        data.network_peer_maps
            .get(&network_name)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), &current_entry))
    );
    assert!(!data.record_peer_if_current(&network_name, &old_entry, 10));
    assert!(!data.peer_network_map.contains_key(&10));
    assert!(!data.is_current_entry(&network_name, &old_entry));
    assert!(data.is_current_entry(&network_name, &current_entry));
    assert!(!data.record_peer_if_current(&network_name, &current_entry, 10));
    for peer_id in [10, 11] {
        data.peer_network_map
            .entry(peer_id)
            .or_default()
            .insert(network_name.clone());
        current_entry.indexed_peers.lock().insert(peer_id);
    }
    assert!(
        data.peer_network_map
            .get(&10)
            .unwrap()
            .contains(&network_name)
    );
    assert!(current_entry.indexed_peers.lock().contains(&10));

    data.remove_peer(10, &network_name, &Arc::downgrade(&old_entry));
    assert!(
        data.peer_network_map
            .get(&10)
            .unwrap()
            .contains(&network_name)
    );

    data.remove_empty_network_if_current(&network_name, &Arc::downgrade(&current_entry));
    assert!(
        data.network_peer_maps
            .get(&network_name)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), &current_entry))
    );

    data.remove_peer(10, &network_name, &Arc::downgrade(&current_entry));
    assert!(!data.network_peer_maps.contains_key(&network_name));
    assert!(!data.peer_network_map.contains_key(&10));
    assert!(!data.peer_network_map.contains_key(&11));
    assert!(current_entry.indexed_peers.lock().is_empty());
}

impl ForeignNetworkManager {
    pub(crate) async fn is_stopped_for_test(&self) -> bool {
        *self.lifecycle.read().await == super::ForeignNetworkManagerState::Stopped
            && self.task_reaper.lock().await.is_none()
            && self.tasks.lock().unwrap().is_empty()
            && self.data.network_peer_maps.is_empty()
            && self.data.peer_network_map.is_empty()
    }

    pub(crate) async fn admission_is_open_for_test(&self) -> bool {
        self.admission_guard().await.is_ok()
    }

    pub(crate) async fn hold_admission_for_test(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) -> Result<(), Error> {
        let _admission = self.admission_guard().await?;
        entered.notify_one();
        release.notified().await;
        Ok(())
    }
}

#[tokio::test]
async fn cancelled_join_wait_keeps_persistent_task_ownership() {
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let tasks = std::sync::Mutex::new(tokio::task::JoinSet::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let task_entered = entered.clone();
    let task_dropped = dropped.clone();
    tasks.lock().unwrap().spawn(async move {
        let _drop = DropFlag(task_dropped);
        task_entered.notify_one();
        std::future::pending::<()>().await;
    });
    entered.notified().await;

    {
        let first_wait = abort_and_join_persistent_tasks(&tasks);
        tokio::pin!(first_wait);
        assert!(matches!(
            futures::poll!(first_wait.as_mut()),
            std::task::Poll::Pending
        ));
    }

    abort_and_join_persistent_tasks(&tasks).await;
    assert!(dropped.load(Ordering::Acquire));
    assert!(tasks.lock().unwrap().is_empty());
}

struct FeatureContext {
    avoid_relay_data: AtomicBool,
    flags: Flags,
    hostname: String,
}

impl FeatureContext {
    fn new(avoid_relay_data: bool) -> Self {
        Self {
            avoid_relay_data: AtomicBool::new(avoid_relay_data),
            flags: Flags::default(),
            hostname: String::new(),
        }
    }
}

impl PeerContext for FeatureContext {
    fn network_identity(&self) -> NetworkIdentity {
        NetworkIdentity::default()
    }

    fn feature_flags(&self) -> PeerFeatureFlag {
        PeerFeatureFlag {
            avoid_relay_data: self.avoid_relay_data.load(Ordering::Acquire),
            ..Default::default()
        }
    }

    fn flags(&self) -> Flags {
        self.flags.clone()
    }

    fn hostname(&self) -> String {
        self.hostname.clone()
    }

    fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) -> bool {
        self.avoid_relay_data
            .swap(avoid_relay_data, Ordering::AcqRel)
            != avoid_relay_data
    }
}

#[test]
fn relay_whitelist_supports_exact_wildcard_and_empty_rules() {
    assert!(check_network_in_relay_whitelist("net1 net2*", "net1").is_ok());
    assert!(check_network_in_relay_whitelist("net1 net2*", "net2-west").is_ok());
    assert!(check_network_in_relay_whitelist("*", "any-network").is_ok());
    assert!(check_network_in_relay_whitelist("", "net1").is_err());
    assert!(check_network_in_relay_whitelist("net1 net2*", "net3").is_err());
    assert!(check_network_in_relay_whitelist("net1,net2*", "net1").is_ok());
    assert!(check_network_in_relay_whitelist("net1, net2*", "net2-west").is_ok());
}

#[test]
fn foreign_avoid_relay_data_policy_tracks_parent_and_relay_permission() {
    let parent_state = Arc::new(FeatureContext::new(false));
    let parent: ArcPeerContext = parent_state.clone();
    let foreign_state = Arc::new(FeatureContext::new(true));
    let foreign: ArcPeerContext = foreign_state.clone();

    assert!(!desired_foreign_avoid_relay_data(&parent, true));
    assert!(sync_foreign_avoid_relay_data(&parent, &foreign, true));
    assert!(!foreign.feature_flags().avoid_relay_data);
    assert!(!sync_foreign_avoid_relay_data(&parent, &foreign, true));

    parent_state.avoid_relay_data.store(true, Ordering::Release);
    assert!(sync_foreign_avoid_relay_data(&parent, &foreign, true));
    assert!(foreign.feature_flags().avoid_relay_data);

    parent_state
        .avoid_relay_data
        .store(false, Ordering::Release);
    assert!(!sync_foreign_avoid_relay_data(&parent, &foreign, false));
    assert!(foreign.feature_flags().avoid_relay_data);
}

#[test]
fn foreign_context_resources_are_assembled_in_core() {
    let mut parent_snapshot = PeerRuntimeSnapshot::default();
    parent_snapshot.runtime.core.node.hostname = Some("parent".to_owned());
    parent_snapshot.runtime.stun_info = StunInfo {
        public_ip: vec!["198.51.100.1".to_owned()],
        ..Default::default()
    };
    parent_snapshot
        .runtime
        .host_routing
        .local_exit_node_fallback = true;
    parent_snapshot.flags.enable_relay_foreign_network_kcp = true;
    parent_snapshot.flags.enable_relay_foreign_network_quic = false;
    parent_snapshot.flags.socket_mark = Some(7);
    parent_snapshot.hmac_secret_digest = true;
    parent_snapshot.runtime.feature_flags = PeerFeatureFlag {
        kcp_input: false,
        no_relay_kcp: false,
        support_conn_list_sync: false,
        quic_input: false,
        no_relay_quic: false,
        need_p2p: true,
        disable_p2p: true,
        ipv6_public_addr_provider: true,
        ..Default::default()
    };
    let parent_config = CoreRuntimeConfigStore::new(
        CoreRuntimeConfig::default(),
        Arc::new(parent_snapshot.clone()),
    );
    let parent = Arc::new(CorePeerContext::new(
        parent_config.clone(),
        Arc::new(()),
        CorePeerContextAdapters {
            stun_info_source: None,
            events: Arc::new(()),
            credential_storage: None,
        },
    ));
    let network = NetworkIdentity {
        network_name: "foreign".to_owned(),
        network_secret: Some("secret".to_owned()),
        network_secret_digest: None,
    };
    let mut defaults = Flags::default();
    defaults.mtu = 1400;
    defaults.relay_network_whitelist = "baseline".to_owned();
    let foreign = build_foreign_peer_context(&network, &parent, false, defaults);

    assert!(Arc::ptr_eq(
        &parent.stats_manager(),
        &foreign.stats_manager(),
    ));
    assert!(!Arc::ptr_eq(
        &parent.credential_manager(),
        &foreign.credential_manager(),
    ));
    assert!(!Arc::ptr_eq(
        &parent.trusted_key_manager(),
        &foreign.trusted_key_manager(),
    ));
    assert_eq!(foreign.network_name(), "foreign");
    assert_eq!(foreign.hostname(), "PublicServer_parent");
    assert!(foreign.secure_mode().is_none());
    assert!(!foreign.flags().disable_relay_kcp);
    assert!(foreign.flags().disable_relay_quic);
    assert_eq!(foreign.flags().socket_mark, Some(7));
    assert_eq!(foreign.flags().mtu, 1400);
    assert_eq!(foreign.flags().relay_network_whitelist, "baseline");
    assert!(foreign.feature_flags().is_public_server);
    assert!(foreign.feature_flags().avoid_relay_data);
    assert!(!foreign.feature_flags().kcp_input);
    assert!(!foreign.feature_flags().no_relay_kcp);
    assert!(!foreign.feature_flags().support_conn_list_sync);
    assert!(!foreign.feature_flags().quic_input);
    assert!(!foreign.feature_flags().no_relay_quic);
    assert!(foreign.feature_flags().need_p2p);
    assert!(foreign.feature_flags().disable_p2p);
    assert!(foreign.feature_flags().ipv6_public_addr_provider);
    assert_eq!(foreign.stun_info().public_ip, vec!["198.51.100.1"]);
    assert!(foreign.host_routing_policy().local_exit_node_fallback);
    assert!(foreign.hmac_secret_digest());

    parent_snapshot.runtime.stun_info.public_ip = vec!["203.0.113.2".to_owned()];
    parent_config.update_peer(Arc::new(parent_snapshot));
    assert_eq!(foreign.stun_info().public_ip, vec!["203.0.113.2"]);

    foreign.record_control_tx("foreign", 64);
    let labels = LabelSet::new().with_label_type(LabelType::NetworkName("foreign".to_owned()));
    assert_eq!(
        parent
            .stats_manager()
            .get_metric(MetricName::TrafficControlBytesTx, &labels)
            .unwrap()
            .value,
        64
    );
}
