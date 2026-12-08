#![allow(clippy::field_reassign_with_default)]

use crate::peers::context::PeerStunInfoSource;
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
        context::{CorePeerContext, CorePeerContextAdapters, NetworkIdentity},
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
            aead_factory: None,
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
        lock: parking_lot::Mutex::new(()),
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
            && self.tasks.lock().is_empty()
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

    let tasks = parking_lot::Mutex::new(tokio::task::JoinSet::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let task_entered = entered.clone();
    let task_dropped = dropped.clone();
    tasks.lock().spawn(async move {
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
    assert!(tasks.lock().is_empty());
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
    let parent = Arc::new(crate::peers::test_support::TestPeerConfig::default().build());
    let foreign = Arc::new(crate::peers::test_support::TestPeerConfig::default().build());
    foreign.settings.set_avoid_relay_data_preference(true);

    assert!(!desired_foreign_avoid_relay_data(&parent.settings, true));
    assert!(sync_foreign_avoid_relay_data(
        &parent.settings,
        &foreign.settings,
        true
    ));
    assert!(!foreign.settings.feature_flags().avoid_relay_data);
    assert!(!sync_foreign_avoid_relay_data(
        &parent.settings,
        &foreign.settings,
        true
    ));

    parent.settings.set_avoid_relay_data_preference(true);
    assert!(sync_foreign_avoid_relay_data(
        &parent.settings,
        &foreign.settings,
        true
    ));
    assert!(foreign.settings.feature_flags().avoid_relay_data);

    parent.settings.set_avoid_relay_data_preference(false);
    assert!(!sync_foreign_avoid_relay_data(
        &parent.settings,
        &foreign.settings,
        false
    ));
    assert!(foreign.settings.feature_flags().avoid_relay_data);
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
            aead_factory: None,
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
        &parent.traffic.stats_manager(),
        &foreign.traffic.stats_manager(),
    ));
    assert!(!Arc::ptr_eq(
        &parent.trust.credential_manager(),
        &foreign.trust.credential_manager(),
    ));
    assert!(!Arc::ptr_eq(
        &parent.trusted_key_manager(),
        &foreign.trusted_key_manager(),
    ));
    assert_eq!(foreign.settings.network_name(), "foreign");
    assert_eq!(foreign.settings.hostname(), "PublicServer_parent");
    assert!(foreign.settings.secure_mode().is_none());
    assert!(!foreign.settings.flags().disable_relay_kcp);
    assert!(foreign.settings.flags().disable_relay_quic);
    assert_eq!(foreign.settings.flags().socket_mark, Some(7));
    assert_eq!(foreign.settings.flags().mtu, 1400);
    assert_eq!(foreign.settings.flags().relay_network_whitelist, "baseline");
    assert!(foreign.settings.feature_flags().is_public_server);
    assert!(foreign.settings.feature_flags().avoid_relay_data);
    assert!(!foreign.settings.feature_flags().kcp_input);
    assert!(!foreign.settings.feature_flags().no_relay_kcp);
    assert!(!foreign.settings.feature_flags().support_conn_list_sync);
    assert!(!foreign.settings.feature_flags().quic_input);
    assert!(!foreign.settings.feature_flags().no_relay_quic);
    assert!(foreign.settings.feature_flags().need_p2p);
    assert!(foreign.settings.feature_flags().disable_p2p);
    assert!(foreign.settings.feature_flags().ipv6_public_addr_provider);
    assert_eq!(foreign.settings.stun_info().public_ip, vec!["198.51.100.1"]);
    assert!(
        foreign
            .settings
            .host_routing_policy()
            .local_exit_node_fallback
    );
    assert!(foreign.settings.hmac_secret_digest());

    parent_snapshot.runtime.stun_info.public_ip = vec!["203.0.113.2".to_owned()];
    parent_config.update_peer(Arc::new(parent_snapshot));
    assert_eq!(foreign.settings.stun_info().public_ip, vec!["203.0.113.2"]);

    foreign.traffic.record_control_tx("foreign", 64);
    let labels = LabelSet::new().with_label_type(LabelType::NetworkName("foreign".to_owned()));
    assert_eq!(
        parent
            .traffic
            .stats_manager()
            .get_metric(MetricName::TrafficControlBytesTx, &labels)
            .unwrap()
            .value,
        64
    );
}

#[tokio::test]
async fn rejected_foreign_admission_does_not_pin_responder_session_static_key() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_proto::common::SecureModeConfig;

    use crate::{
        peers::{
            conn::{peer_conn::PeerConn, peer_session::SessionKey},
            test_support::TestPeerConfig,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    let params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
    let server_kp = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();
    let legit_kp = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();
    let attacker_kp = snow::Builder::new(params).generate_keypair().unwrap();

    let mut server_flags = Flags::default();
    server_flags.relay_network_whitelist = "*".to_owned();
    let server_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            "parent-net".to_owned(),
            "parent-secret".to_owned(),
        ))
        .with_flags(server_flags)
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&server_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&server_kp.public)),
        })
        .build(),
    );
    let session_store = Arc::new(PeerSessionStore::new());
    let (packet_tx, _packet_rx) = packet_recv_chan_with_capacity(16);
    let global_peer_map = Arc::new(PeerMap::new(packet_tx.clone(), server_ctx.clone(), 1));
    let foreign_mgr = ForeignNetworkManager::new(
        Arc::new(()),
        server_ctx.clone(),
        Flags::default(),
        session_store.clone(),
        packet_tx,
        Arc::downgrade(&global_peer_map),
    );

    let foreign_name = "victim-foreign".to_owned();
    let server_foreign_id = 500;
    let victim_peer_id = 77;

    // 1. 先由合法外网节点 10 建立受保护的外部网络条目。
    let seed_kp = snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap())
        .generate_keypair()
        .unwrap();
    let seed_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            foreign_name.clone(),
            "real-foreign-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&seed_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&seed_kp.public)),
        })
        .build(),
    );
    let (seed_c_tun, seed_s_tun) = create_ring_tunnel_pair();
    let mut seed_client =
        PeerConn::new(10, seed_ctx, seed_c_tun, Arc::new(PeerSessionStore::new()));
    let mut seed_server = PeerConn::new(
        server_foreign_id,
        server_ctx.clone(),
        seed_s_tun,
        session_store.clone(),
    );
    let (r1, r2) = tokio::join!(
        seed_client.do_handshake_as_client(),
        seed_server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    r1.unwrap();
    r2.unwrap();
    foreign_mgr.add_peer_conn(seed_server).await.unwrap();

    // 2. 持有错误密钥的攻击者冒用 victim_peer_id 完成外网 Noise 握手并在外网准入阶段被拒绝。
    let attacker_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            foreign_name.clone(),
            "wrong-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&attacker_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&attacker_kp.public)),
        })
        .build(),
    );
    let (att_c_tun, att_s_tun) = create_ring_tunnel_pair();
    let mut attacker_client = PeerConn::new(
        victim_peer_id,
        attacker_ctx,
        att_c_tun,
        Arc::new(PeerSessionStore::new()),
    );
    let mut attacker_server = PeerConn::new(
        server_foreign_id,
        server_ctx.clone(),
        att_s_tun,
        session_store.clone(),
    );
    let (r1, r2) = tokio::join!(
        attacker_client.do_handshake_as_client(),
        attacker_server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    r1.unwrap();
    r2.unwrap();
    assert!(
        foreign_mgr.add_peer_conn(attacker_server).await.is_err(),
        "wrong foreign secret must be rejected by foreign admission"
    );

    // 3. 合法的 victim_peer_id 使用自身静态公钥连接外网时不得被攻击者的公钥锁定拒绝。
    let legit_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            foreign_name.clone(),
            "real-foreign-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&legit_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&legit_kp.public)),
        })
        .build(),
    );
    let (legit_c_tun, legit_s_tun) = create_ring_tunnel_pair();
    let mut legit_client = PeerConn::new(
        victim_peer_id,
        legit_ctx,
        legit_c_tun,
        Arc::new(PeerSessionStore::new()),
    );
    let mut legit_server = PeerConn::new(
        server_foreign_id,
        server_ctx,
        legit_s_tun,
        session_store.clone(),
    );
    let (r1, r2) = tokio::join!(
        legit_client.do_handshake_as_client(),
        legit_server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    r1.unwrap();
    r2.unwrap();
    foreign_mgr
        .add_peer_conn(legit_server)
        .await
        .expect("legitimate foreign peer must not be locked out by rejected peer");

    let pinned = session_store
        .get(&SessionKey::new(foreign_name, victim_peer_id))
        .expect("session exists");
    let legit_key: [u8; 32] = legit_kp.public.as_slice().try_into().unwrap();
    assert!(
        pinned
            .check_or_set_peer_static_pubkey(Some(legit_key))
            .is_ok()
    );

    foreign_mgr.stop().await;
}

#[tokio::test]
async fn rejected_noise_conn_against_existing_legacy_foreign_peer_does_not_pin_session() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_proto::common::SecureModeConfig;

    use crate::{
        peers::{
            conn::{peer_conn::PeerConn, peer_session::SessionKey},
            test_support::TestPeerConfig,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    let params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
    let server_kp = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();
    let attacker_kp = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();
    let other_kp = snow::Builder::new(params).generate_keypair().unwrap();

    let mut server_flags = Flags::default();
    server_flags.relay_network_whitelist = "*".to_owned();
    let server_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            "parent-net".to_owned(),
            "parent-secret".to_owned(),
        ))
        .with_flags(server_flags)
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&server_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&server_kp.public)),
        })
        .build(),
    );
    let session_store = Arc::new(PeerSessionStore::new());
    let (packet_tx, _packet_rx) = packet_recv_chan_with_capacity(16);
    let global_peer_map = Arc::new(PeerMap::new(packet_tx.clone(), server_ctx.clone(), 1));
    let foreign_mgr = ForeignNetworkManager::new(
        Arc::new(()),
        server_ctx.clone(),
        Flags::default(),
        session_store.clone(),
        packet_tx,
        Arc::downgrade(&global_peer_map),
    );

    let foreign_name = "mixed-foreign".to_owned();
    let server_foreign_id = 501;
    let peer_id = 88;

    // 1. 旧明文客户端（无 Noise 静态公钥）先接入外部网络。
    let legacy_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            foreign_name.clone(),
            "real-foreign-secret".to_owned(),
        ))
        .build(),
    );
    let (leg_c, leg_s) = create_ring_tunnel_pair();
    let mut legacy_client = PeerConn::new(
        peer_id,
        legacy_ctx,
        leg_c,
        Arc::new(PeerSessionStore::new()),
    );
    let mut legacy_server = PeerConn::new(
        server_foreign_id,
        server_ctx.clone(),
        leg_s,
        session_store.clone(),
    );
    let (r1, r2) = tokio::join!(
        legacy_client.do_handshake_as_client(),
        legacy_server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    r1.unwrap();
    r2.unwrap();
    foreign_mgr.add_peer_conn(legacy_server).await.unwrap();
    assert!(
        session_store
            .get(&SessionKey::new(foreign_name.clone(), peer_id))
            .is_none()
    );

    // 2. 同 peer_id 的 Noise 客户端在 Peer::add_peer_conn 阶段因公钥长度冲突被拒，不得污染会话静态公钥。
    let noise_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            foreign_name.clone(),
            "real-foreign-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&attacker_kp.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&attacker_kp.public)),
        })
        .build(),
    );
    let (n_c, n_s) = create_ring_tunnel_pair();
    let mut noise_client =
        PeerConn::new(peer_id, noise_ctx, n_c, Arc::new(PeerSessionStore::new()));
    let mut noise_server = PeerConn::new(server_foreign_id, server_ctx, n_s, session_store.clone());
    let (r1, r2) = tokio::join!(
        noise_client.do_handshake_as_client(),
        noise_server.do_handshake_as_server_ext(|_, _| Ok(())),
    );
    r1.unwrap();
    r2.unwrap();
    assert!(
        foreign_mgr.add_peer_conn(noise_server).await.is_err(),
        "Noise conn conflicting with existing legacy peer must be rejected"
    );

    let session = session_store
        .get(&SessionKey::new(foreign_name, peer_id))
        .expect("responder session created during Noise handshake");
    let other_key: [u8; 32] = other_kp.public.as_slice().try_into().unwrap();
    assert!(
        session
            .check_or_set_peer_static_pubkey(Some(other_key))
            .is_ok(),
        "rejected Noise conn must leave responder session static pubkey unpinned"
    );

    foreign_mgr.stop().await;
}
