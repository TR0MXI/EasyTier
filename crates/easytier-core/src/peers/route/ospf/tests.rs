use super::*;
use super::{session_manager::ReceivedPeerInfos, sync_session::INITIATOR_SESSION_LIVENESS_TIMEOUT};
use crate::packet::ZCPacket;
use crate::peers::peer_rpc::PeerRpcManagerTransport;
use crate::peers::public_ipv6::DisabledPublicIpv6Runtime;
use crate::peers::route::RouteInterface;
use crate::peers::test_support::TestPeerConfig;
use parking_lot::Mutex;
use tokio::sync::Notify;

impl PeerRoute {
    pub(crate) fn task_count(&self) -> usize {
        let route_tasks = self.tasks.lock().len();
        let session_tasks = self
            .service_impl
            .sessions
            .iter()
            .filter(|session| session.task.is_running())
            .count();
        route_tasks + session_tasks
    }
}

struct CountingInterface {
    peers: Arc<Mutex<Vec<PeerId>>>,
    peer_identity_types: Arc<Mutex<HashMap<PeerId, Option<PeerIdentityType>>>>,
    list_peers_calls: Arc<AtomicU32>,
    get_peer_identity_type_calls: Arc<AtomicU32>,
}

struct CountingHandle {
    peers: Arc<Mutex<Vec<PeerId>>>,
    identities: Arc<Mutex<HashMap<PeerId, Option<PeerIdentityType>>>>,
    list_calls: Arc<AtomicU32>,
    identity_calls: Arc<AtomicU32>,
}

fn install_counting_interface(
    service_impl: &PeerRouteServiceImpl,
    peers: Vec<PeerId>,
    identities: impl IntoIterator<Item = (PeerId, Option<PeerIdentityType>)>,
) -> CountingHandle {
    let handle = CountingHandle {
        peers: Arc::new(Mutex::new(peers)),
        identities: Arc::new(Mutex::new(identities.into_iter().collect())),
        list_calls: Arc::new(AtomicU32::new(0)),
        identity_calls: Arc::new(AtomicU32::new(0)),
    };
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: handle.peers.clone(),
            peer_identity_types: handle.identities.clone(),
            list_peers_calls: handle.list_calls.clone(),
            get_peer_identity_type_calls: handle.identity_calls.clone(),
        }))));
    handle
}

struct PeriodicRequeryInterface {
    peers: Vec<PeerId>,
    list_peers_calls: Arc<AtomicU32>,
}

struct BlockingInterface {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait::async_trait]
impl RouteInterface for BlockingInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        self.entered.notify_one();
        self.release.notified().await;
        vec![2]
    }

    async fn get_peer_identity_type(&self, _peer_id: PeerId) -> Option<PeerIdentityType> {
        Some(PeerIdentityType::Admin)
    }
}

struct TestPeerRpcTransport;

#[async_trait::async_trait]
impl PeerRpcManagerTransport for TestPeerRpcTransport {
    fn my_peer_id(&self) -> PeerId {
        1
    }

    async fn send(&self, _msg: ZCPacket, _dst_peer_id: PeerId) -> anyhow::Result<()> {
        Ok(())
    }

    async fn recv(&self) -> anyhow::Result<ZCPacket> {
        std::future::pending().await
    }
}

#[async_trait::async_trait]
impl RouteInterface for CountingInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        self.list_peers_calls.fetch_add(1, Ordering::Relaxed);
        self.peers.lock().clone()
    }

    async fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        self.get_peer_identity_type_calls
            .fetch_add(1, Ordering::Relaxed);
        self.peer_identity_types
            .lock()
            .get(&peer_id)
            .copied()
            .flatten()
    }

    async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        Some(vec![peer_id as u8; 32])
    }
}

#[async_trait::async_trait]
impl RouteInterface for PeriodicRequeryInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        self.list_peers_calls.fetch_add(1, Ordering::Relaxed);
        self.peers.clone()
    }

    fn need_periodic_requery_peers(&self) -> bool {
        true
    }

    async fn get_peer_identity_type(&self, _peer_id: PeerId) -> Option<PeerIdentityType> {
        Some(PeerIdentityType::Admin)
    }

    async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        Some(vec![peer_id as u8; 32])
    }
}

fn test_service_impl(my_peer_id: PeerId) -> PeerRouteServiceImpl {
    PeerRouteServiceImpl::new(my_peer_id, Arc::new(TestPeerConfig::default().build()))
}

fn test_peer_relay_service_impl(my_peer_id: PeerId) -> PeerRouteServiceImpl {
    let flags = crate::proto::common::Flags {
        prefer_peer_relay: true,
        ..Default::default()
    };
    PeerRouteServiceImpl::new(
        my_peer_id,
        Arc::new(TestPeerConfig::default().with_flags(flags).build()),
    )
}

fn interface_peer_snapshot(
    peers: impl IntoIterator<Item = (PeerId, PeerIdentityType, Option<Vec<u8>>)>,
) -> InterfacePeerSnapshot {
    let peers: Vec<_> = peers.into_iter().collect();
    InterfacePeerSnapshot {
        generation: 1,
        peers: peers.iter().map(|(peer_id, _, _)| *peer_id).collect(),
        identity_types: peers
            .iter()
            .map(|(peer_id, identity, _)| (*peer_id, Some(*identity)))
            .collect(),
        public_keys: peers
            .into_iter()
            .map(|(peer_id, _, public_key)| (peer_id, public_key))
            .collect(),
    }
}

fn install_peer_info(
    service_impl: &PeerRouteServiceImpl,
    peer_id: PeerId,
    advertised_public_key: Vec<u8>,
    avoid_relay_data: bool,
) {
    let feature_flag = crate::proto::common::PeerFeatureFlag {
        avoid_relay_data,
        ..Default::default()
    };
    service_impl.synced_route_info.peer_infos.write().insert(
        peer_id,
        RoutePeerInfo {
            peer_id,
            version: 1,
            feature_flag: Some(feature_flag),
            noise_static_pubkey: advertised_public_key,
            ..Default::default()
        },
    );
}

fn install_credential_grant(
    service_impl: &PeerRouteServiceImpl,
    public_key: Vec<u8>,
    allow_relay: bool,
) {
    service_impl
        .synced_route_info
        .trusted_credential_pubkeys
        .write()
        .insert(
            public_key,
            TrustedCredentialPubkey {
                allow_relay,
                ..Default::default()
            },
        );
}

fn install_conn_row(
    service_impl: &PeerRouteServiceImpl,
    peer_id: PeerId,
    connected_peers: impl IntoIterator<Item = PeerId>,
) {
    service_impl.synced_route_info.conn_map.write().insert(
        peer_id,
        RouteConnInfo {
            connected_peers: connected_peers.into_iter().collect(),
            version: 1.into(),
            last_update: SystemTime::now(),
        },
    );
}

fn test_route(context: Arc<CorePeerContext>) -> (Arc<PeerRoute>, Arc<PeerRpcManager>) {
    let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
    let route = PeerRoute::new(
        1,
        context,
        Arc::new(DisabledPublicIpv6Runtime::new(
            uuid::Uuid::nil(),
            "default".to_owned(),
        )),
        peer_rpc.clone(),
    );
    (route, peer_rpc)
}

fn test_route_with_admin_peer(
    context: Arc<CorePeerContext>,
) -> (Arc<PeerRoute>, Arc<PeerRpcManager>, CountingHandle) {
    let (route, peer_rpc) = test_route(context);
    let handle = install_counting_interface(
        &route.service_impl,
        vec![2],
        [(2, Some(PeerIdentityType::Admin))],
    );
    (route, peer_rpc, handle)
}

fn received_peer_infos(decoded: Vec<RoutePeerInfo>) -> Option<ReceivedPeerInfos> {
    let raw = decoded.iter().map(raw_route_peer_info).collect();
    Some(ReceivedPeerInfos { decoded, raw })
}

fn local_peer_info(
    peer_id: PeerId,
    peer_route_id: u64,
    version: Version,
    hostname: &str,
) -> RoutePeerInfo {
    RoutePeerInfo {
        peer_id,
        peer_route_id,
        version,
        hostname: Some(hostname.to_owned()),
        ..Default::default()
    }
}

#[tokio::test]
async fn interface_peer_cache_refreshes_only_when_marked_dirty() {
    let service_impl = test_service_impl(1);
    let handle = install_counting_interface(
        &service_impl,
        vec![2, 3],
        [
            (2, Some(PeerIdentityType::Credential)),
            (3, Some(PeerIdentityType::Admin)),
            (4, Some(PeerIdentityType::Admin)),
        ],
    );

    let first = service_impl.interface_peer_snapshot().await;
    let second = service_impl.interface_peer_snapshot().await;
    assert_eq!(first.peers, BTreeSet::from([2, 3]));
    assert_eq!(second.peers, BTreeSet::from([2, 3]));
    assert_eq!(first.identity_types[&2], Some(PeerIdentityType::Credential));
    assert_eq!(
        second.identity_types[&2],
        Some(PeerIdentityType::Credential)
    );
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 2);

    *handle.peers.lock() = vec![2, 4];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnAdded);
    let third = service_impl.interface_peer_snapshot().await;
    let fourth = service_impl.interface_peer_snapshot().await;
    assert_eq!(third.peers, BTreeSet::from([2, 4]));
    assert_eq!(third.identity_types[&4], Some(PeerIdentityType::Admin));
    assert_eq!(fourth.identity_types[&4], Some(PeerIdentityType::Admin));
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 2);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 4);

    *handle.peers.lock() = vec![2];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnRemoved);
    let fifth = service_impl.interface_peer_snapshot().await;
    assert_eq!(fifth.peers, BTreeSet::from([2]));
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 3);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn update_my_conn_info_skips_interface_scan_when_topology_is_unchanged() {
    let service_impl = test_service_impl(1);
    let handle = install_counting_interface(&service_impl, vec![2, 3], []);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 2);

    assert!(!service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 2);

    *handle.peers.lock() = vec![2, 4];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnRemoved);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 2);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 4);

    assert!(!service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 2);
    assert_eq!(handle.identity_calls.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn shutdown_withdrawal_preserves_local_physical_routes() {
    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));

    assert!(route.service_impl.update_my_infos().await);
    assert_eq!(
        route
            .service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2]))
    );
    let previous_version = route
        .service_impl
        .synced_route_info
        .conn_map
        .read()
        .get(&1)
        .unwrap()
        .version
        .get();

    assert!(route.withdraw_self_conn_info().await);
    {
        let conn_map = route.service_impl.synced_route_info.conn_map.read();
        let withdrawn = conn_map.get(&1).unwrap();
        assert!(withdrawn.connected_peers.is_empty());
        assert!(withdrawn.version.get() > previous_version);
    }

    let local_snapshot = route.service_impl.local_route_snapshot();
    assert_eq!(
        local_snapshot
            .conn_map
            .iter()
            .find(|row| row.peer_id == 1)
            .unwrap()
            .connected_peers,
        BTreeSet::from([2])
    );

    route.service_impl.mark_interface_peers_dirty();
    assert!(!route.service_impl.update_my_conn_info().await);
    assert!(
        route
            .service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn empty_self_conn_info_round_trips_through_list_and_bitmap() {
    let source = test_service_impl(1);
    install_counting_interface(&source, vec![2], [(2, Some(PeerIdentityType::Admin))]);
    assert!(source.update_my_infos().await);
    source
        .self_conn_info_withdrawn
        .store(true, Ordering::Release);
    source.mark_interface_peers_dirty();
    assert!(source.update_my_infos().await);

    let session = SyncRouteSession::new(1, 2);
    let mut estimated_size = 0;
    let peer_list = source
        .build_conn_peer_list(&session, &mut estimated_size)
        .expect("withdrawn row should remain in the peer list");
    let listed = peer_list
        .peer_conn_infos
        .iter()
        .find(|info| info.peer_id.is_some_and(|id| id.peer_id == 1))
        .expect("peer list should carry the withdrawn self row");
    assert!(listed.connected_peer_ids.is_empty());

    let list_receiver = test_service_impl(2);
    install_conn_row(&list_receiver, 1, [2]);
    list_receiver
        .synced_route_info
        .update_conn_info_with_list(2, &peer_list);
    assert!(
        list_receiver
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1)
            .unwrap()
            .is_empty()
    );

    let bitmap = source.build_conn_bitmap();
    let self_index = bitmap
        .peer_ids
        .iter()
        .position(|id| id.peer_id == 1)
        .expect("bitmap should carry the withdrawn self row");
    assert!(bitmap.get_connected_peers(self_index).is_empty());

    let bitmap_receiver = test_service_impl(2);
    install_conn_row(&bitmap_receiver, 1, [2]);
    bitmap_receiver
        .synced_route_info
        .update_conn_info_with_bitmap(2, &bitmap);
    assert!(
        bitmap_receiver
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn periodic_requery_without_peer_change_keeps_route_version_stable() {
    let service_impl = test_peer_relay_service_impl(1);
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(PeriodicRequeryInterface {
            peers: vec![2],
            list_peers_calls: list_peers_calls.clone(),
        }))));

    assert!(service_impl.update_my_conn_info().await);
    let route_version = service_impl.synced_route_info.version.get();

    assert!(!service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(service_impl.synced_route_info.version.get(), route_version);
}

#[tokio::test]
async fn enabling_peer_relay_refreshes_authenticated_interface_metadata() {
    let context = Arc::new(TestPeerConfig::default().build());
    let service_impl = PeerRouteServiceImpl::new(1, context.clone());
    let handle = install_counting_interface(
        &service_impl,
        vec![2, 3],
        [
            (2, Some(PeerIdentityType::Credential)),
            (3, Some(PeerIdentityType::Credential)),
        ],
    );
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_credential_grant(&service_impl, vec![2; 32], true);
    install_conn_row(&service_impl, 2, [3]);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2, 3]))
    );

    context
        .settings
        .runtime_config_store()
        .update_peer_with(|snapshot| snapshot.flags.prefer_peer_relay = true);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2]))
    );
}

#[tokio::test]
async fn missing_peer_resync_recovers_expired_multihop_route() {
    for use_bitmap in [false, true] {
        // 拓扑为 B(1) — C(2) — A(3) — D(4)，只有 B 上保存的 A 的旧信息过期。
        let (receiver, _peer_rpc, _handle) =
            test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
        let service = &receiver.service_impl;
        service.update_my_infos().await;
        service.get_or_create_session(2);
        let sender = test_service_impl(2);
        let old = SystemTime::now() - Duration::from_secs(120);
        for peer_id in 1..=4 {
            install_peer_info(&sender, peer_id, Vec::new(), false);
            if peer_id != 1 {
                install_peer_info(service, peer_id, Vec::new(), false);
            }
        }
        for (_, info) in sender.synced_route_info.peer_infos.write().iter_mut() {
            info.last_update = Some(old.into());
            info.feature_flag.as_mut().unwrap().support_conn_list_sync = true;
        }
        for (peer_id, info) in service.synced_route_info.peer_infos.write().iter_mut() {
            info.last_update = Some(
                if *peer_id == 3 {
                    old
                } else {
                    SystemTime::now()
                }
                .into(),
            );
        }
        for (peer_id, neighbors) in [(1, vec![2]), (2, vec![1, 3]), (3, vec![2, 4]), (4, vec![3])] {
            install_conn_row(&sender, peer_id, neighbors.clone());
            install_conn_row(service, peer_id, neighbors);
        }
        install_conn_row(service, 2, [1]);
        sender
            .synced_route_info
            .conn_map
            .read()
            .get(&2)
            .unwrap()
            .version
            .set_if_larger(2);
        service.update_route_table_and_cached_local_conn_bitmap();
        assert!(!service.route_table.topology_peer_reachable(3));
        service.clear_expired_peer().await;
        assert!(!service.synced_route_info.peer_infos.read().contains_key(&3));

        sender.synced_route_info.version.inc();
        sender.update_route_table_and_cached_local_conn_bitmap();
        let session = sender.get_or_create_session(1);
        let infos: Vec<_> = sender
            .synced_route_info
            .peer_infos
            .read()
            .values()
            .cloned()
            .collect();
        session.record_peer_info_versions(&infos, false);
        session.record_conn_info_versions(&sender.build_conn_bitmap().into(), false);
        let cursor = SystemTime::now();
        session.update_last_sync_succ_timestamp(cursor);
        assert!(sender.build_route_info(&session).is_none());

        let conn_info = if use_bitmap {
            sender.build_conn_bitmap().into()
        } else {
            RouteConnPeerList {
                peer_conn_infos: vec![PeerConnInfo {
                    peer_id: Some(PeerIdVersion {
                        peer_id: 2,
                        version: 2,
                    }),
                    connected_peer_ids: vec![1, 3],
                }],
            }
            .into()
        };
        let response = receiver
            .session_mgr
            .do_sync_route_info(2, 10, true, None, Some(conn_info), None)
            .await
            .unwrap();
        assert_eq!(response.missing_peer_ids, vec![3]);
        assert!(!service.route_table.topology_peer_reachable(4));

        // 丢弃首次响应。即使没有拓扑变化，重试或保活也应继续报告缺失的节点，无须定期遍历整个拓扑。
        let response = receiver
            .session_mgr
            .do_sync_route_info(2, 10, true, None, None, None)
            .await
            .unwrap();
        assert_eq!(response.missing_peer_ids, vec![3]);
        sender.request_missing_peer_infos(&session, &response);
        assert_eq!(session.last_sync_succ_timestamp.load(), Some(cursor));
        assert!(session.check_saved_peer_info_update_to_date(4, 1));

        let (infos, conn_info, foreign) = sender.build_sync_request(&session, 1);
        let infos = infos.unwrap();
        assert_eq!(infos.iter().map(|p| p.peer_id).collect::<Vec<_>>(), vec![3]);
        assert!(foreign.is_none());
        if use_bitmap {
            assert!(conn_info.is_none());
        } else {
            let Some(ConnInfo::ConnPeerList(list)) = &conn_info else {
                panic!("a single missing row should use the smaller incremental list");
            };
            assert_eq!(list.peer_conn_infos.len(), 1);
            assert_eq!(list.peer_conn_infos[0].peer_id.unwrap().peer_id, 3);
            assert_eq!(list.peer_conn_infos[0].connected_peer_ids, vec![2, 4]);
        }

        // 补发失败后，即使时间戳已过期，仍应允许重试。
        assert_eq!(sender.build_route_info(&session).unwrap(), infos);
        assert_eq!(sender.build_conn_info(&session, 1), conn_info);

        // 连接记录也丢失时，仅补齐节点信息不足以恢复路由。
        let response = receiver
            .session_mgr
            .do_sync_route_info(2, 10, true, received_peer_infos(infos.clone()), None, None)
            .await
            .unwrap();
        assert!(response.missing_peer_ids.is_empty());
        assert_eq!(
            response.missing_conn_peer_ids,
            if use_bitmap { vec![] } else { vec![3] }
        );
        session.record_peer_info_versions(&infos, false);
        sender.request_missing_peer_infos(&session, &response);
        assert!(sender.build_route_info(&session).is_none());
        if !use_bitmap {
            assert!(!service.route_table.topology_peer_reachable(4));
        }
        let response = receiver
            .session_mgr
            .do_sync_route_info(2, 10, true, None, conn_info.clone(), None)
            .await
            .unwrap();
        assert!(response.missing_peer_ids.is_empty());
        assert!(response.missing_conn_peer_ids.is_empty());
        assert!(service.route_table.topology_peer_reachable(4));
        assert_eq!(
            service
                .synced_route_info
                .get_peer_info_version_with_default(3),
            1
        );

        session.record_peer_info_versions(&infos, false);
        if let Some(conn_info) = &conn_info {
            session.record_conn_info_versions(conn_info, false);
        }
        sender.request_missing_peer_infos(&session, &response);
        assert!(sender.build_route_info(&session).is_none());
        assert!(sender.build_conn_info(&session, 1).is_none());
        receiver.stop().await;
    }
}

#[tokio::test]
async fn initiator_sync_creates_session_and_marks_contact() {
    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));

    route
        .session_mgr
        .do_sync_route_info(2, 1, true, None, None, None)
        .await
        .expect("initiator sync should succeed");

    let session = route
        .service_impl
        .get_session(2)
        .expect("initiator sync should create the session");
    assert!(session.dst_is_initiator.load(Ordering::Relaxed));
    assert!(
        session.last_contact_instant.load().elapsed() < Duration::from_secs(5),
        "inbound sync should refresh the liveness timestamp"
    );

    route.stop().await;
    assert!(route.service_impl.sessions.is_empty());
    assert_eq!(route.task_count(), 0);
}

#[tokio::test]
async fn stale_non_initiator_sync_does_not_create_session() {
    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));

    let result = route
        .session_mgr
        .do_sync_route_info(2, 1, false, None, None, None)
        .await;

    assert!(matches!(result, Err(Error::Stopped)));
    assert!(route.service_impl.sessions.is_empty());
    assert_eq!(route.task_count(), 0);
}

#[tokio::test]
async fn stale_non_initiator_sync_preserves_newer_session_generation() {
    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    let session = route.service_impl.get_or_create_session(2);

    route
        .session_mgr
        .do_sync_route_info(2, 22, true, None, None, None)
        .await
        .expect("new initiator generation should be accepted");
    let contact = session.last_contact_instant.load();
    let rx_count = session.rpc_rx_count.load(Ordering::Relaxed);

    let stale_peer_info = RoutePeerInfo {
        peer_id: 3,
        version: 1,
        ..Default::default()
    };
    let result = route
        .session_mgr
        .do_sync_route_info(
            2,
            11,
            false,
            received_peer_infos(vec![stale_peer_info]),
            None,
            None,
        )
        .await;

    assert!(matches!(result, Err(Error::Stopped)));
    assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 22);
    assert!(session.dst_is_initiator.load(Ordering::Relaxed));
    assert_eq!(session.last_contact_instant.load(), contact);
    assert_eq!(session.rpc_rx_count.load(Ordering::Relaxed), rx_count);
    assert!(
        !route
            .service_impl
            .synced_route_info
            .peer_infos
            .read()
            .contains_key(&3)
    );

    route.stop().await;
}

#[tokio::test]
async fn stale_peer_info_does_not_restore_removed_acl_group() {
    let context = Arc::new(
        TestPeerConfig::new(CoreNetworkIdentity::new_credential("default".to_owned())).build(),
    );
    let (route, _peer_rpc, _handle) = test_route_with_admin_peer(context);
    route.service_impl.get_or_create_session(2);

    let peer_info = |version, groups| RoutePeerInfo {
        peer_id: 3,
        peer_route_id: 30,
        version,
        groups,
        ..Default::default()
    };

    let v1 = peer_info(
        1,
        vec![PeerGroupInfo {
            group_name: "legacy".to_owned(),
            group_proof: Vec::new(),
        }],
    );
    route
        .session_mgr
        .do_sync_route_info(
            2,
            22,
            true,
            received_peer_infos(vec![v1.clone()]),
            None,
            None,
        )
        .await
        .expect("v1 peer info should be accepted");
    assert_eq!(route.service_impl.get_peer_groups(3).as_ref(), &["legacy"]);

    route
        .session_mgr
        .do_sync_route_info(
            2,
            22,
            true,
            received_peer_infos(vec![peer_info(2, Vec::new())]),
            None,
            None,
        )
        .await
        .expect("v2 peer info should be accepted");
    assert!(route.service_impl.get_peer_groups(3).is_empty());

    route
        .session_mgr
        .do_sync_route_info(2, 22, true, received_peer_infos(vec![v1]), None, None)
        .await
        .expect("stale peer info should be ignored");

    assert_eq!(
        route
            .service_impl
            .synced_route_info
            .peer_infos
            .read()
            .get(&3)
            .expect("peer info should remain present")
            .version,
        2
    );
    assert!(route.service_impl.get_peer_groups(3).is_empty());

    route.stop().await;
}

#[tokio::test]
async fn stop_waits_for_in_flight_route_sync_before_draining_sessions() {
    let (route, _peer_rpc) = test_route(Arc::new(TestPeerConfig::default().build()));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    route
        .service_impl
        .interface
        .store(Some(Arc::new(Box::new(BlockingInterface {
            entered: entered.clone(),
            release: release.clone(),
        }))));

    let sync_task = tokio::spawn({
        let session_mgr = route.session_mgr.clone();
        async move {
            session_mgr
                .do_sync_route_info(2, 1, true, None, None, None)
                .await
        }
    });
    crate::foundation::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("route sync did not enter the interface call");

    let stop_task = tokio::spawn({
        let route = route.clone();
        async move { route.stop().await }
    });
    crate::foundation::time::timeout(Duration::from_secs(1), async {
        while !route.service_impl.stopped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("route did not enter the stopped state");

    assert!(!stop_task.is_finished());
    assert!(matches!(
        route.session_mgr.get_or_start_session(3),
        Err(Error::Stopped)
    ));

    release.notify_one();
    sync_task
        .await
        .expect("route sync task panicked")
        .expect("in-flight route sync failed");
    crate::foundation::time::timeout(Duration::from_secs(1), stop_task)
        .await
        .expect("route stop did not finish")
        .expect("route stop task panicked");

    assert!(route.service_impl.sessions.is_empty());
    assert_eq!(route.task_count(), 0);
}

#[tokio::test]
async fn route_sync_rejects_unknown_non_adjacent_peer_without_admin_fallback() {
    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    let forged_peer_info = RoutePeerInfo {
        peer_id: 99,
        version: 1,
        ..Default::default()
    };
    let result = route
        .session_mgr
        .do_sync_route_info(
            99,
            1,
            true,
            received_peer_infos(vec![forged_peer_info]),
            None,
            None,
        )
        .await;

    assert!(matches!(result, Err(Error::Stopped)));
    assert!(route.service_impl.get_session(99).is_none());
    assert!(
        !route
            .service_impl
            .synced_route_info
            .peer_infos
            .read()
            .contains_key(&99)
    );
    route.stop().await;
}

#[tokio::test]
async fn route_sync_rechecks_adjacency_after_topology_snapshot() {
    let (route, _rpc, handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    assert!(
        route
            .service_impl
            .interface_peer_snapshot()
            .await
            .peers
            .contains(&2)
    );
    handle.peers.lock().clear();
    handle.identities.lock().clear();
    let result = route
        .session_mgr
        .do_sync_route_info(2, 1, true, None, None, None)
        .await;
    assert!(matches!(result, Err(Error::Stopped)));
    assert!(route.service_impl.get_session(2).is_none());
    route.stop().await;
}

#[tokio::test]
async fn route_sync_rpc_rejects_mismatched_authenticated_sender_peer_id() {
    use prost::Message as _;

    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    let server = crate::rpc::server::Server::new();
    let svc = crate::proto::peer_rpc::OspfRouteRpcServer::new(route.session_mgr.clone());
    let svc_desc = crate::proto::rpc_types::handler::Handler::service_descriptor(&svc);
    let rpc_desc = crate::proto::common::RpcDescriptor {
        domain_name: "default".to_owned(),
        proto_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::proto_name(&svc_desc)
            .to_owned(),
        service_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::name(&svc_desc)
            .to_owned(),
        method_index: 1,
    };
    server.registry().register(svc, "default");
    server.run();

    let content = crate::proto::common::RpcRequest {
        request: SyncRouteInfoRequest {
            my_peer_id: 2,
            my_session_id: 1,
            is_initiator: true,
            ..Default::default()
        }
        .encode_to_vec(),
        timeout_ms: 1000,
        ..Default::default()
    }
    .encode_to_vec();
    let pkt = crate::rpc::packet::try_build_rpc_packet(crate::rpc::packet::BuildRpcPacketArgs {
        from_peer: 77,
        to_peer: 1,
        rpc_desc,
        transaction_id: 10,
        is_req: true,
        content: &content,
        trace_id: 0,
        compression_info: crate::proto::common::RpcCompressionInfo {
            algo: crate::proto::common::CompressionAlgoPb::None as i32,
            accepted_algo: crate::proto::common::CompressionAlgoPb::None as i32,
        },
    })
    .unwrap()
    .pop()
    .unwrap();

    let mut stream = server.get_transport_stream();
    let (_, rpc_resp) =
        crate::rpc::server::dispatch_rpc_packet_for_test(&server, &mut stream, pkt).await;
    assert!(matches!(
        rpc_resp.error.and_then(|e| e.error_kind),
        Some(crate::proto::error::error::ErrorKind::MalformatRpcPacket(_))
    ));
    assert!(route.service_impl.get_session(2).is_none());

    server.stop().await;
    route.stop().await;
}

#[tokio::test]
async fn route_sync_rpc_validates_ipv4_and_ipv6_inets_and_snapshot_skips_malformed_ipv6() {
    use prost::Message as _;

    let (route, _peer_rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    let invoke = |info: RoutePeerInfo| {
        let mgr = route.session_mgr.clone();
        async move {
            let req = SyncRouteInfoRequest {
                my_peer_id: 2,
                my_session_id: 1,
                is_initiator: true,
                peer_infos: Some(RoutePeerInfos { items: vec![info] }),
                ..Default::default()
            };
            let mut ctrl = BaseController::default();
            ctrl.set_raw_input(req.encode_to_vec().into());
            mgr.sync_route_info(ctrl, req).await
        }
    };

    let bad_v6_len = crate::proto::common::Ipv6Inet {
        address: Some("2001:db8::1".parse::<Ipv6Addr>().unwrap().into()),
        network_length: 129,
    };
    let bad_v6_missing = crate::proto::common::Ipv6Inet {
        address: None,
        network_length: 64,
    };
    let bad_cases = [
        RoutePeerInfo {
            peer_id: 2,
            version: 1,
            ipv4_addr: Some("10.0.0.2".parse::<std::net::Ipv4Addr>().unwrap().into()),
            network_length: 33,
            ..Default::default()
        },
        RoutePeerInfo {
            peer_id: 2,
            version: 1,
            ipv6_addr: Some(bad_v6_len),
            ..Default::default()
        },
        RoutePeerInfo {
            peer_id: 2,
            version: 1,
            ipv6_public_addr_prefix: Some(bad_v6_missing),
            ..Default::default()
        },
        RoutePeerInfo {
            peer_id: 2,
            version: 1,
            ipv6_public_addr_lease: Some(bad_v6_len),
            ..Default::default()
        },
    ];
    for info in bad_cases {
        let err = invoke(info)
            .await
            .expect_err("malformed IPv4/IPv6 inet must be rejected at OSPF RPC ingress");
        assert!(matches!(
            err,
            rpc_types::error::Error::MalformatRpcPacket(_)
        ));
    }

    // 旧版 network_length == 0（默认 /24）必须保持兼容放行。
    let legacy_v4 = RoutePeerInfo {
        peer_id: 2,
        version: 1,
        ipv4_addr: Some("10.0.0.2".parse::<std::net::Ipv4Addr>().unwrap().into()),
        network_length: 0,
        ..Default::default()
    };
    assert!(invoke(legacy_v4).await.unwrap().error.is_none());

    // 即使路由表已有畸形 IPv6 字段，PublicIpv6RouteControl 快照也不应 panic。
    route
        .service_impl
        .synced_route_info
        .peer_infos
        .write()
        .insert(
            2,
            RoutePeerInfo {
                peer_id: 2,
                version: 2,
                ipv6_public_addr_prefix: Some(bad_v6_len),
                ipv6_public_addr_lease: Some(bad_v6_missing),
                ..Default::default()
            },
        );
    route
        .service_impl
        .update_route_table_and_cached_local_conn_bitmap();
    let handle = peer_route::OspfPublicIpv6RouteHandle {
        service_impl: Arc::downgrade(&route.service_impl),
    };
    let snap = handle
        .peer_route_snapshot()
        .into_iter()
        .find(|p| p.peer_id == 2)
        .unwrap();
    assert_eq!((snap.prefix, snap.lease), (None, None));
    route.stop().await;
}

#[test]
fn truncated_route_conn_bitmap_is_rejected_without_panicking() {
    let service = test_service_impl(1);
    let synced = &service.synced_route_info;
    let malformed = RouteConnBitmap {
        peer_ids: vec![
            PeerIdVersion {
                peer_id: 10,
                version: 1,
            },
            PeerIdVersion {
                peer_id: 20,
                version: 1,
            },
        ],
        bitmap: Vec::new(),
    };
    assert!(!synced.update_conn_info_with_bitmap(1, &malformed));
    assert!(synced.peer_infos.read().is_empty());
    assert!(synced.conn_map.read().is_empty());
}

#[test]
fn conflicting_local_peer_info_rejects_batch_with_legacy_safe_error() {
    let service = test_service_impl(1);
    let synced = &service.synced_route_info;
    synced
        .peer_infos
        .write()
        .insert(1, local_peer_info(1, 111, 1, "local"));

    let conflicting = local_peer_info(1, 222, u32::MAX, "spoofed");
    let earlier = RoutePeerInfo {
        peer_id: 3,
        version: 1,
        ..Default::default()
    };
    let err = synced
        .update_peer_infos(
            1,
            111,
            2,
            &[earlier.clone(), conflicting.clone()],
            &[
                raw_route_peer_info(&earlier),
                raw_route_peer_info(&conflicting),
            ],
        )
        .expect_err("conflicting local peer info must reject the batch");
    assert_eq!(err, Error::Stopped);
    assert!(!synced.peer_infos.read().contains_key(&3));
    assert!(!synced.raw_peer_infos.contains_key(&3));
    assert_eq!(
        synced
            .peer_infos
            .read()
            .get(&1)
            .unwrap()
            .hostname
            .as_deref(),
        Some("local")
    );

    let same_route_id_forged = local_peer_info(1, 111, u32::MAX, "forged-same-route-id");
    synced
        .update_peer_infos(
            1,
            111,
            2,
            std::slice::from_ref(&same_route_id_forged),
            &[raw_route_peer_info(&same_route_id_forged)],
        )
        .expect("same route id should be ignored without error");
    assert_eq!(
        synced
            .peer_infos
            .read()
            .get(&1)
            .unwrap()
            .hostname
            .as_deref(),
        Some("local")
    );
}

#[tokio::test]
async fn inbound_inflated_local_state_does_not_clobber_or_suppress_local_updates() {
    let (route, _rpc, _handle) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build()));
    let service = &route.service_impl;
    let synced = &service.synced_route_info;
    let my_peer_id = service.my_peer_id;
    let my_route_id = service.my_peer_route_id;
    let neighbor_id = 2;

    synced.peer_infos.write().insert(
        my_peer_id,
        local_peer_info(my_peer_id, my_route_id, 1, "local-v1"),
    );
    assert!(synced.update_my_conn_info(my_peer_id, BTreeSet::from([neighbor_id])));
    let fn_key = ForeignNetworkRouteInfoKey {
        peer_id: my_peer_id,
        network_name: "ext".to_owned(),
    };
    synced.foreign_network.insert(
        fn_key.clone(),
        ForeignNetworkRouteInfoEntry {
            version: 1,
            foreign_peer_ids: vec![50],
            ..Default::default()
        },
    );

    // 邻居回传同 peer_route_id 但版本号虚高（u32::MAX）的本机节点信息、连接位图（含邻居行指向本机）及外部网络记录。
    let inflated_local = local_peer_info(my_peer_id, my_route_id, u32::MAX, "inflated");
    // 3x3 位图：行0=peer1(空), 行1=peer2(连到peer1和peer3 -> bit 3,5), 行2=peer3(空)
    let mut bitmap = vec![0u8; 2];
    bitmap[0] |= (1 << 3) | (1 << 5);
    let conn_bitmap: ConnInfo = RouteConnBitmap {
        peer_ids: vec![
            PeerIdVersion {
                peer_id: my_peer_id,
                version: u32::MAX,
            },
            PeerIdVersion {
                peer_id: neighbor_id,
                version: 1,
            },
            PeerIdVersion {
                peer_id: 3,
                version: 1,
            },
        ],
        bitmap,
    }
    .into();
    let inflated_foreign = RouteForeignNetworkInfos {
        infos: vec![route_foreign_network_infos::Info {
            key: Some(fn_key.clone()),
            value: Some(ForeignNetworkRouteInfoEntry {
                version: u32::MAX,
                foreign_peer_ids: vec![99],
                ..Default::default()
            }),
        }],
    };
    route
        .session_mgr
        .do_sync_route_info(
            neighbor_id,
            1,
            true,
            received_peer_infos(vec![inflated_local]),
            Some(conn_bitmap),
            Some(inflated_foreign),
        )
        .await
        .expect("inbound self echo should be ignored without error");

    // 入站 ConnPeerList 中伪造的本机行也不得覆盖本机连接或插入幽灵占位节点。
    let spoofed_list: ConnInfo = RouteConnPeerList {
        peer_conn_infos: vec![PeerConnInfo {
            peer_id: Some(PeerIdVersion {
                peer_id: my_peer_id,
                version: u32::MAX,
            }),
            connected_peer_ids: vec![99],
        }],
    }
    .into();
    route
        .session_mgr
        .do_sync_route_info(neighbor_id, 1, true, None, Some(spoofed_list), None)
        .await
        .unwrap();

    assert_eq!(
        synced.get_connected_peers::<BTreeSet<_>>(my_peer_id),
        Some(BTreeSet::from([neighbor_id]))
    );
    assert_eq!(
        synced.get_connected_peers::<BTreeSet<_>>(neighbor_id),
        Some(BTreeSet::from([my_peer_id, 3]))
    );
    assert!(!synced.peer_infos.read().contains_key(&99));
    assert_eq!(synced.foreign_network.get(&fn_key).unwrap().version, 1);

    let session = service.get_session(neighbor_id).expect("session created");
    assert!(!session.check_saved_peer_info_update_to_date(my_peer_id, 2));
    assert!(!session.check_saved_conn_version_update_to_date(my_peer_id, 2));
    assert!(!session.check_saved_foreign_network_version_update_to_date(&fn_key, 2));

    // 本机合法升级后不会溢出，且仍会向邻居同步。
    synced.peer_infos.write().insert(
        my_peer_id,
        local_peer_info(my_peer_id, my_route_id, 2, "local-v2"),
    );
    assert!(synced.update_my_conn_info(my_peer_id, BTreeSet::from([neighbor_id, 3])));
    service.update_route_table_and_cached_local_conn_bitmap();

    let outbound_infos = service.build_route_info(&session).unwrap();
    assert!(
        outbound_infos
            .iter()
            .any(|info| info.peer_id == my_peer_id && info.version == 2)
    );
    let outbound_conn = service.build_conn_peer_list(&session, &mut 0).unwrap();
    assert!(outbound_conn.peer_conn_infos.iter().any(|row| {
        row.peer_id
            .is_some_and(|id| id.peer_id == my_peer_id && id.version == 2)
    }));

    route.stop().await;
}

#[tokio::test]
async fn local_group_memberships_survive_inbound_self_echo_and_acl_refresh() {
    let context = Arc::new(TestPeerConfig::default().build());
    context
        .settings
        .runtime_config_store()
        .update_peer_with(|peer| {
            peer.acl_group_declarations.clear();
            peer.peer_group_memberships = vec![PeerGroupIdentity {
                group_name: "local-only".to_owned(),
                group_secret: "local-secret".to_owned(),
            }];
        });
    let (route, _rpc, _handle) = test_route_with_admin_peer(context);
    let service = &route.service_impl;
    assert!(service.update_my_infos().await);
    assert_eq!(service.get_peer_groups(1).as_ref(), &["local-only"]);

    let self_echo = service
        .synced_route_info
        .peer_infos
        .read()
        .get(&1)
        .unwrap()
        .clone();
    route
        .session_mgr
        .do_sync_route_info(2, 1, true, received_peer_infos(vec![self_echo]), None, None)
        .await
        .unwrap();
    assert_eq!(service.get_peer_groups(1).as_ref(), &["local-only"]);

    service.refresh_acl_groups().await;
    assert_eq!(service.get_peer_groups(1).as_ref(), &["local-only"]);
    route.stop().await;
}

mod credentials;
mod relay_projection;
mod sync_state;
