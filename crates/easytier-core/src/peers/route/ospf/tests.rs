use super::*;
use super::{session_manager::ReceivedPeerInfos, sync_session::INITIATOR_SESSION_LIVENESS_TIMEOUT};
use crate::packet::ZCPacket;
use crate::peers::peer_rpc::PeerRpcManagerTransport;
use crate::peers::route::RouteInterface;
use crate::peers::test_support::TestPeerConfig;
use parking_lot::Mutex;
use tokio::sync::Notify;

impl PeerRouteServiceImpl {
    pub(crate) async fn list_peers_from_interface<T: FromIterator<PeerId>>(&self) -> T {
        self.interface_peer_snapshot()
            .await
            .peers
            .iter()
            .copied()
            .collect()
    }
}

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

struct TestPublicIpv6Runtime;

#[async_trait::async_trait]
impl PublicIpv6Runtime for TestPublicIpv6Runtime {
    fn ipv6_public_addr_auto(&self) -> bool {
        false
    }

    fn ipv6_public_addr_provider(&self) -> bool {
        false
    }

    fn instance_id(&self) -> uuid::Uuid {
        uuid::Uuid::nil()
    }

    fn network_name(&self) -> String {
        "default".to_owned()
    }

    async fn collect_reserved_public_ipv6_addrs(
        &self,
        _prefix: cidr::Ipv6Cidr,
    ) -> HashSet<Ipv6Addr> {
        HashSet::new()
    }

    fn public_ipv6_lease_changed(&self, _old: Option<Ipv6Inet>, _new: Option<Ipv6Inet>) {}

    fn public_ipv6_routes_changed(&self, _added: Vec<Ipv6Inet>, _removed: Vec<Ipv6Inet>) {}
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

async fn test_route_with_admin_peer(
    context: Arc<CorePeerContext>,
) -> (Arc<PeerRoute>, Arc<PeerRpcManager>) {
    let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
    let route = PeerRoute::new(
        1,
        context,
        Arc::new(TestPublicIpv6Runtime),
        peer_rpc.clone(),
    );
    route
        .service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: Arc::new(Mutex::new(vec![2])),
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));
    (route, peer_rpc)
}

#[tokio::test]
async fn interface_peer_cache_refreshes_only_when_marked_dirty() {
    let service_impl = test_service_impl(1);
    let peers = Arc::new(Mutex::new(vec![2, 3]));
    let peer_identity_types = Arc::new(Mutex::new(HashMap::new()));
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    let get_peer_identity_type_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: peers.clone(),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls,
        }))));

    let first: BTreeSet<_> = service_impl.list_peers_from_interface().await;
    let second: BTreeSet<_> = service_impl.list_peers_from_interface().await;

    assert_eq!(first, BTreeSet::from([2, 3]));
    assert_eq!(second, BTreeSet::from([2, 3]));
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);

    *peers.lock() = vec![2, 4];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnAdded);

    let third: BTreeSet<_> = service_impl.list_peers_from_interface().await;
    assert_eq!(third, BTreeSet::from([2, 4]));
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn update_my_conn_info_skips_interface_scan_when_topology_is_unchanged() {
    let service_impl = test_service_impl(1);
    let peers = Arc::new(Mutex::new(vec![2, 3]));
    let peer_identity_types = Arc::new(Mutex::new(HashMap::new()));
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    let get_peer_identity_type_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: peers.clone(),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: get_peer_identity_type_calls.clone(),
        }))));

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

    assert!(!service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

    *peers.lock() = vec![2, 4];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnRemoved);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);

    assert!(!service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn shutdown_withdrawal_preserves_local_physical_routes() {
    let (route, _peer_rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;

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
    source
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: Arc::new(Mutex::new(vec![2])),
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));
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
        .update_conn_info_with_list(&peer_list);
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
        .update_conn_info_with_bitmap(&bitmap);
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
    let peer_identity_types = Arc::new(Mutex::new(HashMap::from([
        (2, Some(PeerIdentityType::Credential)),
        (3, Some(PeerIdentityType::Credential)),
    ])));
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: Arc::new(Mutex::new(vec![2, 3])),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_credential_grant(&service_impl, vec![2; 32], true);
    install_conn_row(&service_impl, 2, [3]);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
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
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2]))
    );
}

#[tokio::test]
async fn get_peer_identity_type_reuses_snapshot_until_topology_changes() {
    let service_impl = test_service_impl(1);
    let peers = Arc::new(Mutex::new(vec![2, 3]));
    let peer_identity_types = Arc::new(Mutex::new(HashMap::from([
        (2, Some(PeerIdentityType::Credential)),
        (3, Some(PeerIdentityType::Admin)),
        (4, Some(PeerIdentityType::Admin)),
    ])));
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    let get_peer_identity_type_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: peers.clone(),
            peer_identity_types: peer_identity_types.clone(),
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: get_peer_identity_type_calls.clone(),
        }))));

    assert_eq!(
        service_impl.interface_peer_snapshot().await.identity_types[&2],
        Some(PeerIdentityType::Credential)
    );
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

    assert_eq!(
        service_impl.interface_peer_snapshot().await.identity_types[&2],
        Some(PeerIdentityType::Credential)
    );
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

    *peers.lock() = vec![2, 4];
    service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnRemoved);

    assert_eq!(
        service_impl.interface_peer_snapshot().await.identity_types[&4],
        Some(PeerIdentityType::Admin)
    );
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);

    assert_eq!(
        service_impl.interface_peer_snapshot().await.identity_types[&4],
        Some(PeerIdentityType::Admin)
    );
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn missing_peer_resync_recovers_expired_multihop_route() {
    for use_bitmap in [false, true] {
        // 拓扑为 B(1) — C(2) — A(3) — D(4)，只有 B 上保存的 A 的旧信息过期。
        let (receiver, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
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
        session.update_dst_saved_peer_info_version(&infos, 1);
        session.update_dst_saved_conn_info_version(&sender.build_conn_bitmap().into(), 1);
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
            .do_sync_route_info(
                2,
                10,
                true,
                Some(ReceivedPeerInfos {
                    decoded: infos.clone(),
                    raw: infos.iter().map(raw_route_peer_info).collect(),
                }),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(response.missing_peer_ids.is_empty());
        assert_eq!(
            response.missing_conn_peer_ids,
            if use_bitmap { vec![] } else { vec![3] }
        );
        session.update_dst_saved_peer_info_version(&infos, 1);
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

        session.update_dst_saved_peer_info_version(&infos, 1);
        if let Some(conn_info) = &conn_info {
            session.update_dst_saved_conn_info_version(conn_info, 1);
        }
        sender.request_missing_peer_infos(&session, &response);
        assert!(sender.build_route_info(&session).is_none());
        assert!(sender.build_conn_info(&session, 1).is_none());
        receiver.stop().await;
    }
}

#[tokio::test]
async fn initiator_sync_creates_session_and_marks_contact() {
    let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
    let route = PeerRoute::new(
        1,
        Arc::new(TestPeerConfig::default().build()),
        Arc::new(TestPublicIpv6Runtime),
        peer_rpc,
    );
    let peers = Arc::new(Mutex::new(vec![2]));
    route
        .service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));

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
    let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
    let route = PeerRoute::new(
        1,
        Arc::new(TestPeerConfig::default().build()),
        Arc::new(TestPublicIpv6Runtime),
        peer_rpc,
    );
    let peers = Arc::new(Mutex::new(vec![2]));
    route
        .service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));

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
    let (route, _peer_rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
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
            Some(ReceivedPeerInfos {
                decoded: vec![stale_peer_info.clone()],
                raw: vec![raw_route_peer_info(&stale_peer_info)],
            }),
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
    let (route, _peer_rpc) = test_route_with_admin_peer(context).await;
    route.service_impl.get_or_create_session(2);

    let peer_info = |version, groups| RoutePeerInfo {
        peer_id: 3,
        peer_route_id: 30,
        version,
        groups,
        ..Default::default()
    };
    let sync_peer_info = |info: RoutePeerInfo| {
        let raw = raw_route_peer_info(&info);
        Some(ReceivedPeerInfos {
            decoded: vec![info],
            raw: vec![raw],
        })
    };

    let v1 = peer_info(
        1,
        vec![PeerGroupInfo {
            group_name: "legacy".to_owned(),
            group_proof: Vec::new(),
        }],
    );
    let peer_infos = sync_peer_info(v1.clone());
    route
        .session_mgr
        .do_sync_route_info(2, 22, true, peer_infos, None, None)
        .await
        .expect("v1 peer info should be accepted");
    assert_eq!(route.service_impl.get_peer_groups(3).as_ref(), &["legacy"]);

    let v2 = peer_info(2, Vec::new());
    let peer_infos = sync_peer_info(v2);
    route
        .session_mgr
        .do_sync_route_info(2, 22, true, peer_infos, None, None)
        .await
        .expect("v2 peer info should be accepted");
    assert!(route.service_impl.get_peer_groups(3).is_empty());

    let peer_infos = sync_peer_info(v1);
    route
        .session_mgr
        .do_sync_route_info(2, 22, true, peer_infos, None, None)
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
    let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
    let route = PeerRoute::new(
        1,
        Arc::new(TestPeerConfig::default().build()),
        Arc::new(TestPublicIpv6Runtime),
        peer_rpc,
    );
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
    let (route, _peer_rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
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
            Some(ReceivedPeerInfos {
                decoded: vec![forged_peer_info.clone()],
                raw: vec![raw_route_peer_info(&forged_peer_info)],
            }),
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
    let (route, _rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
    let peers = Arc::new(Mutex::new(vec![2]));
    let identities = Arc::new(Mutex::new(HashMap::from([(
        2,
        Some(PeerIdentityType::Admin),
    )])));
    route
        .service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers: peers.clone(),
            peer_identity_types: identities.clone(),
            list_peers_calls: Default::default(),
            get_peer_identity_type_calls: Default::default(),
        }))));
    assert!(
        route
            .service_impl
            .interface_peer_snapshot()
            .await
            .peers
            .contains(&2)
    );
    peers.lock().clear();
    identities.lock().clear();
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
    let (route, _peer_rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
    let server = crate::rpc::server::Server::new();
    let svc = crate::proto::peer_rpc::OspfRouteRpcServer::new(route.session_mgr.clone());
    let svc_desc = crate::proto::rpc_types::handler::Handler::service_descriptor(&svc);
    let desc = crate::proto::rpc_types::descriptor::ServiceDescriptor::name(&svc_desc).to_owned();
    let proto_name =
        crate::proto::rpc_types::descriptor::ServiceDescriptor::proto_name(&svc_desc).to_owned();
    server.registry().register(svc, "default");
    server.run();
    let req = SyncRouteInfoRequest {
        my_peer_id: 2,
        my_session_id: 1,
        is_initiator: true,
        ..Default::default()
    };
    let rpc_req = crate::proto::common::RpcRequest {
        request: prost::Message::encode_to_vec(&req),
        timeout_ms: 1000,
        ..Default::default()
    };
    let pkt = crate::rpc::packet::try_build_rpc_packet(crate::rpc::packet::BuildRpcPacketArgs {
        from_peer: 77,
        to_peer: 1,
        rpc_desc: crate::proto::common::RpcDescriptor {
            domain_name: "default".to_owned(),
            proto_name,
            service_name: desc,
            method_index: 1,
        },
        transaction_id: 10,
        is_req: true,
        content: &prost::Message::encode_to_vec(&rpc_req),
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
    server.get_transport_sink().send(pkt).await.unwrap();
    let resp_pkt = crate::foundation::time::timeout(
        Duration::from_secs(2),
        futures::StreamExt::next(&mut stream),
    )
    .await
    .expect("expected RPC response")
    .expect("stream closed")
    .expect("stream error");
    let rpc_pkt = prost::Message::decode(resp_pkt.payload()).expect("valid RpcPacket");
    let rpc_pkt: crate::proto::common::RpcPacket = rpc_pkt;
    let rpc_resp: crate::proto::common::RpcResponse =
        prost::Message::decode(rpc_pkt.body.as_slice()).expect("valid RpcResponse");
    let err = rpc_resp
        .error
        .expect("spoofed request.my_peer_id must return an RPC error");
    assert!(
        matches!(
            err.error_kind,
            Some(crate::proto::error::error::ErrorKind::MalformatRpcPacket(_))
        ),
        "expected MalformatRpcPacket, got {err:?}"
    );
    assert!(route.service_impl.get_session(2).is_none());

    server.stop().await;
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
    assert!(!synced.update_conn_info_with_bitmap(&malformed));
    assert!(synced.peer_infos.read().is_empty());
    assert!(synced.conn_map.read().is_empty());
}

#[test]
fn conflicting_local_peer_info_rejects_batch_with_legacy_safe_error() {
    let service = test_service_impl(1);
    let synced = &service.synced_route_info;
    let local_info = RoutePeerInfo {
        peer_id: 1,
        peer_route_id: 111,
        version: 1,
        hostname: Some("local".to_owned()),
        ..Default::default()
    };
    synced.peer_infos.write().insert(1, local_info.clone());

    let conflicting = RoutePeerInfo {
        peer_id: 1,
        peer_route_id: 222,
        version: u32::MAX,
        hostname: Some("spoofed".to_owned()),
        ..Default::default()
    };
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

    let same_route_id_forged = RoutePeerInfo {
        peer_id: 1,
        peer_route_id: 111,
        version: u32::MAX,
        hostname: Some("forged-same-route-id".to_owned()),
        ..Default::default()
    };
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
async fn inbound_inflated_local_peer_version_does_not_suppress_legitimate_local_updates() {
    let (route, _rpc) =
        test_route_with_admin_peer(Arc::new(TestPeerConfig::default().build())).await;
    let my_peer_id = route.service_impl.my_peer_id;
    let my_route_id = route.service_impl.my_peer_route_id;
    let neighbor_id = 2;

    route
        .service_impl
        .synced_route_info
        .peer_infos
        .write()
        .insert(
            my_peer_id,
            RoutePeerInfo {
                peer_id: my_peer_id,
                peer_route_id: my_route_id,
                version: 1,
                hostname: Some("local-v1".to_owned()),
                ..Default::default()
            },
        );

    // 邻居回传同 peer_route_id 但版本号虚高（u32::MAX）的本机记录。
    let inflated_local = RoutePeerInfo {
        peer_id: my_peer_id,
        peer_route_id: my_route_id,
        version: u32::MAX,
        hostname: Some("inflated".to_owned()),
        ..Default::default()
    };
    route
        .session_mgr
        .do_sync_route_info(
            neighbor_id,
            1,
            true,
            Some(ReceivedPeerInfos {
                decoded: vec![inflated_local.clone()],
                raw: vec![raw_route_peer_info(&inflated_local)],
            }),
            None,
            None,
        )
        .await
        .expect("same peer_route_id record should be ignored without error");

    let session = route
        .service_impl
        .get_session(neighbor_id)
        .expect("session created");
    assert!(
        !session.check_saved_peer_info_update_to_date(my_peer_id, 2),
        "rejected local peer record must not record an inflated acknowledged version"
    );

    // 本机合法升级到 version=2 后，构造对端路由更新时仍应包含本机记录。
    route
        .service_impl
        .synced_route_info
        .peer_infos
        .write()
        .insert(
            my_peer_id,
            RoutePeerInfo {
                peer_id: my_peer_id,
                peer_route_id: my_route_id,
                version: 2,
                hostname: Some("local-v2".to_owned()),
                ..Default::default()
            },
        );
    route
        .service_impl
        .update_route_table_and_cached_local_conn_bitmap();
    let outbound = route
        .service_impl
        .build_route_info(&session)
        .expect("outbound route info must include legitimate local v2 update");
    assert!(
        outbound
            .iter()
            .any(|info| info.peer_id == my_peer_id && info.version == 2),
        "legitimate local update was suppressed by inbound inflated version"
    );

    route.stop().await;
}

mod credentials;
mod relay_projection;
mod sync_state;
