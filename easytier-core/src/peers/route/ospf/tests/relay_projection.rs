use super::*;

#[test]
fn peer_relay_projection_suppresses_only_covered_credential_leaves() {
    let service_impl = test_peer_relay_service_impl(1);
    let relay_key = vec![2; 32];
    let leaf_a_key = vec![3; 32];
    let leaf_b_key = vec![4; 32];
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(relay_key.clone())),
        (3, PeerIdentityType::Credential, Some(leaf_a_key.clone())),
        (4, PeerIdentityType::Credential, Some(leaf_b_key.clone())),
        (5, PeerIdentityType::Admin, None),
    ]);

    for peer_id in 1..=5 {
        install_peer_info(&service_impl, peer_id, vec![peer_id as u8; 32], false);
    }
    install_credential_grant(&service_impl, relay_key, true);
    install_credential_grant(&service_impl, leaf_a_key, false);
    install_credential_grant(&service_impl, leaf_b_key, false);
    install_conn_row(&service_impl, 2, [3, 4]);

    assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2, 5]))
    );

    *service_impl.cached_interface_peer_snapshot.lock() = Arc::new(snapshot.clone());
    let local_snapshot = service_impl.local_route_snapshot();
    assert_eq!(
        local_snapshot
            .conn_map
            .iter()
            .find(|row| row.peer_id == 1)
            .unwrap()
            .connected_peers,
        snapshot.peers
    );

    service_impl.update_route_table();
    assert_eq!(
        service_impl
            .route_table
            .get_next_hop(3)
            .unwrap()
            .next_hop_peer_id,
        3
    );
}

#[test]
fn peer_relay_projection_uses_authenticated_public_key() {
    let service_impl = test_peer_relay_service_impl(1);
    let authenticated_key = vec![2; 32];
    let forged_relay_key = vec![9; 32];
    let snapshot = interface_peer_snapshot([
        (
            2,
            PeerIdentityType::Credential,
            Some(authenticated_key.clone()),
        ),
        (4, PeerIdentityType::Credential, Some(vec![4; 32])),
    ]);
    install_peer_info(&service_impl, 2, forged_relay_key.clone(), false);
    install_credential_grant(&service_impl, authenticated_key, false);
    install_credential_grant(&service_impl, forged_relay_key, true);
    install_conn_row(&service_impl, 2, [4]);

    assert_eq!(
        service_impl.derive_advertised_connected_peers(&snapshot),
        snapshot.peers
    );
}

#[test]
fn peer_relay_projection_is_disabled_by_default() {
    let service_impl = test_service_impl(1);
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(vec![2; 32])),
        (4, PeerIdentityType::Credential, Some(vec![4; 32])),
    ]);
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_credential_grant(&service_impl, vec![2; 32], true);
    install_conn_row(&service_impl, 2, [4]);

    assert_eq!(
        service_impl.derive_advertised_connected_peers(&snapshot),
        snapshot.peers
    );
}

#[test]
fn peer_relay_projection_restores_edges_after_last_coverage_disappears() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(vec![2; 32])),
        (3, PeerIdentityType::Credential, Some(vec![3; 32])),
        (4, PeerIdentityType::Credential, Some(vec![4; 32])),
        (5, PeerIdentityType::Credential, Some(vec![5; 32])),
    ]);
    for relay_peer_id in [2, 3] {
        install_peer_info(
            &service_impl,
            relay_peer_id,
            vec![relay_peer_id as u8; 32],
            false,
        );
        install_credential_grant(&service_impl, vec![relay_peer_id as u8; 32], true);
    }
    install_conn_row(&service_impl, 2, [4]);
    install_conn_row(&service_impl, 3, [4, 5]);

    assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
    let first_version = service_impl
        .synced_route_info
        .conn_map
        .read()
        .get(&1)
        .unwrap()
        .version
        .get();
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2, 3]))
    );

    service_impl.synced_route_info.conn_map.write().remove(&2);
    assert!(!service_impl.reconcile_my_conn_info(&snapshot, false));

    service_impl.synced_route_info.conn_map.write().remove(&3);
    assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
    let self_row = service_impl.synced_route_info.conn_map.read();
    let self_row = self_row.get(&1).unwrap();
    assert_eq!(self_row.connected_peers, snapshot.peers);
    assert_eq!(self_row.version.get(), first_version + 1);
}

#[test]
fn peer_relay_projection_ignores_ineligible_relays() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(vec![2; 32])),
        (3, PeerIdentityType::Credential, Some(vec![3; 32])),
        (4, PeerIdentityType::Admin, Some(vec![4; 32])),
        (5, PeerIdentityType::Credential, Some(vec![5; 32])),
        (6, PeerIdentityType::Credential, Some(vec![6; 32])),
    ]);
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_peer_info(&service_impl, 3, vec![3; 32], true);
    install_peer_info(&service_impl, 4, vec![4; 32], false);
    install_peer_info(&service_impl, 5, vec![5; 32], false);
    for peer_id in [2, 3, 4, 5] {
        install_credential_grant(&service_impl, vec![peer_id as u8; 32], peer_id != 2);
        install_conn_row(&service_impl, peer_id, [6]);
    }
    service_impl
        .synced_route_info
        .suppressed_non_reusable_credential_peers
        .insert(5, ());

    assert_eq!(
        service_impl.derive_advertised_connected_peers(&snapshot),
        snapshot.peers
    );
}

#[test]
fn peer_relay_projection_refreshes_local_topology_when_advertisement_is_unchanged() {
    let service_impl = test_peer_relay_service_impl(1);
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_credential_grant(&service_impl, vec![2; 32], true);
    install_conn_row(&service_impl, 2, [3, 4]);
    let first = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(vec![2; 32])),
        (3, PeerIdentityType::Credential, Some(vec![3; 32])),
    ]);
    assert!(service_impl.reconcile_my_conn_info(&first, false));
    let self_version = service_impl
        .synced_route_info
        .conn_map
        .read()
        .get(&1)
        .unwrap()
        .version
        .get();
    let route_version = service_impl.synced_route_info.version.get();

    let second = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(vec![2; 32])),
        (4, PeerIdentityType::Credential, Some(vec![4; 32])),
    ]);
    assert!(service_impl.reconcile_my_conn_info(&second, true));
    assert_eq!(
        service_impl
            .synced_route_info
            .conn_map
            .read()
            .get(&1)
            .unwrap()
            .version
            .get(),
        self_version
    );
    assert_eq!(
        service_impl.synced_route_info.version.get(),
        route_version + 1
    );
}

#[tokio::test]
async fn peer_relay_projection_reconciles_forwarded_row_without_interface_change() {
    let service_impl = test_peer_relay_service_impl(1);
    let peers = Arc::new(Mutex::new(vec![2, 4]));
    let list_peers_calls = Arc::new(AtomicU32::new(0));
    service_impl
        .interface
        .store(Some(Arc::new(Box::new(CountingInterface {
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([
                (2, Some(PeerIdentityType::Credential)),
                (4, Some(PeerIdentityType::Credential)),
            ]))),
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }))));
    install_peer_info(&service_impl, 2, vec![2; 32], false);
    install_credential_grant(&service_impl, vec![2; 32], true);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2, 4]))
    );

    install_conn_row(&service_impl, 2, [4]);
    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2]))
    );
}
