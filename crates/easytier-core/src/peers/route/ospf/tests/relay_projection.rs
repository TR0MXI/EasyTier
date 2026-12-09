use super::*;

fn key_of(peer_id: PeerId) -> Vec<u8> {
    vec![peer_id as u8; 32]
}

fn cred_snapshot(peer_ids: impl IntoIterator<Item = PeerId>) -> InterfacePeerSnapshot {
    interface_peer_snapshot(
        peer_ids
            .into_iter()
            .map(|id| (id, PeerIdentityType::Credential, Some(key_of(id)))),
    )
}

#[test]
fn peer_relay_projection_suppresses_only_covered_credential_leaves() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(key_of(2))),
        (3, PeerIdentityType::Credential, Some(key_of(3))),
        (4, PeerIdentityType::Credential, Some(key_of(4))),
        (5, PeerIdentityType::Admin, None),
    ]);

    for peer_id in 1..=5 {
        install_peer_info(&service_impl, peer_id, key_of(peer_id), false);
    }
    install_credential_grant(&service_impl, key_of(2), true);
    install_credential_grant(&service_impl, key_of(3), false);
    install_credential_grant(&service_impl, key_of(4), false);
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
fn peer_relay_projection_uses_authenticated_public_key_and_respects_flag() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = cred_snapshot([2, 4]);
    let forged_relay_key = vec![9; 32];
    install_peer_info(&service_impl, 2, forged_relay_key.clone(), false);
    install_credential_grant(&service_impl, key_of(2), false);
    install_credential_grant(&service_impl, forged_relay_key, true);
    install_conn_row(&service_impl, 2, [4]);
    assert_eq!(
        service_impl.derive_advertised_connected_peers(&snapshot),
        snapshot.peers
    );

    let default_service = test_service_impl(1);
    install_peer_info(&default_service, 2, key_of(2), false);
    install_credential_grant(&default_service, key_of(2), true);
    install_conn_row(&default_service, 2, [4]);
    assert_eq!(
        default_service.derive_advertised_connected_peers(&snapshot),
        snapshot.peers
    );
}

#[test]
fn peer_relay_projection_restores_edges_after_last_coverage_disappears() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = cred_snapshot([2, 3, 4, 5]);
    for relay_peer_id in [2, 3] {
        install_peer_info(&service_impl, relay_peer_id, key_of(relay_peer_id), false);
        install_credential_grant(&service_impl, key_of(relay_peer_id), true);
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
    let conn_map = service_impl.synced_route_info.conn_map.read();
    let self_row = conn_map.get(&1).unwrap();
    assert_eq!(self_row.connected_peers, snapshot.peers);
    assert_eq!(self_row.version.get(), first_version + 1);
}

#[test]
fn peer_relay_projection_ignores_ineligible_relays() {
    let service_impl = test_peer_relay_service_impl(1);
    let snapshot = interface_peer_snapshot([
        (2, PeerIdentityType::Credential, Some(key_of(2))),
        (3, PeerIdentityType::Credential, Some(key_of(3))),
        (4, PeerIdentityType::Admin, Some(key_of(4))),
        (5, PeerIdentityType::Credential, Some(key_of(5))),
        (6, PeerIdentityType::Credential, Some(key_of(6))),
    ]);
    for peer_id in [2, 3, 4, 5] {
        install_peer_info(&service_impl, peer_id, key_of(peer_id), peer_id == 3);
        install_credential_grant(&service_impl, key_of(peer_id), peer_id != 2);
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
    install_peer_info(&service_impl, 2, key_of(2), false);
    install_credential_grant(&service_impl, key_of(2), true);
    install_conn_row(&service_impl, 2, [3, 4]);
    assert!(service_impl.reconcile_my_conn_info(&cred_snapshot([2, 3]), false));
    let self_version = service_impl
        .synced_route_info
        .conn_map
        .read()
        .get(&1)
        .unwrap()
        .version
        .get();
    let route_version = service_impl.synced_route_info.version.get();

    assert!(service_impl.reconcile_my_conn_info(&cred_snapshot([2, 4]), true));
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
    let handle = install_counting_interface(
        &service_impl,
        vec![2, 4],
        [
            (2, Some(PeerIdentityType::Credential)),
            (4, Some(PeerIdentityType::Credential)),
        ],
    );
    install_peer_info(&service_impl, 2, key_of(2), false);
    install_credential_grant(&service_impl, key_of(2), true);

    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2, 4]))
    );

    install_conn_row(&service_impl, 2, [4]);
    assert!(service_impl.update_my_conn_info().await);
    assert_eq!(handle.list_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        service_impl
            .synced_route_info
            .get_connected_peers::<BTreeSet<_>>(1),
        Some(BTreeSet::from([2]))
    );
}
