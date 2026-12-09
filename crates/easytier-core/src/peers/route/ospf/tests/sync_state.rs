use super::*;

fn single_row_conn_list(peer_id: PeerId, version: Version, connected: Vec<PeerId>) -> ConnInfo {
    RouteConnPeerList {
        peer_conn_infos: vec![PeerConnInfo {
            peer_id: Some(PeerIdVersion { peer_id, version }),
            connected_peer_ids: connected,
        }],
    }
    .into()
}

#[test]
fn missing_peer_resync_discards_collected_and_rejected_peers() {
    let service = test_service_impl(1);
    let session = SyncRouteSession::new(1, 2);
    let conn_info = single_row_conn_list(2, 1, vec![1, 3, 4]);
    service.synced_route_info.update_conn_info(1, &conn_info);
    assert_eq!(
        service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[4]),
        (vec![2, 3], vec![3])
    );
    service.synced_route_info.remove_peer(3);
    assert_eq!(
        service.collect_missing_peer_ids(&session, None, false, &[]),
        (vec![2], vec![])
    );
    // 凭证节点不能代其他节点提供信息。
    assert_eq!(
        service.collect_missing_peer_ids(&session, Some(&conn_info), true, &[]),
        (vec![2], vec![])
    );
    session.update_remote_state_locked(123, true);
    assert!(session.missing_peer_ids.lock().is_empty());
}

#[test]
fn missing_peer_resync_does_not_repeat_metadata_for_absent_connection_rows() {
    let service = test_service_impl(1);
    for peer_id in 1..=3 {
        install_peer_info(&service, peer_id, Vec::new(), false);
    }
    install_conn_row(&service, 1, [2]);
    let conn_info = single_row_conn_list(2, 1, vec![1, 3]);
    service.synced_route_info.update_conn_info(1, &conn_info);
    service.update_route_table();
    let session = SyncRouteSession::new(1, 2);
    let (missing_peer_ids, missing_conn_peer_ids) =
        service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[]);
    assert!(missing_peer_ids.is_empty());
    assert_eq!(missing_conn_peer_ids, vec![3]);

    let sender_session = SyncRouteSession::new(1, 2);
    let infos = service.build_route_info(&sender_session).unwrap();
    sender_session.record_peer_info_versions(&infos, false);
    service.request_missing_peer_infos(
        &sender_session,
        &SyncRouteInfoResponse {
            missing_peer_ids,
            missing_conn_peer_ids,
            ..Default::default()
        },
    );
    assert!(service.build_route_info(&sender_session).is_none());
    assert!(
        sender_session
            .unreachable_peers_for_conn_info
            .lock()
            .is_empty()
    );

    // 没有中继权限的凭证节点不会发布连接记录；有中继权限的凭证节点仍需发布出站连接。
    {
        let mut peer_infos = service.synced_route_info.peer_infos.write();
        let peer3 = peer_infos.get_mut(&3).unwrap();
        peer3.feature_flag.as_mut().unwrap().is_credential_peer = true;
    }
    assert_eq!(
        service.collect_missing_peer_ids(&session, None, false, &[]),
        (vec![], vec![])
    );
    service
        .synced_route_info
        .peer_infos
        .write()
        .get_mut(&3)
        .unwrap()
        .noise_static_pubkey = vec![3; 32];
    install_credential_grant(&service, vec![3; 32], true);
    assert_eq!(
        service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[]),
        (vec![], vec![3])
    );
}

#[test]
fn missing_peer_resync_deduplicates_new_versions_and_waits_for_reachability() {
    let service = test_service_impl(1);
    for peer_id in 1..=3 {
        install_peer_info(&service, peer_id, Vec::new(), false);
    }
    install_conn_row(&service, 1, [2]);
    install_conn_row(&service, 2, [1]);
    install_conn_row(&service, 3, [2]);
    service.update_route_table_and_cached_local_conn_bitmap();
    let session = SyncRouteSession::new(1, 2);
    service.request_missing_peer_infos(
        &session,
        &SyncRouteInfoResponse {
            missing_peer_ids: vec![3, 3, 99, 2],
            missing_conn_peer_ids: vec![3, 3, 99, 2],
            ..Default::default()
        },
    );
    assert_eq!(session.unreachable_peers_for_peer_info.lock().len(), 1);
    assert!(
        !service
            .build_route_info(&session)
            .unwrap()
            .iter()
            .any(|p| p.peer_id == 3)
    );
    install_conn_row(&service, 2, [1, 3]);
    service.update_route_table_and_cached_local_conn_bitmap();
    let infos = service.build_route_info(&session).unwrap();
    assert_eq!(infos.iter().filter(|p| p.peer_id == 3).count(), 1);
    let list = service.build_conn_peer_list(&session, &mut 0).unwrap();
    assert_eq!(
        list.peer_conn_infos
            .iter()
            .filter(|p| p.peer_id.unwrap().peer_id == 3)
            .count(),
        1
    );
}

#[test]
fn stopped_sync_clears_only_matching_remote_initiator() {
    let session = SyncRouteSession::new(1, 2);
    let _lock = session.lock.lock();
    session.update_remote_state_locked(10, true);
    assert!(session.clear_dst_initiator_if_session_unchanged_locked(10));
    assert!(!session.dst_is_initiator.load(Ordering::Relaxed));

    session.update_remote_state_locked(10, true);
    session.update_remote_state_locked(11, true);
    assert!(!session.clear_dst_initiator_if_session_unchanged_locked(10));
    assert!(session.dst_is_initiator.load(Ordering::Relaxed));
}

#[test]
fn outbound_snapshot_invalidates_on_remote_state_change_or_session_replacement() {
    let service_impl = Arc::new(test_service_impl(1));
    let session = service_impl.get_or_create_session(2);
    let snapshot = {
        let _lock = session.lock.lock();
        session.update_remote_state_locked(10, false);
        let snapshot = session.request_snapshot_locked();
        assert!(session.admit_inbound_locked(20, true));
        assert!(!service_impl.sync_request_is_current_locked(2, &session, snapshot));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 20);
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
        assert_eq!(session.rpc_tx_count.load(Ordering::Relaxed), 0);
        assert!(session.dst_saved_peer_info_versions.is_empty());
        session.request_snapshot_locked()
    };

    service_impl.remove_session(2);
    let new_session = service_impl.get_or_create_session(2);
    let _old_lock = session.lock.lock();
    assert!(!Arc::ptr_eq(&session, &new_session));
    assert!(!service_impl.sync_request_is_current_locked(2, &session, snapshot));
}

#[test]
fn responder_liveness_timeout_and_generation_admission() {
    let expired = Instant::now() - INITIATOR_SESSION_LIVENESS_TIMEOUT - Duration::from_secs(1);

    // 活跃远端发起方在未超时前拒绝不同世代，超时清理后允许接管。
    let session = SyncRouteSession::new(1, 2);
    {
        let _lock = session.lock.lock();
        assert!(session.admit_inbound_locked(20, true));
        assert!(!session.admit_inbound_locked(10, true));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 20);
    }
    assert!(!session.clear_stale_dst_initiator());
    assert!(session.dst_is_initiator.load(Ordering::Relaxed));

    session.last_contact_instant.store(expired);
    assert!(session.clear_stale_dst_initiator());
    assert!(!session.dst_is_initiator.load(Ordering::Relaxed));
    {
        let _lock = session.lock.lock();
        assert!(session.admit_inbound_locked(10, true));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 10);
    }

    // 本地担任发起方时：接受对端首次回应世代，且忽略回应方存活超时。
    let initiator = SyncRouteSession::new(1, 2);
    initiator.update_initiator_flag(true);
    {
        let _lock = initiator.lock.lock();
        assert!(initiator.admit_inbound_locked(20, false));
        assert_eq!(initiator.dst_session_id.load(Ordering::Relaxed), 20);
        assert!(!initiator.dst_is_initiator.load(Ordering::Relaxed));
        initiator.update_remote_state_locked(20, true);
    }
    initiator.last_contact_instant.store(expired);
    assert!(!initiator.clear_stale_dst_initiator());
    assert!(initiator.dst_is_initiator.load(Ordering::Relaxed));
}

#[test]
fn foreign_network_version_sync_skips_incomplete_entries() {
    let session = SyncRouteSession::new(1, 2);
    let missing_val_key = ForeignNetworkRouteInfoKey {
        peer_id: 4,
        network_name: "missing-val".to_owned(),
    };
    let valid_key = ForeignNetworkRouteInfoKey {
        peer_id: 3,
        network_name: "foreign-a".to_owned(),
    };
    let infos = RouteForeignNetworkInfos {
        infos: vec![
            route_foreign_network_infos::Info {
                key: None,
                value: Some(ForeignNetworkRouteInfoEntry {
                    version: 1,
                    ..Default::default()
                }),
            },
            route_foreign_network_infos::Info {
                key: Some(missing_val_key.clone()),
                value: None,
            },
            route_foreign_network_infos::Info {
                key: Some(valid_key.clone()),
                value: Some(ForeignNetworkRouteInfoEntry {
                    version: 7,
                    ..Default::default()
                }),
            },
        ],
    };

    session.record_foreign_network_versions(&infos, true);
    assert!(!session.check_saved_foreign_network_version_update_to_date(&missing_val_key, 1));
    assert!(session.check_saved_foreign_network_version_update_to_date(&valid_key, 7));
    assert!(!session.check_saved_foreign_network_version_update_to_date(&valid_key, 8));
}
