use super::*;

#[test]
fn trusted_credential_replacement_is_atomic_for_readers() {
    const CREDENTIAL_COUNT: u32 = 16_384;
    const REPLACEMENT_COUNT: usize = 16;

    let service_impl = test_service_impl(1);
    let credentials: HashMap<_, _> = (0..CREDENTIAL_COUNT)
        .map(|id| {
            (
                id.to_le_bytes().to_vec(),
                TrustedCredentialPubkey {
                    allow_relay: true,
                    ..Default::default()
                },
            )
        })
        .collect();
    service_impl
        .synced_route_info
        .replace_trusted_credential_pubkeys(&credentials);

    let keys: Vec<_> = credentials.keys().cloned().collect();
    let start = std::sync::Barrier::new(2);

    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            start.wait();
            for _ in 0..REPLACEMENT_COUNT {
                service_impl
                    .synced_route_info
                    .replace_trusted_credential_pubkeys(&credentials);
            }
        });

        start.wait();
        let mut snapshots_read = 0;
        while !writer.is_finished() {
            assert!(keys.iter().all(|key| {
                service_impl
                    .synced_route_info
                    .get_credential_info_by_pubkey(key)
                    .is_some()
            }));
            snapshots_read += 1;
        }
        writer.join().unwrap();
        assert!(snapshots_read > 0);
    });
}

#[test]
fn credential_group_refresh_does_not_restore_removed_proof_group() {
    let service_impl = Arc::new(test_service_impl(1));
    let mut peer_infos = OrderedHashMap::new();
    peer_infos.insert(
        3,
        RoutePeerInfo {
            peer_id: 3,
            version: 3,
            noise_static_pubkey: vec![3; 32],
            ..Default::default()
        },
    );
    let all_trusted = HashMap::from([(
        vec![3; 32],
        TrustedCredentialPubkey {
            groups: vec!["credential".to_owned()],
            ..Default::default()
        },
    )]);

    let group_trust_lock = service_impl
        .synced_route_info
        .group_trust_update_lock
        .lock();
    service_impl
        .synced_route_info
        .set_peer_groups_locked(3, HashMap::from([("legacy".to_owned(), vec![1])]));

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let credential_refresh = std::thread::spawn({
        let service_impl = service_impl.clone();
        move || {
            started_tx.send(()).unwrap();
            service_impl
                .synced_route_info
                .update_credential_groups(&peer_infos, &all_trusted);
        }
    });
    started_rx.recv().unwrap();

    service_impl
        .synced_route_info
        .set_peer_groups_locked(3, HashMap::new());
    drop(group_trust_lock);
    credential_refresh.join().unwrap();

    assert_eq!(
        service_impl
            .synced_route_info
            .group_trust_map
            .get(&3)
            .as_deref(),
        Some(&HashMap::from([("credential".to_owned(), Vec::new())]))
    );
}
