use std::{collections::BTreeSet, time::Duration};

use super::*;
use crate::{
    config::{
        CoreConfig, NetworkIdentity, NodeConfig,
        peers::{HostRoutingPolicy, PeerGroupIdentity, PeerRuntimeConfig},
        runtime::CoreRuntimeConfig,
    },
    proto::{
        acl::{Acl, AclV1, GroupInfo},
        common::{PeerFeatureFlag, StunInfo},
    },
};

fn attached_ipv4(address: Ipv4Addr) -> cidr::Ipv4Inet {
    cidr::Ipv4Inet::new(address, 24).unwrap()
}

fn build_test_peer_manager(
    portable: PeerNetworkConfig,
    store: CoreRuntimeConfigStore,
) -> (Arc<PeerManagerCore>, HostPacketReceiver) {
    let (sender, receiver) = host_packet_channel();
    let public_ipv6 = CorePublicIpv6Runtime::new(store.clone(), Arc::new(()), Arc::new(()));
    let peer = Arc::new(
        PeerManagerCore::new(
            portable,
            Vec::new(),
            store,
            CorePeerContextAdapters {
                stun_info_source: Some(Arc::new(())),
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
            sender,
            public_ipv6,
            Arc::new(()),
        )
        .unwrap(),
    );
    (peer, receiver)
}

fn peer_manager_with_acl(
    tcp_whitelist: Vec<String>,
) -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    peer_manager_with_acl_and_secure(tcp_whitelist, false)
}

fn test_network_config(
    tcp_whitelist: Vec<String>,
    secure_mode_enabled: bool,
) -> (PeerNetworkConfig, CoreRuntimeConfigStore) {
    let secure_mode = secure_mode_enabled.then(|| {
        let private = StaticSecret::from([99u8; 32]);
        let public = PublicKey::from(&private);
        crate::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        }
    });
    let runtime = PeerRuntimeConfig {
        core: CoreConfig {
            node: NodeConfig {
                network_name: "attached-test".to_owned(),
                ..Default::default()
            },
            routes: crate::config::RouteConfig {
                ipv4: Some("10.82.0.1/24".parse().unwrap()),
                ..Default::default()
            },
            ..Default::default()
        },
        network_identity: NetworkIdentity::new(
            "attached-test".to_owned(),
            "shared-secret".to_owned(),
        ),
        stun_info: StunInfo::default(),
        feature_flags: PeerFeatureFlag::default(),
        secure_mode,
        host_routing: HostRoutingPolicy::default(),
    };
    let mut portable = PeerNetworkConfig::for_test(runtime);
    portable.snapshot.acl_group_declarations = vec![PeerGroupIdentity {
        group_name: "ops".to_owned(),
        group_secret: "ops-secret".to_owned(),
    }];
    let services = CoreRuntimeConfig {
        acl: crate::config::peers::AclRuleConfig {
            acl: Some(Acl {
                acl_v1: Some(AclV1 {
                    chains: Vec::new(),
                    group: Some(GroupInfo {
                        declares: vec![crate::proto::acl::GroupIdentity {
                            group_name: "ops".to_owned(),
                            group_secret: "ops-secret".to_owned(),
                        }],
                        members: Vec::new(),
                    }),
                }),
            }),
            tcp_whitelist,
            ..Default::default()
        },
        ..Default::default()
    };
    let store = CoreRuntimeConfigStore::new(services, Arc::new(portable.snapshot.clone()));
    (portable, store)
}

fn peer_manager_with_acl_and_secure(
    tcp_whitelist: Vec<String>,
    secure_mode_enabled: bool,
) -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    let (portable, store) = test_network_config(tcp_whitelist, secure_mode_enabled);
    let (peer_manager, _rx) = build_test_peer_manager(portable, store.clone());
    (peer_manager, store)
}

fn peer_manager() -> (Arc<PeerManagerCore>, CoreRuntimeConfigStore) {
    peer_manager_with_acl(Vec::new())
}

async fn connect_attached(
    network: &Arc<PeerManagerCore>,
    store: CoreRuntimeConfigStore,
    name: &str,
    last_octet: u8,
    groups: &[&str],
    key_byte: u8,
) -> Arc<AttachedPeerRuntime> {
    AttachedPeerRuntime::connect(
        network.clone(),
        store,
        AttachedPeerConfig {
            name: name.to_owned(),
            virtual_ip: attached_ipv4(Ipv4Addr::new(10, 82, 0, last_octet)),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            identity_private_key: [key_byte; 32],
        },
    )
    .await
    .unwrap()
}

async fn connect_exit_peer(
    network: &PeerManagerCore,
    store: &CoreRuntimeConfigStore,
    address: Ipv4Addr,
) -> (Arc<PeerManagerCore>, HostPacketReceiver) {
    let mut snapshot = store.snapshot().peer.as_ref().clone();
    snapshot.runtime.core.routes.ipv4 = Some(attached_ipv4(address));
    if let Some(secure) = snapshot.runtime.secure_mode.as_mut() {
        let private = StaticSecret::from([address.octets()[3]; 32]);
        secure.local_private_key = Some(BASE64_STANDARD.encode(private.as_bytes()));
        secure.local_public_key =
            Some(BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()));
    }
    let flags = snapshot.flags.clone();
    let peer_store =
        CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(snapshot.clone()));
    let (peer, receiver) = build_test_peer_manager(
        PeerNetworkConfig {
            snapshot,
            route_algo: RoutingAlgorithm::Ospf,
            exit_nodes: Vec::new(),
            foreign_context_default_flags: flags,
        },
        peer_store,
    );
    peer.run().await.unwrap();
    let (server, client) = create_ring_tunnel_pair();
    let (server_result, client_result) = tokio::join!(
        network.add_tunnel_as_server(server),
        peer.add_client_tunnel(client),
    );
    server_result.unwrap();
    client_result.unwrap();
    (peer, receiver)
}

async fn check_attached_peer_exit_nodes(secure: bool) {
    let (network, store) = peer_manager_with_acl_and_secure(Vec::new(), secure);
    network.run().await.unwrap();
    let first_ip = Ipv4Addr::new(10, 82, 0, 10);
    let second_ip = Ipv4Addr::new(10, 82, 0, 11);
    let (first, mut first_packets) = connect_exit_peer(&network, &store, first_ip).await;
    let (second, mut second_packets) = connect_exit_peer(&network, &store, second_ip).await;
    network.update_exit_nodes(vec![first_ip.into()]).await;
    let client_ip = Ipv4Addr::new(10, 82, 0, 2);
    let attached = connect_attached(&network, store, "exit-node-client", 2, &["ops"], 2).await;
    for (exit, address) in [(&first, first_ip), (&second, second_ip)] {
        wait_for_route(&attached.peer_manager, exit.my_peer_id(), address, true).await;
        wait_for_route(exit, attached.peer_id(), client_ip, true).await;
    }

    let public_ip = Ipv4Addr::new(203, 0, 113, 255);
    let mut request = vec![0u8; 28];
    request[0] = 0x45;
    request[2..4].copy_from_slice(&28u16.to_be_bytes());
    request[8] = 64;
    request[9] = 1;
    request[12..16].copy_from_slice(&client_ip.octets());
    request[16..20].copy_from_slice(&public_ip.octets());
    request[20] = 8;

    for (exit, address, packets) in [
        (&first, first_ip, &mut first_packets),
        (&second, second_ip, &mut second_packets),
    ] {
        if address == second_ip {
            network.update_exit_nodes(vec![second_ip.into()]).await;
        }
        assert_eq!(
            attached
                .peer_manager
                .get_msg_dst_peer(&public_ip.into())
                .await,
            (vec![exit.my_peer_id()], true),
        );
        attached.send_packet(&request).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(5), packets.recv())
            .await
            .expect("exit node did not receive the client packet")
            .unwrap()
            .into_core_packet();
        assert_eq!(packet.payload(), request.as_slice());
        let header = packet.peer_manager_header().unwrap();
        assert!(header.is_exit_node());
        assert_eq!(header.from_peer_id.get(), attached.peer_id());
        assert_eq!(header.to_peer_id.get(), exit.my_peer_id());

        let mut reply = request.clone();
        reply[12..16].copy_from_slice(&public_ip.octets());
        reply[16..20].copy_from_slice(&client_ip.octets());
        reply[20] = 0;
        exit.send_msg_by_ip(ZCPacket::new_with_payload(&reply), client_ip.into(), false)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), attached.recv_packet())
            .await
            .expect("exit reply did not reach the client")
            .unwrap();
        assert_eq!(received.payload(), reply.as_slice());
    }

    network.update_exit_nodes(Vec::new()).await;
    assert_eq!(
        attached
            .peer_manager
            .get_msg_dst_peer(&public_ip.into())
            .await,
        (Vec::new(), false),
    );
    // 即使已设置出口节点，也应优先使用显式虚拟网络路由。
    network.update_exit_nodes(vec![second_ip.into()]).await;
    assert_eq!(
        attached
            .peer_manager
            .get_msg_dst_peer(&first_ip.into())
            .await,
        (vec![first.my_peer_id()], false),
    );
    request[16..20].copy_from_slice(&first_ip.octets());
    attached.send_packet(&request).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(5), first_packets.recv())
        .await
        .unwrap()
        .unwrap()
        .into_core_packet();
    assert_eq!(packet.payload(), request.as_slice());
    assert!(!packet.peer_manager_header().unwrap().is_exit_node());

    attached.close().await;
    first.clear_resources().await;
    second.clear_resources().await;
    network.clear_resources().await;
}

async fn wait_for_route(
    peer: &PeerManagerCore,
    attached_peer_id: PeerId,
    address: Ipv4Addr,
    present: bool,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let found = peer.list_route_snapshots().await.iter().any(|route| {
                route.peer_id == attached_peer_id
                    && route.ipv4_addr == Some(attached_ipv4(address).into())
            });
            if found == present {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("attached route state did not converge");
}

async fn wait_for_acl_groups(
    network_peer_manager: &PeerManagerCore,
    peer_id: PeerId,
    expected: &[&str],
) {
    let expected: BTreeSet<_> = expected.iter().map(|group| (*group).to_owned()).collect();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let advertised: BTreeSet<_> = network_peer_manager
                .get_route()
                .get_peer_groups(peer_id)
                .iter()
                .cloned()
                .collect();
            if advertised == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("attached ACL groups did not converge");
}

async fn wait_for_acl_rules(attached: &AttachedPeerRuntime) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if !attached
                .peer_manager
                .acl_filter()
                .get_processor()
                .get_rules_stats()
                .is_empty()
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("attached peer manager did not apply updated ACL rules");
}

#[tokio::test]
async fn attached_peer_inherits_exit_nodes_and_updates() {
    check_attached_peer_exit_nodes(false).await;
}

#[tokio::test]
async fn peer_manager_loads_initial_acl_from_its_runtime_config() {
    let (peer_manager, _store) = peer_manager_with_acl(vec!["22".to_owned()]);
    assert!(
        !peer_manager
            .acl_filter()
            .get_processor()
            .get_rules_stats()
            .is_empty()
    );
}

#[tokio::test]
async fn invalid_acl_update_does_not_publish_manager_config() {
    let (peer_manager, store) = peer_manager();
    let before = store.snapshot();
    let mut invalid = before.as_ref().clone();
    invalid.services.acl.tcp_whitelist = vec!["not-a-port".to_owned()];

    assert!(peer_manager.update_runtime_config(invalid).await.is_err());
    assert_eq!(store.snapshot().services.acl, before.services.acl);
    assert!(
        peer_manager
            .acl_filter()
            .get_processor()
            .get_rules_stats()
            .is_empty()
    );
}

#[tokio::test]
async fn dropped_credential_registration_revokes_credential() {
    let (network_peer_manager, store) = peer_manager();
    let credential_public_key = *PublicKey::from(&StaticSecret::from([4; 32])).as_bytes();

    let registration = AttachedCredentialRegistration::register(
        network_peer_manager.clone(),
        store,
        credential_public_key,
        vec!["ops".to_owned()],
    )
    .unwrap();
    assert!(
        network_peer_manager
            .credential_manager()
            .is_pubkey_trusted(&credential_public_key)
    );

    drop(registration);
    assert!(
        !network_peer_manager
            .credential_manager()
            .is_pubkey_trusted(&credential_public_key)
    );
}

#[tokio::test]
async fn secure_attached_runtime_removes_admin_and_group_secrets() {
    let (_, store) = test_network_config(Vec::new(), true);
    let network = store.snapshot();
    let config = AttachedPeerConfig {
        name: "sanitized".to_owned(),
        virtual_ip: attached_ipv4(Ipv4Addr::new(10, 82, 0, 2)),
        groups: vec!["ops".to_owned()],
        identity_private_key: [3; 32],
    };

    let (snapshot, credential_public_key) = build_peer_snapshot(network.as_ref(), &config).unwrap();
    let services = build_attached_services(&network.services, credential_public_key.is_some());

    assert!(credential_public_key.is_some());
    assert!(snapshot.runtime.network_identity.network_secret.is_none());
    assert!(
        snapshot
            .runtime
            .network_identity
            .network_secret_digest
            .is_none()
    );
    assert!(snapshot.peer_group_memberships.is_empty());
    assert!(snapshot.acl_group_declarations.is_empty());
    assert!(
        services
            .acl
            .acl
            .as_ref()
            .unwrap()
            .acl_v1
            .as_ref()
            .unwrap()
            .group
            .is_none()
    );
    assert!(
        network
            .services
            .acl
            .acl
            .as_ref()
            .unwrap()
            .acl_v1
            .as_ref()
            .unwrap()
            .group
            .is_some()
    );
}

#[tokio::test]
async fn attached_peer_uses_its_own_cidr_when_host_uses_dhcp() {
    let (_, store) = test_network_config(Vec::new(), true);
    store.update_peer_with(|peer| peer.runtime.core.routes.ipv4 = None);
    store.update_services(|services| services.dhcp_ipv4 = true);
    let network = store.snapshot();
    let config = AttachedPeerConfig {
        name: "wireguard-client".to_owned(),
        virtual_ip: "10.90.0.2/16".parse().unwrap(),
        groups: vec!["ops".to_owned()],
        identity_private_key: [3; 32],
    };

    let (snapshot, _) = build_peer_snapshot(network.as_ref(), &config).unwrap();
    assert_eq!(
        snapshot.runtime.core.routes.ipv4,
        Some("10.90.0.2/16".parse().unwrap())
    );
}

#[tokio::test]
async fn peer_managers_own_acl_updates_for_attached_clients() {
    let (network, store) = peer_manager();
    let peer_subscribers_before_run = store.peer_change_subscriber_count();
    network.run().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while store.peer_change_subscriber_count() == peer_subscribers_before_run {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("network peer manager did not subscribe to config updates");
    let peer_subscribers = store.peer_change_subscriber_count();
    let service_subscribers = store.service_change_subscriber_count();

    let first = connect_attached(&network, store.clone(), "first", 2, &["ops"], 1).await;
    let second = connect_attached(&network, store.clone(), "second", 3, &[], 2).await;

    assert_ne!(first.peer_id(), second.peer_id());
    assert!(!Arc::ptr_eq(
        &first.peer_manager.acl_filter(),
        &second.peer_manager.acl_filter()
    ));
    assert_eq!(store.peer_change_subscriber_count(), peer_subscribers + 2);
    assert_eq!(
        store.service_change_subscriber_count(),
        service_subscribers + 2
    );
    wait_for_route(&network, first.peer_id(), Ipv4Addr::new(10, 82, 0, 2), true).await;
    wait_for_route(
        &network,
        second.peer_id(),
        Ipv4Addr::new(10, 82, 0, 3),
        true,
    )
    .await;
    wait_for_acl_groups(&network, first.peer_id(), &["ops"]).await;

    store.update_peer_with(|peer| peer.acl_group_declarations.clear());
    wait_for_acl_groups(&network, first.peer_id(), &[]).await;

    let mut updated = store.snapshot().as_ref().clone();
    updated.services.acl.tcp_whitelist.push("22".to_owned());
    store.replace(updated);
    wait_for_acl_rules(&first).await;
    wait_for_acl_rules(&second).await;

    let first_peer_id = first.peer_id();
    first.close().await;
    assert_eq!(store.peer_change_subscriber_count(), peer_subscribers + 1);
    assert_eq!(
        store.service_change_subscriber_count(),
        service_subscribers + 1
    );
    wait_for_route(&network, first_peer_id, Ipv4Addr::new(10, 82, 0, 2), false).await;
    second.close().await;
    assert_eq!(store.peer_change_subscriber_count(), peer_subscribers);
    assert_eq!(store.service_change_subscriber_count(), service_subscribers);
    network.clear_resources().await;
}

#[tokio::test]
async fn attached_peer_reconnects_after_acl_group_removal() {
    let (network, store) = peer_manager();
    network.run().await.unwrap();
    store.update_peer_with(|peer| peer.acl_group_declarations.clear());

    let attached = connect_attached(&network, store, "reconnected", 4, &["ops"], 3).await;
    wait_for_route(
        &network,
        attached.peer_id(),
        Ipv4Addr::new(10, 82, 0, 4),
        true,
    )
    .await;
    wait_for_acl_groups(&network, attached.peer_id(), &[]).await;
    attached.close().await;
    network.clear_resources().await;
}

#[tokio::test]
async fn cancelled_close_can_be_awaited_again() {
    let (network, store) = peer_manager();
    network.run().await.unwrap();
    let attached = connect_attached(&network, store, "cancelled-close", 4, &[], 6).await;
    let peer_id = attached.peer_id();
    wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 4), true).await;
    assert!(
        network.get_peer_map().has_direct_attached_peer(peer_id),
        "attached connection was not live before close"
    );

    let pause = Arc::new(CleanupPause::default());
    *attached.cleanup_pause.lock() = Some(pause.clone());
    let first_close = tokio::spawn({
        let attached = attached.clone();
        async move { attached.close().await }
    });
    pause.started.notified().await;
    first_close.abort();
    let _ = first_close.await;
    pause.resume.notify_one();
    assert!(
        network.get_peer_map().has_direct_attached_peer(peer_id),
        "cancelling close unexpectedly completed connection cleanup"
    );

    tokio::time::timeout(Duration::from_secs(5), attached.close())
        .await
        .expect("retrying close did not await the in-flight cleanup");
    assert!(
        !network.get_peer_map().has_direct_attached_peer(peer_id),
        "cancelled close left the attached connection live"
    );
    wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 4), false).await;
    network.clear_resources().await;
}

#[tokio::test]
async fn closing_attached_peer_unblocks_packet_receiver() {
    let (network, store) = peer_manager();
    network.run().await.unwrap();
    let attached = connect_attached(&network, store, "closed-receiver", 4, &[], 3).await;
    let waiting = tokio::spawn({
        let attached = attached.clone();
        async move { attached.recv_packet().await }
    });
    tokio::task::yield_now().await;

    attached.close().await;

    let packet = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("packet receiver remained blocked after close")
        .unwrap();
    assert!(packet.is_none());
    network.clear_resources().await;
}

#[tokio::test]
async fn dropping_attached_peer_removes_its_route() {
    let (network, store) = peer_manager();
    network.run().await.unwrap();
    let attached = connect_attached(&network, store, "dropped", 4, &[], 3).await;
    let peer_id = attached.peer_id();
    wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 4), true).await;

    drop(attached);
    wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 4), false).await;
    network.clear_resources().await;
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "openssl-crypto",
    feature = "ring-crypto",
    feature = "chacha20"
))]
mod secure_tests {
    use super::*;

    #[tokio::test]
    async fn secure_attached_peer_inherits_exit_nodes_and_updates() {
        check_attached_peer_exit_nodes(true).await;
    }

    #[tokio::test]
    async fn secure_attached_peer_updates_groups_with_declarations() {
        let (network, store) = peer_manager_with_acl_and_secure(Vec::new(), true);
        network.run().await.unwrap();
        let attached = connect_attached(
            &network,
            store.clone(),
            "group-update",
            2,
            &["ops", "audit"],
            2,
        )
        .await;
        wait_for_acl_groups(&network, attached.peer_id(), &["ops"]).await;
        store.update_peer_with(|peer| {
            peer.acl_group_declarations.push(PeerGroupIdentity {
                group_name: "audit".to_owned(),
                group_secret: "audit-secret".to_owned(),
            });
        });
        wait_for_acl_groups(&network, attached.peer_id(), &["audit", "ops"]).await;

        store.update_peer_with(|peer| peer.acl_group_declarations.clear());
        wait_for_acl_groups(&network, attached.peer_id(), &[]).await;
        attached.close().await;
        network.clear_resources().await;
    }

    #[tokio::test]
    async fn ephemeral_credential_group_update_refreshes_route() {
        let (network, store) = peer_manager_with_acl_and_secure(Vec::new(), true);
        network.run().await.unwrap();
        let attached =
            connect_attached(&network, store, "direct-group-update", 2, &["ops"], 5).await;
        wait_for_acl_groups(&network, attached.peer_id(), &["ops"]).await;
        let credential_id = attached.credential_id().unwrap();

        assert_eq!(
            network
                .update_ephemeral_credential_groups(credential_id, Vec::new())
                .await,
            Some(true)
        );
        wait_for_acl_groups(&network, attached.peer_id(), &[]).await;
        attached.close().await;
        network.clear_resources().await;
    }

    #[tokio::test]
    async fn secure_attached_peer_uses_credential_identity_and_granted_groups() {
        let (network, store) = peer_manager_with_acl_and_secure(Vec::new(), true);
        network.run().await.unwrap();
        let credential_public_key = *PublicKey::from(&StaticSecret::from([1; 32])).as_bytes();
        assert!(
            !network
                .credential_manager()
                .is_pubkey_trusted(&credential_public_key)
        );

        let attached = connect_attached(&network, store, "credential", 2, &["ops"], 1).await;
        assert!(
            network
                .credential_manager()
                .is_pubkey_trusted(&credential_public_key)
        );
        assert!(
            !attached.peer_manager.can_manage_credentials(),
            "Secure-Mode attached peer retained administrator credentials"
        );
        wait_for_acl_groups(&network, attached.peer_id(), &["ops"]).await;

        attached.close().await;
        assert!(
            !network
                .credential_manager()
                .is_pubkey_trusted(&credential_public_key)
        );
        network.clear_resources().await;
    }

    #[tokio::test]
    async fn dropping_secure_attached_peer_refreshes_route_trust_before_disconnect() {
        let (network, store) = peer_manager_with_acl_and_secure(Vec::new(), true);
        network.run().await.unwrap();
        let credential_public_key = *PublicKey::from(&StaticSecret::from([7; 32])).as_bytes();
        let attached = connect_attached(&network, store, "dropped-secure", 5, &["ops"], 7).await;
        let peer_id = attached.peer_id();
        wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 5), true).await;
        wait_for_acl_groups(&network, peer_id, &["ops"]).await;

        let pause = Arc::new(CleanupPause::default());
        *attached.cleanup_pause.lock() = Some(pause.clone());
        drop(attached);
        pause.started.notified().await;

        tokio::time::timeout(Duration::from_secs(5), async {
            while network
                .credential_manager()
                .is_pubkey_trusted(&credential_public_key)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropped attached credential remained trusted");
        wait_for_route(&network, peer_id, Ipv4Addr::new(10, 82, 0, 5), false).await;
        assert!(
            !network.get_peer_map().has_direct_attached_peer(peer_id),
            "credential revocation did not refresh route trust before cleanup resumed"
        );

        pause.resume.notify_one();
        pause.finished.notified().await;
        network.clear_resources().await;
    }
}
