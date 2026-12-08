use super::*;
use crate::{
    foundation::stats::{LabelSet, MetricName, StatsManager},
    peers::test_support::TestPeerConfig,
    tunnel::ring::create_ring_tunnel_pair,
};
use futures::FutureExt;

#[test]
fn noise_msg3_secret_digest_accepts_only_empty_or_full_length() {
    assert_eq!(
        PeerConn::noise_secret_digest_from_msg3(&[]).unwrap(),
        NetworkSecretDigest::default()
    );
    assert_eq!(
        PeerConn::noise_secret_digest_from_msg3(&[7; 32]).unwrap(),
        [7; 32]
    );

    for digest_len in [1, 31, 33, 64] {
        let ret = PeerConn::noise_secret_digest_from_msg3(&vec![7; digest_len]);
        assert!(
            matches!(&ret, Err(Error::WaitRespError(message))
                if message.contains("invalid network secret digest length")),
            "digest_len={digest_len}, ret={ret:?}"
        );
    }
}

#[tokio::test]
async fn full_ordinary_queue_drops_items_without_blocking_other_connections() {
    use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

    for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
        let (local, _remote) = create_ring_socket_pair(1);
        let info = TunnelInfo {
            tunnel_type: tunnel_type.to_owned(),
            ..Default::default()
        };
        let mut conn = PeerConn::new(
            1,
            Arc::new(TestPeerConfig::default().build()),
            Box::new(RingTunnel::new(local, Some(info))),
            Arc::new(PeerSessionStore::new()),
        );
        let network_slots = Arc::new(crate::tunnel::mpsc::AtomicSlotPool::new(1));
        conn.set_network_queue_slots(network_slots.clone());
        let stats = StatsManager::new();
        conn.set_send_queue_full_counter(
            stats.get_counter(MetricName::PeerSendQueueFull, LabelSet::new()),
        );
        let packet = |kind| {
            let mut packet = ZCPacket::new_with_payload(b"queued");
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            packet
        };
        // 不让出执行权，先填满普通队列，再验证连接接纳策略。
        for _ in 0..32 {
            conn.sink.try_send(packet(PacketType::Data)).unwrap();
        }
        assert_eq!(network_slots.available_permits(), 1);
        conn.send_msg(packet(PacketType::Data))
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(network_slots.available_permits(), 0, "{tunnel_type}");
        let session = Arc::new(PeerSession::new(
            2,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let weak = Arc::downgrade(&session);
        let data_batch = ZCPacket::batch(
            (0..207)
                .map(|_| {
                    let mut fragment = packet(PacketType::Data);
                    fragment.relay_encryptor = Some(session.clone());
                    fragment
                })
                .collect(),
        );
        drop(session);
        for rejected in [packet(PacketType::Data), data_batch] {
            assert!(matches!(
                conn.send_msg(rejected).now_or_never(),
                Some(Err(Error::Tunnel(TunnelError::BufferFull)))
            ));
            assert!(!conn.is_closed(), "{tunnel_type}");
        }
        assert!(
            weak.upgrade().is_none(),
            "rejected batch retained its session"
        );
        // 控制面拥有独立队列，即使数据面完全满载也能立即入队而不被饿死。
        conn.send_msg(packet(PacketType::RpcReq))
            .now_or_never()
            .expect("control packet must not wait on full data queue")
            .unwrap();

        let (other, _remote) = create_ring_tunnel_pair();
        let other = PeerConn::new(
            1,
            Arc::new(TestPeerConfig::default().build()),
            other,
            Arc::new(PeerSessionStore::new()),
        );
        other
            .send_msg(packet(PacketType::Data))
            .now_or_never()
            .expect("the next connection must not wait for the full queue")
            .unwrap();

        for kind in [PacketType::Ping, PacketType::Pong]
            .into_iter()
            .cycle()
            .take(8)
        {
            conn.send_msg(packet(kind)).now_or_never().unwrap().unwrap();
        }
        assert!(
            conn.send_msg(packet(PacketType::Pong))
                .now_or_never()
                .is_none(),
            "a full heartbeat queue must keep its waiting behavior"
        );
        assert!(!conn.is_closed(), "{tunnel_type}");
        // One per rejected send, a whole batch included; waiting
        // heartbeats are not rejections.
        assert!(
            stats
                .export_prometheus()
                .contains("peer_send_queue_full 2\n"),
            "{tunnel_type}"
        );
    }
}

#[tokio::test]
async fn closed_writer_still_marks_connection_closed() {
    use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

    for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
        let (local, remote) = create_ring_socket_pair(1);
        drop(remote);
        let conn = PeerConn::new(
            1,
            Arc::new(TestPeerConfig::default().build()),
            Box::new(RingTunnel::new(
                local,
                Some(TunnelInfo {
                    tunnel_type: tunnel_type.to_owned(),
                    ..Default::default()
                }),
            )),
            Arc::new(PeerSessionStore::new()),
        );
        timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                match conn.send_msg(packet).await {
                    Err(Error::Tunnel(TunnelError::Shutdown)) => break,
                    Err(Error::Tunnel(TunnelError::BufferFull)) => {
                        assert!(!conn.is_closed(), "{tunnel_type}");
                    }
                    Ok(()) => {}
                    other => panic!("unexpected send result: {other:?}"),
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed(), "{tunnel_type}");
    }
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "openssl-crypto",
    feature = "ring-crypto"
))]
#[test]
#[ignore = "release performance baseline"]
fn bench_relay_encryption() {
    let session = Arc::new(PeerSession::new(
        3,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let filter = PeerSessionTunnelFilter::new_with_peer(1, true);
    filter.set_peer_id(2);
    println!("zc_packet_bytes {}", std::mem::size_of::<ZCPacket>());
    for size in [64, 1200] {
        let mut template = ZCPacket::new_with_payload(&vec![0; size]);
        template.fill_peer_manager_hdr(1, 3, PacketType::Data as u8);
        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..10_000 {
                let mut packet = template.clone();
                packet.relay_encryptor = Some(session.clone());
                let encrypted = filter.before_send(std::hint::black_box(packet)).unwrap();
                assert!(encrypted.peer_manager_header().unwrap().is_encrypted());
                std::hint::black_box(encrypted);
            }
            if sample > 0 {
                println!(
                    "relay_encrypt_{size}_ns {}",
                    start.elapsed().as_nanos() / 10_000
                );
            }
        }
    }
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "openssl-crypto",
    feature = "ring-crypto"
))]
#[test]
fn relay_session_is_consumed_once_and_invalid_sessions_fail_closed() {
    let session = Arc::new(PeerSession::new(
        2,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let receiver = PeerSession::new(
        1,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    );
    let filter = PeerSessionTunnelFilter::new_with_peer(1, true);
    filter.set_peer_id(2);
    filter.set_session(session.clone());
    let mut packet = ZCPacket::new_with_payload(b"relay");
    packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
    packet.relay_encryptor = Some(session.clone());

    let encrypted = filter.before_send(packet).unwrap();
    assert!(encrypted.relay_encryptor.is_none());
    // 路由可能已切换为直连，转发已加密包时应避免再次分配 nonce 或重复加密。
    let mut encrypted = filter.before_send(encrypted).unwrap();
    receiver.decrypt_payload(1, 2, &mut encrypted).unwrap();
    assert_eq!(encrypted.payload(), b"relay");

    let mut packet = ZCPacket::new_with_payload(b"invalid");
    packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
    packet.relay_encryptor = Some(session.clone());
    session.invalidate();
    assert!(filter.before_send(packet).is_none());

    let mut heartbeat = ZCPacket::new_with_payload(b"pong");
    heartbeat.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
    assert!(filter.before_send(heartbeat).is_some());
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "openssl-crypto",
    feature = "ring-crypto"
))]
#[tokio::test(start_paused = true)]
async fn stalled_writer_releases_queued_relay_sessions() {
    use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

    let (local, _remote) = create_ring_socket_pair(1);
    let filter = PeerSessionTunnelFilter::new_with_peer(1, false);
    let tunnel = MpscTunnel::new_peer_conn(
        TunnelWithFilter::new(RingTunnel::new(local, None), filter),
        Duration::from_secs(7),
    );
    let session = Arc::new(PeerSession::new(
        3,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let weak = Arc::downgrade(&session);
    let batch = ZCPacket::batch(
        (0..207)
            .map(|_| {
                let mut packet = ZCPacket::new_with_payload(b"queued");
                packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
                packet.relay_encryptor = Some(session.clone());
                packet
            })
            .collect(),
    );
    drop(session);
    let sender = tunnel.get_sink();
    sender.send(batch).await.unwrap();
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_some());
    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_none());
    let mut packet = ZCPacket::new_with_payload(b"closed");
    packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
    assert!(matches!(
        sender.try_send(packet),
        Err(TunnelError::Shutdown)
    ));
}

#[tokio::test]
async fn connection_origin_determines_hole_punch_and_ping_policy() {
    for (origin, is_hole_punched, max_interval) in [
        (PeerConnectionOrigin::Manual, false, 32),
        (PeerConnectionOrigin::Direct, false, 32),
        (PeerConnectionOrigin::Listener, false, 32),
        (PeerConnectionOrigin::TcpHolePunch, true, 1),
        (PeerConnectionOrigin::UdpHolePunch, true, 12),
        (PeerConnectionOrigin::Attached, false, 32),
    ] {
        // 使用环形传输时，同样由接纳策略决定如何处理拥塞。
        let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let conn = PeerConn::new_with_peer_id_hint_and_origin(
            1,
            Arc::new(TestPeerConfig::default().build()),
            tunnel,
            None,
            Arc::new(PeerSessionStore::new()),
            origin,
        );

        assert_eq!(conn.is_hole_punched(), is_hole_punched, "{origin:?}");
        assert_eq!(
            conn.max_ping_interval(),
            Duration::from_secs(max_interval),
            "{origin:?}",
        );
        assert_eq!(conn.is_attached(), origin == PeerConnectionOrigin::Attached);
    }
}

#[tokio::test]
async fn debug_formatting_redacts_handshake_secret_digest() {
    let secret_digest = [0xab; 32];
    let session = Arc::new(PeerSession::new(
        2,
        [0xcd; 32],
        1,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let noise = NoiseHandshakeResult {
        peer_id: 2,
        session,
        local_static_pubkey: vec![1; 32],
        remote_static_pubkey: vec![2; 32],
        secure_auth_level: SecureAuthLevel::NetworkSecretConfirmed,
        peer_identity_type: PeerIdentityType::Admin,
        remote_network_name: "demo".to_owned(),
        secret_digest,
        client_secret_proof: None,
        remote_features: vec![],
    };
    let noise_debug = format!("{noise:?}");
    assert!(
        !noise_debug.contains("secret_digest"),
        "NoiseHandshakeResult Debug leaked secret_digest: {noise_debug}"
    );
    assert!(
        !noise_debug.contains("171, 171, 171"),
        "NoiseHandshakeResult Debug leaked digest bytes: {noise_debug}"
    );

    let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
    let mut conn = PeerConn::new(
        1,
        Arc::new(TestPeerConfig::default().build()),
        tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    conn.info = Some(HandshakeRequest {
        magic: MAGIC,
        my_peer_id: 2,
        version: VERSION,
        network_name: "demo".to_owned(),
        features: vec![],
        network_secret_digest: secret_digest.to_vec(),
    });
    let conn_debug = format!("{conn:?}");
    assert!(
        !conn_debug.contains("171, 171, 171"),
        "PeerConn Debug leaked network_secret_digest bytes: {conn_debug}"
    );
    assert!(conn_debug.contains("has_network_secret_digest: true"));
}

#[tokio::test]
async fn noise_client_aborts_before_sending_msg3_when_server_auth_fails() {
    use futures::SinkExt as _;

    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
    let client_keypair = snow::Builder::new(params).generate_keypair().unwrap();
    let client_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            "secret-net".to_owned(),
            "correct-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&client_keypair.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&client_keypair.public)),
        })
        .build(),
    );
    let mut client = PeerConn::new(
        1,
        client_ctx,
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let rogue_server = tokio::spawn(async move {
        let (mut rx, mut tx) = server_tunnel.split();
        let msg1 = rx.next().await.expect("msg1").expect("msg1 ok");
        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
        let keypair = snow::Builder::new(params.clone())
            .generate_keypair()
            .unwrap();
        let mut hs = snow::Builder::new(params)
            .prologue(b"easytier-peerconn-noise")
            .unwrap()
            .local_private_key(&keypair.private)
            .unwrap()
            .build_responder()
            .unwrap();
        let mut plain = vec![0u8; msg1.payload().len() + 64];
        let n = hs.read_message(msg1.payload(), &mut plain).unwrap();
        let msg1_pb = PeerConnNoiseMsg1Pb::decode(&plain[..n]).unwrap();

        let msg2_pb = PeerConnNoiseMsg2Pb {
            b_network_name: "secret-net".to_owned(),
            role_hint: 1,
            action: PeerConnSessionActionPb::Create as i32,
            b_session_generation: 1,
            root_key_32: Some(vec![0x55; 32]),
            initial_epoch: 0,
            a_conn_id_echo: msg1_pb.a_conn_id,
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            server_encryption_algorithm: "aes-gcm".to_owned(),
            secret_proof_32: Some(vec![0xee; 32]),
            features: vec![],
        };
        let encoded = msg2_pb.encode_to_vec();
        let mut out = vec![0u8; encoded.len() + 256];
        let n = hs.write_message(&encoded, &mut out).unwrap();
        let mut pkt = ZCPacket::new_with_payload(&out[..n]);
        pkt.fill_peer_manager_hdr(2, 1, PacketType::NoiseHandshakeMsg2 as u8);
        tx.send(pkt).await.unwrap();

        // Wait briefly for any msg3; the client must abort without sending msg3.
        crate::foundation::time::timeout(Duration::from_millis(200), rx.next()).await
    });

    let err = client
        .do_handshake_as_client()
        .await
        .expect_err("rogue server with invalid secret_proof_32 must be rejected");
    assert!(
        matches!(&err, Error::WaitRespError(msg) if msg.contains("authentication failed")),
        "unexpected err: {err:?}"
    );
    drop(client);

    let rogue_received = rogue_server.await.unwrap();
    match rogue_received {
        Ok(None) | Err(_) => {}
        Ok(Some(Ok(pkt))) => panic!(
            "client leaked msg3 to unauthenticated server: packet_type={:?}",
            pkt.peer_manager_header().map(|h| h.packet_type)
        ),
        Ok(Some(Err(_))) => {}
    }
}

#[tokio::test]
async fn same_network_responder_classifies_trusted_credential_with_invalid_proof_as_credential() {
    use futures::SinkExt as _;

    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
    let client_keypair = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();
    let server_keypair = snow::Builder::new(params.clone())
        .generate_keypair()
        .unwrap();

    let server_ctx = Arc::new(
        TestPeerConfig::new(NetworkIdentity::new(
            "secret-net".to_owned(),
            "correct-secret".to_owned(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(&server_keypair.private)),
            local_public_key: Some(BASE64_STANDARD.encode(&server_keypair.public)),
        })
        .build(),
    );
    server_ctx.trusted_key_manager().update_trusted_keys(
        "secret-net",
        std::collections::HashMap::from([(
            client_keypair.public.clone(),
            crate::peers::context::TrustedKeyMetadata {
                source: crate::peers::context::TrustedKeySource::OspfCredential,
                expiry_unix: None,
            },
        )]),
    );

    let mut server = PeerConn::new(
        2,
        server_ctx,
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let rogue_credential_client = tokio::spawn(async move {
        let (mut rx, mut tx) = client_tunnel.split();
        let mut hs = snow::Builder::new(params)
            .prologue(b"easytier-peerconn-noise")
            .unwrap()
            .local_private_key(&client_keypair.private)
            .unwrap()
            .build_initiator()
            .unwrap();
        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: "secret-net".to_owned(),
            a_session_generation: None,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: "aes-gcm".to_owned(),
            features: vec![],
        };
        let encoded = msg1_pb.encode_to_vec();
        let mut out = vec![0u8; encoded.len() + 256];
        let n = hs.write_message(&encoded, &mut out).unwrap();
        let mut pkt = ZCPacket::new_with_payload(&out[..n]);
        pkt.fill_peer_manager_hdr(1, 0, PacketType::NoiseHandshakeMsg1 as u8);
        tx.send(pkt).await.unwrap();

        let msg2 = rx.next().await.expect("msg2").expect("msg2 ok");
        let mut plain = vec![0u8; msg2.payload().len() + 64];
        let n = hs.read_message(msg2.payload(), &mut plain).unwrap();
        let msg2_pb = PeerConnNoiseMsg2Pb::decode(&plain[..n]).unwrap();

        // 受信凭证客户端伪造错误的 secret_proof_32，不得借此提权为 Admin。
        let msg3_pb = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2_pb.b_conn_id,
            secret_proof_32: Some(vec![0xaa; 32]),
            secret_digest: vec![0u8; 32],
        };
        let encoded = msg3_pb.encode_to_vec();
        let mut out = vec![0u8; encoded.len() + 256];
        let n = hs.write_message(&encoded, &mut out).unwrap();
        let mut pkt = ZCPacket::new_with_payload(&out[..n]);
        pkt.fill_peer_manager_hdr(1, 2, PacketType::NoiseHandshakeMsg3 as u8);
        tx.send(pkt).await.unwrap();
    });

    server
        .do_handshake_as_server_ext(|_, _| Ok(()))
        .await
        .unwrap();
    rogue_credential_client.await.unwrap();

    assert_eq!(
        server.get_peer_identity_type(),
        PeerIdentityType::Credential
    );
    assert_eq!(
        server.get_conn_info().secure_auth_level,
        SecureAuthLevel::PeerVerified as i32
    );
}
