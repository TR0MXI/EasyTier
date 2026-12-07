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
