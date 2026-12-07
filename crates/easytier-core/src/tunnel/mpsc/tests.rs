use super::*;

fn make_packet(kind: PacketType, payload: &[u8]) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(payload);
    packet.fill_peer_manager_hdr(1, 2, kind as u8);
    packet
}

fn rpc_fragment(payload: &[u8]) -> ZCPacket {
    make_packet(PacketType::RpcReq, payload)
}

fn data_packet(payload: &[u8]) -> ZCPacket {
    make_packet(PacketType::Data, payload)
}

#[tokio::test]
async fn sender_falls_back_to_waiting_when_channel_is_full() {
    let (tx, mut rx) = channel(1);
    let sender = MpscTunnelSender {
        sender: tx,
        control: None,
        heartbeat: None,
        base_slots: None,
        borrow_slots: None,
        network_slots: None,
        max_queue_delay_us: None,
    };
    sender
        .send(ZCPacket::new_with_payload(b"first"))
        .await
        .unwrap();

    let blocked_send = sender.send(ZCPacket::new_with_payload(b"second"));
    tokio::pin!(blocked_send);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut blocked_send)
            .await
            .is_err()
    );

    assert_eq!(rx.recv().await.unwrap().packet.payload(), b"first");
    tokio::time::timeout(Duration::from_secs(1), &mut blocked_send)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().packet.payload(), b"second");
}

#[tokio::test(start_paused = true)]
async fn expired_data_releases_shared_slots_and_preserves_control_and_heartbeat() {
    let network_slots = Arc::new(AtomicSlotPool::new(1));
    let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
    sender.set_network_slots(network_slots.clone());

    sender.try_send(data_packet(b"no RTT sample")).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(receiver.recv().await.unwrap().payload(), b"no RTT sample");

    sender.set_max_queue_delay_us(50_000);
    sender
        .try_send(ZCPacket::batch(vec![
            rpc_fragment(b"rpc"),
            rpc_fragment(b"tail"),
        ]))
        .unwrap();
    for _ in 0..ORDINARY_QUEUE_CAPACITY {
        sender.try_send(data_packet(b"expired")).unwrap();
    }
    sender
        .try_send(ZCPacket::batch(vec![
            data_packet(b"expired batch head"),
            data_packet(b"expired batch tail"),
        ]))
        .unwrap();
    assert_eq!(network_slots.available_permits(), 0);

    sender
        .try_send(make_packet(PacketType::Ping, b"ping"))
        .unwrap();
    // 超过硬过期上限（4 * 50ms = 200ms），心跳与控制面优先到达；随后轮询数据面自动清除陈旧包并释放共享槽位。
    tokio::time::advance(Duration::from_millis(250)).await;
    assert_eq!(receiver.recv().await.unwrap().payload(), b"ping");
    assert_eq!(receiver.recv().await.unwrap().payload(), b"rpc");
    assert_eq!(receiver.recv().await.unwrap().payload(), b"tail");
    assert!(receiver.try_recv().is_none());
    assert_eq!(network_slots.available_permits(), 1);

    sender.try_send(data_packet(b"fresh")).unwrap();
    assert_eq!(receiver.recv().await.unwrap().payload(), b"fresh");
    assert_eq!(network_slots.available_permits(), 1);
    assert!(receiver.try_recv().is_none());
}

#[test]
fn connections_compete_for_shared_slots_and_respect_per_conn_borrow_cap() {
    let network_slots = Arc::new(AtomicSlotPool::new(NETWORK_QUEUE_SLOTS));
    let (mut hog, _hog_rx) = MpscTunnelReceiver::channel(true);
    hog.set_network_slots(network_slots.clone());

    for _ in 0..(ORDINARY_QUEUE_CAPACITY + MAX_CONN_BORROW_SLOTS) {
        hog.try_send(data_packet(b"bulk")).unwrap();
    }
    assert!(matches!(
        hog.try_send(data_packet(b"overflow")),
        Err(TunnelError::BufferFull)
    ));
    assert_eq!(
        network_slots.available_permits(),
        NETWORK_QUEUE_SLOTS - MAX_CONN_BORROW_SLOTS
    );
    hog.try_send(rpc_fragment(b"control-must-pass")).unwrap();
    hog.try_send(make_packet(PacketType::Ping, b"hb")).unwrap();
    assert_eq!(hog.queue_pressure_permille(), 1000);
}

#[test]
fn control_queue_is_isolated_from_data_and_preserves_fifo() {
    let network_slots = Arc::new(AtomicSlotPool::new(1));
    let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
    sender.set_network_slots(network_slots.clone());

    for _ in 0..=ORDINARY_QUEUE_CAPACITY {
        sender.try_send(data_packet(b"data")).unwrap();
    }
    assert!(matches!(
        sender.try_send(data_packet(b"data-full")),
        Err(TunnelError::BufferFull)
    ));

    let batch = ZCPacket::batch(vec![rpc_fragment(b"first"), rpc_fragment(b"last")]);
    sender.try_send(batch).unwrap();
    sender.try_send(rpc_fragment(b"next")).unwrap();
    sender
        .try_send(make_packet(PacketType::Pong, b"pong"))
        .unwrap();

    assert_eq!(receiver.try_recv().unwrap().payload(), b"pong");
    assert_eq!(receiver.try_recv().unwrap().payload(), b"first");
    assert_eq!(receiver.try_recv().unwrap().payload(), b"last");
    assert_eq!(receiver.try_recv().unwrap().payload(), b"next");
    assert_eq!(receiver.try_recv().unwrap().payload(), b"data");
}

#[tokio::test(start_paused = true)]
async fn rpc_batch_leaves_room_for_heartbeats_on_slow_connection() {
    use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
    use futures::StreamExt;

    let (local, remote) = create_ring_socket_pair(1);
    let mut tunnel =
        MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
    let sender = tunnel.get_sink();
    let (mut received, _) = RingTunnel::new(remote, None).split();
    let packets = (0u32..207)
        .map(|index| make_packet(PacketType::RpcReq, &index.to_le_bytes()))
        .collect();
    sender.send(ZCPacket::batch(packets)).await.unwrap();
    tokio::task::yield_now().await;
    for kind in [PacketType::Ping, PacketType::Pong] {
        sender.send(make_packet(kind, b"heartbeat")).await.unwrap();
    }
    let mut indexes = Vec::new();
    let mut heartbeats = Vec::new();
    for _ in 0..209 {
        let packet = received.next().await.unwrap().unwrap();
        assert_eq!(packet.batch_len(), 1);
        let kind = packet.peer_manager_header().unwrap().packet_type;
        if kind == PacketType::RpcReq as u8 {
            indexes.push(u32::from_le_bytes(packet.payload().try_into().unwrap()));
        } else {
            heartbeats.push((kind, indexes.len()));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert_eq!(indexes, (0..207).collect::<Vec<_>>());
    assert_eq!(heartbeats.len(), 2);
    assert_eq!(heartbeats[0].0, PacketType::Ping as u8);
    assert_eq!(heartbeats[1].0, PacketType::Pong as u8);
    assert!(heartbeats.iter().all(|(_, before)| *before <= 9));
    tunnel.close();
    tokio::task::yield_now().await;
    assert!(matches!(
        sender.send(rpc_fragment(b"closed")).await,
        Err(TunnelError::Shutdown)
    ));
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_closes_all_queues_and_releases_pending_batch() {
    use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

    let (local, _remote) = create_ring_socket_pair(1);
    let tunnel = MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
    let sender = tunnel.get_sink();
    sender
        .send(ZCPacket::batch(
            (0..207).map(|_| rpc_fragment(b"fragment")).collect(),
        ))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    assert!(matches!(
        sender.try_send(make_packet(PacketType::Ping, b"ping")),
        Err(TunnelError::Shutdown)
    ));
    assert!(matches!(
        sender.try_send(rpc_fragment(b"ctrl")),
        Err(TunnelError::Shutdown)
    ));
    assert!(matches!(
        sender.try_send(data_packet(b"data")),
        Err(TunnelError::Shutdown)
    ));
    drop(tunnel);
}

#[test]
fn try_send_or_return_hands_back_packet_on_full_and_closed() {
    let (sender, receiver) = MpscTunnelReceiver::channel(true);
    for _ in 0..ORDINARY_QUEUE_CAPACITY {
        sender.try_send(data_packet(b"fill")).unwrap();
    }
    match sender.try_send_or_return(data_packet(b"retry-me")) {
        TrySendOutcome::BufferFull(returned) => assert_eq!(returned.payload(), b"retry-me"),
        _ => panic!("expected BufferFull"),
    }

    drop(receiver);
    match sender.try_send_or_return(data_packet(b"closed-retry")) {
        TrySendOutcome::Shutdown(returned) => assert_eq!(returned.payload(), b"closed-retry"),
        _ => panic!("expected Shutdown"),
    }
}

#[test]
fn queue_pressure_shares_network_slots_across_clones_and_reflects_exhaustion() {
    let (mut sender_a, _rx_a) = MpscTunnelReceiver::channel(true);
    let cloned_observer = sender_a.clone();
    let (mut sender_b, _rx_b) = MpscTunnelReceiver::channel(true);

    let shared = Arc::new(AtomicSlotPool::new(40));
    sender_a.set_network_slots(shared.clone());
    sender_b.set_network_slots(shared);

    // Clone created before `set_network_slots` must observe the attached shared pool.
    for _ in 0..20 {
        sender_a.try_send(data_packet(b"a")).unwrap();
    }
    let expected = (20 * 1000) / (ORDINARY_QUEUE_CAPACITY + 40);
    assert_eq!(cloned_observer.queue_pressure_permille(), expected as u16);

    // Exhaust the shared pool from sender_b and fill sender_a's base slots:
    // sender_a is now completely blocked and must report 1000 permille.
    for _ in 0..(ORDINARY_QUEUE_CAPACITY + 40) {
        sender_b.try_send(data_packet(b"b")).unwrap();
    }
    for _ in 20..ORDINARY_QUEUE_CAPACITY {
        sender_a.try_send(data_packet(b"a")).unwrap();
    }
    assert!(matches!(
        sender_a.try_send(data_packet(b"full")),
        Err(TunnelError::BufferFull)
    ));
    assert_eq!(sender_a.queue_pressure_permille(), 1000);
    assert_eq!(cloned_observer.queue_pressure_permille(), 1000);
}
