use super::*;
use tokio::sync::oneshot;

struct Submission {
    ids: Vec<u8>,
    stride: Option<usize>,
    len: usize,
    reply: oneshot::Sender<io::Result<usize>>,
}

struct BatchSocket {
    limit: usize,
    submissions: mpsc::UnboundedSender<Submission>,
}

#[async_trait]
impl VirtualUdpSocket for BatchSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 10000).into())
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    fn max_gso_segments(&self) -> usize {
        self.limit
    }

    async fn send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
        unreachable!("EasyTier data must use the session socket")
    }

    async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        unreachable!()
    }

    async fn send_session_datagram(
        &self,
        bytes: &[u8],
        addr: SocketAddr,
        stride: Option<usize>,
    ) -> io::Result<usize> {
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 20000)));
        let ids = bytes
            .chunks(stride.unwrap_or(bytes.len()))
            .map(|segment| {
                let packet = parse_udp_session_datagram(BytesMut::from(segment), false).unwrap();
                let header = packet.udp_tunnel_header().unwrap();
                assert_eq!(header.conn_id.get(), 42);
                assert_eq!(header.msg_type, UdpPacketType::Data as u8);
                let payload = packet.udp_payload();
                assert_eq!(header.len.get() as usize, payload.len());
                assert!(payload.iter().all(|&byte| byte == payload[0]));
                payload[0]
            })
            .collect();
        let (reply, result) = oneshot::channel();
        self.submissions
            .send(Submission {
                ids,
                stride,
                len: bytes.len(),
                reply,
            })
            .unwrap();
        result.await.unwrap()
    }
}

fn session(
    limit: usize,
) -> (
    UdpSession,
    watch::Sender<bool>,
    mpsc::UnboundedReceiver<Submission>,
) {
    let (submissions, receiver) = mpsc::unbounded_channel();
    let (session, shutdown) = create_test_easy_tier_mux_session(
        Arc::new(BatchSocket { limit, submissions }),
        UdpSessionKey::new(([127, 0, 0, 1], 20000).into(), 42),
        Arc::new(DashMap::new()),
    );
    (session, shutdown, receiver)
}

async fn next_submission(submissions: &mut mpsc::UnboundedReceiver<Submission>) -> Submission {
    tokio::time::timeout(Duration::from_secs(2), submissions.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn ready_prefix_respects_lengths_segment_and_byte_budgets() {
    for (limit, lengths, expected) in [
        (3, vec![8, 8, 4, 8, 9, 9, 9, 9], vec![3, 1, 3, 1]),
        (64, vec![8; 9], vec![4, 4, 1]),
        (64, vec![8192 - UDP_TUNNEL_HEADER_SIZE; 6], vec![4, 2]),
        (1, vec![8; 3], vec![1, 1, 1]),
    ] {
        let (session, _shutdown, mut submissions) = session(limit);
        let packets: Vec<_> = lengths
            .iter()
            .enumerate()
            .map(|(i, n)| vec![i as u8; *n])
            .collect();
        let mut sends = futures::future::join_all(packets.iter().map(|p| session.send(p)));
        assert!(futures::poll!(&mut sends).is_pending());
        let mut offset = 0;
        for count in expected {
            let submit = next_submission(&mut submissions).await;
            assert_eq!(
                submit.ids,
                (offset..offset + count)
                    .map(|n| n as u8)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                submit.stride,
                (count > 1).then_some(lengths[offset] + UDP_TUNNEL_HEADER_SIZE)
            );
            submit.reply.send(Ok(submit.len)).unwrap();
            offset += count;
        }
        assert_eq!(
            sends
                .await
                .into_iter()
                .collect::<io::Result<Vec<_>>>()
                .unwrap(),
            lengths
        );
    }
}

#[tokio::test]
async fn partial_submission_then_gso_rejection_retries_only_unsent_packets() {
    let (session, _shutdown, mut submissions) = session(8);
    let packets = [[1; 8], [2; 8], [3; 8], [4; 8]];
    let mut sends = futures::future::join_all(packets.iter().map(|p| session.send(p)));
    assert!(futures::poll!(&mut sends).is_pending());
    let batch = next_submission(&mut submissions).await;
    assert_eq!(batch.ids, [1, 2, 3, 4]);
    batch.reply.send(Ok(batch.stride.unwrap())).unwrap();
    let suffix = next_submission(&mut submissions).await;
    assert_eq!(suffix.ids, [2, 3, 4]);
    suffix
        .reply
        .send(Err(io::ErrorKind::Unsupported.into()))
        .unwrap();
    for id in 2..=4 {
        let single = next_submission(&mut submissions).await;
        assert_eq!(single.stride, None);
        assert_eq!(single.ids, [id]);
        single.reply.send(Ok(single.len)).unwrap();
    }
    assert_eq!(
        sends
            .await
            .into_iter()
            .collect::<io::Result<Vec<_>>>()
            .unwrap(),
        [8; 4]
    );
}

#[tokio::test]
async fn shutdown_during_backpressure_preserves_submitted_completions() {
    let (session, shutdown, mut submissions) = session(3);
    let packets = [[1; 8], [2; 8], [3; 8], [4; 8]];
    let mut sends = futures::future::join_all(packets.iter().map(|p| session.send(p)));
    assert!(futures::poll!(&mut sends).is_pending());
    let first = next_submission(&mut submissions).await;
    assert_eq!(first.ids, [1, 2, 3]);
    first.reply.send(Ok(first.stride.unwrap())).unwrap();
    let blocked = next_submission(&mut submissions).await;
    assert_eq!(blocked.ids, [2, 3]);
    shutdown.send(true).unwrap();
    let mut results = tokio::time::timeout(Duration::from_secs(2), sends)
        .await
        .unwrap()
        .into_iter();
    assert_eq!(results.next().unwrap().unwrap(), 8);
    assert!(results.all(|r| r.unwrap_err().kind() == io::ErrorKind::UnexpectedEof));
    assert!(blocked.reply.is_closed());
    assert!(submissions.try_recv().is_err());
}

#[tokio::test]
async fn ambiguous_byte_counts_and_fatal_errors_are_never_replayed() {
    for (reply, kind) in [
        (Ok(0), io::ErrorKind::InvalidData),
        (Ok(1), io::ErrorKind::InvalidData),
        (Ok(usize::MAX), io::ErrorKind::InvalidData),
        (
            Err(io::ErrorKind::PermissionDenied.into()),
            io::ErrorKind::PermissionDenied,
        ),
    ] {
        let (session, _shutdown, mut submissions) = session(2);
        let mut sends =
            futures::future::join_all([session.send(b"A"), session.send(b"B"), session.send(b"C")]);
        assert!(futures::poll!(&mut sends).is_pending());
        let first = next_submission(&mut submissions).await;
        assert_eq!(first.ids, [b'A', b'B']);
        first.reply.send(reply).unwrap();
        let errors: Vec<_> = sends
            .await
            .into_iter()
            .map(|r| r.unwrap_err().kind())
            .collect();
        assert_eq!(errors, [kind, kind, io::ErrorKind::UnexpectedEof]);
        assert!(submissions.try_recv().is_err());
    }
}

#[tokio::test]
async fn cancelling_one_waiter_does_not_cancel_or_replay_its_batch() {
    let (session, _shutdown, mut submissions) = session(8);
    let mut first = Box::pin(session.send(b"A"));
    let mut second = Box::pin(session.send(b"B"));
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    let batch = next_submission(&mut submissions).await;
    assert_eq!(batch.ids, [b'A', b'B']);
    drop(first);
    batch.reply.send(Ok(batch.len)).unwrap();
    assert_eq!(second.await.unwrap(), 1);
    let mut single = Box::pin(session.send(b"C"));
    assert!(futures::poll!(&mut single).is_pending());
    let next = next_submission(&mut submissions).await;
    assert_eq!(next.ids, [b'C']);
    assert_eq!(next.stride, None);
    next.reply.send(Ok(next.len)).unwrap();
    assert_eq!(single.await.unwrap(), 1);
}

struct BurstSocket {
    attempts: mpsc::UnboundedSender<Vec<u8>>,
    block_once: AtomicBool,
    writable: Semaphore,
}

#[async_trait]
impl VirtualUdpSocket for BurstSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 10000).into())
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    async fn send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
        unreachable!()
    }

    async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        unreachable!()
    }

    #[expect(
        clippy::manual_async_fn,
        reason = "async_trait would rewrite the trait's unboxed future signature"
    )]
    fn send_session_burst(
        &self,
        _: SocketAddr,
        burst: &mut UdpSessionSendBurst<'_>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            loop {
                let mut attempted = Vec::new();
                let result = burst.try_send_with(|bytes| {
                    let id = bytes[UDP_TUNNEL_HEADER_SIZE];
                    attempted.push(id);
                    match id {
                        b'B' if self.block_once.swap(false, Ordering::Relaxed) => {
                            Err(io::ErrorKind::WouldBlock.into())
                        }
                        b'X' => Err(io::ErrorKind::PermissionDenied.into()),
                        _ => Ok(()),
                    }
                });
                self.attempts.send(attempted).unwrap();
                if matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                    self.writable.acquire().await.unwrap().forget();
                } else {
                    return result;
                }
            }
        }
    }
}

#[tokio::test]
async fn writable_burst_preserves_completions_across_backpressure_failure_and_close() {
    tokio::time::timeout(Duration::from_secs(2), async {
        for shutdown_while_blocked in [false, true] {
            let (attempts, mut callbacks) = mpsc::unbounded_channel();
            let socket = Arc::new(BurstSocket {
                attempts,
                block_once: AtomicBool::new(true),
                writable: Semaphore::new(0),
            });
            let (session, shutdown) = create_test_easy_tier_mux_session(
                socket.clone(),
                UdpSessionKey::new(([127, 0, 0, 1], 20000).into(), 42),
                Arc::new(DashMap::new()),
            );
            let mut first = Box::pin(session.send(b"A"));
            assert!(futures::poll!(&mut first).is_pending());
            let mut rest = futures::future::join_all(
                [b"BB".as_slice(), b"CCCC", b"D", b"EEE", b"X", b"F"]
                    .into_iter()
                    .map(|p| session.send(p)),
            );
            assert!(futures::poll!(&mut rest).is_pending());

            assert_eq!(callbacks.recv().await.unwrap(), b"AB");
            assert_eq!(
                futures::poll!(first).map(|r| r.unwrap()),
                std::task::Poll::Ready(1)
            );
            if shutdown_while_blocked {
                shutdown.send(true).unwrap();
                assert!(
                    rest.await
                        .into_iter()
                        .all(|r| r.unwrap_err().kind() == io::ErrorKind::UnexpectedEof)
                );
            } else {
                socket.writable.add_permits(1);
                assert_eq!(callbacks.recv().await.unwrap(), b"BCD");
                assert_eq!(callbacks.recv().await.unwrap(), b"EX");
                let results = rest
                    .await
                    .into_iter()
                    .map(|r| r.map_err(|e| e.kind()))
                    .collect::<Vec<_>>();
                assert_eq!(
                    results,
                    [
                        Ok(2),
                        Ok(4),
                        Ok(1),
                        Ok(3),
                        Err(io::ErrorKind::PermissionDenied),
                        Err(io::ErrorKind::UnexpectedEof)
                    ]
                );
            }
            assert!(callbacks.try_recv().is_err());
        }
    })
    .await
    .unwrap();
}
