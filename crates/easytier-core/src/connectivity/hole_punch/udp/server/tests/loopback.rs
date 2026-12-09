use std::{collections::HashSet, sync::Weak};

use tokio::{net::UdpSocket, sync::mpsc};

use super::*;
use crate::{
    connectivity::transport::ConnectedUdpSession,
    packet::hole_punch_packet_tid,
    socket::udp::{UdpSessionSocket, UdpSocketPurpose, new_sack_packet, new_syn_packet},
};

impl VirtualUdpSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, buf, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }
}

#[derive(Default)]
struct LoopbackRuntime {
    bound: StdMutex<Vec<Weak<UdpSocket>>>,
}

#[async_trait]
impl UdpHolePunchRuntime for LoopbackRuntime {
    type Socket = UdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<UdpSocket>> {
        assert_eq!(options.purpose, UdpSocketPurpose::HolePunchCandidate);
        assert_eq!(options.local_addr, None);
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        self.bound.lock().unwrap().push(Arc::downgrade(&socket));
        Ok(socket)
    }

    async fn resolve_udp_public_addr(
        &self,
        _: Arc<UdpSocket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        unreachable!("a punched candidate already has a mapping")
    }

    async fn create_listener(&self) -> anyhow::Result<UdpPunchListener<UdpSocket>> {
        unreachable!("a punched candidate is already bound")
    }

    async fn connect_with_socket(
        &self,
        _: Arc<UdpSocket>,
        _: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket> {
        unreachable!("the server accepts the peer's handshake")
    }
}

#[async_trait]
impl UdpHolePunchTransportSink for mpsc::UnboundedSender<ConnectedUdpSession> {
    async fn add_client_transport(
        &self,
        _: ConnectedUdpSession,
        _: url::Url,
    ) -> anyhow::Result<()> {
        unreachable!()
    }

    async fn add_server_transport(
        &self,
        session: ConnectedUdpSession,
        _: url::Url,
    ) -> anyhow::Result<()> {
        self.send(session)
            .map_err(|_| anyhow::anyhow!("test receiver closed"))
    }
}

#[tokio::test]
async fn both_easy_sym_hands_each_socket_and_queued_syn_to_its_listener() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let runtime = Arc::new(LoopbackRuntime::default());
        let (sink, mut accepted) = mpsc::unbounded_channel();
        let common = Arc::new(UdpHolePunchServerCommon::new(
            runtime.clone(),
            mock_stun(),
            Arc::new(sink),
        ));
        let server = UdpBothEasySymPunchServer::new(common.clone());
        let advertised = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tid = 9;
        let response = server
            .send_punch_packet_both_easy_sym(
                Ipv4Addr::LOCALHOST,
                SendPunchPacketBothEasySymRequest {
                    udp_socket_count: 2,
                    transaction_id: tid,
                    public_ip: Some(Ipv4Addr::LOCALHOST.into()),
                    dst_port_num: advertised.local_addr().unwrap().port().into(),
                    wait_time_ms: 8000,
                },
            )
            .await
            .unwrap();
        assert!(!response.is_busy);

        let bound = runtime.bound.lock().unwrap().clone();
        assert_eq!(bound.len(), 2);
        let mut candidates = HashSet::new();
        let mut buf = [0; 64];
        while candidates.len() < bound.len() {
            let (len, addr) = advertised.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                hole_punch_packet_tid(&buf[..len], HOLE_PUNCH_PACKET_BODY_LEN),
                Some(tid)
            );
            candidates.insert(addr);
        }
        // 先触发两路打洞命中，再随队发送 SYN，验证队列中的 SYN 能无损移交给各自监听器。
        let punch = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        for &addr in &candidates {
            peer.send_to(&punch, addr).await.unwrap();
        }
        let mut reprobed = HashSet::new();
        while reprobed != candidates {
            let (len, addr) = peer.recv_from(&mut buf).await.unwrap();
            assert!(candidates.contains(&addr));
            assert_eq!(
                hole_punch_packet_tid(&buf[..len], HOLE_PUNCH_PACKET_BODY_LEN),
                Some(tid)
            );
            reprobed.insert(addr);
        }
        for &addr in &candidates {
            let syn = new_syn_packet(addr.port().into(), 42).into_bytes();
            peer.send_to(&syn, addr).await.unwrap();
        }

        let mut sacked = HashSet::new();
        while sacked != candidates {
            let (len, addr) = peer.recv_from(&mut buf).await.unwrap();
            assert!(candidates.contains(&addr));
            if hole_punch_packet_tid(&buf[..len], HOLE_PUNCH_PACKET_BODY_LEN) == Some(tid) {
                continue;
            }
            assert_eq!(
                &buf[..len],
                &new_sack_packet(addr.port().into(), 42).into_bytes()[..]
            );
            sacked.insert(addr);
        }
        let mut active_sessions = Vec::new();
        while !candidates.is_empty() {
            let connected = accepted.recv().await.unwrap();
            let session = connected.session();
            let addr = session.local_addr().unwrap();
            assert!(candidates.remove(&addr));
            assert_eq!(session.peer_addr().unwrap(), peer.local_addr().unwrap());
            assert_eq!(session.send(b"handoff").await.unwrap(), 7);
            loop {
                let (len, from) = peer.recv_from(&mut buf).await.unwrap();
                if hole_punch_packet_tid(&buf[..len], HOLE_PUNCH_PACKET_BODY_LEN).is_some() {
                    continue;
                }
                assert_eq!(from, addr);
                peer.send_to(&buf[..len], from).await.unwrap();
                break;
            }
            let len = session.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"handoff");
            active_sessions.push(connected);
        }
        // 建连后应提前退出 8000ms 等待循环，将活跃监听器晋升至 common.listeners 并清空 pending。
        while !common.pending.lock().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        {
            let listeners = common.listeners.lock().await;
            assert_eq!(listeners.len(), 2);
            for candidate in &bound {
                let socket = candidate.upgrade().unwrap();
                let record = listeners
                    .iter()
                    .find(|record| Arc::ptr_eq(&record.socket, &socket))
                    .unwrap();
                assert_eq!(
                    record.mapped_addr,
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, socket.local_addr().unwrap().port()))
                );
                assert!(!record.has_port_mapping_lease);
            }
        }
        drop(active_sessions);
        assert_eq!(runtime.bound.lock().unwrap().len(), 2);
        server.stop().await;
        common.stop().await;
        while bound.iter().any(|socket| socket.strong_count() != 0) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both handshakes, bidirectional data and cancellation should complete");
}
