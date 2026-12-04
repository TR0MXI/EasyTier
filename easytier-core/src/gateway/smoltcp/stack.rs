use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;

use crate::packet::ZCPacket;

use crate::gateway::proxy::traits::TcpProxyStream;
use easytier_smoltcp::{BufferSize, Net, NetConfig, TcpListener, channel_device};

pub struct SmolTcpStack {
    ingress_tx: mpsc::Sender<ZCPacket>,
    local_port: u16,
    output_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    listener: Mutex<TcpListener>,
    _net: Net,
    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl SmolTcpStack {
    pub async fn new(local_ip: Ipv4Addr, local_port: u16) -> anyhow::Result<Arc<Self>> {
        let tasks = Arc::new(std::sync::Mutex::new(JoinSet::new()));
        let mut cap = smoltcp::phy::DeviceCapabilities::default();
        cap.max_transmission_unit = 1280;
        cap.medium = smoltcp::phy::Medium::Ip;
        let (dev, stack_sink, stack_stream) = channel_device::ChannelDevice::new(cap);

        let (ingress_tx, mut ingress_rx) = mpsc::channel::<ZCPacket>(1000);
        tasks.lock().unwrap().spawn(async move {
            while let Some(packet) = ingress_rx.recv().await {
                tracing::trace!(
                    target: "easytier_core::gateway::stack",
                    ?packet,
                    "receive from peer send to smoltcp packet"
                );
                if let Err(err) = stack_sink.send(Ok(packet.payload_bytes())).await {
                    tracing::error!(
                        target: "easytier_core::gateway::stack",
                        ?err,
                        "send to smoltcp stack failed"
                    );
                }
            }
            tracing::error!(
                target: "easytier_core::gateway::stack",
                "smoltcp stack sink exited"
            );
        });

        let interface_config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        let net = Net::with_timer(
            dev,
            NetConfig::new(
                interface_config,
                format!("{local_ip}/24").parse().unwrap(),
                vec![format!("{local_ip}").parse().unwrap()],
                Some(BufferSize {
                    tcp_rx_size: 1024 * 16,
                    tcp_tx_size: 1024 * 16,
                    ..Default::default()
                }),
            ),
            crate::foundation::time::sleep,
        );
        net.set_any_ip(true);
        let listener = net
            .tcp_bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local_port))
            .await
            .map_err(|error| anyhow::anyhow!("bind smoltcp listener failed: {error}"))?;

        Ok(Arc::new(Self {
            ingress_tx,
            local_port,
            output_rx: Mutex::new(Some(stack_stream)),
            listener: Mutex::new(listener),
            _net: net,
            tasks,
        }))
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub async fn send_ingress(&self, packet: ZCPacket) -> anyhow::Result<()> {
        self.ingress_tx
            .send(packet)
            .await
            .map_err(|err| anyhow::anyhow!("send to smoltcp ingress failed: {:?}", err))
    }

    pub async fn take_output_rx(&self) -> anyhow::Result<mpsc::Receiver<Vec<u8>>> {
        self.output_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow::anyhow!("smoltcp output receiver already taken"))
    }

    pub async fn accept(&self) -> anyhow::Result<(SocketAddr, Box<dyn TcpProxyStream>)> {
        let (stream, src) = self
            .listener
            .lock()
            .await
            .accept()
            .await
            .map_err(|error| anyhow::anyhow!("smoltcp listener accept failed: {error}"))?;
        tracing::info!(
            target: "easytier_core::gateway::stack",
            ?src,
            "smol tcp listener accepted"
        );
        Ok((src, Box::new(stream)))
    }
}

impl Drop for SmolTcpStack {
    fn drop(&mut self) {
        self.tasks.lock().unwrap().abort_all();
    }
}

pub fn output_dst_ip(data: &[u8]) -> anyhow::Result<IpAddr> {
    let ipv4 = smoltcp::wire::Ipv4Packet::new_checked(data)
        .map_err(|err| anyhow::anyhow!("smoltcp output is not an IPv4 packet: {:?}", err))?;
    Ok(IpAddr::V4(ipv4.dst_addr()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use smoltcp::wire::{Ipv4Address, TcpControl, TcpSeqNumber};

    use super::SmolTcpStack;
    use crate::packet::ZCPacket;
    use easytier_smoltcp::test_utils::{TcpPackets, recv_tcp};

    const LOCAL_ADDR: Ipv4Address = Ipv4Address::new(192, 88, 99, 254);
    const LOCAL_PORT: u16 = 8900;
    const PACKETS: TcpPackets = TcpPackets::new(LOCAL_ADDR, LOCAL_PORT);

    #[tokio::test]
    async fn accepts_concurrent_connections_with_one_logical_listener() {
        let stack = SmolTcpStack::new(LOCAL_ADDR, LOCAL_PORT).await.unwrap();
        let mut output = stack.take_output_rx().await.unwrap();
        let client_addr = Ipv4Address::new(192, 88, 99, 1);

        for (port, sequence) in [(40000, 1000), (40001, 2000)] {
            stack
                .send_ingress(ZCPacket::new_with_payload(&PACKETS.syn(
                    client_addr,
                    port,
                    sequence,
                )))
                .await
                .unwrap();
        }

        let mut syn_acks = Vec::new();
        for _ in 0..2 {
            let syn_ack = recv_tcp(&mut output).await;
            assert_eq!(syn_ack.control, TcpControl::Syn);
            syn_acks.push((syn_ack.dst_port, syn_ack.sequence));
        }
        for (port, sequence) in syn_acks {
            let client_sequence = if port == 40000 { 1001 } else { 2001 };
            stack
                .send_ingress(ZCPacket::new_with_payload(&PACKETS.ack(
                    client_addr,
                    port,
                    TcpSeqNumber(client_sequence),
                    sequence + 1,
                )))
                .await
                .unwrap();
        }

        let mut peers = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (peer, stream) = tokio::time::timeout(Duration::from_secs(1), stack.accept())
                .await
                .unwrap()
                .unwrap();
            peers.push(peer.port());
            streams.push(stream);
        }
        peers.sort_unstable();
        assert_eq!(peers, vec![40000, 40001]);
    }

    #[tokio::test]
    #[ignore = "release performance baseline"]
    async fn bench_smoltcp_echo() {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
        let stack = SmolTcpStack::new(LOCAL_ADDR, LOCAL_PORT).await.unwrap();
        let mut output = stack.take_output_rx().await.unwrap();
        let socket = stack
            ._net
            .udp_bind((LOCAL_ADDR, LOCAL_PORT).into())
            .await
            .unwrap();
        let client = Ipv4Address::new(192, 88, 99, 1);
        let mut bytes = [0x37; 1200];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(1200);
        ip.clear_flags();
        ip.set_frag_offset(0);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(client);
        ip.set_dst_addr(LOCAL_ADDR);
        ip.fill_checksum();
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(1180);
        udp.set_src_port(40000);
        udp.set_dst_port(LOCAL_PORT);
        udp.fill_checksum(&client.into(), &LOCAL_ADDR.into());
        let mut buffer = [0; 1172];
        for sample in 0..10 {
            let start = std::time::Instant::now();
            tokio::time::timeout(Duration::from_secs(10), async {
                for _ in 0..2000 {
                    stack
                        .send_ingress(ZCPacket::new_with_payload(&bytes))
                        .await
                        .unwrap();
                    let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    socket.send_to(&buffer[..size], peer).await.unwrap();
                    let reply = output.recv().await.unwrap();
                    let ip = Ipv4Packet::new_checked(&reply).unwrap();
                    assert_eq!(ip.dst_addr(), client);
                    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
                    assert_eq!(udp.dst_port(), 40000);
                    assert_eq!(udp.payload(), &bytes[28..]);
                }
            })
            .await
            .unwrap();
            if sample > 0 {
                println!("smoltcp_echo_ns {}", start.elapsed().as_nanos() / 2000);
            }
        }
    }
}
