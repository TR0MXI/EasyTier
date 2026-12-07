//! 管理各代 smoltcp 协议栈以及与节点数据包的桥接。

use std::{
    net::IpAddr,
    sync::{Arc, Weak},
};

use smoltcp::wire::Ipv4Packet;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use crate::{
    foundation::task::reap_joinset_background,
    gateway::smoltcp::{BufferSize, Net, NetConfig, channel_device},
    packet::{PAYLOAD_OFFSET_FOR_NIC_PACKET, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
    peers::peer_manager::PeerPacketIo,
};

use super::{DataPlaneErrorKind, DataPlaneIoGuard};

pub(super) struct SmoltcpPlane {
    pub(super) ipv4_addr: cidr::Ipv4Inet,
    pub(super) net: Arc<Net>,
    generation: DataPlaneIoGuard,
    _forward_tasks: Arc<parking_lot::Mutex<JoinSet<()>>>,
}

impl SmoltcpPlane {
    pub(super) fn new(
        ipv4_addr: cidr::Ipv4Inet,
        packets: Weak<PeerPacketIo>,
        packet_recv: Arc<Mutex<mpsc::Receiver<ZCPacket>>>,
    ) -> Self {
        let mut forward_tasks = JoinSet::new();
        let mut capabilities = smoltcp::phy::DeviceCapabilities::default();
        // 分片偏移以 8 字节为单位，跟随有效覆盖网 MTU。
        let overlay_mtu = packets
            .upgrade()
            .map(|io| io.effective_overlay_mtu())
            .unwrap_or(1284);
        capabilities.max_transmission_unit = crate::packet::mss::aligned_ipv4_mtu(overlay_mtu);
        capabilities.medium = smoltcp::phy::Medium::Ip;
        let (device, stack_sink, mut stack_stream) = channel_device::ChannelDevice::with_tx_padding(
            capabilities,
            PAYLOAD_OFFSET_FOR_NIC_PACKET,
            TAIL_RESERVED_SIZE,
        );

        forward_tasks.spawn(async move {
            let mut packet_recv = packet_recv.lock().await;
            while let Some(packet) = packet_recv.recv().await {
                tracing::trace!(?packet, "deliver peer packet to smoltcp");
                if let Err(error) = stack_sink.send(Ok(packet.payload_bytes())).await {
                    tracing::error!(?error, "deliver peer packet to smoltcp failed");
                }
            }
            tracing::debug!("peer-to-smoltcp bridge stopped");
        });

        forward_tasks.spawn(async move {
            while let Some(data) = stack_stream.recv().await {
                let packet = ZCPacket::new_from_buf(data, ZCPacketType::NIC);
                let Ok(ipv4) = Ipv4Packet::new_checked(packet.payload()) else {
                    tracing::error!(?packet, "smoltcp emitted a non-IPv4 packet");
                    continue;
                };
                let destination = ipv4.dst_addr();
                let Some(packets) = packets.upgrade() else {
                    tracing::debug!("smoltcp-to-peer bridge lost PeerManager");
                    return;
                };
                if let Err(error) = packets
                    .send_msg_by_ip(packet, IpAddr::V4(destination), false)
                    .await
                {
                    tracing::error!(?error, "deliver smoltcp packet to peer failed");
                }
            }
            tracing::debug!("smoltcp-to-peer bridge stopped");
        });

        // 末个使用方关闭后会重建网络栈；固定种子将重复分配先前的 IP 标识，可能命中对端缓存的旧路由。
        let interface_config = Self::interface_config(rand::random());
        let net = Net::with_timer(
            device,
            NetConfig::new(
                interface_config,
                format!("{}/{}", ipv4_addr.address(), ipv4_addr.network_length())
                    .parse()
                    .expect("validated IPv4 prefix"),
                vec![
                    ipv4_addr
                        .address()
                        .to_string()
                        .parse()
                        .expect("validated IPv4 address"),
                ],
                Some(BufferSize {
                    tcp_rx_size: 1024 * 512,
                    tcp_tx_size: 1024 * 512,
                    udp_rx_size: 1024 * 128,
                    udp_tx_size: 1024 * 128,
                    udp_rx_meta_size: 128,
                    udp_tx_meta_size: 128,
                    ..Default::default()
                }),
            ),
            crate::foundation::time::sleep,
        );

        let forward_tasks = Arc::new(parking_lot::Mutex::new(forward_tasks));
        forward_tasks.lock().spawn(reap_joinset_background(
            Arc::downgrade(&forward_tasks),
            "SmoltcpPlane",
        ));

        Self {
            ipv4_addr,
            net: Arc::new(net),
            generation: DataPlaneIoGuard::new(),
            _forward_tasks: forward_tasks,
        }
    }

    pub(super) fn interface_config(random_seed: u64) -> smoltcp::iface::Config {
        let mut config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = random_seed;
        config
    }

    pub(super) fn lease(&self) -> DataPlaneIoGuard {
        self.generation.clone()
    }

    pub(super) fn close(&self, kind: DataPlaneErrorKind) {
        self.generation.close(kind);
    }
}

impl Drop for SmoltcpPlane {
    fn drop(&mut self) {
        self.close(DataPlaneErrorKind::HandleClosed);
    }
}
