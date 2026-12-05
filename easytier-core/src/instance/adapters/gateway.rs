//! 将节点的数据包和路由能力适配为网关所需的接口。
#[cfg(feature = "proxy-packet")]
mod packet_proxy {
    use crate::{
        config::PeerId,
        gateway::proxy::peer::{DatagramPeer, PeerFilterRegistry, TcpProxyPeer},
        host::packet::HostPacketSender,
        packet::ZCPacket,
        peers::{
            NicPacketFilter, PeerPacketFilter,
            error::Error,
            peer_manager::{PeerPacketIo, PipelineRegistrationGuard},
        },
    };
    use std::sync::Arc;

    impl PeerFilterRegistry for PeerPacketIo {
        type Registration = PipelineRegistrationGuard;
        fn register_peer_filter(
            &self,
            filter: Arc<dyn PeerPacketFilter + Send + Sync>,
        ) -> Self::Registration {
            self.register_peer_filter(filter)
        }
    }

    impl DatagramPeer for PeerPacketIo {
        async fn send_msg_for_proxy(
            &self,
            packet: ZCPacket,
            destination: PeerId,
        ) -> Result<(), Error> {
            self.send_msg_for_proxy(packet, destination).await
        }
    }

    impl TcpProxyPeer for PeerPacketIo {
        fn register_nic_filter(
            &self,
            filter: Arc<dyn NicPacketFilter + Send + Sync>,
        ) -> Self::Registration {
            self.register_nic_filter(filter)
        }
        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id()
        }
        fn nic_sender(&self) -> &HostPacketSender {
            PeerPacketIo::nic_sender(self)
        }
        #[cfg(feature = "proxy-smoltcp-stack")]
        async fn send_stack_packet(
            &self,
            packet: ZCPacket,
            destination: std::net::IpAddr,
        ) -> Result<(), Error> {
            self.send_msg_by_ip(packet, destination, false).await
        }
    }
}

use crate::gateway::{
    dhcp::{DhcpRouteSnapshot, DhcpRouteSource},
    magic_dns::{MagicDnsRouteSnapshot, MagicDnsRouteSource, magic_dns_route_snapshot},
};
use crate::peers::peer_manager::PeerManagerCore;
use async_trait::async_trait;
use cidr::Ipv6Inet;
use quanta::Instant;

#[async_trait]
impl DhcpRouteSource for PeerManagerCore {
    async fn dhcp_route_snapshot(&self) -> DhcpRouteSnapshot {
        let routes = self.get_route().list_routes().await;
        DhcpRouteSnapshot {
            has_routes: !routes.is_empty(),
            used_ipv4: routes
                .iter()
                .filter_map(|route| route.ipv4_addr.map(Into::into))
                .collect(),
            used_ipv6: routes
                .iter()
                .filter_map(|route| route.ipv6_addr.map(Ipv6Inet::from))
                .collect(),
        }
    }
}

#[async_trait]
impl MagicDnsRouteSource for PeerManagerCore {
    async fn snapshot(&self) -> MagicDnsRouteSnapshot {
        let revision = self.get_route().get_peer_info_last_update_time().await;
        magic_dns_route_snapshot(
            revision,
            self.list_route_snapshots().await,
            self.dns_route_identity(),
        )
    }

    async fn revision(&self) -> Instant {
        self.get_route().get_peer_info_last_update_time().await
    }
}
