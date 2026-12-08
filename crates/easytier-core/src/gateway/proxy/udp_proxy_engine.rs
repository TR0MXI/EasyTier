use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};

use atomic_shim::AtomicU64;
use bytes::{Buf, Bytes};
use dashmap::mapref::entry::Entry;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

use crate::{
    config::PeerId,
    foundation::RapidDashMap,
    foundation::time::Instant,
    packet::{PacketType, ZCPacket},
};

use super::{
    cidr_table::ProxyCidrTable,
    ip_reassembler::{ComposeIpv4PacketArgs, IpReassembler, compose_ipv4_packet},
    map_capacity::MapCapacity,
    traits::UdpProxyRuntime,
};

#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
pub struct UdpNatKey {
    pub src_socket: SocketAddr,
    pub dst_socket: SocketAddr,
}

impl UdpNatKey {
    pub fn new(src_socket: SocketAddr, dst_socket: SocketAddr) -> Self {
        Self {
            src_socket,
            dst_socket,
        }
    }
}

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct UdpNatEntryId(uuid::Uuid);

impl UdpNatEntryId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }
}

impl Default for UdpNatEntryId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct UdpNatEntry {
    id: UdpNatEntryId,
    src_peer_id: PeerId,
    my_peer_id: PeerId,
    src_socket: SocketAddr,
    real_dst_ip: Ipv4Addr,
    mapped_dst_ip: Ipv4Addr,
    virtual_ipv4: Ipv4Addr,
    last_active_ms: AtomicU64,
    stopped: AtomicBool,
    denied: bool,
}

impl UdpNatEntry {
    #[allow(clippy::too_many_arguments)]
    fn new(
        src_peer_id: PeerId,
        my_peer_id: PeerId,
        src_socket: SocketAddr,
        real_dst_ip: Ipv4Addr,
        mapped_dst_ip: Ipv4Addr,
        virtual_ipv4: Ipv4Addr,
        now_ms: u64,
        denied: bool,
    ) -> Self {
        Self {
            id: UdpNatEntryId::new(),
            src_peer_id,
            my_peer_id,
            src_socket,
            real_dst_ip,
            mapped_dst_ip,
            virtual_ipv4,
            last_active_ms: AtomicU64::new(now_ms),
            stopped: AtomicBool::new(false),
            denied,
        }
    }

    pub fn id(&self) -> UdpNatEntryId {
        self.id
    }

    pub fn is_denied(&self) -> bool {
        self.denied
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    #[inline]
    fn mark_active(&self, now_ms: u64) {
        if self.last_active_ms.load(Ordering::Relaxed) != now_ms {
            self.last_active_ms.store(now_ms, Ordering::Relaxed);
        }
    }

    #[inline]
    fn is_active(&self, now_ms: u64, ttl_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_active_ms.load(Ordering::Relaxed)) < ttl_ms
            && !self.is_stopped()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UdpProxyPeerContext {
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub enable_exit_node: bool,
    pub no_tun: bool,
}

#[derive(Debug)]
pub enum UdpProxyAction {
    ForwardToSocket {
        entry_id: UdpNatEntryId,
        dst: SocketAddr,
        payload: Bytes,
    },
    Drop,
    Pass(ZCPacket),
}

#[derive(Debug)]
pub struct UdpProxyEngine {
    cidr_table: Arc<ProxyCidrTable>,
    nat_table: RapidDashMap<UdpNatKey, Arc<UdpNatEntry>>,
    nat_ids: RapidDashMap<UdpNatEntryId, UdpNatKey>,
    nat_capacity: MapCapacity,
    nat_ids_capacity: MapCapacity,
    ip_reassembler: IpReassembler,
    origin: Instant,
    entry_ttl: Duration,
    next_ip_id: AtomicU16,
}

impl UdpProxyEngine {
    pub fn new(cidr_table: Arc<ProxyCidrTable>, fragment_timeout: Duration) -> Self {
        Self {
            cidr_table,
            nat_table: RapidDashMap::default(),
            nat_ids: RapidDashMap::default(),
            nat_capacity: MapCapacity::default(),
            nat_ids_capacity: MapCapacity::default(),
            ip_reassembler: IpReassembler::new(fragment_timeout),
            origin: Instant::now(),
            entry_ttl: Duration::from_secs(180),
            next_ip_id: AtomicU16::new(1),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }

    pub fn entry_ids(&self) -> Vec<UdpNatEntryId> {
        self.nat_ids.iter().map(|entry| *entry.key()).collect()
    }

    pub fn remove_expired_entries(&self) -> Vec<UdpNatEntryId> {
        let mut removed = Vec::new();
        let now_ms = self.now_ms();
        let ttl_ms = self.entry_ttl.as_millis() as u64;
        self.nat_table.retain(|_, entry| {
            if entry.is_active(now_ms, ttl_ms) {
                true
            } else {
                tracing::info!(?entry, "udp nat table entry removed");
                entry.stop();
                self.nat_ids.remove(&entry.id());
                removed.push(entry.id());
                false
            }
        });
        removed
    }

    pub(super) fn maintain_capacity(&self) {
        self.nat_capacity.shrink_if_sparse(&self.nat_table);
        self.nat_ids_capacity.shrink_if_sparse(&self.nat_ids);
    }

    #[cold]
    #[allow(clippy::too_many_arguments)]
    fn create_nat_entry(
        &self,
        nat_key: UdpNatKey,
        from_peer_id: PeerId,
        to_peer_id: PeerId,
        real_dst_ip: Ipv4Addr,
        origin_dst_ip: Ipv4Addr,
        virtual_ipv4: Ipv4Addr,
        deny_dst: SocketAddr,
        runtime: &impl UdpProxyRuntime,
    ) -> Option<Arc<UdpNatEntry>> {
        const MAX_UDP_NAT_ENTRIES: usize = 4096;
        match self.nat_table.entry(nat_key) {
            Entry::Occupied(entry) => Some(entry.get().clone()),
            Entry::Vacant(entry) => {
                if self.nat_ids.len() >= MAX_UDP_NAT_ENTRIES {
                    tracing::warn!(
                        limit = MAX_UDP_NAT_ENTRIES,
                        "dropping UDP proxy packet because NAT table is full"
                    );
                    return None;
                }
                let denied = runtime.should_deny_udp_proxy(deny_dst);
                let nat_entry = Arc::new(UdpNatEntry::new(
                    from_peer_id,
                    to_peer_id,
                    nat_key.src_socket,
                    real_dst_ip,
                    origin_dst_ip,
                    virtual_ipv4,
                    self.now_ms(),
                    denied,
                ));
                self.nat_ids.insert(nat_entry.id(), nat_key);
                tracing::debug!(?nat_key, %real_dst_ip, "udp nat table entry created");
                Some(entry.insert(nat_entry).clone())
            }
        }
    }

    pub fn remove_entry(&self, entry_id: UdpNatEntryId) {
        if let Some((_, key)) = self.nat_ids.remove(&entry_id)
            && let Some((_, entry)) = self
                .nat_table
                .remove_if(&key, |_, entry| entry.id() == entry_id)
        {
            entry.stop();
        }
    }

    pub fn remove_expired_fragments(&self) {
        self.ip_reassembler.remove_expired_packets();
    }

    pub fn handle_peer_packet(
        &self,
        packet: ZCPacket,
        ctx: UdpProxyPeerContext,
        runtime: &impl UdpProxyRuntime,
    ) -> UdpProxyAction {
        if self.cidr_table.is_empty() && !ctx.enable_exit_node && !ctx.no_tun {
            return UdpProxyAction::Pass(packet);
        }

        let Some(virtual_ipv4) = ctx.virtual_ipv4 else {
            return UdpProxyAction::Pass(packet);
        };
        let Some(hdr) = packet.peer_manager_header() else {
            return UdpProxyAction::Pass(packet);
        };
        let is_exit_node = hdr.is_exit_node();
        if hdr.packet_type != PacketType::Data as u8 || hdr.is_no_proxy() {
            return UdpProxyAction::Pass(packet);
        };

        let Ok(ipv4) = Ipv4Packet::new_checked(packet.payload()) else {
            return UdpProxyAction::Pass(packet);
        };
        if ipv4.version() != 4 || ipv4.next_header() != IpProtocol::Udp {
            return UdpProxyAction::Pass(packet);
        }

        let origin_dst_ip = ipv4.dst_addr();
        let mut real_dst_ip = origin_dst_ip;
        let no_tun_local_virtual_ip =
            ctx.no_tun && Some(origin_dst_ip) == ctx.virtual_ipv4.as_ref().copied();
        let allow_exit_node = ctx.enable_exit_node && is_exit_node;
        if let Some(mapped_real_ip) = self.cidr_table.lookup_v4(origin_dst_ip) {
            real_dst_ip = mapped_real_ip;
        } else if !allow_exit_node && !no_tun_local_virtual_ip {
            return UdpProxyAction::Pass(packet);
        }

        let reassembled = if IpReassembler::is_packet_fragmented(&ipv4) {
            let Some(buf) = self.ip_reassembler.add_fragment(&ipv4) else {
                return UdpProxyAction::Drop;
            };
            Some(buf)
        } else {
            None
        };
        let udp_bytes = reassembled.as_deref().unwrap_or_else(|| ipv4.payload());
        let Ok(udp_packet) = UdpPacket::new_checked(udp_bytes) else {
            return UdpProxyAction::Pass(packet);
        };

        let dst_socket = if runtime.is_ip_local_virtual_ip(&IpAddr::V4(real_dst_ip)) {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), udp_packet.dst_port())
        } else {
            SocketAddr::new(real_dst_ip.into(), udp_packet.dst_port())
        };

        tracing::trace!(
            ?packet,
            ?ipv4,
            ?udp_packet,
            "udp nat packet request received"
        );

        let nat_key = UdpNatKey::new(
            SocketAddr::new(ipv4.src_addr().into(), udp_packet.src_port()),
            SocketAddr::new(origin_dst_ip.into(), udp_packet.dst_port()),
        );
        let deny_dst = SocketAddr::new(real_dst_ip.into(), udp_packet.dst_port());
        let (entry_id, is_denied) = if let Some(entry) = self.nat_table.get(&nat_key) {
            let entry = entry.value();
            if !entry.is_denied() {
                entry.mark_active(self.now_ms());
            }
            (entry.id(), entry.is_denied())
        } else {
            let Some(entry) = self.create_nat_entry(
                nat_key,
                hdr.from_peer_id.get(),
                hdr.to_peer_id.get(),
                real_dst_ip,
                origin_dst_ip,
                virtual_ipv4,
                deny_dst,
                runtime,
            ) else {
                return UdpProxyAction::Drop;
            };
            (entry.id(), entry.is_denied())
        };

        if is_denied {
            tracing::debug!(
                dst_port = udp_packet.dst_port(),
                "dst socket is in running listeners, ignore it"
            );
            return UdpProxyAction::Drop;
        }

        // UDP 长度可以小于 IP 载荷。将原缓冲区交给套接字，并去掉 IP 选项和尾部填充。
        let len = udp_packet.payload().len();
        let payload = match reassembled {
            Some(buf) => Bytes::from(buf)
                .slice(smoltcp::wire::UDP_HEADER_LEN..smoltcp::wire::UDP_HEADER_LEN + len),
            None => {
                let offset = usize::from(ipv4.header_len()) + smoltcp::wire::UDP_HEADER_LEN;
                let mut bytes = packet.payload_bytes();
                bytes.advance(offset);
                bytes.truncate(len);
                bytes.freeze()
            }
        };
        UdpProxyAction::ForwardToSocket {
            entry_id,
            dst: dst_socket,
            payload,
        }
    }

    pub fn handle_socket_response(
        &self,
        entry_id: UdpNatEntryId,
        src_socket: SocketAddr,
        payload: &[u8],
        ipv4_mtu: usize,
    ) -> anyhow::Result<Vec<ZCPacket>> {
        let Some(key) = self.nat_ids.get(&entry_id).map(|entry| *entry.value()) else {
            return Ok(Vec::new());
        };
        let Some(entry) = self
            .nat_table
            .get(&key)
            .filter(|entry| entry.id() == entry_id)
            .map(|entry| entry.clone())
        else {
            return Ok(Vec::new());
        };
        entry.mark_active(self.now_ms());

        let SocketAddr::V4(mut src_v4) = src_socket else {
            return Ok(Vec::new());
        };
        let SocketAddr::V4(nat_src_v4) = entry.src_socket else {
            return Ok(Vec::new());
        };

        let has_mapped_dst = entry.real_dst_ip != entry.mapped_dst_ip;
        let mut reply_src_ip = *src_v4.ip();
        if has_mapped_dst && reply_src_ip == entry.real_dst_ip {
            reply_src_ip = entry.mapped_dst_ip;
        } else if reply_src_ip.is_loopback() {
            reply_src_ip = entry.virtual_ipv4;
        }
        if has_mapped_dst && reply_src_ip == entry.real_dst_ip {
            reply_src_ip = entry.mapped_dst_ip;
        }
        src_v4.set_ip(reply_src_ip);

        let payload_mtu = ipv4_mtu
            .saturating_sub(smoltcp::wire::IPV4_HEADER_LEN)
            .max(8);
        let payload_mtu = payload_mtu - (payload_mtu % 8);
        let ip_id = self.next_ip_id.fetch_add(1, Ordering::Relaxed);
        compose_udp_ipv4_response(&entry, &src_v4, &nat_src_v4, payload, payload_mtu, ip_id)
    }
}

fn compose_udp_ipv4_response(
    entry: &UdpNatEntry,
    src_v4: &SocketAddrV4,
    nat_src_v4: &SocketAddrV4,
    payload: &[u8],
    payload_mtu: usize,
    ip_id: u16,
) -> anyhow::Result<Vec<ZCPacket>> {
    assert_eq!(0, payload_mtu % 8);

    let udp_len = smoltcp::wire::UDP_HEADER_LEN + payload.len();
    let packet_len = smoltcp::wire::IPV4_HEADER_LEN + udp_len;
    if udp_len <= payload_mtu {
        let mut buf = bytes::BytesMut::with_capacity(
            crate::packet::PAYLOAD_OFFSET_FOR_NIC_PACKET
                + packet_len
                + crate::packet::TAIL_RESERVED_SIZE,
        );
        buf.resize(
            crate::packet::PAYLOAD_OFFSET_FOR_NIC_PACKET
                + smoltcp::wire::IPV4_HEADER_LEN
                + smoltcp::wire::UDP_HEADER_LEN,
            0,
        );
        buf.extend_from_slice(payload);
        let ip_slice = &mut buf[crate::packet::PAYLOAD_OFFSET_FOR_NIC_PACKET..];
        {
            let mut udp_packet =
                UdpPacket::new_unchecked(&mut ip_slice[smoltcp::wire::IPV4_HEADER_LEN..]);
            udp_packet.set_src_port(src_v4.port());
            udp_packet.set_dst_port(nat_src_v4.port());
            udp_packet.set_len(udp_len as u16);
            udp_packet.fill_checksum(
                &IpAddress::Ipv4(*src_v4.ip()),
                &IpAddress::Ipv4(*nat_src_v4.ip()),
            );
        }
        {
            let mut ipv4_packet = Ipv4Packet::new_unchecked(ip_slice);
            ipv4_packet.set_version(4);
            ipv4_packet.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8);
            ipv4_packet.set_total_len(packet_len as u16);
            ipv4_packet.set_ident(ip_id);
            ipv4_packet.clear_flags();
            ipv4_packet.set_dont_frag(true);
            ipv4_packet.set_frag_offset(0);
            ipv4_packet.set_dscp(0);
            ipv4_packet.set_ecn(0);
            ipv4_packet.set_hop_limit(32);
            ipv4_packet.set_src_addr(*src_v4.ip());
            ipv4_packet.set_dst_addr(*nat_src_v4.ip());
            ipv4_packet.set_next_header(IpProtocol::Udp);
            ipv4_packet.fill_checksum();
        }
        let mut packet = ZCPacket::new_from_buf(buf, crate::packet::ZCPacketType::NIC);
        packet.fill_peer_manager_hdr(entry.my_peer_id, entry.src_peer_id, PacketType::Data as u8);
        packet
            .mut_peer_manager_header()
            .expect("peer manager header")
            .set_no_proxy(true);
        return Ok(vec![packet]);
    }

    let mut buf = vec![0; packet_len];
    let udp_start = smoltcp::wire::IPV4_HEADER_LEN;
    {
        let mut udp_packet = UdpPacket::new_unchecked(&mut buf[udp_start..udp_start + udp_len]);
        udp_packet.set_src_port(src_v4.port());
        udp_packet.set_dst_port(nat_src_v4.port());
        udp_packet.set_len(udp_len as u16);
        udp_packet.payload_mut().copy_from_slice(payload);
        udp_packet.fill_checksum(
            &IpAddress::Ipv4(*src_v4.ip()),
            &IpAddress::Ipv4(*nat_src_v4.ip()),
        );
    }

    let mut packets = Vec::new();
    compose_ipv4_packet(
        ComposeIpv4PacketArgs {
            buf: &mut buf,
            src_v4: src_v4.ip(),
            dst_v4: nat_src_v4.ip(),
            next_protocol: IpProtocol::Udp,
            payload_len: udp_len,
            payload_mtu,
            ip_id,
        },
        |buf| {
            let mut packet = ZCPacket::new_with_payload(buf);
            packet.fill_peer_manager_hdr(
                entry.my_peer_id,
                entry.src_peer_id,
                PacketType::Data as u8,
            );
            packet
                .mut_peer_manager_header()
                .expect("peer manager header")
                .set_no_proxy(true);
            packets.push(packet);
            Ok(())
        },
    )?;

    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::proxy::{
        cidr_table::{ProxyCidrRule, ProxyCidrSnapshot},
        traits::{ProxyRuntimeError, ProxyRuntimeInfo, ProxyRuntimeSnapshot, UdpProxyResponseSink},
    };

    #[derive(Default)]
    struct TestRuntime {
        sent: std::sync::Mutex<Option<UdpNatEntryId>>,
    }

    impl ProxyRuntimeInfo for TestRuntime {
        fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
            ProxyRuntimeSnapshot {
                virtual_ipv4: Some(Ipv4Addr::LOCALHOST),
                ..Default::default()
            }
        }

        fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
            matches!(ip, IpAddr::V4(ip) if *ip == Ipv4Addr::new(10, 144, 144, 204))
        }
    }

    #[async_trait::async_trait]
    impl UdpProxyRuntime for TestRuntime {
        fn should_deny_udp_proxy(&self, _dst_socket: SocketAddr) -> bool {
            false
        }

        fn udp_response_ipv4_mtu(&self) -> usize {
            1280
        }

        async fn send_udp_to_socket(
            &self,
            entry_id: UdpNatEntryId,
            _dst: SocketAddr,
            _payload: bytes::Bytes,
            _response_sink: std::sync::Weak<dyn UdpProxyResponseSink>,
        ) -> Result<(), ProxyRuntimeError> {
            *self.sent.lock().unwrap() = Some(entry_id);
            Ok(())
        }

        fn close_udp_socket(&self, _entry_id: UdpNatEntryId) {}

        fn maintain_socket_capacity(&self) {}
    }

    #[tokio::test]
    async fn udp_service_registers_and_returns_packets_without_a_node() {
        use crate::gateway::proxy::{
            peer::{DatagramPeer, PeerFilterRegistry},
            udp_proxy_service::UdpProxyService,
        };
        use crate::peers::{PeerPacketFilter, error::Error};
        use std::sync::Mutex;
        use tokio::sync::mpsc;
        type Filter = Arc<dyn PeerPacketFilter + Send + Sync>;

        struct Registration(Arc<Mutex<Option<Filter>>>);
        impl Drop for Registration {
            fn drop(&mut self) {
                self.0.lock().unwrap().take();
            }
        }

        struct Network {
            filter: Arc<Mutex<Option<Filter>>>,
            packets: mpsc::UnboundedSender<(PeerId, ZCPacket)>,
        }
        impl PeerFilterRegistry for Network {
            type Registration = Registration;
            fn register_peer_filter(&self, filter: Filter) -> Registration {
                assert!(self.filter.lock().unwrap().replace(filter).is_none());
                Registration(self.filter.clone())
            }
        }
        impl DatagramPeer for Network {
            async fn send_msg_for_proxy(
                &self,
                packet: ZCPacket,
                peer: PeerId,
            ) -> Result<(), Error> {
                self.packets.send((peer, packet)).unwrap();
                Ok(())
            }
        }

        let (packets, mut received) = mpsc::unbounded_channel();
        let network = Arc::new(Network {
            packets,
            filter: Default::default(),
        });
        let runtime = Arc::new(TestRuntime::default());
        let service = UdpProxyService::new(
            network.clone(),
            runtime.clone(),
            Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
                rules: vec![ProxyCidrRule {
                    cidr: "192.0.2.0/24".parse().unwrap(),
                    mapped_cidr: None,
                }],
            })),
            Duration::from_secs(10),
        );
        service.start();
        service.start();
        let filter = network.filter.lock().unwrap().clone().unwrap();
        let packet = ZCPacket::new_with_payload(b"pass");
        let original = packet.payload().as_ptr();
        let crate::peers::PeerPacketFilterResult::Pass(packet) =
            filter.try_process_packet_from_peer(packet).await
        else {
            panic!("expected passthrough");
        };
        assert_eq!(original, packet.payload().as_ptr());
        // Prime a NAT mapping and send an actual response through the service's reply task.
        let mut request = [0_u8; 29];
        let mut ip = Ipv4Packet::new_unchecked(&mut request);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(29);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(Ipv4Addr::new(10, 0, 0, 2));
        ip.set_dst_addr(Ipv4Addr::new(192, 0, 2, 1));
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(9);
        udp.set_src_port(8000);
        udp.set_dst_port(9000);
        let mut request = ZCPacket::new_with_payload(&request);
        request.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        assert!(matches!(
            filter.try_process_packet_from_peer(request).await,
            crate::peers::PeerPacketFilterResult::Consumed
        ));
        let entry = runtime.sent.lock().unwrap().take().unwrap();
        service
            .handle_socket_response(
                entry,
                "192.0.2.1:9000".parse().unwrap(),
                Bytes::from_static(b"reply"),
            )
            .await;
        let (peer, response) = tokio::time::timeout(Duration::from_secs(1), received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, 1);
        assert_eq!(&response.payload()[28..], b"reply");
        service.stop();
        service.stop();
        assert!(network.filter.lock().unwrap().is_none());
    }

    #[test]
    fn socket_response_uses_mapped_source_for_mapped_destination() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "10.144.144.204/32".parse().unwrap(),
                mapped_cidr: Some("10.10.10.3/32".parse().unwrap()),
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));

        let mut request =
            vec![0; smoltcp::wire::IPV4_HEADER_LEN + 4 + smoltcp::wire::UDP_HEADER_LEN + 7 + 5];
        {
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut request);
            ipv4.set_version(4);
            ipv4.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8 + 4);
            ipv4.set_total_len(
                (smoltcp::wire::IPV4_HEADER_LEN + 4 + smoltcp::wire::UDP_HEADER_LEN + 7 + 5) as u16,
            );
            ipv4.set_hop_limit(64);
            ipv4.set_next_header(IpProtocol::Udp);
            ipv4.set_src_addr("10.144.144.206".parse().unwrap());
            ipv4.set_dst_addr("10.10.10.3".parse().unwrap());
            ipv4.fill_checksum();
        }
        {
            let mut udp =
                UdpPacket::new_unchecked(&mut request[smoltcp::wire::IPV4_HEADER_LEN + 4..]);
            udp.set_src_port(53864);
            udp.set_dst_port(12345);
            udp.set_len((smoltcp::wire::UDP_HEADER_LEN + 7) as u16);
            udp.payload_mut().copy_from_slice(b"request");
            udp.fill_checksum(
                &IpAddress::Ipv4("10.144.144.206".parse().unwrap()),
                &IpAddress::Ipv4("10.10.10.3".parse().unwrap()),
            );
        }

        let mut zc = ZCPacket::new_with_payload(&request);
        zc.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

        let expected_ptr = zc.payload()[32..].as_ptr();
        let action = engine.handle_peer_packet(
            zc,
            UdpProxyPeerContext {
                virtual_ipv4: Some("10.144.144.204".parse().unwrap()),
                enable_exit_node: false,
                no_tun: false,
            },
            &TestRuntime::default(),
        );
        let UdpProxyAction::ForwardToSocket {
            entry_id, payload, ..
        } = action
        else {
            panic!("expected forward action");
        };

        assert_eq!(payload.as_ref(), b"request");
        assert_eq!(payload.as_ptr(), expected_ptr);
        let packets = engine
            .handle_socket_response(entry_id, "127.0.0.1:12345".parse().unwrap(), b"reply", 1280)
            .unwrap();
        assert_eq!(packets.len(), 1);
        let ipv4 = Ipv4Packet::new_checked(packets[0].payload()).unwrap();
        assert_eq!(ipv4.src_addr(), Ipv4Addr::new(10, 10, 10, 3));
        assert_eq!(ipv4.dst_addr(), Ipv4Addr::new(10, 144, 144, 206));
        let udp = UdpPacket::new_checked(ipv4.payload()).unwrap();
        assert_eq!(udp.src_port(), 12345);
        assert_eq!(udp.dst_port(), 53864);
        assert_eq!(udp.payload(), b"reply");
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_udp_nat_forward() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "192.0.2.0/24".parse().unwrap(),
                mapped_cidr: None,
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));
        let ctx = UdpProxyPeerContext {
            virtual_ipv4: Some(Ipv4Addr::LOCALHOST),
            enable_exit_node: false,
            no_tun: false,
        };
        let runtime = TestRuntime::default();
        for payload_len in [64, 1200] {
            let size = 28 + payload_len;
            let mut request = vec![0u8; size];
            let mut ip = Ipv4Packet::new_unchecked(&mut request);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(size as u16);
            ip.set_next_header(IpProtocol::Udp);
            ip.set_src_addr(Ipv4Addr::new(10, 0, 0, 2));
            ip.set_dst_addr(Ipv4Addr::new(192, 0, 2, 1));
            let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
            udp.set_len((8 + payload_len) as u16);
            udp.set_src_port(8000);
            udp.set_dst_port(9000);
            for sample in 0..10 {
                let start = std::time::Instant::now();
                for _ in 0..100_000 {
                    let mut packet = ZCPacket::new_with_payload(&request);
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    let action = engine.handle_peer_packet(packet, ctx, &runtime);
                    let UdpProxyAction::ForwardToSocket { payload, .. } = action else {
                        panic!("expected UDP forward");
                    };
                    assert_eq!(std::hint::black_box(payload).len(), payload_len);
                }
                if sample > 0 {
                    println!(
                        "udp_nat_{payload_len}_ns {}",
                        start.elapsed().as_nanos() / 100_000
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_udp_nat_reply() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "192.0.2.0/24".parse().unwrap(),
                mapped_cidr: None,
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));
        let ctx = UdpProxyPeerContext {
            virtual_ipv4: Some(Ipv4Addr::LOCALHOST),
            enable_exit_node: false,
            no_tun: false,
        };
        let runtime = TestRuntime::default();
        let mut request = vec![0u8; 28 + 16];
        let mut ip = Ipv4Packet::new_unchecked(&mut request);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(44);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(Ipv4Addr::new(10, 0, 0, 2));
        ip.set_dst_addr(Ipv4Addr::new(192, 0, 2, 1));
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(24);
        udp.set_src_port(8000);
        udp.set_dst_port(9000);
        let mut init = ZCPacket::new_with_payload(&request);
        init.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let UdpProxyAction::ForwardToSocket { entry_id, .. } =
            engine.handle_peer_packet(init, ctx, &runtime)
        else {
            panic!("expected UDP forward");
        };

        let source: SocketAddr = "192.0.2.1:9000".parse().unwrap();
        let reply = vec![0x5au8; 1200];
        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..50_000 {
                let packets = engine
                    .handle_socket_response(entry_id, source, &reply, 1280)
                    .unwrap();
                assert_eq!(std::hint::black_box(packets).len(), 1);
            }
            if sample > 0 {
                println!(
                    "udp_nat_reply_1200_ns {}",
                    start.elapsed().as_nanos() / 50_000
                );
            }
        }
    }

    #[test]
    fn rejects_exit_node_flagged_udp_when_exit_node_is_disabled() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "192.0.2.0/24".parse().unwrap(),
                mapped_cidr: None,
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));
        let runtime = TestRuntime::default();

        let mut request = vec![0u8; 28 + 8];
        let mut ip = Ipv4Packet::new_unchecked(&mut request);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(36);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(Ipv4Addr::new(10, 0, 0, 2));
        ip.set_dst_addr(Ipv4Addr::new(198, 51, 100, 99));
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(16);
        udp.set_src_port(8000);
        udp.set_dst_port(53);
        let mut packet = ZCPacket::new_with_payload(&request);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet
            .mut_peer_manager_header()
            .unwrap()
            .set_exit_node(true);

        let disabled_ctx = UdpProxyPeerContext {
            virtual_ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            enable_exit_node: false,
            no_tun: true,
        };
        assert!(matches!(
            engine.handle_peer_packet(packet.clone(), disabled_ctx, &runtime),
            UdpProxyAction::Pass(_)
        ));
        assert!(engine.nat_table.is_empty());

        let enabled_ctx = UdpProxyPeerContext {
            enable_exit_node: true,
            ..disabled_ctx
        };
        assert!(matches!(
            engine.handle_peer_packet(packet, enabled_ctx, &runtime),
            UdpProxyAction::ForwardToSocket { .. }
        ));
    }

    #[test]
    fn stale_entry_id_does_not_remove_or_match_replaced_nat_entry() {
        let table = Arc::new(ProxyCidrTable::from_snapshot(ProxyCidrSnapshot {
            rules: vec![ProxyCidrRule {
                cidr: "192.0.2.0/24".parse().unwrap(),
                mapped_cidr: None,
            }],
        }));
        let engine = UdpProxyEngine::new(table, Duration::from_secs(10));
        let runtime = TestRuntime::default();
        let ctx = UdpProxyPeerContext {
            virtual_ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            enable_exit_node: false,
            no_tun: false,
        };

        let mut request = vec![0u8; 28 + 4];
        let mut ip = Ipv4Packet::new_unchecked(&mut request);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(32);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(Ipv4Addr::new(10, 0, 0, 2));
        ip.set_dst_addr(Ipv4Addr::new(192, 0, 2, 1));
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(12);
        udp.set_src_port(8000);
        udp.set_dst_port(9000);
        let mut packet = ZCPacket::new_with_payload(&request);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);

        let UdpProxyAction::ForwardToSocket {
            entry_id: new_id, ..
        } = engine.handle_peer_packet(packet, ctx, &runtime)
        else {
            panic!("expected UDP forward");
        };
        let key = *engine.nat_ids.get(&new_id).unwrap();
        let stale_id = UdpNatEntryId::new();
        engine.nat_ids.insert(stale_id, key);

        let replies = engine
            .handle_socket_response(stale_id, "192.0.2.1:9000".parse().unwrap(), b"old", 1280)
            .unwrap();
        assert!(replies.is_empty());

        engine.remove_entry(stale_id);
        assert!(engine.nat_ids.get(&stale_id).is_none());
        assert!(engine.nat_ids.get(&new_id).is_some());
        let active = engine
            .nat_table
            .get(&key)
            .expect("replacement entry must stay");
        assert_eq!(active.id(), new_id);
        assert!(!active.is_stopped());
    }
}
