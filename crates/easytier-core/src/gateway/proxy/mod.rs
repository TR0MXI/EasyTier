/// 监视并发布代理网段变化。
pub mod cidr_monitor;
#[cfg(any(test, feature = "proxy-packet"))]
pub(crate) mod cidr_table;
/// 宿主 ICMP 套接字接口。
pub mod icmp_host;
#[cfg(feature = "proxy-packet")]
pub(crate) mod peer;
#[cfg(feature = "proxy-packet")]
pub(crate) mod proxy_acl;
#[cfg(feature = "proxy-packet")]
pub(crate) mod service;
/// 代理服务共享的流接口。
#[cfg(feature = "proxy-packet")]
pub mod traits;
/// KCP 和 QUIC 的封装传输代理。
#[cfg_attr(not(feature = "wrapped-transport"), allow(dead_code))]
pub mod wrapped_transport;

#[cfg(feature = "proxy-packet")]
pub(crate) mod icmp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod icmp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod ip_reassembler;
#[cfg(feature = "proxy-packet")]
mod map_capacity;
/// TCP 代理连接状态和 NAT 转发引擎。
#[cfg(feature = "proxy-packet")]
pub mod tcp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod tcp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod tcp_socket_connector;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_socket_runtime;
#[cfg(feature = "proxy-packet")]
pub(crate) mod wrapped_tcp_proxy;
#[cfg(feature = "proxy-packet")]
pub(crate) mod wrapped_transport_destination;

/// 快速过滤非 IPv4 或不匹配指定传输层协议号的数据包，避免为无关流量构造异步 Future。
#[cfg(feature = "proxy-packet")]
#[inline]
pub(crate) fn should_skip_ipv4_proxy_packet(
    packet: &crate::packet::ZCPacket,
    ip_protocol: u8,
) -> bool {
    let Some(hdr) = packet.peer_manager_header() else {
        return true;
    };
    if hdr.packet_type != crate::packet::PacketType::Data as u8 || hdr.is_no_proxy() {
        return true;
    }
    let payload = packet.payload();
    payload.len() < 20 || (payload[0] >> 4) != 4 || payload[9] != ip_protocol
}

#[cfg(all(test, feature = "proxy-packet"))]
pub(super) fn build_test_tcp_packet(
    src: std::net::SocketAddrV4,
    dst: std::net::SocketAddrV4,
    syn: bool,
    ack: bool,
) -> crate::packet::ZCPacket {
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket};

    let mut raw = vec![0; smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::TCP_HEADER_LEN];
    {
        let mut ipv4 = Ipv4Packet::new_unchecked(&mut raw);
        ipv4.set_version(4);
        ipv4.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8);
        ipv4.set_total_len((smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::TCP_HEADER_LEN) as u16);
        ipv4.set_hop_limit(64);
        ipv4.set_next_header(IpProtocol::Tcp);
        ipv4.set_src_addr(*src.ip());
        ipv4.set_dst_addr(*dst.ip());
        ipv4.fill_checksum();
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut raw[smoltcp::wire::IPV4_HEADER_LEN..]);
        tcp.set_src_port(src.port());
        tcp.set_dst_port(dst.port());
        tcp.set_header_len(smoltcp::wire::TCP_HEADER_LEN as u8);
        tcp.set_syn(syn);
        tcp.set_ack(ack);
        tcp.fill_checksum(&IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()));
    }

    let mut packet = crate::packet::ZCPacket::new_with_payload(&raw);
    packet.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
    packet
}
