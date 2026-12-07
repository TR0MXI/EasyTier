//! 校验完整 IP 数据报并提取转发所需的源和目的地址。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpPacketMeta {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
}

pub(crate) fn datagram_endpoints(packet: &[u8]) -> anyhow::Result<IpPacketMeta> {
    let Some(version) = packet.first().map(|byte| byte >> 4) else {
        anyhow::bail!("IP packet is empty");
    };
    match version {
        4 => parse_ipv4_packet(packet),
        6 => parse_ipv6_packet(packet),
        _ => anyhow::bail!("unsupported IP version: {version}"),
    }
}

fn parse_ipv4_packet(packet: &[u8]) -> anyhow::Result<IpPacketMeta> {
    if packet.len() < 20 {
        anyhow::bail!("IPv4 packet is shorter than the minimum header");
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || total_len < header_len || total_len != packet.len() {
        anyhow::bail!("invalid IPv4 header or total length");
    }
    Ok(IpPacketMeta {
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
    })
}

fn parse_ipv6_packet(packet: &[u8]) -> anyhow::Result<IpPacketMeta> {
    if packet.len() < 40 {
        anyhow::bail!("IPv6 packet is shorter than the fixed header");
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if (payload_len == 0 && packet.len() != 40)
        || (payload_len != 0 && 40 + payload_len != packet.len())
    {
        anyhow::bail!("IPv6 payload length does not match the packet");
    }
    Ok(IpPacketMeta {
        source: IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[8..24]).expect("checked IPv6 header length"),
        )),
        destination: IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[24..40]).expect("checked IPv6 header length"),
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_ipv4_and_ipv6_packet_endpoints() {
        let mut ipv4 = vec![0u8; 20];
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
        ipv4[12..16].copy_from_slice(&[10, 1, 0, 1]);
        ipv4[16..20].copy_from_slice(&[10, 2, 0, 1]);
        assert_eq!(
            datagram_endpoints(&ipv4).unwrap(),
            IpPacketMeta {
                source: "10.1.0.1".parse().unwrap(),
                destination: "10.2.0.1".parse().unwrap(),
            }
        );

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        ipv6[8..24].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        ipv6[24..40].copy_from_slice(&"fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            datagram_endpoints(&ipv6).unwrap(),
            IpPacketMeta {
                source: "fd00::1".parse().unwrap(),
                destination: "fd00::2".parse().unwrap(),
            }
        );
    }

    #[test]
    fn rejects_truncated_or_unknown_ip_packets() {
        assert!(datagram_endpoints(&[]).is_err());
        assert!(datagram_endpoints(&[0x70]).is_err());
        assert!(datagram_endpoints(&[0x45; 19]).is_err());
        assert!(datagram_endpoints(&[0x60; 39]).is_err());

        let mut ipv4_with_trailing_bytes = vec![0u8; 21];
        ipv4_with_trailing_bytes[0] = 0x45;
        ipv4_with_trailing_bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(datagram_endpoints(&ipv4_with_trailing_bytes).is_err());

        let mut unsupported_ipv6_jumbogram = vec![0u8; 41];
        unsupported_ipv6_jumbogram[0] = 0x60;
        assert!(datagram_endpoints(&unsupported_ipv6_jumbogram).is_err());
    }
}
