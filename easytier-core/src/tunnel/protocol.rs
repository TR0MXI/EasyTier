//! 根据协议方案选择传输方式和默认端口。

use crate::socket::udp::UdpSessionMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtocolTransport {
    Tcp,
    FakeTcp,
    Udp(UdpSessionMode),
}

pub(crate) const fn protocol_transport(scheme: &str) -> Option<ProtocolTransport> {
    match scheme.as_bytes() {
        b"tcp" | b"ws" | b"wss" => Some(ProtocolTransport::Tcp),
        b"faketcp" => Some(ProtocolTransport::FakeTcp),
        b"udp" => Some(ProtocolTransport::Udp(UdpSessionMode::EasyTierMux)),
        b"wg" => Some(ProtocolTransport::Udp(UdpSessionMode::Classified(
            crate::socket::udp::UdpSessionProtocol::WireGuard,
        ))),
        b"quic" => Some(ProtocolTransport::Udp(UdpSessionMode::Classified(
            crate::socket::udp::UdpSessionProtocol::Quic,
        ))),
        _ => None,
    }
}

pub(crate) const fn protocol_uses_udp(scheme: &str) -> bool {
    matches!(protocol_transport(scheme), Some(ProtocolTransport::Udp(_)))
}

/// 返回从基础监听端口展开为指定协议端口时使用的偏移。
pub const fn protocol_port_offset(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"tcp" | b"udp" => Some(0),
        b"wg" | b"ws" => Some(1),
        b"quic" | b"wss" => Some(2),
        b"faketcp" => Some(3),
        _ => None,
    }
}

/// 查询指定 IP 传输协议的默认端口。
pub const fn protocol_default_port(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"ws" => Some(80),
        b"wss" => Some(443),
        _ => match protocol_port_offset(scheme) {
            Some(offset) => Some(11010 + offset),
            None => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_port_metadata_is_authoritative_for_all_ip_protocols() {
        let cases = [
            ("tcp", 0, 11010),
            ("udp", 0, 11010),
            ("wg", 1, 11011),
            ("quic", 2, 11012),
            ("ws", 1, 80),
            ("wss", 2, 443),
            ("faketcp", 3, 11013),
        ];

        for (scheme, offset, port) in cases {
            assert_eq!(protocol_port_offset(scheme), Some(offset));
            assert_eq!(protocol_default_port(scheme), Some(port));
        }
        assert_eq!(protocol_default_port("ring"), None);
    }
}
