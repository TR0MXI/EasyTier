//! 按包类型区分控制流量、中继数据和普通数据。

use super::{PacketType, ZCPacket};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrafficKind {
    Data,
    Control,
}

pub(crate) fn traffic_kind(packet_type: u8) -> TrafficKind {
    if packet_type == PacketType::Data as u8
        || packet_type == PacketType::KcpSrc as u8
        || packet_type == PacketType::KcpDst as u8
        || packet_type == PacketType::QuicSrc as u8
        || packet_type == PacketType::QuicDst as u8
        || packet_type == PacketType::DataWithKcpSrcModified as u8
        || packet_type == PacketType::DataWithQuicSrcModified as u8
    {
        TrafficKind::Data
    } else {
        TrafficKind::Control
    }
}

pub(crate) fn is_relay_data_packet_type(packet_type: u8) -> bool {
    // 中继握手属于控制面。建立会话后，仍按原包类型执行数据面的阻断策略。
    traffic_kind(packet_type) == TrafficKind::Data
        || packet_type == PacketType::ForeignNetworkPacket as u8
}

/// 返回节点包的流量类别（对未加密外部网络封装包向下透视内层包类型）。
pub(crate) fn packet_traffic_kind(packet: &ZCPacket) -> Option<TrafficKind> {
    let header = packet.peer_manager_header()?;
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        return (!header.is_encrypted())
            .then(|| packet.foreign_network_inner_packet_type().map(traffic_kind))
            .flatten();
    }
    Some(traffic_kind(header.packet_type))
}

/// 判断节点包是否属于控制面（对未加密外部网络封装包向下透视内层包类型）。
pub(crate) fn is_control_zc_packet(packet: &ZCPacket) -> bool {
    packet_traffic_kind(packet) == Some(TrafficKind::Control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_limiter_classifies_only_data_packets() {
        for packet_type in [
            PacketType::Data,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
            PacketType::ForeignNetworkPacket,
        ] {
            assert!(is_relay_data_packet_type(packet_type as u8));
        }

        for packet_type in [
            PacketType::Ping,
            PacketType::Pong,
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
        ] {
            assert!(!is_relay_data_packet_type(packet_type as u8));
        }
    }
}
