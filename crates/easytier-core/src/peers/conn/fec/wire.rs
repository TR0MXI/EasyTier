use bytes::{Buf, BufMut, BytesMut};

use crate::packet::{
    FEC_FEEDBACK_KIND as FEEDBACK, FEC_KIND_MASK as KIND_MASK, FEC_REPAIR_KIND as REPAIR,
    FEC_SOURCE_KIND as SOURCE, PEER_MANAGER_HEADER_SIZE, PacketType, UDP_TUNNEL_HEADER_SIZE,
    ZCPacket, ZCPacketType,
};

use super::codec::WINDOW;

const KIND_OFFSET: usize = 8;
pub(super) const SOURCE_HEADER_SIZE: usize = 9;
pub(super) const REPAIR_HEADER_SIZE: usize = 14;
pub(super) const FEEDBACK_FRAME_SIZE: usize = 16;
// 原生 TUN 的预留空间取决于节点包的最大额外开销。
const _: () = assert!(REPAIR_HEADER_SIZE + 2 == crate::packet::FEC_MAX_OVERHEAD);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FrameKind {
    Plain,
    Source,
    Repair,
    Feedback,
    Invalid,
}

/// 方案 B 单向丢包反馈帧（16 字节固定布局，严格门控在 `"udp-fec-auto-v1"` 协商之后发送）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FeedbackFrame {
    pub(super) rx_acked_id: u64,
    pub(super) raw_loss_bps: u16,
    pub(super) unrecoverable_bps: u16,
    pub(super) max_burst: u8,
    pub(super) window_packets: u8,
}

/// 普通节点包与独立 FEC 帧均以隧道载荷偏移 8 的字节区分类型。普通包占用 0 至 63，FEC 使用高两位，并沿用 UDP 首部。
///
/// 前八字节是任意节点标识，因此源帧需要九字节前缀以共用判别位。识别依据是线上字节：FEC 帧可能先于最终握手到达，普通包也可能在启用 FEC 后到达。
pub(super) fn classify(packet: &ZCPacket) -> FrameKind {
    let Some(&kind) = packet.tunnel_payload().get(KIND_OFFSET) else {
        return FrameKind::Invalid;
    };
    match kind & KIND_MASK {
        0 => FrameKind::Plain,
        SOURCE if kind == SOURCE => FrameKind::Source,
        REPAIR => FrameKind::Repair,
        FEEDBACK if kind == FEEDBACK => FrameKind::Feedback,
        _ => FrameKind::Invalid,
    }
}

pub(super) fn eligible_peer(peer: &[u8]) -> bool {
    // 节点首部保存的是未压缩载荷长度，压缩或加密后线上长度可能不同。
    // 这里描述接收格式的能力，KCP 和 QUIC 是否参与 FEC 在协商时分别决定。
    (PEER_MANAGER_HEADER_SIZE..=u16::MAX as usize).contains(&peer.len())
        && [
            PacketType::Data as u8,
            PacketType::KcpSrc as u8,
            PacketType::KcpDst as u8,
            PacketType::QuicSrc as u8,
            PacketType::QuicDst as u8,
        ]
        .contains(&peer[KIND_OFFSET])
}

fn frame_buffer(frame_len: usize) -> BytesMut {
    let mut bytes = BytesMut::with_capacity(UDP_TUNNEL_HEADER_SIZE + frame_len);
    bytes.resize(UDP_TUNNEL_HEADER_SIZE, 0);
    bytes
}

pub(super) fn wrap_source(id: u64, source: &ZCPacket) -> ZCPacket {
    let peer = source.tunnel_payload();
    let mut bytes = frame_buffer(SOURCE_HEADER_SIZE + peer.len());
    bytes.put_u64_le(id);
    bytes.put_u8(SOURCE);
    bytes.extend_from_slice(peer);
    ZCPacket::new_from_buf(bytes, ZCPacketType::UDP)
}

#[cfg(test)]
pub(super) fn wrap_repair(first: u64, count: usize, repair: u32, symbol: &[u8]) -> ZCPacket {
    wrap_repair_with(first, count, repair, symbol.len(), |out| {
        out.copy_from_slice(symbol);
    })
}

pub(super) fn wrap_repair_with(
    first: u64,
    count: usize,
    repair: u32,
    symbol_len: usize,
    fill: impl FnOnce(&mut [u8]),
) -> ZCPacket {
    let mut bytes = frame_buffer(REPAIR_HEADER_SIZE + symbol_len);
    bytes.put_u64_le(first);
    bytes.put_u8(REPAIR | count as u8);
    bytes.put_u8(0);
    bytes.put_u32_le(repair);
    let symbol_start = bytes.len();
    bytes.resize(symbol_start + symbol_len, 0);
    fill(&mut bytes[symbol_start..]);
    ZCPacket::new_from_buf(bytes, ZCPacketType::UDP)
}

pub(super) fn parse_source(packet: &ZCPacket, max_symbol_len: usize) -> Option<(u64, &[u8])> {
    if classify(packet) != FrameKind::Source {
        return None;
    }
    let data = packet.tunnel_payload();
    let id = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    let peer = data.get(SOURCE_HEADER_SIZE..)?;
    (id != u64::MAX && peer.len() + 2 <= max_symbol_len && eligible_peer(peer))
        .then_some((id, peer))
}

/// 在原接收缓冲区交付已验证的源帧，将 FEC 前缀末尾清零，用作节点包前的 UDP 首部预留空间。
pub(super) fn into_source_peer(frame: ZCPacket) -> ZCPacket {
    let mut bytes = frame.tunnel_payload_bytes();
    bytes.advance(SOURCE_HEADER_SIZE - UDP_TUNNEL_HEADER_SIZE);
    bytes[..UDP_TUNNEL_HEADER_SIZE].fill(0);
    ZCPacket::new_from_buf(bytes, ZCPacketType::UDP)
}

pub(super) fn parse_repair(
    packet: &ZCPacket,
    max_symbol_len: usize,
) -> Option<(u64, usize, u32, &[u8])> {
    if classify(packet) != FrameKind::Repair {
        return None;
    }
    let data = packet.tunnel_payload();
    let first = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    let count = usize::from(data[KIND_OFFSET] & !KIND_MASK);
    let reserved = *data.get(9)?;
    let repair = u32::from_le_bytes(data.get(10..REPAIR_HEADER_SIZE)?.try_into().ok()?);
    let symbol = data.get(REPAIR_HEADER_SIZE..)?;
    if reserved != 0
        || !(1..=WINDOW).contains(&count)
        || first.checked_add(count as u64).is_none()
        || !(PEER_MANAGER_HEADER_SIZE + 2..=max_symbol_len.min(u16::MAX as usize + 2))
            .contains(&symbol.len())
    {
        return None;
    }
    Some((first, count, repair, symbol))
}

pub(super) fn wrap_feedback(frame: FeedbackFrame) -> ZCPacket {
    let mut bytes = frame_buffer(FEEDBACK_FRAME_SIZE);
    bytes.put_u64_le(frame.rx_acked_id);
    bytes.put_u8(FEEDBACK);
    bytes.put_u8(0); // version / reserved
    bytes.put_u16_le(frame.raw_loss_bps.min(10_000));
    bytes.put_u16_le(frame.unrecoverable_bps.min(10_000));
    bytes.put_u8(frame.max_burst);
    bytes.put_u8(frame.window_packets);
    ZCPacket::new_from_buf(bytes, ZCPacketType::UDP)
}

pub(super) fn parse_feedback(packet: &ZCPacket) -> Option<FeedbackFrame> {
    if classify(packet) != FrameKind::Feedback {
        return None;
    }
    let data = packet.tunnel_payload();
    if data.len() != FEEDBACK_FRAME_SIZE || data[9] != 0 {
        return None;
    }
    let rx_acked_id = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let raw_loss_bps = u16::from_le_bytes(data[10..12].try_into().ok()?);
    let unrecoverable_bps = u16::from_le_bytes(data[12..14].try_into().ok()?);
    if raw_loss_bps > 10_000 || unrecoverable_bps > raw_loss_bps || data[15] == 0 {
        return None;
    }
    Some(FeedbackFrame {
        rx_acked_id,
        raw_loss_bps,
        unrecoverable_bps,
        max_burst: data[14],
        window_packets: data[15],
    })
}

pub(super) fn restore_peer(peer: &[u8]) -> Option<ZCPacket> {
    if !eligible_peer(peer) {
        return None;
    }
    let mut bytes = BytesMut::with_capacity(UDP_TUNNEL_HEADER_SIZE + peer.len());
    bytes.resize(UDP_TUNNEL_HEADER_SIZE, 0);
    bytes.extend_from_slice(peer);
    Some(ZCPacket::new_from_buf(bytes, ZCPacketType::UDP))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> ZCPacket {
        let mut source = ZCPacket::new_with_payload(b"source payload");
        source.fill_peer_manager_hdr(11, 22, PacketType::Data as u8);
        source
    }

    #[test]
    fn source_roundtrip_preserves_complete_peer_packet() {
        let mut source = source();
        source
            .mut_peer_manager_header()
            .unwrap()
            .set_encrypted(true);
        source.mut_peer_manager_header().unwrap().len.set(7);
        for kind in [
            PacketType::Data,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
        ] {
            source.mut_peer_manager_header().unwrap().packet_type = kind as u8;
            let frame = wrap_source(17, &source);
            assert_eq!(classify(&frame), FrameKind::Source);
            let (id, peer) = parse_source(&frame, 1400).unwrap();
            assert_eq!(id, 17);
            assert_eq!(peer, source.tunnel_payload());
            assert_eq!(restore_peer(peer).unwrap().tunnel_payload(), peer);
            assert_eq!(frame.tunnel_payload().len(), peer.len() + 9);

            let mut symbol = (peer.len() as u16).to_le_bytes().to_vec();
            symbol.extend_from_slice(peer);
            let repair = wrap_repair(17, 1, 9, &symbol);
            assert_eq!(classify(&repair), FrameKind::Repair);
            assert_eq!(repair.tunnel_payload().len(), peer.len() + 16);
            assert_eq!(
                parse_repair(&repair, 1400),
                Some((17, 1, 9, symbol.as_slice()))
            );

            for layout in [ZCPacketType::UDP, ZCPacketType::DummyTunnel] {
                let frame = frame.clone().convert_type(layout);
                let (_, peer) = parse_source(&frame, 1400).unwrap();
                let peer_start = peer.as_ptr();
                let delivered = into_source_peer(frame);
                assert_eq!(delivered.packet_type(), ZCPacketType::UDP);
                assert_eq!(delivered.tunnel_payload().as_ptr(), peer_start);
                assert_eq!(delivered.tunnel_payload(), source.tunnel_payload());
                assert_eq!(
                    &delivered.into_bytes()[..UDP_TUNNEL_HEADER_SIZE],
                    &[0; UDP_TUNNEL_HEADER_SIZE]
                );
            }
        }
    }

    #[test]
    fn discriminator_matches_the_plain_packet_type_namespace() {
        assert_eq!(
            std::mem::offset_of!(crate::packet::PeerManagerHeader, packet_type),
            KIND_OFFSET
        );
        // 穷尽匹配可使新增枚举变体时必须重新检查编号空间。
        let check = |kind: PacketType| match kind {
            PacketType::Invalid
            | PacketType::Data
            | PacketType::HandShake
            | PacketType::RoutePacket
            | PacketType::Ping
            | PacketType::Pong
            | PacketType::TaRpc
            | PacketType::Route
            | PacketType::RpcReq
            | PacketType::RpcResp
            | PacketType::ForeignNetworkPacket
            | PacketType::KcpSrc
            | PacketType::KcpDst
            | PacketType::QuicSrc
            | PacketType::QuicDst
            | PacketType::NoiseHandshakeMsg1
            | PacketType::NoiseHandshakeMsg2
            | PacketType::NoiseHandshakeMsg3
            | PacketType::RelayHandshake
            | PacketType::RelayHandshakeAck
            | PacketType::DataWithKcpSrcModified
            | PacketType::DataWithQuicSrcModified => assert!((kind as u8) < SOURCE),
        };
        for kind in [
            PacketType::Invalid,
            PacketType::Data,
            PacketType::HandShake,
            PacketType::RoutePacket,
            PacketType::Ping,
            PacketType::Pong,
            PacketType::TaRpc,
            PacketType::Route,
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::ForeignNetworkPacket,
            PacketType::KcpSrc,
            PacketType::KcpDst,
            PacketType::QuicSrc,
            PacketType::QuicDst,
            PacketType::NoiseHandshakeMsg1,
            PacketType::NoiseHandshakeMsg2,
            PacketType::NoiseHandshakeMsg3,
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
        ] {
            check(kind);
        }

        let mut packet = source();
        let header = packet.mut_peer_manager_header().unwrap();
        header.from_peer_id.set(u32::MAX);
        header.to_peer_id.set(u32::MAX);
        for kind in 0..SOURCE {
            packet.mut_peer_manager_header().unwrap().packet_type = kind;
            assert_eq!(classify(&packet), FrameKind::Plain);
        }
        // 仅依据首字节或首字的值会误判部分标识。
        for id in [0, 1, u32::MAX as u64, u64::MAX - 1] {
            assert_eq!(classify(&wrap_source(id, &source())), FrameKind::Source);
        }
    }

    #[test]
    fn framing_rejects_truncation_invalid_span_and_oversized_symbols() {
        let source = source();
        let frame = wrap_source(17, &source);
        // 首部可能记录的是未压缩明文长度，因此只按帧格式拒绝不完整首部。载荷变短不代表无效，密文完整性由会话过滤器校验。
        for len in 0..SOURCE_HEADER_SIZE + PEER_MANAGER_HEADER_SIZE {
            let packet = ZCPacket::new_from_buf(
                BytesMut::from(&frame.tunnel_payload()[..len]),
                ZCPacketType::DummyTunnel,
            );
            assert!(parse_source(&packet, 1400).is_none());
        }
        assert!(parse_source(&frame, source.tunnel_payload().len() + 1).is_none());
        assert!(parse_source(&wrap_source(u64::MAX, &source), 1400).is_none());
        let symbol = vec![0; PEER_MANAGER_HEADER_SIZE + 2];
        for (first, count) in [(0, 0), (0, WINDOW + 1), (u64::MAX, 1)] {
            assert!(parse_repair(&wrap_repair(first, count, 1, &symbol), 1400).is_none());
        }
        let repair = wrap_repair(7, WINDOW, 19, &symbol);
        assert_eq!(
            parse_repair(&repair, 1400),
            Some((7, WINDOW, 19, symbol.as_slice()))
        );
        for len in 0..repair.tunnel_payload().len() {
            let packet = ZCPacket::new_from_buf(
                BytesMut::from(&repair.tunnel_payload()[..len]),
                ZCPacketType::DummyTunnel,
            );
            assert!(parse_repair(&packet, 1400).is_none());
        }
        assert!(parse_repair(&repair, symbol.len() - 1).is_none());
        for kind in [0, SOURCE | 1, REPAIR, KIND_MASK] {
            let mut data = frame.tunnel_payload().to_vec();
            data[KIND_OFFSET] = kind;
            let packet =
                ZCPacket::new_from_buf(BytesMut::from(data.as_slice()), ZCPacketType::DummyTunnel);
            assert!(parse_source(&packet, 1400).is_none());
        }
        for (offset, value) in [(KIND_OFFSET, SOURCE), (KIND_OFFSET, KIND_MASK), (9, 1)] {
            let mut data = repair.tunnel_payload().to_vec();
            data[offset] = value;
            let packet =
                ZCPacket::new_from_buf(BytesMut::from(data.as_slice()), ZCPacketType::DummyTunnel);
            assert!(parse_repair(&packet, 1400).is_none());
        }
        let mut control = source;
        for kind in [
            PacketType::Ping,
            PacketType::DataWithKcpSrcModified,
            PacketType::DataWithQuicSrcModified,
        ] {
            control.mut_peer_manager_header().unwrap().packet_type = kind as u8;
            assert!(parse_source(&wrap_source(0, &control), 1400).is_none());
            assert!(restore_peer(control.tunnel_payload()).is_none());
        }
    }

    #[test]
    fn feedback_frame_roundtrips_and_rejects_malformed_variants() {
        let frame = FeedbackFrame {
            rx_acked_id: 123_456,
            raw_loss_bps: 1_500,
            unrecoverable_bps: 400,
            max_burst: 3,
            window_packets: 20,
        };
        let packet = wrap_feedback(frame);
        assert_eq!(classify(&packet), FrameKind::Feedback);
        assert_eq!(parse_feedback(&packet), Some(frame));

        // 错误长度
        let short = ZCPacket::new_from_buf(
            BytesMut::from(&packet.tunnel_payload()[..FEEDBACK_FRAME_SIZE - 1]),
            ZCPacketType::DummyTunnel,
        );
        assert!(parse_feedback(&short).is_none());

        // 非零保留字节
        let mut bad_reserved = packet.tunnel_payload().to_vec();
        bad_reserved[9] = 1;
        assert!(
            parse_feedback(&ZCPacket::new_from_buf(
                BytesMut::from(bad_reserved.as_slice()),
                ZCPacketType::DummyTunnel,
            ))
            .is_none()
        );

        // unrecoverable_bps > raw_loss_bps 必须拒绝
        let impossible = wrap_feedback(FeedbackFrame {
            rx_acked_id: 1,
            raw_loss_bps: 200,
            unrecoverable_bps: 500,
            max_burst: 1,
            window_packets: 10,
        });
        assert!(parse_feedback(&impossible).is_none());

        // window_packets == 0 必须拒绝
        let zero_window = wrap_feedback(FeedbackFrame {
            rx_acked_id: 1,
            raw_loss_bps: 0,
            unrecoverable_bps: 0,
            max_burst: 0,
            window_packets: 0,
        });
        assert!(parse_feedback(&zero_window).is_none());

        // 0xc1..=0xff 必须判为 Invalid
        for kind in [FEEDBACK + 1, 0xff] {
            let mut raw = packet.tunnel_payload().to_vec();
            raw[KIND_OFFSET] = kind;
            let pkt =
                ZCPacket::new_from_buf(BytesMut::from(raw.as_slice()), ZCPacketType::DummyTunnel);
            assert_eq!(classify(&pkt), FrameKind::Invalid);
            assert!(parse_feedback(&pkt).is_none());
        }
    }
}
