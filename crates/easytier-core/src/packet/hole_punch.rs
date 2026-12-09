use rand::RngExt;
use zerocopy::FromBytes as _;

use super::{UDP_TUNNEL_HEADER_SIZE, UDPTunnelHeader, UdpPacketType, ZCPacket, new_udp_packet};

pub(crate) const HOLE_PUNCH_PACKET_BODY_LEN: u16 = 16;

pub(crate) fn new_hole_punch_packet(tid: u32, buf_len: u16) -> ZCPacket {
    let mut rng = rand::make_rng::<rand::rngs::StdRng>();
    let mut buf = vec![0u8; buf_len as usize];
    rng.fill(&mut buf[..]);
    new_udp_packet(
        |header| {
            header.msg_type = UdpPacketType::HolePunch as u8;
            header.conn_id.set(tid);
            header.len.set(buf_len);
        },
        &buf,
    )
}

pub(crate) fn hole_punch_packet_tid(data: &[u8], body_len: u16) -> Option<u32> {
    if data.len() != UDP_TUNNEL_HEADER_SIZE + body_len as usize {
        return None;
    }

    let header = UDPTunnelHeader::ref_from_prefix(data).ok()?.0;
    let valid = header.msg_type == UdpPacketType::HolePunch as u8 && header.len.get() == body_len;

    valid.then(|| header.conn_id.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_hole_punch_packet() {
        let tid = 0x1234_5678;
        let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN);
        let bytes = packet.into_bytes();

        assert_eq!(
            bytes.len(),
            UDP_TUNNEL_HEADER_SIZE + HOLE_PUNCH_PACKET_BODY_LEN as usize
        );
        assert_eq!(
            hole_punch_packet_tid(&bytes, HOLE_PUNCH_PACKET_BODY_LEN),
            Some(tid)
        );
    }

    #[test]
    fn rejects_non_matching_hole_punch_packet_length() {
        let packet = new_hole_punch_packet(1, HOLE_PUNCH_PACKET_BODY_LEN);
        let mut bytes = packet.into_bytes().to_vec();
        bytes.pop();

        assert_eq!(
            hole_punch_packet_tid(&bytes, HOLE_PUNCH_PACKET_BODY_LEN),
            None
        );
    }
}
