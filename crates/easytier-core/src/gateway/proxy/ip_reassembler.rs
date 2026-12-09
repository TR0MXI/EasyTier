use std::{net::Ipv4Addr, time::Duration};

use crate::foundation::time::Instant;
use ordered_hash_map::OrderedHashMap;
use parking_lot::Mutex;
pub use smoltcp::wire::IpProtocol;
use smoltcp::wire::Ipv4Packet;

const MAX_REASSEMBLER_PACKETS: usize = 1024;
const MAX_REASSEMBLER_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAGMENTS_PER_PACKET: usize = 128;
const MAX_REASSEMBLED_PAYLOAD_LEN: usize = u16::MAX as usize - smoltcp::wire::IPV4_HEADER_LEN;

#[derive(Debug, Hash, PartialEq, Eq, Clone, Copy)]
struct IpReassemblerKey {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    id: u16,
    protocol: IpProtocol,
}

#[derive(Debug, Clone)]
struct IpFragment {
    offset: usize,
    data: Vec<u8>,
}

#[derive(Debug)]
struct IpPacket {
    total_length: Option<usize>,
    received_bytes: usize,
    fragments: Vec<IpFragment>,
}

impl IpPacket {
    fn new() -> Self {
        Self {
            total_length: None,
            received_bytes: 0,
            fragments: Vec::new(),
        }
    }

    fn add_fragment(&mut self, offset: usize, payload: &[u8], is_last: bool) -> bool {
        let end = offset + payload.len();
        if self.fragments.len() >= MAX_FRAGMENTS_PER_PACKET
            || self
                .total_length
                .is_some_and(|total| is_last || end >= total)
        {
            return false;
        }
        for existing in &self.fragments {
            let existing_end = existing.offset + existing.data.len();
            if (existing.offset < end && offset < existing_end) || (is_last && existing_end > end) {
                return false;
            }
        }

        self.fragments.push(IpFragment {
            offset,
            data: payload.to_vec(),
        });
        self.received_bytes += payload.len();
        if is_last {
            self.total_length = Some(end);
        }
        true
    }

    fn assemble(mut self) -> Vec<u8> {
        // 各片互不重叠且都在最终长度内，累计字节数等于最终长度时没有空洞。
        self.fragments
            .sort_unstable_by_key(|fragment| fragment.offset);
        let mut payload = Vec::with_capacity(self.received_bytes);
        for fragment in self.fragments {
            payload.extend_from_slice(&fragment.data);
        }
        payload
    }
}

#[derive(Debug)]
struct IpReassemblerValue {
    packet: IpPacket,
    created_at: Instant,
}

#[derive(Debug, Default)]
struct IpReassemblerState {
    packets: OrderedHashMap<IpReassemblerKey, IpReassemblerValue>,
    total_bytes: usize,
}

impl IpReassemblerState {
    fn evict_oldest(&mut self) {
        if let Some(removed) = self.packets.pop_front() {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(removed.packet.received_bytes);
        }
    }

    fn remove_expired(&mut self, now: Instant, timeout: Duration) {
        while self
            .packets
            .front()
            .is_some_and(|value| now.saturating_duration_since(value.created_at) > timeout)
        {
            self.evict_oldest();
        }
    }
}

#[derive(Debug)]
pub struct IpReassembler {
    state: Mutex<IpReassemblerState>,
    timeout: Duration,
}

impl IpReassembler {
    pub fn new(timeout: Duration) -> Self {
        Self {
            state: Mutex::new(IpReassemblerState::default()),
            timeout,
        }
    }

    pub fn is_packet_fragmented<T: AsRef<[u8]>>(packet: &Ipv4Packet<T>) -> bool {
        packet.frag_offset() != 0 || packet.more_frags()
    }

    pub fn is_last_fragment<T: AsRef<[u8]>>(packet: &Ipv4Packet<T>) -> bool {
        !packet.more_frags()
    }

    pub fn add_fragment<T: AsRef<[u8]> + ?Sized>(
        &self,
        packet: &Ipv4Packet<&T>,
    ) -> Option<Vec<u8>> {
        let total_length =
            usize::from(packet.total_len()).checked_sub(usize::from(packet.header_len()))?;
        let payload = packet.payload();
        if total_length != payload.len() || payload.is_empty() {
            tracing::trace!(
                ?total_length,
                payload_len = ?payload.len(),
                "unexpected total length",
            );
            return None;
        }
        let offset = usize::from(packet.frag_offset());
        let fragment_end = offset.checked_add(payload.len())?;
        let is_last = Self::is_last_fragment(packet);
        if fragment_end > MAX_REASSEMBLED_PAYLOAD_LEN
            || (!is_last && !payload.len().is_multiple_of(8))
        {
            tracing::trace!(
                offset,
                payload_len = payload.len(),
                "fragment exceeds IPv4 payload bound"
            );
            return None;
        }

        let key = IpReassemblerKey {
            source: packet.src_addr(),
            destination: packet.dst_addr(),
            id: packet.ident(),
            protocol: packet.next_header(),
        };

        tracing::trace!(?key, offset, total_length, "add fragment");

        let now = Instant::now();
        let mut state = self.state.lock();
        state.remove_expired(now, self.timeout);

        let entry = match state.packets.get_mut(&key) {
            Some(entry) => entry,
            None => {
                while state.packets.len() >= MAX_REASSEMBLER_PACKETS {
                    state.evict_oldest();
                }
                state.packets.insert(
                    key,
                    IpReassemblerValue {
                        packet: IpPacket::new(),
                        created_at: now,
                    },
                );
                state
                    .packets
                    .get_mut(&key)
                    .expect("inserted reassembler entry must exist")
            }
        };
        if !entry.packet.add_fragment(offset, payload, is_last) {
            return None;
        }
        let complete = entry.packet.total_length == Some(entry.packet.received_bytes);
        state.total_bytes += payload.len();
        if complete {
            let packet = state.packets.remove(&key)?.packet;
            state.total_bytes -= packet.received_bytes;
            drop(state);
            return Some(packet.assemble());
        }

        while state.total_bytes > MAX_REASSEMBLER_BYTES && state.packets.len() > 1 {
            state.evict_oldest();
        }
        None
    }

    pub fn remove_expired_packets(&self) {
        let mut state = self.state.lock();
        state.remove_expired(Instant::now(), self.timeout);
    }
}

pub struct ComposeIpv4PacketArgs<'a> {
    pub buf: &'a mut [u8],
    pub src_v4: &'a Ipv4Addr,
    pub dst_v4: &'a Ipv4Addr,
    pub next_protocol: IpProtocol,
    pub payload_len: usize,
    pub payload_mtu: usize,
    pub ip_id: u16,
}

pub fn compose_ipv4_packet<F>(args: ComposeIpv4PacketArgs, mut cb: F) -> anyhow::Result<()>
where
    F: FnMut(&[u8]) -> anyhow::Result<()>,
{
    let total_pieces = args.payload_len.div_ceil(args.payload_mtu);
    let mut buf_offset = 0;
    let mut fragment_offset = 0;
    let mut cur_piece = 0;
    while fragment_offset < args.payload_len {
        let next_fragment_offset =
            std::cmp::min(fragment_offset + args.payload_mtu, args.payload_len);
        let fragment_len = next_fragment_offset - fragment_offset;
        let packet_len = fragment_len + smoltcp::wire::IPV4_HEADER_LEN;
        let mut ipv4_packet =
            Ipv4Packet::new_unchecked(&mut args.buf[buf_offset..buf_offset + packet_len]);
        ipv4_packet.set_version(4);
        ipv4_packet.set_header_len(smoltcp::wire::IPV4_HEADER_LEN as u8);
        ipv4_packet.set_total_len(packet_len as u16);
        ipv4_packet.set_ident(args.ip_id);
        ipv4_packet.clear_flags();
        if total_pieces > 1 {
            ipv4_packet.set_more_frags(cur_piece != total_pieces - 1);
            ipv4_packet.set_frag_offset(fragment_offset as u16);
        } else {
            ipv4_packet.set_dont_frag(true);
            ipv4_packet.set_frag_offset(0);
        }
        ipv4_packet.set_dscp(0);
        ipv4_packet.set_ecn(0);
        ipv4_packet.set_hop_limit(32);
        ipv4_packet.set_src_addr(*args.src_v4);
        ipv4_packet.set_dst_addr(*args.dst_v4);
        ipv4_packet.set_next_header(args.next_protocol);
        ipv4_packet.fill_checksum();

        tracing::trace!(?ipv4_packet, "proxy ipv4 packet composed");

        cb(ipv4_packet.as_ref())?;

        buf_offset += next_fragment_offset - fragment_offset;
        fragment_offset = next_fragment_offset;
        cur_piece += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_ipv4_packet_fragments_arbitrary_payload() {
        let payload_len = 1932;
        let payload_mtu = 1256;
        let mut buffer = vec![0xff; smoltcp::wire::IPV4_HEADER_LEN + payload_len];
        let expected_payload = buffer[smoltcp::wire::IPV4_HEADER_LEN..].to_vec();
        let mut fragments = Vec::new();

        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buffer,
                src_v4: &Ipv4Addr::new(10, 1, 2, 3),
                dst_v4: &Ipv4Addr::new(10, 1, 2, 4),
                next_protocol: IpProtocol::Udp,
                payload_len,
                payload_mtu,
                ip_id: 42,
            },
            |fragment| {
                fragments.push(fragment.to_vec());
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(fragments.len(), 2);
        let first = Ipv4Packet::new_checked(fragments[0].as_slice()).unwrap();
        let second = Ipv4Packet::new_checked(fragments[1].as_slice()).unwrap();
        assert!(first.more_frags());
        assert_eq!(first.frag_offset(), 0);
        assert!(!second.more_frags());
        assert_eq!(second.frag_offset(), payload_mtu as u16);

        let reassembled = first
            .payload()
            .iter()
            .chain(second.payload())
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(reassembled, expected_payload);
    }

    #[test]
    fn rejected_fragments_do_not_change_reassembly() {
        let mut packet = IpPacket::new();
        assert!(packet.add_fragment(8, &[2; 8], false));
        assert!(!packet.add_fragment(8, &[9; 8], true));
        assert!(!packet.add_fragment(0, &[9; 8], true));
        assert_eq!(packet.total_length, None);
        assert!(packet.add_fragment(16, &[3; 4], true));
        assert!(!packet.add_fragment(24, &[9; 8], false));
        assert!(packet.add_fragment(0, &[1; 8], false));
        assert_eq!(
            packet.assemble(),
            [[1; 8].as_slice(), &[2; 8], &[3; 4]].concat()
        );
    }

    #[test]
    fn reassembler() {
        let raw_packets = [
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x20, 0x01, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x04, 0x05, 0x06, 0x07, 0x04, 0x05, 0x06, 0x07,
            ],
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x00, 0x02, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x08, 0x09, 0x0a, 0x0b, 0x04, 0x05, 0x06, 0x07,
            ],
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x46, 0x20, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            ],
            vec![
                0x45, 0x00, 0x00, 0x1c, 0x1c, 0x47, 0x20, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0xc0, 0xa8,
                0x00, 0x01, 0xc0, 0xa8, 0x00, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            ],
        ];

        let reassembler = IpReassembler::new(Duration::from_secs(1));

        for (idx, raw_packet) in raw_packets.iter().enumerate() {
            let packet = Ipv4Packet::new_checked(raw_packet.as_slice()).unwrap();
            let ret = reassembler.add_fragment(&packet);
            if idx != 2 {
                assert!(ret.is_none());
            } else {
                assert!(ret.is_some());
            }
        }

        reassembler.remove_expired_packets();
        assert_eq!(1, reassembler.state.lock().packets.len());

        let created_at = reassembler.state.lock().packets.front().unwrap().created_at;
        let timeout = reassembler.timeout;
        reassembler
            .state
            .lock()
            .remove_expired(created_at + timeout, timeout);
        assert_eq!(1, reassembler.state.lock().packets.len());

        reassembler
            .state
            .lock()
            .remove_expired(created_at + timeout + Duration::from_nanos(1), timeout);
        assert_eq!(0, reassembler.state.lock().packets.len());
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_ip_reassemble_8_frags() {
        let payload_len = 8 * 1200;
        let payload_mtu = 1200;
        let mut raw_buf = vec![0xab; smoltcp::wire::IPV4_HEADER_LEN + payload_len];
        let mut fragments = Vec::new();
        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut raw_buf,
                src_v4: &Ipv4Addr::new(10, 1, 2, 3),
                dst_v4: &Ipv4Addr::new(10, 1, 2, 4),
                next_protocol: IpProtocol::Udp,
                payload_len,
                payload_mtu,
                ip_id: 1,
            },
            |frag| {
                fragments.push(frag.to_vec());
                Ok(())
            },
        )
        .unwrap();
        // 尾片先到以覆盖乱序重组开销。
        fragments.reverse();

        let reassembler = IpReassembler::new(Duration::from_secs(10));
        for sample in 0..10 {
            let start = std::time::Instant::now();
            for iter in 0..10_000u32 {
                let mut assembled = None;
                for frag in &fragments {
                    let mut raw = frag.clone();
                    let id = (iter as u16).wrapping_add(1);
                    raw[4] = (id >> 8) as u8;
                    raw[5] = id as u8;
                    let pkt = Ipv4Packet::new_checked(raw.as_slice()).unwrap();
                    if let Some(done) = reassembler.add_fragment(&pkt) {
                        assembled = Some(done);
                    }
                }
                assert_eq!(std::hint::black_box(assembled).unwrap().len(), payload_len);
            }
            if sample > 0 {
                println!(
                    "ip_reassemble_8_frags_ns {}",
                    start.elapsed().as_nanos() / 10_000
                );
            }
        }
    }
}
