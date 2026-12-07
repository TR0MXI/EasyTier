//! IPv4 / IPv6 双向 TCP MSS Clamping（RFC 879 / RFC 1624 增量校验和）与有效覆盖网 MTU 计算。

use crate::{
    packet::{FEC_MAX_OVERHEAD, StandardAeadTail},
    proto::common::Flags,
};

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_MIN_HEADER_LEN: usize = 20;
const IPPROTO_TCP: u8 = 6;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_MSS_LEN: u8 = 4;
const MIN_OVERLAY_MTU: u16 = 576;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// 计算覆盖网内安全的有效 IP MTU（扣除加密尾与 FEC 预留开销，确保动态/被动开启 FEC 时不超限）。
#[inline]
pub fn effective_overlay_mtu(flags: &Flags, reserve_fec_headroom: bool) -> u16 {
    let mut overhead = 0u32;
    if flags.enable_encryption {
        overhead += StandardAeadTail::SIZE as u32;
    }
    if flags.enable_udp_fec || reserve_fec_headroom {
        overhead += FEC_MAX_OVERHEAD as u32;
    }
    let effective = flags.mtu.saturating_sub(overhead);
    effective.clamp(u32::from(MIN_OVERLAY_MTU), u32::from(u16::MAX)) as u16
}

/// 为 IPv4 分片（8 字节偏移对齐）计算对齐后的有效 MTU。
#[inline]
pub fn aligned_ipv4_mtu(mtu: u16) -> usize {
    let mtu = usize::from(mtu.max(MIN_OVERLAY_MTU));
    let payload = mtu.saturating_sub(IPV4_MIN_HEADER_LEN) & !7;
    (IPV4_MIN_HEADER_LEN + payload).max(usize::from(MIN_OVERLAY_MTU))
}

/// 就地对 IPv4 / IPv6 TCP SYN / SYN-ACK 报文执行 MSS Clamping，并按 RFC 1624 增量更新 TCP 校验和。
///
/// 非 TCP、非首片分片或未置位 SYN 的数据包仅执行 3 次字节读取即直接返回 `false`（零堆分配）。
pub fn clamp_tcp_mss_in_place(ip_packet: &mut [u8], max_overlay_mtu: u16) -> bool {
    let Some(&first) = ip_packet.first() else {
        return false;
    };
    let (tcp_offset, target_mss) = match first >> 4 {
        4 => {
            if ip_packet.len() < IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN {
                return false;
            }
            if ip_packet[9] != IPPROTO_TCP {
                return false;
            }
            // 仅处理首片（Fragment Offset == 0）。
            let frag = u16::from_be_bytes([ip_packet[6], ip_packet[7]]);
            if frag & 0x1fff != 0 {
                return false;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < IPV4_MIN_HEADER_LEN || ip_packet.len() < ihl + TCP_MIN_HEADER_LEN {
                return false;
            }
            let target = max_overlay_mtu.saturating_sub(40).max(88);
            (ihl, target)
        }
        6 => {
            let Some(offset) = find_ipv6_tcp_offset(ip_packet) else {
                return false;
            };
            let target = max_overlay_mtu.saturating_sub(60).max(88);
            (offset, target)
        }
        _ => return false,
    };

    let tcp = &mut ip_packet[tcp_offset..];
    if tcp.len() < TCP_MIN_HEADER_LEN {
        return false;
    }
    if tcp[13] & TCP_FLAG_SYN == 0 {
        return false;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset <= TCP_MIN_HEADER_LEN || data_offset > tcp.len() {
        return false;
    }

    let mut pos = TCP_MIN_HEADER_LEN;
    while pos < data_offset {
        let kind = tcp[pos];
        if kind == TCP_OPT_EOL {
            break;
        }
        if kind == TCP_OPT_NOP {
            pos += 1;
            continue;
        }
        if pos + 1 >= data_offset {
            break;
        }
        let opt_len = usize::from(tcp[pos + 1]);
        if opt_len < 2 || pos + opt_len > data_offset {
            break;
        }
        if kind == TCP_OPT_MSS && opt_len == usize::from(TCP_OPT_MSS_LEN) {
            let old_mss = u16::from_be_bytes([tcp[pos + 2], tcp[pos + 3]]);
            if old_mss <= target_mss {
                return false;
            }
            let new_bytes = target_mss.to_be_bytes();
            tcp[pos + 2] = new_bytes[0];
            tcp[pos + 3] = new_bytes[1];

            // RFC 1624 增量更新 TCP 校验和（2 字节网络序对齐替换；若选项非偶偏移，按字节位对齐折算）。
            let old_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
            let new_csum = if (pos + 2).is_multiple_of(2) {
                rfc1624_update_u16(old_csum, old_mss, target_mss)
            } else {
                rfc1624_update_u16(old_csum, old_mss.swap_bytes(), target_mss.swap_bytes())
            };
            let csum_bytes = new_csum.to_be_bytes();
            tcp[16] = csum_bytes[0];
            tcp[17] = csum_bytes[1];
            return true;
        }
        pos += opt_len;
    }
    false
}

fn find_ipv6_tcp_offset(packet: &[u8]) -> Option<usize> {
    if packet.len() < IPV6_HEADER_LEN + TCP_MIN_HEADER_LEN {
        return None;
    }
    let mut next_header = packet[6];
    let mut offset = IPV6_HEADER_LEN;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if next_header == IPPROTO_TCP {
            return (offset + TCP_MIN_HEADER_LEN <= packet.len()).then_some(offset);
        }
        match next_header {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 2 > packet.len() {
                    return None;
                }
                next_header = packet[offset];
                let hdr_len = (usize::from(packet[offset + 1]) + 1) * 8;
                offset = offset.checked_add(hdr_len)?;
            }
            // Fragment (44): 仅首片（Fragment Offset == 0）含 TCP 首部。
            44 => {
                if offset + 8 > packet.len() {
                    return None;
                }
                let frag_off = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) >> 3;
                if frag_off != 0 {
                    return None;
                }
                next_header = packet[offset];
                offset = offset.checked_add(8)?;
            }
            // Authentication Header (51) 受 ICV 完整性保护，严禁修改其后的 TCP 选项或校验和。
            _ => return None,
        }
        if offset > packet.len() {
            return None;
        }
    }
    None
}

/// RFC 1624 Eq. 3: `HC' = ~(~HC + ~m + m')`（按 16 位一补数加法折叠）。
#[inline]
fn rfc1624_update_u16(old_checksum: u16, old_value: u16, new_value: u16) -> u16 {
    let mut sum = u32::from(!old_checksum) + u32::from(!old_value) + u32::from(new_value);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn internet_checksum(chunks: &[&[u8]]) -> u16 {
        let mut sum = 0u32;
        let mut trailing: Option<u8> = None;
        for chunk in chunks {
            let mut idx = 0;
            if let Some(prev) = trailing.take() {
                if let Some(&first) = chunk.first() {
                    sum += u32::from(u16::from_be_bytes([prev, first]));
                    idx = 1;
                } else {
                    trailing = Some(prev);
                    continue;
                }
            }
            while idx + 1 < chunk.len() {
                sum += u32::from(u16::from_be_bytes([chunk[idx], chunk[idx + 1]]));
                idx += 2;
            }
            if idx < chunk.len() {
                trailing = Some(chunk[idx]);
            }
        }
        if let Some(last) = trailing {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ipv4_tcp_checksum(pkt: &[u8]) -> u16 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let tcp = &pkt[ihl..];
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&pkt[12..16]);
        pseudo[4..8].copy_from_slice(&pkt[16..20]);
        pseudo[9] = IPPROTO_TCP;
        pseudo[10..12].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        internet_checksum(&[&pseudo, tcp])
    }

    fn ipv6_tcp_checksum(pkt: &[u8], tcp_offset: usize) -> u16 {
        let tcp = &pkt[tcp_offset..];
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&pkt[8..24]);
        pseudo[16..32].copy_from_slice(&pkt[24..40]);
        pseudo[32..36].copy_from_slice(&(tcp.len() as u32).to_be_bytes());
        pseudo[39] = IPPROTO_TCP;
        internet_checksum(&[&pseudo, tcp])
    }

    fn build_ipv4_syn(mss: u16, leading_nops: usize) -> Vec<u8> {
        let opt_raw_len = leading_nops + 4;
        let opt_padded_len = (opt_raw_len + 3) & !3;
        let tcp_len = TCP_MIN_HEADER_LEN + opt_padded_len;
        let total_len = IPV4_MIN_HEADER_LEN + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let tcp = &mut pkt[IPV4_MIN_HEADER_LEN..];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = ((tcp_len / 4) as u8) << 4;
        tcp[13] = TCP_FLAG_SYN;
        for i in 0..leading_nops {
            tcp[TCP_MIN_HEADER_LEN + i] = TCP_OPT_NOP;
        }
        let mss_pos = TCP_MIN_HEADER_LEN + leading_nops;
        tcp[mss_pos] = TCP_OPT_MSS;
        tcp[mss_pos + 1] = TCP_OPT_MSS_LEN;
        tcp[mss_pos + 2..mss_pos + 4].copy_from_slice(&mss.to_be_bytes());
        let csum = ipv4_tcp_checksum(&pkt);
        pkt[IPV4_MIN_HEADER_LEN + 16..IPV4_MIN_HEADER_LEN + 18]
            .copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn clamps_ipv4_syn_both_even_and_odd_option_offsets_with_exact_checksum() {
        for leading_nops in [0, 1, 2, 3] {
            let mut pkt = build_ipv4_syn(1460, leading_nops);
            assert_eq!(ipv4_tcp_checksum(&pkt), 0);
            assert!(clamp_tcp_mss_in_place(&mut pkt, 1336));
            let mss_pos = IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN + leading_nops + 2;
            assert_eq!(u16::from_be_bytes([pkt[mss_pos], pkt[mss_pos + 1]]), 1296);
            assert_eq!(
                ipv4_tcp_checksum(&pkt),
                0,
                "checksum mismatch for leading_nops={leading_nops}"
            );
            // 二次调用不再修改。
            assert!(!clamp_tcp_mss_in_place(&mut pkt, 1336));
        }
    }

    #[test]
    fn clamps_ipv6_syn_with_extension_header_and_exact_checksum() {
        let tcp_len = TCP_MIN_HEADER_LEN + 4;
        let ext_len = 8;
        let total = IPV6_HEADER_LEN + ext_len + tcp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((ext_len + tcp_len) as u16).to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // Hop-by-Hop ext header -> next = TCP (6), len = 0 (8 bytes)
        pkt[IPV6_HEADER_LEN] = IPPROTO_TCP;
        pkt[IPV6_HEADER_LEN + 1] = 0;
        let tcp_off = IPV6_HEADER_LEN + ext_len;
        pkt[tcp_off + 12] = ((tcp_len / 4) as u8) << 4;
        pkt[tcp_off + 13] = TCP_FLAG_SYN | 0x10; // SYN-ACK
        pkt[tcp_off + 20] = TCP_OPT_MSS;
        pkt[tcp_off + 21] = TCP_OPT_MSS_LEN;
        pkt[tcp_off + 22..tcp_off + 24].copy_from_slice(&1440u16.to_be_bytes());
        let csum = ipv6_tcp_checksum(&pkt, tcp_off);
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ipv6_tcp_checksum(&pkt, tcp_off), 0);

        assert!(clamp_tcp_mss_in_place(&mut pkt, 1336));
        assert_eq!(
            u16::from_be_bytes([pkt[tcp_off + 22], pkt[tcp_off + 23]]),
            1276
        );
        assert_eq!(ipv6_tcp_checksum(&pkt, tcp_off), 0);
    }

    #[test]
    fn skips_non_syn_fragments_and_malformed_options() {
        let mut pkt = build_ipv4_syn(1460, 0);
        // 非首片分片必须跳过。
        pkt[7] = 1;
        assert!(!clamp_tcp_mss_in_place(&mut pkt, 1336));
        pkt[7] = 0;
        // 非 SYN 跳过。
        pkt[IPV4_MIN_HEADER_LEN + 13] = 0x10;
        assert!(!clamp_tcp_mss_in_place(&mut pkt, 1336));
        // 畸形选项长度 0 不死循环。
        pkt[IPV4_MIN_HEADER_LEN + 13] = TCP_FLAG_SYN;
        pkt[IPV4_MIN_HEADER_LEN + 20] = 8;
        pkt[IPV4_MIN_HEADER_LEN + 21] = 0;
        assert!(!clamp_tcp_mss_in_place(&mut pkt, 1336));
    }

    #[test]
    fn skips_ipv6_authentication_header_to_preserve_icv() {
        let tcp_len = TCP_MIN_HEADER_LEN + 4;
        let ah_len = 12; // (1 + 2) * 4
        let total = IPV6_HEADER_LEN + ah_len + tcp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((ah_len + tcp_len) as u16).to_be_bytes());
        pkt[6] = 51; // IPsec AH
        pkt[IPV6_HEADER_LEN] = IPPROTO_TCP;
        pkt[IPV6_HEADER_LEN + 1] = 1;
        let tcp_off = IPV6_HEADER_LEN + ah_len;
        pkt[tcp_off + 12] = ((tcp_len / 4) as u8) << 4;
        pkt[tcp_off + 13] = TCP_FLAG_SYN;
        pkt[tcp_off + 20] = TCP_OPT_MSS;
        pkt[tcp_off + 21] = TCP_OPT_MSS_LEN;
        pkt[tcp_off + 22..tcp_off + 24].copy_from_slice(&1440u16.to_be_bytes());
        let before = pkt.clone();

        assert!(!clamp_tcp_mss_in_place(&mut pkt, 1336));
        assert_eq!(pkt, before);
    }

    #[test]
    fn effective_overlay_mtu_accounts_for_encryption_and_fec() {
        let flags = Flags {
            mtu: 1380,
            enable_encryption: true,
            enable_udp_fec: false,
            ..Default::default()
        };
        assert_eq!(effective_overlay_mtu(&flags, false), 1352);
        assert_eq!(effective_overlay_mtu(&flags, true), 1336);
        assert_eq!(aligned_ipv4_mtu(1336), 1332);
    }
}
