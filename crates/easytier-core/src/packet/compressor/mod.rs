use std::{
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering},
};

#[cfg(feature = "zstd")]
use bytes::BytesMut;
use zerocopy::{FromBytes as _, IntoBytes as _};

#[cfg(feature = "zstd")]
use super::TAIL_RESERVED_SIZE;
use super::{
    COMPRESSOR_TAIL_SIZE, CompressorAlgo, CompressorTail, ZCPacket,
    flow::{FlowKey, parse_flow_key},
};

mod lzo;
mod zstd;

type Error = anyhow::Error;

/// 小于该字节数的包（如 TCP ACK / DNS / ICMP）不值得尝试压缩。
const MIN_COMPRESS_PAYLOAD_LEN: usize = 96;
/// 至少净节省该字节数（已扣除压缩尾部开销）才标记为已压缩。
const MIN_COMPRESS_SAVINGS_BYTES: usize = 16;

const FLOW_SKIP_SLOTS: usize = 256;
const INCOMPRESSIBLE_STREAK_THRESHOLD: u8 = 3;
const INCOMPRESSIBLE_SKIP_PACKETS: u8 = 16;

/// 定长无锁按流不可压缩跳过表（256 槽 × 4 B = 1 KiB），降低 TLS/QUIC/SSH/视频流压缩 CPU 开销。
struct FlowSkipTable {
    slots: [AtomicU32; FLOW_SKIP_SLOTS],
}

impl FlowSkipTable {
    const fn new() -> Self {
        Self {
            slots: [const { AtomicU32::new(0) }; FLOW_SKIP_SLOTS],
        }
    }

    #[inline]
    fn pack(tag: u16, streak: u8, skip_remaining: u8) -> u32 {
        (tag as u32) | ((streak as u32) << 16) | ((skip_remaining as u32) << 24)
    }

    #[inline]
    fn unpack(val: u32) -> (u16, u8, u8) {
        (val as u16, (val >> 16) as u8, (val >> 24) as u8)
    }

    /// 返回 `true` 表示该流处于不可压缩跳过窗口内，应跳过本次压缩尝试。
    fn should_skip(&self, hash: u32) -> bool {
        let slot = &self.slots[(hash as usize) & (FLOW_SKIP_SLOTS - 1)];
        let tag = (hash >> 16) as u16;
        let cur = slot.load(Ordering::Relaxed);
        let (cur_tag, streak, skip_remaining) = Self::unpack(cur);
        if cur_tag != tag || skip_remaining == 0 {
            return false;
        }
        let next = Self::pack(tag, streak, skip_remaining - 1);
        let _ = slot.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed);
        true
    }

    fn record_probe(&self, hash: u32, compressed: bool) {
        let slot = &self.slots[(hash as usize) & (FLOW_SKIP_SLOTS - 1)];
        let tag = (hash >> 16) as u16;
        if compressed {
            slot.store(Self::pack(tag, 0, 0), Ordering::Relaxed);
            return;
        }
        let cur = slot.load(Ordering::Relaxed);
        let (cur_tag, streak, _) = Self::unpack(cur);
        let next_streak = if cur_tag == tag {
            streak.saturating_add(1)
        } else {
            1
        };
        let next_skip = if next_streak >= INCOMPRESSIBLE_STREAK_THRESHOLD {
            INCOMPRESSIBLE_SKIP_PACKETS
        } else {
            0
        };
        slot.store(Self::pack(tag, next_streak, next_skip), Ordering::Relaxed);
    }
}

static FLOW_SKIP_TABLE: FlowSkipTable = FlowSkipTable::new();

fn hash_flow_key(key: &FlowKey) -> u32 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    match key.src.ip() {
        IpAddr::V4(ip) => mix(&mut h, &ip.octets()),
        IpAddr::V6(ip) => mix(&mut h, &ip.octets()),
    }
    mix(&mut h, &key.src.port().to_ne_bytes());
    match key.dst.ip() {
        IpAddr::V4(ip) => mix(&mut h, &ip.octets()),
        IpAddr::V6(ip) => mix(&mut h, &ip.octets()),
    }
    mix(&mut h, &key.dst.port().to_ne_bytes());
    mix(&mut h, &[key.protocol]);
    ((h >> 32) ^ h) as u32
}

pub(crate) fn decompressed_size_limit(compressed_len: usize) -> usize {
    compressed_len.saturating_mul(32).max(64 * 1024)
}

#[cfg(feature = "zstd")]
fn ensure_declared_decompressed_len(
    compressed_len: usize,
    expected_len: usize,
) -> anyhow::Result<()> {
    let limit = decompressed_size_limit(compressed_len);
    anyhow::ensure!(
        expected_len <= limit,
        "Declared decompressed length {expected_len} exceeds limit {limit}"
    );
    Ok(())
}

fn apply_compressed_payload(
    zc_packet: &mut ZCPacket,
    payload_offset: usize,
    compressed: &[u8],
    tail: &CompressorTail,
) {
    zc_packet
        .mut_peer_manager_header()
        .expect("peer manager header verified on entry")
        .set_compressed(true);
    zc_packet.mut_inner().truncate(payload_offset);
    zc_packet.mut_inner().extend_from_slice(compressed);
    zc_packet.mut_inner().extend_from_slice(tail.as_bytes());
}

pub struct DefaultCompressor {}

impl Default for DefaultCompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultCompressor {
    pub fn new() -> Self {
        DefaultCompressor {}
    }

    pub(crate) fn compress(
        &self,
        zc_packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
    ) -> Result<(), Error> {
        self.compress_with_skip_table(zc_packet, compress_algo, &FLOW_SKIP_TABLE)
    }

    fn compress_with_skip_table(
        &self,
        zc_packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
        flow_skip: &FlowSkipTable,
    ) -> Result<(), Error> {
        if matches!(compress_algo, CompressorAlgo::None) {
            return Ok(());
        }

        let pm_header = zc_packet
            .peer_manager_header()
            .ok_or_else(|| anyhow::anyhow!("Packet missing peer manager header"))?;
        if pm_header.is_compressed() {
            return Ok(());
        }

        let original_len = pm_header.len.get() as usize;
        if original_len < MIN_COMPRESS_PAYLOAD_LEN {
            return Ok(());
        }

        let flow_hash = zc_packet
            .flow_key
            .or_else(|| parse_flow_key(zc_packet))
            .map(|key| hash_flow_key(&key));
        if let Some(hash) = flow_hash
            && flow_skip.should_skip(hash)
        {
            return Ok(());
        }

        let tail = CompressorTail::new(compress_algo);
        let payload_offset = zc_packet.payload_offset();
        let compressed = match compress_algo {
            CompressorAlgo::ZstdDefault => {
                let compressed_len = zstd::compress_to_scratch(zc_packet.payload(), compress_algo)?;
                if compressed_len + COMPRESSOR_TAIL_SIZE + MIN_COMPRESS_SAVINGS_BYTES
                    <= original_len
                {
                    zstd::with_scratch(|buf| {
                        apply_compressed_payload(zc_packet, payload_offset, buf, &tail);
                    });
                    true
                } else {
                    false
                }
            }
            CompressorAlgo::Lzo => {
                let buf = lzo::compress(zc_packet.payload(), compress_algo)?;
                if buf.len() + COMPRESSOR_TAIL_SIZE + MIN_COMPRESS_SAVINGS_BYTES <= original_len {
                    apply_compressed_payload(zc_packet, payload_offset, &buf, &tail);
                    true
                } else {
                    false
                }
            }
            CompressorAlgo::None => false,
        };
        if let Some(hash) = flow_hash {
            flow_skip.record_probe(hash, compressed);
        }
        Ok(())
    }

    pub(crate) fn decompress_packet(zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet
            .peer_manager_header()
            .ok_or_else(|| anyhow::anyhow!("Packet missing peer manager header"))?;
        if !pm_header.is_compressed() {
            return Ok(());
        }

        let payload_len = zc_packet.payload().len();
        if payload_len < COMPRESSOR_TAIL_SIZE {
            return Err(anyhow::anyhow!("Packet too short: {}", payload_len));
        }

        let text_len = payload_len - COMPRESSOR_TAIL_SIZE;

        let tail = CompressorTail::ref_from_suffix(zc_packet.payload())
            .expect("payload length verified >= COMPRESSOR_TAIL_SIZE")
            .1
            .clone();

        let algo = tail
            .get_algo()
            .ok_or(anyhow::anyhow!("Unknown algo: {:?}", tail))?;

        let expected_len = pm_header.len.get() as usize;
        let payload_offset = zc_packet.payload_offset();

        if matches!(algo, CompressorAlgo::ZstdDefault) {
            if !zstd::AVAILABLE {
                return Err(super::CompressionUnavailableError(algo).into());
            }
            #[cfg(feature = "zstd")]
            {
                ensure_declared_decompressed_len(text_len, expected_len)?;
                let alloc_cap = payload_offset
                    .checked_add(expected_len)
                    .and_then(|n| n.checked_add(TAIL_RESERVED_SIZE))
                    .ok_or_else(|| anyhow::anyhow!("Decompressed packet size overflow"))?;
                let mut out = BytesMut::with_capacity(alloc_cap);
                out.extend_from_slice(&zc_packet.mut_inner()[..payload_offset]);
                let actual_len = zstd::decompress_into_uninit(
                    &zc_packet.payload()[..text_len],
                    algo,
                    expected_len,
                    &mut out.spare_capacity_mut()[..expected_len],
                )?;
                if actual_len != expected_len {
                    anyhow::bail!(
                        "Decompressed length mismatch: decompressed len {} != pm header len {}",
                        actual_len,
                        expected_len
                    );
                }
                // SAFETY: `zstd::decompress_into_uninit` succeeded and initialized exactly
                // `actual_len` (== `expected_len`) bytes starting at `out.len()` (`payload_offset`),
                // which fits within the pre-allocated capacity.
                unsafe {
                    out.set_len(payload_offset + actual_len);
                }
                *zc_packet.mut_inner() = out;
                zc_packet
                    .mut_peer_manager_header()
                    .expect("peer manager header verified on entry")
                    .set_compressed(false);
                return Ok(());
            }
        }

        let buf = Self::decompress_raw(&zc_packet.payload()[..text_len], algo, expected_len)?;

        if buf.len() != expected_len {
            anyhow::bail!(
                "Decompressed length mismatch: decompressed len {} != pm header len {}",
                buf.len(),
                expected_len
            );
        }

        zc_packet
            .mut_peer_manager_header()
            .expect("peer manager header verified on entry")
            .set_compressed(false);

        zc_packet.mut_inner().truncate(payload_offset);
        zc_packet.mut_inner().extend_from_slice(&buf);

        Ok(())
    }

    pub async fn compress_raw(
        &self,
        data: &[u8],
        compress_algo: CompressorAlgo,
    ) -> Result<Vec<u8>, Error> {
        match compress_algo {
            CompressorAlgo::ZstdDefault => zstd::compress(data, compress_algo),
            CompressorAlgo::Lzo => lzo::compress(data, compress_algo),
            CompressorAlgo::None => Ok(data.to_vec()),
        }
    }

    fn decompress_raw(
        data: &[u8],
        compress_algo: CompressorAlgo,
        max_output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        decompress_payload(
            data,
            compress_algo,
            max_output_len.min(decompressed_size_limit(data.len())),
        )
    }
}

pub(crate) fn decompress_payload(
    data: &[u8],
    algo: CompressorAlgo,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    match algo {
        CompressorAlgo::ZstdDefault => zstd::decompress(data, algo, limit),
        CompressorAlgo::Lzo => lzo::decompress(data, algo, limit),
        CompressorAlgo::None => {
            anyhow::ensure!(
                data.len() <= limit,
                "uncompressed payload exceeds limit {limit}"
            );
            Ok(data.to_vec())
        }
    }
}

pub(super) fn zstd_available() -> bool {
    zstd::AVAILABLE
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_compress_algo(compress_algo: CompressorAlgo) {
        let text = vec![b'a'; 4096];
        let mut packet = ZCPacket::new_with_payload(&text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        println!(
            "Uncompressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );

        compressor.compress(&mut packet, compress_algo).unwrap();
        println!(
            "Compressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );
        assert!(packet.peer_manager_header().unwrap().is_compressed());

        DefaultCompressor::decompress_packet(&mut packet).unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_short_text_compress_algo(compress_algo: CompressorAlgo) {
        let text = b"1234";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        // 短文本的压缩结果没有体积优势。
        compressor.compress(&mut packet, compress_algo).unwrap();
        assert!(!packet.peer_manager_header().unwrap().is_compressed());

        DefaultCompressor::decompress_packet(&mut packet).unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_compress() {
        test_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn skips_payloads_below_min_length_and_low_savings() {
        let compressor = DefaultCompressor::new();
        let table = FlowSkipTable::new();

        // 95 字节高度可压缩载荷低于 96 B 阈值，应直接跳过。
        let short_payload = vec![b'a'; MIN_COMPRESS_PAYLOAD_LEN - 1];
        let mut short_pkt = ZCPacket::new_with_payload(&short_payload);
        short_pkt.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
        compressor
            .compress_with_skip_table(&mut short_pkt, CompressorAlgo::ZstdDefault, &table)
            .unwrap();
        assert!(!short_pkt.peer_manager_header().unwrap().is_compressed());

        // 96 字节高度可压缩载荷应被压缩。
        let min_payload = vec![b'a'; MIN_COMPRESS_PAYLOAD_LEN];
        let mut min_pkt = ZCPacket::new_with_payload(&min_payload);
        min_pkt.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
        compressor
            .compress_with_skip_table(&mut min_pkt, CompressorAlgo::ZstdDefault, &table)
            .unwrap();
        assert!(min_pkt.peer_manager_header().unwrap().is_compressed());
        DefaultCompressor::decompress_packet(&mut min_pkt).unwrap();
        assert_eq!(min_pkt.payload(), min_payload);
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn adaptive_flow_skip_bypasses_incompressible_ip_flows_and_reprobes() {
        let compressor = DefaultCompressor::new();
        let table = FlowSkipTable::new();

        let make_ipv4_tcp_packet = |body: &[u8]| {
            let total_len = (40 + body.len()) as u16;
            let mut bytes = vec![0u8; total_len as usize];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&total_len.to_be_bytes());
            bytes[9] = 6; // TCP
            bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
            bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
            bytes[20..24].copy_from_slice(&[0x12, 0x34, 0x01, 0xbb]);
            bytes[40..].copy_from_slice(body);
            let mut pkt = ZCPacket::new_with_payload(&bytes);
            pkt.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
            pkt
        };

        // 构造伪随机不可压缩载荷（如 TLS/QUIC 密文）。
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut high_entropy = vec![0u8; 512];
        for byte in &mut high_entropy {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 56) as u8;
        }

        // 连续 3 次探测不可压缩后进入跳过窗口。
        for _ in 0..INCOMPRESSIBLE_STREAK_THRESHOLD {
            let mut pkt = make_ipv4_tcp_packet(&high_entropy);
            compressor
                .compress_with_skip_table(&mut pkt, CompressorAlgo::ZstdDefault, &table)
                .unwrap();
            assert!(!pkt.peer_manager_header().unwrap().is_compressed());
        }

        // 接下来 16 个包即使载荷变为全零也应被直接跳过（证明零压缩 CPU 开销）。
        let compressible = vec![b'z'; 512];
        for _ in 0..INCOMPRESSIBLE_SKIP_PACKETS {
            let mut pkt = make_ipv4_tcp_packet(&compressible);
            compressor
                .compress_with_skip_table(&mut pkt, CompressorAlgo::ZstdDefault, &table)
                .unwrap();
            assert!(!pkt.peer_manager_header().unwrap().is_compressed());
        }

        // 第 17 个包触发重探测，发现可压缩后立即恢复压缩。
        let mut reprobe = make_ipv4_tcp_packet(&compressible);
        compressor
            .compress_with_skip_table(&mut reprobe, CompressorAlgo::ZstdDefault, &table)
            .unwrap();
        assert!(reprobe.peer_manager_header().unwrap().is_compressed());
        DefaultCompressor::decompress_packet(&mut reprobe).unwrap();
        assert_eq!(&reprobe.payload()[40..], compressible.as_slice());
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn zstd_decompress_raw_uses_frame_content_size_and_enforces_limit() {
        let compressor = DefaultCompressor::new();
        let text = vec![b'a'; 64 * 1024];
        let compressed = compressor
            .compress_raw(&text, CompressorAlgo::ZstdDefault)
            .await
            .unwrap();
        let restored =
            DefaultCompressor::decompress_raw(&compressed, CompressorAlgo::ZstdDefault, usize::MAX)
                .unwrap();
        assert_eq!(restored, text);
        assert!(
            DefaultCompressor::decompress_raw(
                &compressed,
                CompressorAlgo::ZstdDefault,
                text.len() - 1
            )
            .is_err()
        );

        let oversized = vec![b'a'; 64 * 1024 + 1];
        let oversized_compressed = compressor
            .compress_raw(&oversized, CompressorAlgo::ZstdDefault)
            .await
            .unwrap();
        assert!(
            DefaultCompressor::decompress_raw(
                &oversized_compressed,
                CompressorAlgo::ZstdDefault,
                usize::MAX
            )
            .is_err()
        );
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn zstd_packet_checks_declared_length_and_output_limit() {
        let compressor = DefaultCompressor::new();
        for (size, declared_len, valid) in [
            (4096, 4095, false),
            (4096, 4097, false),
            (65536, 65536, true),
            (65537, 65537, false),
            (4096, u32::MAX, false),
        ] {
            let payload = vec![b'a'; size];
            let mut packet = ZCPacket::new_with_payload(&payload);
            packet.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
            compressor
                .compress(&mut packet, CompressorAlgo::ZstdDefault)
                .unwrap();
            let header = packet.mut_peer_manager_header().unwrap();
            assert!(header.is_compressed());
            header.len.set(declared_len);

            let result = DefaultCompressor::decompress_packet(&mut packet);
            if valid {
                result.unwrap();
                assert_eq!(packet.payload(), payload);
            } else {
                assert!(result.is_err());
                assert!(packet.peer_manager_header().unwrap().is_compressed());
            }
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_thread_local_scratch_grows_across_increasing_packet_sizes() {
        // 专有线程确保从空 SCRATCH 起步，验证 0 < cap < bound <= 2*cap 时不会因 reserve 参数不足报错。
        std::thread::spawn(|| {
            let compressor = DefaultCompressor::new();
            let mut prev = 0x1234_5678u32;
            for size in [120usize, 300, 520, 900, 1400, 2800] {
                let mut payload = Vec::with_capacity(size);
                for _ in 0..size {
                    prev = prev.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    payload.push((prev >> 24) as u8);
                }
                let mut packet = ZCPacket::new_with_payload(&payload);
                packet.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
                compressor
                    .compress(&mut packet, CompressorAlgo::ZstdDefault)
                    .unwrap();
            }
        })
        .join()
        .unwrap();
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn zstd_decompress_raw_supports_concatenated_multi_frame_input() {
        let compressor = DefaultCompressor::new();
        let part1 = vec![b'a'; 1024];
        let part2 = vec![b'b'; 2048];
        let mut combined = compressor
            .compress_raw(&part1, CompressorAlgo::ZstdDefault)
            .await
            .unwrap();
        combined.extend_from_slice(
            &compressor
                .compress_raw(&part2, CompressorAlgo::ZstdDefault)
                .await
                .unwrap(),
        );

        let decompressed =
            DefaultCompressor::decompress_raw(&combined, CompressorAlgo::ZstdDefault, usize::MAX)
                .unwrap();
        let mut expected = part1;
        expected.extend_from_slice(&part2);
        assert_eq!(decompressed, expected);
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_compress() {
        test_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn unavailable_zstd_returns_an_explicit_error() {
        let error = DefaultCompressor::new()
            .compress_raw(b"payload", CompressorAlgo::ZstdDefault)
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "compression algorithm is unavailable in this build: ZstdDefault"
        );
    }

    #[cfg(not(feature = "lzo"))]
    #[tokio::test]
    async fn unavailable_lzo_returns_an_explicit_error() {
        let compressor = DefaultCompressor::new();
        for result in [
            compressor
                .compress_raw(b"payload", CompressorAlgo::Lzo)
                .await,
            DefaultCompressor::decompress_raw(b"payload", CompressorAlgo::Lzo, usize::MAX),
        ] {
            assert_eq!(
                result.unwrap_err().to_string(),
                "compression algorithm is unavailable in this build: Lzo"
            );
        }
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_decompress_output_limit() {
        let compressor = DefaultCompressor::new();
        for size in [64 * 1024, 64 * 1024 + 1] {
            let text = vec![b'a'; size];
            let compressed = compressor
                .compress_raw(&text, CompressorAlgo::Lzo)
                .await
                .unwrap();
            assert!(compressed.len() * 32 < 64 * 1024);

            let result =
                DefaultCompressor::decompress_raw(&compressed, CompressorAlgo::Lzo, usize::MAX);
            if size == 64 * 1024 {
                assert_eq!(result.unwrap(), text);
            } else {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<lzokay_native::Error>(),
                    Some(lzokay_native::Error::OutputOverrun)
                ));
            }
        }
    }
}
