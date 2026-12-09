use std::{collections::BTreeMap, pin::Pin};

use futures::{Stream, TryStreamExt as _};
use prost::{Message as _, length_delimiter_len};

use crate::{
    config::PeerId,
    packet::{CompressorAlgo, PacketType, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
    proto::{
        common::{CompressionAlgoPb, RpcCompressionInfo, RpcDescriptor, RpcPacket},
        rpc_types::error::Error,
    },
    tunnel::{TunnelError, ZCPacketStream},
};

use super::RpcTransactId;

const RPC_PACKET_UDP_PAYLOAD_BUDGET: usize = 1300;

pub(crate) fn accepted_compression_algo() -> CompressionAlgoPb {
    if CompressorAlgo::ZstdDefault.is_available() {
        CompressionAlgoPb::Zstd
    } else {
        CompressionAlgoPb::None
    }
}

fn try_compress_payload(
    accepted_compression_algo: CompressionAlgoPb,
    content: &[u8],
) -> Result<Option<(Vec<u8>, CompressionAlgoPb)>, Error> {
    let algo = CompressorAlgo::try_from(accepted_compression_algo)
        .ok()
        .filter(|algo| algo.is_available())
        .unwrap_or(CompressorAlgo::None);
    if algo == CompressorAlgo::None {
        return Ok(None);
    }
    let compressed = crate::packet::compressor::DefaultCompressor::new()
        .compress_raw(content, algo)
        .map_err(Error::from)?;
    // 对端只通告算法，发送时须兼容仍执行 32 倍上限的接收端。
    if compressed.len() >= content.len()
        || content.len() > crate::packet::compressor::decompressed_size_limit(compressed.len())
    {
        Ok(None)
    } else {
        Ok(Some((
            compressed,
            CompressionAlgoPb::try_from(algo).expect("CompressorAlgo should map to protobuf"),
        )))
    }
}

/// 根据协商的压缩能力压缩 RPC 内容。
pub async fn compress_packet(
    accepted_compression_algo: CompressionAlgoPb,
    content: &[u8],
) -> Result<(Vec<u8>, CompressionAlgoPb), Error> {
    if content.len() > MAX_RPC_MERGER_BYTES {
        return Err(Error::MalformatRpcPacket(
            "RPC message exceeds reassembly limits".into(),
        ));
    }
    Ok(try_compress_payload(accepted_compression_algo, content)?
        .unwrap_or_else(|| (content.to_vec(), CompressionAlgoPb::None)))
}

pub(super) fn flatten_zc_batch_stream(
    stream: Pin<Box<dyn ZCPacketStream>>,
) -> impl Stream<Item = Result<ZCPacket, TunnelError>> {
    stream
        .map_ok(|packet| futures::stream::iter(packet.into_batch().map(Ok::<_, TunnelError>)))
        .try_flatten()
}

pub(super) fn decode_checked_rpc_packet(
    packet: &ZCPacket,
    expect_request: bool,
) -> Option<(RpcPacket, Option<PeerId>)> {
    let outer_header = packet
        .peer_manager_header()
        .map(|hdr| (hdr.from_peer_id.get(), hdr.to_peer_id.get()));
    let rpc_packet = match RpcPacket::decode(packet.payload()) {
        Err(err) => {
            tracing::error!(?err, "Failed to decode packet");
            return None;
        }
        Ok(packet) => packet,
    };

    if let Some((outer_from, outer_to)) = outer_header
        && (rpc_packet.from_peer != outer_from || rpc_packet.to_peer != outer_to)
    {
        let kind = if expect_request {
            "request"
        } else {
            "response"
        };
        tracing::warn!(
            outer_from,
            outer_to,
            rpc_from = rpc_packet.from_peer,
            rpc_to = rpc_packet.to_peer,
            transaction_id = rpc_packet.transaction_id,
            "dropping RPC {kind} with mismatched outer peer header"
        );
        return None;
    }

    if rpc_packet.is_request != expect_request {
        let expected = if expect_request {
            "request"
        } else {
            "response"
        };
        tracing::warn!(
            transaction_id = rpc_packet.transaction_id,
            "Received non-{expected} packet"
        );
        return None;
    }

    Some((rpc_packet, outer_header.map(|(outer_from, _)| outer_from)))
}

/// 解压收到的 RPC 内容。
pub async fn decompress_packet(
    compression_algo: CompressionAlgoPb,
    content: &[u8],
) -> Result<Vec<u8>, Error> {
    let algo = CompressorAlgo::try_from(compression_algo).map_err(anyhow::Error::from)?;
    crate::packet::compressor::decompress_payload(
        content,
        algo,
        rpc_decompressed_size_limit(content.len()),
    )
    .map_err(Error::from)
}

fn rpc_decompressed_size_limit(compressed_len: usize) -> usize {
    compressed_len
        .saturating_mul(256)
        .clamp(64 * 1024, MAX_RPC_MERGER_BYTES)
}

pub(super) async fn decode_rpc_body(
    info: Option<RpcCompressionInfo>,
    body: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let algo = info.map_or(CompressionAlgoPb::None, |info| info.algo());
    if algo == CompressionAlgoPb::None {
        if body.len() > MAX_RPC_MERGER_BYTES {
            return Err(Error::MalformatRpcPacket(
                "RPC message exceeds reassembly limits".into(),
            ));
        }
        return Ok(body);
    }
    decompress_packet(algo, &body).await
}

const MAX_RPC_PIECES: u32 = 32 * 1024;
const MAX_RPC_MERGER_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
struct MergerIdentity {
    from_peer: PeerId,
    transaction_id: RpcTransactId,
    total_pieces: u32,
}

pub(crate) struct PacketMerger {
    identity: Option<MergerIdentity>,
    header_piece: Option<RpcPacket>,
    pieces: BTreeMap<u32, Vec<u8>>,
    total_body_bytes: usize,
    created_at: crate::foundation::time::Instant,
    last_updated: crate::foundation::time::Instant,
}

impl Default for PacketMerger {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) enum FastPathPacket {
    Ready(RpcPacket),
    Fragment(RpcPacket),
    MissingDescriptor(RpcPacket),
}

impl PacketMerger {
    pub fn new() -> Self {
        let now = crate::foundation::time::Instant::now();
        Self {
            identity: None,
            header_piece: None,
            pieces: BTreeMap::new(),
            total_body_bytes: 0,
            created_at: now,
            last_updated: now,
        }
    }

    pub(crate) fn try_fast_path(rpc_packet: RpcPacket) -> FastPathPacket {
        let total_pieces = rpc_packet.total_pieces;
        let piece_idx = rpc_packet.piece_idx;
        if (total_pieces == 0 || total_pieces == 1) && piece_idx == 0 {
            if total_pieces == 1 && rpc_packet.descriptor.is_none() {
                return FastPathPacket::MissingDescriptor(rpc_packet);
            }
            return FastPathPacket::Ready(rpc_packet);
        }
        FastPathPacket::Fragment(rpc_packet)
    }

    fn reset(&mut self, identity: MergerIdentity, now: crate::foundation::time::Instant) {
        self.identity = Some(identity);
        self.header_piece = None;
        self.pieces.clear();
        self.total_body_bytes = 0;
        self.created_at = now;
        self.last_updated = now;
    }

    fn try_merge_pieces(&mut self) -> Option<RpcPacket> {
        let identity = self.identity?;
        if self.pieces.len() != identity.total_pieces as usize {
            return None;
        }
        let mut tmpl_packet = self.header_piece.take()?;
        let mut body = Vec::with_capacity(self.total_body_bytes);
        for (_, piece_body) in std::mem::take(&mut self.pieces) {
            body.extend_from_slice(&piece_body);
        }
        self.identity = None;
        self.total_body_bytes = 0;

        tmpl_packet.total_pieces = 1;
        tmpl_packet.piece_idx = 0;
        tmpl_packet.body = body;

        Some(tmpl_packet)
    }

    pub fn feed(&mut self, mut rpc_packet: RpcPacket) -> Result<Option<RpcPacket>, Error> {
        let total_pieces = rpc_packet.total_pieces;
        let piece_idx = rpc_packet.piece_idx;

        if total_pieces == 0 && piece_idx == 0 {
            return Ok(Some(rpc_packet));
        }

        if piece_idx == 0 && rpc_packet.descriptor.is_none() {
            return Err(Error::MalformatRpcPacket(
                "descriptor is missing".to_owned(),
            ));
        }

        if total_pieces > MAX_RPC_PIECES || total_pieces == 0 {
            return Err(Error::MalformatRpcPacket(format!(
                "total_pieces is invalid: {}",
                total_pieces
            )));
        }

        if piece_idx >= total_pieces {
            return Err(Error::MalformatRpcPacket(
                "piece_idx >= total_pieces".to_owned(),
            ));
        }

        if total_pieces == 1 {
            return Ok(Some(rpc_packet));
        }

        let now = crate::foundation::time::Instant::now();
        let identity = MergerIdentity {
            from_peer: rpc_packet.from_peer,
            transaction_id: rpc_packet.transaction_id,
            total_pieces,
        };
        if self.identity != Some(identity) {
            tracing::trace!(
                from_peer = identity.from_peer,
                transaction_id = identity.transaction_id,
                total_pieces,
                "started RPC reassembly"
            );
            self.reset(identity, now);
        }

        let new_len = rpc_packet.body.len();
        let existing_len = self.pieces.get(&piece_idx).map_or(0, Vec::len);
        let next_total_bytes = self
            .total_body_bytes
            .saturating_sub(existing_len)
            .saturating_add(new_len);
        if next_total_bytes > MAX_RPC_MERGER_BYTES {
            return Err(Error::MalformatRpcPacket(format!(
                "merged packet exceeds limit: {} > {}",
                next_total_bytes, MAX_RPC_MERGER_BYTES
            )));
        }

        let piece_body = std::mem::take(&mut rpc_packet.body);
        if piece_idx == 0 {
            self.header_piece = Some(rpc_packet);
        }
        self.pieces.insert(piece_idx, piece_body);
        self.total_body_bytes = next_total_bytes;
        self.last_updated = now;

        Ok(self.try_merge_pieces())
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        self.total_body_bytes
    }

    pub(crate) fn last_updated(&self) -> crate::foundation::time::Instant {
        self.last_updated
    }

    pub(crate) fn created_at(&self) -> crate::foundation::time::Instant {
        self.created_at
    }
}

/// 构造一组 RPC 传输包需要的元数据。
pub struct BuildRpcPacketArgs<'a> {
    /// 发送方节点标识。
    pub from_peer: PeerId,
    /// 接收方节点标识。
    pub to_peer: PeerId,
    /// 请求的服务及方法描述。
    pub rpc_desc: RpcDescriptor,
    /// 关联请求和响应的事务编号。
    pub transaction_id: RpcTransactId,
    /// 指示消息是否为请求。
    pub is_req: bool,
    /// 待封装的 RPC 内容。
    pub content: &'a [u8],
    /// 用于追踪调用的标识。
    pub trace_id: i32,
    /// 协商出的压缩信息。
    pub compression_info: RpcCompressionInfo,
}

fn udp_rpc_tunnel_overhead() -> usize {
    ZCPacketType::UDP.get_packet_offsets().payload_offset + TAIL_RESERVED_SIZE
}

fn max_rpc_packet_encoded_len_for_udp() -> usize {
    RPC_PACKET_UDP_PAYLOAD_BUDGET.saturating_sub(udp_rpc_tunnel_overhead())
}

fn build_rpc_piece(
    args: &BuildRpcPacketArgs<'_>,
    total_pieces: u32,
    piece_idx: u32,
    body: &[u8],
) -> RpcPacket {
    RpcPacket {
        from_peer: args.from_peer,
        to_peer: args.to_peer,
        descriptor: if piece_idx == 0
            || args.compression_info.algo == CompressionAlgoPb::None as i32
        {
            Some(args.rpc_desc.clone())
        } else {
            None
        },
        is_request: args.is_req,
        total_pieces,
        piece_idx,
        transaction_id: args.transaction_id,
        body: body.to_vec(),
        trace_id: args.trace_id,
        compression_info: if piece_idx == 0 {
            Some(args.compression_info)
        } else {
            None
        },
    }
}

/// RPC 分片封装失败的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RpcPacketBuildError {
    /// 消息长度或分片数量超过重组上限。
    #[error("RPC message exceeds reassembly limits")]
    MessageTooLarge,
    /// 元数据超过单个分片能承载的大小。
    #[error("RPC metadata exceeds fragment budget")]
    MetadataTooLarge,
}

fn piece_capacity(base_len: usize, max_encoded_len: usize) -> Result<usize, RpcPacketBuildError> {
    let budget = max_encoded_len.saturating_sub(base_len);
    // body 的字段标签和变长长度前缀也占帧预算。
    let capacity = budget.saturating_sub(1 + length_delimiter_len(budget));
    if capacity == 0 {
        return Err(RpcPacketBuildError::MetadataTooLarge);
    }
    Ok(capacity)
}

pub(super) struct EncodeRpcPacketArgs {
    pub from_peer: PeerId,
    pub to_peer: PeerId,
    pub rpc_desc: RpcDescriptor,
    pub transaction_id: RpcTransactId,
    pub is_req: bool,
    pub trace_id: i32,
    pub peer_accepted_algo: CompressionAlgoPb,
    pub raw_body: Vec<u8>,
}

pub(super) fn encode_rpc_packets(
    args: EncodeRpcPacketArgs,
) -> Result<Vec<ZCPacket>, RpcPacketBuildError> {
    if args.raw_body.len() > MAX_RPC_MERGER_BYTES {
        return Err(RpcPacketBuildError::MessageTooLarge);
    }
    let (content, algo) = match try_compress_payload(args.peer_accepted_algo, &args.raw_body) {
        Ok(Some(res)) => res,
        Ok(None) => (args.raw_body, CompressionAlgoPb::None),
        Err(err) => {
            let kind = if args.is_req { "request" } else { "response" };
            tracing::warn!(?err, "RPC {kind} compression failed, sending uncompressed");
            (args.raw_body, CompressionAlgoPb::None)
        }
    };
    try_build_rpc_packet(BuildRpcPacketArgs {
        from_peer: args.from_peer,
        to_peer: args.to_peer,
        rpc_desc: args.rpc_desc,
        transaction_id: args.transaction_id,
        is_req: args.is_req,
        content: &content,
        trace_id: args.trace_id,
        compression_info: RpcCompressionInfo {
            algo: algo.into(),
            accepted_algo: accepted_compression_algo().into(),
        },
    })
}

/// 封装 RPC 分片，消息或描述符超过传输预算时返回具体原因。
pub fn try_build_rpc_packet(
    args: BuildRpcPacketArgs<'_>,
) -> Result<Vec<ZCPacket>, RpcPacketBuildError> {
    let max_len = max_rpc_packet_encoded_len_for_udp();
    if args.content.len() > MAX_RPC_MERGER_BYTES {
        return Err(RpcPacketBuildError::MessageTooLarge);
    }
    if args.rpc_desc.encoded_len() > max_len {
        return Err(RpcPacketBuildError::MetadataTooLarge);
    }
    let single = build_rpc_piece(&args, 1, 0, &[]);
    let base = single.encoded_len();
    let single_body_room = max_len.saturating_sub(base);
    let fits_single = base <= max_len
        && (args.content.is_empty()
            || args
                .content
                .len()
                .saturating_add(1 + length_delimiter_len(args.content.len()))
                <= single_body_room);
    let (first, rest) = if fits_single {
        (args.content, &[][..])
    } else {
        let first_capacity = piece_capacity(
            build_rpc_piece(&args, MAX_RPC_PIECES, 0, &[]).encoded_len(),
            max_len,
        )?;
        args.content
            .split_at(first_capacity.min(args.content.len()))
    };
    let rest_capacity = if rest.is_empty() {
        1
    } else {
        piece_capacity(
            build_rpc_piece(&args, MAX_RPC_PIECES, MAX_RPC_PIECES - 1, &[]).encoded_len(),
            max_len,
        )?
    };
    let count = 1 + rest.len().div_ceil(rest_capacity);
    if count > MAX_RPC_PIECES as usize {
        return Err(RpcPacketBuildError::MessageTooLarge);
    }
    let packet_type = if args.is_req {
        PacketType::RpcReq
    } else {
        PacketType::RpcResp
    };
    let mut packets = Vec::with_capacity(count);
    for (idx, body) in std::iter::once(first)
        .chain(rest.chunks(rest_capacity))
        .enumerate()
    {
        let piece = build_rpc_piece(&args, count as u32, idx as u32, body);
        let mut packet = ZCPacket::with_payload_capacity(piece.encoded_len());
        piece
            .encode(packet.mut_inner())
            .expect("BytesMut grows to fit encoded RpcPacket");
        packet.fill_peer_manager_hdr(args.from_peer, args.to_peer, packet_type as u8);
        packets.push(packet);
    }
    Ok(packets)
}

#[cfg(test)]
mod tests {
    use crate::proto::common::CompressionAlgoPb;

    use super::accepted_compression_algo;
    #[cfg(not(feature = "zstd"))]
    use super::compress_packet;

    #[test]
    fn fragment_budget_and_reassembly_agree() {
        use super::*;
        for len in [0, 1, 127, 128, 1200, 1300, 4096] {
            let content = vec![42; len];
            let mut args = BuildRpcPacketArgs {
                from_peer: 1,
                to_peer: 2,
                rpc_desc: RpcDescriptor::default(),
                transaction_id: -1,
                is_req: true,
                content: &content,
                trace_id: -1,
                compression_info: RpcCompressionInfo {
                    algo: CompressionAlgoPb::None as i32,
                    ..Default::default()
                },
            };
            for descriptor_len in [0, 1000, 1400] {
                args.rpc_desc.domain_name = "a".repeat(descriptor_len);
                let result = try_build_rpc_packet(BuildRpcPacketArgs {
                    rpc_desc: args.rpc_desc.clone(),
                    ..args
                });
                if descriptor_len == 1400 {
                    assert_eq!(result.unwrap_err(), RpcPacketBuildError::MetadataTooLarge);
                    continue;
                }
                let mut merger = PacketMerger::new();
                let mut assembled = None;
                for packet in result.unwrap().into_iter().rev() {
                    assert!(packet.payload_len() <= max_rpc_packet_encoded_len_for_udp());
                    assembled = merger
                        .feed(RpcPacket::decode(packet.payload()).unwrap())
                        .unwrap();
                }
                assert_eq!(assembled.unwrap().body, content);
            }
        }
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn rpc_receive_accepts_high_ratio_snapshots_within_budget() {
        use super::*;
        use rand::{Rng, SeedableRng};
        let mut chunk = vec![0; 8192];
        rand::rngs::StdRng::seed_from_u64(7).fill_bytes(&mut chunk);
        let snapshot = chunk.repeat(64);
        let encoded = crate::packet::compressor::DefaultCompressor::new()
            .compress_raw(&snapshot, CompressorAlgo::ZstdDefault)
            .unwrap();
        assert!(snapshot.len() > crate::packet::compressor::decompressed_size_limit(encoded.len()));
        assert_eq!(
            decompress_packet(CompressionAlgoPb::Zstd, &encoded)
                .await
                .unwrap(),
            snapshot
        );
        assert_eq!(
            rpc_decompressed_size_limit(usize::MAX),
            MAX_RPC_MERGER_BYTES
        );
        let over_budget = chunk.repeat(512);
        let encoded = crate::packet::compressor::DefaultCompressor::new()
            .compress_raw(&over_budget, CompressorAlgo::ZstdDefault)
            .unwrap();
        assert!(
            decompress_packet(CompressionAlgoPb::Zstd, &encoded)
                .await
                .is_err()
        );
    }

    #[test]
    fn accepted_compression_matches_build_capabilities() {
        #[cfg(feature = "zstd")]
        assert_eq!(accepted_compression_algo(), CompressionAlgoPb::Zstd);

        #[cfg(not(feature = "zstd"))]
        assert_eq!(accepted_compression_algo(), CompressionAlgoPb::None);
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn compression_negotiation_falls_back_when_zstd_is_unavailable() {
        let (content, algorithm) = compress_packet(CompressionAlgoPb::Zstd, b"rpc body")
            .await
            .unwrap();

        assert_eq!(content, b"rpc body");
        assert_eq!(algorithm, CompressionAlgoPb::None);
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_rpc_merge_16_pieces() {
        use super::PacketMerger;
        use crate::proto::common::{RpcDescriptor, RpcPacket};

        let desc = RpcDescriptor {
            domain_name: "bench".to_owned(),
            proto_name: "bench.proto".to_owned(),
            service_name: "BenchService".to_owned(),
            method_index: 1,
        };
        let total = 16u32;
        let pieces: Vec<RpcPacket> = (0..total)
            .map(|idx| RpcPacket {
                from_peer: 1,
                to_peer: 2,
                transaction_id: 42,
                descriptor: (idx == 0).then(|| desc.clone()),
                body: vec![0x5a; 1024],
                is_request: true,
                total_pieces: total,
                piece_idx: idx,
                trace_id: 0,
                compression_info: None,
            })
            .collect();

        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..5_000 {
                let mut merger = PacketMerger::new();
                let mut merged = None;
                for piece in &pieces {
                    if let Some(pkt) = merger.feed(piece.clone()).unwrap() {
                        merged = Some(pkt);
                    }
                }
                assert_eq!(
                    std::hint::black_box(merged).unwrap().body.len(),
                    (total as usize) * 1024
                );
            }
            if sample > 0 {
                println!(
                    "rpc_merge_16_pieces_ns {}",
                    start.elapsed().as_nanos() / 5_000
                );
            }
        }
    }
}
