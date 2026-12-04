//! 隧道帧、节点包及加密和压缩包尾的线格式。

use super::{compressor, max};
use easytier_proto::common::CompressionAlgoPb;
use zerocopy::byteorder::*;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout};

type DefaultEndian = LittleEndian;

/// TCP 隧道使用的帧首部。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct TCPTunnelHeader {
    /// 首部记录的载荷字节数。
    pub len: U32<DefaultEndian>,
}
/// TCP 隧道帧首部的字节数。
pub const TCP_TUNNEL_HEADER_SIZE: usize = std::mem::size_of::<TCPTunnelHeader>();

/// UDP 隧道线上消息的类型标识。
#[derive(IntoBytes, FromZeros, Immutable, Clone, Debug)]
#[repr(u8)]
pub enum UdpPacketType {
    /// 无效或未识别的类型。
    Invalid = 0,
    /// 请求建立 UDP 会话。
    Syn = 1,
    /// 确认 UDP 会话请求。
    Sack = 2,
    /// 承载用户数据。
    Data = 3,
    /// 请求结束 UDP 会话。
    Fin = 4,
    /// 通用 UDP 打洞探测。
    HolePunch = 5,
    /// 仅接受来自回环接口的请求，收到后向指定 IPv4 端点发送打洞包。
    V4HolePunch = 6,
    /// 仅接受来自回环接口的请求，收到后向指定 IPv6 端点发送打洞包。
    V6HolePunch = 7,
}

/// IPv4 打洞请求的线格式。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct V4HolePunchPacket {
    /// 打洞目标的 IPv4 地址字节。
    pub dst_ipv4: [u8; 4],
    /// 目标 UDP 端口。
    pub dst_port: U16<DefaultEndian>,
}

/// IPv6 打洞请求的线格式。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct V6HolePunchPacket {
    /// 打洞目标的 IPv6 地址字节。
    pub dst_ipv6: [u8; 16],
    /// 目标 UDP 端口。
    pub dst_port: U16<DefaultEndian>,
    /// 首选的 IPv6 源地址字节。
    pub preferred_src_ipv6: [u8; 16],
    /// 首选源接口的索引。
    pub preferred_src_ifindex: U32<DefaultEndian>,
}

/// UDP 隧道使用的会话首部。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct UDPTunnelHeader {
    /// UDP 会话标识。
    pub conn_id: U32<DefaultEndian>,
    /// UDP 消息的类型编号。
    pub msg_type: u8,
    /// 线格式保留的填充字节。
    pub padding: u8,
    /// 首部记录的载荷字节数。
    pub len: U16<DefaultEndian>,
}
/// UDP 隧道首部的字节数。
pub const UDP_TUNNEL_HEADER_SIZE: usize = std::mem::size_of::<UDPTunnelHeader>();

/// WireGuard 隧道使用的封装首部。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct WGTunnelHeader {
    /// 承载隧道载荷的 IPv4 首部。
    pub ipv4_header: [u8; 20],
}
/// WireGuard 封装首部的字节数。
pub const WG_TUNNEL_HEADER_SIZE: usize = std::mem::size_of::<WGTunnelHeader>();

/// 节点间协议使用的包类型编号。
///
/// 普通包类型必须小于 64。UDP FEC 使用偏移 8 处的高两位区分独立帧和普通节点包，
/// 即使握手包乱序到达也能识别。
#[derive(IntoBytes, FromZeros, Immutable, Copy, Clone, Debug)]
#[repr(u8)]
pub enum PacketType {
    /// 无效或未识别的类型。
    Invalid = 0,
    /// 承载用户数据。
    Data = 1,
    /// 节点握手消息。
    HandShake = 2,
    /// 旧版路由包。
    RoutePacket = 3,
    /// 连接延迟探测请求。
    Ping = 4,
    /// 连接延迟探测响应。
    Pong = 5,
    /// 旧版节点 RPC 消息。
    TaRpc = 6,
    /// 旧版路由消息。
    Route = 7,
    /// 节点 RPC 请求。
    RpcReq = 8,
    /// 节点 RPC 响应。
    RpcResp = 9,
    /// 封装外部网络流量。
    ForeignNetworkPacket = 10,
    /// KCP 源侧代理流量。
    KcpSrc = 11,
    /// KCP 目标侧代理流量。
    KcpDst = 12,
    /// QUIC 源侧代理流量。
    QuicSrc = 16,
    /// QUIC 目标侧代理流量。
    QuicDst = 17,
    /// Noise 握手的第一条消息。
    NoiseHandshakeMsg1 = 13,
    /// Noise 握手的第二条消息。
    NoiseHandshakeMsg2 = 14,
    /// Noise 握手的第三条消息。
    NoiseHandshakeMsg3 = 15,
    /// 发起中继握手。
    RelayHandshake = 20,
    /// 确认中继握手。
    RelayHandshakeAck = 21,

    // 以下类型仅在节点内部使用。
    /// 源侧经 KCP 代理改写的数据。
    DataWithKcpSrcModified = 18,
    /// 源侧经 QUIC 代理改写的数据。
    DataWithQuicSrcModified = 19,
}

/// 相对于完整节点包的最大 FEC 额外开销，包含 14 字节修复帧头及编码的原始长度。
pub const FEC_MAX_OVERHEAD: usize = 14 + 2;

// 与 UDP FEC 帧共享偏移 8 处的类型判别位，队列据此将 FEC 帧计入可丢弃的数据流量。
pub(crate) const FEC_SOURCE_KIND: u8 = 0x40;
pub(crate) const FEC_REPAIR_KIND: u8 = 0x80;
pub(crate) const FEC_KIND_MASK: u8 = 0xc0;

bitflags::bitflags! {
    struct PeerManagerHeaderFlags: u8 {
        const ENCRYPTED = 0b0000_0001;
        const LATENCY_FIRST = 0b0000_0010;
        const EXIT_NODE = 0b0000_0100;
        const NO_PROXY = 0b0000_1000;
        const COMPRESSED = 0b0001_0000;
        const LIVENESS_PROBE = 0b0010_0000;
        const NOT_SEND_TO_TUN = 0b0100_0000;
        const LIVENESS_ECHO = 0b1000_0000;

        const _ = !0;
    }
}

/// 节点转发、加密和解封装共享的首部。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct PeerManagerHeader {
    /// 发送节点标识。
    pub from_peer_id: U32<DefaultEndian>,
    /// 目的节点标识。
    pub to_peer_id: U32<DefaultEndian>,
    /// 载荷采用的节点协议类型。
    pub packet_type: u8,
    /// 控制转发及载荷处理的标志位。
    pub flags: u8,
    /// 数据包已经历的转发次数。
    pub forward_counter: u8,
    pub(super) reserved: u8,
    /// 首部记录的载荷字节数。
    pub len: U32<DefaultEndian>,
}
/// 节点管理首部的字节数。
pub const PEER_MANAGER_HEADER_SIZE: usize = std::mem::size_of::<PeerManagerHeader>();

impl PeerManagerHeader {
    /// 检查载荷加密标志。
    pub fn is_encrypted(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::ENCRYPTED)
    }

    /// 设置或清除载荷加密标志。
    pub fn set_encrypted(&mut self, encrypted: bool) {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if encrypted {
            flags.insert(PeerManagerHeaderFlags::ENCRYPTED);
        } else {
            flags.remove(PeerManagerHeaderFlags::ENCRYPTED);
        }
        self.flags = flags.bits();
    }

    /// 判断是否按延迟优先选路。
    pub fn is_latency_first(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::LATENCY_FIRST)
    }

    /// 判断是否应交给出口节点。
    pub fn is_exit_node(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::EXIT_NODE)
    }

    /// 判断是否应绕过代理。
    pub fn is_no_proxy(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::NO_PROXY)
    }

    /// 检查压缩标志。
    pub fn is_compressed(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::COMPRESSED)
    }

    /// 设置或清除延迟优先标志。
    pub fn set_latency_first(&mut self, latency_first: bool) -> &mut Self {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if latency_first {
            flags.insert(PeerManagerHeaderFlags::LATENCY_FIRST);
        } else {
            flags.remove(PeerManagerHeaderFlags::LATENCY_FIRST);
        }
        self.flags = flags.bits();
        self
    }

    /// 设置或清除出口节点标志。
    pub fn set_exit_node(&mut self, exit_node: bool) -> &mut Self {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if exit_node {
            flags.insert(PeerManagerHeaderFlags::EXIT_NODE);
        } else {
            flags.remove(PeerManagerHeaderFlags::EXIT_NODE);
        }
        self.flags = flags.bits();
        self
    }

    /// 设置或清除绕过代理标志。
    pub fn set_no_proxy(&mut self, no_proxy: bool) -> &mut Self {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if no_proxy {
            flags.insert(PeerManagerHeaderFlags::NO_PROXY);
        } else {
            flags.remove(PeerManagerHeaderFlags::NO_PROXY);
        }
        self.flags = flags.bits();
        self
    }

    /// 设置或清除压缩标志。
    pub fn set_compressed(&mut self, compressed: bool) -> &mut Self {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if compressed {
            flags.insert(PeerManagerHeaderFlags::COMPRESSED);
        } else {
            flags.remove(PeerManagerHeaderFlags::COMPRESSED);
        }
        self.flags = flags.bits();
        self
    }

    pub(crate) fn liveness_probe_token(&self) -> Option<u8> {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::LIVENESS_PROBE)
            .then_some(self.reserved)
    }

    pub(crate) fn liveness_echo_token(&self) -> Option<u8> {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::LIVENESS_ECHO)
            .then_some(self.reserved)
    }

    pub(crate) fn set_liveness_probe(&mut self, token: u8) {
        self.set_liveness_marker(PeerManagerHeaderFlags::LIVENESS_PROBE, token);
    }

    pub(crate) fn set_liveness_echo(&mut self, token: u8) {
        self.set_liveness_marker(PeerManagerHeaderFlags::LIVENESS_ECHO, token);
    }

    pub(crate) fn clear_liveness_marker(&mut self) {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        flags
            .remove(PeerManagerHeaderFlags::LIVENESS_PROBE | PeerManagerHeaderFlags::LIVENESS_ECHO);
        self.flags = flags.bits();
        self.reserved = 0;
    }

    fn set_liveness_marker(&mut self, marker: PeerManagerHeaderFlags, token: u8) {
        self.clear_liveness_marker();
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        flags.insert(marker);
        self.flags = flags.bits();
        self.reserved = token;
    }

    /// 标记源端已进行 KCP 代理改写。
    pub fn mark_kcp_src_modified(&mut self) -> &mut Self {
        assert_eq!(self.packet_type, PacketType::Data as u8);
        self.packet_type = PacketType::DataWithKcpSrcModified as u8;
        self
    }

    /// 标记源端已进行 QUIC 代理改写。
    pub fn mark_quic_src_modified(&mut self) -> &mut Self {
        assert_eq!(self.packet_type, PacketType::Data as u8);
        self.packet_type = PacketType::DataWithQuicSrcModified as u8;
        self
    }

    /// 控制是否跳过 TUN 交付。
    pub fn set_not_send_to_tun(&mut self, not_send_to_tun: bool) -> &mut Self {
        let mut flags = PeerManagerHeaderFlags::from_bits(self.flags).unwrap();
        if not_send_to_tun {
            flags.insert(PeerManagerHeaderFlags::NOT_SEND_TO_TUN);
        } else {
            flags.remove(PeerManagerHeaderFlags::NOT_SEND_TO_TUN);
        }
        self.flags = flags.bits();
        self
    }

    /// 检查是否应跳过 TUN 交付。
    pub fn is_not_send_to_tun(&self) -> bool {
        PeerManagerHeaderFlags::from_bits(self.flags)
            .unwrap()
            .contains(PeerManagerHeaderFlags::NOT_SEND_TO_TUN)
    }
}

/// 封装外部网络名称和目标节点的首部。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct ForeignNetworkPacketHeader {
    /// 外部网络首部的总长度。
    pub header_len: U16<DefaultEndian>,
    /// 外部网络中的目的节点标识。
    pub dst_peer_id: U32<DefaultEndian>,
    /// 网络名称在载荷中的偏移。
    pub network_name_offset: U16<DefaultEndian>,
    /// 网络名称的字节长度。
    pub network_name_len: U16<DefaultEndian>,
    /* variable length network_name string */
}

impl ForeignNetworkPacketHeader {
    /// 根据协议字段构造包尾或首部。
    pub fn new(dst_peer_id: u32, network_name: &str) -> Self {
        let network_name_offset = std::mem::size_of::<ForeignNetworkPacketHeader>() as u16;
        let network_name_len = u16::try_from(network_name.len()).expect("network name too long");
        let header_len = network_name_offset
            .checked_add(network_name_len)
            .expect("foreign network header too long");
        Self {
            header_len: U16::new(header_len),
            dst_peer_id: U32::new(dst_peer_id),
            network_name_offset: U16::new(network_name_offset),
            network_name_len: U16::new(network_name_len),
        }
    }

    /// 从载荷中读取封装的网络名称。
    pub fn get_network_name(&self, zc_packet_payload: &[u8]) -> String {
        let offset = self.network_name_offset.get() as usize;
        let len = self.network_name_len.get() as usize;
        std::str::from_utf8(&zc_packet_payload[offset..offset + len])
            .unwrap()
            .to_string()
    }

    /// 读取外部网络目的节点标识。
    pub fn get_dst_peer_id(&self) -> u32 {
        self.dst_peer_id.get()
    }

    /// 返回封装首部的字节数。
    pub fn get_header_len(&self) -> usize {
        self.header_len.get() as usize
    }
}

// 为 AEAD 认证标签和 nonce 预留空间。
/// 附在加密载荷后的认证标签和 nonce。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug)]
pub struct AeadTail<const TAG_SIZE: usize, const NONCE_SIZE: usize> {
    /// AEAD 认证标签。
    pub tag: [u8; TAG_SIZE],
    /// 本次加密使用的 nonce。
    pub nonce: [u8; NONCE_SIZE],
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize> AeadTail<TAG_SIZE, NONCE_SIZE> {
    /// 认证标签的字节数。
    pub const TAG_SIZE: usize = TAG_SIZE;
    /// nonce 的字节数。
    pub const NONCE_SIZE: usize = NONCE_SIZE;

    /// 整个认证包尾的字节数。
    pub const SIZE: usize = std::mem::size_of::<Self>();
}

/// 采用 16 字节标签和 12 字节 nonce 的 AEAD 包尾。
pub type StandardAeadTail = AeadTail<16, 12>;

/// 组网数据支持的压缩算法。
#[derive(IntoBytes, FromZeros, Immutable, Clone, Debug, Copy, PartialEq, Hash, Eq)]
#[repr(u8)]
pub enum CompressorAlgo {
    /// 保持原始载荷。
    None = 0,
    /// 使用默认设置的 Zstandard 压缩。
    ZstdDefault = 1,
    /// 使用 LZO 压缩。
    Lzo = 2,
}

impl CompressorAlgo {
    /// 判断当前构建是否包含该算法。
    pub fn is_available(self) -> bool {
        match self {
            Self::None => true,
            Self::ZstdDefault => compressor::zstd_available(),
            Self::Lzo => cfg!(feature = "lzo"),
        }
    }

    /// 检查压缩后端是否可用。
    pub fn ensure_available(self) -> Result<(), CompressionUnavailableError> {
        self.is_available()
            .then_some(())
            .ok_or(CompressionUnavailableError(self))
    }
}

/// 无法识别的协议压缩算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid compression algorithm: {0:?}")]
pub struct CompressionAlgoError(pub CompressionAlgoPb);

/// 当前构建缺少所选压缩后端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("compression algorithm is unavailable in this build: {0:?}")]
pub struct CompressionUnavailableError(pub CompressorAlgo);

impl TryFrom<CompressionAlgoPb> for CompressorAlgo {
    type Error = CompressionAlgoError;

    fn try_from(value: CompressionAlgoPb) -> Result<Self, Self::Error> {
        match value {
            CompressionAlgoPb::Zstd => Ok(CompressorAlgo::ZstdDefault),
            CompressionAlgoPb::Lzo => Ok(CompressorAlgo::Lzo),
            CompressionAlgoPb::None => Ok(CompressorAlgo::None),
            _ => Err(CompressionAlgoError(value)),
        }
    }
}

impl TryFrom<CompressorAlgo> for CompressionAlgoPb {
    type Error = CompressionAlgoError;

    fn try_from(value: CompressorAlgo) -> Result<Self, Self::Error> {
        match value {
            CompressorAlgo::ZstdDefault => Ok(CompressionAlgoPb::Zstd),
            CompressorAlgo::Lzo => Ok(CompressionAlgoPb::Lzo),
            CompressorAlgo::None => Ok(CompressionAlgoPb::None),
        }
    }
}

/// 在包尾记录压缩算法的结构。
#[repr(C, packed)]
#[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Clone, Debug, Default)]
pub struct CompressorTail {
    /// 压缩算法的线上编号。
    pub algo: u8,
}
/// 压缩包尾的字节数。
pub const COMPRESSOR_TAIL_SIZE: usize = std::mem::size_of::<CompressorTail>();

impl CompressorTail {
    /// 从包尾解析受支持的算法编号。
    pub fn get_algo(&self) -> Option<CompressorAlgo> {
        match self.algo {
            1 => Some(CompressorAlgo::ZstdDefault),
            2 => Some(CompressorAlgo::Lzo),
            _ => None,
        }
    }

    /// 根据协议字段构造包尾或首部。
    pub fn new(algo: CompressorAlgo) -> Self {
        Self { algo: algo as u8 }
    }
}

/// 缓冲区为加密或压缩包尾保留的空间。
pub const TAIL_RESERVED_SIZE: usize = max(StandardAeadTail::SIZE, COMPRESSOR_TAIL_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_identifiers_round_trip() {
        for (algo, proto, wire, tail) in [
            (CompressorAlgo::None, CompressionAlgoPb::None, 0, None),
            (
                CompressorAlgo::ZstdDefault,
                CompressionAlgoPb::Zstd,
                1,
                Some(CompressorAlgo::ZstdDefault),
            ),
            (
                CompressorAlgo::Lzo,
                CompressionAlgoPb::Lzo,
                2,
                Some(CompressorAlgo::Lzo),
            ),
        ] {
            assert_eq!(CompressorAlgo::try_from(proto).unwrap(), algo);
            assert_eq!(CompressionAlgoPb::try_from(algo).unwrap(), proto);
            assert_eq!(CompressorTail::new(algo).algo, wire);
            assert_eq!(CompressorTail { algo: wire }.get_algo(), tail);
        }
        assert_eq!(CompressorAlgo::Lzo.is_available(), cfg!(feature = "lzo"));
    }

    #[cfg(not(feature = "zstd"))]
    #[test]
    fn reports_zstd_as_unavailable_without_changing_vocabulary() {
        assert!(!CompressorAlgo::ZstdDefault.is_available());
        assert_eq!(
            CompressorAlgo::ZstdDefault.ensure_available().unwrap_err(),
            CompressionUnavailableError(CompressorAlgo::ZstdDefault)
        );
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn reports_zstd_as_available_when_compiled() {
        assert!(CompressorAlgo::ZstdDefault.is_available());
    }
}
