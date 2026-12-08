//! 节点数据包的缓冲区、封装布局及线格式。

pub(crate) mod compressor;
pub(crate) mod datagram;
pub(crate) mod flow;
mod hole_punch;
pub(crate) mod ip;
pub mod mss;
pub mod stun;
mod wire;

pub use flow::FlowKey;
pub use wire::*;

pub(crate) use hole_punch::{
    HOLE_PUNCH_PACKET_BODY_LEN, hole_punch_packet_tid, new_hole_punch_packet,
};

use bytes::Buf;
use bytes::Bytes;
use bytes::BytesMut;
use zerocopy::{FromBytes, IntoBytes};

/// 在连接写入端为中继包分配序号并加密载荷。
pub(crate) trait RelayEncryptor: Send + Sync {
    fn encrypt_payload(
        &self,
        sender: crate::config::PeerId,
        receiver: crate::config::PeerId,
        packet: &mut ZCPacket,
    ) -> anyhow::Result<()>;
}

/// 不同封装层在包缓冲区中的起始位置。
#[derive(Default, Debug)]
pub struct ZCPacketOffsets {
    /// 有效载荷的起始偏移。
    pub payload_offset: usize,
    /// 节点管理首部的起始偏移。
    pub peer_manager_header_offset: usize,
    /// TCP 隧道首部的起始偏移。
    pub tcp_tunnel_header_offset: usize,
    /// UDP 隧道首部的起始偏移。
    pub udp_tunnel_header_offset: usize,
    /// WireGuard 隧道首部的起始偏移。
    pub wg_tunnel_header_offset: usize,
    /// 虚拟隧道首部的起始偏移。
    pub dummy_tunnel_header_offset: usize,
}

/// 决定缓冲区首部布局的封装类型。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ZCPacketType {
    /// TCP 隧道布局。
    TCP,
    /// UDP 隧道布局。
    UDP,
    /// WireGuard 隧道布局。
    WG,
    /// 从本地网卡收到的包，为后续隧道封装预留空间。
    NIC,
    /// 内部虚拟隧道布局。
    DummyTunnel,
}

const fn max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

pub(crate) const PAYLOAD_OFFSET_FOR_NIC_PACKET: usize = max(
    max(TCP_TUNNEL_HEADER_SIZE, UDP_TUNNEL_HEADER_SIZE),
    WG_TUNNEL_HEADER_SIZE,
) + PEER_MANAGER_HEADER_SIZE;

// UDP 封装开销为 72 字节（EasyTier 24、加密 20、UDP 8、IP 20）。
// TCP 封装开销为 80 字节（EasyTier 20、加密 20、TCP 20、IP 20）。

const INVALID_OFFSET: usize = usize::MAX;

const fn get_converted_offset(old_hdr_size: usize, new_hdr_size: usize) -> usize {
    if old_hdr_size < new_hdr_size {
        INVALID_OFFSET
    } else {
        old_hdr_size - new_hdr_size
    }
}

impl ZCPacketType {
    /// 返回此封装类型下各层的偏移。
    pub fn get_packet_offsets(&self) -> ZCPacketOffsets {
        let tunnel_header = match self {
            Self::TCP => TCP_TUNNEL_HEADER_SIZE,
            Self::UDP => UDP_TUNNEL_HEADER_SIZE,
            Self::WG => WG_TUNNEL_HEADER_SIZE,
            Self::NIC => PAYLOAD_OFFSET_FOR_NIC_PACKET - PEER_MANAGER_HEADER_SIZE,
            Self::DummyTunnel => 0,
        };
        ZCPacketOffsets {
            payload_offset: tunnel_header + PEER_MANAGER_HEADER_SIZE,
            peer_manager_header_offset: tunnel_header,
            tcp_tunnel_header_offset: get_converted_offset(tunnel_header, TCP_TUNNEL_HEADER_SIZE),
            udp_tunnel_header_offset: get_converted_offset(tunnel_header, UDP_TUNNEL_HEADER_SIZE),
            wg_tunnel_header_offset: get_converted_offset(tunnel_header, WG_TUNNEL_HEADER_SIZE),
            dummy_tunnel_header_offset: tunnel_header,
        }
    }
}

/// 为不同隧道封装共享底层存储的数据包。
#[derive(Clone)]
pub struct ZCPacket {
    inner: BytesMut,
    packet_type: ZCPacketType,
    /// 仅在本地调度时使用的流标识。
    pub(crate) flow_key: Option<FlowKey>,
    /// 同一 RPC 剩余的分片，在写入连接时展开。单独分配向量以使普通包只增加一个指针。
    #[allow(clippy::box_collection)]
    batch: Option<Box<Vec<ZCPacket>>>,
    /// 本地选定的中继会话，写入连接时才执行加密。
    pub(crate) relay_encryptor: Option<std::sync::Arc<dyn RelayEncryptor>>,
}

impl std::fmt::Debug for ZCPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZCPacket")
            .field("buf_len", &self.buf_len())
            .field("packet_type", &self.packet_type)
            .field("flow_key", &self.flow_key)
            .field("batch_len", &self.batch_len())
            .field("relay_encryptor", &self.relay_encryptor.is_some())
            .finish()
    }
}

impl ZCPacket {
    /// 将本地 RPC 的分片作为一项入队，各分片保留原有线格式。
    pub(crate) fn batch(mut packets: Vec<Self>) -> Self {
        let mut first = packets.remove(0);
        debug_assert!(first.batch.is_none());
        if !packets.is_empty() {
            debug_assert!(packets.iter().all(|packet| packet.batch.is_none()));
            first.batch = Some(Box::new(packets));
        }
        first
    }

    pub(crate) fn into_batch(mut self) -> impl Iterator<Item = Self> {
        let rest = self.batch.take().map(|rest| *rest).unwrap_or_default();
        std::iter::once(self).chain(rest)
    }

    pub(crate) fn take_batch(&mut self) -> std::vec::IntoIter<Self> {
        self.batch
            .take()
            .map(|rest| *rest)
            .unwrap_or_default()
            .into_iter()
    }

    pub(crate) fn batch_len(&self) -> usize {
        1 + self.batch.as_ref().map_or(0, |rest| rest.len())
    }

    pub(crate) fn batch_buf_len(&self) -> usize {
        self.buf_len()
            + self
                .batch
                .as_ref()
                .map_or(0, |rest| rest.iter().map(ZCPacket::buf_len).sum::<usize>())
    }

    pub(crate) fn for_each_packet_mut(&mut self, mut f: impl FnMut(&mut Self)) {
        let mut rest = self.batch.take();
        f(self);
        if let Some(rest) = &mut rest {
            for packet in rest.iter_mut() {
                f(packet);
            }
        }
        self.batch = rest;
    }

    pub(crate) fn try_for_each_packet_mut<E>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut result = Ok(());
        self.for_each_packet_mut(|packet| {
            if result.is_ok() {
                result = f(packet);
            }
        });
        result
    }

    fn bytes_from_offset(&self, offset: usize) -> Option<&[u8]> {
        self.inner.get(offset..)
    }

    fn mut_bytes_from_offset(&mut self, offset: usize) -> Option<&mut [u8]> {
        self.inner.get_mut(offset..)
    }

    /// 分配网卡数据包缓冲区。
    pub fn new_nic_packet() -> Self {
        Self {
            inner: BytesMut::new(),
            packet_type: ZCPacketType::NIC,
            flow_key: None,
            batch: None,
            relay_encryptor: None,
        }
    }

    /// 接管已有缓冲区并指定其封装布局。
    pub fn new_from_buf(buf: BytesMut, packet_type: ZCPacketType) -> Self {
        Self {
            inner: buf,
            packet_type,
            flow_key: None,
            batch: None,
            relay_encryptor: None,
        }
    }

    /// 根据给定载荷创建数据包。
    pub fn new_with_payload(payload: &[u8]) -> Self {
        let mut packet = Self::with_payload_capacity(payload.len());
        packet.inner.extend_from_slice(payload);
        packet
    }

    pub(crate) fn with_payload_capacity(payload_len: usize) -> Self {
        let mut buf = BytesMut::with_capacity(
            PAYLOAD_OFFSET_FOR_NIC_PACKET + payload_len + TAIL_RESERVED_SIZE,
        );
        buf.resize(PAYLOAD_OFFSET_FOR_NIC_PACKET, 0);
        Self::new_from_buf(buf, ZCPacketType::NIC)
    }

    /// 创建用于 TUN 交付的数据包。
    pub fn new_for_tun(cap: usize, packet_info_len: usize) -> Self {
        let header_len = PAYLOAD_OFFSET_FOR_NIC_PACKET
            .checked_sub(packet_info_len)
            .expect("packet information exceeds NIC header");
        let mut buf = BytesMut::with_capacity(cap.max(header_len));
        buf.resize(header_len, 0);
        Self::new_from_buf(buf, ZCPacketType::NIC)
    }

    /// 封装发往外部网络的数据包。
    pub fn new_for_foreign_network(
        network_name: &String,
        dst_peer_id: u32,
        foreign_zc_packet: &ZCPacket,
    ) -> Self {
        let foreign_network_hdr = ForeignNetworkPacketHeader::new(dst_peer_id, network_name);
        let total_payload_len =
            foreign_network_hdr.get_header_len() + foreign_zc_packet.tunnel_payload().len();

        let mut buf = BytesMut::with_capacity(
            PAYLOAD_OFFSET_FOR_NIC_PACKET + total_payload_len + TAIL_RESERVED_SIZE,
        );
        buf.extend_from_slice(&[0; PAYLOAD_OFFSET_FOR_NIC_PACKET]);
        buf.extend_from_slice(foreign_network_hdr.as_bytes());
        buf.extend_from_slice(network_name.as_bytes());
        buf.extend_from_slice(foreign_zc_packet.tunnel_payload());

        let mut ret = Self::new_from_buf(buf, ZCPacketType::NIC);
        ret.fill_peer_manager_hdr(0, 0, PacketType::ForeignNetworkPacket as u8);
        ret.flow_key = foreign_zc_packet.flow_key;
        ret.batch = foreign_zc_packet.batch.as_ref().map(|rest| {
            Box::new(
                rest.iter()
                    .map(|packet| Self::new_for_foreign_network(network_name, dst_peer_id, packet))
                    .collect(),
            )
        });

        ret
    }

    /// 载荷采用的节点协议类型。
    pub fn packet_type(&self) -> ZCPacketType {
        self.packet_type
    }

    /// 有效载荷的起始偏移。
    pub fn payload_offset(&self) -> usize {
        self.packet_type.get_packet_offsets().payload_offset
    }

    /// 借用可修改的有效载荷。
    pub fn mut_payload(&mut self) -> &mut [u8] {
        let offset = self.payload_offset();
        &mut self.inner[offset..]
    }

    /// 借用可修改的节点首部。
    pub fn mut_peer_manager_header(&mut self) -> Option<&mut PeerManagerHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .peer_manager_header_offset;
        let bytes = self.mut_bytes_from_offset(offset)?;
        PeerManagerHeader::mut_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 借用可修改的 TCP 隧道首部。
    pub fn mut_tcp_tunnel_header(&mut self) -> Option<&mut TCPTunnelHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .tcp_tunnel_header_offset;
        let bytes = self.mut_bytes_from_offset(offset)?;
        TCPTunnelHeader::mut_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 借用可修改的 UDP 隧道首部。
    pub fn mut_udp_tunnel_header(&mut self) -> Option<&mut UDPTunnelHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .udp_tunnel_header_offset;
        let bytes = self.mut_bytes_from_offset(offset)?;
        UDPTunnelHeader::mut_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 借用可修改的 WireGuard 隧道首部。
    pub fn mut_wg_tunnel_header(&mut self) -> Option<&mut WGTunnelHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .wg_tunnel_header_offset;
        let bytes = self.mut_bytes_from_offset(offset)?;
        WGTunnelHeader::mut_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 借用有效载荷字节。
    pub fn payload(&self) -> &[u8] {
        &self.inner[self.payload_offset()..]
    }

    /// 取得可独立持有的载荷字节。
    pub fn payload_bytes(mut self) -> BytesMut {
        self.inner.advance(self.payload_offset());
        self.inner
    }

    /// 读取节点管理首部。
    pub fn peer_manager_header(&self) -> Option<&PeerManagerHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .peer_manager_header_offset;
        let bytes = self.bytes_from_offset(offset)?;
        PeerManagerHeader::ref_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 读取 UDP 隧道首部。
    pub fn udp_tunnel_header(&self) -> Option<&UDPTunnelHeader> {
        let offset = self
            .packet_type
            .get_packet_offsets()
            .udp_tunnel_header_offset;
        let bytes = self.bytes_from_offset(offset)?;
        UDPTunnelHeader::ref_from_prefix(bytes)
            .ok()
            .map(|(header, _)| header)
    }

    /// 借用 UDP 隧道的载荷。
    pub fn udp_payload(&self) -> &[u8] {
        &self.inner[self
            .packet_type
            .get_packet_offsets()
            .udp_tunnel_header_offset
            + UDP_TUNNEL_HEADER_SIZE..]
    }

    /// 取得可独立持有的 UDP 载荷字节。
    pub fn udp_payload_bytes(mut self) -> BytesMut {
        self.inner.advance(
            self.packet_type
                .get_packet_offsets()
                .udp_tunnel_header_offset
                + UDP_TUNNEL_HEADER_SIZE,
        );
        self.inner
    }

    /// 返回有效载荷的长度。
    pub fn payload_len(&self) -> usize {
        self.inner.len() - self.payload_offset()
    }

    /// 返回包缓冲区的总长度。
    pub fn buf_len(&self) -> usize {
        self.inner.len()
    }

    /// 写入源节点、目标节点和包类型。
    pub fn fill_peer_manager_hdr(&mut self, from_peer_id: u32, to_peer_id: u32, packet_type: u8) {
        self.for_each_packet_mut(|packet| {
            let payload_len = packet.payload_len();
            let hdr = packet
                .mut_peer_manager_header()
                .expect("ZCPacket buffer always reserves peer manager header");
            hdr.from_peer_id.set(from_peer_id);
            hdr.to_peer_id.set(to_peer_id);
            hdr.packet_type = packet_type;
            hdr.flags = 0;
            hdr.forward_counter = 1;
            hdr.reserved = 0;
            hdr.len.set(payload_len as u32);
        });
    }

    /// 借用当前隧道需要传送的字节。
    pub fn tunnel_payload(&self) -> &[u8] {
        &self.inner[self
            .packet_type
            .get_packet_offsets()
            .peer_manager_header_offset..]
    }

    /// 取得可独立持有的隧道载荷。
    pub fn tunnel_payload_bytes(mut self) -> BytesMut {
        self.inner.advance(
            self.packet_type
                .get_packet_offsets()
                .peer_manager_header_offset,
        );
        self.inner
    }

    /// 切换到指定封装布局。
    pub fn convert_type(mut self, target_packet_type: ZCPacketType) -> Self {
        if target_packet_type == self.packet_type {
            return self;
        }

        let new_offset = match target_packet_type {
            ZCPacketType::TCP => {
                self.packet_type
                    .get_packet_offsets()
                    .tcp_tunnel_header_offset
            }
            ZCPacketType::UDP => {
                self.packet_type
                    .get_packet_offsets()
                    .udp_tunnel_header_offset
            }
            ZCPacketType::WG => {
                self.packet_type
                    .get_packet_offsets()
                    .wg_tunnel_header_offset
            }
            ZCPacketType::DummyTunnel => {
                self.packet_type
                    .get_packet_offsets()
                    .dummy_tunnel_header_offset
            }
            ZCPacketType::NIC => unreachable!(),
        };

        tracing::trace!(?self.packet_type, ?target_packet_type, ?new_offset, "convert zc packet type");

        if new_offset == INVALID_OFFSET {
            // 将节点首部和载荷一起复制到新缓冲区。
            let tunnel_payload = self.tunnel_payload();
            let new_pm_offset = target_packet_type
                .get_packet_offsets()
                .peer_manager_header_offset;
            let mut buf =
                BytesMut::with_capacity(new_pm_offset + tunnel_payload.len() + TAIL_RESERVED_SIZE);
            buf.resize(new_pm_offset, 0);
            buf.extend_from_slice(tunnel_payload);
            let mut packet = Self::new_from_buf(buf, target_packet_type);
            packet.flow_key = self.flow_key;
            packet.batch = self.batch.take();
            packet.relay_encryptor = self.relay_encryptor.take();
            return packet;
        }

        self.inner.advance(new_offset);
        self.packet_type = target_packet_type;
        self
    }

    /// 消耗数据包并取出底层字节。
    pub fn into_bytes(self) -> Bytes {
        debug_assert!(
            self.batch.is_none(),
            "expand RPC batch before serialization"
        );
        self.inner.freeze()
    }

    /// 取出底层包缓冲区。
    pub fn inner(self) -> BytesMut {
        self.inner
    }

    /// 可变借用底层包缓冲区。
    pub fn mut_inner(&mut self) -> &mut BytesMut {
        &mut self.inner
    }

    /// 判断该包是否允许按有损方式交付。
    pub fn is_lossy(&self) -> bool {
        self.peer_manager_header()
            .map(|hdr| {
                // FEC 帧在此字节存放帧类型，队列分类只读取这个字节。
                let kind = hdr.packet_type;
                kind == PacketType::Data as u8
                    || kind == FEC_SOURCE_KIND
                    || kind & FEC_KIND_MASK == FEC_REPAIR_KIND
            })
            .unwrap_or(false)
    }

    pub(crate) fn foreign_network_parts(
        &self,
    ) -> Option<(&ForeignNetworkPacketHeader, &str, &[u8])> {
        if self.peer_manager_header()?.packet_type != PacketType::ForeignNetworkPacket as u8 {
            return None;
        }
        let payload = self.payload();
        let (header, _) = ForeignNetworkPacketHeader::ref_from_prefix(payload).ok()?;
        let name = header.try_network_name(payload)?;
        let inner = &payload[header.get_header_len()..];
        (inner.len() >= PEER_MANAGER_HEADER_SIZE).then_some((header, name, inner))
    }

    /// 读取已校验名称和内层节点包边界的外部网络封装首部。
    pub fn foreign_network_hdr(&self) -> Option<&ForeignNetworkPacketHeader> {
        self.foreign_network_parts().map(|(header, _, _)| header)
    }

    /// 读取封装内部的包类型。
    pub fn foreign_network_inner_packet_type(&self) -> Option<u8> {
        self.foreign_network_inner_packet_info()
            .map(|(hdr, _)| hdr.packet_type)
    }

    /// 读取内层节点包的类型及元数据。
    pub fn foreign_network_inner_packet_info(&self) -> Option<(&PeerManagerHeader, usize)> {
        let (_, _, inner_packet) = self.foreign_network_parts()?;
        let peer_manager_header = PeerManagerHeader::ref_from_prefix(inner_packet).ok()?.0;
        let payload_len = inner_packet.len() - PEER_MANAGER_HEADER_SIZE;
        Some((peer_manager_header, payload_len))
    }

    /// 取出外部网络封装中的节点包。
    pub fn foreign_network_packet(self) -> Self {
        self.try_into_foreign_network_packet()
            .expect("foreign_network_packet requires validated frames")
    }

    pub(crate) fn try_into_foreign_network_packet(mut self) -> Option<Self> {
        let batch = self.batch.take();
        let hdr = self.foreign_network_hdr()?;
        let foreign_hdr_len = hdr.get_header_len();

        let mut packet = Self::new_from_buf(
            {
                self.inner.advance(foreign_hdr_len + self.payload_offset());
                self.inner
            },
            ZCPacketType::DummyTunnel,
        );
        packet.flow_key = self.flow_key;
        if let Some(rest) = batch {
            packet.batch = Some(Box::new(
                rest.into_iter()
                    .map(Self::try_into_foreign_network_packet)
                    .collect::<Option<Vec<_>>>()?,
            ));
        }
        Some(packet)
    }

    /// 读取源节点标识。
    pub fn get_src_peer_id(&self) -> Option<u32> {
        self.peer_manager_header().map(|hdr| hdr.from_peer_id.get())
    }

    /// 读取节点包首部的目的节点标识。
    pub fn get_dst_peer_id(&self) -> Option<u32> {
        self.peer_manager_header().map(|hdr| hdr.to_peer_id.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "proxy-packet")]
    impl PeerManagerHeader {
        pub(crate) fn is_kcp_src_modified(&self) -> bool {
            self.packet_type == PacketType::DataWithKcpSrcModified as u8
        }

        pub(crate) fn is_quic_src_modified(&self) -> bool {
            self.packet_type == PacketType::DataWithQuicSrcModified as u8
        }
    }

    impl ZCPacket {
        fn tcp_tunnel_header(&self) -> Option<&TCPTunnelHeader> {
            let offset = self
                .packet_type
                .get_packet_offsets()
                .tcp_tunnel_header_offset;
            let bytes = self.bytes_from_offset(offset)?;
            TCPTunnelHeader::ref_from_prefix(bytes)
                .ok()
                .map(|(header, _)| header)
        }
    }

    #[cfg(feature = "aes-gcm")]
    #[test]
    fn foreign_envelope_validates_name_and_entire_inner_header() {
        let inner = ZCPacket::new_with_payload(b"x");
        let valid = ZCPacket::new_for_foreign_network(&"n".to_owned(), 2, &inner);
        let mut invalid = valid.clone();
        let (header, _) =
            ForeignNetworkPacketHeader::mut_from_prefix(invalid.mut_payload()).unwrap();
        header
            .network_name_offset
            .set(header.get_header_len() as u16);
        assert!(invalid.foreign_network_parts().is_none());
        let mut bad_utf8 = valid.clone();
        bad_utf8.mut_payload()[size_of::<ForeignNetworkPacketHeader>()] = 0xff;
        assert!(bad_utf8.foreign_network_inner_packet_info().is_none());
        let mut short = valid.clone();
        let end = short.payload_offset() + short.foreign_network_hdr().unwrap().get_header_len();
        short
            .mut_inner()
            .truncate(end + PEER_MANAGER_HEADER_SIZE - 1);
        assert!(
            ZCPacket::batch(vec![valid, short])
                .try_into_foreign_network_packet()
                .is_none()
        );
    }

    #[test]
    fn rpc_batch_foreign_wrapping_preserves_each_wire_packet() {
        let packets: Vec<_> = (0u32..207)
            .map(|index| {
                let mut packet = ZCPacket::new_with_payload(&index.to_le_bytes());
                packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                packet
            })
            .collect();
        let expected: Vec<_> = packets
            .iter()
            .map(|packet| packet.tunnel_payload().to_vec())
            .collect();
        let mut batch = ZCPacket::batch(packets);
        let encryptor = crate::tunnel::encrypt::create_encryptor("aes-gcm", [1; 16], [2; 32]);
        batch
            .try_for_each_packet_mut(|packet| encryptor.encrypt(packet))
            .unwrap();
        let mut wrapped = ZCPacket::new_for_foreign_network(&"foreign".to_owned(), 2, &batch);
        wrapped.fill_peer_manager_hdr(10, 20, PacketType::ForeignNetworkPacket as u8);
        assert_eq!(wrapped.batch_len(), 207);
        for packet in wrapped.clone().into_batch() {
            let header = packet.peer_manager_header().unwrap();
            assert_eq!(header.from_peer_id.get(), 10);
            assert_eq!(header.to_peer_id.get(), 20);
            assert_eq!(
                packet.foreign_network_inner_packet_type(),
                Some(PacketType::RpcReq as u8)
            );
        }
        let restored: Vec<_> = wrapped
            .foreign_network_packet()
            .into_batch()
            .map(|mut packet| {
                assert!(packet.peer_manager_header().unwrap().is_encrypted());
                encryptor.decrypt(&mut packet).unwrap();
                packet
                    .convert_type(ZCPacketType::TCP)
                    .tunnel_payload()
                    .to_vec()
            })
            .collect();
        assert_eq!(restored, expected);
    }

    #[test]
    fn test_zc_packet() {
        let payload = b"hello world";
        let mut packet = ZCPacket::new_with_payload(payload);
        assert!(
            packet.inner[..packet.payload_offset()]
                .iter()
                .all(|b| *b == 0)
        );
        let peer_manager_header = packet.mut_peer_manager_header().unwrap();
        peer_manager_header.packet_type = PacketType::Data as u8;
        peer_manager_header.len.set(payload.len() as u32);

        let tcp_tunnel_header = packet.mut_tcp_tunnel_header().unwrap();
        tcp_tunnel_header.len.set(payload.len() as u32);

        assert_eq!(packet.payload(), b"hello world");
        assert_eq!(packet.payload_len(), 11);
        println!("{:?}", packet.inner);

        let tcp_packet = packet.convert_type(ZCPacketType::TCP).into_bytes();
        assert_eq!(&tcp_packet[..1], b"\x0b");
        println!("{:?}", tcp_packet);
    }

    #[test]
    fn initializes_new_tun_and_converted_headers() {
        let prefix_len = ZCPacketType::NIC.get_packet_offsets().payload_offset - 4;
        assert_eq!(&ZCPacket::new_for_tun(0, 4).inner[..], vec![0; prefix_len]);

        let source = ZCPacket::new_with_payload(b"payload").convert_type(ZCPacketType::DummyTunnel);
        let expected_body = source.tunnel_payload().to_vec();
        let converted = source.convert_type(ZCPacketType::TCP);
        assert_eq!(
            &converted.inner[..TCP_TUNNEL_HEADER_SIZE],
            &[0; TCP_TUNNEL_HEADER_SIZE]
        );
        assert_eq!(converted.tunnel_payload(), expected_body);
    }

    #[test]
    fn test_short_tcp_packet_header_access_is_safe() {
        let mut packet = ZCPacket::new_from_buf(BytesMut::from(&b"\x01"[..]), ZCPacketType::TCP);

        assert!(packet.peer_manager_header().is_none());
        assert!(packet.tcp_tunnel_header().is_none());
        assert!(packet.udp_tunnel_header().is_none());
        assert!(packet.mut_peer_manager_header().is_none());
        assert!(packet.mut_tcp_tunnel_header().is_none());
        assert!(packet.mut_udp_tunnel_header().is_none());
        assert!(packet.mut_wg_tunnel_header().is_none());
    }

    #[test]
    fn test_invalid_converted_header_offset_is_safe() {
        let mut packet = ZCPacket::new_from_buf(BytesMut::from(&b"\x01"[..]), ZCPacketType::UDP);

        assert!(packet.mut_wg_tunnel_header().is_none());
    }
}

pub(crate) mod traffic;
