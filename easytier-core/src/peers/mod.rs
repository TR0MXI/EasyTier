pub(crate) mod acl;
pub(crate) mod admission;
#[cfg(any(feature = "vpn-portal", test))]
pub(crate) mod attached;
pub(crate) mod conn;
/// 节点运行时上下文。
pub(crate) mod context;
pub use context::TrustedKeySource;
/// 受管凭证的签发、存储和撤销。
pub mod credential_manager;
/// 节点连接与路由错误。
pub mod error;
pub(crate) mod foreign_network;
pub use foreign_network::{
    ForeignNetworkEntryInfo, ForeignNetworkPeerInfo, ForeignNetworkTrustedKeyInfo,
    PUBLIC_SERVER_HOSTNAME_PREFIX,
};
/// 节点中心与全局连接图。
pub(crate) mod peer_center;
/// 节点连接、路由和转发的协调器。
pub(crate) mod peer_manager;
mod snapshot;
pub use snapshot::{NodeSnapshot, PeerSnapshot};
pub(crate) mod peer_rpc;
/// 公网 IPv6 前缀分配和路由。
pub mod public_ipv6;
mod recv_queue;
pub(crate) mod relay_peer_map;
pub(crate) mod route;
pub(crate) mod traffic_metrics;
mod util;
pub(crate) mod whitelist;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use crate::packet::ZCPacket;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{SendError, TryRecvError, TrySendError};

/// 一条节点连接的标识。
pub type PeerConnId = uuid::Uuid;
use crate::config::PeerId;

/// 在本地创建节点连接的入口类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerConnectionOrigin {
    Manual,
    Direct,
    Listener,
    TcpHolePunch,
    UdpHolePunch,
    Attached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerPacketIngress {
    Local,
    Peer {
        peer_id: PeerId,
        conn_id: PeerConnId,
        origin: PeerConnectionOrigin,
    },
}

impl PeerPacketIngress {
    pub(crate) fn is_attached(self) -> bool {
        matches!(
            self,
            Self::Peer {
                origin: PeerConnectionOrigin::Attached,
                ..
            }
        )
    }

    pub(crate) fn peer_connection(self) -> Option<(PeerId, PeerConnId)> {
        match self {
            Self::Local => None,
            Self::Peer {
                peer_id, conn_id, ..
            } => Some((peer_id, conn_id)),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PeerPacketEnvelope {
    packet: ZCPacket,
    ingress: PeerPacketIngress,
}

impl PeerPacketEnvelope {
    fn local(packet: ZCPacket) -> Self {
        Self {
            packet,
            ingress: PeerPacketIngress::Local,
        }
    }

    fn from_peer(packet: ZCPacket, ingress: PeerPacketIngress) -> Self {
        debug_assert!(matches!(ingress, PeerPacketIngress::Peer { .. }));
        Self { packet, ingress }
    }

    pub(crate) fn into_parts(self) -> (ZCPacket, PeerPacketIngress) {
        (self.packet, self.ingress)
    }
}

/// 向节点处理队列注入本地包的发送端。
#[derive(Clone)]
pub(crate) struct PacketRecvChan(mpsc::Sender<PeerPacketEnvelope>);

impl PacketRecvChan {
    #[cfg(feature = "proxy-packet")]
    pub(crate) fn try_send(&self, packet: ZCPacket) -> bool {
        self.0.try_send(PeerPacketEnvelope::local(packet)).is_ok()
    }

    /// 注入由本地子系统产生的数据包。节点层将它标记为本地来源，附属连接的权限仅随经过认证的连接传递。
    pub async fn send(&self, packet: ZCPacket) -> Result<(), SendError<ZCPacket>> {
        self.0
            .send(PeerPacketEnvelope::local(packet))
            .await
            .map_err(|error| SendError(error.0.packet))
    }
}

/// 节点处理队列的接收端。
pub(crate) struct PacketRecvChanReceiver(tokio::sync::mpsc::Receiver<PeerPacketEnvelope>);

impl PacketRecvChanReceiver {
    #[cfg(test)]
    /// 等待下一包，队列关闭后返回 `None`。
    pub async fn recv(&mut self) -> Option<ZCPacket> {
        self.0.recv().await.map(|envelope| envelope.packet)
    }
}

/// 创建指定容量的节点收包队列。
pub(crate) fn packet_recv_chan_with_capacity(
    capacity: usize,
) -> (PacketRecvChan, PacketRecvChanReceiver) {
    let (sender, receiver) = mpsc::channel(capacity);
    (PacketRecvChan(sender), PacketRecvChanReceiver(receiver))
}

pub(crate) async fn send_peer_packet_to_chan(
    sender: &PacketRecvChan,
    packet: ZCPacket,
    ingress: PeerPacketIngress,
) -> Result<(), SendError<ZCPacket>> {
    let envelope = PeerPacketEnvelope::from_peer(packet, ingress);
    match sender.0.try_send(envelope) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(envelope)) => sender
            .0
            .send(envelope)
            .await
            .map_err(|error| SendError(error.0.packet)),
        Err(TrySendError::Closed(envelope)) => Err(SendError(envelope.packet)),
    }
}

pub(crate) async fn recv_packet_envelope_from_chan(
    packet_recv_chan_receiver: &mut PacketRecvChanReceiver,
) -> Result<PeerPacketEnvelope, anyhow::Error> {
    match packet_recv_chan_receiver.0.try_recv() {
        Ok(packet) => Ok(packet),
        Err(TryRecvError::Empty) => packet_recv_chan_receiver
            .0
            .recv()
            .await
            .ok_or(anyhow::anyhow!("recv_packet_from_chan failed")),
        Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("recv_packet_from_chan failed")),
    }
}

/// 等待并取出下一个节点包。
pub(crate) async fn recv_packet_from_chan(
    packet_recv_chan_receiver: &mut PacketRecvChanReceiver,
) -> Result<ZCPacket, anyhow::Error> {
    recv_packet_envelope_from_chan(packet_recv_chan_receiver)
        .await
        .map(|envelope| envelope.packet)
}

/// 需要继续转发的数据包将交给下一个节点过滤器。
#[derive(Debug)]
pub(crate) enum PeerPacketFilterResult {
    /// 过滤器已消费数据包。
    Consumed,
    /// 将单包交给后续过滤器。
    Pass(ZCPacket),
    /// 按顺序将一批数据包交给后续过滤器。
    PassBatch(Vec<ZCPacket>),
}

impl From<Option<ZCPacket>> for PeerPacketFilterResult {
    fn from(packet: Option<ZCPacket>) -> Self {
        match packet {
            Some(packet) => Self::Pass(packet),
            None => Self::Consumed,
        }
    }
}

/// 多线程管理器可以并发过滤不同节点的包，同一节点直接交付的本地数据按队列顺序处理。
#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub(crate) trait PeerPacketFilter {
    /// 处理来自对端的数据包，返回后续过滤器应接收的包。
    async fn try_process_packet_from_peer(&self, zc_packet: ZCPacket) -> PeerPacketFilterResult {
        PeerPacketFilterResult::Pass(zc_packet)
    }
}

/// 处理虚拟网卡出站包的过滤接口。
#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub(crate) trait NicPacketFilter {
    /// 返回需要继续转发的数据包，或消费该包并返回空值。
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket>;
}

/// 可跨任务共享的节点包过滤器对象。
#[cfg(test)]
pub(crate) type BoxPeerPacketFilter = Box<dyn PeerPacketFilter + Send + Sync>;
/// 可跨任务共享的网卡包过滤器对象。
#[cfg(test)]
pub(crate) type BoxNicPacketFilter = Box<dyn NicPacketFilter + Send + Sync>;
