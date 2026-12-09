pub(crate) mod acl;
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
mod fec_metrics;
pub(crate) mod foreign_network;
mod local_delivery;
pub(crate) mod pipeline;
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

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use crate::packet::{ZCPacket, traffic::is_control_zc_packet};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{SendError, TryRecvError, TrySendError};

use crate::config::{PeerConnId, PeerConnectionOrigin, PeerId};

const CONTROL_RECV_CAPACITY: usize = 64;
const MAX_CONTROL_BURST: u8 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerPacketIngress {
    Local,
    Peer {
        peer_id: PeerId,
        conn_id: PeerConnId,
        origin: PeerConnectionOrigin,
    },
    /// 经父网络解封的外网路由包，携带经父网络校验的同级公网服务器外部网络节点 ID；未通过父网络来源校验时为 `None`。
    ForeignParent {
        peer_id: Option<PeerId>,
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
            Self::Local | Self::ForeignParent { .. } => None,
            Self::Peer {
                peer_id, conn_id, ..
            } => Some((peer_id, conn_id)),
        }
    }

    pub(crate) fn requires_end_to_end_relay_decryption(
        self,
        secure_mode_enabled: bool,
        from_peer_id: PeerId,
    ) -> bool {
        // 安全模式下直连包已由对端会话认证解密；父网络解封的同级公网服务器包须先经父网络验证来源且内层源 ID 一致；
        // 其余跨跳或伪造源 ID（含 from_peer_id = 0）的包必须经端到端中继密文校验。
        secure_mode_enabled
            && match self {
                Self::Local => false,
                Self::Peer { peer_id, .. } => peer_id != from_peer_id,
                Self::ForeignParent { peer_id } => peer_id != Some(from_peer_id),
            }
    }
}

#[derive(Debug)]
pub(crate) struct PeerPacketEnvelope {
    packet: ZCPacket,
    ingress: PeerPacketIngress,
}

impl PeerPacketEnvelope {
    fn with_ingress(packet: ZCPacket, ingress: PeerPacketIngress) -> Self {
        Self { packet, ingress }
    }

    fn from_peer(packet: ZCPacket, ingress: PeerPacketIngress) -> Self {
        debug_assert!(matches!(ingress, PeerPacketIngress::Peer { .. }));
        Self { packet, ingress }
    }

    pub(crate) fn into_parts(self) -> (ZCPacket, PeerPacketIngress) {
        (self.packet, self.ingress)
    }
}

/// 向节点处理队列注入本地或对端包的发送端，内部将控制面与数据/中继面隔离以避免拥塞饿死 RPC。
#[derive(Clone)]
pub(crate) struct PacketRecvChan {
    control: mpsc::Sender<PeerPacketEnvelope>,
    data: mpsc::Sender<PeerPacketEnvelope>,
}

pub(crate) enum TrySendPacketResult {
    Sent,
    Full(ZCPacket),
    Closed,
}

impl PacketRecvChan {
    #[inline]
    fn target(&self, packet: &ZCPacket) -> &mpsc::Sender<PeerPacketEnvelope> {
        if is_control_zc_packet(packet) {
            &self.control
        } else {
            &self.data
        }
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn try_send(&self, packet: ZCPacket) -> bool {
        let target = self.target(&packet);
        target
            .try_send(PeerPacketEnvelope::with_ingress(
                packet,
                PeerPacketIngress::Local,
            ))
            .is_ok()
    }

    pub(crate) fn try_send_packet_with_ingress(
        &self,
        packet: ZCPacket,
        ingress: PeerPacketIngress,
    ) -> TrySendPacketResult {
        let target = self.target(&packet);
        match target.try_send(PeerPacketEnvelope::with_ingress(packet, ingress)) {
            Ok(()) => TrySendPacketResult::Sent,
            Err(mpsc::error::TrySendError::Full(envelope)) => {
                TrySendPacketResult::Full(envelope.packet)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => TrySendPacketResult::Closed,
        }
    }

    /// 注入由本地子系统产生的数据包。节点层将它标记为本地来源，附属连接的权限仅随经过认证的连接传递。
    pub async fn send(&self, packet: ZCPacket) -> Result<(), SendError<ZCPacket>> {
        self.send_with_ingress(packet, PeerPacketIngress::Local)
            .await
    }

    pub(crate) async fn send_with_ingress(
        &self,
        packet: ZCPacket,
        ingress: PeerPacketIngress,
    ) -> Result<(), SendError<ZCPacket>> {
        let target = self.target(&packet);
        target
            .send(PeerPacketEnvelope::with_ingress(packet, ingress))
            .await
            .map_err(|error| SendError(error.0.packet))
    }
}

/// 节点处理队列的接收端，优先消费控制面报文并在持续控制风暴下保证数据面不被饿死。
pub(crate) struct PacketRecvChanReceiver {
    control: mpsc::Receiver<PeerPacketEnvelope>,
    data: mpsc::Receiver<PeerPacketEnvelope>,
    control_burst: u8,
    control_closed: bool,
    data_closed: bool,
}

impl PacketRecvChanReceiver {
    #[cfg(test)]
    /// 等待下一包，队列关闭后返回 `None`。
    pub async fn recv(&mut self) -> Option<ZCPacket> {
        recv_packet_envelope_from_chan(self)
            .await
            .ok()
            .map(|envelope| envelope.packet)
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Option<ZCPacket> {
        self.control
            .try_recv()
            .or_else(|_| self.data.try_recv())
            .ok()
            .map(|envelope| envelope.packet)
    }
}

/// 创建指定数据容量的节点收包队列（控制面独立分配至少 64 槽，避免被转发数据阻塞）。
pub(crate) fn packet_recv_chan_with_capacity(
    capacity: usize,
) -> (PacketRecvChan, PacketRecvChanReceiver) {
    let (control_tx, control_rx) = mpsc::channel(capacity.max(CONTROL_RECV_CAPACITY));
    let (data_tx, data_rx) = mpsc::channel(capacity);
    (
        PacketRecvChan {
            control: control_tx,
            data: data_tx,
        },
        PacketRecvChanReceiver {
            control: control_rx,
            data: data_rx,
            control_burst: 0,
            control_closed: false,
            data_closed: false,
        },
    )
}

pub(crate) async fn send_peer_packet_to_chan(
    sender: &PacketRecvChan,
    packet: ZCPacket,
    ingress: PeerPacketIngress,
) -> Result<(), SendError<ZCPacket>> {
    let target = sender.target(&packet);
    let envelope = PeerPacketEnvelope::from_peer(packet, ingress);
    send_to_queue(target, envelope)
        .await
        .map_err(|error| SendError(error.0.packet))
}

async fn send_to_queue<T>(sender: &mpsc::Sender<T>, item: T) -> Result<(), SendError<T>> {
    match sender.try_send(item) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(item)) => sender.send(item).await,
        Err(TrySendError::Closed(item)) => Err(SendError(item)),
    }
}

pub(crate) async fn recv_packet_envelope_from_chan(
    rx: &mut PacketRecvChanReceiver,
) -> Result<PeerPacketEnvelope, anyhow::Error> {
    loop {
        // 控制风暴下每连续消费 MAX_CONTROL_BURST 个控制包即让出一次数据面，防止中继/转发读循环饿死。
        if rx.control_burst >= MAX_CONTROL_BURST && !rx.data_closed {
            match rx.data.try_recv() {
                Ok(packet) => {
                    rx.control_burst = 0;
                    return Ok(packet);
                }
                Err(TryRecvError::Empty) => {
                    rx.control_burst = 0;
                }
                Err(TryRecvError::Disconnected) => {
                    rx.data_closed = true;
                    rx.control_burst = 0;
                }
            }
        }

        if !rx.control_closed {
            match rx.control.try_recv() {
                Ok(packet) => {
                    rx.control_burst = rx.control_burst.saturating_add(1);
                    return Ok(packet);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    rx.control_closed = true;
                }
            }
        }

        if !rx.data_closed {
            match rx.data.try_recv() {
                Ok(packet) => {
                    rx.control_burst = 0;
                    return Ok(packet);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    rx.data_closed = true;
                }
            }
        }

        match (rx.control_closed, rx.data_closed) {
            (true, true) => return Err(anyhow::anyhow!("recv_packet_from_chan failed")),
            (true, false) => {
                if let Some(packet) = rx.data.recv().await {
                    rx.control_burst = 0;
                    return Ok(packet);
                }
                rx.data_closed = true;
            }
            (false, true) => {
                if let Some(packet) = rx.control.recv().await {
                    rx.control_burst = rx.control_burst.saturating_add(1);
                    return Ok(packet);
                }
                rx.control_closed = true;
            }
            (false, false) => {
                tokio::select! {
                    biased;
                    packet = rx.control.recv() => match packet {
                        Some(packet) => {
                            rx.control_burst = rx.control_burst.saturating_add(1);
                            return Ok(packet);
                        }
                        None => rx.control_closed = true,
                    },
                    packet = rx.data.recv() => match packet {
                        Some(packet) => {
                            rx.control_burst = 0;
                            return Ok(packet);
                        }
                        None => rx.data_closed = true,
                    },
                }
            }
        }
    }
}

/// 推进转发跳数计数并在超限时丢弃报文，同时将更新后的跳数与延迟优先标志同步到批次内所有包。
pub(crate) fn advance_forward_counter(packet: &mut ZCPacket) -> bool {
    let Some(hdr) = packet.mut_peer_manager_header() else {
        return false;
    };
    if hdr.forward_counter > 7 {
        tracing::warn!(?hdr, "forward counter exceed, drop packet");
        return false;
    }
    if hdr.forward_counter > 2 && hdr.is_latency_first() {
        tracing::trace!(?hdr, "set_latency_first false because too many hop");
        hdr.set_latency_first(false);
    }
    hdr.forward_counter += 1;
    let forward_counter = hdr.forward_counter;
    let latency_first = hdr.is_latency_first();
    packet.for_each_packet_mut(|item| {
        if let Some(header) = item.mut_peer_manager_header() {
            header.forward_counter = forward_counter;
            header.set_latency_first(latency_first);
        }
    });
    true
}

/// 需要继续转发的数据包将交给下一个节点过滤器。
#[derive(Debug)]
pub(crate) enum PeerPacketFilterResult {
    /// 过滤器已消费数据包。
    Consumed,
    /// 将单包交给后续过滤器。
    Pass(ZCPacket),
    /// 按顺序将一批数据包交给后续过滤器。
    #[cfg(any(feature = "proxy-smoltcp-stack", test))]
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

/// 过滤器同步快路径模式，在注册入管线时缓存。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterSyncMode {
    /// 纯异步过滤器，直接走异步方法（零额外分支与值拷贝）。
    Async,
    /// 支持按 `&ZCPacket` 零拷贝快速跳过不匹配的包，命中时再走异步方法。
    SkipCheck,
    /// 完全同步处理，无需构造任何异步 Future。
    SyncOnly,
}

/// 多线程管理器可以并发过滤不同节点的包，同一节点直接交付的本地数据按队列顺序处理。
#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub(crate) trait PeerPacketFilter {
    /// 声明同步快路径模式；在注册入管线时缓存。
    fn sync_mode(&self) -> FilterSyncMode {
        FilterSyncMode::Async
    }

    /// 当 `sync_mode() == FilterSyncMode::SkipCheck` 时调用，返回 `true` 表示零拷贝直接放行。
    fn should_skip_peer_packet(&self, _packet: &ZCPacket) -> bool {
        false
    }

    /// 当 `sync_mode() == FilterSyncMode::SyncOnly` 时调用，完全同步处理数据包。
    fn process_peer_packet_sync(&self, zc_packet: ZCPacket) -> PeerPacketFilterResult {
        PeerPacketFilterResult::Pass(zc_packet)
    }

    /// 处理来自对端的数据包，返回后续过滤器应接收的包。
    async fn try_process_packet_from_peer(&self, zc_packet: ZCPacket) -> PeerPacketFilterResult {
        PeerPacketFilterResult::Pass(zc_packet)
    }
}

/// 处理虚拟网卡出站包的过滤接口。
#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub(crate) trait NicPacketFilter {
    /// 声明同步快路径模式；在注册入管线时缓存。
    fn sync_mode(&self) -> FilterSyncMode {
        FilterSyncMode::Async
    }

    /// 当 `sync_mode() == FilterSyncMode::SkipCheck` 时调用，返回 `true` 表示零拷贝直接放行。
    fn should_skip_nic_packet(&self, _data: &ZCPacket) -> bool {
        false
    }

    /// 当 `sync_mode() == FilterSyncMode::SyncOnly` 时调用，完全同步处理数据包。
    fn process_nic_packet_sync(&self, data: ZCPacket) -> Option<ZCPacket> {
        Some(data)
    }

    /// 返回需要继续转发的数据包，或消费该包并返回空值。
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket>;
}

/// 可跨任务共享的节点包过滤器对象。
#[cfg(test)]
pub(crate) type BoxPeerPacketFilter = Box<dyn PeerPacketFilter + Send + Sync>;
/// 可跨任务共享的网卡包过滤器对象。
#[cfg(test)]
pub(crate) type BoxNicPacketFilter = Box<dyn NicPacketFilter + Send + Sync>;

#[cfg(test)]
mod chan_tests {
    use super::*;
    use crate::packet::PacketType;

    fn make_pkt(kind: PacketType, payload: &[u8]) -> ZCPacket {
        let mut pkt = ZCPacket::new_with_payload(payload);
        pkt.fill_peer_manager_hdr(1, 2, kind as u8);
        pkt
    }

    #[tokio::test]
    async fn packet_recv_chan_drains_buffered_data_after_senders_drop() {
        let (tx, mut rx) = packet_recv_chan_with_capacity(8);
        tx.send(make_pkt(PacketType::Data, b"d1")).await.unwrap();
        tx.send(make_pkt(PacketType::Data, b"d2")).await.unwrap();
        drop(tx);

        let p1 = rx.recv().await.unwrap();
        let p2 = rx.recv().await.unwrap();
        assert_eq!(p1.payload(), b"d1");
        assert_eq!(p2.payload(), b"d2");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn packet_recv_chan_prevents_data_starvation_under_control_burst() {
        let (tx, mut rx) = packet_recv_chan_with_capacity(64);
        for i in 0..32u8 {
            tx.send(make_pkt(PacketType::RpcReq, &[i])).await.unwrap();
        }
        tx.send(make_pkt(PacketType::Data, b"data-item"))
            .await
            .unwrap();

        let mut saw_data_at = None;
        for idx in 0..33 {
            let pkt = rx.recv().await.unwrap();
            if pkt.payload() == b"data-item" {
                saw_data_at = Some(idx);
                break;
            }
        }
        assert_eq!(saw_data_at, Some(usize::from(MAX_CONTROL_BURST)));
    }
}
