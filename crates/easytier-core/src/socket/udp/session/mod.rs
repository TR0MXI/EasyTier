mod send;

use parking_lot::Mutex as StdMutex;
pub use send::UdpSessionSendBurst;
use send::forward_udp_session_to_socket;
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use futures::{Sink, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex as TokioMutex, mpsc, oneshot, watch},
    task::JoinHandle,
};

use tokio_util::sync::CancellationToken;

use crate::{
    foundation::time::{Duration, Instant},
    packet::{UdpPacketType, ZCPacket, ZCPacketType},
    socket::ring::{RingSocket, RingSocketReceiver, RingSocketSendError, RingSocketSender},
};

use super::{
    MAX_UDP_SESSION_DATAGRAM_SIZE, UDP_SESSION_RX_QUEUE_CAPACITY, UDP_SESSION_RX_RESERVED_CAPACITY,
    UDP_SESSION_TX_QUEUE_CAPACITY,
    packet::{new_data_packet, udp_session_payload_len},
    virtual_socket::{PreferredIpv6Source, UdpBindOptions, UdpSocketRecvMeta, VirtualUdpSocket},
};

#[derive(Debug)]
pub(crate) struct UdpSessionDatagram {
    payload: UdpSessionDatagramPayload,
    pub(crate) dst_ip: Option<IpAddr>,
}

#[derive(Debug)]
enum UdpSessionDatagramPayload {
    Bytes(BytesMut),
    EasyTierPacket(ZCPacket),
}

impl UdpSessionDatagram {
    pub(crate) fn new(payload: BytesMut, meta: UdpSocketRecvMeta) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::Bytes(payload),
            dst_ip: meta.dst_ip,
        }
    }

    pub(crate) fn from_easytier_packet(packet: ZCPacket, meta: UdpSocketRecvMeta) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::EasyTierPacket(packet),
            dst_ip: meta.dst_ip,
        }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        match &self.payload {
            UdpSessionDatagramPayload::Bytes(payload) => payload,
            UdpSessionDatagramPayload::EasyTierPacket(packet) => packet.udp_payload(),
        }
    }

    pub(crate) fn into_tunnel_packet(self) -> Result<ZCPacket, BytesMut> {
        match self.payload {
            UdpSessionDatagramPayload::Bytes(payload) => Err(payload),
            UdpSessionDatagramPayload::EasyTierPacket(packet) => Ok(packet),
        }
    }
}

impl From<BytesMut> for UdpSessionDatagram {
    fn from(payload: BytesMut) -> Self {
        Self {
            payload: UdpSessionDatagramPayload::Bytes(payload),
            dst_ip: None,
        }
    }
}

/// 接收 UDP 会话数据时的附加信息。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSessionRecvMeta {
    /// 接收数据报使用的本地目的 IP。
    pub dst_ip: Option<IpAddr>,
}

/// 标识 UDP 会话承载的协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSessionKind {
    /// 使用 EasyTier 的多路复用会话。
    EasyTierMux,
    /// 承载 WireGuard 数据报。
    WireGuard,
    /// 承载 QUIC 数据报。
    Quic,
}

/// 连接 UDP 会话时返回的错误。
#[derive(Debug, thiserror::Error)]
pub enum UdpSessionConnectError {
    /// 底层套接字操作失败。
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// 等待会话建立超时。
    #[error("timeout")]
    Timeout,
    /// 响应数据包格式无效。
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
}

/// 已连接 UDP 会话的收发接口。
#[async_trait]
pub trait UdpSessionSocket: Send + Sync + 'static {
    /// 返回该会话承载的协议。
    fn kind(&self) -> UdpSessionKind;

    /// 查询会话的本地地址。
    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    /// 查询会话的对端地址。
    fn peer_addr(&self) -> std::io::Result<SocketAddr>;

    /// 发送一个会话数据报。
    async fn send(&self, data: &[u8]) -> std::io::Result<usize>;

    /// 接收一个会话数据报。
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;

    /// 接收一个数据报，并返回可用的目的地址等元数据。
    async fn recv_with_meta(&self, buf: &mut [u8]) -> std::io::Result<(usize, UdpSessionRecvMeta)> {
        let len = self.recv(buf).await?;
        Ok((len, UdpSessionRecvMeta::default()))
    }
}

/// 可按报文特征分类的 UDP 协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpSessionProtocol {
    /// 承载 WireGuard 数据报。
    WireGuard,
    /// 承载 QUIC 数据报。
    Quic,
}

impl UdpSessionProtocol {
    pub(super) fn session_kind(self) -> UdpSessionKind {
        match self {
            Self::WireGuard => UdpSessionKind::WireGuard,
            Self::Quic => UdpSessionKind::Quic,
        }
    }
}

/// 建立指定协议 UDP 会话的请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSessionConnectRequest {
    /// 远端套接字地址。
    pub remote_addr: SocketAddr,
    /// 建立会话时使用的本地绑定选项。
    pub bind: UdpBindOptions,
    /// 期望承载的 UDP 协议。
    pub protocol: UdpSessionProtocol,
}

impl UdpSessionConnectRequest {
    /// 创建 WireGuard 会话的拨号请求。
    pub fn wireguard(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            bind: UdpBindOptions::direct_connect(),
            protocol: UdpSessionProtocol::WireGuard,
        }
    }

    /// 替换请求中的绑定选项。
    pub fn with_bind(mut self, bind: UdpBindOptions) -> Self {
        self.bind = bind;
        self
    }
}

/// 开始监听 UDP 会话的请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpSessionListenRequest {
    /// 建立会话时使用的本地绑定选项。
    pub bind: UdpBindOptions,
}

impl UdpSessionListenRequest {
    /// 使用指定绑定参数构造监听请求。
    pub fn new(bind: UdpBindOptions) -> Self {
        Self { bind }
    }
}

/// 建立出站 UDP 会话的接口。
#[async_trait]
pub trait UdpSessionConnector: Send {
    /// 连接器或监听器交付的会话类型。
    type Session: UdpSessionSocket;

    /// 根据请求建立出站会话。
    async fn connect(&mut self, request: UdpSessionConnectRequest)
    -> anyhow::Result<Self::Session>;
}

/// 接收入站 UDP 会话的接口。
#[async_trait]
pub trait UdpSessionListener: Send {
    /// 连接器或监听器交付的会话类型。
    type Session: UdpSessionSocket;

    /// 开始监听指定的本地端点。
    async fn listen(&mut self, request: UdpSessionListenRequest) -> anyhow::Result<()>;

    /// 查询会话的本地地址。
    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    /// 等待一个新的 UDP 会话。
    async fn accept(&mut self) -> anyhow::Result<Self::Session>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct UdpSessionKey {
    pub(super) peer_addr: SocketAddr,
    pub(super) conn_id: u32,
}

impl UdpSessionKey {
    pub(super) fn new(peer_addr: SocketAddr, conn_id: u32) -> Self {
        Self { peer_addr, conn_id }
    }
}

pub(super) type UdpSessionRegistry = DashMap<UdpSessionKey, UdpSessionRegistryEntry>;
pub(super) type ClassifiedUdpSessionRegistry =
    DashMap<ClassifiedUdpSessionKey, UdpSessionRegistryEntry>;
pub(super) type ClassifiedUdpSessionAccepts =
    DashMap<UdpSessionProtocol, Arc<ClassifiedUdpSessionAccept>>;
pub(super) type PendingUdpSessionConnects = DashMap<u32, PendingUdpSessionConnect>;
pub(super) type UdpHolePunchObserverMap = DashMap<u32, UdpHolePunchObserverEntry>;

#[derive(Debug)]
pub(super) struct UdpHolePunchObserverEntry {
    pub(super) source: Arc<watch::Sender<Option<SocketAddr>>>,
    // 这里只清理尚未被认领的监听选择记录。观察器被 RPC 取走后，由其守卫在完成或取消时清理。
    expires_at: Option<Instant>,
}

/// 在已有 UDP 会话层上注册观测器，复用同一接收任务。
#[derive(Debug, Clone)]
pub struct UdpHolePunchObserverRegistry {
    pub(super) observers: Arc<UdpHolePunchObserverMap>,
    pub(super) shutdown: watch::Receiver<bool>,
}

impl UdpHolePunchObserverRegistry {
    fn ensure_running(&self) -> io::Result<()> {
        if *self.shutdown.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP listener closed",
            ));
        }
        Ok(())
    }

    /// 保留首次观测到的来源，即使 UDP 包先于发送方的 RPC 到达。
    pub fn prepare(&self, transaction_id: u32, timeout: Duration) -> io::Result<()> {
        self.ensure_running()?;
        match self.observers.entry(transaction_id) {
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let (sender, _) = watch::channel(None);
                entry.insert(UdpHolePunchObserverEntry {
                    source: Arc::new(sender),
                    expires_at: Some(Instant::now() + timeout),
                });
                Ok(())
            }
            dashmap::mapref::entry::Entry::Occupied(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "UDP hole-punch transaction already observed",
            )),
        }
    }

    /// 清理已过期的预备观测记录。
    pub fn expire_prepared(&self) {
        let now = Instant::now();
        self.observers
            .retain(|_, entry| entry.expires_at.is_none_or(|deadline| deadline > now));
    }

    /// 注册指定事务编号的打洞观测器。
    pub fn observe(&self, transaction_id: u32) -> io::Result<UdpHolePunchObserver> {
        self.ensure_running()?;
        let sender = match self.observers.entry(transaction_id) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                let Some(deadline) = entry.get_mut().expires_at.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "UDP hole-punch transaction already observed",
                    ));
                };
                if deadline <= Instant::now() {
                    entry.remove();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "UDP hole-punch registration expired",
                    ));
                }
                entry.get().source.clone()
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                // 旧版客户端选择监听器时不会预先创建事务。
                let (sender, _) = watch::channel(None);
                let sender = Arc::new(sender);
                entry.insert(UdpHolePunchObserverEntry {
                    source: sender.clone(),
                    expires_at: None,
                });
                sender
            }
        };
        Ok(UdpHolePunchObserver {
            transaction_id,
            observers: self.observers.clone(),
            sender: Arc::downgrade(&sender),
            source: sender.subscribe(),
        })
    }
}

/// 观察一次有效打洞事务的首个来源。释放观测器时从套接字接收循环注销。
#[derive(Debug)]
pub struct UdpHolePunchObserver {
    pub(super) transaction_id: u32,
    pub(super) observers: Arc<UdpHolePunchObserverMap>,
    pub(super) sender: Weak<watch::Sender<Option<SocketAddr>>>,
    pub(super) source: watch::Receiver<Option<SocketAddr>>,
}

impl UdpHolePunchObserver {
    /// 返回已经观测到的探测来源地址。
    pub fn source_addr(&self) -> Option<SocketAddr> {
        *self.source.borrow()
    }

    /// 等待并返回探测来源地址。
    pub async fn wait_for_source_addr(&mut self) -> io::Result<SocketAddr> {
        loop {
            if let Some(addr) = self.source_addr() {
                return Ok(addr);
            }
            self.source.changed().await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "UDP hole-punch observer closed",
                )
            })?;
        }
    }
}

impl Drop for UdpHolePunchObserver {
    fn drop(&mut self) {
        self.observers.remove_if(&self.transaction_id, |_, entry| {
            self.sender.ptr_eq(&Arc::downgrade(&entry.source))
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ClassifiedUdpSessionKey {
    pub(super) protocol: UdpSessionProtocol,
    pub(super) peer_addr: SocketAddr,
}

impl ClassifiedUdpSessionKey {
    pub(super) fn new(protocol: UdpSessionProtocol, peer_addr: SocketAddr) -> Self {
        Self {
            protocol,
            peer_addr,
        }
    }
}

#[derive(Debug)]
pub(super) struct ClassifiedUdpSessionAccept {
    pub(super) accepted: mpsc::Sender<UdpSession>,
    pub(super) accepted_rx: TokioMutex<mpsc::Receiver<UdpSession>>,
    pub(super) accept_enabled: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Clone)]
pub(super) struct UdpSessionRegistryEntry {
    pub(super) incoming: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    pub(super) close: watch::Sender<bool>,
}

#[derive(Debug, Clone)]
pub(super) struct PendingUdpSessionConnect {
    pub(super) expected_addr: SocketAddr,
    pub(super) magic: u64,
    pub(super) session_key: Arc<StdMutex<Option<UdpSessionKey>>>,
    pub(super) entry: UdpSessionRegistryEntry,
    pub(super) control: mpsc::Sender<UdpConnectControl>,
    pub(super) sack: watch::Sender<Option<SocketAddr>>,
}

#[derive(Debug)]
pub(super) enum UdpConnectControl {
    HolePunch { recv_addr: SocketAddr },
    InvalidPacket(String),
}

/// 会话层分离出的控制数据报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpSessionLayerControl {
    /// 收到 STUN 请求。
    Stun {
        /// 远端套接字地址。
        remote_addr: SocketAddr,
        /// 完整的控制数据报。
        datagram: BytesMut,
    },
    /// IPv4 打洞控制请求。
    V4HolePunch {
        /// 远端套接字地址。
        remote_addr: SocketAddr,
        /// 请求指定的打洞目标地址。
        dst_addr: SocketAddrV4,
    },
    /// IPv6 打洞控制请求。
    V6HolePunch {
        /// 远端套接字地址。
        remote_addr: SocketAddr,
        /// 请求指定的打洞目标地址。
        dst_addr: SocketAddrV6,
        /// 请求建议使用的 IPv6 源地址。
        preferred_src: Option<PreferredIpv6Source>,
    },
}

/// 向固定对端收发数据报的会话。
#[derive(Debug)]
pub struct UdpSession {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    kind: UdpSessionKind,
    codec: UdpSessionCodec,
    max_gso_segments: usize,
    incoming: TokioMutex<RingSocketReceiver<UdpSessionDatagram>>,
    outgoing: TokioMutex<RingSocketSender<UdpSessionOutbound>>,
    closed: watch::Receiver<bool>,
    writer_stopped: CancellationToken,
    pub(super) _cleanup: UdpSessionCleanup,
}

type SendCompletion = (oneshot::Sender<io::Result<usize>>, usize);

pub(crate) struct UdpSessionOutbound {
    bytes: Bytes,
    segment_size: Option<usize>,
    completion: Option<SendCompletion>,
}

impl UdpSessionOutbound {
    pub(crate) fn tunnel_packet(codec: UdpSessionCodec, packet: ZCPacket) -> io::Result<Self> {
        Ok(Self {
            bytes: codec.encode_tunnel_packet(packet)?,
            segment_size: None,
            completion: None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpSessionCodec {
    EasyTierData { conn_id: u32 },
    Identity,
}

impl UdpSessionCodec {
    fn validate_datagram_size(&self, payload_len: usize) -> io::Result<()> {
        let header_len = match self {
            Self::EasyTierData { .. } => crate::packet::UDP_TUNNEL_HEADER_SIZE,
            Self::Identity => 0,
        };
        let datagram_len = payload_len.checked_add(header_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp session datagram size overflow",
            )
        })?;
        if datagram_len > MAX_UDP_SESSION_DATAGRAM_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "udp session datagram too large: {datagram_len}, max: \
                     {MAX_UDP_SESSION_DATAGRAM_SIZE}"
                ),
            ));
        }
        Ok(())
    }

    fn encode(&self, payload: &[u8]) -> io::Result<Bytes> {
        match self {
            Self::EasyTierData { conn_id } => Ok(new_data_packet(*conn_id, payload)?.into_bytes()),
            Self::Identity => Ok(Bytes::copy_from_slice(payload)),
        }
    }

    fn encode_tunnel_packet(&self, packet: ZCPacket) -> io::Result<Bytes> {
        let source = packet.packet_type();
        let header_len = source.get_packet_offsets().peer_manager_header_offset;
        let packet_len = packet.buf_len();
        let payload_len = packet_len.checked_sub(header_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{source:?} packet has {packet_len} bytes, needs {header_len} before the tunnel payload"),
            )
        })?;
        self.validate_datagram_size(payload_len)?;
        match self {
            Self::EasyTierData { conn_id } => {
                let payload_len = udp_session_payload_len(payload_len)?;
                let mut packet = packet.convert_type(ZCPacketType::UDP);
                let header = packet
                    .mut_udp_tunnel_header()
                    .expect("conversion from a validated packet should provide a full UDP header");
                header.conn_id.set(*conn_id);
                header.msg_type = UdpPacketType::Data as u8;
                header.padding = 0;
                header.len.set(payload_len);
                Ok(packet.into_bytes())
            }
            Self::Identity => Ok(packet.tunnel_payload_bytes().freeze()),
        }
    }
}

#[derive(Clone)]
enum UdpSessionCloseTarget {
    #[cfg(test)]
    SignalOnly,
    EasyTier {
        key: UdpSessionKey,
        sessions: Arc<UdpSessionRegistry>,
    },
    Classified {
        key: ClassifiedUdpSessionKey,
        sessions: Arc<ClassifiedUdpSessionRegistry>,
    },
}

#[derive(Clone)]
pub(super) struct UdpSessionClose {
    close: watch::Sender<bool>,
    target: UdpSessionCloseTarget,
}

impl UdpSessionClose {
    pub(super) fn easy_tier(
        key: UdpSessionKey,
        close: watch::Sender<bool>,
        sessions: Arc<UdpSessionRegistry>,
    ) -> Self {
        Self {
            close,
            target: UdpSessionCloseTarget::EasyTier { key, sessions },
        }
    }

    pub(super) fn classified(
        key: ClassifiedUdpSessionKey,
        close: watch::Sender<bool>,
        sessions: Arc<ClassifiedUdpSessionRegistry>,
    ) -> Self {
        Self {
            close,
            target: UdpSessionCloseTarget::Classified { key, sessions },
        }
    }

    fn close(&self) {
        match &self.target {
            #[cfg(test)]
            UdpSessionCloseTarget::SignalOnly => {
                let _ = self.close.send(true);
            }
            UdpSessionCloseTarget::EasyTier { key, sessions } => {
                close_udp_session(sessions, key, &self.close);
            }
            UdpSessionCloseTarget::Classified { key, sessions } => {
                close_udp_session(sessions, key, &self.close);
            }
        }
    }
}

pub(crate) struct UdpSessionCleanup {
    session_close: Option<UdpSessionClose>,
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
    layer_guard: Arc<StdMutex<Option<Box<dyn Send + Sync>>>>,
}

impl std::fmt::Debug for UdpSessionCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSessionCleanup")
            .field("has_session_close", &self.session_close.is_some())
            .field("has_shutdown", &self.shutdown.is_some())
            .field("tasks", &self.tasks.len())
            .field("has_layer_guard", &self.layer_guard.lock().is_some())
            .finish()
    }
}

impl Drop for UdpSessionCleanup {
    fn drop(&mut self) {
        if let Some(shutdown) = &self.shutdown {
            let _ = shutdown.send(true);
        }
        if let Some(close) = &self.session_close {
            close.close();
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(super) struct UdpSessionInfo {
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) kind: UdpSessionKind,
}

impl UdpSession {
    pub(super) fn new<S>(
        socket: Arc<S>,
        info: UdpSessionInfo,
        codec: UdpSessionCodec,
        rings: UdpSessionRingParts,
        close: UdpSessionClose,
        shutdown: watch::Receiver<bool>,
    ) -> Self
    where
        S: VirtualUdpSocket,
    {
        let UdpSessionInfo {
            local_addr,
            peer_addr,
            kind,
        } = info;
        if *shutdown.borrow() {
            let _ = rings.close_tx.send(true);
        }
        let writer_stopped = CancellationToken::new();
        let writer_guard = writer_stopped.clone().drop_guard();
        let layer_guard = Arc::new(StdMutex::new(None));
        let task_layer_guard = layer_guard.clone();
        let task_close = close.clone();
        let max_gso_segments = socket.max_gso_segments().max(1);
        let send_task = tokio::spawn(async move {
            let _guard = writer_guard;
            let forward = forward_udp_session_to_socket(
                socket,
                peer_addr,
                codec,
                rings.session_send_rx,
                task_close.clone(),
            );
            run_udp_session_until_closed(shutdown, task_close, task_layer_guard, forward).await;
        });

        Self {
            local_addr,
            peer_addr,
            kind,
            codec,
            max_gso_segments,
            incoming: TokioMutex::new(rings.session_recv_rx),
            outgoing: TokioMutex::new(rings.session_send_tx),
            closed: rings.close_rx,
            writer_stopped,
            _cleanup: UdpSessionCleanup {
                session_close: Some(close),
                shutdown: None,
                tasks: vec![send_task],
                layer_guard,
            },
        }
    }

    pub(super) fn keep_layer_alive<T>(&mut self, layer_guard: T)
    where
        T: Send + Sync + 'static,
    {
        let mut guard = self._cleanup.layer_guard.lock();
        // 接受会话可能在关闭之后才返回，须与清理同步，避免已关闭的会话继续持有失效监听器的套接字。
        if !*self.closed.borrow() {
            *guard = Some(Box::new(layer_guard));
        }
    }

    /// 将会话转换为直连环形收发句柄，供 QUIC 等上层直接做零拷贝批量 poll 与 GSO 透传。
    pub fn into_direct_io(self) -> UdpSessionDirectIo {
        UdpSessionDirectIo {
            local_addr: self.local_addr,
            peer_addr: self.peer_addr,
            codec: self.codec,
            max_gso_segments: self.max_gso_segments,
            incoming: StdMutex::new(self.incoming.into_inner()),
            outgoing: StdMutex::new(self.outgoing.into_inner()),
            closed: self.closed,
            _cleanup: self._cleanup,
        }
    }

    pub(crate) fn into_tunnel_parts(self) -> UdpSessionTunnelParts {
        let Self {
            local_addr,
            peer_addr,
            kind,
            codec,
            incoming,
            outgoing,
            closed,
            _cleanup,
            ..
        } = self;
        UdpSessionTunnelParts {
            local_addr,
            peer_addr,
            kind,
            codec,
            session_recv_rx: incoming.into_inner(),
            session_send_tx: outgoing.into_inner(),
            closed,
            cleanup: _cleanup,
        }
    }
}

/// 直接访问底层会话环形缓冲区的非阻塞收发句柄，免除中间通道与每包 `oneshot` 等待。
#[derive(Debug)]
pub struct UdpSessionDirectIo {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    codec: UdpSessionCodec,
    max_gso_segments: usize,
    incoming: StdMutex<RingSocketReceiver<UdpSessionDatagram>>,
    outgoing: StdMutex<RingSocketSender<UdpSessionOutbound>>,
    closed: watch::Receiver<bool>,
    _cleanup: UdpSessionCleanup,
}

impl UdpSessionDirectIo {
    /// 返回会话本地地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 返回会话对端地址。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 返回底层套接字单次 GSO 允许的最大分段数。
    pub fn max_gso_segments(&self) -> usize {
        self.max_gso_segments
    }

    /// 非阻塞入队单个数据报或 GSO 聚合载荷（仅支持 `Identity` 透传会话）。
    pub fn try_send_datagram(&self, payload: Bytes, segment_size: Option<usize>) -> io::Result<()> {
        if *self.closed.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp session closed",
            ));
        }
        if let Some(stride) = segment_size {
            if stride == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP GSO segment size cannot be zero",
                ));
            }
            self.codec.validate_datagram_size(stride)?;
        } else {
            self.codec.validate_datagram_size(payload.len())?;
        }
        let outbound = UdpSessionOutbound {
            bytes: payload,
            segment_size,
            completion: None,
        };
        let mut outgoing = self.outgoing.lock();
        outgoing.force_send(outbound).map_err(|err| match err {
            RingSocketSendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "udp session send ring full")
            }
            RingSocketSendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "udp session closed")
            }
        })
    }

    /// 轮询发送环形队列是否有可用槽位。
    pub fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if *self.closed.borrow() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp session closed",
            )));
        }
        let mut outgoing = self.outgoing.lock();
        Pin::new(&mut *outgoing)
            .poll_ready(cx)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "udp session closed"))
    }

    /// 批量轮询并取出已到达的 UDP 数据报，填入调用方提供的多块接收缓冲区。
    pub fn poll_recv_datagrams(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [(usize, Option<IpAddr>)],
    ) -> Poll<io::Result<usize>> {
        let limit = buffers.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp recv buffers are empty",
            )));
        }
        if *self.closed.borrow() {
            return Poll::Ready(Err(udp_session_closed_error()));
        }
        let mut incoming = self.incoming.lock();
        let mut count = 0usize;
        while count < limit {
            let datagram = if count == 0 {
                match Pin::new(&mut *incoming).poll_next(cx) {
                    Poll::Ready(Some(Ok(datagram))) => datagram,
                    Poll::Ready(Some(Err(err))) => {
                        return Poll::Ready(Err(ring_socket_error_to_io(err)));
                    }
                    Poll::Ready(None) => return Poll::Ready(Err(udp_session_closed_error())),
                    Poll::Pending => {
                        if *self.closed.borrow() {
                            return Poll::Ready(Err(udp_session_closed_error()));
                        }
                        return Poll::Pending;
                    }
                }
            } else {
                let Some(datagram) = incoming.try_recv() else {
                    break;
                };
                datagram
            };
            let payload = datagram.payload();
            if buffers[count].len() < payload.len() {
                tracing::debug!(
                    payload_len = payload.len(),
                    recv_buf_len = buffers[count].len(),
                    peer_addr = ?self.peer_addr,
                    "drop oversized direct UDP session datagram"
                );
                continue;
            }
            buffers[count][..payload.len()].copy_from_slice(payload);
            meta[count] = (payload.len(), datagram.dst_ip);
            count += 1;
        }
        Poll::Ready(Ok(count))
    }
}

pub(crate) struct UdpSessionTunnelParts {
    pub(crate) local_addr: SocketAddr,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) kind: UdpSessionKind,
    pub(crate) codec: UdpSessionCodec,
    pub(crate) session_recv_rx: RingSocketReceiver<UdpSessionDatagram>,
    pub(crate) session_send_tx: RingSocketSender<UdpSessionOutbound>,
    pub(crate) closed: watch::Receiver<bool>,
    pub(crate) cleanup: UdpSessionCleanup,
}

#[async_trait]
impl UdpSessionSocket for UdpSession {
    fn kind(&self) -> UdpSessionKind {
        self.kind
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }

    async fn send(&self, data: &[u8]) -> std::io::Result<usize> {
        self.codec.validate_datagram_size(data.len())?;
        let mut closed = self.closed.clone();
        if *closed.borrow() {
            return Err(udp_session_closed_error());
        }
        let bytes = self.codec.encode(data)?;
        let (completion, mut sent) = oneshot::channel();
        let outbound = UdpSessionOutbound {
            bytes,
            segment_size: None,
            completion: Some((completion, data.len())),
        };
        tokio::select! {
            biased;
            _ = closed.changed() => return Err(udp_session_closed_error()),
            ret = async {
                let mut outgoing = self.outgoing.lock().await;
                outgoing.send(outbound).await
            } => ret.map_err(ring_socket_error_to_io)?,
        }

        tokio::select! {
            biased;
            ret = &mut sent => ret.map_err(|_| udp_session_closed_error())?,
            _ = closed.changed() => {
                // 与关闭并发的系统调用仍可能成功提交一批数据的前缀，先让写入任务发布这些完成结果，再报告会话已关闭。
                self.writer_stopped.cancelled().await;
                sent.try_recv().map_err(|_| udp_session_closed_error())?
            },
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_with_meta(buf).await.map(|(len, _meta)| len)
    }

    async fn recv_with_meta(&self, buf: &mut [u8]) -> std::io::Result<(usize, UdpSessionRecvMeta)> {
        let mut closed = self.closed.clone();
        if *closed.borrow() {
            return Err(udp_session_closed_error());
        }
        let mut incoming = self.incoming.lock().await;
        let payload = tokio::select! {
            biased;
            _ = closed.changed() => return Err(udp_session_closed_error()),
            payload = incoming.next() => payload
                .ok_or_else(udp_session_closed_error)?
                .map_err(ring_socket_error_to_io)?,
        };
        let len = payload.payload().len().min(buf.len());
        buf[..len].copy_from_slice(&payload.payload()[..len]);
        Ok((
            len,
            UdpSessionRecvMeta {
                dst_ip: payload.dst_ip,
            },
        ))
    }
}

pub(super) struct UdpSessionRingParts {
    pub(super) session_recv_rx: RingSocketReceiver<UdpSessionDatagram>,
    pub(super) session_recv_tx: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    pub(super) session_send_tx: RingSocketSender<UdpSessionOutbound>,
    pub(super) session_send_rx: RingSocketReceiver<UdpSessionOutbound>,
    pub(super) close_tx: watch::Sender<bool>,
    pub(super) close_rx: watch::Receiver<bool>,
}

pub(super) fn create_udp_session_rings() -> UdpSessionRingParts {
    let (session_recv_tx, session_recv_rx) = RingSocket::unidirectional_with_reserved(
        UDP_SESSION_RX_QUEUE_CAPACITY,
        UDP_SESSION_RX_RESERVED_CAPACITY,
    );
    let (session_send_tx, session_send_rx) =
        RingSocket::unidirectional(UDP_SESSION_TX_QUEUE_CAPACITY);
    let (close_tx, close_rx) = watch::channel(false);
    UdpSessionRingParts {
        session_recv_rx,
        session_recv_tx: Arc::new(StdMutex::new(session_recv_tx)),
        session_send_tx,
        session_send_rx,
        close_tx,
        close_rx,
    }
}

pub(super) fn udp_session_registry_entry(rings: &UdpSessionRingParts) -> UdpSessionRegistryEntry {
    UdpSessionRegistryEntry {
        incoming: rings.session_recv_tx.clone(),
        close: rings.close_tx.clone(),
    }
}

pub(super) fn close_udp_session<K: Eq + std::hash::Hash>(
    sessions: &DashMap<K, UdpSessionRegistryEntry>,
    key: &K,
    close: &watch::Sender<bool>,
) {
    // 旧会话的清理可能晚于新会话对同一键的登记。
    sessions.remove_if(key, |_, entry| entry.close.same_channel(close));
    let _ = close.send(true);
}

pub(super) fn close_all_udp_sessions<K: Eq + std::hash::Hash>(
    sessions: &DashMap<K, UdpSessionRegistryEntry>,
) {
    let close_senders = sessions
        .iter()
        .map(|entry| entry.value().close.clone())
        .collect::<Vec<_>>();
    for close in close_senders {
        let _ = close.send(true);
    }
    sessions.clear();
}

fn ring_socket_error_to_io(error: crate::socket::ring::RingSocketError) -> io::Error {
    let kind = match error {
        crate::socket::ring::RingSocketError::Closed => io::ErrorKind::UnexpectedEof,
        crate::socket::ring::RingSocketError::Full => io::ErrorKind::WouldBlock,
        crate::socket::ring::RingSocketError::AlreadySplit => io::ErrorKind::Other,
    };
    io::Error::new(kind, error.to_string())
}

fn udp_session_closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "udp session closed")
}

#[derive(Debug, Clone, Copy)]
pub(super) enum UdpSessionEnqueuePolicy {
    Lossy,
    Reliable,
}

async fn run_udp_session_until_closed<F: Future<Output = ()>>(
    mut shutdown: watch::Receiver<bool>,
    close: UdpSessionClose,
    layer_guard: Arc<StdMutex<Option<Box<dyn Send + Sync>>>>,
    forward: F,
) {
    let mut closed = close.close.subscribe();
    if !*closed.borrow() {
        if *shutdown.borrow() {
            close.close();
        } else {
            tokio::select! {
                biased;
                _ = closed.changed() => {},
                _ = shutdown.changed() => {
                    if !*closed.borrow() {
                        close.close();
                    }
                }
                _ = forward => {},
            }
        }
    }
    layer_guard.lock().take();
}

pub(super) fn dispatch_payload_to_session(
    incoming: &Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
    payload: impl Into<UdpSessionDatagram>,
    policy: UdpSessionEnqueuePolicy,
) -> bool {
    let payload = payload.into();
    let result = {
        let mut incoming = incoming.lock();
        match policy {
            UdpSessionEnqueuePolicy::Lossy => incoming.try_send(payload),
            UdpSessionEnqueuePolicy::Reliable => incoming.force_send(payload),
        }
    };
    match result {
        Ok(()) => true,
        Err(RingSocketSendError::Full(_)) => {
            tracing::trace!(?policy, "udp session data queue full");
            true
        }
        Err(RingSocketSendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_encoding_checks_source_header_before_conversion() {
        use ZCPacketType::{DummyTunnel, NIC, TCP, UDP, WG};

        for codec in [
            UdpSessionCodec::Identity,
            UdpSessionCodec::EasyTierData { conn_id: 7 },
        ] {
            for source in [UDP, TCP, WG, NIC, DummyTunnel] {
                let header_len = source.get_packet_offsets().peer_manager_header_offset;
                if header_len > 0 {
                    let packet = ZCPacket::new_from_buf(BytesMut::zeroed(header_len - 1), source);
                    let err = codec.encode_tunnel_packet(packet).unwrap_err();
                    assert_eq!(
                        err.kind(),
                        io::ErrorKind::InvalidData,
                        "{codec:?} {source:?}"
                    );
                }
                for payload in [b"".as_slice(), b"data"] {
                    let mut buf = BytesMut::zeroed(header_len);
                    buf.extend_from_slice(payload);
                    let packet = ZCPacket::new_from_buf(buf, source);
                    assert_eq!(
                        codec.encode_tunnel_packet(packet).unwrap(),
                        codec.encode(payload).unwrap(),
                        "{codec:?} {source:?}",
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn closed_session_cleanup_preserves_replacement_with_same_key() {
        let sessions = Arc::new(DashMap::new());
        let key = UdpSessionKey::new("127.0.0.1:12001".parse().unwrap(), 1);
        let old = create_udp_session_rings();
        sessions.insert(key, udp_session_registry_entry(&old));
        let close = UdpSessionClose::easy_tier(key, old.close_tx.clone(), sessions.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cleanup = Box::pin(run_udp_session_until_closed(
            shutdown_rx,
            close.clone(),
            Arc::new(StdMutex::new(None)),
            std::future::pending::<()>(),
        ));
        assert!(futures::poll!(&mut cleanup).is_pending());
        close.close();
        let replacement = create_udp_session_rings();
        sessions.insert(key, udp_session_registry_entry(&replacement));
        shutdown_tx.send(true).unwrap();
        cleanup.await;
        assert!(sessions.contains_key(&key));
        assert!(!*replacement.close_rx.borrow());
    }

    impl UdpSessionClose {
        fn signal_only(close: watch::Sender<bool>) -> Self {
            Self {
                close,
                target: UdpSessionCloseTarget::SignalOnly,
            }
        }
    }

    impl UdpSession {
        pub(crate) fn identity_standalone<S>(
            socket: Arc<S>,
            peer_addr: SocketAddr,
            kind: UdpSessionKind,
        ) -> io::Result<Self>
        where
            S: VirtualUdpSocket,
        {
            let local_addr = socket.local_addr()?;
            let rings = create_udp_session_rings();
            let (shutdown_tx, _) = watch::channel(false);
            let close = UdpSessionClose::signal_only(rings.close_tx.clone());
            let recv_socket = socket.clone();
            let recv_task = tokio::spawn(forward_identity_socket_to_udp_session(
                recv_socket,
                peer_addr,
                rings.session_recv_tx.clone(),
                shutdown_tx.subscribe(),
                close.clone(),
            ));
            let mut session = Self::new(
                socket.clone(),
                UdpSessionInfo {
                    local_addr,
                    peer_addr,
                    kind,
                },
                UdpSessionCodec::Identity,
                rings,
                close,
                shutdown_tx.subscribe(),
            );
            session._cleanup.shutdown = Some(shutdown_tx);
            session._cleanup.tasks.push(recv_task);
            Ok(session)
        }
    }

    async fn forward_identity_socket_to_udp_session<S>(
        socket: Arc<S>,
        peer_addr: SocketAddr,
        incoming: Arc<StdMutex<RingSocketSender<UdpSessionDatagram>>>,
        mut shutdown: watch::Receiver<bool>,
        close: UdpSessionClose,
    ) where
        S: VirtualUdpSocket,
    {
        let mut buf = [0u8; 65535];
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    close.close();
                    break;
                }
                ret = socket.recv_from(&mut buf) => {
                    let (len, remote_addr) = match ret {
                        Ok(ret) => ret,
                        Err(err) => {
                            tracing::debug!(?err, ?peer_addr, "identity udp session recv error");
                            close.close();
                            break;
                        }
                    };
                    if remote_addr != peer_addr {
                        continue;
                    }
                    if !dispatch_payload_to_session(
                        &incoming,
                        BytesMut::from(&buf[..len]),
                        UdpSessionEnqueuePolicy::Reliable,
                    ) {
                        close.close();
                        break;
                    }
                }
            }
        }
    }
}
