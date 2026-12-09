use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt::Debug,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use async_trait::async_trait;
use futures::{Sink, Stream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::{
    proto::common::TunnelInfo,
    socket::{
        SocketListener,
        ring::{
            RING_SOCKET_CAPACITY, RingSocket, RingSocketId, RingSocketReceiver,
            RingSocketSendError, RingSocketSender,
        },
    },
    tunnel::{SinkError, SinkItem, StreamItem, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream},
};

/// 环形隧道队列的默认容量。
pub const RING_TUNNEL_CAP: usize = RING_SOCKET_CAPACITY;

type RingItem = SinkItem;
/// 承载节点包的进程内环形套接字。
pub type RingTunnelSocket = RingSocket<RingItem>;
/// 环形发送队列的写入错误。
pub type RingSinkSendError = RingSocketSendError<RingItem>;

/// 查找或注册进程内监听端点时的错误。
#[derive(Debug, thiserror::Error)]
pub enum RingTunnelRegistryError {
    /// 监听标识已被占用。
    #[error("ring listener already registered: {0}")]
    AlreadyRegistered(RingSocketId),
    /// 找不到指定监听端点。
    #[error("ring listener not found: {0}")]
    NotFound(RingSocketId),
    /// 环形端点已关闭。
    #[error("ring listener closed: {0}")]
    Closed(RingSocketId),
    /// 接受的端点标识与请求不匹配。
    #[error("ring listener {listener_id} received socket for {socket_id}")]
    SocketIdMismatch {
        /// 用于查找监听端点的标识。
        listener_id: RingSocketId,
        /// 套接字自身的端点标识。
        socket_id: RingSocketId,
    },
}

struct PendingRingConnection {
    client: Arc<RingTunnelSocket>,
    server: Arc<RingTunnelSocket>,
}

type ConnectionMap = HashMap<RingSocketId, UnboundedSender<Arc<PendingRingConnection>>>;

#[derive(Default)]
pub(crate) struct RingTunnelRegistry {
    connections: Mutex<ConnectionMap>,
}

impl RingTunnelRegistry {
    pub(crate) fn bind(
        self: &Arc<Self>,
        local_id: RingSocketId,
    ) -> Result<RingTunnelSocketListener, RingTunnelRegistryError> {
        let (conn_sender, conn_receiver) = unbounded_channel();
        let mut connections = self.connections.lock();
        if connections.contains_key(&local_id) {
            return Err(RingTunnelRegistryError::AlreadyRegistered(local_id));
        }

        connections.insert(local_id, conn_sender.clone());
        Ok(RingTunnelSocketListener {
            registry: self.clone(),
            local_id,
            conn_sender,
            conn_receiver,
        })
    }

    pub(crate) fn connect(
        &self,
        remote_id: RingSocketId,
    ) -> Result<DialedRingSocket, RingTunnelRegistryError> {
        let conn_sender = self
            .connections
            .lock()
            .get(&remote_id)
            .cloned()
            .ok_or(RingTunnelRegistryError::NotFound(remote_id))?;
        let (client, server) =
            RingSocket::pair_with_ids(uuid::Uuid::new_v4(), remote_id, RING_TUNNEL_CAP);
        let conn = Arc::new(PendingRingConnection {
            client: client.clone(),
            server,
        });

        conn_sender
            .send(conn)
            .map_err(|_| RingTunnelRegistryError::Closed(remote_id))?;

        Ok(DialedRingSocket {
            local_id: client.id(),
            socket: client,
            remote_id,
        })
    }
}

/// 监听器接受的进程内连接。
pub struct AcceptedRingSocket {
    /// 已连接的环形套接字。
    pub socket: Arc<RingTunnelSocket>,
    /// 本地端点标识。
    pub local_id: RingSocketId,
    /// 远端端点标识。
    pub remote_id: RingSocketId,
}

fn ring_socket_into_tunnel(
    socket: Arc<RingTunnelSocket>,
    local_id: RingSocketId,
    remote_id: RingSocketId,
) -> Box<dyn Tunnel> {
    Box::new(RingTunnel::new(
        socket,
        Some(ring_tunnel_info(local_id, remote_id)),
    ))
}

impl AcceptedRingSocket {
    /// 将连接及其地址转换为隧道。
    pub fn into_tunnel(self) -> Box<dyn Tunnel> {
        ring_socket_into_tunnel(self.socket, self.local_id, self.remote_id)
    }
}

/// 主动拨号建立的进程内连接。
pub struct DialedRingSocket {
    /// 已连接的环形套接字。
    pub socket: Arc<RingTunnelSocket>,
    /// 本地端点标识。
    pub local_id: RingSocketId,
    /// 远端端点标识。
    pub remote_id: RingSocketId,
}

impl DialedRingSocket {
    /// 将连接及其地址转换为隧道。
    pub fn into_tunnel(self) -> Box<dyn Tunnel> {
        ring_socket_into_tunnel(self.socket, self.local_id, self.remote_id)
    }
}

/// 按注册标识接受连接的环形监听器。
pub struct RingTunnelSocketListener {
    registry: Arc<RingTunnelRegistry>,
    local_id: RingSocketId,
    conn_sender: UnboundedSender<Arc<PendingRingConnection>>,
    conn_receiver: UnboundedReceiver<Arc<PendingRingConnection>>,
}

impl Debug for RingTunnelSocketListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingTunnelSocketListener")
            .field("local_id", &self.local_id)
            .finish_non_exhaustive()
    }
}

impl RingTunnelSocketListener {
    /// 等待新的进程内连接。
    pub async fn accept(&mut self) -> Result<AcceptedRingSocket, RingTunnelRegistryError> {
        let conn = self
            .conn_receiver
            .recv()
            .await
            .ok_or(RingTunnelRegistryError::Closed(self.local_id))?;

        let socket_id = conn.server.id();
        if socket_id != self.local_id {
            return Err(RingTunnelRegistryError::SocketIdMismatch {
                listener_id: self.local_id,
                socket_id,
            });
        }

        Ok(AcceptedRingSocket {
            socket: conn.server.clone(),
            local_id: self.local_id,
            remote_id: conn.client.id(),
        })
    }
}

#[async_trait]
impl SocketListener for RingTunnelSocketListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        Ok(RingTunnelSocketListener::accept(self).await?.into_tunnel())
    }

    fn local_url(&self) -> url::Url {
        ring_url(self.local_id)
    }
}

impl Drop for RingTunnelSocketListener {
    fn drop(&mut self) {
        let mut connections = self.registry.connections.lock();
        if connections
            .get(&self.local_id)
            .is_some_and(|sender| sender.same_channel(&self.conn_sender))
        {
            connections.remove(&self.local_id);
        }
    }
}

/// 从环形队列接收节点包的异步流。
pub struct RingStream {
    id: RingSocketId,
    inner: RingSocketReceiver<RingItem>,
}

impl RingStream {
    /// 将环形队列的接收端包装为隧道包流。
    pub fn new(inner: RingSocketReceiver<RingItem>, id: RingSocketId) -> Self {
        Self { id, inner }
    }
}

impl Stream for RingStream {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let ret = std::task::ready!(Pin::new(&mut self.get_mut().inner).poll_next(cx));
        Poll::Ready(ret.map(|item| item.map_err(|_| TunnelError::Shutdown)))
    }
}

impl Debug for RingStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// 向环形队列写入节点包的发送端。
pub struct RingSink {
    id: RingSocketId,
    inner: RingSocketSender<RingItem>,
}

impl RingSink {
    /// 将环形队列的发送端包装为隧道包输出端。
    pub fn new(inner: RingSocketSender<RingItem>, id: RingSocketId) -> Self {
        Self { id, inner }
    }

    /// 尝试写入包，可使用队列预留容量；队列已满或关闭时返回错误。
    #[allow(
        clippy::result_large_err,
        reason = "return the queued packet to the caller without allocating on backpressure"
    )]
    pub fn force_send(&mut self, item: RingItem) -> Result<(), RingSinkSendError> {
        self.inner.force_send(item)
    }
}

fn map_ring_send_error(error: RingSinkSendError) -> TunnelError {
    match error {
        RingSocketSendError::Closed(_) => TunnelError::Shutdown,
        RingSocketSendError::Full(_) => TunnelError::BufferFull,
    }
}

impl Sink<SinkItem> for RingSink {
    type Error = SinkError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_ready(cx)
            .map_err(|_| TunnelError::Shutdown)
    }

    fn start_send(self: Pin<&mut Self>, item: SinkItem) -> Result<(), Self::Error> {
        self.get_mut()
            .inner
            .force_send(item)
            .map_err(map_ring_send_error)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_flush(cx)
            .map_err(|_| TunnelError::Shutdown)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_close(cx)
            .map_err(|_| TunnelError::Shutdown)
    }
}

impl Debug for RingSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingSink")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// 创建一对互连的环形套接字。
pub fn create_ring_socket_pair(capacity: usize) -> (Arc<RingTunnelSocket>, Arc<RingTunnelSocket>) {
    RingSocket::pair(capacity)
}

/// 取得环形套接字的接收流和发送端。
pub fn split_ring_socket(socket: Arc<RingTunnelSocket>) -> (RingStream, RingSink) {
    let id = socket.id();
    let (recv, send) = socket.split();
    (RingStream::new(recv, id), RingSink::new(send, id))
}

/// 使用环形套接字传输节点包的隧道。
pub struct RingTunnel {
    socket: Arc<RingTunnelSocket>,
    info: Option<TunnelInfo>,
}

impl RingTunnel {
    /// 使用环形套接字和可选的连接信息创建隧道。
    pub fn new(socket: Arc<RingTunnelSocket>, info: Option<TunnelInfo>) -> Self {
        Self { socket, info }
    }
}

impl Debug for RingTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingTunnel")
            .field("socket", &self.socket)
            .field("info", &self.info)
            .finish()
    }
}

impl Tunnel for RingTunnel {
    fn split(&self) -> (Pin<Box<dyn ZCPacketStream>>, Pin<Box<dyn ZCPacketSink>>) {
        let (stream, sink) = split_ring_socket(self.socket.clone());
        (Box::pin(stream), Box::pin(sink))
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.info.clone()
    }
}

fn ring_tunnel_info(local_id: RingSocketId, remote_id: RingSocketId) -> TunnelInfo {
    TunnelInfo {
        tunnel_type: "ring".to_owned(),
        local_addr: Some(ring_url(local_id).into()),
        remote_addr: Some(ring_url(remote_id).into()),
        resolved_remote_addr: Some(ring_url(remote_id).into()),
    }
}

fn ring_url(id: RingSocketId) -> url::Url {
    format!("ring://{id}")
        .parse()
        .expect("ring socket id should form a valid URL")
}

/// 创建一对可相互收发包的隧道。
pub fn create_ring_tunnel_pair() -> (Box<dyn Tunnel>, Box<dyn Tunnel>) {
    let (first, second) = create_ring_socket_pair(RING_TUNNEL_CAP);
    (
        Box::new(RingTunnel::new(first, None)),
        Box::new(RingTunnel::new(second, None)),
    )
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};
    use tokio::time::{Duration, timeout};

    use crate::packet::ZCPacket;

    use super::*;

    #[tokio::test]
    async fn explicit_registries_isolate_ring_listener_namespaces() {
        let listener_id = uuid::Uuid::new_v4();
        let first = Arc::new(RingTunnelRegistry::default());
        let second = Arc::new(RingTunnelRegistry::default());
        let mut listener = first.bind(listener_id).unwrap();

        assert!(matches!(
            second.connect(listener_id),
            Err(RingTunnelRegistryError::NotFound(id)) if id == listener_id
        ));

        let dialed = first.connect(listener_id).unwrap();
        let accepted = listener.accept().await.unwrap();
        assert_eq!(dialed.remote_id, listener_id);
        assert_eq!(accepted.local_id, listener_id);
        assert_eq!(accepted.remote_id, dialed.local_id);

        drop(listener);
        assert!(matches!(
            first.connect(listener_id),
            Err(RingTunnelRegistryError::NotFound(id)) if id == listener_id
        ));
    }

    #[tokio::test]
    async fn registry_endpoints_upgrade_to_packet_native_tunnels() {
        let listener_id = uuid::Uuid::new_v4();
        let registry = Arc::new(RingTunnelRegistry::default());
        let mut listener = registry.bind(listener_id).unwrap();
        let client = registry.connect(listener_id).unwrap().into_tunnel();
        let server = listener.accept().await.unwrap().into_tunnel();
        let (_client_stream, mut client_sink) = client.split();
        let (mut server_stream, _server_sink) = server.split();

        client_sink
            .send(ZCPacket::new_with_payload(b"packet-native"))
            .await
            .unwrap();
        let packet = server_stream.next().await.unwrap().unwrap();
        assert_eq!(packet.payload(), b"packet-native");
        assert_eq!(client.info().unwrap().tunnel_type, "ring");
    }

    #[tokio::test]
    async fn ring_tunnel_pair_transfers_packets() {
        let (left, right) = create_ring_tunnel_pair();
        let (_left_stream, mut left_sink) = left.split();
        let (mut right_stream, _right_sink) = right.split();

        let packet = ZCPacket::new_with_payload(&[1, 2, 3]);
        left_sink.send(packet.clone()).await.unwrap();

        let received = right_stream.next().await.unwrap().unwrap();
        assert_eq!(received.payload(), packet.payload());
    }

    #[tokio::test]
    async fn ring_tunnel_observes_remote_close() {
        let (left, right) = create_ring_tunnel_pair();
        drop(left);

        let (mut right_stream, _right_sink) = right.split();
        assert!(right_stream.next().await.is_none());
    }

    #[tokio::test]
    async fn ring_stream_can_be_aborted_while_waiting() {
        let (_left, right) = create_ring_tunnel_pair();
        let (mut right_stream, _right_sink) = right.split();
        let task = tokio::spawn(async move { right_stream.next().await });

        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn ring_stream_wait_can_time_out() {
        let (_left, right) = create_ring_tunnel_pair();
        let (mut right_stream, _right_sink) = right.split();

        assert!(
            timeout(Duration::from_millis(10), right_stream.next())
                .await
                .is_err()
        );
    }
}
