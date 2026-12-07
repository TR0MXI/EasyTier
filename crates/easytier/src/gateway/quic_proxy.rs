use super::hedge::{ErrorCollection, HedgeExt};
use crate::proto::peer_rpc::KcpConnData as QuicConnData;
use crate::tunnel::quic::{
    QUIC_VERSION_ETQ1, endpoint_config_with_max_udp_payload, proxy_client_config,
    proxy_etq1_client_config, proxy_server_config,
};
use anyhow::{Context, Error, anyhow, ensure};
use arc_swap::ArcSwapOption;
use atomic_refcell::AtomicRefCell;
use bytes::{BufMut, Bytes, BytesMut};
use derive_more::{Constructor, Deref, DerefMut, From, Into};
use easytier_core::config::PeerId;
use easytier_core::packet::{PacketType, TAIL_RESERVED_SIZE, ZCPacketType};
use easytier_utils::collections::ExpiringSet;
use moka::future::Cache;
use prost::Message;
use quinn::udp::{EcnCodepoint, RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection, ConnectionError, Endpoint, RecvStream, SendStream, UdpPoller,
    WriteError, default_runtime,
};
use std::future::Future;
use std::io::IoSliceMut;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, Join, join};
use tokio::select;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, PollSender};
use tracing::{debug, error, info, instrument, trace, warn};

use easytier_core::{
    gateway::proxy::traits::TcpProxyStream,
    gateway::proxy::wrapped_transport::{
        WrappedTransportAcceptedStream, WrappedTransportConnect, WrappedTransportDatagram,
        WrappedTransportDatagramBuffer, WrappedTransportDestinationIngress, WrappedTransportEngine,
        WrappedTransportEngineStart, WrappedTransportKind, WrappedTransportRole,
    },
};

//region packet
#[derive(Debug, Constructor)]
struct QuicPacket<T = BytesMut> {
    addr: SocketAddr,
    payload: T,
    ecn: Option<EcnCodepoint>,
}

#[derive(Debug)]
struct QuicSegments {
    first: BytesMut,
    rest: Vec<BytesMut>,
}

impl QuicSegments {
    fn new(contents: &[u8], segment_size: Option<usize>) -> std::io::Result<Self> {
        let segment_size = segment_size.unwrap_or(contents.len().max(1));
        if segment_size == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "zero QUIC segment size",
            ));
        }
        let header_len = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let overhead = header_len + TAIL_RESERVED_SIZE;
        let mut chunks = contents.chunks(segment_size);
        let capacity = chunks
            .len()
            .max(1)
            .checked_mul(overhead)
            .and_then(|padding| contents.len().checked_add(padding))
            .filter(|&len| len <= isize::MAX as usize)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "QUIC batch too large")
            })?;
        let mut storage = BytesMut::with_capacity(capacity);
        // Each segment owns its headroom and tail capacity within the batch allocation.
        let mut encode = |chunk: &[u8]| {
            let capacity = chunk.len() + overhead;
            let mut packet = std::mem::take(&mut storage);
            if packet.capacity() > capacity {
                storage = packet.split_off(capacity);
            }
            packet.resize(header_len, 0);
            packet.extend_from_slice(chunk);
            packet
        };
        let first = encode(chunks.next().unwrap_or_default());
        let rest = chunks.map(encode).collect();
        Ok(Self { first, rest })
    }

    fn into_segments(self) -> impl Iterator<Item = BytesMut> {
        std::iter::once(self.first).chain(self.rest)
    }
}
//endregion

//region socket
#[derive(Debug)]
struct QuicSocketPoller {
    tx: PollSender<QuicPacket<QuicSegments>>,
}

impl UdpPoller for QuicSocketPoller {
    fn poll_writable(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> Poll<std::io::Result<()>> {
        let tx = &mut self.get_mut().tx;

        let poll = tx.poll_reserve(cx);
        if let Poll::Ready(Ok(_)) = poll {
            tx.abort_send();
        }

        poll.map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))
    }
}

#[derive(Debug)]
struct QuicSocket {
    addr: SocketAddr,
    rx: AtomicRefCell<Receiver<QuicPacket>>,
    tx: Sender<QuicPacket<QuicSegments>>,
}

impl AsyncUdpSocket for QuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::into_pin(Box::new(QuicSocketPoller {
            tx: PollSender::new(self.tx.clone()),
        }))
    }

    fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
        match transmit.destination {
            SocketAddr::V4(addr) => {
                let len = transmit.contents.len();
                trace!("{:?} sending {:?} bytes to {:?}", self.addr, len, addr);

                let permit = self.tx.try_reserve().map_err(|e| match e {
                    TrySendError::Full(_) => std::io::ErrorKind::WouldBlock,
                    TrySendError::Closed(_) => std::io::ErrorKind::BrokenPipe,
                })?;

                permit.send(QuicPacket {
                    addr: transmit.destination,
                    payload: QuicSegments::new(transmit.contents, transmit.segment_size)?,
                    ecn: transmit.ecn,
                });

                Ok(())
            }
            _ => Err(std::io::ErrorKind::ConnectionRefused.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut rx = self.rx.borrow_mut();
        let limit = bufs.len().min(meta.len());
        let mut count = 0;

        while count < limit {
            match rx.poll_recv(cx) {
                Poll::Ready(Some(packet)) => {
                    let len = packet.payload.len();
                    if len > bufs[count].len() {
                        warn!(
                            "buffer too small for packet: {:?} < {:?}, dropped",
                            bufs[count].len(),
                            len,
                        );
                        continue;
                    }
                    trace!(
                        "{:?} received {:?} bytes from {:?}",
                        self.addr, len, packet.addr
                    );
                    bufs[count][0..len].copy_from_slice(&packet.payload);
                    meta[count] = RecvMeta {
                        addr: packet.addr,
                        len,
                        stride: len,
                        ecn: packet.ecn,
                        dst_ip: None,
                    };
                    count += 1;
                }
                Poll::Ready(None) if count > 0 => break,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "socket closed",
                    )));
                }
                Poll::Pending => break,
            }
        }

        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.addr)
    }
}
//endregion

//region addr
#[derive(Debug, Clone, Copy, Constructor)]
struct QuicAddr {
    peer_id: PeerId,
    packet_type: PacketType,
}

impl From<QuicAddr> for SocketAddr {
    #[inline]
    fn from(value: QuicAddr) -> Self {
        SocketAddr::new(IpAddr::V4(value.peer_id.into()), value.packet_type as u16)
    }
}

impl TryFrom<SocketAddr> for QuicAddr {
    type Error = ();

    #[inline]
    fn try_from(value: SocketAddr) -> Result<Self, Self::Error> {
        let IpAddr::V4(ipv4) = value.ip() else {
            return Err(());
        };
        let peer_id = ipv4.into();

        let packet_type = match value.port() {
            p if p == PacketType::QuicSrc as u16 => PacketType::QuicSrc,
            p if p == PacketType::QuicDst as u16 => PacketType::QuicDst,
            _ => return Err(()),
        };

        Ok(Self {
            peer_id,
            packet_type,
        })
    }
}
//endregion

//region stream
type QuicStreamInner = Join<RecvStream, SendStream>;
#[derive(Debug, Deref, DerefMut, From, Into)]
struct QuicStream {
    #[deref]
    #[deref_mut]
    inner: QuicStreamInner,
}

impl From<(SendStream, RecvStream)> for QuicStream {
    #[inline]
    fn from(value: (SendStream, RecvStream)) -> Self {
        join(value.1, value.0).into()
    }
}
//endregion

/// How long to keep dialing a peer with legacy QUIC version 1 after it
/// rejected `QUIC_VERSION_ETQ1`, before probing ETQ1 again. Bounds the set
/// and lets peers that upgrade mid-flight pick up the fix.
const LEGACY_VERSION_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
struct NatDstQuicConnector {
    endpoint: Endpoint,
    conn_map: Cache<PeerId, Connection>,
    /// Peers that recently rejected `QUIC_VERSION_ETQ1` via version
    /// negotiation and are dialed with legacy version 1 until the entry
    /// expires.
    legacy_version_peers: Arc<ExpiringSet<PeerId>>,
}

impl NatDstQuicConnector {
    fn connect_hedge(
        &self,
        dst_peer: PeerId,
        version: u32,
    ) -> impl Future<Output = Result<Connection, ErrorCollection<anyhow::Error>>> + '_ {
        let endpoint = self.endpoint.clone();
        let legacy_version_peers = self.legacy_version_peers.clone();
        (0..5)
            .map(move |_| {
                let endpoint = endpoint.clone();
                let legacy_version_peers = legacy_version_peers.clone();
                async move {
                    let config = if version == QUIC_VERSION_ETQ1 {
                        proxy_etq1_client_config()
                    } else {
                        proxy_client_config()
                    };
                    let ret = endpoint
                        .connect_with(
                            config,
                            QuicAddr::new(dst_peer, PacketType::QuicSrc).into(),
                            "",
                        )
                        .context("failed to create connection")?
                        .await
                        .context("connection failed");
                    if let Some(ConnectionError::VersionMismatch) =
                        ret.as_ref().err().and_then(|e| e.downcast_ref())
                    {
                        // Remote only supports legacy version 1; remember it
                        // so later connects skip the rejected version for a
                        // while.
                        legacy_version_peers.insert(dst_peer, LEGACY_VERSION_TTL);
                    }
                    ret
                }
            })
            .hedge_with(Duration::from_millis(250), |err| {
                !matches!(
                    err.downcast_ref::<ConnectionError>(),
                    Some(ConnectionError::VersionMismatch)
                )
            })
    }

    async fn connect(&self, dst_peer: PeerId) -> anyhow::Result<Connection> {
        self.conn_map.invalidate(&dst_peer).await;
        self.legacy_version_peers.cleanup();

        if !self.legacy_version_peers.contains(&dst_peer) {
            let result = self
                .conn_map
                .try_get_with(dst_peer, self.connect_hedge(dst_peer, QUIC_VERSION_ETQ1))
                .await;
            match result {
                Ok(conn) => return Ok(conn),
                Err(_) if self.legacy_version_peers.contains(&dst_peer) => {
                    debug!(
                        ?dst_peer,
                        "remote rejected ETQ1, falling back to quic version 1"
                    );
                }
                Err(errors) => return Err(anyhow!("failed to connect to peer: {errors}")),
            }
        }

        self.conn_map
            .try_get_with(dst_peer, self.connect_hedge(dst_peer, 1))
            .await
            .map_err(|errors| anyhow!("failed to connect to peer: {errors}"))
    }

    async fn connect_to_peer(
        &self,
        dst_peer: PeerId,
        src: SocketAddr,
        nat_dst: SocketAddr,
    ) -> anyhow::Result<QuicStreamInner> {
        tracing::trace!(?nat_dst, ?dst_peer, "quic nat");

        let header = {
            let conn_data = QuicConnData {
                src: Some(src.into()),
                dst: Some(nat_dst.into()),
            };

            let len = conn_data.encoded_len();
            ensure!(len <= u16::MAX as usize, "conn data too large: {len}");

            let mut buf = BytesMut::with_capacity(2 + len);

            buf.put_u16(len as u16);
            conn_data.encode(&mut buf)?;

            buf.freeze()
        };

        let reconnect = || async move { self.connect(dst_peer).await };

        let mut reconnected = false;

        let mut connection = if let Some(connection) = self.conn_map.get(&dst_peer).await
            && connection.close_reason().is_none()
        {
            connection
        } else {
            reconnected = true;
            reconnect().await?
        };

        loop {
            let is_retryable = |error: &ConnectionError| {
                matches!(
                    error,
                    ConnectionError::ConnectionClosed(_)
                        | ConnectionError::ApplicationClosed(_)
                        | ConnectionError::Reset
                        | ConnectionError::TimedOut
                )
            };
            let mut retry = !reconnected;
            let header = header.clone();
            let result = async {
                let mut stream: QuicStream = connection
                    .open_bi()
                    .await
                    .inspect_err(|error| retry &= is_retryable(error))?
                    .into();
                stream
                    .writer_mut()
                    .write_chunk(header)
                    .await
                    .inspect_err(|error| {
                        retry &= matches!(error, WriteError::ConnectionLost(error) if is_retryable(error))
                    })?;
                Ok(stream.into())
            }
                .await;

            if let Err(error) = &result {
                if retry {
                    debug!(?error, "failed to open quic stream, retrying...");
                    reconnected = true;
                    connection = reconnect().await?;
                    continue;
                } else {
                    self.conn_map.invalidate(&dst_peer).await;
                }
            }

            break result;
        }
    }
}

#[derive(Debug)]
enum QuicProxyRole {
    Src,
    Dst,
}

impl QuicProxyRole {
    #[inline]
    const fn outgoing(&self) -> PacketType {
        match self {
            QuicProxyRole::Src => PacketType::QuicSrc,
            QuicProxyRole::Dst => PacketType::QuicDst,
        }
    }
}

// Send to peers packets received from the QUIC endpoint
#[derive(Debug)]
struct QuicPacketSender {
    datagrams: Sender<WrappedTransportDatagram>,
    rx: Receiver<QuicPacket<QuicSegments>>,
}

impl QuicPacketSender {
    #[instrument]
    pub async fn run(mut self) {
        while let Some(packet) = self.rx.recv().await {
            let Ok(addr) = QuicAddr::try_from(packet.addr) else {
                error!("invalid quic packet addr: {:?}", packet.addr);
                continue;
            };

            let role = match addr.packet_type {
                PacketType::QuicSrc => WrappedTransportRole::Source,
                PacketType::QuicDst => WrappedTransportRole::Destination,
                packet_type => {
                    error!(?packet_type, "invalid QUIC proxy output packet type");
                    continue;
                }
            };
            for payload in packet.payload.into_segments() {
                if self
                    .datagrams
                    .send(WrappedTransportDatagram {
                        transport: WrappedTransportKind::Quic,
                        role,
                        peer_id: addr.peer_id,
                        buffer: WrappedTransportDatagramBuffer::from_packet_buffer(
                            payload,
                            ZCPacketType::NIC,
                        ),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

struct QuicStreamReceiver {
    endpoint: Endpoint,
    tasks: JoinSet<()>,
    destination_ingress: WrappedTransportDestinationIngress,
    cancel: CancellationToken,
}

const QUIC_PROXY_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_PROXY_MAX_CONCURRENT_HANDSHAKES: usize = 64;

impl QuicStreamReceiver {
    async fn serve_incoming_connection<F, Fut>(
        connecting: quinn::Connecting,
        cancel: CancellationToken,
        handshake_permit: OwnedSemaphorePermit,
        on_stream: F,
    ) where
        F: Fn(QuicStream) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let addr = connecting.remote_address();
        let connection = select! {
            biased;
            _ = cancel.cancelled() => return,
            result = timeout(QUIC_PROXY_ACCEPT_TIMEOUT, connecting) => {
                match result {
                    Ok(Ok(connection)) => connection,
                    Ok(Err(e)) => {
                        error!("failed to accept quic connection from {:?}: {:?}", addr, e);
                        return;
                    }
                    Err(_) => {
                        warn!("timed out accepting quic connection from {:?}", addr);
                        return;
                    }
                }
            }
        };
        drop(handshake_permit);

        let mut tasks = JoinSet::new();
        loop {
            select! {
                biased;

                _ = cancel.cancelled() => break,

                e = connection.closed() => {
                    info!("connection to {:?} closed: {:?}", addr, e);
                    break;
                }

                stream = connection.accept_bi() => {
                    let stream = match stream {
                        Ok(stream) => stream.into(),
                        Err(e) => {
                            warn!("failed to accept bi stream from {:?}: {:?}", connection.remote_address(), e);
                            break;
                        }
                    };

                    let on_stream = on_stream.clone();
                    tasks.spawn(async move {
                        if let Err(e) = on_stream(stream).await {
                            warn!("failed to submit quic stream: {:?}", e);
                        }
                    });
                }

                res = tasks.join_next(), if !tasks.is_empty() => {
                    debug!("quic stream task completed for {:?}: {:?}", addr, res);
                }
            }
        }

        tasks.shutdown().await;
        connection.close(1u32.into(), b"error");
    }

    async fn run_accept_loop<F, Fut>(
        endpoint: Endpoint,
        mut tasks: JoinSet<()>,
        cancel: CancellationToken,
        on_stream: F,
    ) where
        F: Fn(QuicStream) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let handshake_permits = Arc::new(Semaphore::new(QUIC_PROXY_MAX_CONCURRENT_HANDSHAKES));
        let mut pending_incoming: Option<quinn::Incoming> = None;
        loop {
            select! {
                biased;

                _ = cancel.cancelled() => break,

                _ = tasks.join_next(), if !tasks.is_empty() => {}

                incoming = endpoint.accept(), if pending_incoming.is_none() => {
                    match incoming {
                        Some(incoming) => pending_incoming = Some(incoming),
                        None => {
                            info!("quic stream receiver endpoint closed, exiting");
                            break;
                        }
                    }
                }

                permit = handshake_permits.clone().acquire_owned(), if pending_incoming.is_some() => {
                    let Ok(handshake_permit) = permit else {
                        break;
                    };
                    let Some(incoming) = pending_incoming.take() else {
                        continue;
                    };
                    let addr = incoming.remote_address();
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(e) => {
                            error!("failed to accept quic connection from {:?}: {:?}", addr, e);
                            continue;
                        }
                    };
                    tasks.spawn(Self::serve_incoming_connection(
                        connecting,
                        cancel.clone(),
                        handshake_permit,
                        on_stream.clone(),
                    ));
                }
            }
        }
        if cancel.is_cancelled() {
            while tasks.join_next().await.is_some() {}
        } else {
            tasks.shutdown().await;
        }
    }

    async fn run(self) {
        let destination_ingress = self.destination_ingress;
        Self::run_accept_loop(self.endpoint, self.tasks, self.cancel, move |stream| {
            let destination_ingress = destination_ingress.clone();
            async move { Self::submit_stream(stream, destination_ingress).await }
        })
        .await;
    }

    async fn read_stream_header(stream: &mut QuicStream) -> Result<Bytes, Error> {
        const STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
        const STREAM_HEADER_LIMIT: u16 = 512;
        let len = timeout(STREAM_HEADER_READ_TIMEOUT, stream.read_u16())
            .await
            .context("timeout reading header length")??;
        if len > STREAM_HEADER_LIMIT {
            return Err(anyhow::anyhow!("stream header too long"));
        }
        let mut header = Vec::with_capacity(len as usize);
        timeout(
            STREAM_HEADER_READ_TIMEOUT,
            stream
                .reader_mut()
                .take(len as u64)
                .read_to_end(&mut header),
        )
        .await
        .context("timeout reading header")??;
        Ok(header.into())
    }

    async fn submit_stream(
        mut stream: QuicStream,
        destination_ingress: WrappedTransportDestinationIngress,
    ) -> Result<(), Error> {
        let conn_data = Self::read_stream_header(&mut stream).await?;
        let conn_data_parsed = QuicConnData::decode(conn_data.as_ref())
            .context("failed to decode quic stream header")?;

        let src_socket: SocketAddr = conn_data_parsed
            .src
            .ok_or_else(|| anyhow!("missing src addr in quic stream header"))?
            .into();
        let dst_socket: SocketAddr = conn_data_parsed
            .dst
            .ok_or_else(|| anyhow!("missing dst addr in quic stream header"))?
            .into();

        destination_ingress
            .submit(WrappedTransportAcceptedStream {
                src: src_socket,
                dst: dst_socket,
                initial_acl_packet_size: conn_data.len(),
                stream: Box::new(stream.inner),
            })
            .await
    }
}

struct QuicProxy {
    endpoint: Option<Endpoint>,
    input_tx: Option<Arc<Sender<QuicPacket>>>,

    source_connector: Option<NatDstQuicConnector>,
    destination_ingress: Option<WrappedTransportDestinationIngress>,

    tasks: JoinSet<()>,
    stream_cancel: CancellationToken,
    stream_task: Option<JoinHandle<()>>,
}

impl QuicProxy {
    fn new() -> Self {
        Self {
            endpoint: None,
            input_tx: None,
            source_connector: None,
            destination_ingress: None,
            tasks: JoinSet::new(),
            stream_cancel: CancellationToken::new(),
            stream_task: None,
        }
    }

    async fn prepare(
        &mut self,
        my_peer_id: u32,
        overlay_mtu: u16,
        src: bool,
        destination_ingress: Option<WrappedTransportDestinationIngress>,
        datagrams: Sender<WrappedTransportDatagram>,
    ) -> anyhow::Result<()> {
        trace!("quic proxy starting");

        if self.endpoint.is_some() {
            error!("quic proxy already running");
            return Ok(());
        }

        let max_udp_payload_size = overlay_mtu.max(1200);
        let (in_tx, in_rx) = channel(1024);
        let in_tx = Arc::new(in_tx);
        self.input_tx = Some(in_tx.clone());
        let (out_tx, out_rx) = channel(1024);

        let socket = QuicSocket {
            addr: SocketAddr::new(Ipv4Addr::from(my_peer_id).into(), 0),
            rx: AtomicRefCell::new(in_rx),
            tx: out_tx,
        };

        let runtime = default_runtime()
            .ok_or_else(|| anyhow!("no async runtime available for QUIC proxy"))?;
        let mut endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config_with_max_udp_payload(vec![QUIC_VERSION_ETQ1, 1], max_udp_payload_size),
            Some(proxy_server_config()),
            Arc::new(socket),
            runtime,
        )
        .context("failed to create QUIC proxy endpoint")?;
        // Default stays on legacy version 1; ETQ1 is negotiated per attempt in
        // NatDstQuicConnector so that peers which only speak version 1 keep
        // working.
        endpoint.set_default_client_config(proxy_client_config());
        self.endpoint = Some(endpoint.clone());

        self.tasks.spawn(
            QuicPacketSender {
                datagrams,
                rx: out_rx,
            }
            .run(),
        );

        if src {
            if self.source_connector.is_some() {
                error!("quic proxy src already running");
                return Ok(());
            }

            self.source_connector = Some(NatDstQuicConnector {
                endpoint: endpoint.clone(),
                conn_map: Cache::builder()
                    .max_capacity(2048)
                    .time_to_idle(Duration::from_secs(600)) // cf. quinn transport config (max_idle_timeout)
                    .build(),
                legacy_version_peers: Arc::new(ExpiringSet::default()),
            });
        }

        if let Some(destination_ingress) = destination_ingress {
            if self.destination_ingress.is_some() {
                error!("quic proxy dst already running");
                return Ok(());
            }
            self.destination_ingress = Some(destination_ingress);
        }
        Ok(())
    }

    async fn activate(&mut self) -> anyhow::Result<()> {
        if let Some(destination_ingress) = self.destination_ingress.as_ref() {
            let endpoint = self
                .endpoint
                .as_ref()
                .cloned()
                .ok_or_else(|| anyhow!("QUIC endpoint is not prepared"))?;
            self.stream_task = Some(tokio::spawn(
                QuicStreamReceiver {
                    endpoint,
                    tasks: JoinSet::new(),
                    destination_ingress: destination_ingress.clone(),
                    cancel: self.stream_cancel.clone(),
                }
                .run(),
            ));
        }
        Ok(())
    }

    async fn stop(&mut self) {
        self.stream_cancel.cancel();
        if let Some(task) = self.stream_task.as_mut() {
            let _ = task.await;
        }
        self.stream_task.take();
        self.tasks.shutdown().await;
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(1u32.into(), b"stopped");
        }
    }
}

pub struct QuicProxyService {
    state: Mutex<Option<QuicProxy>>,
    input_tx: ArcSwapOption<Sender<QuicPacket>>,
    source_connector: ArcSwapOption<NatDstQuicConnector>,
}

impl QuicProxyService {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(None),
            input_tx: ArcSwapOption::empty(),
            source_connector: ArcSwapOption::empty(),
        }
    }
}

#[async_trait::async_trait]
impl WrappedTransportEngine for QuicProxyService {
    async fn prepare(&self, options: WrappedTransportEngineStart) -> anyhow::Result<()> {
        let mut state = self.state.lock().await;
        if state.is_some() {
            return Ok(());
        }
        let directions = options.directions;
        let destination_ingress = if directions.destination {
            Some(
                options
                    .destination_ingress
                    .ok_or_else(|| anyhow!("QUIC destination ingress is required"))?,
            )
        } else {
            None
        };

        let mut proxy = QuicProxy::new();
        if directions.source || directions.destination {
            proxy
                .prepare(
                    options.my_peer_id,
                    options.overlay_mtu,
                    directions.source,
                    destination_ingress,
                    options.datagrams,
                )
                .await?;
        }

        self.input_tx.store(proxy.input_tx.clone());
        self.source_connector
            .store(proxy.source_connector.clone().map(Arc::new));
        *state = Some(proxy);
        Ok(())
    }

    async fn activate(&self) -> anyhow::Result<()> {
        let mut state = self.state.lock().await;
        state
            .as_mut()
            .ok_or_else(|| anyhow!("QUIC engine is not prepared"))?
            .activate()
            .await
    }

    async fn inject_peer_datagram(
        &self,
        role: WrappedTransportRole,
        from_peer_id: u32,
        payload: Bytes,
    ) -> anyhow::Result<()> {
        let tx = self
            .input_tx
            .load_full()
            .ok_or_else(|| anyhow!("QUIC endpoint is not active"))?;
        let role = match role {
            WrappedTransportRole::Source => QuicProxyRole::Src,
            WrappedTransportRole::Destination => QuicProxyRole::Dst,
        };
        tx.try_send(QuicPacket::new(
            QuicAddr::new(from_peer_id, role.outgoing()).into(),
            payload.into(),
            None,
        ))
        .map_err(|error| anyhow!("failed to inject QUIC datagram: {error}"))
    }

    async fn connect_source(
        &self,
        request: WrappedTransportConnect,
    ) -> anyhow::Result<Box<dyn TcpProxyStream>> {
        let connector = self
            .source_connector
            .load_full()
            .ok_or_else(|| anyhow!("QUIC source endpoint is not prepared"))?;
        let stream = connector
            .connect_to_peer(request.dst_peer_id, request.src, request.dst)
            .await?;
        Ok(Box::new(stream))
    }

    async fn stop(&self) {
        let mut state = self.state.lock().await;
        self.input_tx.store(None);
        self.source_connector.store(None);
        if let Some(active) = state.as_mut() {
            active.stop().await;
        }
        state.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use quanta::Instant;
    use quinn::EndpointConfig;

    use crate::tunnel::quic::{
        client_config, connect_with_etq1, endpoint_config, endpoint_config_with_versions,
        etq1_client_config, server_config,
    };

    /// Helper function: Create a pair of interconnected QuicSockets.
    /// Data sent by socket_a will enter socket_b's rx, and vice versa.
    fn make_socket_pair() -> (QuicSocket, QuicSocket) {
        let addr_a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:5001".parse().unwrap();

        // Bidirectional channels: A->B and B->A
        // Sufficient capacity to prevent packet loss during high concurrency
        let (tx_a_out, rx_a_out) = channel::<QuicPacket<QuicSegments>>(50_000);
        let (tx_b_in, rx_b_in) = channel::<QuicPacket>(50_000);

        let (tx_b_out, rx_b_out) = channel::<QuicPacket<QuicSegments>>(50_000);
        let (tx_a_in, rx_a_in) = channel::<QuicPacket>(50_000);

        forward(rx_a_out, tx_b_in, addr_a);
        forward(rx_b_out, tx_a_in, addr_b);

        let socket_a = QuicSocket {
            addr: addr_a,
            rx: AtomicRefCell::new(rx_a_in),
            tx: tx_a_out,
        };

        let socket_b = QuicSocket {
            addr: addr_b,
            rx: AtomicRefCell::new(rx_b_in),
            tx: tx_b_out,
        };

        (socket_a, socket_b)
    }

    fn endpoint() -> (Endpoint, Endpoint) {
        let endpoint_config = endpoint_config();
        let server_config = server_config();
        let client_config = client_config();

        // 1. Create an in-memory Socket pair
        let (socket_client, socket_server) = make_socket_pair();
        let socket_client = Arc::new(socket_client);
        let socket_server = Arc::new(socket_server);

        // 3. Configure Client Endpoint
        let mut client_endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config.clone(),
            Some(server_config.clone()),
            socket_client.clone(),
            default_runtime().unwrap(),
        )
        .unwrap();
        client_endpoint.set_default_client_config(client_config.clone());

        // 2. Configure Server Endpoint
        let mut server_endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config.clone(),
            Some(server_config.clone()),
            socket_server.clone(),
            default_runtime().unwrap(),
        )
        .unwrap();
        server_endpoint.set_default_client_config(client_config.clone());

        (client_endpoint, server_endpoint)
    }

    fn forward(
        mut rx: Receiver<QuicPacket<QuicSegments>>,
        tx: Sender<QuicPacket>,
        addr: SocketAddr,
    ) {
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(128);
            let header_len = ZCPacketType::NIC.get_packet_offsets().payload_offset;
            while rx.recv_many(&mut batch, 128).await > 0 {
                for packet in batch.drain(..) {
                    for mut payload in packet.payload.into_segments() {
                        payload.advance(header_len);
                        if tx
                            .send(QuicPacket::new(addr, payload, packet.ecn))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
    }

    #[tokio::test]
    async fn test_ping() -> anyhow::Result<()> {
        let (client_endpoint, server_endpoint) = endpoint();
        let server_addr = server_endpoint.local_addr()?;

        // 4. Server receive task
        let server_handle = tokio::spawn(async move {
            println!("Server: Waiting for connection...");
            if let Some(conn) = server_endpoint.accept().await {
                let connection = conn.await.unwrap();
                println!(
                    "Server: Connection accepted from {}",
                    connection.remote_address()
                );

                // Accept bidirectional stream
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();

                // Read data
                let mut buf = vec![0u8; 10];
                recv.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping______");
                println!("Server: Received 'ping______'");

                // Send reply
                send.write_all(b"pong______").await.unwrap();
                send.finish().unwrap();

                let _ = connection.closed().await;
            }
        });

        // 5. Client initiates connection
        // Note: The connect address here must be V4, because try_send is limited to SocketAddr::V4
        println!("Client: Connecting...");
        let connection = client_endpoint.connect(server_addr, "localhost")?.await?;
        println!("Client: Connected!");

        // Open a stream and send data
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"ping______").await?;
        send.finish()?;

        // Read reply
        let mut buf = vec![0u8; 10];
        recv.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"pong______");
        println!("Client: Received 'pong______'");

        // 6. Cleanup
        connection.close(0u32.into(), b"done");
        // Wait for Server to finish
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;

        Ok(())
    }

    #[tokio::test]
    #[ignore = "consumes massive memory (~16GB)"]
    async fn test_bandwidth() -> anyhow::Result<()> {
        // --- 3. Define test data volume ---
        // Total test size: 512 MB
        const TOTAL_SIZE: usize = 32768 * 1024 * 1024;
        // Write chunk size: 1 MB (simulate large chunk write)
        const CHUNK_SIZE: usize = 1024 * 1024;

        let (client_endpoint, server_endpoint) = endpoint();
        let server_addr = server_endpoint.local_addr()?;

        // --- 4. Server side (receive and timing) ---
        let server_handle = tokio::spawn(async move {
            if let Some(conn) = server_endpoint.accept().await {
                let connection = conn.await.unwrap();
                // Accept unidirectional stream
                let mut recv = connection.accept_uni().await.unwrap();

                let start = Instant::now();
                let mut received = 0;

                // Loop read until the stream ends
                // read_chunk performs slightly better than read_exact because it reduces internal buffer copying
                while let Some(chunk) = recv.read_chunk(usize::MAX, true).await.unwrap() {
                    received += chunk.bytes.len();
                }

                let duration = start.elapsed();
                assert_eq!(received, TOTAL_SIZE, "Data length mismatch");

                let seconds = duration.as_secs_f64();
                let mbps = (received as f64 * 8.0) / (1_000_000.0 * seconds);
                let gbps = mbps / 1000.0;

                println!("--------------------------------------------------");
                println!("Server Recv Statistics:");
                println!("  Total Data: {} MB", received / 1024 / 1024);
                println!("  Duration  : {:.2?}", duration);
                println!("  Throughput: {:.2} Gbps ({:.2} Mbps)", gbps, mbps);
                println!("--------------------------------------------------");

                // Keep connection until the Client disconnects
                let _ = connection.closed().await;
            }
        });

        // --- 5. Client side (send) ---
        let connection = client_endpoint.connect(server_addr, "localhost")?.await?;
        let mut send = connection.open_uni().await?;

        // Construct a 1MB data chunk
        let data_chunk = vec![0u8; CHUNK_SIZE];
        let bytes_data = Bytes::from(data_chunk); // Use Bytes to avoid repeated allocation

        println!("Client: Start sending {} MB...", TOTAL_SIZE / 1024 / 1024);
        let start_send = Instant::now();

        let chunks = TOTAL_SIZE / CHUNK_SIZE;
        for _ in 0..chunks {
            // write_chunk is most efficient when used with Bytes
            send.write_chunk(bytes_data.clone()).await?;
        }

        // Tell peer sending is finished
        send.finish()?;
        // Wait for the stream to close completely (ensure peer received FIN)
        send.stopped().await?;

        let send_duration = start_send.elapsed();
        println!("Client: Send finished in {:.2?}", send_duration);

        // Close connection
        connection.close(0u32.into(), b"done");

        // Wait for Server to print results
        let _ = tokio::time::timeout(Duration::from_secs(5), server_handle).await;

        Ok(())
    }

    #[tokio::test]
    #[ignore = "consumes massive memory (~16GB)"]
    async fn test_bandwidth_parallel() -> anyhow::Result<()> {
        // --- 1. Configuration parameters ---
        const STREAM_COUNT: usize = 16; // Number of concurrent streams
        const STREAM_SIZE: usize = 1024 * 1024 * 1024; // Each stream sends 1GB

        let (client_endpoint, server_endpoint) = endpoint();
        let server_addr = server_endpoint.local_addr()?;

        // --- 3. Server side (concurrent receiver) ---
        let server_handle = tokio::spawn(async move {
            if let Some(conn) = server_endpoint.accept().await {
                let connection = conn.await.unwrap();
                println!("Server: Accepted connection");

                let mut stream_handles = Vec::new();
                let start = Instant::now();

                // Accept an expected number of streams
                for i in 0..STREAM_COUNT {
                    match connection.accept_uni().await {
                        Ok(mut recv) => {
                            // Start an independent processing task for each stream
                            let handle = tokio::spawn(async move {
                                // Read all data
                                match recv.read_to_end(usize::MAX).await {
                                    Ok(data) => {
                                        // Verify length
                                        assert_eq!(
                                            data.len(),
                                            STREAM_SIZE,
                                            "Stream {} length mismatch",
                                            i
                                        );
                                        // Verify data content (verify data isolation)
                                        // We agree that the first byte of data is (stream_index % 255)
                                        // This ensures stream data is not mixed
                                        let expected_byte = data[0] as usize; // Get the actual received marker
                                        // Simple check of head and tail here, CRC can be used in production
                                        if data[data.len() - 1] != data[0] {
                                            panic!("Stream data corruption");
                                        }
                                        expected_byte // Return marker for statistics
                                    }
                                    Err(e) => panic!("Stream read error: {}", e),
                                }
                            });
                            stream_handles.push(handle);
                        }
                        Err(e) => panic!("Failed to accept stream {}: {}", i, e),
                    }
                }

                // Wait for all streams to finish processing
                let results = futures::future::join_all(stream_handles).await;
                let duration = start.elapsed();

                let speed = ((STREAM_COUNT * STREAM_SIZE) as f64 * 8.0)
                    / (duration.as_secs_f64() * 1_000_000.0);

                println!("--------------------------------------------------");
                println!("Server: All {} streams received processing.", results.len());
                println!("Total Time: {:.2?}", duration);
                println!(
                    "Total Data: {} MB",
                    (STREAM_COUNT * STREAM_SIZE) / 1024 / 1024
                );
                println!(
                    "Average Speed: {:.2} Gbps ({:.2} Mbps)",
                    speed / 1024.0,
                    speed
                );
                println!("--------------------------------------------------");

                // Keep connection until the Client disconnects
                let _ = connection.closed().await;
            }
        });

        // --- 4. Client side (concurrent sender) ---
        let connection = client_endpoint.connect(server_addr, "localhost")?.await?;
        println!(
            "Client: Connected, starting {} parallel streams...",
            STREAM_COUNT
        );

        let start_send = Instant::now();
        let mut client_tasks = Vec::new();

        // Start sending tasks concurrently
        for i in 0..STREAM_COUNT {
            let conn = connection.clone();
            client_tasks.push(tokio::spawn(async move {
                // Open unidirectional stream
                let mut send = conn.open_uni().await.expect("Failed to open stream");

                // Construct data: use i as the padding marker to verify isolation
                // All bytes are filled with (i % 255)
                let fill_byte = (i % 255) as u8;
                let data = vec![fill_byte; STREAM_SIZE];
                let bytes_data = Bytes::from(data);

                send.write_chunk(bytes_data).await.expect("Write failed");
                send.finish().expect("Finish failed");
                // Wait for Server to acknowledge receipt of FIN
                send.stopped().await.expect("Stopped failed");
            }));
        }

        // Wait for all sending tasks to complete
        futures::future::join_all(client_tasks).await;

        let send_duration = start_send.elapsed();
        println!("Client: All streams sent in {:.2?}", send_duration);

        // Close connection
        connection.close(0u32.into(), b"done");

        // Wait for Server to finish
        let _ = tokio::time::timeout(Duration::from_secs(10), server_handle).await;

        Ok(())
    }

    #[tokio::test]
    async fn test_gso() {
        let (tx, mut sent) = channel(1);
        let socket = QuicSocket {
            addr: "127.0.0.1:0".parse().unwrap(),
            rx: AtomicRefCell::new(channel(1).1),
            tx,
        };
        let header_len = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        for (len, segment_size) in [
            (64, None),
            (3000, Some(1000)),
            (2173, Some(1000)),
            (0, None),
        ] {
            let contents: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let transmit = Transmit {
                destination: "127.0.0.1:8000".parse().unwrap(),
                ecn: Some(EcnCodepoint::Ect0),
                contents: &contents,
                segment_size,
                src_ip: None,
            };
            socket.try_send(&transmit).unwrap();
            let packet = sent.recv().await.unwrap();
            assert_eq!(packet.addr, transmit.destination);
            assert_eq!(packet.ecn, transmit.ecn);
            let mut packets = packet.payload.into_segments();
            let stride = segment_size.unwrap_or(len.max(1));
            for i in 0..len.div_ceil(stride).max(1) {
                let mut packet = packets.next().unwrap();
                assert_eq!(&packet[..header_len], vec![0; header_len]);
                assert_eq!(
                    &packet[header_len..],
                    &contents[i * stride..len.min((i + 1) * stride)]
                );
                let ptr = packet.as_ptr();
                packet.extend_from_slice(&[0; TAIL_RESERVED_SIZE]);
                assert_eq!(ptr, packet.as_ptr());
            }
            assert!(packets.next().is_none());
        }
        assert_eq!(
            QuicSegments::new(&[1], Some(0)).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    fn endpoint_pair_with_configs(
        client_endpoint_config: EndpointConfig,
        server_endpoint_config: EndpointConfig,
    ) -> (Endpoint, Endpoint) {
        let server_config = server_config();
        let client_config = client_config();

        let (socket_client, socket_server) = make_socket_pair();

        let mut client_endpoint = Endpoint::new_with_abstract_socket(
            client_endpoint_config,
            Some(server_config.clone()),
            Arc::new(socket_client),
            default_runtime().unwrap(),
        )
        .unwrap();
        client_endpoint.set_default_client_config(client_config.clone());

        let mut server_endpoint = Endpoint::new_with_abstract_socket(
            server_endpoint_config,
            Some(server_config),
            Arc::new(socket_server),
            default_runtime().unwrap(),
        )
        .unwrap();
        server_endpoint.set_default_client_config(client_config);

        (client_endpoint, server_endpoint)
    }

    async fn assert_stream_roundtrip(connection: &Connection) -> anyhow::Result<()> {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let mut buf = vec![0u8; 4];
        recv.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        Ok(())
    }

    #[tokio::test]
    async fn etq1_handshake_streams_both_ways() -> anyhow::Result<()> {
        // New client and new server negotiate ETQ1 and echo a stream in both
        // directions, exercising the packet-number-bound checksum on
        // Initial, Handshake and 1-RTT packets.
        let (client_endpoint, server_endpoint) =
            endpoint_pair_with_configs(endpoint_config(), endpoint_config());
        let server_addr = server_endpoint.local_addr()?;

        let server = tokio::spawn(async move {
            let Some(incoming) = server_endpoint.accept().await else {
                panic!("no incoming connection");
            };
            let connection = incoming.await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let mut buf = vec![0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            send.write_all(&buf).await.unwrap();
            send.finish().unwrap();
            let _ = connection.closed().await;
        });

        let connection = client_endpoint
            .connect_with(etq1_client_config(), server_addr, "localhost")?
            .await?;

        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let mut buf = vec![0u8; 4];
        recv.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");

        connection.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        Ok(())
    }

    #[tokio::test]
    async fn etq1_against_legacy_server_falls_back_to_version_1() -> anyhow::Result<()> {
        // A new client dialing a legacy (version 1 only) server must see
        // VersionMismatch for ETQ1 and succeed after falling back to the
        // legacy client config, mirroring NatDstQuicConnector::connect.
        let (client_endpoint, server_endpoint) =
            endpoint_pair_with_configs(endpoint_config(), endpoint_config_with_versions(vec![1]));
        let server_addr = server_endpoint.local_addr()?;

        let server = tokio::spawn(async move {
            let Some(incoming) = server_endpoint.accept().await else {
                return;
            };
            let connection = incoming.await.unwrap();
            if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut buf = vec![0u8; 4];
                recv.read_exact(&mut buf).await.unwrap();
                send.write_all(&buf).await.unwrap();
                send.finish().unwrap();
            }
            let _ = connection.closed().await;
        });

        let err = client_endpoint
            .connect_with(etq1_client_config(), server_addr, "localhost")?
            .await
            .expect_err("legacy server must reject ETQ1");
        assert!(
            matches!(err, ConnectionError::VersionMismatch),
            "unexpected error: {err:?}"
        );

        let connection = client_endpoint
            .connect_with(client_config(), server_addr, "localhost")?
            .await?;
        assert_stream_roundtrip(&connection).await?;

        connection.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        Ok(())
    }

    #[tokio::test]
    async fn legacy_client_against_etq1_server() -> anyhow::Result<()> {
        // An old client keeps working against a new (dual version) server.
        let (client_endpoint, server_endpoint) =
            endpoint_pair_with_configs(endpoint_config_with_versions(vec![1]), endpoint_config());
        let server_addr = server_endpoint.local_addr()?;

        let server = tokio::spawn(async move {
            let Some(incoming) = server_endpoint.accept().await else {
                return;
            };
            let connection = incoming.await.unwrap();
            if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut buf = vec![0u8; 4];
                recv.read_exact(&mut buf).await.unwrap();
                send.write_all(&buf).await.unwrap();
                send.finish().unwrap();
            }
            let _ = connection.closed().await;
        });

        let connection = client_endpoint.connect(server_addr, "localhost")?.await?;
        assert_stream_roundtrip(&connection).await?;

        connection.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        Ok(())
    }
    #[tokio::test]
    async fn connect_with_etq1_falls_back_for_legacy_server() -> anyhow::Result<()> {
        // The shared ETQ1-first dial helper used by the quic:// tunnel: a
        // legacy server rejects ETQ1 via version negotiation and the helper
        // must transparently fall back to version 1.
        let (client_endpoint, server_endpoint) =
            endpoint_pair_with_configs(endpoint_config(), endpoint_config_with_versions(vec![1]));
        let server_addr = server_endpoint.local_addr()?;

        let server = tokio::spawn(async move {
            let Some(incoming) = server_endpoint.accept().await else {
                return;
            };
            let connection = incoming.await.unwrap();
            if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut buf = vec![0u8; 4];
                recv.read_exact(&mut buf).await.unwrap();
                send.write_all(&buf).await.unwrap();
                send.finish().unwrap();
            }
            let _ = connection.closed().await;
        });

        let connection = connect_with_etq1(&client_endpoint, server_addr, "localhost").await?;
        assert_stream_roundtrip(&connection).await?;

        connection.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        Ok(())
    }

    #[tokio::test]
    async fn stalled_handshake_does_not_block_other_clients() -> anyhow::Result<()> {
        let server_addr: SocketAddr = "127.0.0.1:4443".parse()?;
        let stalled_addr: SocketAddr = "127.0.0.1:4444".parse()?;
        let healthy_addr: SocketAddr = "127.0.0.1:4445".parse()?;

        let (server_in_tx, server_in_rx) = channel(64);
        let (server_out_tx, mut server_out_rx) = channel(64);
        let (stalled_in_tx, stalled_in_rx) = channel(64);
        let (stalled_out_tx, mut stalled_out_rx) = channel(64);
        let (healthy_in_tx, healthy_in_rx) = channel(64);
        let (healthy_out_tx, mut healthy_out_rx) = channel(64);

        let server_socket = QuicSocket {
            addr: server_addr,
            rx: AtomicRefCell::new(server_in_rx),
            tx: server_out_tx,
        };
        let stalled_socket = QuicSocket {
            addr: stalled_addr,
            rx: AtomicRefCell::new(stalled_in_rx),
            tx: stalled_out_tx,
        };
        let healthy_socket = QuicSocket {
            addr: healthy_addr,
            rx: AtomicRefCell::new(healthy_in_rx),
            tx: healthy_out_tx,
        };

        let server_endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            Some(server_config()),
            Arc::new(server_socket),
            default_runtime().unwrap(),
        )?;
        let mut stalled_client = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            None,
            Arc::new(stalled_socket),
            default_runtime().unwrap(),
        )?;
        stalled_client.set_default_client_config(client_config());
        let mut healthy_client = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            None,
            Arc::new(healthy_socket),
            default_runtime().unwrap(),
        )?;
        healthy_client.set_default_client_config(client_config());

        // Forward client Initial packets to server, but drop server replies to stalled_addr.
        let router_cancel = CancellationToken::new();
        let rc = router_cancel.clone();
        let router = tokio::spawn(async move {
            let _keep_stalled_in = stalled_in_tx;
            let header_len = ZCPacketType::NIC.get_packet_offsets().payload_offset;
            loop {
                select! {
                    _ = rc.cancelled() => break,
                    Some(pkt) = stalled_out_rx.recv() => {
                        for mut seg in pkt.payload.into_segments() {
                            seg.advance(header_len);
                            let _ = server_in_tx.send(QuicPacket::new(stalled_addr, seg, pkt.ecn)).await;
                        }
                    }
                    Some(pkt) = healthy_out_rx.recv() => {
                        for mut seg in pkt.payload.into_segments() {
                            seg.advance(header_len);
                            let _ = server_in_tx.send(QuicPacket::new(healthy_addr, seg, pkt.ecn)).await;
                        }
                    }
                    Some(pkt) = server_out_rx.recv() => {
                        if pkt.addr == healthy_addr {
                            for mut seg in pkt.payload.into_segments() {
                                seg.advance(header_len);
                                let _ = healthy_in_tx.send(QuicPacket::new(server_addr, seg, pkt.ecn)).await;
                            }
                        }
                    }
                }
            }
        });

        let (accepted_tx, mut accepted_rx) = channel::<(SocketAddr, SocketAddr)>(8);
        let cancel = CancellationToken::new();
        let receiver_task = tokio::spawn(QuicStreamReceiver::run_accept_loop(
            server_endpoint,
            JoinSet::new(),
            cancel.clone(),
            move |mut stream| {
                let accepted_tx = accepted_tx.clone();
                async move {
                    let conn_data = QuicStreamReceiver::read_stream_header(&mut stream).await?;
                    let parsed = QuicConnData::decode(conn_data.as_ref())?;
                    let src: SocketAddr = parsed.src.context("missing src")?.into();
                    let dst: SocketAddr = parsed.dst.context("missing dst")?.into();
                    let _ = accepted_tx.send((src, dst)).await;
                    Ok(())
                }
            },
        ));

        // Start a handshake that will stall because server replies are dropped.
        let _stalled = stalled_client.connect(server_addr, "localhost")?;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A second healthy client must complete its handshake promptly without waiting on the stalled peer.
        let healthy_conn = timeout(
            Duration::from_secs(2),
            healthy_client.connect(server_addr, "localhost")?,
        )
        .await
        .context("healthy client blocked by stalled handshake")??;
        let (mut send, _recv) = healthy_conn.open_bi().await?;
        let conn_data = QuicConnData {
            src: Some(SocketAddr::from(([10, 0, 0, 1], 12345)).into()),
            dst: Some(SocketAddr::from(([10, 0, 0, 2], 80)).into()),
        };
        let payload = conn_data.encode_to_vec();
        send.write_all(&(payload.len() as u16).to_be_bytes())
            .await?;
        send.write_all(&payload).await?;
        send.finish()?;

        let (src, dst) = timeout(Duration::from_secs(2), accepted_rx.recv())
            .await
            .context("timed out waiting for accepted stream")?
            .context("accepted stream channel closed")?;
        assert_eq!(src, SocketAddr::from(([10, 0, 0, 1], 12345)));
        assert_eq!(dst, SocketAddr::from(([10, 0, 0, 2], 80)));

        healthy_conn.close(0u32.into(), b"done");
        cancel.cancel();
        router_cancel.cancel();
        let _ = timeout(Duration::from_secs(2), receiver_task).await;
        let _ = timeout(Duration::from_secs(2), router).await;
        Ok(())
    }

    #[tokio::test]
    async fn quic_socket_poll_recv_registers_waker_after_dropping_oversized_packet() {
        let (in_tx, in_rx) = channel(8);
        let (out_tx, _out_rx) = channel(8);
        let socket = Arc::new(QuicSocket {
            addr: SocketAddr::from(([10, 0, 0, 1], 0)),
            rx: AtomicRefCell::new(in_rx),
            tx: out_tx,
        });
        let peer_addr = SocketAddr::from(([10, 0, 0, 2], 1234));

        // Enqueue an oversized packet that exceeds the single 64-byte receive buffer.
        in_tx
            .send(QuicPacket::new(
                peer_addr,
                BytesMut::from(&[0xaa; 128][..]),
                None,
            ))
            .await
            .unwrap();

        let socket_clone = socket.clone();
        let recv_task = tokio::spawn(async move {
            std::future::poll_fn(|cx| {
                let mut storage = [0u8; 64];
                let mut bufs = [IoSliceMut::new(&mut storage)];
                let mut metas = [RecvMeta::default()];
                match socket_clone.poll_recv(cx, &mut bufs, &mut metas) {
                    Poll::Ready(Ok(count)) => Poll::Ready(Ok((count, metas[0].len, storage))),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        });

        // Give poll_recv a chance to drop the oversized packet and park on Pending.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Now send a valid packet; if the waker was registered, recv_task must wake and receive it.
        in_tx
            .send(QuicPacket::new(
                peer_addr,
                BytesMut::from(&b"hello"[..]),
                None,
            ))
            .await
            .unwrap();

        let (count, len, storage) = timeout(Duration::from_secs(1), recv_task)
            .await
            .expect("poll_recv must wake after dropping an oversized packet")
            .unwrap()
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(len, 5);
        assert_eq!(&storage[..5], b"hello");
    }

    #[tokio::test]
    async fn proxy_stream_survives_heavy_scattered_drops_without_gap_overflow() -> anyhow::Result<()>
    {
        let addr_a: SocketAddr = "127.0.0.1:5100".parse()?;
        let addr_b: SocketAddr = "127.0.0.1:5101".parse()?;

        let (tx_a_out, mut rx_a_out) = channel::<QuicPacket<QuicSegments>>(8192);
        let (tx_b_in, rx_b_in) = channel::<QuicPacket>(8192);
        let (tx_b_out, rx_b_out) = channel::<QuicPacket<QuicSegments>>(8192);
        let (tx_a_in, rx_a_in) = channel::<QuicPacket>(8192);

        // Drop 10% of data-plane packets in a scattered pattern after handshake
        // to create dense non-contiguous stream gaps that previously tripped
        // quinn-proto's MAX_CHUNKS (1024) guard under a 4 MiB single-stream window.
        tokio::spawn(async move {
            let mut seq: u64 = 0;
            let header_len = ZCPacketType::NIC.get_packet_offsets().payload_offset;
            while let Some(packet) = rx_a_out.recv().await {
                for mut payload in packet.payload.into_segments() {
                    payload.advance(header_len);
                    seq += 1;
                    if seq > 20 && seq.is_multiple_of(10) {
                        continue;
                    }
                    if tx_b_in
                        .send(QuicPacket::new(addr_a, payload, packet.ecn))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        });
        forward(rx_b_out, tx_a_in, addr_b);

        let socket_client = Arc::new(QuicSocket {
            addr: addr_a,
            rx: AtomicRefCell::new(rx_a_in),
            tx: tx_a_out,
        });
        let socket_server = Arc::new(QuicSocket {
            addr: addr_b,
            rx: AtomicRefCell::new(rx_b_in),
            tx: tx_b_out,
        });

        let ep_cfg = endpoint_config_with_max_udp_payload(vec![QUIC_VERSION_ETQ1, 1], 1352);
        let mut client_endpoint = Endpoint::new_with_abstract_socket(
            ep_cfg.clone(),
            Some(proxy_server_config()),
            socket_client,
            default_runtime().expect("tokio runtime"),
        )?;
        client_endpoint.set_default_client_config(proxy_etq1_client_config());

        let server_endpoint = Endpoint::new_with_abstract_socket(
            ep_cfg,
            Some(proxy_server_config()),
            socket_server,
            default_runtime().expect("tokio runtime"),
        )?;

        const TOTAL_BYTES: usize = 4 * 1024 * 1024;
        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow!("missing incoming connection"))?;
            let conn = incoming.await?;
            let (_send, mut recv) = conn.accept_bi().await?;
            let mut received = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            while let Some(n) = recv.read(&mut buf).await? {
                received += n;
            }
            let close_reason = conn.close_reason();
            Ok::<(usize, Option<ConnectionError>), anyhow::Error>((received, close_reason))
        });

        let conn = client_endpoint.connect(addr_b, "localhost")?.await?;
        let (mut send, _recv) = conn.open_bi().await?;
        let chunk = vec![0x5au8; 64 * 1024];
        let mut remaining = TOTAL_BYTES;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            send.write_all(&chunk[..n]).await?;
            remaining -= n;
        }
        send.finish()?;

        let (received, server_close_reason) = timeout(Duration::from_secs(15), server_task)
            .await
            .context("server read timed out under scattered drops")???;
        assert_eq!(received, TOTAL_BYTES);
        assert!(
            server_close_reason.is_none(),
            "unexpected server close reason: {server_close_reason:?}"
        );
        conn.close(0u32.into(), b"done");
        Ok(())
    }
}
