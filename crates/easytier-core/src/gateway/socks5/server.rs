use super::codec::{ReplyError, Result, SocksError, TargetAddr, consts, read_address};
use crate::foundation::time::{Duration, Instant, sleep_until};
use anyhow::Context;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, info, trace};

#[derive(Clone, Copy)]
pub(crate) struct Socks5Config {
    /// 执行 TCP CONNECT 建连的超时（秒）。
    pub(crate) request_timeout: u64,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            request_timeout: 10,
        }
    }
}

#[async_trait::async_trait]
pub(crate) trait AsyncTcpConnector {
    type S: AsyncRead + AsyncWrite + Unpin + Send;

    async fn tcp_connect(&self, addr: SocketAddr, timeout_s: u64) -> Result<Self::S>;
}

#[async_trait::async_trait]
pub(crate) trait Socks5ServerRuntime: Send + Sync {
    async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr>;
}

/// 在 TCP 字节流上实现 SOCKS5 无认证 TCP CONNECT 服务端握手和转发。
pub(crate) struct Socks5Socket<T: AsyncRead + AsyncWrite + Unpin, C: AsyncTcpConnector> {
    inner: T,
    config: Socks5Config,
    target_addr: Option<TargetAddr>,
    tcp_connector: C,
    runtime: Arc<dyn Socks5ServerRuntime>,
}

impl<T: AsyncRead + AsyncWrite + Unpin, C: AsyncTcpConnector> Socks5Socket<T, C> {
    pub fn new(
        socket: T,
        config: Socks5Config,
        tcp_connector: C,
        runtime: Arc<dyn Socks5ServerRuntime>,
    ) -> Self {
        Self {
            inner: socket,
            config,
            target_addr: None,
            tcp_connector,
            runtime,
        }
    }

    /// 处理一次客户端 SOCKS5 请求的入口。
    pub async fn upgrade_to_socks5(mut self) -> Result<()> {
        trace!("upgrading to socks5...");

        self.negotiate_no_auth().await?;

        match self.request().await {
            Ok(()) => Ok(()),
            Err(SocksError::ReplyError(e)) => {
                self.reply_error(&e).await?;
                Err(e.into())
            }
            Err(e) => Err(e),
        }
    }

    /// 读取客户端方法列表并选择无认证方式（`[5, 0]`）。
    async fn negotiate_no_auth(&mut self) -> Result<()> {
        let mut header = [0u8; 2];
        self.inner
            .read_exact(&mut header)
            .await
            .context("Can't read methods")?;
        let [version, methods_len] = header;
        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }

        let mut methods = vec![0u8; methods_len as usize];
        self.inner
            .read_exact(&mut methods)
            .await
            .context("Can't get methods.")?;
        debug!("methods supported sent by the client: {:?}", &methods);

        let method = if methods.contains(&consts::SOCKS5_AUTH_METHOD_NONE) {
            consts::SOCKS5_AUTH_METHOD_NONE
        } else {
            consts::SOCKS5_AUTH_NO_ACCEPTABLE_METHODS
        };
        self.inner
            .write_all(&[consts::SOCKS5_VERSION, method])
            .await
            .context("Can't send authentication method selection")?;
        self.inner.flush().await?;
        if method == consts::SOCKS5_AUTH_NO_ACCEPTABLE_METHODS {
            return Err(SocksError::NoAcceptableMethod);
        }
        Ok(())
    }

    /// 读取、解析域名并执行 TCP CONNECT 命令。
    async fn request(&mut self) -> Result<()> {
        self.read_command().await?;
        self.resolve_dns().await?;
        self.execute_command_connect().await
    }

    /// 按 SOCKS5 应答码向客户端报告错误。
    async fn reply_error(&mut self, error: &ReplyError) -> Result<()> {
        let reply = new_reply(error, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        debug!("reply error to be written: {:?}", &reply);

        self.inner
            .write_all(&reply)
            .await
            .context("Can't write the reply!")?;
        self.inner.flush().await.context("Can't flush the reply!")?;
        Ok(())
    }

    /// 读取命令请求中的版本、命令、保留位、地址类型、目的地址和端口，并检查格式。
    async fn read_command(&mut self) -> Result<()> {
        let mut header = [0u8; 4];
        self.inner
            .read_exact(&mut header)
            .await
            .context("Malformed request")?;
        let [version, cmd, rsv, address_type] = header;
        debug!(
            "Request: [version: {version}, command: {cmd}, rsv: {rsv}, address_type: {address_type}]"
        );

        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }
        if cmd != consts::SOCKS5_CMD_TCP_CONNECT {
            return Err(ReplyError::CommandNotSupported.into());
        }

        let target_addr = read_address(&mut self.inner, address_type)
            .await
            .map_err(|e| {
                error!("{:#}", e);
                ReplyError::AddressTypeNotSupported
            })?;
        debug!("Request target is {target_addr}");
        self.target_addr = Some(target_addr);
        Ok(())
    }

    /// 解析目的域名。
    async fn resolve_dns(&mut self) -> Result<()> {
        trace!("resolving dns");
        if let Some(target_addr) = self.target_addr.take() {
            self.target_addr = match target_addr {
                TargetAddr::Domain(_, _) => Some(self.runtime.resolve_dns(target_addr).await?),
                TargetAddr::Ip(_) => Some(target_addr),
            };
        }
        Ok(())
    }

    /// 连接客户端指定的目标地址并双向转发字节流。
    async fn execute_command_connect(&mut self) -> Result<()> {
        let addr = match self.target_addr.as_ref().context("target_addr empty")? {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain(_, _) => {
                return Err(io::Error::other(
                    "domain must be resolved when SOCKS DNS resolution is enabled",
                )
                .into());
            }
        };

        let outbound = self
            .tcp_connector
            .tcp_connect(addr, self.config.request_timeout)
            .await?;

        debug!("Connected to remote destination");

        self.inner
            .write_all(&new_reply(
                &ReplyError::Succeeded,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ))
            .await
            .context("Can't write successful reply")?;
        self.inner.flush().await.context("Can't flush the reply!")?;

        debug!("Wrote success");

        transfer(&mut self.inner, outbound).await
    }
}

/// 半关闭后连续无读写进展的最长等待时间。
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 在两个实现兼容读写接口的端点间双向复制数据。
async fn transfer<I, O>(inbound: I, outbound: O) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let progress = TransferProgress::default();
    let mut inbound = ProgressStream {
        inner: inbound,
        progress: &progress,
    };
    let mut outbound = ProgressStream {
        inner: outbound,
        progress: &progress,
    };
    let mut copy = pin!(tokio::io::copy_bidirectional_with_sizes(
        &mut inbound,
        &mut outbound,
        64 * 1024,
        64 * 1024,
    ));
    let mut idle_deadline = Instant::now();
    let mut idle_timer = None;

    // The copy forwards EOF and waits for the other peer to finish. A peer that
    // never answers the EOF would otherwise hold both sockets forever.
    let copied = poll_fn(|cx| {
        if let Poll::Ready(ret) = copy.as_mut().poll(cx) {
            return Poll::Ready(Some(ret));
        }
        if !progress.half_closed() {
            return Poll::Pending;
        }

        // Progress is only recorded while polling the copy above, so the
        // deadline always follows the latest read, write or EOF.
        if progress.take() {
            idle_deadline = Instant::now() + HALF_CLOSE_IDLE_TIMEOUT;
        }
        let timer = idle_timer.get_or_insert_with(|| Box::pin(sleep_until(idle_deadline)));
        // Progress only moves the deadline; the timer catches up when it fires.
        while timer.as_mut().poll(cx).is_ready() {
            if Instant::now() >= idle_deadline {
                return Poll::Ready(None);
            }
            timer.as_mut().reset(idle_deadline);
        }
        Poll::Pending
    })
    .await;

    match copied {
        Some(Ok(res)) => info!("transfer closed ({}, {})", res.0, res.1),
        Some(Err(err)) => error!("transfer error: {:?}", err),
        None => info!(
            "transfer closed after half-close idle for {:?}",
            HALF_CLOSE_IDLE_TIMEOUT
        ),
    };

    Ok(())
}

/// Shared by both streams of one transfer.
#[derive(Default)]
struct TransferProgress {
    half_closed: AtomicBool,
    progressed: AtomicBool,
}

impl TransferProgress {
    fn record(&self) {
        self.progressed.store(true, Ordering::Relaxed);
    }

    fn record_eof(&self) {
        self.half_closed.store(true, Ordering::Relaxed);
        self.record();
    }

    fn half_closed(&self) -> bool {
        self.half_closed.load(Ordering::Relaxed)
    }

    /// Returns whether any progress was recorded since the last call.
    fn take(&self) -> bool {
        self.progressed.swap(false, Ordering::Relaxed)
    }
}

/// Reports reads, writes and EOF of one side of a transfer.
struct ProgressStream<'a, S> {
    inner: S,
    progress: &'a TransferProgress,
}

impl<S: AsyncRead + Unpin> AsyncRead for ProgressStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let has_room = buf.remaining() > 0;
        let ret = Pin::new(&mut this.inner).poll_read(cx, buf);

        if let Poll::Ready(Ok(())) = ret {
            if buf.filled().len() > filled {
                this.progress.record();
            } else if has_room {
                this.progress.record_eof();
            }
        }
        ret
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let ret = Pin::new(&mut this.inner).poll_write(cx, buf);

        if let Poll::Ready(Ok(written)) = ret
            && written > 0
        {
            this.progress.record();
        }
        ret
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 按 SOCKS5 规范生成应答码。
fn new_reply(error: &ReplyError, sock_addr: SocketAddr) -> Vec<u8> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[consts::SOCKS5_VERSION, error.as_u8(), 0x00]);
    match sock_addr {
        SocketAddr::V4(sock) => {
            reply.push(consts::SOCKS5_ADDR_TYPE_IPV4);
            reply.extend_from_slice(&sock.ip().octets());
            reply.extend_from_slice(&sock.port().to_be_bytes());
        }
        SocketAddr::V6(sock) => {
            reply.push(consts::SOCKS5_ADDR_TYPE_IPV6);
            reply.extend_from_slice(&sock.ip().octets());
            reply.extend_from_slice(&sock.port().to_be_bytes());
        }
    }
    reply
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    struct TestConnector {
        outbound: Mutex<Option<DuplexStream>>,
    }

    #[async_trait::async_trait]
    impl AsyncTcpConnector for TestConnector {
        type S = DuplexStream;

        async fn tcp_connect(&self, _addr: SocketAddr, _timeout_s: u64) -> Result<Self::S> {
            self.outbound
                .lock()
                .unwrap()
                .take()
                .context("test outbound already taken")
                .map_err(Into::into)
        }
    }

    struct TestRuntime;

    #[async_trait::async_trait]
    impl Socks5ServerRuntime for TestRuntime {
        async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr> {
            Ok(target_addr)
        }
    }

    fn connector(outbound: DuplexStream) -> TestConnector {
        TestConnector {
            outbound: Mutex::new(Some(outbound)),
        }
    }

    #[tokio::test]
    async fn rejects_methods_without_no_auth() {
        let (server, mut client) = tokio::io::duplex(64);
        let (outbound, _destination) = tokio::io::duplex(64);
        let socket = Socks5Socket::new(
            server,
            Socks5Config::default(),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        let task = tokio::spawn(socket.upgrade_to_socks5());
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xff]);
        assert!(matches!(
            task.await.unwrap(),
            Err(SocksError::NoAcceptableMethod)
        ));
    }

    #[tokio::test]
    async fn no_auth_connect_handshake_transfers_bidirectionally() {
        let (server_stream, mut client_stream) = tokio::io::duplex(1024);
        let (outbound, mut destination_stream) = tokio::io::duplex(1024);
        let socket = Socks5Socket::new(
            server_stream,
            Socks5Config::default(),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        let task = tokio::spawn(socket.upgrade_to_socks5());

        client_stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client_stream.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [5, 0]);

        client_stream
            .write_all(&[5, 1, 0, 1, 10, 42, 0, 7, 0, 80])
            .await
            .unwrap();
        let mut connect_reply = [0u8; 10];
        client_stream.read_exact(&mut connect_reply).await.unwrap();
        assert_eq!(connect_reply[0..2], [5, 0]);

        client_stream.write_all(b"request").await.unwrap();
        let mut request = [0u8; 7];
        destination_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");

        destination_stream.write_all(b"response").await.unwrap();
        let mut response = [0u8; 8];
        client_stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");

        drop(client_stream);
        drop(destination_stream);
        assert!(task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn host_dns_failure_returns_socks_connect_reply() {
        use crate::{
            gateway::socks5::HostSocks5ServerRuntime,
            host::dns::{DnsQuery, DnsResolver},
        };
        struct EmptyDns;
        #[async_trait::async_trait]
        impl DnsResolver for EmptyDns {
            async fn resolve(&self, _: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
                Ok(Vec::new())
            }
        }
        let (server, mut client) = tokio::io::duplex(64);
        let (outbound, _dest) = tokio::io::duplex(64);
        let socket = Socks5Socket::new(
            server,
            Socks5Config::default(),
            connector(outbound),
            Arc::new(HostSocks5ServerRuntime::new(
                Arc::new(EmptyDns),
                Default::default(),
            )),
        );
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, 4, b'p', b'e', b'e', b'r', 0, 80])
            .await
            .unwrap();
        assert!(socket.upgrade_to_socks5().await.is_err());
        let mut replies = Vec::new();
        client.read_to_end(&mut replies).await.unwrap();
        assert_eq!(replies, [5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn unresolved_domain_keeps_dns_disabled_failure_semantics() {
        let (server_stream, _client_stream) = tokio::io::duplex(128);
        let (outbound, _destination_stream) = tokio::io::duplex(128);
        let mut socket = Socks5Socket::new(
            server_stream,
            Socks5Config::default(),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        socket.target_addr = Some(TargetAddr::Domain("peer.example".into(), 443));

        let error = socket.execute_command_connect().await.unwrap_err();

        assert!(matches!(error, SocksError::Io(_)));
    }

    /// Relays between two in-memory peers and reports when the relay ends.
    fn spawn_transfer() -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<Instant>) {
        let (inbound, client) = tokio::io::duplex(64);
        let (outbound, destination) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            transfer(inbound, outbound).await.unwrap();
            Instant::now()
        });
        (client, destination, task)
    }

    async fn wait_released(task: tokio::task::JoinHandle<Instant>) -> Instant {
        tokio::time::timeout(HALF_CLOSE_IDLE_TIMEOUT * 3, task)
            .await
            .expect("half-closed transfer must be released")
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn fully_open_idle_transfer_stays_open() {
        let (mut client, mut destination, task) = spawn_transfer();

        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT * 10).await;
        assert!(!task.is_finished());

        client.write_all(b"ping").await.unwrap();
        let mut request = [0u8; 4];
        destination.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");

        drop(client);
        drop(destination);
        task.await.unwrap();
    }

    async fn half_close_deadline_follows_last_progress(client_closes_first: bool) {
        let (mut client, mut destination, task) = spawn_transfer();
        let (closing, remaining) = if client_closes_first {
            (&mut client, &mut destination)
        } else {
            (&mut destination, &mut client)
        };

        // The idle limit only starts with the half-close.
        tokio::time::sleep(Duration::from_secs(17)).await;
        closing.shutdown().await.unwrap();
        let mut forwarded = Vec::new();
        remaining.read_to_end(&mut forwarded).await.unwrap();
        assert!(forwarded.is_empty());

        // Data on the remaining direction restarts the limit.
        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        remaining.write_all(b"late").await.unwrap();
        let mut late = [0u8; 4];
        closing.read_exact(&mut late).await.unwrap();
        assert_eq!(&late, b"late");
        let last_progress = Instant::now();

        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!task.is_finished());
        let finished = wait_released(task).await;
        assert_eq!(finished - last_progress, HALF_CLOSE_IDLE_TIMEOUT);

        // Dropping both relay ends delivers EOF to the side still reading.
        let mut rest = Vec::new();
        closing.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn client_half_close_releases_silent_destination() {
        half_close_deadline_follows_last_progress(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn destination_half_close_releases_silent_client() {
        half_close_deadline_follows_last_progress(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_transfer_relays_paced_response() {
        let (mut client, mut destination, task) = spawn_transfer();

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        destination.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");

        // Each gap stays below the limit while the response spans five limits.
        let gap = HALF_CLOSE_IDLE_TIMEOUT - Duration::from_secs(1);
        let responder = async {
            for chunk in 0..5u8 {
                tokio::time::sleep(gap).await;
                destination.write_all(&[chunk; 256]).await.unwrap();
            }
            destination.shutdown().await.unwrap();
        };
        let reader = async {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        };
        let ((), response) = tokio::join!(responder, reader);

        let expected: Vec<u8> = (0..5u8).flat_map(|chunk| [chunk; 256]).collect();
        assert_eq!(response, expected);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_transfer_releases_blocked_writer() {
        let (mut client, mut destination, task) = spawn_transfer();
        let start = Instant::now();

        client.shutdown().await.unwrap();
        // The client never reads, so the relay cannot deliver the response.
        let writer = tokio::spawn(async move { destination.write_all(&[7u8; 128 * 1024]).await });

        let finished = wait_released(task).await;
        assert_eq!(finished - start, HALF_CLOSE_IDLE_TIMEOUT);
        assert!(writer.await.unwrap().is_err());
        drop(client);
    }
}
