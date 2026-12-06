use super::codec::{
    AuthenticationMethod, ReplyError, Result, Socks5Command, SocksError, TargetAddr, consts,
    read_address,
};
use crate::foundation::time::{Duration, Instant, sleep_until};
use anyhow::Context;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, info, trace};

#[derive(Clone)]
pub(crate) struct Config<A: Authentication = DenyAuthentication> {
    /// 执行命令请求的超时。
    request_timeout: u64,
    /// 跳过认证层以减少握手往返。
    skip_auth: bool,
    /// 是否解析请求中的域名。
    dns_resolve: bool,
    /// 是否执行已解析的命令。
    execute_command: bool,
    /// 是否支持 UDP 转发。
    allow_udp: bool,
    /// 客户端未提供用户名密码认证时，允许认证策略根据来源地址等条件决定是否接受。
    allow_no_auth: bool,
    /// 用于校验客户端身份的认证实现。
    auth: Option<Arc<A>>,
}

impl<A: Authentication> Default for Config<A> {
    fn default() -> Self {
        Config {
            request_timeout: 10,
            skip_auth: false,
            dns_resolve: true,
            execute_command: true,
            allow_udp: false,
            allow_no_auth: false,
            auth: None,
        }
    }
}

/// 为 SOCKS5 会话提供自定义认证。
#[async_trait::async_trait]
pub(crate) trait Authentication: Send + Sync {
    type Item;

    async fn authenticate(&self, credentials: Option<(String, String)>) -> Option<Self::Item>;
}

/// 始终返回空结果并拒绝认证。
#[derive(Copy, Clone, Default)]
pub(crate) struct DenyAuthentication {}

#[async_trait::async_trait]
impl Authentication for DenyAuthentication {
    type Item = ();

    async fn authenticate(&self, _credentials: Option<(String, String)>) -> Option<Self::Item> {
        None
    }
}

/// 始终接受客户端的身份。
#[derive(Copy, Clone, Default)]
pub(crate) struct AcceptAuthentication {}

#[async_trait::async_trait]
impl Authentication for AcceptAuthentication {
    type Item = ();

    async fn authenticate(&self, _credentials: Option<(String, String)>) -> Option<Self::Item> {
        Some(())
    }
}

impl<A: Authentication> Config<A> {
    /// 指定命令请求的等待时限。
    pub fn set_request_timeout(&mut self, n: u64) -> &mut Self {
        self.request_timeout = n;
        self
    }

    /// 跳过认证握手，直接等待客户端发送命令。
    pub fn set_skip_auth(&mut self, value: bool) -> &mut Self {
        self.skip_auth = value;
        self.auth = None;
        self
    }

    /// 允许没有声明用户名密码认证的客户端进入自定义认证流程，例如由来源地址白名单决定是否接受。
    pub fn set_allow_no_auth(&mut self, value: bool) -> &mut Self {
        self.allow_no_auth = value;
        self
    }
}

#[async_trait::async_trait]
pub(crate) trait AsyncTcpConnector {
    type S: AsyncRead + AsyncWrite + Unpin + Send;

    async fn tcp_connect(&self, addr: SocketAddr, timeout_s: u64) -> Result<Self::S>;
}

#[async_trait::async_trait]
pub(crate) trait Socks5UdpAssociation: Send {
    fn local_addr(&self) -> io::Result<SocketAddr>;

    async fn transfer(self: Box<Self>) -> Result<()>;
}

#[async_trait::async_trait]
pub(crate) trait Socks5ServerRuntime: Send + Sync {
    async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr>;

    async fn bind_udp_association(&self) -> Result<Box<dyn Socks5UdpAssociation>>;
}

/// 在 TCP 字节流上实现 SOCKS5 服务端握手和命令处理。
pub(crate) struct Socks5Socket<
    T: AsyncRead + AsyncWrite + Unpin,
    A: Authentication,
    C: AsyncTcpConnector,
> {
    inner: T,
    config: Arc<Config<A>>,
    target_addr: Option<TargetAddr>,
    cmd: Option<Socks5Command>,
    /// 设置应答消息中返回的地址。
    reply_ip: Option<IpAddr>,
    tcp_connector: C,
    runtime: Arc<dyn Socks5ServerRuntime>,
}

impl<T: AsyncRead + AsyncWrite + Unpin, A: Authentication, C: AsyncTcpConnector>
    Socks5Socket<T, A, C>
{
    pub fn new(
        socket: T,
        config: Arc<Config<A>>,
        tcp_connector: C,
        runtime: Arc<dyn Socks5ServerRuntime>,
    ) -> Self {
        Socks5Socket {
            inner: socket,
            config,
            target_addr: None,
            cmd: None,
            reply_ip: None,
            tcp_connector,
            runtime,
        }
    }

    /// 处理一次客户端 SOCKS 请求的入口。
    pub async fn upgrade_to_socks5(mut self) -> Result<Socks5Socket<T, A, C>> {
        trace!("upgrading to socks5...");

        // 握手阶段。
        if !self.config.skip_auth {
            let methods = self.get_methods().await?;

            let auth_method = self.can_accept_method(methods).await?;

            if self.config.auth.is_some() {
                self.authenticate(auth_method).await?;
            }
        } else {
            debug!("skipping auth");
        }

        match self.request().await {
            Ok(_) => {}
            Err(SocksError::ReplyError(e)) => {
                // 将协议错误对应的响应发回客户端。
                self.reply_error(&e).await?;
                return Err(e.into()); // 继续向上传播错误，结束本连接任务。
            }
            // 遇到其他错误直接结束连接任务。
            Err(d) => return Err(d),
        };

        Ok(self)
    }

    /// 读取客户端支持的认证方法列表。方法 0 表示无需认证，方法 2 表示用户名和密码；服务端从中选择可接受的方法。
    async fn get_methods(&mut self) -> Result<Vec<u8>> {
        trace!("Socks5Socket: get_methods()");
        // 前两个字节依次为 SOCKS 版本和认证方法数量。
        let mut header = [0u8; 2];
        self.inner
            .read_exact(&mut header)
            .await
            .context("Can't read methods")?;
        let [version, methods_len] = header;
        debug!(
            "Handshake headers: [version: {version}, methods len: {len}]",
            version = version,
            len = methods_len,
        );

        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }

        // 客户端支持的方法列表，例如 [0, 1] 或 [0, 1, 2]。
        let mut methods = vec![0u8; methods_len as usize];
        self.inner
            .read_exact(&mut methods)
            .await
            .context("Can't get methods.")?;
        debug!("methods supported sent by the client: {:?}", &methods);

        // 返回选定的方法。
        Ok(methods)
    }

    /// 选择双方支持的认证方法并写回应答。`[5, 0]` 表示接受无认证连接，`[5, 255]` 表示没有可接受的方法。
    async fn can_accept_method(&mut self, client_methods: Vec<u8>) -> Result<u8> {
        let method_supported;

        if let Some(_auth) = self.config.auth.as_ref() {
            if client_methods.contains(&consts::SOCKS5_AUTH_METHOD_PASSWORD) {
                // 客户端支持密码认证。
                method_supported = consts::SOCKS5_AUTH_METHOD_PASSWORD;
            } else {
                // 客户端未提供密码。
                if self.config.allow_no_auth {
                    // 允许无密码模式，由 IP 白名单决定是否接纳。
                    method_supported = consts::SOCKS5_AUTH_METHOD_NONE;
                } else {
                    // 禁用无密码模式时拒绝接入。
                    debug!("Don't support this auth method, reply with (0xff)");
                    self.inner
                        .write_all(&[
                            consts::SOCKS5_VERSION,
                            consts::SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE,
                        ])
                        .await
                        .context("Can't reply with method not acceptable.")?;

                    return Err(SocksError::AuthMethodUnacceptable(client_methods));
                }
            }
        } else {
            method_supported = consts::SOCKS5_AUTH_METHOD_NONE;
        }

        debug!(
            "Reply with method {} ({})",
            AuthenticationMethod::from_u8(method_supported).context("Method not supported")?,
            method_supported
        );
        self.inner
            .write_all(&[consts::SOCKS5_VERSION, method_supported])
            .await
            .context("Can't reply with method auth-none")?;
        Ok(method_supported)
    }

    async fn read_username_password(socket: &mut T) -> Result<(String, String)> {
        trace!("Socks5Socket: authenticate()");
        let mut header = [0u8; 2];
        socket
            .read_exact(&mut header)
            .await
            .context("Can't read user len")?;
        let [version, user_len] = header;
        debug!(
            "Auth: [version: {version}, user len: {len}]",
            version = version,
            len = user_len,
        );

        if user_len < 1 {
            return Err(SocksError::AuthenticationFailed(format!(
                "Username malformed ({} chars)",
                user_len
            )));
        }

        let mut username = vec![0u8; user_len as usize];
        socket
            .read_exact(&mut username)
            .await
            .context("Can't get username.")?;
        debug!("username bytes: {:?}", &username);

        let mut pass_len = [0u8; 1];
        socket
            .read_exact(&mut pass_len)
            .await
            .context("Can't read pass len")?;
        let [pass_len] = pass_len;
        debug!("Auth: [pass len: {len}]", len = pass_len,);

        if pass_len < 1 {
            return Err(SocksError::AuthenticationFailed(format!(
                "Password malformed ({} chars)",
                pass_len
            )));
        }

        let mut password = vec![0u8; pass_len as usize];
        socket
            .read_exact(&mut password)
            .await
            .context("Can't get password.")?;
        debug!("password bytes: {:?}", &password);

        let username = String::from_utf8(username).context("Failed to convert username")?;
        let password = String::from_utf8(password).context("Failed to convert password")?;

        Ok((username, password))
    }

    /// 执行配置的认证策略。客户端声明用户名密码认证，或策略允许处理无认证请求时，会进入此步骤。
    async fn authenticate(&mut self, auth_method: u8) -> Result<A::Item> {
        let credentials = if auth_method == consts::SOCKS5_AUTH_METHOD_PASSWORD {
            let credentials = Self::read_username_password(&mut self.inner).await?;
            Some(credentials)
        } else {
            // 未提交凭证时向认证器传入 None，允许其按来源 IP 等信息判断。
            None
        };

        let auth = self.config.auth.as_ref().context("No auth module")?;

        if let Some(credentials) = auth.authenticate(credentials).await {
            if auth_method == consts::SOCKS5_AUTH_METHOD_PASSWORD {
                // 只有密码认证需要在此处写入响应。
                self.inner
                    .write_all(&[1, consts::SOCKS5_REPLY_SUCCEEDED])
                    .await
                    .context("Can't reply auth success")?;
            }

            info!("User logged successfully.");

            Ok(credentials)
        } else {
            self.inner
                .write_all(&[1, consts::SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE])
                .await
                .context("Can't reply with auth method not acceptable.")?;

            Err(SocksError::AuthenticationRejected(
                "Authentication, rejected.".to_string(),
            ))
        }
    }

    /// 读取并执行请求，将两个阶段产生的协议错误转换为 SOCKS5 应答。
    async fn request(&mut self) -> Result<()> {
        self.read_command().await?;

        if self.config.dns_resolve {
            self.resolve_dns().await?;
        } else {
            debug!("Domain won't be resolved because `dns_resolve`'s config has been turned off.")
        }

        if self.config.execute_command {
            self.execute_command().await?;
        }

        Ok(())
    }

    /// 按 SOCKS5 应答码向客户端报告错误。
    async fn reply_error(&mut self, error: &ReplyError) -> Result<()> {
        let reply = new_reply(error, "0.0.0.0:0".parse().unwrap());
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
            "Request: [version: {version}, command: {cmd}, rev: {rsv}, address_type: {address_type}]",
            version = version,
            cmd = cmd,
            rsv = rsv,
            address_type = address_type,
        );

        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }

        match Socks5Command::from_u8(cmd) {
            None => return Err(ReplyError::CommandNotSupported.into()),
            Some(cmd) => match cmd {
                Socks5Command::TCPConnect => {
                    self.cmd = Some(cmd);
                }
                Socks5Command::UDPAssociate => {
                    if !self.config.allow_udp {
                        return Err(ReplyError::CommandNotSupported.into());
                    }
                    self.cmd = Some(cmd);
                }
                Socks5Command::TCPBind => return Err(ReplyError::CommandNotSupported.into()),
            },
        }

        // 识别地址类型。
        let target_addr = read_address(&mut self.inner, address_type)
            .await
            .map_err(|e| {
                // 记录具体错误。
                error!("{:#}", e);
                // 将错误转换为协议响应。
                ReplyError::AddressTypeNotSupported
            })?;

        self.target_addr = Some(target_addr);

        debug!("Request target is {}", self.target_addr.as_ref().unwrap());

        Ok(())
    }

    /// 解析目的域名。关闭自动解析时，调用方可以手动执行此操作。
    pub async fn resolve_dns(&mut self) -> Result<()> {
        trace!("resolving dns");
        if let Some(target_addr) = self.target_addr.take() {
            // 按目标地址类型决定是否需要 DNS 解析。
            self.target_addr = match target_addr {
                TargetAddr::Domain(_, _) => Some(self.runtime.resolve_dns(target_addr).await?),
                TargetAddr::Ip(_) => Some(target_addr),
            };
        }

        Ok(())
    }

    /// 执行客户端请求的 SOCKS5 命令。
    async fn execute_command(&mut self) -> Result<()> {
        match &self.cmd {
            None => Err(ReplyError::CommandNotSupported.into()),
            Some(cmd) => match cmd {
                Socks5Command::TCPBind => Err(ReplyError::CommandNotSupported.into()),
                Socks5Command::TCPConnect => return self.execute_command_connect().await,
                Socks5Command::UDPAssociate => {
                    if self.config.allow_udp {
                        return self.execute_command_udp_assoc().await;
                    } else {
                        Err(ReplyError::CommandNotSupported.into())
                    }
                }
            },
        }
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

        // 限制 TCP 建连等待时间，及时释放长期未连接的资源。
        let outbound = self
            .tcp_connector
            .tcp_connect(addr, self.config.request_timeout)
            .await?;

        debug!("Connected to remote destination");

        self.inner
            .write_all(&new_reply(
                &ReplyError::Succeeded,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            ))
            .await
            .context("Can't write successful reply")?;

        self.inner.flush().await.context("Can't flush the reply!")?;

        debug!("Wrote success");

        transfer(&mut self.inner, outbound).await
    }

    /// 绑定临时 UDP 端口，接收客户端数据报并转发到远端。
    async fn execute_command_udp_assoc(&mut self) -> Result<()> {
        // DST.ADDR 和 DST.PORT 表示客户端预计用于发送关联 UDP 数据报的地址和端口。
        // RFC 1928 第 6 页允许服务端据此限制来源；当前实现未作此限制。见 https://datatracker.ietf.org/doc/html/rfc1928
        let _not_used = self.target_addr.as_ref();

        // 使用 IPv6 UDP 套接字，以便接受 IPv4 和 IPv6 客户端。
        let association = self.runtime.bind_udp_association().await?;

        // 优先使用预先填入的响应 IP 地址。
        self.inner
            .write_all(&new_reply(
                &ReplyError::Succeeded,
                SocketAddr::new(
                    self.reply_ip.context("invalid reply ip")?,
                    association.local_addr()?.port(),
                ),
            ))
            .await
            .context("Can't write successful reply")?;

        debug!("Wrote success");

        association.transfer().await?;

        Ok(())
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

// 从固定位置取出值以满足 Pin 的可变借用约束。参见 https://users.rust-lang.org/t/take-in-impl-future-cannot-borrow-data-in-a-dereference-of-pin/52042
impl<T, A: Authentication, S: AsyncTcpConnector> Unpin for Socks5Socket<T, A, S> where
    T: AsyncRead + AsyncWrite + Unpin
{
}

/// 直接从底层连接读取字节。
impl<T, A: Authentication, S: AsyncTcpConnector> AsyncRead for Socks5Socket<T, A, S>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buf)
    }
}

/// 直接向底层连接写入字节。
impl<T, A: Authentication, S: AsyncTcpConnector> AsyncWrite for Socks5Socket<T, A, S>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// 按 SOCKS5 规范生成应答码。
fn new_reply(error: &ReplyError, sock_addr: SocketAddr) -> Vec<u8> {
    let (addr_type, mut ip_oct, mut port) = match sock_addr {
        SocketAddr::V4(sock) => (
            consts::SOCKS5_ADDR_TYPE_IPV4,
            sock.ip().octets().to_vec(),
            sock.port().to_be_bytes().to_vec(),
        ),
        SocketAddr::V6(sock) => (
            consts::SOCKS5_ADDR_TYPE_IPV6,
            sock.ip().octets().to_vec(),
            sock.port().to_be_bytes().to_vec(),
        ),
    };

    let mut reply = vec![
        consts::SOCKS5_VERSION,
        error.as_u8(), // 将错误转换为协议状态码。
        0x00,          // 保留字节。
        addr_type,     // 地址类型为 IPv4、IPv6 或域名。
    ];
    reply.append(&mut ip_oct);
    reply.append(&mut port);

    reply
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    struct SimpleUserPassword {
        username: String,
        password: String,
    }

    #[async_trait::async_trait]
    impl Authentication for SimpleUserPassword {
        type Item = ();

        async fn authenticate(&self, credentials: Option<(String, String)>) -> Option<Self::Item> {
            credentials
                .filter(|(username, password)| {
                    username == &self.username && password == &self.password
                })
                .map(|_| ())
        }
    }

    impl<A: Authentication> Config<A> {
        fn with_authentication<T: Authentication + 'static>(self, authentication: T) -> Config<T> {
            Config {
                request_timeout: self.request_timeout,
                skip_auth: self.skip_auth,
                dns_resolve: self.dns_resolve,
                execute_command: self.execute_command,
                allow_udp: self.allow_udp,
                allow_no_auth: self.allow_no_auth,
                auth: Some(Arc::new(authentication)),
            }
        }
    }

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

        async fn bind_udp_association(&self) -> Result<Box<dyn Socks5UdpAssociation>> {
            Err(SocksError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP is not used by this test runtime",
            )))
        }
    }

    fn connector(outbound: DuplexStream) -> TestConnector {
        TestConnector {
            outbound: Mutex::new(Some(outbound)),
        }
    }

    #[tokio::test]
    async fn no_auth_connect_handshake_transfers_bidirectionally() {
        let (server_stream, mut client_stream) = tokio::io::duplex(1024);
        let (outbound, mut destination_stream) = tokio::io::duplex(1024);
        let mut config = Config::<AcceptAuthentication>::default();
        config.set_allow_no_auth(true);
        let socket = Socks5Socket::new(
            server_stream,
            Arc::new(config),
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
    async fn unresolved_domain_keeps_dns_disabled_failure_semantics() {
        let (server_stream, _client_stream) = tokio::io::duplex(128);
        let (outbound, _destination_stream) = tokio::io::duplex(128);
        let mut socket = Socks5Socket::new(
            server_stream,
            Arc::new(Config::<AcceptAuthentication>::default()),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        socket.target_addr = Some(TargetAddr::Domain("peer.example".into(), 443));

        let error = socket.execute_command_connect().await.unwrap_err();

        assert!(matches!(error, SocksError::Io(_)));
    }

    #[tokio::test]
    async fn password_authentication_rejection_preserves_wire_reply() {
        let (server_stream, mut client_stream) = tokio::io::duplex(128);
        let (outbound, _destination_stream) = tokio::io::duplex(128);
        let config =
            Config::<DenyAuthentication>::default().with_authentication(SimpleUserPassword {
                username: "user".to_string(),
                password: "correct".to_string(),
            });
        let socket = Socks5Socket::new(
            server_stream,
            Arc::new(config),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        let task = tokio::spawn(socket.upgrade_to_socks5());

        client_stream.write_all(&[5, 1, 2]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client_stream.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [5, 2]);

        client_stream
            .write_all(&[
                1, 4, b'u', b's', b'e', b'r', 5, b'w', b'r', b'o', b'n', b'g',
            ])
            .await
            .unwrap();
        let mut auth_reply = [0u8; 2];
        client_stream.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [1, 0xff]);

        let err = task
            .await
            .unwrap()
            .err()
            .expect("wrong password must reject authentication");
        assert!(matches!(err, SocksError::AuthenticationRejected(_)));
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
