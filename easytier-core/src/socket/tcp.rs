use std::{fmt, io, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::socket::{IpVersion, SocketContext, SocketListener};

/// 已拆分的 TCP 流读取端。
pub type VirtualTcpReadHalf = Box<dyn AsyncRead + Unpin + Send + 'static>;
/// 已拆分的 TCP 流写入端。
pub type VirtualTcpWriteHalf = Box<dyn AsyncWrite + Unpin + Send + 'static>;
/// TCP 流拆分后的收发端。
pub type VirtualTcpSplit = (VirtualTcpReadHalf, VirtualTcpWriteHalf);

/// 可移植的 TCP 字节流端点。宿主适配器提供流读写及套接字地址，隧道层在此基础上分帧。
pub trait VirtualTcpSocket: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// 将流拆分成独立持有的读写两端。默认实现共享底层流；原生运行时可使用其无锁拆分能力。
    fn into_split(self) -> VirtualTcpSplit
    where
        Self: Sized,
    {
        let (reader, writer) = tokio::io::split(self);
        (Box::new(reader), Box::new(writer))
    }

    /// 本地套接字地址。
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// 远端套接字地址。
    fn peer_addr(&self) -> io::Result<SocketAddr>;

    /// 宿主记录在隧道管理信息中的可选传输名称。
    fn transport_label(&self) -> Option<&str> {
        None
    }
}

/// 宿主创建 TCP 套接字的用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpSocketPurpose {
    /// 节点直连拨号。
    DirectConnect,
    /// FakeTCP 传输。
    FakeTcp,
    /// TCP 打洞。
    HolePunch,
    /// 手动端点拨号。
    ManualConnect,
    /// TCP 代理的目标连接。
    ProxyNat,
    /// TCP STUN 探测。
    StunProbe,
    /// SOCKS5 代理连接。
    Socks5,
    /// 端口转发。
    PortForward,
    /// 用户数据面的 TCP 操作。
    DataPlane,
}

/// TCP 套接字的本地绑定策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpBindOptions {
    /// 创建套接字所用的网络上下文。
    #[serde(default)]
    pub context: SocketContext,
    /// 在绑定、连接或监听前请求宿主保护套接字以绕过 VPN，并等待确认。默认为启用，序列化输入省略时亦如此。本地监听器显式关闭；接收到的子连接继承此要求。
    #[serde(default = "super::default_need_protect")]
    pub need_protect: bool,
    /// 本地套接字地址。
    pub local_addr: Option<SocketAddr>,
    /// 绑定的网络设备名。
    pub bind_device: Option<String>,
    /// 为 `None` 时，由宿主套接字适配器决定平台默认值。
    pub reuse_addr: Option<bool>,
    /// 允许复用监听端口。
    pub reuse_port: bool,
    /// 将 IPv6 套接字限定为仅 IPv6。
    pub only_v6: bool,
}

impl TcpBindOptions {
    /// 创建默认的 TCP 绑定选项，由宿主选择本地地址。
    pub fn new() -> Self {
        Self {
            context: SocketContext::default(),
            need_protect: super::default_need_protect(),
            local_addr: None,
            bind_device: None,
            reuse_addr: None,
            reuse_port: false,
            only_v6: false,
        }
    }

    /// 指定本地绑定地址。
    pub fn with_local_addr(mut self, local_addr: Option<SocketAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    /// 指定宿主路由标记。
    pub fn with_socket_mark(mut self, socket_mark: Option<u32>) -> Self {
        self.context.socket_mark = socket_mark;
        self
    }

    /// 替换套接字的网络上下文。
    pub fn with_context(mut self, context: SocketContext) -> Self {
        self.context = context;
        self
    }

    /// 设置是否要求宿主保护套接字以绕过 VPN。
    pub fn with_need_protect(mut self, need_protect: bool) -> Self {
        self.need_protect = need_protect;
        self
    }

    /// 限定使用的 IP 版本。
    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.context.ip_version = ip_version;
        self
    }

    /// 指定绑定设备。
    pub fn with_bind_device(mut self, bind_device: Option<String>) -> Self {
        self.bind_device = bind_device;
        self
    }

    /// 设置地址复用。
    pub fn with_reuse_addr(mut self, reuse_addr: bool) -> Self {
        self.reuse_addr = Some(reuse_addr);
        self
    }

    /// 设置端口复用。
    pub fn with_reuse_port(mut self, reuse_port: bool) -> Self {
        self.reuse_port = reuse_port;
        self
    }

    /// 设置是否仅使用 IPv6。
    pub fn with_only_v6(mut self, only_v6: bool) -> Self {
        self.only_v6 = only_v6;
        self
    }
}

impl Default for TcpBindOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// 发起 TCP 连接时需要的目标与绑定参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConnectOptions {
    /// 要连接的远端地址。
    pub remote_addr: SocketAddr,
    /// 本地套接字绑定选项。
    pub bind: TcpBindOptions,
    /// 宿主处理此套接字的用途。
    pub purpose: TcpSocketPurpose,
}

impl TcpConnectOptions {
    /// 生成节点直连使用的选项。
    pub fn direct_connect(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            bind: TcpBindOptions::default(),
            purpose: TcpSocketPurpose::DirectConnect,
        }
    }

    /// 更新套接字用途。
    pub fn with_purpose(mut self, purpose: TcpSocketPurpose) -> Self {
        self.purpose = purpose;
        self
    }

    /// 生成打洞使用的选项。
    pub fn hole_punch(remote_addr: SocketAddr, local_addr: Option<SocketAddr>) -> Self {
        Self {
            remote_addr,
            bind: TcpBindOptions::default().with_local_addr(local_addr),
            purpose: TcpSocketPurpose::HolePunch,
        }
    }

    /// 生成手动拨号使用的选项。
    pub fn manual_connect(remote_addr: SocketAddr, local_addr: Option<SocketAddr>) -> Self {
        Self {
            remote_addr,
            bind: TcpBindOptions::default().with_local_addr(local_addr),
            purpose: TcpSocketPurpose::ManualConnect,
        }
    }

    /// 生成代理 NAT 使用的选项。
    pub fn proxy_nat(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            bind: TcpBindOptions::default(),
            purpose: TcpSocketPurpose::ProxyNat,
        }
    }

    /// 生成 STUN 探测使用的选项。
    pub fn stun_probe(remote_addr: SocketAddr, local_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
            purpose: TcpSocketPurpose::StunProbe,
        }
    }

    /// 生成 SOCKS5 使用的选项。
    pub fn socks5(remote_addr: SocketAddr) -> Self {
        Self::direct_connect(remote_addr).with_purpose(TcpSocketPurpose::Socks5)
    }

    /// 生成端口转发使用的选项。
    pub fn port_forward(remote_addr: SocketAddr) -> Self {
        Self::direct_connect(remote_addr).with_purpose(TcpSocketPurpose::PortForward)
    }

    /// 生成用户数据面使用的选项。
    pub fn data_plane(remote_addr: SocketAddr) -> Self {
        Self::direct_connect(remote_addr).with_purpose(TcpSocketPurpose::DataPlane)
    }

    /// 替换本地绑定参数。
    pub fn with_bind(mut self, bind: TcpBindOptions) -> Self {
        self.bind = bind;
        self
    }
}

/// 按请求建立宿主 TCP 连接的接口。
#[async_trait]
pub trait VirtualTcpSocketFactory: Send + Sync + 'static {
    /// 工厂返回的已连接套接字类型。
    type Socket: VirtualTcpSocket;

    /// 根据请求连接远端地址。
    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket>;
}

/// 可移植的 TCP 监听接口。
#[async_trait]
pub trait VirtualTcpListener: Send + Sync + 'static {
    /// 工厂返回的已连接套接字类型。
    type Socket: VirtualTcpSocket;

    /// 本地套接字地址。
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// 等待并接受一个 TCP 连接。
    async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)>;
}

/// 建立 TCP 监听端点的用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpListenPurpose {
    /// 节点直连拨号。
    DirectConnect,
    /// TCP 打洞。
    HolePunch,
    /// 手动端点拨号。
    ManualConnect,
    /// TCP 代理的目标连接。
    ProxyNat,
    /// SOCKS5 代理连接。
    Socks5,
    /// 端口转发。
    PortForward,
    /// 通过绑定保留端口。
    PortLease,
}

/// 创建 TCP 监听器的绑定与用途参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpListenOptions {
    /// 本地套接字绑定选项。
    pub bind: TcpBindOptions,
    /// 宿主处理此套接字的用途。
    pub purpose: TcpListenPurpose,
}

impl TcpListenOptions {
    /// 生成节点直连使用的选项。
    pub fn direct_connect(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::DirectConnect,
        }
    }

    /// 生成打洞使用的选项。
    pub fn hole_punch(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::HolePunch,
        }
    }

    /// 生成手动拨号使用的选项。
    pub fn manual_connect(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::ManualConnect,
        }
    }

    /// 生成代理 NAT 使用的选项。
    pub fn proxy_nat(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default()
                .with_need_protect(false)
                .with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::ProxyNat,
        }
    }

    /// 生成 SOCKS5 使用的选项。
    pub fn socks5(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default()
                .with_need_protect(false)
                .with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::Socks5,
        }
    }

    /// 生成端口转发使用的选项。
    pub fn port_forward(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default()
                .with_need_protect(false)
                .with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::PortForward,
        }
    }

    /// 生成保留端口的监听选项。
    pub fn port_lease(local_addr: SocketAddr) -> Self {
        Self {
            bind: TcpBindOptions::default()
                .with_need_protect(false)
                .with_local_addr(Some(local_addr)),
            purpose: TcpListenPurpose::PortLease,
        }
    }

    /// 替换本地绑定参数。
    pub fn with_bind(mut self, bind: TcpBindOptions) -> Self {
        self.bind = bind;
        self
    }
}

/// 建立宿主 TCP 监听器的工厂。
#[async_trait]
pub trait VirtualTcpListenerFactory: Send + Sync + 'static {
    /// 工厂返回的监听器类型。
    type Listener: VirtualTcpListener;

    /// 在指定本地地址建立监听。
    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>>;
}

type AcceptedTcpSocket<F> =
    <<F as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

/// 将 TCP 监听器适配为核心监听端点。
pub struct TcpSocketListener<F>
where
    F: VirtualTcpListenerFactory,
{
    url: url::Url,
    options: TcpListenOptions,
    factory: Arc<F>,
    listener: Option<Arc<F::Listener>>,
}

impl<F> TcpSocketListener<F>
where
    F: VirtualTcpListenerFactory,
{
    /// 使用指定选项构建 TCP 监听端点。
    pub fn new_with_options(url: url::Url, options: TcpListenOptions, factory: Arc<F>) -> Self {
        Self {
            url,
            options,
            factory,
            listener: None,
        }
    }

    fn listener(&self) -> anyhow::Result<Arc<F::Listener>> {
        self.listener
            .clone()
            .ok_or_else(|| anyhow::anyhow!("tcp socket listener is not started"))
    }
}

impl<F> fmt::Debug for TcpSocketListener<F>
where
    F: VirtualTcpListenerFactory,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSocketListener")
            .field("url", &self.url)
            .field("options", &self.options)
            .field("listening", &self.listener.is_some())
            .finish()
    }
}

#[async_trait]
impl<F> SocketListener for TcpSocketListener<F>
where
    F: VirtualTcpListenerFactory,
{
    type Accepted = AcceptedTcpSocket<F>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        // 再次监听会替换原来的绑定，即使前次操作已报错。
        self.listener = None;
        let listener = self.factory.bind_tcp(self.options.clone()).await?;
        let local_addr = listener.local_addr()?;
        self.url
            .set_port(Some(local_addr.port()))
            .map_err(|_| anyhow::anyhow!("failed to update tcp listener port for {}", self.url))?;
        self.options.bind.local_addr = Some(local_addr);
        self.listener = Some(listener);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        loop {
            let listener = self.listener()?;
            match listener.accept().await {
                Ok((socket, _)) => return Ok(socket),
                Err(error) if is_retryable_tcp_io_error(&error) => {
                    tracing::warn!(?error, "tcp accept failed with retryable error");
                }
                Err(error) => {
                    tracing::warn!(?error, "tcp accept failed");
                    return Err(error.into());
                }
            }
        }
    }

    fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

pub(crate) fn is_retryable_tcp_io_error(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        NotConnected | ConnectionAborted | ConnectionRefused | ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };

    use tokio::io::{DuplexStream, ReadBuf};

    use super::*;

    struct MockTcpSocket {
        stream: DuplexStream,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    }

    impl MockTcpSocket {
        fn new(local_addr: SocketAddr, peer_addr: SocketAddr) -> Self {
            let (stream, _) = tokio::io::duplex(64);
            Self {
                stream,
                local_addr,
                peer_addr,
            }
        }
    }

    impl AsyncRead for MockTcpSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockTcpSocket {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    impl VirtualTcpSocket for MockTcpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer_addr)
        }
    }

    struct MockTcpListener {
        local_addr: SocketAddr,
        accepts: Mutex<VecDeque<io::Result<MockTcpSocket>>>,
    }

    impl MockTcpListener {
        fn new(local_addr: SocketAddr, accepts: Vec<io::Result<MockTcpSocket>>) -> Self {
            Self {
                local_addr,
                accepts: Mutex::new(accepts.into()),
            }
        }
    }

    #[async_trait::async_trait]
    impl VirtualTcpListener for MockTcpListener {
        type Socket = MockTcpSocket;

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
            let result = self.accepts.lock().unwrap().pop_front();
            match result {
                Some(Ok(socket)) => {
                    let peer_addr = socket.peer_addr()?;
                    Ok((socket, peer_addr))
                }
                Some(Err(error)) => Err(error),
                None => std::future::pending().await,
            }
        }
    }

    struct MockTcpListenerFactory {
        listener: Arc<MockTcpListener>,
        binds: Mutex<Vec<TcpListenOptions>>,
    }

    impl MockTcpListenerFactory {
        fn new(listener: Arc<MockTcpListener>) -> Self {
            Self {
                listener,
                binds: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl VirtualTcpListenerFactory for MockTcpListenerFactory {
        type Listener = MockTcpListener;

        async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
            self.binds.lock().unwrap().push(options);
            Ok(self.listener.clone())
        }
    }

    #[test]
    fn tcp_connect_options_preserve_socket_purpose() {
        let remote_addr = SocketAddr::from(([127, 0, 0, 1], 11010));
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));

        assert_eq!(
            TcpConnectOptions::direct_connect(remote_addr),
            TcpConnectOptions {
                remote_addr,
                bind: TcpBindOptions::default(),
                purpose: TcpSocketPurpose::DirectConnect,
            }
        );
        assert_eq!(
            TcpConnectOptions::hole_punch(remote_addr, Some(local_addr)),
            TcpConnectOptions {
                remote_addr,
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpSocketPurpose::HolePunch,
            }
        );
        assert_eq!(
            TcpConnectOptions::manual_connect(remote_addr, Some(local_addr)),
            TcpConnectOptions {
                remote_addr,
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpSocketPurpose::ManualConnect,
            }
        );
        assert_eq!(
            TcpConnectOptions::proxy_nat(remote_addr),
            TcpConnectOptions {
                remote_addr,
                bind: TcpBindOptions::default(),
                purpose: TcpSocketPurpose::ProxyNat,
            }
        );
        assert_eq!(
            TcpConnectOptions::stun_probe(remote_addr, local_addr),
            TcpConnectOptions {
                remote_addr,
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpSocketPurpose::StunProbe,
            }
        );
        assert_eq!(
            TcpConnectOptions::socks5(remote_addr).purpose,
            TcpSocketPurpose::Socks5
        );
        assert_eq!(
            TcpConnectOptions::port_forward(remote_addr).purpose,
            TcpSocketPurpose::PortForward
        );
        assert_eq!(
            TcpConnectOptions::data_plane(remote_addr).purpose,
            TcpSocketPurpose::DataPlane
        );
    }

    #[test]
    fn tcp_listen_options_preserve_socket_purpose() {
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 11010));

        assert_eq!(
            TcpListenOptions::socks5(local_addr).purpose,
            TcpListenPurpose::Socks5
        );
        assert_eq!(
            TcpListenOptions::port_forward(local_addr).purpose,
            TcpListenPurpose::PortForward
        );
        assert_eq!(
            TcpListenOptions::port_lease(local_addr).purpose,
            TcpListenPurpose::PortLease
        );

        assert_eq!(
            TcpListenOptions::direct_connect(local_addr),
            TcpListenOptions {
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpListenPurpose::DirectConnect,
            }
        );
        assert_eq!(
            TcpListenOptions::hole_punch(local_addr),
            TcpListenOptions {
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpListenPurpose::HolePunch,
            }
        );
        assert_eq!(
            TcpListenOptions::manual_connect(local_addr),
            TcpListenOptions {
                bind: TcpBindOptions::default().with_local_addr(Some(local_addr)),
                purpose: TcpListenPurpose::ManualConnect,
            }
        );
        assert_eq!(
            TcpListenOptions::proxy_nat(local_addr),
            TcpListenOptions {
                bind: TcpBindOptions::default()
                    .with_need_protect(false)
                    .with_local_addr(Some(local_addr)),
                purpose: TcpListenPurpose::ProxyNat,
            }
        );
    }

    #[test]
    fn tcp_bind_options_preserve_socket_configuration() {
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let options = TcpBindOptions::default()
            .with_local_addr(Some(local_addr))
            .with_socket_mark(Some(7))
            .with_bind_device(Some("eth0".to_owned()))
            .with_reuse_addr(true)
            .with_reuse_port(true)
            .with_only_v6(true);

        assert_eq!(
            options,
            TcpBindOptions {
                context: SocketContext::default().with_socket_mark(Some(7)),
                need_protect: true,
                local_addr: Some(local_addr),
                bind_device: Some("eth0".to_owned()),
                reuse_addr: Some(true),
                reuse_port: true,
                only_v6: true,
            }
        );
    }

    #[test]
    fn tcp_bind_default_delegates_reuse_addr_policy_to_host() {
        assert_eq!(TcpBindOptions::default().reuse_addr, None);
        assert!(TcpBindOptions::default().need_protect);
    }

    #[test]
    fn tcp_constructor_protection_defaults_match_endpoint_role() {
        let remote = SocketAddr::from(([192, 0, 2, 1], 11010));
        let local = SocketAddr::from(([0, 0, 0, 0], 11010));

        assert!(TcpConnectOptions::direct_connect(remote).bind.need_protect);
        assert!(TcpConnectOptions::proxy_nat(remote).bind.need_protect);
        assert!(TcpListenOptions::direct_connect(local).bind.need_protect);
        assert!(TcpListenOptions::hole_punch(local).bind.need_protect);
        assert!(TcpListenOptions::manual_connect(local).bind.need_protect);
        assert!(!TcpListenOptions::proxy_nat(local).bind.need_protect);
        assert!(!TcpListenOptions::socks5(local).bind.need_protect);
        assert!(!TcpListenOptions::port_forward(local).bind.need_protect);
        assert!(!TcpListenOptions::port_lease(local).bind.need_protect);
    }

    #[test]
    fn tcp_bind_serde_defaults_to_protected_and_preserves_opt_out() {
        let options: TcpBindOptions = serde_json::from_str(
            r#"{"local_addr":null,"bind_device":null,"reuse_addr":null,"reuse_port":false,"only_v6":false}"#,
        )
        .unwrap();
        assert!(options.need_protect);
        let local = TcpListenOptions::port_forward("0.0.0.0:15555".parse().unwrap());
        let restored: TcpListenOptions =
            serde_json::from_str(&serde_json::to_string(&local).unwrap()).unwrap();
        assert_eq!(restored, local);
        assert!(!restored.bind.need_protect);
    }

    #[tokio::test]
    async fn tcp_socket_listener_binds_and_accepts_socket() {
        let requested_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let bound_addr = SocketAddr::from(([127, 0, 0, 1], 12000));
        let peer_addr = SocketAddr::from(([127, 0, 0, 1], 12001));
        let options = TcpListenOptions::direct_connect(requested_addr);
        let listener = Arc::new(MockTcpListener::new(
            bound_addr,
            vec![Ok(MockTcpSocket::new(bound_addr, peer_addr))],
        ));
        let factory = Arc::new(MockTcpListenerFactory::new(listener));
        let mut socket_listener = TcpSocketListener::new_with_options(
            "tcp://127.0.0.1:0".parse().unwrap(),
            options.clone(),
            factory.clone(),
        );

        socket_listener.listen().await.unwrap();
        let accepted = socket_listener.accept().await.unwrap();

        assert_eq!(socket_listener.local_url().port(), Some(bound_addr.port()));
        assert_eq!(accepted.peer_addr().unwrap(), peer_addr);
        assert_eq!(factory.binds.lock().unwrap().as_slice(), &[options]);
    }

    #[tokio::test]
    async fn tcp_socket_listener_retries_retryable_accept_error() {
        let requested_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let bound_addr = SocketAddr::from(([127, 0, 0, 1], 12010));
        let peer_addr = SocketAddr::from(([127, 0, 0, 1], 12011));
        let listener = Arc::new(MockTcpListener::new(
            bound_addr,
            vec![
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
                Ok(MockTcpSocket::new(bound_addr, peer_addr)),
            ],
        ));
        let factory = Arc::new(MockTcpListenerFactory::new(listener));
        let mut socket_listener = TcpSocketListener::new_with_options(
            "tcp://127.0.0.1:0".parse().unwrap(),
            TcpListenOptions::direct_connect(requested_addr),
            factory,
        );

        socket_listener.listen().await.unwrap();
        let accepted = socket_listener.accept().await.unwrap();

        assert_eq!(accepted.peer_addr().unwrap(), peer_addr);
    }
    #[tokio::test]
    async fn tcp_socket_listener_releases_failed_binding_and_keeps_assigned_port() {
        let bound_addr: SocketAddr = "127.0.0.1:12010".parse().unwrap();
        let listener = Arc::new(MockTcpListener::new(
            bound_addr,
            vec![Err(io::ErrorKind::BrokenPipe.into())],
        ));
        let factory = Arc::new(MockTcpListenerFactory::new(listener));
        let mut socket_listener = TcpSocketListener::new_with_options(
            "tcp://127.0.0.1:0".parse().unwrap(),
            TcpListenOptions::direct_connect("127.0.0.1:0".parse().unwrap()),
            factory.clone(),
        );
        socket_listener.listen().await.unwrap();
        assert!(socket_listener.accept().await.is_err());
        assert!(socket_listener.listener.is_some());
        socket_listener.listen().await.unwrap();
        let binds = factory.binds.lock().unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(binds[1].bind.local_addr, Some(bound_addr));
    }
}

mod protected_ports;
pub use protected_ports::ProtectedTcpPortLease;
pub(crate) use protected_ports::ProtectedTcpPortRegistry;
