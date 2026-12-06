use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
};

use async_trait::async_trait;
use bytes::BytesMut;
use serde::{Deserialize, Serialize};

use crate::socket::{IpVersion, SocketContext};

use super::UdpSessionSendBurst;
use super::packet::{new_v4_hole_punch_packet, new_v6_hole_punch_packet};

/// UDP 数据报的接收元数据。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSocketRecvMeta {
    /// 报文到达的本地 IP。
    pub dst_ip: Option<IpAddr>,
}

/// UDP 数据报的发送控制信息。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSocketSendMeta {
    /// 发送报文使用的源 IP。
    pub src_ip: Option<IpAddr>,
    /// 发送报文使用的源接口索引。
    pub src_ifindex: Option<u32>,
}

/// 可移植套接字实现需支持接收的最大 UDP 数据报长度。
pub const MAX_UDP_DATAGRAM_SIZE: usize = u16::MAX as usize;

/// 会话复用层接受的数据报长度上限。EasyTier、WireGuard 和 QUIC 数据报受传输 MTU 限制，可检测截断的原生宿主按该上限分配接收缓冲区。
pub const MAX_UDP_SESSION_DATAGRAM_SIZE: usize = 8 * 1024;

/// 宿主收发的 UDP 数据报及元数据。
#[derive(Debug)]
pub struct UdpSocketDatagram {
    /// 数据报的有效载荷。
    pub payload: BytesMut,
    /// 通信对端地址。
    pub remote_addr: SocketAddr,
    /// 与本次收发关联的控制信息。
    pub meta: UdpSocketRecvMeta,
}

/// 可移植的 UDP 套接字收发接口。
pub trait VirtualUdpSocket: Send + Sync + 'static {
    /// 查询实际绑定的本地地址。
    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    /// 返回套接字使用的网络上下文。
    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    /// 向指定对端发送数据报。
    fn send_to(
        &self,
        data: &[u8],
        addr: SocketAddr,
    ) -> impl Future<Output = std::io::Result<usize>> + Send;

    /// 上一读者移交套接字后、新会话开始接收前进行准备，探测方仍可写入。出错时停用该套接字，再次移交已准备的套接字时保留未读数据报。
    fn prepare_session(&self) -> io::Result<()>;

    /// 返回单次 GSO 发送允许的最大分段数。
    fn max_gso_segments(&self) -> usize {
        1
    }

    /// 返回已提交的字节数，其范围覆盖开头若干完整数据报。出错时均未提交；不支持分段时可逐个重试。
    fn send_session_datagram(
        &self,
        data: &[u8],
        addr: SocketAddr,
        segment_size: Option<usize>,
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            if segment_size.is_some() {
                return Err(io::ErrorKind::Unsupported.into());
            }
            self.send_to(data, addr).await
        }
    }

    /// 提交已就绪的会话数据。具有共享可写回调的后端可以连续发送有限数量的数据报，默认实现只提交第一个。
    fn send_session_burst(
        &self,
        addr: SocketAddr,
        burst: &mut UdpSessionSendBurst<'_>,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        Self: Sized,
    {
        burst.send_one(self, addr)
    }

    /// 接收数据报及其对端地址。
    fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> impl Future<Output = std::io::Result<(usize, SocketAddr)>> + Send;

    /// 使用指定元数据向对端发送数据报。
    fn send_to_with_meta(
        &self,
        data: &[u8],
        addr: SocketAddr,
        meta: UdpSocketSendMeta,
    ) -> impl Future<Output = std::io::Result<usize>> + Send {
        async move {
            let _ = meta;
            self.send_to(data, addr).await
        }
    }

    /// 接收数据报并返回对端地址和可用的接收元数据。
    fn recv_from_with_meta(
        &self,
        buf: &mut [u8],
    ) -> impl Future<Output = std::io::Result<(usize, SocketAddr, UdpSocketRecvMeta)>> + Send {
        async move {
            let (len, addr) = self.recv_from(buf).await?;
            Ok((len, addr, UdpSocketRecvMeta::default()))
        }
    }

    /// 接收拥有独立存储的数据报，丢弃超过上限的报文。
    fn recv_datagram(
        &self,
        max_len: usize,
    ) -> impl Future<Output = io::Result<UdpSocketDatagram>> + Send {
        async move {
            // 某些宿主会静默截断数据报，预留一个字节检测超长输入。
            let capacity = max_len.saturating_add(1).min(MAX_UDP_DATAGRAM_SIZE);
            let mut payload = BytesMut::zeroed(capacity);
            loop {
                let (len, remote_addr, meta) = self.recv_from_with_meta(&mut payload).await?;
                if len <= max_len {
                    payload.truncate(len);
                    return Ok(UdpSocketDatagram {
                        payload,
                        remote_addr,
                        meta,
                    });
                }
            }
        }
    }

    /// 批量接收最多 `max_batch` 个数据报，默认实现回退到单包 `recv_datagram`。
    fn recv_datagrams(
        &self,
        max_len: usize,
        max_batch: usize,
        out: &mut Vec<UdpSocketDatagram>,
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            if max_batch == 0 {
                return Ok(0);
            }
            let datagram = self.recv_datagram(max_len).await?;
            out.push(datagram);
            Ok(1)
        }
    }
}

/// 在共享 UDP 端口上处理 STUN 请求的接口。
#[async_trait]
pub trait UdpSessionStunResponder<S>: Send + Sync + 'static
where
    S: VirtualUdpSocket,
{
    /// 处理请求并生成可选的 STUN 应答。
    async fn respond_stun(
        &self,
        socket: Arc<S>,
        datagram: &[u8],
        remote_addr: SocketAddr,
    ) -> io::Result<()>;
}

/// 忽略 STUN 请求的默认响应器。
#[derive(Debug, Default)]
pub struct NoopUdpSessionStunResponder;

#[async_trait]
impl<S: VirtualUdpSocket> UdpSessionStunResponder<S> for NoopUdpSessionStunResponder {
    async fn respond_stun(
        &self,
        _socket: Arc<S>,
        _datagram: &[u8],
        _remote_addr: SocketAddr,
    ) -> io::Result<()> {
        Ok(())
    }
}

/// 发送 IPv4 打洞控制数据报。
pub async fn send_v4_hole_punch_control_packet<F>(
    factory: &F,
    context: SocketContext,
    listener_port: u16,
    dst_addr: SocketAddrV4,
) -> anyhow::Result<()>
where
    F: VirtualUdpSocketFactory,
{
    let socket = factory
        .bind_udp(
            UdpBindOptions::hole_punch_control()
                .with_need_protect(false)
                .with_context(context.with_ip_version(IpVersion::V4))
                .with_local_addr(Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    0,
                )))),
        )
        .await?;
    let packet = new_v4_hole_punch_packet(&dst_addr).into_bytes();
    let listener_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener_port));
    socket.send_to(&packet, listener_addr).await?;
    Ok(())
}

/// 发送 IPv6 打洞控制数据报。
pub async fn send_v6_hole_punch_control_packet<F>(
    factory: &F,
    context: SocketContext,
    listener_port: u16,
    dst_addr: SocketAddrV6,
    preferred_src: Option<PreferredIpv6Source>,
) -> anyhow::Result<()>
where
    F: VirtualUdpSocketFactory,
{
    let socket = factory
        .bind_udp(
            UdpBindOptions::hole_punch_control()
                .with_need_protect(false)
                .with_context(context.with_ip_version(IpVersion::V6))
                .with_local_addr(Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::LOCALHOST,
                    0,
                    0,
                    0,
                )))),
        )
        .await?;
    let packet = new_v6_hole_punch_packet(&dst_addr, preferred_src).into_bytes();
    let listener_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, listener_port, 0, 0));
    socket.send_to(&packet, listener_addr).await?;
    Ok(())
}

/// 宿主创建 UDP 套接字的用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpSocketPurpose {
    /// 发送或接收打洞控制报文。
    HolePunchControl,
    /// 作为打洞候选端口。
    HolePunchCandidate,
    /// 建立节点直连。
    DirectConnect,
    /// 在指定端口接收入站数据。
    PortBoundListener,
    /// 代理 NAT 流量。
    ProxyNat,
    /// 探测 STUN 映射。
    StunProbe,
    /// 承载 SOCKS5 UDP 流量。
    Socks5,
    /// 转发指定端口的 UDP 流量。
    PortForward,
    /// 绑定并保留一个端口。
    PortLease,
}

/// 创建 UDP 套接字时的绑定和用途参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpBindOptions {
    /// 套接字的网络上下文。
    #[serde(default)]
    pub context: SocketContext,
    /// 在绑定或收发数据前请求并确认宿主套接字保护。默认绕过 VPN，本地及 TUN 端点显式关闭该选项。
    #[serde(default = "crate::socket::default_need_protect")]
    pub need_protect: bool,
    /// 查询实际绑定的本地地址。
    pub local_addr: Option<SocketAddr>,
    /// 需要绑定的网络设备。
    pub bind_device: Option<String>,
    /// 允许复用本地地址。
    pub reuse_addr: bool,
    /// 允许复用端口。
    pub reuse_port: bool,
    /// 仅接受 IPv6 报文。
    pub only_v6: bool,
    /// 宿主创建此套接字的用途。
    pub purpose: UdpSocketPurpose,
}

impl UdpBindOptions {
    fn for_purpose(purpose: UdpSocketPurpose) -> Self {
        Self {
            context: SocketContext::default(),
            need_protect: crate::socket::default_need_protect(),
            local_addr: None,
            bind_device: None,
            reuse_addr: false,
            reuse_port: false,
            only_v6: false,
            purpose,
        }
    }

    /// 生成打洞控制套接字的绑定选项。
    pub fn hole_punch_control() -> Self {
        Self::for_purpose(UdpSocketPurpose::HolePunchControl)
    }

    /// 生成候选打洞套接字的绑定选项。
    pub fn hole_punch_candidate() -> Self {
        Self::for_purpose(UdpSocketPurpose::HolePunchCandidate)
    }

    /// 生成节点直连的绑定选项。
    pub fn direct_connect() -> Self {
        Self::for_purpose(UdpSocketPurpose::DirectConnect)
    }

    /// 生成固定端口监听的绑定选项。
    pub fn port_bound_listener(local_addr: SocketAddr) -> Self {
        Self {
            local_addr: Some(local_addr),
            ..Self::for_purpose(UdpSocketPurpose::PortBoundListener)
        }
    }

    /// 生成代理 NAT 的绑定选项。
    pub fn proxy_nat() -> Self {
        Self::for_purpose(UdpSocketPurpose::ProxyNat)
    }

    /// 生成 STUN 探测的绑定选项。
    pub fn stun_probe() -> Self {
        Self::for_purpose(UdpSocketPurpose::StunProbe)
    }

    /// 生成 SOCKS5 的绑定选项。
    pub fn socks5() -> Self {
        Self::for_purpose(UdpSocketPurpose::Socks5)
    }

    /// 生成端口转发的绑定选项。
    pub fn port_forward(local_addr: SocketAddr) -> Self {
        Self::for_purpose(UdpSocketPurpose::PortForward)
            .with_need_protect(false)
            .with_local_addr(Some(local_addr))
    }

    /// 生成端口预留的绑定选项。
    pub fn port_lease(local_addr: SocketAddr) -> Self {
        Self::for_purpose(UdpSocketPurpose::PortLease)
            .with_need_protect(false)
            .with_local_addr(Some(local_addr))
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

    /// 替换套接字网络上下文。
    pub fn with_context(mut self, context: SocketContext) -> Self {
        self.context = context;
        self
    }

    /// 指定宿主是否应保护套接字以绕过 VPN。
    pub fn with_need_protect(mut self, need_protect: bool) -> Self {
        self.need_protect = need_protect;
        self
    }

    /// 限定允许的 IP 地址族。
    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.context.ip_version = ip_version;
        self
    }

    /// 指定本地网络设备。
    pub fn with_bind_device(mut self, bind_device: Option<String>) -> Self {
        self.bind_device = bind_device;
        self
    }

    /// 设置地址复用。
    pub fn with_reuse_addr(mut self, reuse_addr: bool) -> Self {
        self.reuse_addr = reuse_addr;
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

impl Default for UdpBindOptions {
    fn default() -> Self {
        // 保留默认套接字用途和配置，仅在发送本地控制包的回环调用点显式覆盖。
        Self::for_purpose(UdpSocketPurpose::HolePunchControl)
    }
}

#[cfg(test)]
mod option_tests {
    use super::*;

    #[test]
    fn udp_constructor_protection_defaults_match_endpoint_role() {
        let local = SocketAddr::from(([0, 0, 0, 0], 11010));

        assert!(UdpBindOptions::default().need_protect);
        assert!(UdpBindOptions::hole_punch_control().need_protect);
        assert!(UdpBindOptions::hole_punch_candidate().need_protect);
        assert!(UdpBindOptions::direct_connect().need_protect);
        assert!(UdpBindOptions::port_bound_listener(local).need_protect);
        assert!(UdpBindOptions::proxy_nat().need_protect);
        assert!(UdpBindOptions::stun_probe().need_protect);
        assert!(UdpBindOptions::socks5().need_protect);
        assert!(!UdpBindOptions::port_forward(local).need_protect);
        assert!(!UdpBindOptions::port_lease(local).need_protect);
    }

    #[test]
    fn udp_bind_serde_defaults_to_protected_and_preserves_opt_out() {
        let options: UdpBindOptions = serde_json::from_str(
            r#"{"local_addr":null,"bind_device":null,"reuse_addr":false,"reuse_port":false,"only_v6":false,"purpose":"DirectConnect"}"#,
        )
        .unwrap();
        assert!(options.need_protect);
        let local = UdpBindOptions::port_forward("0.0.0.0:15555".parse().unwrap());
        let restored: UdpBindOptions =
            serde_json::from_str(&serde_json::to_string(&local).unwrap()).unwrap();
        assert_eq!(restored, local);
        assert!(!restored.need_protect);
    }
}

/// 根据绑定参数创建宿主 UDP 套接字的接口。
#[async_trait]
pub trait VirtualUdpSocketFactory: Send + Sync + 'static {
    /// 工厂创建的 UDP 套接字类型。
    type Socket: VirtualUdpSocket;

    /// 按给定选项绑定 UDP 套接字。
    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>>;
}

/// 用于 IPv6 源地址选择的地址和接口。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferredIpv6Source {
    /// 建议使用的源 IPv6 地址。
    pub ip: Ipv6Addr,
    /// 对应的网络接口索引。
    pub ifindex: u32,
}
