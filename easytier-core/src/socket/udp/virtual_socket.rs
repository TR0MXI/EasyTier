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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSocketRecvMeta {
    pub dst_ip: Option<IpAddr>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSocketSendMeta {
    pub src_ip: Option<IpAddr>,
    pub src_ifindex: Option<u32>,
}

/// Largest UDP datagram that portable socket implementations must receive.
pub const MAX_UDP_DATAGRAM_SIZE: usize = u16::MAX as usize;

/// Largest datagram accepted by the UDP session/multiplexer data plane.
///
/// EasyTier, WireGuard, and QUIC datagrams are bounded by their transport MTU.
/// Keeping this capacity explicit avoids allocating the theoretical UDP maximum
/// for every packet on native hosts that can detect truncation.
pub const MAX_UDP_SESSION_DATAGRAM_SIZE: usize = 8 * 1024;

#[derive(Debug)]
pub struct UdpSocketDatagram {
    pub payload: BytesMut,
    pub remote_addr: SocketAddr,
    pub meta: UdpSocketRecvMeta,
}

#[async_trait]
pub trait VirtualUdpSocket: Send + Sync + 'static {
    fn local_addr(&self) -> std::io::Result<SocketAddr>;

    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize>;

    /// Called after the previous reader hands off the socket and before the
    /// session reader starts. Probes may still write to the same endpoint.
    /// An error retires the socket. A subsequent successful handoff of an
    /// already prepared socket must retain any unread datagrams.
    fn prepare_session(&self) -> io::Result<()>;

    fn max_gso_segments(&self) -> usize {
        1
    }

    /// Returns the number of bytes submitted, always a prefix of whole datagrams.
    /// An error submits none. Unsupported segmentation allows retrying as single datagrams.
    async fn send_session_datagram(
        &self,
        data: &[u8],
        addr: SocketAddr,
        segment_size: Option<usize>,
    ) -> io::Result<usize> {
        if segment_size.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.send_to(data, addr).await
    }

    /// Submit ready session data. Backends with a shared writable callback can
    /// drain a bounded burst there. The portable path submits the first datagram.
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

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;

    async fn send_to_with_meta(
        &self,
        data: &[u8],
        addr: SocketAddr,
        meta: UdpSocketSendMeta,
    ) -> std::io::Result<usize> {
        let _ = meta;
        self.send_to(data, addr).await
    }

    async fn recv_from_with_meta(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, UdpSocketRecvMeta)> {
        let (len, addr) = self.recv_from(buf).await?;
        Ok((len, addr, UdpSocketRecvMeta::default()))
    }

    /// Receive an independently owned datagram, discarding packets over the limit.
    async fn recv_datagram(&self, max_len: usize) -> io::Result<UdpSocketDatagram> {
        // Leave space for a sentinel on hosts that silently truncate datagrams.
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

#[async_trait]
pub trait UdpSessionStunResponder<S>: Send + Sync + 'static
where
    S: VirtualUdpSocket,
{
    async fn respond_stun(
        &self,
        socket: Arc<S>,
        datagram: &[u8],
        remote_addr: SocketAddr,
    ) -> io::Result<()>;
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpSocketPurpose {
    HolePunchControl,
    HolePunchCandidate,
    DirectConnect,
    PortBoundListener,
    ProxyNat,
    StunProbe,
    Socks5,
    PortForward,
    PortLease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpBindOptions {
    #[serde(default)]
    pub context: SocketContext,
    /// Request host VPN bypass before bind or datagram I/O. Protection must be
    /// acknowledged inside creation, not emitted as a fire-and-forget event.
    /// Defaults to true; local/TUN-facing endpoints explicitly opt out.
    #[serde(default = "crate::socket::default_need_protect")]
    pub need_protect: bool,
    pub local_addr: Option<SocketAddr>,
    pub bind_device: Option<String>,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub only_v6: bool,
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

    pub fn hole_punch_control() -> Self {
        Self::for_purpose(UdpSocketPurpose::HolePunchControl)
    }

    pub fn hole_punch_candidate() -> Self {
        Self::for_purpose(UdpSocketPurpose::HolePunchCandidate)
    }

    pub fn direct_connect() -> Self {
        Self::for_purpose(UdpSocketPurpose::DirectConnect)
    }

    pub fn port_bound_listener(local_addr: SocketAddr) -> Self {
        Self {
            local_addr: Some(local_addr),
            ..Self::for_purpose(UdpSocketPurpose::PortBoundListener)
        }
    }

    pub fn proxy_nat() -> Self {
        Self::for_purpose(UdpSocketPurpose::ProxyNat)
    }

    pub fn stun_probe() -> Self {
        Self::for_purpose(UdpSocketPurpose::StunProbe)
    }

    pub fn socks5() -> Self {
        Self::for_purpose(UdpSocketPurpose::Socks5)
    }

    pub fn port_forward(local_addr: SocketAddr) -> Self {
        Self::for_purpose(UdpSocketPurpose::PortForward)
            .with_need_protect(false)
            .with_local_addr(Some(local_addr))
    }

    pub fn port_lease(local_addr: SocketAddr) -> Self {
        Self::for_purpose(UdpSocketPurpose::PortLease)
            .with_need_protect(false)
            .with_local_addr(Some(local_addr))
    }

    pub fn with_local_addr(mut self, local_addr: Option<SocketAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    pub fn with_socket_mark(mut self, socket_mark: Option<u32>) -> Self {
        self.context.socket_mark = socket_mark;
        self
    }

    pub fn with_context(mut self, context: SocketContext) -> Self {
        self.context = context;
        self
    }

    pub fn with_need_protect(mut self, need_protect: bool) -> Self {
        self.need_protect = need_protect;
        self
    }

    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.context.ip_version = ip_version;
        self
    }

    pub fn with_bind_device(mut self, bind_device: Option<String>) -> Self {
        self.bind_device = bind_device;
        self
    }

    pub fn with_reuse_addr(mut self, reuse_addr: bool) -> Self {
        self.reuse_addr = reuse_addr;
        self
    }

    pub fn with_reuse_port(mut self, reuse_port: bool) -> Self {
        self.reuse_port = reuse_port;
        self
    }

    pub fn with_only_v6(mut self, only_v6: bool) -> Self {
        self.only_v6 = only_v6;
        self
    }
}

impl Default for UdpBindOptions {
    fn default() -> Self {
        // Preserve the existing default purpose/socket setup; local-only
        // control packets opt out explicitly at their loopback call sites.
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

#[async_trait]
pub trait VirtualUdpSocketFactory: Send + Sync + 'static {
    type Socket: VirtualUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferredIpv6Source {
    pub ip: Ipv6Addr,
    pub ifindex: u32,
}
