use std::{fmt, marker::PhantomData, sync::Arc};

use async_trait::async_trait;
use rand::seq::IndexedRandom as _;
use tokio::sync::Semaphore;
use url::Url;

use crate::{
    connectivity::{protocol::ServerProtocolAdmissionController, resolve_url_addrs},
    host::dns::DnsResolver,
    socket::{
        IpVersion, ListenerConnectionCounter, SocketContext, SocketListener,
        tcp::{TcpListenOptions, TcpSocketListener, VirtualTcpListenerFactory},
        udp::{
            UdpSessionAcceptKind, UdpSessionListenRequest, UdpSessionSocket as _,
            UdpSessionSocketListener, VirtualUdpSocketFactory,
        },
    },
    tunnel::ring::RingTunnelRegistry,
};

use super::{AcceptedTransport, HostAcceptedTcpSocket};

pub(super) struct RingTransportListener<TcpSocket> {
    url: Url,
    registry: Arc<RingTunnelRegistry>,
    inner: Option<crate::tunnel::ring::RingTunnelSocketListener>,
    tcp_socket: PhantomData<fn() -> TcpSocket>,
}

impl<TcpSocket> RingTransportListener<TcpSocket> {
    pub(super) fn new(url: Url, registry: Arc<RingTunnelRegistry>) -> Self {
        Self {
            url,
            registry,
            inner: None,
            tcp_socket: PhantomData,
        }
    }
}

impl<TcpSocket> fmt::Debug for RingTransportListener<TcpSocket> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingTransportListener")
            .field("url", &self.url)
            .field("listening", &self.inner.is_some())
            .finish()
    }
}

#[async_trait]
impl<TcpSocket> SocketListener for RingTransportListener<TcpSocket>
where
    TcpSocket: Send + 'static,
{
    type Accepted = AcceptedTransport<TcpSocket>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        if self.inner.is_none() {
            if self.url.scheme() != "ring" {
                anyhow::bail!("Ring listener requires ring URL: {}", self.url);
            }
            let local_id = self
                .url
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("ring listener URL has no peer id: {}", self.url))?
                .parse()?;
            self.inner = Some(self.registry.bind(local_id)?);
        }
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let accepted = self
            .inner
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Ring transport listener is not started"))?
            .accept()
            .await?;
        Ok(AcceptedTransport::Tunnel {
            tunnel: accepted.into_tunnel(),
            local_url: self.url.clone(),
        })
    }

    fn local_url(&self) -> Url {
        self.url.clone()
    }
}

pub(super) struct TcpTransportListener<H>
where
    H: VirtualTcpListenerFactory,
{
    url: Url,
    options: TcpListenOptions,
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    upgrade_slots: Option<Arc<Semaphore>>,
    inner: Option<TcpSocketListener<H>>,
}

impl<H> TcpTransportListener<H>
where
    H: VirtualTcpListenerFactory,
{
    pub(super) fn new(
        url: Url,
        options: TcpListenOptions,
        max_pending_upgrades: Option<std::num::NonZeroUsize>,
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
    ) -> Self {
        let upgrade_slots = max_pending_upgrades.map(|limit| Arc::new(Semaphore::new(limit.get())));
        Self {
            url,
            options,
            host,
            dns,
            upgrade_slots,
            inner: None,
        }
    }

    fn inner(&mut self) -> anyhow::Result<&mut TcpSocketListener<H>> {
        self.inner
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("TCP transport listener is not started"))
    }
}

impl<H> fmt::Debug for TcpTransportListener<H>
where
    H: VirtualTcpListenerFactory,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpTransportListener")
            .field("url", &self.url)
            .field("listening", &self.inner.is_some())
            .finish()
    }
}

#[async_trait]
impl<H> SocketListener for TcpTransportListener<H>
where
    H: VirtualTcpListenerFactory,
{
    type Accepted = AcceptedTransport<HostAcceptedTcpSocket<H>>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        if self.inner.is_some() {
            return Ok(());
        }
        let mut options = self.options.clone();
        if options.bind.local_addr.is_none() {
            options.bind.local_addr = Some(
                resolve_listener_addr(&self.url, options.bind.context.clone(), self.dns.as_ref())
                    .await?,
            );
        }
        if let Some(local_addr) = options.bind.local_addr {
            options.bind.context.ip_version = if local_addr.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            options.bind.only_v6 = local_addr.is_ipv6();
        }
        let mut inner =
            TcpSocketListener::new_with_options(self.url.clone(), options, self.host.clone());
        inner.listen().await?;
        self.inner = Some(inner);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let upgrade_permit = match &self.upgrade_slots {
            Some(slots) => Some(slots.clone().acquire_owned().await?),
            None => None,
        };
        let local_url = self.local_url();
        let socket = self.inner()?.accept().await?;
        Ok(AcceptedTransport::Tcp {
            socket,
            local_url,
            upgrade_permit,
        })
    }

    fn local_url(&self) -> Url {
        self.inner
            .as_ref()
            .map(SocketListener::local_url)
            .unwrap_or_else(|| self.url.clone())
    }

    fn connection_counter(&self) -> Arc<dyn ListenerConnectionCounter> {
        self.inner
            .as_ref()
            .map(SocketListener::connection_counter)
            .unwrap_or_else(|| Arc::new(EmptyTransportConnectionCounter))
    }
}

pub(super) struct UdpTransportListener<H, TcpSocket>
where
    H: VirtualUdpSocketFactory,
{
    url: Url,
    request: UdpSessionListenRequest,
    accept_kind: UdpSessionAcceptKind,
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    inner: Option<UdpSessionSocketListener<H>>,
    pub(super) protocol_admission: Option<ServerProtocolAdmissionController>,
    tcp_socket: PhantomData<fn() -> TcpSocket>,
}

impl<H, TcpSocket> UdpTransportListener<H, TcpSocket>
where
    H: VirtualUdpSocketFactory,
{
    pub(super) fn new(
        url: Url,
        request: UdpSessionListenRequest,
        accept_kind: UdpSessionAcceptKind,
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
    ) -> Self {
        let protocol_admission = matches!(
            accept_kind,
            UdpSessionAcceptKind::Classified(crate::socket::udp::UdpSessionProtocol::Quic)
        )
        .then(ServerProtocolAdmissionController::quic);
        Self {
            url,
            request,
            accept_kind,
            host,
            dns,
            inner: None,
            protocol_admission,
            tcp_socket: PhantomData,
        }
    }

    fn inner(&mut self) -> anyhow::Result<&mut UdpSessionSocketListener<H>> {
        self.inner
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("UDP transport listener is not started"))
    }
}

impl<H, TcpSocket> fmt::Debug for UdpTransportListener<H, TcpSocket>
where
    H: VirtualUdpSocketFactory,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UdpTransportListener")
            .field("url", &self.url)
            .field("accept_kind", &self.accept_kind)
            .field("listening", &self.inner.is_some())
            .finish()
    }
}

#[async_trait]
impl<H, TcpSocket> SocketListener for UdpTransportListener<H, TcpSocket>
where
    H: VirtualUdpSocketFactory,
    TcpSocket: Send + 'static,
{
    type Accepted = AcceptedTransport<TcpSocket>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        if self.inner.is_some() {
            return Ok(());
        }
        let mut request = self.request.clone();
        if request.bind.local_addr.is_none() {
            request.bind.local_addr = Some(
                resolve_listener_addr(&self.url, request.bind.context.clone(), self.dns.as_ref())
                    .await?,
            );
        }
        if let Some(local_addr) = request.bind.local_addr {
            request.bind.context.ip_version = if local_addr.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            request.bind.only_v6 = local_addr.is_ipv6();
        }
        let mut inner = UdpSessionSocketListener::new_with_request(
            self.url.clone(),
            request,
            self.accept_kind,
            self.host.clone(),
        );
        inner.listen().await?;
        self.inner = Some(inner);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        loop {
            let session = self.inner()?.accept().await?;
            let admission = match &self.protocol_admission {
                Some(controller) => match controller.try_admit() {
                    Some(admission) => Some(admission),
                    None => {
                        tracing::debug!(
                            peer_addr = ?session.peer_addr(),
                            "drop UDP session after protocol admission limit"
                        );
                        continue;
                    }
                },
                None => None,
            };
            return Ok(AcceptedTransport::Udp {
                session,
                local_url: self.local_url(),
                admission,
            });
        }
    }

    fn local_url(&self) -> Url {
        self.inner
            .as_ref()
            .map(SocketListener::local_url)
            .unwrap_or_else(|| self.url.clone())
    }

    fn connection_counter(&self) -> Arc<dyn ListenerConnectionCounter> {
        self.inner
            .as_ref()
            .map(SocketListener::connection_counter)
            .unwrap_or_else(|| Arc::new(EmptyTransportConnectionCounter))
    }
}

#[derive(Debug)]
pub(super) struct EmptyTransportConnectionCounter;

impl ListenerConnectionCounter for EmptyTransportConnectionCounter {
    fn get(&self) -> Option<u32> {
        None
    }
}

async fn resolve_listener_addr(
    url: &Url,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<std::net::SocketAddr> {
    let default_port = super::super::plan::listener_default_port(url.scheme())
        .ok_or_else(|| anyhow::anyhow!("listener has no default port: {url}"))?;
    resolve_url_addrs(
        url,
        default_port,
        context.with_ip_version(IpVersion::Both),
        dns,
    )
    .await?
    .choose(&mut rand::rng())
    .copied()
    .ok_or_else(|| anyhow::anyhow!("listener has no resolved address: {url}"))
}
