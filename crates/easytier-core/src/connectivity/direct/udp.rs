use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
};

use url::Url;

use crate::{
    connectivity::{
        manual::resolve_remote_addr, peer::ManagedIpv6Lookup, transport::ConnectedUdpSession,
    },
    host::{connector::ManualConnectorHost, dns::DnsResolver},
    socket::{
        IpVersion, SocketContext,
        udp::{UdpBindOptions, UdpSessionLayer, VirtualUdpSocketFactory},
    },
};

use super::mapped_listener_port;
use crate::host::connector::DirectConnectorHost;

pub(super) async fn bind_public_ipv6<H: ManualConnectorHost>(
    managed_ipv6: &impl ManagedIpv6Lookup,
    host: &H,
    dns: &dyn DnsResolver,
    url: &Url,
    context: SocketContext,
) -> anyhow::Result<(Arc<<H as VirtualUdpSocketFactory>::Socket>, SocketAddr)> {
    let default_port =
        mapped_listener_port(url).ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
    let context = context.with_ip_version(IpVersion::V6);
    let remote_addr =
        resolve_remote_addr(managed_ipv6, host, dns, url, default_port, context.clone()).await?;
    let socket = host
        .bind_udp(
            UdpBindOptions::direct_connect()
                .with_context(context)
                .with_local_addr(Some(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))),
        )
        .await?;
    Ok((socket, remote_addr))
}

pub(super) async fn connect_with_socket<H>(
    host: Arc<H>,
    socket: Arc<<H as VirtualUdpSocketFactory>::Socket>,
    remote_addr: SocketAddr,
) -> anyhow::Result<ConnectedUdpSession>
where
    H: DirectConnectorHost,
{
    let layer = Arc::new(UdpSessionLayer::new_with_stun_responder(socket, host)?);
    let session = layer.connect(remote_addr).await?;
    Ok(ConnectedUdpSession::new(session, layer))
}
