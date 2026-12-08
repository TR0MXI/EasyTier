use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::Context;
use async_trait::async_trait;
use easytier_utils::collections::ExpiringSet;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use url::{Host, Url};

use crate::{
    config::{PeerConnId, PeerId},
    connectivity::{
        LocalListenerUrls,
        peer::{DirectConnectorPeer, ManagedIpv6Lookup},
        protocol::ClientProtocolUpgrader,
        stun::{StunInfoProvider, StunSocketMapper},
        transport::{self, ConnectedTransport},
    },
    foundation::task::{PeerTaskLauncher, PeerTaskManager},
    host::dns::DnsResolver,
    proto::{
        common::Void,
        peer_rpc::{
            DirectConnectorRpc, DirectConnectorRpcServer as GeneratedDirectConnectorRpcServer,
            GetIpListRequest, GetIpListResponse, SendUdpHolePunchPacketRequest,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{ProtectedTcpPortRegistry, TcpBindOptions, TcpSocketPurpose},
        udp::{
            UdpBindOptions, UdpSessionMode, VirtualUdpSocket, VirtualUdpSocketFactory,
            send_v4_hole_punch_control_packet, send_v6_hole_punch_control_packet,
        },
    },
    tunnel::{
        Tunnel,
        protocol::{ProtocolTransport, protocol_transport, protocol_uses_udp},
    },
};

use super::manual::{collect_bind_addrs, convert_idn_to_ascii, resolve_remote_addr};
use crate::connectivity::resolve_url_addrs;
use crate::host::connector::DirectConnectorHost;

mod udp;

const DIRECT_CONNECTOR_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(300);
const INVALID_SERVICE_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DIRECT_CONNECT_FALLBACK_DELAY: Duration = Duration::from_millis(200);
const DIRECT_TASK_LOOP_INTERVAL_MS: u64 = 5000;
const MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;
const MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectTransport {
    Tcp(TcpSocketPurpose),
    Udp(UdpSessionMode),
}

impl DirectTransport {
    fn from_url(url: &Url) -> anyhow::Result<Self> {
        match protocol_transport(url.scheme()) {
            Some(ProtocolTransport::Tcp) => Ok(Self::Tcp(TcpSocketPurpose::DirectConnect)),
            Some(ProtocolTransport::FakeTcp) => Ok(Self::Tcp(TcpSocketPurpose::FakeTcp)),
            Some(ProtocolTransport::Udp(mode)) => Ok(Self::Udp(mode)),
            None => anyhow::bail!("unsupported direct transport scheme: {}", url.scheme()),
        }
    }

    fn is_udp(self) -> bool {
        matches!(self, Self::Udp(_))
    }

    fn supports_interface_bind(self) -> bool {
        !matches!(self, Self::Tcp(TcpSocketPurpose::FakeTcp))
    }
}

/// 直连协议选择和本地绑定策略。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectConnectorOptions {
    /// 优先尝试的传输协议。
    pub default_protocol: String,
    /// 允许使用 IPv6 候选地址。
    pub enable_ipv6: bool,
    /// 允许连接公共服务器。
    pub allow_public_server: bool,
    /// 将连接绑定到指定设备。
    pub bind_device: bool,
    /// 允许按接口选择绑定地址。
    pub allow_interface_bind: bool,
    /// TCP 拨号使用的绑定选项。
    pub tcp_bind: TcpBindOptions,
    /// UDP 拨号使用的绑定选项。
    pub udp_bind: UdpBindOptions,
    /// 启用测试用的直连候选地址和对端校验策略。
    #[serde(skip)]
    pub testing: bool,
}

impl Default for DirectConnectorOptions {
    fn default() -> Self {
        Self {
            default_protocol: "tcp".to_owned(),
            enable_ipv6: true,
            allow_public_server: false,
            bind_device: false,
            allow_interface_bind: true,
            tcp_bind: TcpBindOptions::default(),
            udp_bind: UdpBindOptions::direct_connect(),
            testing: false,
        }
    }
}

impl DirectConnectorOptions {
    fn socket_context(&self, transport: DirectTransport, ip_version: IpVersion) -> SocketContext {
        let context = match transport {
            DirectTransport::Tcp(_) => self.tcp_bind.context.clone(),
            DirectTransport::Udp(_) => self.udp_bind.context.clone(),
        };
        context.with_ip_version(ip_version)
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone)]
struct ListenerBlacklistKey(PeerId, String);

pub(crate) struct DirectConnectorAdapters<H: DirectConnectorHost> {
    pub host: Arc<H>,
    pub stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
    pub dns: Arc<dyn DnsResolver>,
    pub protocol:
        Arc<dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>>,
}

struct DirectConnectorData<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    peer_manager: Arc<P>,
    host: Arc<H>,
    protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    dns: Arc<dyn DnsResolver>,
    protocol:
        Arc<dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>>,
    options: DirectConnectorOptions,
    listener_blacklist: ExpiringSet<ListenerBlacklistKey>,
    peer_blacklist: ExpiringSet<PeerId>,
}

pub(crate) struct DirectConnectorManager<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    data: Arc<DirectConnectorData<H, P>>,
    client: PeerTaskManager<DirectConnectorLauncher<H, P>>,
}

impl<H, P> DirectConnectorManager<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    pub(crate) fn new_with_running_listeners(
        peer_manager: Arc<P>,
        adapters: DirectConnectorAdapters<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        options: DirectConnectorOptions,
    ) -> Self {
        let DirectConnectorAdapters {
            host,
            stun,
            dns,
            protocol,
        } = adapters;
        let data = Arc::new(DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports,
            stun,
            running_listeners,
            dns,
            protocol,
            options,
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        });
        let client = PeerTaskManager::new_with_external_signal(
            DirectConnectorLauncher(data.clone()),
            Some(peer_manager.p2p_demand_notify()),
        );
        Self { data, client }
    }

    pub fn run(&self) {
        self.run_as_server();
        self.run_as_client();
    }

    fn rpc_handler(&self) -> DirectConnectorRpcHandler<H, P> {
        DirectConnectorRpcHandler {
            host: self.data.host.clone(),
            managed_ipv6: Arc::downgrade(&self.data.peer_manager),
            running_listeners: self.data.running_listeners.clone(),
            socket_context: self.data.options.udp_bind.context.clone(),
            foreign_network: false,
            stun: Some(self.data.stun.clone()),
        }
    }

    pub fn run_as_server(&self) {
        self.data
            .peer_manager
            .register_rpc_service(GeneratedDirectConnectorRpcServer::new(self.rpc_handler()));
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.data
            .peer_manager
            .unregister_rpc_service(GeneratedDirectConnectorRpcServer::new(self.rpc_handler()));
    }

    /// 清除直连监听器与对端黑名单，用于网络变更后立即重试直连。
    pub(crate) fn clear_blacklists(&self) {
        self.data.listener_blacklist.clear();
        self.data.peer_blacklist.clear();
    }

    pub(crate) async fn local_address_observations_with_stun(
        &self,
        stun_info: &crate::proto::common::StunInfo,
    ) -> GetIpListResponse {
        collect_address_observations(
            self.data.host.as_ref(),
            Some(self.data.peer_manager.as_ref()),
            &self.data.options.udp_bind.context,
            false,
            Some(stun_info),
        )
        .await
    }
}

struct DirectConnectorLauncher<H, P>(Arc<DirectConnectorData<H, P>>)
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer;

impl<H, P> Clone for DirectConnectorLauncher<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H, P> PeerTaskLauncher for DirectConnectorLauncher<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        let data = &self.0;
        data.peer_blacklist.cleanup();
        data.peer_manager
            .dial_candidates(data.options.allow_public_server)
            .await
            .into_iter()
            .filter(|peer_id| !data.peer_blacklist.contains(peer_id))
            .collect()
    }

    async fn launch_task(&self, peer_id: PeerId) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.try_direct_connect(peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        DIRECT_TASK_LOOP_INTERVAL_MS
    }
}

impl<H, P> DirectConnectorData<H, P>
where
    H: DirectConnectorHost,
    P: DirectConnectorPeer,
{
    async fn try_direct_connect(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let mut backoff = crate::connectivity::hole_punch::policy::BackOff::new(vec![
            0, 1000, 2000, 2000, 5000, 5000, 10000, 30000, 60000,
        ]);

        loop {
            if self.peer_blacklist.contains(&dst_peer_id) {
                anyhow::bail!("peer {dst_peer_id} is blacklisted");
            }
            backoff.sleep_for_next_backoff().await;

            let rpc_stub = self.peer_manager.direct_rpc(dst_peer_id);
            let ip_list = match rpc_stub
                .get_ip_list(BaseController::default(), GetIpListRequest {})
                .await
            {
                Ok(ip_list) => ip_list,
                Err(error @ rpc_types::error::Error::InvalidServiceKey(_, _)) => {
                    self.peer_blacklist
                        .insert(dst_peer_id, INVALID_SERVICE_BLACKLIST_TIMEOUT);
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            };

            tracing::info!(?ip_list, dst_peer_id, "got direct-connect IP list");
            let result = self
                .try_direct_connect_with_ip_list(dst_peer_id, ip_list)
                .await;
            tracing::info!(?result, dst_peer_id, "direct-connect attempt returned");
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }
        }
    }

    async fn try_direct_connect_with_ip_list(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        ip_list: GetIpListResponse,
    ) -> anyhow::Result<()> {
        let mut available_listeners = ip_list
            .listeners
            .clone()
            .into_iter()
            .map(Into::<Url>::into)
            .filter(|listener| listener.scheme() != "ring")
            .filter(|listener| {
                mapped_listener_port(listener).is_some() && listener.host().is_some()
            })
            .filter(|listener| {
                self.options.enable_ipv6 || !matches!(listener.host(), Some(Host::Ipv6(_)))
            })
            .collect::<Vec<_>>();

        if available_listeners.is_empty() {
            anyhow::bail!("peer {dst_peer_id} has no valid listener");
        }

        available_listeners.sort_by_key(|listener| {
            if listener.scheme() == self.options.default_protocol {
                3
            } else if listener.scheme() == "udp" {
                2
            } else {
                1
            }
        });

        let interface_ipv4s: HashSet<Ipv4Addr> = ip_list
            .interface_ipv4s
            .iter()
            .copied()
            .map(Ipv4Addr::from)
            .collect();

        while !available_listeners.is_empty() {
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }

            let listener = available_listeners.last().expect("non-empty listener list");
            let current_scheme = listener.scheme().to_owned();
            let mut candidates = Vec::new();
            let mut tasks = JoinSet::new();
            let mut domain_listeners = Vec::new();
            while available_listeners
                .last()
                .is_some_and(|listener| listener.scheme() == current_scheme)
            {
                let listener = available_listeners.pop().expect("listener should exist");
                if is_domain_listener(&listener) {
                    domain_listeners.push(listener);
                    continue;
                }
                self.collect_direct_connect_candidates(&ip_list, &listener, &mut candidates)
                    .await;
            }
            self.listener_blacklist.cleanup();
            let prefer_interface = candidates.iter().any(|url| {
                is_interface_candidate(url, &interface_ipv4s)
                    && !self
                        .listener_blacklist
                        .contains(&ListenerBlacklistKey(dst_peer_id, url.to_string()))
            });
            let fallback_at = prefer_interface
                .then(|| crate::foundation::time::Instant::now() + DIRECT_CONNECT_FALLBACK_DELAY);
            self.spawn_direct_connect_tasks(
                dst_peer_id,
                candidates,
                &interface_ipv4s,
                fallback_at,
                &mut tasks,
            );
            // DNS 解析较慢时，IP 候选仍应及时进入拨号窗口。域名在实际拨号时可能解析到不同地址，因此作为后备候选。
            for listener in domain_listeners {
                if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                    break;
                }
                let mut candidates = Vec::new();
                self.collect_direct_connect_candidates(&ip_list, &listener, &mut candidates)
                    .await;
                self.spawn_direct_connect_tasks(
                    dst_peer_id,
                    candidates,
                    &interface_ipv4s,
                    fallback_at,
                    &mut tasks,
                );
            }
            while let Some(result) = tasks.join_next().await {
                if matches!(result, Ok(Ok(())))
                    || self.peer_manager.has_directly_connected_conn(dst_peer_id)
                {
                    tasks.abort_all();
                    return Ok(());
                }
            }
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn spawn_direct_connect_tasks(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        candidates: Vec<Url>,
        interface_ipv4s: &HashSet<Ipv4Addr>,
        fallback_at: Option<crate::foundation::time::Instant>,
        tasks: &mut JoinSet<anyhow::Result<()>>,
    ) {
        for url in candidates {
            let delay_until =
                fallback_at.filter(|_| !is_interface_candidate(&url, interface_ipv4s));
            let data = self.clone();
            tasks.spawn(async move {
                if let Some(deadline) = delay_until {
                    crate::foundation::time::sleep_until(deadline).await;
                }
                // 接口候选优先尝试期间，若已有其他候选完成认证，URL 检查会跳过后续拨号。
                data.try_connect_to_url(dst_peer_id, url.to_string()).await
            });
        }
    }

    async fn collect_direct_connect_candidates(
        self: &Arc<Self>,
        ip_list: &GetIpListResponse,
        listener: &Url,
        candidates: &mut Vec<Url>,
    ) {
        let Ok(addrs) = resolve_mapped_listener_addrs(
            listener,
            self.options.tcp_bind.context.clone(),
            self.dns.as_ref(),
        )
        .await
        else {
            tracing::error!(?listener, "failed to resolve direct listener");
            return;
        };
        let rewrite_domain_to_ip = should_rewrite_domain_to_ip(listener);
        let is_udp = protocol_uses_udp(listener.scheme());
        let local_listeners = self.running_listeners.local_listener_urls();
        let port_has_local_listener = |port: u16| {
            local_listeners.iter().any(|local| {
                local.port() == Some(port) && protocol_uses_udp(local.scheme()) == is_udp
            })
        };
        let should_deny_target = |target: &SocketAddr| {
            let port_is_protected = port_has_local_listener(target.port())
                || (!is_udp && self.protected_tcp_ports.contains(target.port()));
            port_is_protected && self.host.is_local_ip(&target.ip())
        };
        let push_unique = |candidates: &mut Vec<Url>, url: Url| {
            if !candidates.contains(&url) {
                candidates.push(url);
            }
        };

        for listener_host in addrs {
            match listener_host {
                SocketAddr::V4(socket_addr) if socket_addr.ip().is_unspecified() => {
                    for ip in ip_list
                        .interface_ipv4s
                        .iter()
                        .chain(ip_list.public_ipv4.iter())
                    {
                        let target =
                            SocketAddr::new(IpAddr::V4(ip.addr.into()), socket_addr.port());
                        if should_deny_target(&target) {
                            continue;
                        }
                        let mut url = listener.clone();
                        if url.set_ip_host(target.ip()).is_ok() {
                            push_unique(candidates, url);
                        }
                    }
                }
                SocketAddr::V4(socket_addr)
                    if (!socket_addr.ip().is_loopback() || self.options.testing)
                        && !should_deny_target(&SocketAddr::V4(socket_addr)) =>
                {
                    if rewrite_domain_to_ip {
                        let mut url = listener.clone();
                        if url.set_ip_host(IpAddr::V4(*socket_addr.ip())).is_ok() {
                            push_unique(candidates, url);
                        }
                    } else {
                        push_unique(candidates, listener.clone());
                    }
                }
                SocketAddr::V6(socket_addr) if socket_addr.ip().is_unspecified() => {
                    let mut ipv6_candidates = HashSet::new();
                    for ip in ip_list
                        .interface_ipv6s
                        .iter()
                        .chain(ip_list.public_ipv6.iter())
                        .map(|ip| Ipv6Addr::from(*ip))
                    {
                        if self.is_usable_public_ipv6(&ip).await {
                            ipv6_candidates.insert(ip);
                        }
                    }
                    for ip in ipv6_candidates {
                        let target = SocketAddr::new(IpAddr::V6(ip), socket_addr.port());
                        if should_deny_target(&target) {
                            continue;
                        }
                        let mut url = listener.clone();
                        if url.set_ip_host(target.ip()).is_ok() {
                            push_unique(candidates, url);
                        }
                    }
                }
                SocketAddr::V6(socket_addr)
                    if self
                        .peer_manager
                        .is_easytier_managed_ipv6(socket_addr.ip())
                        .await =>
                {
                    tracing::debug!(?listener, "skip managed IPv6 direct target");
                }
                SocketAddr::V6(socket_addr)
                    if (!socket_addr.ip().is_loopback() || self.options.testing)
                        && !should_deny_target(&SocketAddr::V6(socket_addr)) =>
                {
                    if rewrite_domain_to_ip {
                        let mut url = listener.clone();
                        if url.set_ip_host(IpAddr::V6(*socket_addr.ip())).is_ok() {
                            push_unique(candidates, url);
                        }
                    } else {
                        push_unique(candidates, listener.clone());
                    }
                }
                _ => {}
            }
        }
    }

    async fn try_connect_to_url(
        self: Arc<Self>,
        dst_peer_id: PeerId,
        url: String,
    ) -> anyhow::Result<()> {
        self.listener_blacklist.cleanup();
        let key = ListenerBlacklistKey(dst_peer_id, url.clone());
        if self.listener_blacklist.contains(&key) {
            anyhow::bail!("direct listener URL is blacklisted");
        }
        if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
            return Ok(());
        }
        // 外层 BackOff 已负责跨轮重试；此处单次尝试后失败即记录黑名单，避免内层 4 次串行重连放大延迟与风暴。
        let result = self.connect_to_url_once(dst_peer_id, &url).await;
        if result.is_ok() || self.peer_manager.has_directly_connected_conn(dst_peer_id) {
            return Ok(());
        }
        self.listener_blacklist
            .insert(key, DIRECT_CONNECTOR_BLACKLIST_TIMEOUT);
        result
    }

    async fn connect_to_url_once(&self, dst_peer_id: PeerId, raw_url: &str) -> anyhow::Result<()> {
        let url = Url::parse(raw_url)?;
        let (peer_id, conn_id) = if url.scheme() == "udp" {
            match literal_ip_host(&url) {
                Some(IpAddr::V6(_)) => self.connect_public_ipv6(dst_peer_id, &url).await?,
                Some(IpAddr::V4(ip)) if is_public_ipv4(ip) => {
                    match self.connect_public_ipv4(dst_peer_id, &url).await {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::debug!(?error, %url, "public IPv4 UDP punch failed; fallback");
                            self.connect_ordinary(dst_peer_id, url.clone()).await?
                        }
                    }
                }
                _ => self.connect_ordinary(dst_peer_id, url.clone()).await?,
            }
        } else {
            self.connect_ordinary(dst_peer_id, url.clone()).await?
        };

        if peer_id != dst_peer_id && !self.options.testing {
            self.peer_manager
                .close_direct_connection(peer_id, &conn_id)
                .await?;
            anyhow::bail!("direct peer mismatch for {url}: expected {dst_peer_id}, got {peer_id}");
        }
        Ok(())
    }

    async fn connect_ordinary(
        &self,
        dst_peer_id: PeerId,
        url: Url,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        let transport = DirectTransport::from_url(&url)?;
        let normalized = convert_idn_to_ascii(url.clone())?;
        let default_port = mapped_listener_port(&normalized)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
        let remote_addr = resolve_remote_addr(
            self.peer_manager.as_ref(),
            self.host.as_ref(),
            self.dns.as_ref(),
            &normalized,
            default_port,
            self.options.socket_context(transport, IpVersion::Both),
        )
        .await?;
        let bind_addrs = if self.options.bind_device
            && self.options.allow_interface_bind
            && transport.supports_interface_bind()
        {
            collect_bind_addrs(
                self.peer_manager.as_ref(),
                self.host.as_ref(),
                transport.is_udp(),
                remote_addr,
            )
            .await?
        } else {
            Vec::new()
        };
        crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let connected = match transport {
                DirectTransport::Tcp(purpose) => ConnectedTransport::Tcp(
                    transport::connect_tcp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.tcp_bind.clone(),
                        purpose,
                    )
                    .await?,
                ),
                DirectTransport::Udp(mode) => ConnectedTransport::Udp(
                    transport::connect_udp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.udp_bind.clone(),
                        mode,
                    )
                    .await?,
                ),
            };
            let tunnel = self.protocol.upgrade_client(connected, url).await?;
            self.admit(tunnel, dst_peer_id).await
        })
        .await?
    }

    async fn connect_udp_with_punch(
        &self,
        dst_peer_id: PeerId,
        socket: Arc<<H as VirtualUdpSocketFactory>::Socket>,
        remote_addr: SocketAddr,
        connector_addrs: Vec<SocketAddr>,
        preferred_src_ipv6: Option<Ipv6Addr>,
        url: &Url,
    ) -> anyhow::Result<transport::ConnectedUdpSession> {
        if connector_addrs.is_empty() {
            return udp::connect_with_socket(self.host.clone(), socket, remote_addr).await;
        }
        // 并发触发远端反向打洞与本地 UDP 会话握手，避免串行等待额外 RPC RTT。
        let punch_fut = self.remote_send_udp_hole_punch_packet(
            dst_peer_id,
            connector_addrs,
            preferred_src_ipv6,
            url,
        );
        let connect_fut = udp::connect_with_socket(self.host.clone(), socket, remote_addr);
        tokio::pin!(punch_fut);
        tokio::pin!(connect_fut);
        let mut punch_done = false;
        loop {
            tokio::select! {
                res = &mut connect_fut => return res,
                res = &mut punch_fut, if !punch_done => {
                    if let Err(error) = res {
                        tracing::debug!(?error, dst_peer_id, %url, "reverse UDP punch request failed");
                    }
                    punch_done = true;
                }
            }
        }
    }

    async fn connect_public_ipv4(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let socket = self
                .host
                .bind_udp(
                    UdpBindOptions::direct_connect()
                        .with_context(
                            self.options
                                .udp_bind
                                .context
                                .clone()
                                .with_ip_version(IpVersion::V4),
                        )
                        .with_local_addr(Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))),
                )
                .await?;
            let connector_addr = self
                .stun
                .get_udp_port_mapping_with_socket(socket.clone())
                .await?;
            let remote_addr = resolve_literal_url(url, IpVersion::V4)?;
            let connected = self
                .connect_udp_with_punch(
                    dst_peer_id,
                    socket,
                    remote_addr,
                    vec![connector_addr],
                    None,
                    url,
                )
                .await?;
            let tunnel = self
                .protocol
                .upgrade_client(ConnectedTransport::Udp(connected), url.clone())
                .await?;
            self.admit(tunnel, dst_peer_id).await
        })
        .await?
    }

    async fn connect_public_ipv6(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let (socket, remote_addr) = udp::bind_public_ipv6(
                self.peer_manager.as_ref(),
                self.host.as_ref(),
                self.dns.as_ref(),
                url,
                self.options.udp_bind.context.clone(),
            )
            .await?;
            let connector_ips = self.collect_ipv6_hole_punch_candidates().await?;
            let connector_addrs: Vec<SocketAddr> = if !connector_ips.is_empty() {
                let port = socket.local_addr()?.port();
                connector_ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(IpAddr::V6(ip), port))
                    .collect()
            } else {
                Vec::new()
            };
            let preferred_src = match literal_ip_host(url) {
                Some(IpAddr::V6(ip)) => Some(ip),
                _ => None,
            };
            let connected = self
                .connect_udp_with_punch(
                    dst_peer_id,
                    socket,
                    remote_addr,
                    connector_addrs,
                    preferred_src,
                    url,
                )
                .await?;
            let tunnel = self
                .protocol
                .upgrade_client(ConnectedTransport::Udp(connected), url.clone())
                .await?;
            self.admit(tunnel, dst_peer_id).await
        })
        .await?
    }

    async fn collect_ipv6_hole_punch_candidates(&self) -> anyhow::Result<Vec<Ipv6Addr>> {
        let mut candidates = Vec::new();
        for ip in self
            .stun
            .get_stun_info()
            .public_ip
            .into_iter()
            .filter_map(|ip| ip.parse().ok())
        {
            if let IpAddr::V6(ip) = ip {
                self.push_ipv6_candidate(&mut candidates, ip).await;
            }
        }
        let interface_addrs = self.host.interface_addrs().await?;
        for ip in interface_addrs
            .interface_ipv6s
            .into_iter()
            .chain(interface_addrs.public_ipv6)
        {
            self.push_ipv6_candidate(&mut candidates, ip).await;
        }
        Ok(candidates)
    }

    async fn push_ipv6_candidate(&self, candidates: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
        if candidates.len() < MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS
            && self.is_usable_public_ipv6(&ip).await
            && !candidates.contains(&ip)
        {
            candidates.push(ip);
        }
    }

    async fn is_usable_public_ipv6(&self, ip: &Ipv6Addr) -> bool {
        !self.peer_manager.is_easytier_managed_ipv6(ip).await
            && (self.options.testing
                || (!ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_unique_local()
                    && !ip.is_unicast_link_local()
                    && !ip.is_multicast()))
    }

    async fn remote_send_udp_hole_punch_packet(
        &self,
        dst_peer_id: PeerId,
        connector_addrs: Vec<SocketAddr>,
        preferred_src_ipv6: Option<Ipv6Addr>,
        remote_url: &Url,
    ) -> anyhow::Result<()> {
        if remote_url.scheme() != "udp" {
            anyhow::bail!("UDP punch request requires a UDP listener: {remote_url}");
        }
        let listener_port = mapped_listener_port(remote_url)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {remote_url}"))?;
        let rpc_stub = self.peer_manager.direct_rpc(dst_peer_id);
        rpc_stub
            .send_udp_hole_punch_packet(
                BaseController::default(),
                SendUdpHolePunchPacketRequest {
                    connector_addr: connector_addrs.first().copied().map(Into::into),
                    listener_port: listener_port as u32,
                    preferred_src_ipv6: preferred_src_ipv6.map(Into::into),
                    connector_addrs: connector_addrs.into_iter().map(Into::into).collect(),
                },
            )
            .await
            .with_context(|| format!("send UDP punch request to peer {dst_peer_id}"))?;
        Ok(())
    }

    async fn admit(
        &self,
        tunnel: Box<dyn Tunnel>,
        dst_peer_id: PeerId,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        self.peer_manager
            .admit_direct_tunnel(tunnel, dst_peer_id)
            .await
    }
}

pub(crate) struct DirectConnectorRpcHandler<H, P>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    managed_ipv6: Weak<P>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    socket_context: SocketContext,
    foreign_network: bool,
    stun: Option<Arc<dyn StunInfoProvider>>,
}

impl<H, P> Clone for DirectConnectorRpcHandler<H, P>
where
    H: DirectConnectorHost,
{
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            managed_ipv6: self.managed_ipv6.clone(),
            running_listeners: self.running_listeners.clone(),
            socket_context: self.socket_context.clone(),
            foreign_network: self.foreign_network,
            stun: self.stun.clone(),
        }
    }
}

impl<H> DirectConnectorRpcHandler<H, ()>
where
    H: DirectConnectorHost,
{
    pub fn new_for_foreign_network_with_stun(
        host: Arc<H>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        socket_context: SocketContext,
        stun: Option<Arc<dyn StunInfoProvider>>,
    ) -> Self {
        Self {
            host,
            managed_ipv6: Weak::new(),
            running_listeners,
            socket_context,
            foreign_network: true,
            stun,
        }
    }
}

async fn collect_address_observations<H>(
    host: &H,
    managed_ipv6: Option<&impl ManagedIpv6Lookup>,
    socket_context: &SocketContext,
    foreign_network: bool,
    stun_info: Option<&crate::proto::common::StunInfo>,
) -> GetIpListResponse
where
    H: DirectConnectorHost,
{
    let mut response = if foreign_network {
        host.collect_foreign_ip_addrs(socket_context).await
    } else {
        host.collect_ip_addrs(socket_context).await
    };
    if let Some(stun_info) = stun_info {
        for public_ip in &stun_info.public_ip {
            match public_ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => response.public_ipv4 = Some(ip.into()),
                Ok(IpAddr::V6(ip)) => response.public_ipv6 = Some(ip.into()),
                Err(_) => {}
            }
        }
    }
    if let Some(managed_ipv6) = managed_ipv6.filter(|_| !foreign_network) {
        let mut interface_ipv6s = Vec::with_capacity(response.interface_ipv6s.len());
        for ip in response.interface_ipv6s {
            if !managed_ipv6
                .is_easytier_managed_ipv6(&Ipv6Addr::from(ip))
                .await
            {
                interface_ipv6s.push(ip);
            }
        }
        response.interface_ipv6s = interface_ipv6s;
        if let Some(ip) = response.public_ipv6.map(Ipv6Addr::from)
            && managed_ipv6.is_easytier_managed_ipv6(&ip).await
        {
            response.public_ipv6 = None;
        }
    }
    response
}

#[async_trait]
impl<H, P> DirectConnectorRpc for DirectConnectorRpcHandler<H, P>
where
    H: DirectConnectorHost,
    P: ManagedIpv6Lookup + 'static,
{
    type Controller = BaseController;

    async fn get_ip_list(
        &self,
        _: BaseController,
        _: GetIpListRequest,
    ) -> rpc_types::error::Result<GetIpListResponse> {
        let managed_ipv6 = self.managed_ipv6.upgrade();
        let mut response = collect_address_observations(
            self.host.as_ref(),
            managed_ipv6.as_deref(),
            &self.socket_context,
            self.foreign_network,
            self.stun
                .as_deref()
                .map(StunInfoProvider::get_stun_info)
                .as_ref(),
        )
        .await;
        response.listeners = self
            .host
            .mapped_listeners()
            .into_iter()
            .chain(self.running_listeners.local_listener_urls())
            .map(Into::into)
            .collect();
        Ok(response)
    }

    async fn send_udp_hole_punch_packet(
        &self,
        _: BaseController,
        request: SendUdpHolePunchPacketRequest,
    ) -> rpc_types::error::Result<Void> {
        let (listener_port, connector_addrs, preferred_src_ipv6) =
            connector_addrs_from_request(request)?;
        let managed_ipv6 = self.managed_ipv6.upgrade();
        let preferred_source = match preferred_src_ipv6.map(Ipv6Addr::from) {
            Some(ip) => {
                if self.foreign_network {
                    self.host
                        .preferred_foreign_ipv6_source(ip, self.socket_context.clone())
                        .await
                } else if let Some(managed_ipv6) = managed_ipv6.as_deref()
                    && managed_ipv6.is_easytier_managed_ipv6(&ip).await
                {
                    None
                } else {
                    self.host
                        .preferred_ipv6_source(ip, self.socket_context.clone())
                        .await
                }
            }
            None => None,
        };

        for _ in 0..3 {
            for connector_addr in &connector_addrs {
                let result = match connector_addr {
                    SocketAddr::V4(addr) => {
                        send_v4_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                        )
                        .await
                    }
                    SocketAddr::V6(addr) => {
                        send_v6_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                            preferred_source,
                        )
                        .await
                    }
                };
                if let Err(error) = result {
                    tracing::debug!(?error, ?connector_addr, "send UDP punch packet failed");
                }
            }
            crate::foundation::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(Void::default())
    }
}

fn connector_addrs_from_request(
    request: SendUdpHolePunchPacketRequest,
) -> rpc_types::error::Result<(u16, Vec<SocketAddr>, Option<crate::proto::common::Ipv6Addr>)> {
    let listener_port = u16::try_from(request.listener_port)
        .map_err(|_| anyhow::anyhow!("listener_port out of range: {}", request.listener_port))?;
    if request.connector_addrs.is_empty() {
        let addr = request
            .connector_addr
            .ok_or_else(|| anyhow::anyhow!("connector_addr is required"))?;
        return Ok((listener_port, vec![addr.into()], request.preferred_src_ipv6));
    }
    let mut deduped = Vec::with_capacity(
        request
            .connector_addrs
            .len()
            .min(MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS),
    );
    for addr in request.connector_addrs.into_iter().map(SocketAddr::from) {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
        if deduped.len() >= MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS {
            break;
        }
    }
    Ok((listener_port, deduped, request.preferred_src_ipv6))
}

fn mapped_listener_port(url: &Url) -> Option<u16> {
    url.port()
        .or_else(|| crate::tunnel::protocol::protocol_default_port(url.scheme()))
}

async fn resolve_mapped_listener_addrs(
    listener: &Url,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<SocketAddr>> {
    let port = mapped_listener_port(listener)
        .ok_or_else(|| anyhow::anyhow!("listener has no default port: {listener}"))?;
    resolve_url_addrs(
        listener,
        port,
        context.with_ip_version(IpVersion::Both),
        dns,
    )
    .await
}

fn literal_ip_host(url: &Url) -> Option<IpAddr> {
    // 对于 tcp/udp 等非特殊协议，url crate 会把 IPv4 字面量解析为 Host::Domain。
    match url.host()? {
        Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        Host::Domain(host) => host.parse::<IpAddr>().ok(),
    }
}

fn is_domain_listener(listener: &Url) -> bool {
    listener.host().is_some() && literal_ip_host(listener).is_none()
}

fn should_rewrite_domain_to_ip(listener: &Url) -> bool {
    // 保留 ws/wss 域名，避免改写为 IP 字面量后破坏 TLS SNI 证书校验与 HTTP Host 头。
    is_domain_listener(listener) && !matches!(listener.scheme(), "ws" | "wss")
}

fn resolve_literal_url(url: &Url, ip_version: IpVersion) -> anyhow::Result<SocketAddr> {
    let port =
        mapped_listener_port(url).ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
    match (literal_ip_host(url), ip_version) {
        (Some(IpAddr::V4(ip)), IpVersion::V4 | IpVersion::Both) => {
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        (Some(IpAddr::V6(ip)), IpVersion::V6 | IpVersion::Both) => {
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => anyhow::bail!("URL host does not match {ip_version:?}: {url}"),
    }
}

fn is_interface_candidate(url: &Url, interface_ipv4s: &HashSet<Ipv4Addr>) -> bool {
    matches!(literal_ip_host(url), Some(IpAddr::V4(ip)) if interface_ipv4s.contains(&ip))
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !is_cgnat_ipv4(ip)
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_documentation()
}

#[cfg(test)]
mod tests {
    mod scheduling;

    use std::sync::atomic::Ordering;

    use super::*;
    use crate::{
        connectivity::NoLocalListeners,
        host::testkit::{TestDns, TestHost},
    };

    impl<H> DirectConnectorRpcHandler<H, ()>
    where
        H: DirectConnectorHost,
    {
        pub(crate) fn new_with_stun(
            host: Arc<H>,
            socket_context: SocketContext,
            stun: Option<Arc<dyn StunInfoProvider>>,
        ) -> Self {
            let running_listeners = Arc::new(NoLocalListeners);
            Self {
                host,
                managed_ipv6: Weak::new(),
                running_listeners,
                socket_context,
                foreign_network: false,
                stun,
            }
        }
    }

    #[test]
    fn faketcp_uses_specialized_tcp_socket_without_interface_binding() {
        let transport =
            DirectTransport::from_url(&"faketcp://127.0.0.1:11013".parse().unwrap()).unwrap();

        assert_eq!(transport, DirectTransport::Tcp(TcpSocketPurpose::FakeTcp));
        assert!(!transport.supports_interface_bind());
        assert!(!transport.is_udp());
    }

    #[test]
    fn connector_address_request_deduplicates_and_caps() {
        let mut request = SendUdpHolePunchPacketRequest {
            listener_port: 11010,
            ..Default::default()
        };
        for port in [1, 1].into_iter().chain(2..=20) {
            request
                .connector_addrs
                .push(SocketAddr::from(([127, 0, 0, 1], port)).into());
        }
        request
            .connector_addrs
            .push(SocketAddr::from(([127, 0, 0, 1], 1)).into());

        let (_, addrs, _) = connector_addrs_from_request(request).unwrap();
        assert_eq!(addrs.len(), MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS);
        assert_eq!(
            addrs.iter().map(SocketAddr::port).collect::<Vec<_>>(),
            (1..=16).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn public_ipv6_udp_refuses_easytier_managed_local_source() {
        struct LocalVirtualIpv6;

        impl ManagedIpv6Lookup for LocalVirtualIpv6 {
            async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
                *ip == Ipv6Addr::LOCALHOST
            }
        }

        // 测试宿主为所有远端 IPv6 地址报告同一本地源地址 [::1]。
        let host = TestHost::default();
        let error = udp::bind_public_ipv6(
            &LocalVirtualIpv6,
            &host,
            &TestDns,
            &"udp://[2001:db8::2]:11010".parse().unwrap(),
            SocketContext::default(),
        )
        .await
        .err()
        .expect("managed source must be rejected before binding");

        assert!(
            error
                .to_string()
                .contains("refusing overlay-backed underlay connection"),
            "{error:#}"
        );
        assert_eq!(host.udp_binds.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn expiring_set_removes_expired_entries() {
        let set = ExpiringSet::default();
        set.insert(7u32, Duration::ZERO);
        assert!(!set.contains(&7));
    }

    #[test]
    fn is_public_ipv4_excludes_cgnat_multicast_and_documentation() {
        assert!(!is_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_public_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(198, 51, 100, 2)));
        assert!(is_public_ipv4(Ipv4Addr::new(100, 63, 255, 254)));
        assert!(is_public_ipv4(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(is_public_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn literal_ip_host_and_resolve_literal_url_handle_non_special_udp_scheme() {
        let v4_url: Url = "udp://1.1.1.1:11010".parse().unwrap();
        assert_eq!(
            literal_ip_host(&v4_url),
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
        assert_eq!(
            resolve_literal_url(&v4_url, IpVersion::V4).unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 11010))
        );
        assert!(!is_domain_listener(&v4_url));

        let v6_url: Url = "udp://[2001:4860:4860::8888]:11010".parse().unwrap();
        assert_eq!(
            resolve_literal_url(&v6_url, IpVersion::V6).unwrap(),
            SocketAddr::new("2001:4860:4860::8888".parse().unwrap(), 11010)
        );
    }

    #[test]
    fn ws_and_wss_domain_listeners_are_not_rewritten_to_ip_literals() {
        assert!(!should_rewrite_domain_to_ip(
            &"wss://peer.example:11012".parse().unwrap()
        ));
        assert!(!should_rewrite_domain_to_ip(
            &"ws://peer.example:11011".parse().unwrap()
        ));
        assert!(should_rewrite_domain_to_ip(
            &"tcp://peer.example:11010".parse().unwrap()
        ));
        assert!(should_rewrite_domain_to_ip(
            &"udp://peer.example:11010".parse().unwrap()
        ));
        assert!(!should_rewrite_domain_to_ip(
            &"tcp://1.1.1.1:11010".parse().unwrap()
        ));
    }
}
