//! 每个实例的 STUN 状态及后台探测任务。

use parking_lot::{Mutex, RwLock};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use rand::seq::IteratorRandom as _;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::{
    config::{
        DEFAULT_TCP_STUN_SERVERS, DEFAULT_TCP_V6_STUN_SERVERS, DEFAULT_UDP_STUN_SERVERS,
        DEFAULT_UDP_V6_STUN_SERVERS, default_stun_servers,
    },
    proto::common::{NatType, StunInfo},
    socket::{
        IpVersion, SocketContext,
        udp::{VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};

use super::client::{
    HostResolverIter, StunDnsRuntime, StunNatTypeDetectResult, StunSocketRuntime,
    TcpNatTypeDetector, UdpNatTypeDetector, stun_udp_bind_options, tcp_bind_request,
    udp_bind_request,
};

/// 按传输协议及地址族配置的 STUN 服务器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunServerConfig {
    /// 用于 IPv4 UDP 探测的服务器。
    pub udp_servers: Vec<String>,
    /// 用于 IPv4 TCP 探测的服务器。
    pub tcp_servers: Vec<String>,
    /// 用于 IPv6 UDP 探测的服务器。
    pub udp_v6_servers: Vec<String>,
    /// 用于 IPv6 TCP 探测的服务器。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_v6_servers: Vec<String>,
}

impl Default for StunServerConfig {
    fn default() -> Self {
        Self {
            udp_servers: default_stun_servers(DEFAULT_UDP_STUN_SERVERS),
            tcp_servers: default_stun_servers(DEFAULT_TCP_STUN_SERVERS),
            udp_v6_servers: default_stun_servers(DEFAULT_UDP_V6_STUN_SERVERS),
            tcp_v6_servers: default_stun_servers(DEFAULT_TCP_V6_STUN_SERVERS),
        }
    }
}

/// 查询映射信息和触发 STUN 更新的接口。
#[async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait StunInfoProvider: Send + Sync {
    /// 读取最近一次收集的 STUN 信息。
    fn get_stun_info(&self) -> StunInfo;

    /// 查询 UDP 端口的外部映射。
    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr>;

    /// 查询 TCP 端口的外部映射。
    async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr>;

    /// 触发 STUN 信息更新。
    fn update_stun_info(&self);
}

/// 查询现有套接字外部映射的接口。
#[async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait StunSocketMapper<S>: StunInfoProvider + Send + Sync
where
    S: VirtualUdpSocket,
{
    /// 通过指定 UDP 套接字探测映射。
    async fn get_udp_port_mapping_with_socket(&self, socket: Arc<S>) -> anyhow::Result<SocketAddr>;
}

/// 管理 STUN 探测任务和结果缓存。
pub struct StunInfoCollector<R, D: ?Sized>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime,
{
    runtime: Arc<R>,
    dns: Arc<D>,
    udp_socket_context: SocketContext,
    tcp_socket_context: SocketContext,
    stun_servers: Arc<RwLock<Vec<String>>>,
    tcp_stun_servers: Arc<RwLock<Vec<String>>>,
    stun_servers_v6: Arc<RwLock<Vec<String>>>,
    tcp_stun_servers_v6: Vec<String>,
    udp_nat_test_result: Arc<RwLock<Option<StunNatTypeDetectResult>>>,
    tcp_nat_test_result: Arc<RwLock<Option<StunNatTypeDetectResult>>>,
    public_ipv6: Arc<RwLock<Option<Ipv6Addr>>>,
    nat_test_result_time: Arc<RwLock<i64>>,
    redetect_tx: Arc<tokio::sync::watch::Sender<u64>>,
    tasks: Mutex<JoinSet<()>>,
    started: AtomicBool,
}

impl<R, D> StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    /// 使用指定服务器构建收集器。
    pub fn new(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        udp_stun_servers: Vec<String>,
        tcp_stun_servers: Vec<String>,
        stun_servers_v6: Vec<String>,
    ) -> Self {
        Self::new_with_socket_contexts(
            runtime,
            dns,
            socket_context.clone(),
            socket_context,
            udp_stun_servers,
            tcp_stun_servers,
            stun_servers_v6,
        )
    }

    /// 为探测指定各类套接字上下文。
    pub fn new_with_socket_contexts(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
        udp_stun_servers: Vec<String>,
        tcp_stun_servers: Vec<String>,
        stun_servers_v6: Vec<String>,
    ) -> Self {
        Self::new_with_server_config(
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            StunServerConfig {
                udp_servers: udp_stun_servers,
                tcp_servers: tcp_stun_servers,
                udp_v6_servers: stun_servers_v6,
                tcp_v6_servers: Vec::new(),
            },
        )
    }

    /// 根据分组服务器配置构建收集器。
    pub fn new_with_server_config(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
        servers: StunServerConfig,
    ) -> Self {
        Self {
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            stun_servers: Arc::new(RwLock::new(servers.udp_servers)),
            tcp_stun_servers: Arc::new(RwLock::new(servers.tcp_servers)),
            stun_servers_v6: Arc::new(RwLock::new(servers.udp_v6_servers)),
            tcp_stun_servers_v6: servers.tcp_v6_servers,
            udp_nat_test_result: Arc::new(RwLock::new(None)),
            tcp_nat_test_result: Arc::new(RwLock::new(None)),
            public_ipv6: Arc::new(RwLock::new(None)),
            nat_test_result_time: Arc::new(RwLock::new(unix_timestamp())),
            redetect_tx: Arc::new(tokio::sync::watch::channel(0u64).0),
            tasks: Mutex::new(JoinSet::new()),
            started: AtomicBool::new(false),
        }
    }

    /// 使用内置服务器列表构建收集器。
    pub fn new_with_default_servers(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
    ) -> Self {
        Self::new_with_default_servers_and_socket_contexts(
            runtime,
            dns,
            socket_context.clone(),
            socket_context,
        )
    }

    /// 使用默认服务器和指定套接字上下文。
    pub fn new_with_default_servers_and_socket_contexts(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
    ) -> Self {
        Self::new_with_server_config(
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            StunServerConfig::default(),
        )
    }

    /// 更新 IPv4 UDP 服务器列表。
    pub fn set_stun_servers(&self, stun_servers: Vec<String>) {
        *self.stun_servers.write() = stun_servers;
    }

    /// 更新 IPv6 UDP 服务器列表。
    pub fn set_stun_servers_v6(&self, stun_servers_v6: Vec<String>) {
        *self.stun_servers_v6.write() = stun_servers_v6;
    }

    /// 更新 TCP STUN 服务器列表。
    pub fn set_tcp_stun_servers(&self, stun_servers: Vec<String>) {
        *self.tcp_stun_servers.write() = stun_servers;
    }

    /// 返回默认 IPv4 UDP 服务器列表。
    pub fn get_default_servers() -> Vec<String> {
        StunServerConfig::default().udp_servers
    }

    /// 返回默认 TCP 服务器列表。
    pub fn get_default_tcp_servers() -> Vec<String> {
        StunServerConfig::default().tcp_servers
    }

    /// 返回默认 IPv6 服务器列表。
    pub fn get_default_servers_v6() -> Vec<String> {
        StunServerConfig::default().udp_v6_servers
    }

    async fn get_public_ipv6(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        servers: &[String],
    ) -> Option<Ipv6Addr> {
        let mut resolver = HostResolverIter::new(
            dns,
            socket_context.clone().with_ip_version(IpVersion::V6),
            servers.to_vec(),
            10,
            true,
        );
        while let Some(server) = resolver.next().await {
            let socket = runtime
                .bind_udp(stun_udp_bind_options(
                    socket_context.clone(),
                    IpVersion::V6,
                    SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
                ))
                .await
                .ok()?;
            let response = udp_bind_request(socket, server).await;
            tracing::debug!(?response, "finish ipv6 udp nat type detect");
            if let Ok(Some(IpAddr::V6(ip))) =
                response.map(|response| response.mapped_socket_addr.map(|addr| addr.ip()))
            {
                return Some(ip);
            }
        }
        None
    }

    async fn get_tcp_public_ipv6(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        servers: &[String],
    ) -> Option<Ipv6Addr> {
        let mut resolver = HostResolverIter::new(
            dns,
            socket_context.clone().with_ip_version(IpVersion::V6),
            servers.to_vec(),
            1,
            true,
        );
        while let Some(server) = resolver.next().await {
            let response =
                tcp_bind_request(runtime.clone(), socket_context.clone(), server, 0).await;
            tracing::debug!(?response, "finish ipv6 tcp stun probe");
            if let Ok(Some(SocketAddr::V6(addr))) =
                response.map(|response| response.mapped_socket_addr)
            {
                return Some(*addr.ip());
            }
        }
        None
    }

    fn start_stun_routine(&self) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let socket_context = self.udp_socket_context.clone();
        let stun_servers = self.stun_servers.clone();
        let udp_nat_test_result = self.udp_nat_test_result.clone();
        let nat_test_time = self.nat_test_result_time.clone();
        let mut redetect_rx = self.redetect_tx.subscribe();
        self.tasks.lock().spawn(async move {
            loop {
                let _ = redetect_rx.borrow_and_update();
                let servers = sampled_servers(&stun_servers.read());
                let detector = UdpNatTypeDetector::new(
                    runtime.clone(),
                    dns.clone(),
                    socket_context.clone(),
                    servers,
                    1,
                );
                let mut result = detector.detect_nat_type(0).await;
                tracing::debug!(?result, "finish udp nat type detect");

                let nat_type = result
                    .as_ref()
                    .map(StunNatTypeDetectResult::nat_type)
                    .unwrap_or(NatType::Unknown);
                if nat_type == NatType::Symmetric {
                    let old_result = result.as_mut().unwrap();
                    tracing::debug!(?old_result, "start get extra bind result");
                    for server in old_result.collect_available_stun_server() {
                        let extra = detector.get_extra_bind_result(0, server).await;
                        tracing::debug!(?extra, "finish udp nat type detect with another port");
                        if let Ok(response) = extra {
                            old_result.extra_bind_test = Some(response);
                            break;
                        }
                    }
                }

                let mut sleep_sec = 10;
                if let Ok(result) = result {
                    *nat_test_time.write() = unix_timestamp();
                    let completed_extra_test = result.extra_bind_test.is_some();
                    *udp_nat_test_result.write() = Some(result);
                    if nat_type != NatType::Unknown
                        && (nat_type != NatType::Symmetric || completed_extra_test)
                    {
                        sleep_sec = 600;
                    }
                }

                if redetect_rx.has_changed().unwrap_or(false) {
                    continue;
                }
                tokio::select! {
                    _ = redetect_rx.changed() => {}
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let socket_context = self.tcp_socket_context.clone();
        let tcp_stun_servers = self.tcp_stun_servers.clone();
        let tcp_nat_test_result = self.tcp_nat_test_result.clone();
        let nat_test_time = self.nat_test_result_time.clone();
        let mut redetect_rx = self.redetect_tx.subscribe();
        self.tasks.lock().spawn(async move {
            loop {
                let _ = redetect_rx.borrow_and_update();
                let servers = sampled_servers(&tcp_stun_servers.read());
                let detector = TcpNatTypeDetector::new(
                    runtime.clone(),
                    dns.clone(),
                    socket_context.clone(),
                    servers,
                    1,
                );
                let result = detector.detect_nat_type(0).await;
                tracing::debug!(?result, "finish tcp nat type detect");

                let mut sleep_sec = 10;
                if let Ok(result) = result {
                    *nat_test_time.write() = unix_timestamp();
                    let nat_type = result.nat_type();
                    *tcp_nat_test_result.write() = Some(result);
                    if nat_type != NatType::Unknown {
                        sleep_sec = 600;
                    }
                }

                if redetect_rx.has_changed().unwrap_or(false) {
                    continue;
                }
                tokio::select! {
                    _ = redetect_rx.changed() => {}
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let udp_socket_context = self.udp_socket_context.clone();
        let tcp_socket_context = self.tcp_socket_context.clone();
        let stun_servers_v6 = self.stun_servers_v6.clone();
        let tcp_stun_servers_v6 = self.tcp_stun_servers_v6.clone();
        let public_ipv6 = self.public_ipv6.clone();
        let mut redetect_rx = self.redetect_tx.subscribe();
        self.tasks.lock().spawn(async move {
            let mut consecutive_failures: u32 = 0;
            loop {
                let _ = redetect_rx.borrow_and_update();
                let servers = stun_servers_v6.read().clone();
                let mut ip = Self::get_public_ipv6(
                    runtime.clone(),
                    dns.clone(),
                    udp_socket_context.clone(),
                    &servers,
                )
                .await;
                if ip.is_none() && !tcp_stun_servers_v6.is_empty() {
                    ip = Self::get_tcp_public_ipv6(
                        runtime.clone(),
                        dns.clone(),
                        tcp_socket_context.clone(),
                        &tcp_stun_servers_v6,
                    )
                    .await;
                }
                if let Some(ip) = ip {
                    consecutive_failures = 0;
                    *public_ipv6.write() = Some(ip);
                } else {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if consecutive_failures >= 2 {
                        *public_ipv6.write() = None;
                    }
                }

                let sleep_sec = if public_ipv6.read().is_none() {
                    60
                } else {
                    360
                };
                if redetect_rx.has_changed().unwrap_or(false) {
                    continue;
                }
                tokio::select! {
                    _ = redetect_rx.changed() => {}
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });
    }
}

#[async_trait]
impl<R, D> StunInfoProvider for StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    fn get_stun_info(&self) -> StunInfo {
        self.start_stun_routine();
        let udp_result = self.udp_nat_test_result.read().clone();
        let tcp_result = self.tcp_nat_test_result.read().clone();
        let public_ipv6 = *self.public_ipv6.read();
        if udp_result.is_none() && tcp_result.is_none() && public_ipv6.is_none() {
            return StunInfo::default();
        }

        let mut public_ip = BTreeSet::<String>::new();
        if let Some(result) = &udp_result {
            public_ip.extend(result.public_ips().into_iter().map(|ip| ip.to_string()));
        }
        if let Some(result) = &tcp_result {
            public_ip.extend(result.public_ips().into_iter().map(|ip| ip.to_string()));
        }
        if let Some(ip) = public_ipv6 {
            public_ip.insert(ip.to_string());
        }

        StunInfo {
            udp_nat_type: udp_result
                .as_ref()
                .map(|result| result.nat_type() as i32)
                .unwrap_or(NatType::Unknown as i32),
            tcp_nat_type: tcp_result
                .as_ref()
                .map(|result| result.nat_type() as i32)
                .unwrap_or(NatType::Unknown as i32),
            last_update_time: *self.nat_test_result_time.read(),
            public_ip: public_ip.into_iter().collect(),
            min_port: udp_result
                .as_ref()
                .map(|result| result.min_port() as u32)
                .or_else(|| tcp_result.as_ref().map(|result| result.min_port() as u32))
                .unwrap_or(0),
            max_port: udp_result
                .as_ref()
                .map(|result| result.max_port() as u32)
                .or_else(|| tcp_result.as_ref().map(|result| result.max_port() as u32))
                .unwrap_or(0),
        }
    }

    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        let socket = self
            .runtime
            .bind_udp(stun_udp_bind_options(
                self.udp_socket_context.clone(),
                IpVersion::V4,
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local_port),
            ))
            .await?;
        StunSocketMapper::get_udp_port_mapping_with_socket(self, socket).await
    }

    async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        self.start_stun_routine();
        let cached = self
            .tcp_nat_test_result
            .read()
            .clone()
            .map(|result| result.collect_available_stun_server())
            .unwrap_or_default();
        let configured = self.tcp_stun_servers.read().clone();
        let tried_cached = !cached.is_empty();
        let servers = if tried_cached {
            cached
        } else {
            self.resolve_fallback_probe_servers(&self.tcp_socket_context, configured.clone(), &[])
                .await
        };

        if let Some(addr) = self.try_tcp_port_mapping(&servers, local_port).await {
            return Ok(addr);
        }
        if tried_cached {
            let fallback = self
                .resolve_fallback_probe_servers(&self.tcp_socket_context, configured, &servers)
                .await;
            if let Some(addr) = self.try_tcp_port_mapping(&fallback, local_port).await {
                return Ok(addr);
            }
        }
        anyhow::bail!("no TCP STUN mapping found")
    }

    fn update_stun_info(&self) {
        self.redetect_tx
            .send_modify(|version| *version = version.wrapping_add(1));
    }
}

#[async_trait]
impl<R, D> StunSocketMapper<<R as VirtualUdpSocketFactory>::Socket> for StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    async fn get_udp_port_mapping_with_socket(
        &self,
        socket: Arc<<R as VirtualUdpSocketFactory>::Socket>,
    ) -> anyhow::Result<SocketAddr> {
        self.start_stun_routine();
        let cached = self
            .udp_nat_test_result
            .read()
            .clone()
            .map(|result| result.collect_available_stun_server())
            .unwrap_or_default();
        let configured = self.stun_servers.read().clone();
        let tried_cached = !cached.is_empty();
        let servers = if tried_cached {
            cached
        } else {
            self.resolve_fallback_probe_servers(&self.udp_socket_context, configured.clone(), &[])
                .await
        };

        if let Some(addr) = hedge_udp_port_mapping(socket.clone(), &servers).await {
            return Ok(addr);
        }
        if tried_cached {
            let fallback = self
                .resolve_fallback_probe_servers(&self.udp_socket_context, configured, &servers)
                .await;
            if let Some(addr) = hedge_udp_port_mapping(socket, &fallback).await {
                return Ok(addr);
            }
        }
        anyhow::bail!("no UDP STUN mapping found")
    }
}

impl<R, D> StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    async fn try_tcp_port_mapping(
        &self,
        servers: &[SocketAddr],
        local_port: u16,
    ) -> Option<SocketAddr> {
        for &server in servers {
            match tcp_bind_request(
                self.runtime.clone(),
                self.tcp_socket_context.clone(),
                server,
                local_port,
            )
            .await
            {
                Ok(response) => {
                    if let Some(mapped_addr) = response.mapped_socket_addr {
                        return Some(mapped_addr);
                    }
                }
                Err(error) => tracing::warn!(?server, ?error, "tcp stun bind request failed"),
            }
        }
        None
    }

    async fn resolve_fallback_probe_servers(
        &self,
        socket_context: &SocketContext,
        fallback_hosts: Vec<String>,
        exclude: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        let mut servers = Vec::new();
        let mut resolver = HostResolverIter::new(
            self.dns.clone(),
            socket_context.clone().with_ip_version(IpVersion::V4),
            fallback_hosts,
            2,
            false,
        );
        while let Some(addr) = resolver.next().await {
            if !exclude.contains(&addr) && !servers.contains(&addr) {
                servers.push(addr);
                if servers.len() >= 2 {
                    break;
                }
            }
        }
        servers
    }
}

async fn hedge_udp_port_mapping<S>(socket: Arc<S>, servers: &[SocketAddr]) -> Option<SocketAddr>
where
    S: VirtualUdpSocket + 'static,
{
    const STUN_HEDGE_STAGGER: Duration = Duration::from_millis(250);

    if servers.is_empty() {
        return None;
    }
    if servers.len() == 1 {
        return match udp_bind_request(socket, servers[0]).await {
            Ok(resp) => resp.mapped_socket_addr,
            Err(error) => {
                tracing::warn!(server = ?servers[0], ?error, "stun bind request failed");
                None
            }
        };
    }

    // 错峰对冲前两台服务器；单服慢响应时 250ms 后立即并发第二服，避免串行等待 3s 超时。
    let mut iter = servers.iter().copied();
    let mut tasks = JoinSet::new();
    let spawn_probe = |tasks: &mut JoinSet<(SocketAddr, anyhow::Result<Option<SocketAddr>>)>,
                       server: SocketAddr| {
        let socket = socket.clone();
        tasks.spawn(async move {
            let res = udp_bind_request(socket, server)
                .await
                .map(|resp| resp.mapped_socket_addr);
            (server, res)
        });
    };

    if let Some(first) = iter.next() {
        spawn_probe(&mut tasks, first);
    }
    let mut next_server = iter.next();
    while !tasks.is_empty() || next_server.is_some() {
        if let Some(server) = next_server {
            tokio::select! {
                res = tasks.join_next(), if !tasks.is_empty() => {
                    match res {
                        Some(Ok((_, Ok(Some(addr))))) => {
                            tasks.abort_all();
                            return Some(addr);
                        }
                        Some(Ok((failed_server, Err(error)))) => {
                            tracing::warn!(server = ?failed_server, ?error, "stun bind request failed");
                            spawn_probe(&mut tasks, server);
                            next_server = iter.next();
                        }
                        _ => {
                            spawn_probe(&mut tasks, server);
                            next_server = iter.next();
                        }
                    }
                }
                _ = crate::foundation::time::sleep(STUN_HEDGE_STAGGER) => {
                    spawn_probe(&mut tasks, server);
                    next_server = iter.next();
                }
            }
        } else if let Some(res) = tasks.join_next().await {
            match res {
                Ok((_, Ok(Some(addr)))) => {
                    tasks.abort_all();
                    return Some(addr);
                }
                Ok((failed_server, Err(error))) => {
                    tracing::warn!(server = ?failed_server, ?error, "stun bind request failed");
                }
                _ => {}
            }
        }
    }
    None
}

fn sampled_servers(servers: &[String]) -> Vec<String> {
    servers
        .iter()
        .take(2)
        .chain(servers.iter().skip(2).choose(&mut rand::rng()))
        .cloned()
        .collect()
}

fn unix_timestamp() -> i64 {
    crate::foundation::time::unix_timestamp() as i64
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use bytecodec::{DecodeExt as _, EncodeExt as _};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};
    use crate::socket::{
        NetNamespace,
        tcp::{TcpConnectOptions, VirtualTcpSocket, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, UdpSocketPurpose},
    };

    use crate::packet::stun::Attribute;
    use stun_codec::rfc5389::{attributes::XorMappedAddress, methods::BINDING};
    use stun_codec::{Message, MessageClass, MessageDecoder, MessageEncoder};

    use super::*;

    struct MockUdpSocket {
        local_addr: SocketAddr,
        mapped_addr: SocketAddr,
        responses: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        response_ready: tokio::sync::Notify,
    }

    impl VirtualUdpSocket for MockUdpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn prepare_session(&self) -> io::Result<()> {
            Ok(())
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            let request = MessageDecoder::<Attribute>::new()
                .decode_from_bytes(data)
                .map_err(|error| io::Error::other(format!("{error:?}")))?
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            let mut response = Message::<Attribute>::new(
                MessageClass::SuccessResponse,
                BINDING,
                request.transaction_id(),
            );
            response.add_attribute(Attribute::XorMappedAddress(XorMappedAddress::new(
                self.mapped_addr,
            )));
            let bytes = MessageEncoder::new()
                .encode_into_bytes(response)
                .map_err(io::Error::other)?;
            self.responses.lock().push_back((bytes, addr));
            self.response_ready.notify_one();
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            loop {
                if let Some((bytes, addr)) = self.responses.lock().pop_front() {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    return Ok((bytes.len(), addr));
                }
                self.response_ready.notified().await;
            }
        }
    }

    struct MockTcpSocket(tokio::io::DuplexStream);

    impl AsyncRead for MockTcpSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockTcpSocket {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl VirtualTcpSocket for MockTcpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:3478".parse().unwrap())
        }
    }

    #[derive(Default)]
    struct MockRuntime {
        udp_binds: Mutex<Vec<UdpBindOptions>>,
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for MockRuntime {
        type Socket = MockUdpSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.udp_binds.lock().push(options);
            Ok(Arc::new(MockUdpSocket {
                local_addr: "0.0.0.0:40000".parse().unwrap(),
                mapped_addr: "198.51.100.10:40123".parse().unwrap(),
                responses: Mutex::new(VecDeque::new()),
                response_ready: tokio::sync::Notify::new(),
            }))
        }
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for MockRuntime {
        type Socket = MockTcpSocket;

        async fn connect_tcp(&self, _options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            anyhow::bail!("TCP is not used by this test")
        }
    }

    struct MockDns;

    #[async_trait]
    impl DnsResolver for MockDns {
        async fn resolve(&self, _query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            Ok(vec!["192.0.2.1".parse().unwrap()])
        }
    }

    #[async_trait]
    impl DnsRecordResolver for MockDns {
        async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
            Ok(String::new())
        }

        async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn sampled_servers_keep_first_two_and_at_most_one_extra() {
        let servers = ["a", "b", "c", "d"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let sampled = sampled_servers(&servers);
        assert_eq!(&sampled[..2], &["a", "b"]);
        assert_eq!(sampled.len(), 3);
        assert!(matches!(sampled[2].as_str(), "c" | "d"));
    }

    #[test]
    fn default_tcp_servers_are_separate_by_address_family() {
        let defaults = StunServerConfig::default();
        assert_eq!(defaults.tcp_servers[0], "txt:stun-tcp.easytier.cn");
        assert_eq!(defaults.tcp_v6_servers, ["txt:stun-tcp-v6.easytier.cn"]);
        assert!(!defaults.tcp_servers.contains(&defaults.tcp_v6_servers[0]));
    }

    #[test]
    fn collector_keeps_udp_and_tcp_socket_contexts_separate() {
        let udp_context = SocketContext::default()
            .with_socket_mark(Some(11))
            .with_netns(Some(NetNamespace::new("udp-instance")));
        let tcp_context = SocketContext::default()
            .with_socket_mark(Some(22))
            .with_netns(Some(NetNamespace::new("tcp-instance")));
        let collector = StunInfoCollector::new_with_socket_contexts(
            Arc::new(MockRuntime::default()),
            Arc::new(MockDns),
            udp_context.clone(),
            tcp_context.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(collector.udp_socket_context, udp_context);
        assert_eq!(collector.tcp_socket_context, tcp_context);
    }

    #[tokio::test]
    async fn udp_mapping_uses_portable_runtime_and_instance_context() {
        let runtime = Arc::new(MockRuntime::default());
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(NetNamespace::new("instance-a")));
        let collector = StunInfoCollector::new(
            runtime.clone(),
            Arc::new(MockDns),
            context,
            vec!["stun.example".to_owned()],
            Vec::new(),
            Vec::new(),
        );

        let mapped = collector.get_udp_port_mapping(0).await.unwrap();

        assert_eq!(mapped, "198.51.100.10:40123".parse().unwrap());
        let binds = runtime.udp_binds.lock();
        assert!(!binds.is_empty());
        assert_eq!(binds[0].purpose, UdpSocketPurpose::StunProbe);
        assert_eq!(binds[0].local_addr, Some("0.0.0.0:0".parse().unwrap()));
        assert_eq!(binds[0].context.ip_version, IpVersion::V4);
        assert_eq!(binds[0].context.socket_mark, Some(0));
        assert_eq!(
            binds[0].context.netns.as_ref().map(|netns| netns.token()),
            Some("instance-a")
        );
    }
}
