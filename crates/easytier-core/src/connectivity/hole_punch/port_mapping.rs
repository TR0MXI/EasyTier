use std::{
    fmt,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use tokio::sync::oneshot;

use crate::events::{CoreEvent, CoreEventSink};

const UPNP_RENEW_INTERVAL: Duration = Duration::from_secs(240);
const UPNP_RENEW_RETRY_INTERVAL: Duration = Duration::from_secs(15);

pub(crate) trait UdpPortMappingLease: Send + Sync + fmt::Debug {
    fn public_addr_resolved(&self, _mapped_addr: SocketAddr) {}
}

/// 网关端口映射使用的协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpPortMappingBackend {
    /// 通过 UPnP IGD 管理映射。
    Igd,
    /// 通过 NAT-PMP 管理映射。
    NatPmp,
}

impl UdpPortMappingBackend {
    /// 返回用于事件及日志的协议名称。
    pub fn name(self) -> &'static str {
        match self {
            Self::Igd => "igd",
            Self::NatPmp => "nat-pmp",
        }
    }
}

/// 端口映射尝试所处的阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpPortMappingAttemptPhase {
    /// 查找可用网关。
    Discovery,
    /// 向网关申请映射。
    Establishment,
}

/// 携带失败阶段的端口映射错误。
#[derive(Debug)]
pub struct UdpPortMappingAttemptError {
    phase: UdpPortMappingAttemptPhase,
    source: anyhow::Error,
}

impl UdpPortMappingAttemptError {
    /// 记录网关发现阶段的错误。
    pub fn discovery(source: impl Into<anyhow::Error>) -> Self {
        Self {
            phase: UdpPortMappingAttemptPhase::Discovery,
            source: source.into(),
        }
    }

    /// 记录映射申请阶段的错误。
    pub fn establishment(source: impl Into<anyhow::Error>) -> Self {
        Self {
            phase: UdpPortMappingAttemptPhase::Establishment,
            source: source.into(),
        }
    }

    pub(crate) fn phase(&self) -> UdpPortMappingAttemptPhase {
        self.phase
    }

    pub(crate) fn source(&self) -> &anyhow::Error {
        &self.source
    }
}

impl fmt::Display for UdpPortMappingAttemptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for UdpPortMappingAttemptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// 可以续约和释放的 UDP 端口映射。
#[async_trait]
pub trait ActiveUdpPortMapping: Send + Sync + fmt::Debug {
    /// 建立此映射的后端。
    fn backend(&self) -> UdpPortMappingBackend;

    /// 映射对应的本地套接字地址。
    fn local_addr(&self) -> SocketAddr;

    /// 网关分配的外部端口。
    fn gateway_external_port(&self) -> u16;

    /// 向网关刷新租约。
    async fn renew(&self) -> anyhow::Result<()>;

    /// 释放当前端口映射。
    async fn remove(&self) -> anyhow::Result<()>;
}

/// 管理运行中的映射及其续约任务。
pub type UdpPortMappingLifecycle = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// 宿主提供的 UDP 端口映射接口。
#[async_trait]
pub trait UdpPortMappingPlatform: Send + Sync + 'static {
    /// 为本地 UDP 监听端点申请网关映射。
    async fn establish_udp_port_mapping(
        &self,
        backend: UdpPortMappingBackend,
        local_listener: &url::Url,
    ) -> Result<Box<dyn ActiveUdpPortMapping>, UdpPortMappingAttemptError>;

    /// 启动端口映射的维护任务。
    fn spawn_udp_port_mapping_lifecycle(
        &self,
        _local_listener: url::Url,
        lifecycle: UdpPortMappingLifecycle,
    ) {
        tokio::spawn(lifecycle);
    }
}

struct ManagedUdpPortMappingLease {
    events: Arc<dyn CoreEventSink>,
    local_listener: url::Url,
    backend: UdpPortMappingBackend,
    gateway_external_port: u16,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl fmt::Debug for ManagedUdpPortMappingLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpPortMappingLease")
            .field("backend", &self.backend.name())
            .field("gateway_external_port", &self.gateway_external_port)
            .finish()
    }
}

impl Drop for ManagedUdpPortMappingLease {
    fn drop(&mut self) {
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(());
        }
    }
}

impl UdpPortMappingLease for ManagedUdpPortMappingLease {
    fn public_addr_resolved(&self, mapped_addr: SocketAddr) {
        self.events.emit(CoreEvent::UdpPortMappingEstablished {
            local_listener: self.local_listener.clone(),
            mapped_listener: udp_url(mapped_addr),
            backend: self.backend.name().to_owned(),
        });
        tracing::info!(
            local_listener = %self.local_listener,
            backend = self.backend.name(),
            gateway_external_port = self.gateway_external_port,
            stun_mapped_addr = %mapped_addr,
            "udp public addr resolved after port mapping"
        );
    }
}

pub(crate) async fn start_udp_port_mapping(
    platform: Arc<dyn UdpPortMappingPlatform>,
    events: Arc<dyn CoreEventSink>,
    local_listener: &url::Url,
) -> anyhow::Result<Option<Box<dyn UdpPortMappingLease>>> {
    if !should_map_udp_listener(local_listener) {
        return Ok(None);
    }

    let mapping = discover_udp_port_mapping(platform.clone(), local_listener).await?;
    let backend = mapping.backend();
    let gateway_external_port = mapping.gateway_external_port();
    tracing::info!(
        %local_listener,
        backend = backend.name(),
        local_addr = %mapping.local_addr(),
        gateway_external_port,
        "udp port mapping established"
    );

    let (stop_tx, stop_rx) = oneshot::channel();
    platform.spawn_udp_port_mapping_lifecycle(
        local_listener.clone(),
        Box::pin(run_udp_port_mapping_lifecycle(
            local_listener.clone(),
            mapping,
            stop_rx,
        )),
    );

    Ok(Some(Box::new(ManagedUdpPortMappingLease {
        events,
        local_listener: local_listener.clone(),
        backend,
        gateway_external_port,
        stop_tx: Some(stop_tx),
    })))
}

fn log_attempt_error(
    backend: UdpPortMappingBackend,
    error: &UdpPortMappingAttemptError,
    local_listener: &url::Url,
) {
    let phase = match error.phase() {
        UdpPortMappingAttemptPhase::Discovery => "gateway discovery failed",
        UdpPortMappingAttemptPhase::Establishment => "udp port mapping failed",
    };
    tracing::debug!(
        backend = backend.name(),
        err = ?error.source(),
        %local_listener,
        "{phase}"
    );
}

type PortMappingAttemptFuture = Pin<
    Box<
        dyn Future<Output = Result<Box<dyn ActiveUdpPortMapping>, UdpPortMappingAttemptError>>
            + Send
            + 'static,
    >,
>;

fn spawn_cleanup_losing_mapping(
    losing_backend: UdpPortMappingBackend,
    local_listener: url::Url,
    losing_fut: PortMappingAttemptFuture,
) {
    tokio::spawn(async move {
        if let Ok(mapping) = losing_fut.await
            && let Err(err) = mapping.remove().await
        {
            tracing::debug!(
                backend = losing_backend.name(),
                %local_listener,
                ?err,
                "failed to remove losing udp port mapping"
            );
        }
    });
}

async fn discover_udp_port_mapping(
    platform: Arc<dyn UdpPortMappingPlatform>,
    local_listener: &url::Url,
) -> anyhow::Result<Box<dyn ActiveUdpPortMapping>> {
    use std::sync::atomic::{AtomicBool, Ordering};

    let igd_started = Arc::new(AtomicBool::new(false));
    let mut igd_fut: Option<PortMappingAttemptFuture> = Some(Box::pin({
        let platform = platform.clone();
        let listener = local_listener.clone();
        let started = igd_started.clone();
        async move {
            started.store(true, Ordering::Relaxed);
            platform
                .establish_udp_port_mapping(UdpPortMappingBackend::Igd, &listener)
                .await
        }
    }));

    let nat_pmp_started = Arc::new(AtomicBool::new(false));
    let mut nat_pmp_fut: Option<PortMappingAttemptFuture> = Some(Box::pin({
        let platform = platform.clone();
        let listener = local_listener.clone();
        let started = nat_pmp_started.clone();
        async move {
            started.store(true, Ordering::Relaxed);
            platform
                .establish_udp_port_mapping(UdpPortMappingBackend::NatPmp, &listener)
                .await
        }
    }));

    let mut igd_error: Option<UdpPortMappingAttemptError> = None;
    let mut nat_pmp_error: Option<UdpPortMappingAttemptError> = None;

    while igd_fut.is_some() || nat_pmp_fut.is_some() {
        tokio::select! {
            biased;
            res = async { igd_fut.as_mut().expect("guarded by is_some").await }, if igd_fut.is_some() => {
                igd_fut = None;
                match res {
                    Ok(mapping) => {
                        if let Some(losing) = nat_pmp_fut.take()
                            && nat_pmp_started.load(Ordering::Relaxed)
                        {
                            spawn_cleanup_losing_mapping(
                                UdpPortMappingBackend::NatPmp,
                                local_listener.clone(),
                                losing,
                            );
                        }
                        return Ok(mapping);
                    }
                    Err(error) => {
                        log_attempt_error(UdpPortMappingBackend::Igd, &error, local_listener);
                        igd_error = Some(error);
                    }
                }
            }
            res = async { nat_pmp_fut.as_mut().expect("guarded by is_some").await }, if nat_pmp_fut.is_some() => {
                nat_pmp_fut = None;
                match res {
                    Ok(mapping) => {
                        if let Some(losing) = igd_fut.take()
                            && igd_started.load(Ordering::Relaxed)
                        {
                            spawn_cleanup_losing_mapping(
                                UdpPortMappingBackend::Igd,
                                local_listener.clone(),
                                losing,
                            );
                        }
                        return Ok(mapping);
                    }
                    Err(error) => {
                        log_attempt_error(UdpPortMappingBackend::NatPmp, &error, local_listener);
                        nat_pmp_error = Some(error);
                    }
                }
            }
        }
    }

    Err(combined_mapping_error(
        local_listener,
        igd_error.expect("igd attempt must finish before loop exits"),
        nat_pmp_error.expect("nat-pmp attempt must finish before loop exits"),
    ))
}

fn combined_mapping_error(
    local_listener: &url::Url,
    igd_error: UdpPortMappingAttemptError,
    nat_pmp_error: UdpPortMappingAttemptError,
) -> anyhow::Error {
    let igd_label = match igd_error.phase() {
        UdpPortMappingAttemptPhase::Discovery => "igd discovery error",
        UdpPortMappingAttemptPhase::Establishment => "igd error",
    };
    let nat_pmp_label = match nat_pmp_error.phase() {
        UdpPortMappingAttemptPhase::Discovery => "nat-pmp discovery error",
        UdpPortMappingAttemptPhase::Establishment => "nat-pmp error",
    };
    anyhow::anyhow!(
        "udp port mapping failed for {local_listener}: {igd_label}: {}; {nat_pmp_label}: {}",
        igd_error.source(),
        nat_pmp_error.source(),
    )
}

async fn run_udp_port_mapping_lifecycle(
    local_listener: url::Url,
    mapping: Box<dyn ActiveUdpPortMapping>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut next_renew_delay = UPNP_RENEW_INTERVAL;
    loop {
        tokio::select! {
            _ = crate::foundation::time::sleep(next_renew_delay) => {
                match mapping.renew().await {
                    Ok(()) => {
                        next_renew_delay = UPNP_RENEW_INTERVAL;
                    }
                    Err(error) => {
                        next_renew_delay = UPNP_RENEW_RETRY_INTERVAL;
                        tracing::warn!(
                            err = ?error,
                            %local_listener,
                            backend = mapping.backend().name(),
                            gateway_external_port = mapping.gateway_external_port(),
                            retry_in = ?next_renew_delay,
                            "failed to renew udp port mapping"
                        );
                    }
                }
            }
            _ = &mut stop_rx => break,
        }
    }

    if let Err(error) = mapping.remove().await {
        tracing::debug!(
            err = ?error,
            %local_listener,
            backend = mapping.backend().name(),
            gateway_external_port = mapping.gateway_external_port(),
            "failed to remove udp port mapping"
        );
    }
}

pub(crate) fn should_map_udp_listener(local_listener: &url::Url) -> bool {
    if local_listener.scheme() != "udp" {
        return false;
    }

    let Some(host) = listener_ipv4_host(local_listener) else {
        return false;
    };

    if host.is_loopback() || host.is_broadcast() {
        return false;
    }

    host.is_unspecified() || host.is_private() || host.is_link_local()
}

fn listener_ipv4_host(local_listener: &url::Url) -> Option<Ipv4Addr> {
    local_listener.host_str()?.parse().ok()
}

fn udp_url(addr: SocketAddr) -> url::Url {
    let mut url = url::Url::parse("udp://0.0.0.0").expect("static UDP URL should be valid");
    url.set_ip_host(addr.ip())
        .expect("socket IP should be a valid URL host");
    url.set_port(Some(addr.port()))
        .expect("UDP URL should accept a port");
    url
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    #[derive(Debug)]
    struct MockMapping {
        backend: UdpPortMappingBackend,
        removals: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ActiveUdpPortMapping for MockMapping {
        fn backend(&self) -> UdpPortMappingBackend {
            self.backend
        }

        fn local_addr(&self) -> SocketAddr {
            "192.168.1.5:11010".parse().unwrap()
        }

        fn gateway_external_port(&self) -> u16 {
            41010
        }

        async fn renew(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn remove(&self) -> anyhow::Result<()> {
            self.removals.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockPlatform {
        attempts: Mutex<Vec<UdpPortMappingBackend>>,
        igd_phase: Option<UdpPortMappingAttemptPhase>,
        yield_before_complete: bool,
        removals: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl UdpPortMappingPlatform for MockPlatform {
        async fn establish_udp_port_mapping(
            &self,
            backend: UdpPortMappingBackend,
            _local_listener: &url::Url,
        ) -> Result<Box<dyn ActiveUdpPortMapping>, UdpPortMappingAttemptError> {
            self.attempts.lock().unwrap().push(backend);
            if self.yield_before_complete {
                tokio::task::yield_now().await;
            }
            if backend == UdpPortMappingBackend::Igd
                && let Some(phase) = self.igd_phase
            {
                return Err(match phase {
                    UdpPortMappingAttemptPhase::Discovery => {
                        UdpPortMappingAttemptError::discovery(anyhow::anyhow!("no igd"))
                    }
                    UdpPortMappingAttemptPhase::Establishment => {
                        UdpPortMappingAttemptError::establishment(anyhow::anyhow!("igd denied"))
                    }
                });
            }
            Ok(Box::new(MockMapping {
                backend,
                removals: self.removals.clone(),
            }))
        }
    }

    #[test]
    fn mapping_requires_private_or_unspecified_ipv4_listener() {
        assert!(should_map_udp_listener(
            &"udp://0.0.0.0:11010".parse().unwrap()
        ));
        assert!(should_map_udp_listener(
            &"udp://192.168.1.10:11010".parse().unwrap()
        ));
        assert!(!should_map_udp_listener(
            &"udp://127.0.0.1:11010".parse().unwrap()
        ));
        assert!(!should_map_udp_listener(
            &"udp://8.8.8.8:11010".parse().unwrap()
        ));
        assert!(!should_map_udp_listener(
            &"tcp://0.0.0.0:11010".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn falls_back_from_igd_to_nat_pmp_and_removes_on_drop() {
        let removals = Arc::new(AtomicUsize::new(0));
        let platform = Arc::new(MockPlatform {
            attempts: Mutex::new(Vec::new()),
            igd_phase: Some(UdpPortMappingAttemptPhase::Discovery),
            yield_before_complete: false,
            removals: removals.clone(),
        });

        let lease = start_udp_port_mapping(
            platform.clone(),
            Arc::new(()),
            &"udp://0.0.0.0:11010".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let attempts = platform.attempts.lock().unwrap().clone();
        assert_eq!(attempts.len(), 2);
        assert!(attempts.contains(&UdpPortMappingBackend::Igd));
        assert!(attempts.contains(&UdpPortMappingBackend::NatPmp));

        drop(lease);
        tokio::time::timeout(Duration::from_secs(1), async {
            while removals.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(removals.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn removes_losing_mapping_when_both_backends_succeed() {
        let removals = Arc::new(AtomicUsize::new(0));
        let platform = Arc::new(MockPlatform {
            attempts: Mutex::new(Vec::new()),
            igd_phase: None,
            yield_before_complete: true,
            removals: removals.clone(),
        });

        let lease = start_udp_port_mapping(
            platform.clone(),
            Arc::new(()),
            &"udp://0.0.0.0:11010".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while removals.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(removals.load(Ordering::SeqCst), 1);

        drop(lease);
        tokio::time::timeout(Duration::from_secs(1), async {
            while removals.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(removals.load(Ordering::SeqCst), 2);
    }
}
