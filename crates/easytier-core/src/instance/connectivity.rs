//! 组装并拥有监听、手动拨号、直连和打洞服务。
use super::adapters::admission::{PeerAcceptedTunnelHandler, RawAcceptedTransportHandler};
use super::{
    ConnectivityAdapters, CoreConnectivityConfig, CoreConnectivityMode, CoreInstanceHost,
    ServiceContext, host::InstancePlatform,
};
#[cfg(feature = "tcp-hole-punch")]
use crate::connectivity::hole_punch::tcp::TcpHolePunchConnector;
use crate::{
    connectivity::LocalListenerUrls,
    peers::{foreign_network::ForeignNetworkRpcRegistrar, peer_rpc::PeerRpcManager},
    proto::peer_rpc::DirectConnectorRpcServer as GeneratedDirectConnectorRpcServer,
    socket::SocketContext,
};
use crate::{
    connectivity::{
        direct::{DirectConnectorAdapters, DirectConnectorManager, DirectConnectorRpcHandler},
        hole_punch::udp::CoreUdpHolePunchService,
        manual::{ManualConnectorManager, discovery::default_endpoint_resolver},
        protocol::{CoreClientProtocolConfig, CoreClientProtocolUpgrader},
        stun::{StunInfoCollector, StunInfoProvider, StunSocketMapper},
    },
    host::{
        connector::DirectConnectorHost,
        dns::{DnsRecordResolver, DnsResolver},
    },
    listener::{
        AcceptedSocketHandler, RunningListenerRegistry,
        plan::prepare_listener_plan,
        transport::{
            AcceptedTransport, CoreListenerRuntime, HostAcceptedTcpSocket,
            ProtocolAcceptedTransportHandler,
        },
    },
    peers::{context::PeerStunInfoSource, peer_manager::PeerManagerCore},
    socket::udp::VirtualUdpSocketFactory,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio_util::task::AbortOnDropHandle;

const NETWORK_CHANGE_POLL_INTERVAL: Duration = Duration::from_secs(15);

struct CoreStunPeerInfoSource(Arc<dyn StunInfoProvider>);

impl PeerStunInfoSource for CoreStunPeerInfoSource {
    fn stun_info(&self) -> crate::proto::common::StunInfo {
        self.0.get_stun_info()
    }
}

pub(super) struct ConnectivityBootstrap<H: CoreInstanceHost> {
    pub(super) running_listeners: Arc<RunningListenerRegistry>,
    stun: Option<Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>>,
}

impl<H: CoreInstanceHost> ConnectivityBootstrap<H> {
    pub(super) fn new(
        platform: &InstancePlatform<H>,
        adapters: &mut ConnectivityAdapters<H>,
        config: &CoreConnectivityConfig,
    ) -> Self {
        let stun = (config.startup_plan.connectivity == CoreConnectivityMode::Full).then(|| {
            adapters.stun.take().unwrap_or_else(|| {
                Arc::new(StunInfoCollector::new_with_server_config(
                    platform.host.clone(),
                    platform.dns.clone(),
                    config.direct.udp_bind.context.clone(),
                    config.direct.tcp_bind.context.clone(),
                    config.stun.clone(),
                ))
            })
        });
        Self {
            running_listeners: Arc::new(RunningListenerRegistry::default()),
            stun,
        }
    }

    pub(super) fn peer_stun(&self) -> Arc<dyn PeerStunInfoSource> {
        match &self.stun {
            Some(stun) => Arc::new(CoreStunPeerInfoSource(stun.clone())),
            None => Arc::new(()),
        }
    }

    pub(super) fn foreign_registrar(
        &self,
        host: &Arc<H>,
    ) -> Arc<dyn crate::peers::foreign_network::ForeignNetworkRpcRegistrar> {
        match &self.stun {
            Some(stun) => Arc::new(ForeignDirectConnectorRpcRegistrar::new(
                host.clone(),
                stun.clone(),
                self.running_listeners.clone(),
            )),
            None => Arc::new(()),
        }
    }
}

pub(super) struct ConnectivityRuntime<H: CoreInstanceHost> {
    pub(super) manual: Option<Arc<ManualConnectorManager<H, PeerManagerCore>>>,
    pub(super) direct: Option<Arc<DirectConnectorManager<H, PeerManagerCore>>>,
    #[cfg(feature = "tcp-hole-punch")]
    tcp_hole_punch: Option<TcpHolePunchConnector<H, PeerManagerCore>>,
    listener: Option<Arc<CoreListenerRuntime<H>>>,
    pub(super) running_listeners: Arc<RunningListenerRegistry>,
    udp_hole_punch: Option<Arc<CoreUdpHolePunchService<H, PeerManagerCore>>>,
    stun: Option<Arc<dyn StunInfoProvider>>,
    host: Arc<H>,
    watcher_context: SocketContext,
    network_watcher: parking_lot::Mutex<Option<AbortOnDropHandle<()>>>,
}

impl<H: CoreInstanceHost> ConnectivityRuntime<H> {
    pub(super) fn new(
        bootstrap: ConnectivityBootstrap<H>,
        services: &ServiceContext<H>,
        adapters: ConnectivityAdapters<H>,
        config: CoreConnectivityConfig,
    ) -> anyhow::Result<Self> {
        let ConnectivityBootstrap {
            running_listeners,
            stun,
        } = bootstrap;
        let InstancePlatform {
            host,
            dns,
            process_runtime,
        } = services.platform;
        let peer_manager = services.peers;
        let events = services.events;
        let connectivity_mode = config.startup_plan.connectivity;
        let configured_listeners = (connectivity_mode != CoreConnectivityMode::OutboundOnly)
            .then_some(config.listeners.as_ref())
            .flatten();
        let listener_plan = prepare_listener_plan(
            configured_listeners,
            peer_manager.instance_id(),
            adapters.server_protocol.as_deref(),
            adapters.external_listener_factory.as_deref(),
        )?;
        let ConnectivityAdapters {
            endpoint_resolver,
            protocol,
            external_listener_factory,
            host_listener_registrations,
            server_protocol,
            udp_hole_punch_platform,
            stun: _,
        } = adapters;
        let host_listener_registrations = if connectivity_mode == CoreConnectivityMode::OutboundOnly
        {
            Vec::new()
        } else {
            host_listener_registrations
        };
        let dns_records: Arc<dyn DnsRecordResolver> = dns.clone();
        let dns: Arc<dyn DnsResolver> = dns.clone();
        let protected_tcp_ports = process_runtime.protected_tcp_ports();
        let CoreConnectivityConfig {
            initial_peers,
            listeners: _,
            runtime: _,
            startup_plan: _,
            stun: _,
            endpoint_discovery,
            manual: manual_options,
            direct: direct_options,
        } = config;
        if connectivity_mode == CoreConnectivityMode::InboundOnly && !initial_peers.is_empty() {
            anyhow::bail!("inbound-only connectivity does not support outbound peers");
        }
        let accepted_tunnel_handler = PeerAcceptedTunnelHandler::new(peer_manager, events.clone());
        let accepted_transport_handler: Arc<
            dyn AcceptedSocketHandler<AcceptedTransport<HostAcceptedTcpSocket<H>>>,
        > = match server_protocol {
            Some(server_protocol) => Arc::new(ProtocolAcceptedTransportHandler::new(
                &accepted_tunnel_handler,
                server_protocol,
            )),
            None => Arc::new(RawAcceptedTransportHandler::new(
                accepted_tunnel_handler.clone(),
            )),
        };
        let listener = listener_plan
            .with_external_listeners(external_listener_factory, host_listener_registrations)?
            .map(|plan| {
                Arc::new(CoreListenerRuntime::new_with_events(
                    host.clone(),
                    dns.clone(),
                    process_runtime.ring_registry(),
                    plan,
                    accepted_transport_handler,
                    events.clone(),
                    running_listeners.clone(),
                ))
            });
        let protocol = (connectivity_mode != CoreConnectivityMode::InboundOnly).then(|| {
            protocol.unwrap_or_else(|| {
                Arc::new(CoreClientProtocolUpgrader::new(
                    CoreClientProtocolConfig::default(),
                ))
            })
        });
        let manual = if let Some(protocol) = &protocol {
            let endpoint_resolver = endpoint_resolver.unwrap_or_else(|| {
                default_endpoint_resolver(
                    host.clone(),
                    dns.clone(),
                    dns_records,
                    endpoint_discovery,
                )
            });
            let manual = ManualConnectorManager::new(
                Arc::downgrade(peer_manager),
                process_runtime.manual_connector_with_resolver(
                    host.clone(),
                    dns.clone(),
                    endpoint_resolver,
                    protocol.clone(),
                    manual_options,
                ),
                events.clone(),
            );
            for url in initial_peers {
                manual.add_connector(url)?;
            }
            Some(Arc::new(manual))
        } else {
            None
        };
        let watcher_context = direct_options.udp_bind.context.clone();
        let udp_hole_punch = stun
            .as_ref()
            .zip(protocol.as_ref())
            .map(|(stun, protocol)| {
                Arc::new(CoreUdpHolePunchService::new(
                    peer_manager.clone(),
                    host.clone(),
                    stun.clone(),
                    udp_hole_punch_platform,
                    events.clone(),
                    direct_options.udp_bind.context.clone(),
                    protocol.clone(),
                ))
            });
        #[cfg(feature = "tcp-hole-punch")]
        let tcp_hole_punch = stun
            .as_ref()
            .zip(protocol.as_ref())
            .map(|(stun, protocol)| {
                TcpHolePunchConnector::new(
                    peer_manager.clone(),
                    host.clone(),
                    stun.clone(),
                    direct_options.tcp_bind.context.clone(),
                    protocol.clone(),
                    Arc::new(crate::connectivity::protocol::CoreServerProtocolUpgrader::<
                        HostAcceptedTcpSocket<H>,
                    >::new(
                        crate::connectivity::protocol::CoreServerProtocolConfig::default(),
                    )),
                )
            });
        let stun_info: Option<Arc<dyn StunInfoProvider>> = stun
            .as_ref()
            .map(|s| s.clone() as Arc<dyn StunInfoProvider>);
        let direct = match (stun, protocol) {
            (Some(stun), Some(protocol)) => Some(Arc::new(
                DirectConnectorManager::new_with_running_listeners(
                    peer_manager.clone(),
                    DirectConnectorAdapters {
                        host: host.clone(),
                        stun,
                        dns,
                        protocol,
                    },
                    protected_tcp_ports,
                    running_listeners.clone(),
                    direct_options,
                ),
            )),
            _ => None,
        };
        Ok(Self {
            manual,
            direct,
            listener,
            running_listeners,
            udp_hole_punch,
            #[cfg(feature = "tcp-hole-punch")]
            tcp_hole_punch,
            stun: stun_info,
            host: host.clone(),
            watcher_context,
            network_watcher: parking_lot::Mutex::new(None),
        })
    }
    pub(super) async fn start_listener(&self) -> anyhow::Result<()> {
        match &self.listener {
            Some(listener) => listener.start().await,
            None => Ok(()),
        }
    }

    pub(super) async fn start_udp_hole_punch(&self) -> anyhow::Result<()> {
        if let Some(udp_hole_punch) = &self.udp_hole_punch {
            udp_hole_punch.start().await?;
        }
        Ok(())
    }

    pub(super) async fn stop_listening(&self) {
        if let Some(listener) = &self.listener {
            listener.stop().await;
        }
        if let Some(udp_hole_punch) = &self.udp_hole_punch {
            udp_hole_punch.stop().await;
        }
    }

    pub(super) async fn stop_dialers(&self) {
        let watcher = self.network_watcher.lock().take();
        if let Some(watcher) = watcher {
            watcher.abort();
            let _ = watcher.await;
        }
        if let Some(manual) = &self.manual {
            manual.stop().await;
        }
        #[cfg(feature = "tcp-hole-punch")]
        if let Some(tcp_hole_punch) = &self.tcp_hole_punch {
            tcp_hole_punch.stop().await;
        }
        if let Some(direct) = &self.direct {
            direct.stop().await;
        }
    }

    pub(super) fn start_dialers(&self) {
        if let Some(direct) = &self.direct {
            direct.run();
        }
        #[cfg(feature = "tcp-hole-punch")]
        if let Some(tcp_hole_punch) = &self.tcp_hole_punch {
            tcp_hole_punch.run();
        }
        if let Some(manual) = &self.manual {
            manual.start();
        }
        self.start_network_change_watcher();
    }

    fn start_network_change_watcher(&self) {
        if self.stun.is_none()
            && self.direct.is_none()
            && self.manual.is_none()
            && self.udp_hole_punch.is_none()
        {
            return;
        }
        let mut slot = self.network_watcher.lock();
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let host = self.host.clone();
        let context = self.watcher_context.clone();
        let stun = self.stun.clone();
        let direct = self.direct.as_ref().map(Arc::downgrade);
        let manual = self.manual.as_ref().map(Arc::downgrade);
        let udp_hole_punch = self.udp_hole_punch.as_ref().map(Arc::downgrade);

        slot.replace(AbortOnDropHandle::new(tokio::spawn(async move {
            let collect_fingerprint = || async {
                let addrs = host.collect_ip_addrs(&context).await;
                let mut v4s: Vec<Ipv4Addr> = addrs
                    .interface_ipv4s
                    .into_iter()
                    .map(Ipv4Addr::from)
                    .collect();
                v4s.sort_unstable();
                v4s.dedup();
                let mut v6s: Vec<Ipv6Addr> = addrs
                    .interface_ipv6s
                    .into_iter()
                    .map(Ipv6Addr::from)
                    .collect();
                v6s.sort_unstable();
                v6s.dedup();
                (v4s, v6s)
            };

            // 启动时立即采集初始基线，确保首个轮询周期内即可感知网络切换。
            let mut last_fingerprint = collect_fingerprint().await;
            loop {
                crate::foundation::time::sleep(NETWORK_CHANGE_POLL_INTERVAL).await;
                let fingerprint = collect_fingerprint().await;
                if last_fingerprint != fingerprint {
                    tracing::info!(
                        prev = ?last_fingerprint,
                        ?fingerprint,
                        "local interface addresses changed; triggering connectivity recovery"
                    );
                    if let Some(stun) = &stun {
                        stun.update_stun_info();
                    }
                    if let Some(direct) = direct.as_ref().and_then(std::sync::Weak::upgrade) {
                        direct.clear_blacklists();
                    }
                    if let Some(manual) = manual.as_ref().and_then(std::sync::Weak::upgrade) {
                        manual.reset_backoffs();
                    }
                    if let Some(udp_hp) = udp_hole_punch.as_ref().and_then(std::sync::Weak::upgrade)
                    {
                        udp_hp.on_network_change();
                    }
                    last_fingerprint = fingerprint;
                }
            }
        })));
    }
}

struct ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    running_listeners: Arc<dyn LocalListenerUrls>,
}

impl<H> ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    pub fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        running_listeners: Arc<dyn LocalListenerUrls>,
    ) -> Self {
        Self {
            host,
            stun,
            running_listeners,
        }
    }
}

impl<H> ForeignNetworkRpcRegistrar for ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    fn register_peer_rpc_services(
        &self,
        peer_rpc: &Arc<PeerRpcManager>,
        network_name: &str,
        socket_context: SocketContext,
    ) {
        peer_rpc.rpc_server().registry().register(
            GeneratedDirectConnectorRpcServer::new(
                DirectConnectorRpcHandler::new_for_foreign_network_with_stun(
                    self.host.clone(),
                    self.running_listeners.clone(),
                    socket_context,
                    Some(self.stun.clone()),
                ),
            ),
            network_name,
        );
    }
}
