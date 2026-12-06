use std::sync::Arc;

use crate::{
    events::{CoreEvent, CoreEventSink},
    host::dns::DnsResolver,
    listener::{
        AcceptedSocketHandler, ListenerManager, RunningListenerRegistry,
        plan::{ListenerPlanFailure, TransportListenerPlan},
    },
    socket::{tcp::VirtualTcpListenerFactory, udp::VirtualUdpSocketFactory},
    tunnel::ring::RingTunnelRegistry,
};

use super::{
    AcceptedTransport, HostAcceptedTcpSocket, TransportListenerConfig,
    listeners::{RingTransportListener, TcpTransportListener, UdpTransportListener},
};

type HostTransportListenerManager<H> = ListenerManager<
    AcceptedTransport<HostAcceptedTcpSocket<H>>,
    dyn AcceptedSocketHandler<AcceptedTransport<HostAcceptedTcpSocket<H>>>,
>;

/// 管理实例计划启动的所有监听器，包括宿主提供的外部套接字。
pub(crate) struct CoreListenerRuntime<H>
where
    H: VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    manager: HostTransportListenerManager<H>,
    plan_failures: Vec<ListenerPlanFailure>,
    events: Arc<dyn CoreEventSink>,
}

impl<H> CoreListenerRuntime<H>
where
    H: VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(crate) fn new_with_events(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        ring_registry: Arc<RingTunnelRegistry>,
        plan: TransportListenerPlan<AcceptedTransport<HostAcceptedTcpSocket<H>>>,
        handler: Arc<dyn AcceptedSocketHandler<AcceptedTransport<HostAcceptedTcpSocket<H>>>>,
        events: Arc<dyn CoreEventSink>,
        registry: Arc<RunningListenerRegistry>,
    ) -> Self {
        let mut manager = ListenerManager::new_with_registry(
            handler,
            events.clone(),
            registry,
            crate::listener::ListenerManagerOptions::default(),
        );

        let TransportListenerPlan {
            transports: configs,
            external_factories,
            failures: plan_failures,
        } = plan;
        for config in configs {
            let must_succeed = config.must_succeed();
            match config {
                TransportListenerConfig::Ring { url, .. } => {
                    let ring_registry = ring_registry.clone();
                    manager.add_listener(
                        move || {
                            Box::new(RingTransportListener::new(
                                url.clone(),
                                ring_registry.clone(),
                            ))
                        },
                        must_succeed,
                    );
                }
                TransportListenerConfig::Tcp {
                    url,
                    options,
                    max_pending_upgrades,
                    ..
                } => {
                    let host = host.clone();
                    let dns = dns.clone();
                    manager.add_listener(
                        move || {
                            Box::new(TcpTransportListener::new(
                                url.clone(),
                                options.clone(),
                                max_pending_upgrades,
                                host.clone(),
                                dns.clone(),
                            ))
                        },
                        must_succeed,
                    );
                }
                TransportListenerConfig::Udp {
                    url,
                    request,
                    accept_kind,
                    ..
                } => {
                    let host = host.clone();
                    let dns = dns.clone();
                    manager.add_listener(
                        move || {
                            Box::new(UdpTransportListener::new(
                                url.clone(),
                                request.clone(),
                                accept_kind,
                                host.clone(),
                                dns.clone(),
                            ))
                        },
                        must_succeed,
                    );
                }
            }
        }

        for factory in external_factories {
            manager.add_factory(factory);
        }

        Self {
            manager,
            plan_failures,
            events,
        }
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        for failure in &self.plan_failures {
            self.events.emit(CoreEvent::ListenerPlanFailed {
                url: failure.url.clone(),
                error: failure.message.clone(),
            });
        }
        self.manager.run().await
    }

    pub async fn stop(&self) {
        self.manager.stop().await;
    }
}
