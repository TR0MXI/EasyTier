use std::{collections::BTreeSet, net::IpAddr, sync::Arc};

use async_trait::async_trait;

use crate::{
    config::runtime::CoreRuntimeConfigStore,
    gateway::magic_dns::{MagicDnsRouteSnapshot, MagicDnsRouteSource},
    gateway::proxy::cidr_monitor::{ProxyCidrDiff, collect_proxy_cidr_diff},
    host::packet::HostPacket,
    peers::peer_manager::PeerManagerCore,
};

use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
#[cfg(feature = "proxy-packet")]
use crate::gateway::magic_dns::{
    MagicDnsQueryResolver, MagicDnsResolverRegistration, MagicDnsResolverState,
    magic_dns_packet_filter,
};
#[cfg(feature = "proxy-packet")]
use crate::gateway::udp_broadcast::UdpBroadcastRelayStats;

use crate::packet::datagram::datagram_endpoints;

/// 实例网卡边界的计数器；共享网卡按成员所属网络统计。
#[derive(Clone)]
pub struct TunMetrics {
    /// 成功读取的包数。
    pub read_packets: CounterHandle,
    /// 成功读取的非空批次数。
    pub read_batches: CounterHandle,
    /// 读取失败次数。
    pub read_errors: CounterHandle,
    /// 成功刷出的包数。
    pub write_packets: CounterHandle,
    /// 成功刷出的非空批次数。
    pub write_batches: CounterHandle,
    /// 提交或刷出失败次数。
    pub write_errors: CounterHandle,
    /// 成员队列已满导致的丢包数。
    pub member_full: CounterHandle,
    /// 成员流预留失败导致的丢包数。
    pub flow_reservation_failed: CounterHandle,
}

impl TunMetrics {
    /// 在网卡启动时绑定网络和丢包原因，收发路径只更新计数器。
    pub fn new(stats: &StatsManager, network_name: String) -> Self {
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let counter = |name| stats.get_counter(name, labels.clone());
        let dropped = |reason: &str| {
            stats.get_counter(
                MetricName::SharedTunMemberDrop,
                labels
                    .clone()
                    .with_label_type(LabelType::ErrorType(reason.to_owned())),
            )
        };
        Self {
            read_packets: counter(MetricName::TunReadPackets),
            read_batches: counter(MetricName::TunReadBatches),
            read_errors: counter(MetricName::TunReadErrors),
            write_packets: counter(MetricName::TunWritePackets),
            write_batches: counter(MetricName::TunWriteBatches),
            write_errors: counter(MetricName::TunWriteErrors),
            member_full: dropped("member_full"),
            flow_reservation_failed: dropped("flow_reservation_failed"),
        }
    }
}

/// 为平台集成提供收发包和查询路由的接口。
pub struct CorePacketPlane {
    peer_manager: Arc<PeerManagerCore>,
    runtime_config: CoreRuntimeConfigStore,
    proxy_cidr_monitor_available: bool,
}

impl CorePacketPlane {
    pub(super) fn new(
        peer_manager: Arc<PeerManagerCore>,
        runtime_config: CoreRuntimeConfigStore,
        proxy_cidr_monitor_available: bool,
    ) -> Self {
        Self {
            peer_manager,
            runtime_config,
            proxy_cidr_monitor_available,
        }
    }

    /// 通过实例发送一个 IP 包。
    pub async fn send_ip_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        let meta = datagram_endpoints(packet.payload())?;
        let source_is_local = self.peer_manager.is_local_virtual_ip(&meta.source);
        if matches!(meta.source, IpAddr::V6(ip) if ip.is_unicast_link_local()) && !source_is_local {
            return Ok(());
        }
        self.peer_manager
            .send_msg_by_ip(packet.into_core_packet(), meta.destination, source_is_local)
            .await
            .map_err(Into::into)
    }

    /// 向实例注入本地产生的 IP 包。
    pub async fn send_local_ip_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        let destination = datagram_endpoints(packet.payload())?.destination;
        self.peer_manager
            .send_msg_by_ip(packet.into_core_packet(), destination, true)
            .await
            .map_err(Into::into)
    }

    /// 读取代理网段的变化。
    pub async fn proxy_cidr_diff(
        &self,
        previous: &BTreeSet<cidr::Ipv4Cidr>,
    ) -> Option<ProxyCidrDiff> {
        if !self.proxy_cidr_monitor_available {
            return None;
        }
        Some(
            collect_proxy_cidr_diff(
                self.peer_manager.get_route().as_ref(),
                &self.runtime_config,
                previous,
            )
            .await,
        )
    }

    /// 列出已知公网 IPv6 路由。
    pub async fn public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.peer_manager.list_public_ipv6_routes().await
    }

    /// 查询当前公网 IPv6 地址。
    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.peer_manager.public_ipv6_addr().await
    }

    /// 获取当前网络的网卡收发和共享成员丢包计数器。
    pub fn tun_metrics(&self) -> TunMetrics {
        let config = self.runtime_config.snapshot();
        TunMetrics::new(
            &self.peer_manager.stats_manager(),
            config.peer.runtime.network_identity.network_name.clone(),
        )
    }

    /// 读取 UDP 广播转发统计。
    #[cfg(feature = "proxy-packet")]
    pub fn udp_broadcast_relay_stats(&self) -> UdpBroadcastRelayStats {
        let network_name = self
            .runtime_config
            .snapshot()
            .peer
            .runtime
            .network_identity
            .network_name
            .clone();
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let stats = self.peer_manager.stats_manager();
        UdpBroadcastRelayStats::new(
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsCaptured, labels.clone()),
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsIgnored, labels.clone()),
            stats.get_counter(
                MetricName::UdpBroadcastRelayPacketsForwarded,
                labels.clone(),
            ),
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsForwardFailed, labels),
        )
    }

    /// 安装处理 Magic DNS 查询的解析器。
    #[cfg(feature = "proxy-packet")]
    pub async fn register_magic_dns_resolver(
        &self,
        fake_ip: std::net::Ipv4Addr,
        resolver: Arc<dyn MagicDnsQueryResolver>,
    ) -> MagicDnsResolverRegistration {
        let state = MagicDnsResolverState::new(
            self.peer_manager.local_packet_sender(),
            self.peer_manager.my_peer_id(),
        );
        let pipeline = self
            .peer_manager
            .packet_io()
            .register_nic_filter(magic_dns_packet_filter(fake_ip, resolver, state.clone()));
        MagicDnsResolverRegistration::new(pipeline, state)
    }
}

#[async_trait]
impl MagicDnsRouteSource for CorePacketPlane {
    async fn snapshot(&self) -> MagicDnsRouteSnapshot {
        MagicDnsRouteSource::snapshot(self.peer_manager.as_ref()).await
    }
}
