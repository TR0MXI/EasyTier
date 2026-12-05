//! 协调节点连接和路由，并将入站、出站数据包交给各自的处理路径。

mod admission;
mod recent_traffic;
use admission::{PeerConnectionAdmission, close_peer_conn};
use recent_traffic::{RecentTrafficTracker, should_mark_recent_traffic_for_fanout};
pub(super) mod inbound;
mod maintenance;
mod outbound;
pub(crate) use outbound::PeerPacketIo;
mod pipeline;
use maintenance::PeerMaintenanceTasks;
mod rpc_transport;
use rpc_transport::RpcTransport;

use outbound::PeerPacketEncoding;
#[cfg(test)]
pub(crate) use outbound::send_msg_internal;
pub(crate) use pipeline::PipelineRegistrationGuard;
use pipeline::{PeerPacketPipeline, PipelineEntry};

#[cfg(test)]
use super::{BoxNicPacketFilter, BoxPeerPacketFilter};
#[cfg(any(test, feature = "test-utils"))]
use std::net::Ipv4Addr;
use std::time::SystemTime;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{Arc, Weak},
};

use super::{NodeSnapshot, PeerSnapshot};
use crate::config::peers::{PeerNetworkConfig, RoutingAlgorithm};
use arc_swap::ArcSwap;
use parking_lot::Mutex as SyncMutex;
use quanta::Instant;
use tokio::sync::{Mutex, RwLock, mpsc::UnboundedSender};
use tokio::task::JoinSet;
use url::Url;

use crate::{
    config::{
        P2pPolicyFlags, PeerId,
        peers::{AclRuleConfig, PeerGroupIdentity},
        runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
        toml::ManagedCredentialConfig,
    },
    foundation::task::ExternalTaskSignal,
    host::packet::{HostPacket, HostPacketSender},
    packet::{CompressorAlgo, PacketType, ZCPacket},
    proto::core_peer::peer::{ListPublicIpv6InfoResponse, Route as CoreRoute},
    tunnel::{
        Tunnel,
        encrypt::{
            Encryptor, NullCipher, create_encryptor, derive_key_128, derive_key_256,
            validate_algorithm,
        },
    },
};

use super::{
    PacketRecvChanReceiver, PeerPacketFilter, PeerPacketFilterResult,
    acl::AclFilter,
    conn::{
        peer_map::{PeerMap, direct_peer_info},
        peer_session::PeerSessionStore,
    },
    context::{
        ArcPeerContext, CorePeerContext, CorePeerContextAdapters, PeerContext, PeerPublicIpv6State,
    },
    credential_manager::CredentialManager,
    error::Error,
    foreign_network::{
        ForeignNetworkEntryInfo, ForeignNetworkManager, ForeignNetworkRpcRegistrar,
        client::ForeignNetworkClient,
    },
    peer_center::instance::PeerCenterPeerManagerTrait,
    peer_rpc::PeerRpcManager,
    public_ipv6::PublicIpv6Runtime,
    recv_queue::PeerDataWorkers,
    relay_peer_map::RelayPeerMap,
    route::{
        ArcRoute, DisabledRoute, ForeignNetworkRouteInfoMap, NextHopPolicy, PeerRoute, Route,
        RouteInterface,
    },
    traffic_metrics::{
        InstanceLabelKind, LogicalTrafficMetrics, TrafficMetricRecorder,
        route_peer_info_instance_id,
    },
};
use crate::config::{PeerConnId, PeerConnectionOrigin};
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
use crate::proto::peer_rpc::{
    ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, GetIpListResponse, PeerIdentityType,
    PeerInfoForGlobalMap, RouteForeignNetworkInfos, RouteForeignNetworkSummary,
};

pub(crate) fn get_next_hop_policy(is_latency_first: bool) -> NextHopPolicy {
    if is_latency_first {
        NextHopPolicy::LeastCost
    } else {
        NextHopPolicy::LeastHop
    }
}

fn random_peer_id() -> PeerId {
    loop {
        let peer_id = rand::random();
        if peer_id != 0 {
            return peer_id;
        }
    }
}

fn matching_group_memberships(
    declarations: &[PeerGroupIdentity],
    configured_groups: &[String],
) -> Vec<PeerGroupIdentity> {
    let configured = configured_groups.iter().collect::<BTreeSet<_>>();
    declarations
        .iter()
        .filter(|declaration| configured.contains(&declaration.group_name))
        .cloned()
        .collect()
}

fn first_missing_group<'a>(
    memberships: &[PeerGroupIdentity],
    configured_groups: &'a [String],
) -> Option<&'a str> {
    let resolved = memberships
        .iter()
        .map(|membership| membership.group_name.as_str())
        .collect::<BTreeSet<_>>();
    configured_groups
        .iter()
        .map(String::as_str)
        .find(|group| !resolved.contains(group))
}

fn retain_runtime_owned_peer_state(
    current: &CoreInstanceRuntimeConfig,
    next: &mut CoreInstanceRuntimeConfig,
    peer_id: PeerId,
) {
    let next_peer = Arc::make_mut(&mut next.peer);
    next_peer.runtime.core.node.peer_id = Some(peer_id);
    next_peer.runtime.core.node.instance_id = current.peer.runtime.core.node.instance_id;
    next_peer.runtime.stun_info = current.peer.runtime.stun_info.clone();
    if current.services.dhcp_ipv4 && next.services.dhcp_ipv4 {
        next_peer.runtime.core.routes.ipv4 = current.peer.runtime.core.routes.ipv4;
    }
    if current.services.dhcp_ipv6 && next.services.dhcp_ipv6 {
        next_peer.runtime.core.routes.ipv6 = current.peer.runtime.core.routes.ipv6;
    }
}

fn validate_portable_routes(routes: &crate::config::RouteConfig) -> anyhow::Result<()> {
    if !routes.advertised_routes.is_empty() {
        anyhow::bail!("portable peer manager does not support advertised routes yet");
    }
    if !routes.foreign_networks.is_empty() {
        anyhow::bail!("portable peer manager does not support foreign networks yet");
    }
    for proxy in &routes.proxy_networks {
        for (field, prefix) in [("real", Some(proxy.real)), ("mapped", proxy.mapped)] {
            let Some(prefix) = prefix else {
                continue;
            };
            if crate::config::checked_ipv4_cidr(prefix).is_none() {
                anyhow::bail!("proxy network {field} must be a valid IPv4 network prefix");
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) enum RouteAlgoInst {
    Ospf(Arc<PeerRoute>),
    None,
}

impl RouteAlgoInst {
    pub fn new(
        route_algo: RoutingAlgorithm,
        my_peer_id: PeerId,
        context: ArcPeerContext,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    ) -> Self {
        match route_algo {
            RoutingAlgorithm::Ospf => RouteAlgoInst::Ospf(PeerRoute::new(
                my_peer_id,
                context,
                public_ipv6_runtime,
                peer_rpc_mgr,
            )),
            RoutingAlgorithm::None => RouteAlgoInst::None,
        }
    }

    pub fn ospf_route(&self) -> Option<Arc<PeerRoute>> {
        match self {
            RouteAlgoInst::Ospf(route) => Some(route.clone()),
            RouteAlgoInst::None => None,
        }
    }

    pub fn route_arc(&self) -> ArcRoute {
        match self {
            RouteAlgoInst::Ospf(route) => route.clone(),
            RouteAlgoInst::None => Arc::new(DisabledRoute),
        }
    }
}

pub(crate) async fn close_untrusted_credential_peers<F>(
    peer_map: &PeerMap,
    network_name: &str,
    mut is_pubkey_trusted: F,
) where
    F: FnMut(&[u8], &str) -> bool + Send,
{
    for peer_id in peer_map.list_peers() {
        if !matches!(
            peer_map.get_peer_identity_type(peer_id),
            Some(PeerIdentityType::Credential)
        ) {
            continue;
        }
        let Some(peer) = peer_map.get_peer_by_id(peer_id) else {
            continue;
        };
        let Some(pubkey) = peer.get_peer_public_key() else {
            continue;
        };

        if is_pubkey_trusted(&pubkey, network_name) {
            continue;
        }

        tracing::warn!(?peer_id, "closing untrusted credential peer");
        if let Err(e) = peer_map.close_peer(peer_id).await {
            tracing::warn!(?e, ?peer_id, "failed to close untrusted credential peer");
        }
    }
}

struct NicPacketProcessor {
    nic_channel: HostPacketSender,
}

#[async_trait::async_trait]
impl PeerPacketFilter for NicPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::Data as u8 && !hdr.is_not_send_to_tun() {
            if hdr.is_encrypted() || hdr.is_compressed() {
                tracing::warn!(
                    from_peer_id = hdr.from_peer_id.get(),
                    to_peer_id = hdr.to_peer_id.get(),
                    encrypted = hdr.is_encrypted(),
                    compressed = hdr.is_compressed(),
                    "dropping packet before nic because it is not fully decoded"
                );
                return PeerPacketFilterResult::Consumed;
            }
            tracing::trace!(?packet, "send packet to nic channel");
            if let Err(error) = self
                .nic_channel
                .try_send(HostPacket::from_core_packet(packet))
            {
                tracing::trace!(
                    ?error,
                    "dropping packet because nic channel cannot accept it"
                );
            }
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

struct PeerRpcPacketProcessor {
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
}

#[async_trait::async_trait]
impl PeerPacketFilter for PeerRpcPacketProcessor {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let hdr = packet.peer_manager_header().unwrap();
        if hdr.packet_type == PacketType::TaRpc as u8
            || hdr.packet_type == PacketType::RpcReq as u8
            || hdr.packet_type == PacketType::RpcResp as u8
        {
            self.peer_rpc_tspt_sender.send(packet).unwrap();
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

async fn init_packet_process_pipeline(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    nic_channel: HostPacketSender,
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
) {
    // 处理虚拟网卡的 IP 包和以太网帧。
    pipeline::append(
        peer_packet_process_pipeline,
        PipelineEntry::permanent(Arc::new(NicPacketProcessor { nic_channel })),
    );

    // 处理节点 RPC 包。
    pipeline::append(
        peer_packet_process_pipeline,
        PipelineEntry::permanent(Arc::new(PeerRpcPacketProcessor {
            peer_rpc_tspt_sender,
        })),
    );
}

async fn add_route<T>(
    peer_packet_process_pipeline: &PeerPacketPipeline,
    peers: Arc<PeerMap>,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    my_peer_id: PeerId,
    route: Arc<T>,
) where
    T: Route + PeerPacketFilter + Send + Sync + 'static,
{
    // 处理路由包。
    pipeline::append(
        peer_packet_process_pipeline,
        PipelineEntry::permanent(Arc::new(route.clone())),
    );

    let _route_id = route
        .open(Box::new(PeerManagerRouteInterface {
            my_peer_id,
            peers: Arc::downgrade(&peers),
            foreign_network_client: Arc::downgrade(&foreign_network_client),
            foreign_network_manager: Arc::downgrade(&foreign_network_manager),
        }))
        .await
        .unwrap();

    let arc_route: ArcRoute = route;
    peers.add_route(arc_route).await;
}

#[derive(Clone)]
struct PeerManagerTrafficCounters {
    pub self_tx_packets: CounterHandle,
    pub self_tx_bytes: CounterHandle,
    pub compress_tx_bytes_before: CounterHandle,
    pub compress_tx_bytes_after: CounterHandle,
}

/// 协调节点会话、选路和数据包处理的管理器。
pub(crate) struct PeerManagerCore {
    my_peer_id: PeerId,
    tasks: SyncMutex<JoinSet<()>>,
    packet_recv: SyncMutex<Option<PacketRecvChanReceiver>>,
    data_workers: Arc<PeerDataWorkers>,
    peers: Arc<PeerMap>,
    peer_rpc_mgr: Arc<super::peer_rpc::PeerRpcManager>,
    peer_rpc_tspt: Arc<RpcTransport>,
    route_algo_inst: RouteAlgoInst,
    foreign_network_client: Arc<ForeignNetworkClient>,
    foreign_network_manager: Arc<ForeignNetworkManager>,
    relay_peer_map: Arc<RelayPeerMap>,
    peer_connection_admission: PeerConnectionAdmission,
    packet_io: Arc<PeerPacketIo>,
    recent_traffic: RecentTrafficTracker,
    peer_session_store: Arc<PeerSessionStore>,
    encoding: PeerPacketEncoding,
    acl_filter: Arc<AclFilter>,
    context: Arc<CorePeerContext>,
    runtime_config: CoreRuntimeConfigStore,
    runtime_config_update: Mutex<()>,
    route: ArcRoute,
    traffic_metrics: Arc<TrafficMetricRecorder>,
    network_name: String,
    counters: PeerManagerTrafficCounters,
}

pub(crate) struct PeerPacketBinding {
    nic_channel: HostPacketSender,
    exit_nodes: Option<Arc<RwLock<Vec<IpAddr>>>>,
}

impl From<HostPacketSender> for PeerPacketBinding {
    fn from(nic_channel: HostPacketSender) -> Self {
        Self {
            nic_channel,
            exit_nodes: None,
        }
    }
}

impl Drop for PeerManagerCore {
    fn drop(&mut self) {
        self.data_workers.close();
    }
}

impl PeerManagerCore {
    pub(crate) fn new(
        mut config: PeerNetworkConfig,
        managed_credentials: Vec<ManagedCredentialConfig>,
        runtime_config: CoreRuntimeConfigStore,
        adapters: CorePeerContextAdapters,
        binding: impl Into<PeerPacketBinding>,
        public_ipv6_runtime: Arc<impl PublicIpv6Runtime + PeerPublicIpv6State + 'static>,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> anyhow::Result<Self> {
        let initial_acl = runtime_config.snapshot().services.acl.build()?;
        let runtime = &mut config.snapshot.runtime;
        let flags = &config.snapshot.flags;
        let network_name = runtime.network_identity.network_name.clone();
        if network_name.is_empty() {
            anyhow::bail!("network identity name cannot be empty");
        }
        match runtime.core.node.network_name.as_str() {
            "" => runtime.core.node.network_name = network_name.clone(),
            configured if configured != network_name => anyhow::bail!(
                "core node network name {configured:?} does not match identity {network_name:?}"
            ),
            _ => {}
        }
        validate_portable_routes(&runtime.core.routes)?;

        if let (Some(_), Some(expected_digest)) = (
            runtime.network_identity.network_secret.as_ref(),
            runtime.network_identity.network_secret_digest.as_ref(),
        ) {
            let mut identity = runtime.network_identity.clone();
            identity.network_secret_digest = None;
            let derived_digest = identity
                .secret_digest()
                .expect("identity with a secret should derive a digest");
            if &derived_digest != expected_digest {
                anyhow::bail!("network secret does not match the configured digest");
            }
        }
        if runtime.network_identity.network_secret.is_none()
            && runtime
                .network_identity
                .network_secret_digest
                .as_ref()
                .is_some_and(|digest| digest.iter().any(|byte| *byte != 0))
        {
            anyhow::bail!("digest-only local identity requires credential key capabilities");
        }
        let is_secure_mode_enabled = runtime
            .secure_mode
            .as_ref()
            .is_some_and(|secure| secure.enabled);
        let is_credential_peer = runtime.network_identity.network_secret.is_none();
        if is_credential_peer && !is_secure_mode_enabled {
            anyhow::bail!("credential peer identity requires secure mode and a local keypair");
        }
        runtime.feature_flags.is_credential_peer = is_credential_peer;
        if let Some(secure) = runtime.secure_mode.as_ref().filter(|secure| secure.enabled) {
            let private_key = secure.private_key()?;
            let public_key = secure.public_key()?;
            let derived_public = x25519_dalek::PublicKey::from(&private_key);
            if derived_public.as_bytes() != public_key.as_bytes() {
                anyhow::bail!("secure mode public key does not match its private key");
            }
        }
        let data_compress_algo = CompressorAlgo::try_from(flags.data_compress_algo())?;
        data_compress_algo.ensure_available()?;
        if tokio::runtime::Handle::try_current().is_err() {
            anyhow::bail!("portable peer manager construction requires an entered Tokio runtime");
        }

        // 每次创建节点管理器都分配新的节点标识，用于识别本次运行的进程实例。
        let my_peer_id = random_peer_id();
        runtime.core.node.peer_id = Some(my_peer_id);
        let instance_id = runtime
            .core
            .node
            .instance_id
            .map(uuid::Uuid::from_bytes)
            .unwrap_or_else(uuid::Uuid::new_v4);
        runtime.core.node.instance_id = Some(*instance_id.as_bytes());

        let secret = runtime
            .network_identity
            .network_secret
            .as_deref()
            .unwrap_or_default();
        let encryptor: Arc<dyn Encryptor> = if flags.enable_encryption {
            validate_algorithm(&flags.encryption_algorithm)?;
            create_encryptor(
                &flags.encryption_algorithm,
                derive_key_128(secret),
                derive_key_256(secret),
            )
        } else {
            Arc::new(NullCipher)
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.need_p2p = flags.need_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        runtime_config.update_peer(Arc::new(config.snapshot.clone()));
        let public_ipv6_state = public_ipv6_runtime.clone();
        let public_ipv6_runtime: Arc<dyn PublicIpv6Runtime> = public_ipv6_runtime;
        let context = Arc::new(CorePeerContext::new(
            runtime_config,
            public_ipv6_state,
            adapters,
        ));
        context
            .credential_manager()
            .install_initial_managed_credentials(&managed_credentials)
            .map_err(anyhow::Error::msg)?;
        let peer_manager = Self::assemble(
            config,
            my_peer_id,
            context,
            public_ipv6_runtime,
            binding.into(),
            PeerPacketEncoding {
                encryptor,
                is_secure_mode_enabled,
                data_compress_algo,
            },
            foreign_rpc_registrar,
        );
        peer_manager.reload_acl(initial_acl.as_ref());
        Ok(peer_manager)
    }

    fn assemble(
        config: PeerNetworkConfig,
        my_peer_id: PeerId,
        core_context: Arc<CorePeerContext>,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        binding: PeerPacketBinding,
        encoding: PeerPacketEncoding,
        foreign_rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    ) -> Self {
        let PeerNetworkConfig {
            route_algo,
            exit_nodes,
            foreign_context_default_flags,
            ..
        } = config;
        let stats_manager = core_context.stats_manager();
        let acl_filter = Arc::new(AclFilter::new());
        let context: ArcPeerContext = core_context.clone();
        let (packet_send, packet_recv) = super::packet_recv_chan_with_capacity(32);
        let data_workers = Arc::new(PeerDataWorkers::new());
        let peers = Arc::new(
            PeerMap::new(packet_send.clone(), context.clone(), my_peer_id)
                .with_data_workers(data_workers.clone()),
        );
        let peer_session_store = Arc::new(PeerSessionStore::new());

        let rpc_tspt = RpcTransport::new(
            my_peer_id,
            Arc::downgrade(&peers),
            encoding.encryptor.clone(),
            encoding.is_secure_mode_enabled,
        );
        let peer_rpc_mgr = Arc::new(super::peer_rpc::PeerRpcManager::new_with_stats_manager(
            rpc_tspt.clone(),
            stats_manager.clone(),
        ));

        let route_algo_inst = RouteAlgoInst::new(
            route_algo,
            my_peer_id,
            context.clone(),
            public_ipv6_runtime,
            peer_rpc_mgr.clone(),
        );

        let foreign_network_manager = Arc::new(ForeignNetworkManager::new(
            foreign_rpc_registrar,
            core_context.clone(),
            foreign_context_default_flags,
            peer_session_store.clone(),
            packet_send.clone(),
            Arc::downgrade(&peers),
        ));
        let foreign_network_client = Arc::new(ForeignNetworkClient::new(
            context.clone(),
            packet_send,
            my_peer_id,
        ));

        let network_name = context.network_name();
        let traffic_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let traffic_control_tx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesTx,
            MetricName::TrafficControlPacketsTx,
            MetricName::TrafficControlBytesTxByInstance,
            MetricName::TrafficControlPacketsTxByInstance,
            InstanceLabelKind::To,
        ));
        let self_tx_counters = PeerManagerTrafficCounters {
            self_tx_packets: stats_manager.get_counter(
                MetricName::TrafficPacketsSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            self_tx_bytes: stats_manager.get_counter(
                MetricName::TrafficBytesSelfTx,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_before: stats_manager.get_counter(
                MetricName::CompressionBytesTxBefore,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
            compress_tx_bytes_after: stats_manager.get_counter(
                MetricName::CompressionBytesTxAfter,
                LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone())),
            ),
        };
        let traffic_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficBytesRx,
            MetricName::TrafficPacketsRx,
            MetricName::TrafficBytesRxByInstance,
            MetricName::TrafficPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let traffic_control_rx_metrics = Arc::new(LogicalTrafficMetrics::new(
            stats_manager.clone(),
            network_name.clone(),
            MetricName::TrafficControlBytesRx,
            MetricName::TrafficControlPacketsRx,
            MetricName::TrafficControlBytesRxByInstance,
            MetricName::TrafficControlPacketsRxByInstance,
            InstanceLabelKind::From,
        ));
        let route_algo_inst_for_metrics = route_algo_inst.clone();
        let traffic_metrics = Arc::new(TrafficMetricRecorder::new(
            my_peer_id,
            traffic_tx_metrics,
            traffic_control_tx_metrics,
            traffic_rx_metrics,
            traffic_control_rx_metrics,
            move |peer_id| {
                let route_algo_inst = route_algo_inst_for_metrics.clone();
                async move {
                    match route_algo_inst.ospf_route() {
                        Some(route) => route
                            .get_peer_info(peer_id)
                            .await
                            .as_ref()
                            .and_then(route_peer_info_instance_id),
                        None => None,
                    }
                }
            },
        ));
        let peer_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let nic_packet_process_pipeline = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let exit_nodes = binding
            .exit_nodes
            .unwrap_or_else(|| Arc::new(RwLock::new(exit_nodes)));
        let relay_peer_map = super::relay_peer_map::new_relay_peer_map(
            peers.clone(),
            Some(foreign_network_client.clone()),
            context.clone(),
            my_peer_id,
            peer_session_store.clone(),
        );
        let recent_traffic = RecentTrafficTracker::new(my_peer_id);
        let peer_connection_admission = PeerConnectionAdmission::new(
            my_peer_id,
            context.clone(),
            peers.clone(),
            foreign_network_client.clone(),
            foreign_network_manager.clone(),
            peer_session_store.clone(),
            recent_traffic.clone(),
        );
        let route = route_algo_inst.route_arc();
        let packet_io = Arc::new(PeerPacketIo {
            peer_packet_process_pipeline,
            nic_channel: binding.nic_channel,
            my_peer_id,
            context: context.clone(),
            peers: peers.clone(),
            route: route.clone(),
            foreign_network_client: foreign_network_client.clone(),
            relay_peer_map: relay_peer_map.clone(),
            nic_packet_process_pipeline,
            exit_nodes,
            recent_traffic: recent_traffic.clone(),
            traffic_metrics: traffic_metrics.clone(),
            acl_filter: acl_filter.clone(),
            counters: self_tx_counters.clone(),
            encoding: encoding.clone(),
            host_routing: context.host_routing_policy(),
        });

        Self {
            my_peer_id,
            tasks: SyncMutex::new(JoinSet::new()),
            packet_recv: SyncMutex::new(Some(packet_recv)),
            data_workers,
            peers,
            peer_rpc_mgr,
            peer_rpc_tspt: rpc_tspt,
            route_algo_inst,
            foreign_network_client,
            foreign_network_manager,
            relay_peer_map,
            peer_connection_admission,
            packet_io,
            recent_traffic,
            peer_session_store,
            encoding,
            acl_filter,
            runtime_config: core_context.runtime_config_store(),
            runtime_config_update: Mutex::new(()),
            context: core_context,
            route,
            traffic_metrics,
            network_name,
            counters: self_tx_counters,
        }
    }

    /// 返回本地节点标识。
    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    pub(crate) fn credential_manager(&self) -> Arc<CredentialManager> {
        self.context.credential_manager()
    }

    pub(crate) fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> anyhow::Result<uuid::Uuid> {
        let credential_id = self
            .credential_manager()
            .register_ephemeral_credential(public_key, groups)
            .map_err(anyhow::Error::msg)?;
        self.notify_credential_changed();
        Ok(credential_id)
    }

    pub(crate) async fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let changed = self
            .credential_manager()
            .update_ephemeral_credential_groups(credential_id, groups)?;
        if changed {
            self.notify_credential_changed();
            self.route.refresh_acl_groups().await;
        }
        Some(changed)
    }

    pub(crate) fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        let revoked = self
            .credential_manager()
            .revoke_ephemeral_credential(credential_id);
        if revoked {
            self.notify_credential_changed();
        }
        revoked
    }

    pub(crate) async fn revoke_ephemeral_credential_and_refresh(
        &self,
        credential_id: uuid::Uuid,
    ) -> bool {
        let revoked = self.revoke_ephemeral_credential(credential_id);
        if revoked {
            self.route.refresh_acl_groups().await;
        }
        revoked
    }

    /// 获取实例共享的指标管理器。
    pub fn stats_manager(&self) -> Arc<StatsManager> {
        self.context.stats_manager()
    }

    /// 判断当前身份是否有权管理凭证。
    pub fn can_manage_credentials(&self) -> bool {
        self.context.network_identity().network_secret.is_some()
    }

    pub(crate) fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) {
        self.context
            .set_avoid_relay_data_preference(avoid_relay_data);
    }

    /// 通知相关任务凭证已变更。
    pub fn notify_credential_changed(&self) {
        self.context.issue_credential_changed();
    }

    /// 列出节点和直接连接的快照。
    pub async fn list_peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let foreign_peer_map = self.foreign_network_client.get_peer_map();
        let mut peers = self.peers.list_peers();
        peers.extend(foreign_peer_map.list_peers());

        let mut snapshots = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let conns = if let Some(conns) = self.peers.list_peer_conns(peer_id).await {
                conns
            } else {
                foreign_peer_map
                    .list_peer_conns(peer_id)
                    .await
                    .unwrap_or_default()
            };
            snapshots.push(PeerSnapshot {
                peer_id,
                default_conn_id: self.peers.get_peer_default_conn_id(peer_id).await,
                directly_connected_conns: self
                    .peers
                    .get_directly_connections_by_peer_id(peer_id)
                    .into_iter()
                    .collect(),
                conns,
            });
        }
        snapshots
    }

    pub(crate) fn instance_id(&self) -> uuid::Uuid {
        self.context.instance_id()
    }

    pub(crate) async fn node_snapshot(&self, listeners: Vec<Url>) -> NodeSnapshot {
        NodeSnapshot {
            peer_id: self.my_peer_id,
            ipv4_addr: self.context.ipv4(),
            ipv6_addr: self.context.ipv6(),
            proxy_networks: self.context.proxy_networks(),
            hostname: self.context.hostname(),
            stun_info: self.context.stun_info(),
            instance_id: self.context.instance_id(),
            listeners,
            version: self.context.easytier_version(),
            feature_flags: self.context.feature_flags(),
            ip_list: GetIpListResponse::default(),
            public_ipv6_addr: self.get_route().get_my_public_ipv6_addr().await,
            ipv6_public_addr_prefix: self.context.advertised_ipv6_public_addr_prefix().map(
                |prefix| {
                    cidr::Ipv6Inet::new(prefix.first_address(), prefix.network_length()).unwrap()
                },
            ),
        }
    }

    /// 列出当前路由条目。
    pub async fn list_route_snapshots(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }

    /// 列出通过组网可达的公网 IPv6 路由。
    pub async fn list_public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.get_route().list_public_ipv6_routes().await
    }

    /// 当前公网 IPv6 地址。
    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.get_route().get_my_public_ipv6_addr().await
    }

    /// 导出路由诊断信息。
    pub async fn dump_route(&self) -> String {
        self.get_route().dump().await
    }

    /// 查询本地公网 IPv6 信息。
    pub async fn local_public_ipv6_info(&self) -> ListPublicIpv6InfoResponse {
        self.get_route().get_local_public_ipv6_info().await
    }

    /// 读取外部网络路由详情。
    pub async fn foreign_network_route_infos(&self) -> RouteForeignNetworkInfos {
        self.get_route().list_foreign_network_info().await
    }

    /// 判断外部网络节点表是否有到指定节点的回程路由。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn foreign_network_has_gateway(
        &self,
        network_name: &str,
        peer_id: PeerId,
    ) -> Option<bool> {
        self.foreign_network_manager
            .has_gateway_for_peer(network_name, peer_id)
            .await
    }

    /// 读取外部网络及其节点信息。
    pub async fn list_foreign_network_infos(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, ForeignNetworkEntryInfo> {
        self.foreign_network_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    /// 生成外部网络路由汇总。
    pub async fn foreign_network_route_summary(&self) -> RouteForeignNetworkSummary {
        self.get_route().get_foreign_network_summary().await
    }

    /// 获取 ACL 处理统计。
    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.acl_filter.get_stats()
    }

    /// 读取外部网络转发限速器已计费的字节数；未配置时返回空值。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn foreign_forward_metered_bytes(&self, network_name: &str) -> Option<u64> {
        self.context
            .foreign_forward_limiter(network_name)
            .map(|limiter| limiter.metered_bytes())
    }

    /// 读取实例接收限速器已计费的字节数；未配置时返回空值。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn instance_recv_metered_bytes(&self) -> Option<u64> {
        self.context
            .recv_limiter("", false)
            .map(|limiter| limiter.metered_bytes())
    }

    /// 取得当前访问控制过滤器。
    pub fn acl_filter(&self) -> Arc<AclFilter> {
        self.acl_filter.clone()
    }

    pub(crate) async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Arc<CoreInstanceRuntimeConfig>> {
        self.update_runtime_config_with(config, || ())
            .await
            .map(|(published, ())| published)
    }

    pub(crate) async fn update_runtime_config_with<T>(
        &self,
        config: CoreInstanceRuntimeConfig,
        before_publish: impl FnOnce() -> T,
    ) -> anyhow::Result<(Arc<CoreInstanceRuntimeConfig>, T)> {
        let _update = self.runtime_config_update.lock().await;
        let current = self.runtime_config.snapshot();
        let refresh_acl_groups = current.peer.peer_group_memberships
            != config.peer.peer_group_memberships
            || current.peer.acl_group_declarations != config.peer.acl_group_declarations;
        let reload_acl = current.services.acl != config.services.acl;
        let next_acl = reload_acl.then(|| config.services.acl.clone());
        let next_built_acl = next_acl.as_ref().map(AclRuleConfig::build).transpose()?;

        // 所有可能失败的校验通过后再提交宿主资源。从提交到发布配置之间不得引入取消点。
        let committed = before_publish();
        self.set_avoid_relay_data_preference(config.peer.avoid_relay_data_preference);
        let published = self
            .runtime_config
            .replace_with_current(config, |current, next| {
                retain_runtime_owned_peer_state(current, next, self.my_peer_id);
            });
        if let Some(acl) = next_built_acl.as_ref() {
            self.reload_acl(acl.as_ref());
        }
        if refresh_acl_groups {
            self.route.refresh_acl_groups().await;
        }
        Ok((published, committed))
    }

    /// 持续从网络策略源同步 ACL 规则和组分配。管理器持有该订阅，并随其他运行任务一同停止。
    pub(crate) async fn follow_network_policy(
        self: &Arc<Self>,
        source: CoreRuntimeConfigStore,
        configured_groups: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut peer_changes = source.subscribe_peer_runtime_changes();
        let mut service_changes = source.subscribe_service_runtime_changes();
        let configured_groups: Arc<[String]> = configured_groups.into();
        self.apply_network_policy(&source, &configured_groups)
            .await?;

        let peer_manager = Arc::downgrade(self);
        self.tasks.lock().spawn(async move {
            loop {
                let changed = tokio::select! {
                    changed = peer_changes.changed() => changed,
                    changed = service_changes.changed() => changed,
                };
                if changed.is_err() {
                    return;
                }
                let _ = peer_changes.borrow_and_update();
                let _ = service_changes.borrow_and_update();
                let Some(peer_manager) = peer_manager.upgrade() else {
                    return;
                };
                if let Err(error) = peer_manager
                    .apply_network_policy(&source, &configured_groups)
                    .await
                {
                    tracing::warn!(
                        ?error,
                        peer_id = peer_manager.my_peer_id,
                        "failed to apply peer manager network policy"
                    );
                }
            }
        });
        Ok(())
    }

    async fn apply_network_policy(
        &self,
        source: &CoreRuntimeConfigStore,
        configured_groups: &[String],
    ) -> anyhow::Result<()> {
        let source = source.snapshot();
        let credential_peer = self.context.feature_flags().is_credential_peer;
        let acl = if credential_peer {
            source.services.acl.for_credential_peer()
        } else {
            source.services.acl.clone()
        };
        let (declarations, memberships, missing_group) = if credential_peer {
            (Vec::new(), Vec::new(), None)
        } else {
            let declarations = source.peer.acl_group_declarations.clone();
            let memberships = matching_group_memberships(&declarations, configured_groups);
            let missing_group = first_missing_group(&memberships, configured_groups);
            (declarations, memberships, missing_group)
        };
        let current = self.runtime_config.snapshot();
        if current.services.acl == acl
            && current.peer.acl_group_declarations == declarations
            && current.peer.peer_group_memberships == memberships
        {
            return Ok(());
        }

        let mut next = current.as_ref().clone();
        next.services.acl = acl;
        let peer = Arc::make_mut(&mut next.peer);
        peer.acl_group_declarations = declarations;
        peer.peer_group_memberships = memberships;
        self.update_runtime_config(next).await?;
        if let Some(group) = missing_group {
            tracing::warn!(
                peer_id = self.my_peer_id,
                group,
                "configured peer ACL group is no longer declared"
            );
        }
        Ok(())
    }

    /// 返回管理器所属网络的名称。
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    pub(crate) fn dns_route_identity(&self) -> (String, Option<crate::proto::common::Ipv4Inet>) {
        (self.context.hostname(), self.context.ipv4().map(Into::into))
    }

    pub(crate) fn is_client_url_alive(&self, url: &Url) -> bool {
        self.peers.is_client_url_alive(url) || self.foreign_network_client.is_client_url_alive(url)
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) fn runtime_config_store(&self) -> CoreRuntimeConfigStore {
        self.runtime_config.clone()
    }

    /// 读取当前点对点连接策略。
    pub fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        let flags = self.context.flags();
        P2pPolicyFlags {
            disable_udp_hole_punching: flags.disable_udp_hole_punching,
            disable_sym_hole_punching: flags.disable_sym_hole_punching,
            disable_upnp: flags.disable_upnp,
            lazy_p2p: flags.lazy_p2p,
            disable_p2p: flags.disable_p2p,
            need_p2p: flags.need_p2p,
        }
    }

    /// 判断是否禁用了 TCP 打洞。
    pub fn tcp_hole_punching_disabled(&self) -> bool {
        self.context.flags().disable_tcp_hole_punching
    }

    /// 取得直接连接的节点表。
    pub fn get_peer_map(&self) -> Arc<PeerMap> {
        self.peers.clone()
    }

    /// 取得中继会话的节点表。
    #[cfg(any(test, feature = "test-utils"))]
    pub fn get_relay_peer_map(&self) -> Arc<RelayPeerMap> {
        self.relay_peer_map.clone()
    }

    /// 取得节点间 RPC 管理器。
    pub fn get_peer_rpc_mgr(&self) -> Arc<super::peer_rpc::PeerRpcManager> {
        self.peer_rpc_mgr.clone()
    }

    /// 取得节点会话存储。
    #[cfg(any(test, feature = "test-utils"))]
    pub fn get_peer_session_store(&self) -> Arc<PeerSessionStore> {
        self.peer_session_store.clone()
    }

    pub(crate) fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.context.is_ip_local_virtual_ip(ip)
    }

    /// 取得外部网络的出站客户端。
    pub fn get_foreign_network_client(&self) -> Arc<ForeignNetworkClient> {
        self.foreign_network_client.clone()
    }

    /// 取得当前路由接口。
    pub fn get_route(&self) -> ArcRoute {
        self.route.clone()
    }

    pub(crate) async fn withdraw_routes_before_stop(&self) -> bool {
        let Some(route) = self.route_algo_inst.ospf_route() else {
            return true;
        };
        route.withdraw_self_conn_info().await
    }

    /// 判断指定时刻是否仍有近期流量需求。
    pub fn has_recent_traffic(&self, peer_id: PeerId, now: Instant) -> bool {
        self.recent_traffic.has(peer_id, now, |peer_id| {
            self.has_directly_connected_conn(peer_id)
        })
    }

    /// 取得唤醒按需直连任务的信号。
    pub fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.recent_traffic.p2p_demand_notify()
    }

    /// 判断节点是否存在直接连接。
    pub fn has_directly_connected_conn(&self, peer_id: PeerId) -> bool {
        if let Some(peer) = self.peers.get_peer_by_id(peer_id) {
            peer.has_directly_connected_conn()
        } else {
            self.foreign_network_client.get_peer_map().has_peer(peer_id)
        }
    }

    /// 将已拨通的隧道作为客户端接入。
    pub async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Manual, None)
            .await
    }

    pub(crate) async fn add_client_tunnel_with_peer_id_hint(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_client_tunnel_with_peer_id_hint(tunnel, origin, peer_id_hint)
            .await
    }

    pub(crate) async fn add_attached_ring_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, PeerConnectionOrigin::Attached, None)
            .await
    }

    /// 将已接受的隧道作为服务端接入。
    pub async fn add_tunnel_as_server(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Listener)
            .await
            .map(|_| ())
    }

    pub(crate) async fn add_tunnel_as_server_with_origin(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.peer_connection_admission
            .add_tunnel_as_server_with_origin(tunnel, origin)
            .await
    }

    pub(crate) async fn add_attached_ring_tunnel_as_server(
        &self,
        tunnel: Box<dyn Tunnel>,
    ) -> Result<(PeerId, PeerConnId), Error> {
        self.add_tunnel_as_server_with_origin(tunnel, PeerConnectionOrigin::Attached)
            .await
    }

    #[cfg(test)]
    /// 注册处理对端来包的过滤器，新注册的过滤器优先执行。
    pub async fn add_packet_process_pipeline(&self, pipeline: BoxPeerPacketFilter) {
        pipeline::append(
            &self.packet_io.peer_packet_process_pipeline,
            PipelineEntry::permanent(Arc::from(pipeline)),
        );
    }

    #[cfg(test)]
    /// 注册处理网卡出站包的过滤器，新注册的过滤器优先执行。
    pub async fn add_nic_packet_process_pipeline(&self, pipeline: BoxNicPacketFilter) {
        pipeline::append(
            &self.packet_io.nic_packet_process_pipeline,
            PipelineEntry::permanent(Arc::from(pipeline)),
        );
    }

    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> super::PacketRecvChan {
        self.peers.local_packet_sender()
    }

    /// 打开并注册路由服务。
    pub async fn add_route<T>(&self, route: Arc<T>)
    where
        T: Route + PeerPacketFilter + Send + Sync + 'static,
    {
        add_route(
            &self.packet_io.peer_packet_process_pipeline,
            self.peers.clone(),
            self.foreign_network_client.clone(),
            self.foreign_network_manager.clone(),
            self.my_peer_id,
            route,
        )
        .await;
    }

    /// 向代理指定的节点发送数据包。
    #[cfg(test)]
    pub async fn send_msg_for_proxy(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        self.packet_io.send_msg_for_proxy(msg, dst_peer_id).await
    }

    /// 查询目标 IP 对应的目的节点，并返回是否经出口节点转发。
    #[cfg(test)]
    pub async fn get_msg_dst_peer(&self, addr: &IpAddr) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer(addr).await
    }

    /// 查询目标 IPv4 对应的目的节点，并返回是否经出口节点转发。
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn get_msg_dst_peer_ipv4(&self, ipv4_addr: &Ipv4Addr) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer_ipv4(ipv4_addr).await
    }

    #[cfg(test)]
    /// 查询目标 IPv6 对应的目的节点，并返回是否经出口节点转发。
    pub async fn get_msg_dst_peer_ipv6(
        &self,
        ipv6_addr: &std::net::Ipv6Addr,
    ) -> (Vec<PeerId>, bool) {
        self.packet_io.get_msg_dst_peer_ipv6(ipv6_addr).await
    }

    /// 根据 IP 地址选路并发送包。
    pub async fn send_msg_by_ip(
        &self,
        msg: ZCPacket,
        ip_addr: IpAddr,
        not_send_to_self: bool,
    ) -> Result<(), Error> {
        self.packet_io
            .send_msg_by_ip(msg, ip_addr, not_send_to_self)
            .await
    }

    /// 替换出口节点地址列表。
    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        *self.packet_io.exit_nodes.write().await = exit_nodes;
    }

    pub(crate) fn attached_packet_binding(
        &self,
        nic_channel: HostPacketSender,
    ) -> PeerPacketBinding {
        PeerPacketBinding {
            nic_channel,
            exit_nodes: Some(self.packet_io.exit_nodes.clone()),
        }
    }

    pub(crate) fn packet_io(&self) -> Arc<PeerPacketIo> {
        self.packet_io.clone()
    }

    fn reload_acl(&self, acl: Option<&crate::proto::acl::Acl>) {
        self.acl_filter.reload_rules(acl);
    }

    /// 等待节点管理任务退出。
    pub async fn wait(&self) {
        while !self.tasks.lock().is_empty() {
            crate::foundation::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub(crate) async fn stop(&self) {
        self.data_workers.close();
        let mut tasks = {
            let mut task_slot = self.tasks.lock();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.data_workers.wait_for_workers().await;
        self.foreign_network_manager.stop().await;
        self.route.close().await;
        self.peer_rpc_mgr.stop().await;
        self.context.stop().await;
        self.context.stats_manager().stop_cleanup_task().await;
        self.acl_filter.stop_cleanup_task().await;
    }

    pub(crate) async fn clear_resources(&self) {
        self.stop().await;
        self.foreign_network_client.stop();
        self.peers.clear_resources().await;
        self.foreign_network_client
            .get_peer_map()
            .clear_resources()
            .await;
        self.packet_io
            .peer_packet_process_pipeline
            .store(Arc::new(Vec::new()));
        self.packet_io
            .nic_packet_process_pipeline
            .store(Arc::new(Vec::new()));

        self.peer_rpc_mgr.rpc_server().registry().unregister_all();
    }

    /// 关闭指定节点的一条连接。
    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        close_peer_conn(
            self.peers.as_ref(),
            &self.foreign_network_client,
            &self.foreign_network_manager,
            peer_id,
            conn_id,
        )
        .await
    }

    pub(crate) async fn run(&self) -> Result<(), Error> {
        self.context.stats_manager().start_cleanup_task();

        if let Some(route) = self.route_algo_inst.ospf_route() {
            self.add_route(route).await;
        }

        init_packet_process_pipeline(
            &self.packet_io.peer_packet_process_pipeline,
            self.packet_io.nic_channel.clone(),
            self.peer_rpc_tspt.packet_sender(),
        )
        .await;
        self.peer_rpc_mgr.run();

        self.start_peer_recv();
        PeerMaintenanceTasks {
            peer_map: self.peers.clone(),
            relay_peer_map: self.relay_peer_map.clone(),
            recent_traffic: self.recent_traffic.clone(),
            foreign_network_client: self.foreign_network_client.clone(),
            peer_session_store: self.peer_session_store.clone(),
            context: self.context.clone(),
            traffic_metrics: self.traffic_metrics.clone(),
        }
        .spawn_into(&self.tasks);

        self.foreign_network_client.run().await;

        Ok(())
    }
}

#[async_trait::async_trait]
impl PeerCenterPeerManagerTrait for PeerManagerCore {
    async fn list_peers(&self) -> PeerInfoForGlobalMap {
        direct_peer_info(&[
            self.get_peer_map(),
            self.get_foreign_network_client().get_peer_map(),
        ])
        .await
    }

    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id()
    }

    fn network_name(&self) -> String {
        self.network_name().to_owned()
    }

    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager> {
        Arc::downgrade(&self.get_peer_rpc_mgr())
    }

    async fn list_routes(&self) -> Vec<CoreRoute> {
        self.get_route().list_routes().await
    }
}

struct PeerManagerRouteInterface {
    my_peer_id: PeerId,
    peers: Weak<PeerMap>,
    foreign_network_client: Weak<ForeignNetworkClient>,
    foreign_network_manager: Weak<ForeignNetworkManager>,
}

#[async_trait::async_trait]
impl RouteInterface for PeerManagerRouteInterface {
    async fn list_peers(&self) -> Vec<PeerId> {
        let Some(foreign_client) = self.foreign_network_client.upgrade() else {
            return vec![];
        };

        let Some(peer_map) = self.peers.upgrade() else {
            return vec![];
        };

        let mut peers = foreign_client.list_public_peers().await;
        peers.extend(peer_map.list_peers_with_conn().await);
        peers
    }

    async fn close_peer(&self, peer_id: PeerId) {
        if let Some(peer_map) = self.peers.upgrade() {
            let _ = peer_map.close_peer(peer_id).await;
        }

        if let Some(foreign_client) = self.foreign_network_client.upgrade() {
            let _ = foreign_client.get_peer_map().close_peer(peer_id).await;
        }
    }

    async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        let peer_map = self.peers.upgrade()?;
        peer_map.get_peer_public_key(peer_id)
    }

    async fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        let peer_map = self.peers.upgrade()?;
        peer_map.get_peer_identity_type(peer_id)
    }

    async fn list_foreign_networks(&self) -> ForeignNetworkRouteInfoMap {
        let ret = ForeignNetworkRouteInfoMap::new();
        let Some(foreign_network_manager) = self.foreign_network_manager.upgrade() else {
            return ret;
        };

        let networks = foreign_network_manager
            .list_foreign_network_route_infos()
            .await;
        for info in networks {
            if info.peer_ids.is_empty() {
                continue;
            }

            let last_update = foreign_network_manager
                .get_foreign_network_last_update(&info.network_name)
                .unwrap_or(SystemTime::now());
            ret.insert(
                ForeignNetworkRouteInfoKey {
                    peer_id: self.my_peer_id,
                    network_name: info.network_name,
                },
                ForeignNetworkRouteInfoEntry {
                    foreign_peer_ids: info.peer_ids,
                    last_update: Some(last_update.into()),
                    version: 0,
                    network_secret_digest: info.network_secret_digest,
                    my_peer_id_for_this_network: info.my_peer_id_for_this_network,
                },
            );
        }
        ret
    }
}

#[cfg(test)]
mod tests;
