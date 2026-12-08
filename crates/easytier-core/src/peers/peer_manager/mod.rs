//! 协调节点连接和路由，并将入站、出站数据包交给各自的处理路径。

mod admission;
mod recent_traffic;
use admission::PeerConnectionAdmission;
use recent_traffic::{RecentTrafficTracker, should_mark_recent_traffic_for_fanout};
mod inbound;
mod maintenance;
mod outbound;
use super::pipeline;
pub(crate) use outbound::PeerPacketIo;
mod policy;
mod rpc_transport;
mod snapshots;
use rpc_transport::RpcTransport;

use outbound::PeerPacketEncoding;
#[cfg(test)]
pub(crate) use outbound::send_msg_internal;
use pipeline::{PeerPacketPipeline, PipelineEntry};

#[cfg(test)]
use super::{BoxNicPacketFilter, BoxPeerPacketFilter};
use std::{
    net::IpAddr,
    sync::{Arc, Weak},
};

use crate::config::peers::{PeerNetworkConfig, RoutingAlgorithm};
use arc_swap::ArcSwap;
use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Mutex, mpsc::UnboundedSender};
use tokio::task::JoinSet;

use crate::{
    config::{PeerId, runtime::CoreRuntimeConfigStore, toml::ManagedCredentialConfig},
    host::packet::{HostPacket, HostPacketSender},
    packet::{CompressorAlgo, PacketType, ZCPacket},
    proto::core_peer::peer::Route as CoreRoute,
    tunnel::encrypt::{
        Encryptor, NullCipher, create_encryptor_with_factory, derive_key_128, derive_key_256,
        validate_algorithm_with_factory, validate_session_algorithm,
    },
};

use super::{
    PacketRecvChanReceiver, PeerPacketFilter, PeerPacketFilterResult,
    acl::AclFilter,
    conn::{
        peer_map::{PeerMap, direct_peer_info},
        peer_session::PeerSessionStore,
    },
    context::{CorePeerContext, CorePeerContextAdapters, PeerPublicIpv6State},
    foreign_network::{
        ForeignNetworkManager, ForeignNetworkRpcRegistrar, client::ForeignNetworkClient,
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
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName};
use crate::proto::peer_rpc::{
    ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, PeerIdentityType,
    PeerInfoForGlobalMap,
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
        context: Arc<CorePeerContext>,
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

impl NicPacketProcessor {
    fn process_sync(&self, packet: ZCPacket) -> PeerPacketFilterResult {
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

#[async_trait::async_trait]
impl PeerPacketFilter for NicPacketProcessor {
    fn sync_mode(&self) -> super::FilterSyncMode {
        super::FilterSyncMode::SyncOnly
    }

    fn process_peer_packet_sync(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        self.process_sync(packet)
    }

    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        self.process_sync(packet)
    }
}

struct PeerRpcPacketProcessor {
    peer_rpc_tspt_sender: UnboundedSender<ZCPacket>,
}

impl PeerRpcPacketProcessor {
    fn process_sync(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        let Some(hdr) = packet.peer_manager_header() else {
            return PeerPacketFilterResult::Pass(packet);
        };
        if hdr.packet_type == PacketType::TaRpc as u8
            || hdr.packet_type == PacketType::RpcReq as u8
            || hdr.packet_type == PacketType::RpcResp as u8
        {
            if self.peer_rpc_tspt_sender.send(packet).is_err() {
                tracing::debug!("peer rpc transport receiver closed, dropping rpc packet");
            }
            PeerPacketFilterResult::Consumed
        } else {
            PeerPacketFilterResult::Pass(packet)
        }
    }
}

#[async_trait::async_trait]
impl PeerPacketFilter for PeerRpcPacketProcessor {
    fn sync_mode(&self) -> super::FilterSyncMode {
        super::FilterSyncMode::SyncOnly
    }

    fn process_peer_packet_sync(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        self.process_sync(packet)
    }

    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        self.process_sync(packet)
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
    exit_nodes: Option<Arc<ArcSwap<Vec<IpAddr>>>>,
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
        let aead_factory = adapters.aead_factory.as_deref();
        if is_secure_mode_enabled {
            // 会话派生的流量密钥使用进程默认 AEAD 工厂。
            validate_session_algorithm(&flags.encryption_algorithm)?;
        }
        let encryptor: Arc<dyn Encryptor> = if flags.enable_encryption {
            validate_algorithm_with_factory(&flags.encryption_algorithm, aead_factory)?;
            create_encryptor_with_factory(
                &flags.encryption_algorithm,
                derive_key_128(secret),
                derive_key_256(secret),
                aead_factory,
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
            .trust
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
        context: Arc<CorePeerContext>,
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
        let stats_manager = context.traffic.stats_manager();
        let acl_filter = Arc::new(AclFilter::new());
        let (packet_send, packet_recv) = super::packet_recv_chan_with_capacity(256);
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
            context.clone(),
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

        let network_name = context.settings.network_name();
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
            .unwrap_or_else(|| Arc::new(ArcSwap::from_pointee(exit_nodes)));
        let relay_peer_map = super::foreign_network::relay_transport::new_relay_peer_map(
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
            settings: context.settings.clone(),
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
            host_routing: context.settings.host_routing_policy(),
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
            runtime_config: context.settings.runtime_config_store(),
            runtime_config_update: Mutex::new(()),
            context,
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

    /// 取得当前访问控制过滤器。
    #[cfg(any(feature = "proxy-packet", test))]
    pub fn acl_filter(&self) -> Arc<AclFilter> {
        self.acl_filter.clone()
    }

    /// 返回管理器所属网络的名称。
    pub fn network_name(&self) -> &str {
        &self.network_name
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

    /// 取得外部网络的出站客户端。
    pub fn get_foreign_network_client(&self) -> Arc<ForeignNetworkClient> {
        self.foreign_network_client.clone()
    }

    /// 取得当前路由接口。
    pub fn get_route(&self) -> ArcRoute {
        self.route.clone()
    }

    /// 打开并注册路由服务。
    pub async fn add_route(&self, route: ArcRoute) {
        route
            .open(Box::new(PeerManagerRouteInterface {
                my_peer_id: self.my_peer_id,
                peers: Arc::downgrade(&self.peers),
                foreign_network_client: Arc::downgrade(&self.foreign_network_client),
                foreign_network_manager: Arc::downgrade(&self.foreign_network_manager),
            }))
            .await
            .unwrap();
        self.peers.add_route(route).await;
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

    async fn min_non_public_peer_id(&self) -> Option<PeerId> {
        self.get_route().min_non_public_peer_id()
    }

    fn local_direct_cost(&self, dst: PeerId) -> Option<i32> {
        let local = self.peers.local_direct_cost(dst);
        let foreign = self
            .foreign_network_client
            .get_peer_map()
            .local_direct_cost(dst);
        match (local, foreign) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn is_local_direct_degraded(&self, dst: PeerId) -> bool {
        let local_live = self.peers.has_live_peer(dst);
        let foreign_live = self
            .foreign_network_client
            .get_peer_map()
            .has_live_peer(dst);
        if !local_live && !foreign_live {
            return false;
        }
        (!local_live || self.peers.is_local_direct_degraded(dst))
            && (!foreign_live
                || self
                    .foreign_network_client
                    .get_peer_map()
                    .is_local_direct_degraded(dst))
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
        if let Some(identity) = self
            .peers
            .upgrade()
            .and_then(|peer_map| peer_map.get_peer_identity_type(peer_id))
        {
            return Some(identity);
        }
        self.foreign_network_client
            .upgrade()
            .and_then(|client| client.get_peer_map().get_peer_identity_type(peer_id))
    }

    async fn route_sync_identity(
        &self,
        peer_id: PeerId,
    ) -> Option<(PeerIdentityType, Option<Vec<u8>>)> {
        self.peers
            .upgrade()?
            .get_peer_by_id(peer_id)
            .and_then(|peer| peer.live_route_sync_identity())
            .or_else(|| {
                self.foreign_network_client
                    .upgrade()?
                    .get_peer_map()
                    .get_peer_by_id(peer_id)?
                    .live_route_sync_identity()
            })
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
                .unwrap_or_else(crate::foundation::time::wall_now);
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
