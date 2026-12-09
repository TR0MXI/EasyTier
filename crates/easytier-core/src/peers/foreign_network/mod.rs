//! 管理外部网络的注册记录，以及连接这些网络的客户端。

pub(crate) mod client;
mod entry;
mod packet_router;
use crate::peers::context::PeerStunInfoSource;
use packet_router::ForeignNetworkPacketRouter;
pub(super) mod relay_transport;

use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::HashSet,
    future,
    sync::{Arc, Weak},
    time::SystemTime,
};

use dashmap::DashMap;
use easytier_proto::common::Flags;
use guarden::defer;
use tokio::sync::{
    Mutex, RwLock, RwLockReadGuard,
    mpsc::{self, UnboundedReceiver, UnboundedSender},
};
use tokio::task::JoinSet;

use crate::{
    config::peers::{PeerRuntimeConfig, PeerRuntimeSnapshot},
    config::runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
    config::{CoreConfig, NodeConfig, PeerId},
    foundation::{
        stats::{CounterHandle, LabelSet, LabelType, MetricName},
        task::reap_joinset_background,
        token_bucket::ArcByteLimiter,
    },
    packet::{PacketType, ZCPacket},
    peers::peer_center::instance::{PeerCenterInstance, PeerCenterPeerManagerTrait},
    peers::{
        PacketRecvChan, PacketRecvChanReceiver, PeerPacketIngress, recv_packet_envelope_from_chan,
    },
    proto::core_peer::peer::{PeerConnInfo, Route as CoreRoute},
    socket::SocketContext,
};

use super::{
    conn::{
        peer_conn::PeerConn,
        peer_map::{PeerMap, direct_peer_info},
        peer_session::PeerSessionStore,
    },
    context::{
        CorePeerContext, CorePeerContextAdapters, NetworkIdentity, PeerContextEvent, PeerSettings,
        TrustedKeySource,
    },
    error::Error,
    peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
    public_ipv6::{DisabledPublicIpv6Runtime, PublicIpv6Runtime},
    relay_peer_map::RelayPeerMap,
    route::{NextHopPolicy, PeerRoute, Route, RouteInterface},
    traffic_metrics::{ForwardTrafficCounters, TrafficMetricRecorder, data_packet_payload_len},
    util::shrink_dashmap,
};
use crate::config::peers::check_network_in_relay_whitelist;
use crate::proto::peer_rpc::{PeerIdentityType, PeerInfoForGlobalMap};
use crate::{config::PeerConnId, packet::traffic::is_relay_data_packet_type};

/// 公共服务器生成的主机名前缀。
pub const PUBLIC_SERVER_HOSTNAME_PREFIX: &str = "PublicServer_";

fn desired_foreign_avoid_relay_data(parent_context: &PeerSettings, relay_data: bool) -> bool {
    !relay_data || parent_context.feature_flags().avoid_relay_data
}

fn sync_foreign_avoid_relay_data(
    parent_context: &PeerSettings,
    foreign_context: &PeerSettings,
    relay_data: bool,
) -> bool {
    let desired = desired_foreign_avoid_relay_data(parent_context, relay_data);
    if foreign_context.feature_flags().avoid_relay_data == desired {
        return false;
    }
    foreign_context.set_avoid_relay_data_preference(desired)
}

fn build_foreign_peer_context(
    network: &NetworkIdentity,
    parent_context: &CorePeerContext,
    relay_data: bool,
    mut flags: Flags,
) -> Arc<CorePeerContext> {
    let settings = &parent_context.settings;
    let parent_flags = settings.flags();
    flags.disable_relay_kcp = !parent_flags.enable_relay_foreign_network_kcp;
    flags.disable_relay_quic = !parent_flags.enable_relay_foreign_network_quic;
    flags.socket_mark = parent_flags.socket_mark;

    let mut feature_flags = settings.feature_flags();
    feature_flags.is_public_server = true;
    feature_flags.avoid_relay_data = desired_foreign_avoid_relay_data(settings, relay_data);

    let instance_id = uuid::Uuid::new_v4();
    let runtime = PeerRuntimeConfig {
        core: CoreConfig {
            node: NodeConfig {
                instance_id: Some(*instance_id.as_bytes()),
                hostname: Some(format!(
                    "{PUBLIC_SERVER_HOSTNAME_PREFIX}{}",
                    settings.hostname()
                )),
                network_name: network.network_name.clone(),
                ..Default::default()
            },
            ..Default::default()
        },
        network_identity: network.clone(),
        stun_info: settings.stun_info(),
        feature_flags,
        secure_mode: settings.secure_mode(),
        host_routing: settings.host_routing_policy(),
    };
    let mut snapshot = PeerRuntimeSnapshot::new(runtime, flags);
    snapshot.easytier_version = settings.easytier_version();
    snapshot.ospf_update_my_foreign_network_interval_sec =
        settings.ospf_update_my_foreign_network_interval_sec();
    snapshot.max_direct_conns_per_peer_in_foreign_network =
        settings.max_direct_conns_per_peer_in_foreign_network();
    snapshot.hmac_secret_digest = settings.hmac_secret_digest();

    Arc::new(CorePeerContext::new_foreign(
        CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(snapshot)),
        CorePeerContextAdapters {
            stun_info_source: Some(settings.clone()),
            events: Arc::new(()),
            credential_storage: None,
            aead_factory: None,
        },
        parent_context,
    ))
}

/// 将外部网络的节点表和 RPC 管理器接入节点中心，为每个外部网络建立独立实例。
pub struct PeerMapWithPeerRpcManager {
    /// 取得外部网络的节点表。
    pub peer_map: Arc<PeerMap>,
    /// 取得外部网络使用的 RPC 管理器。
    pub rpc_mgr: Arc<PeerRpcManager>,
    /// 外部网络的名称。
    pub network_name: String,
}

#[async_trait::async_trait]
impl PeerCenterPeerManagerTrait for PeerMapWithPeerRpcManager {
    async fn list_peers(&self) -> PeerInfoForGlobalMap {
        // TODO：公共服务器之间可能没有直连，跨网络节点标识也难以转换，目前无法计算此类节点对的延迟。维持现状可减少公共服务器之间的流量。
        direct_peer_info(std::slice::from_ref(&self.peer_map)).await
    }

    fn my_peer_id(&self) -> PeerId {
        self.peer_map.my_peer_id()
    }

    fn network_name(&self) -> String {
        self.network_name.clone()
    }

    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager> {
        Arc::downgrade(&self.rpc_mgr)
    }

    async fn list_routes(&self) -> Vec<CoreRoute> {
        self.peer_map.list_route_infos().await
    }

    fn local_direct_cost(&self, dst: PeerId) -> Option<i32> {
        self.peer_map.local_direct_cost(dst)
    }

    fn is_local_direct_degraded(&self, dst: PeerId) -> bool {
        self.peer_map.is_local_direct_degraded(dst)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ForeignNetworkRouteInfo {
    pub network_name: String,
    pub peer_ids: Vec<PeerId>,
    pub network_secret_digest: Vec<u8>,
    pub my_peer_id_for_this_network: PeerId,
}

/// 外部网络中受信任公钥的快照。
#[derive(Clone, Debug)]
pub struct ForeignNetworkTrustedKeyInfo {
    /// 受信任的公钥字节。
    pub pubkey: Vec<u8>,
    /// 信任信息来源。
    pub source: TrustedKeySource,
    /// 信任记录的到期时间戳。
    pub expiry_unix: Option<i64>,
}

/// 外部网络节点的连接快照。
#[derive(Clone, Debug, Default)]
pub struct ForeignNetworkPeerInfo {
    /// 该节点的标识。
    pub peer_id: PeerId,
    /// 通向该节点的连接。
    pub conns: Vec<PeerConnInfo>,
}

/// 单个外部网络的运行快照。
#[derive(Clone, Debug, Default)]
pub struct ForeignNetworkEntryInfo {
    /// 该网络共享密钥的摘要。
    pub network_secret_digest: Vec<u8>,
    /// 本节点在该外部网络中的标识。
    pub my_peer_id_for_this_network: PeerId,
    /// 该网络中已知的节点。
    pub peers: Vec<ForeignNetworkPeerInfo>,
    /// 该网络当前信任的公钥。
    pub trusted_keys: Vec<ForeignNetworkTrustedKeyInfo>,
}

#[auto_impl::auto_impl(&, Arc)]
pub(crate) trait ForeignNetworkRpcRegistrar: Send + Sync + 'static {
    fn register_peer_rpc_services(
        &self,
        _peer_rpc: &Arc<PeerRpcManager>,
        _network_name: &str,
        _socket_context: SocketContext,
    ) {
    }
}

impl ForeignNetworkRpcRegistrar for () {}

async fn abort_and_join_persistent_tasks(tasks: &parking_lot::Mutex<JoinSet<()>>) {
    tasks.lock().abort_all();
    future::poll_fn(|cx| {
        let mut tasks = tasks.lock();
        loop {
            match tasks.poll_join_next(cx) {
                std::task::Poll::Ready(Some(_)) => continue,
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(()),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    })
    .await;
}

struct ForeignNetworkEntry {
    my_peer_id: PeerId,

    parent_settings: Arc<PeerSettings>,
    peer_context: Arc<CorePeerContext>,
    network: NetworkIdentity,
    peer_map: Arc<PeerMap>,
    relay_peer_map: Arc<RelayPeerMap>,
    relay_data: bool,
    pm_packet_sender: Mutex<Option<PacketRecvChan>>,

    peer_rpc: Arc<PeerRpcManager>,
    rpc_sender: UnboundedSender<ZCPacket>,

    packet_recv: Mutex<Option<PacketRecvChanReceiver>>,

    bps_limiter: Option<ArcByteLimiter>,

    peer_center: Arc<PeerCenterInstance>,

    traffic_metrics: Arc<TrafficMetricRecorder>,
    event_handler_started: AtomicBool,
    indexed_peers: parking_lot::Mutex<HashSet<PeerId>>,

    tasks: Mutex<JoinSet<()>>,

    lock: Mutex<()>,
}

struct ForeignNetworkManagerData {
    network_peer_maps: DashMap<String, Arc<ForeignNetworkEntry>>,
    peer_network_map: DashMap<PeerId, HashSet<String>>,
    network_peer_last_update: DashMap<String, SystemTime>,
    global_peer_map: Weak<PeerMap>,
    lock: parking_lot::Mutex<()>,
}

impl ForeignNetworkManagerData {
    fn remove_entry_from_peer_index_locked(
        &self,
        network_name: &String,
        entry: &ForeignNetworkEntry,
    ) {
        let indexed_peers = entry
            .indexed_peers
            .lock()
            .iter()
            .copied()
            .collect::<Vec<_>>();
        for peer_id in indexed_peers {
            self.peer_network_map
                .remove_if_mut(&peer_id, |_, networks| {
                    networks.remove(network_name);
                    networks.is_empty()
                });
        }
        entry.indexed_peers.lock().clear();
    }

    fn get_peer_network(&self, peer_id: PeerId) -> Option<HashSet<String>> {
        self.peer_network_map.get(&peer_id).map(|v| v.clone())
    }

    fn get_network_entry(&self, network_name: &str) -> Option<Arc<ForeignNetworkEntry>> {
        self.network_peer_maps.get(network_name).map(|v| v.clone())
    }

    fn is_current_entry(
        &self,
        network_name: &String,
        expected_entry: &Arc<ForeignNetworkEntry>,
    ) -> bool {
        let _l = self.lock.lock();
        self.network_peer_maps
            .get(network_name)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), expected_entry))
    }

    fn remove_peer(
        &self,
        peer_id: PeerId,
        network_name: &String,
        expected_entry: &Weak<ForeignNetworkEntry>,
    ) {
        let _l = self.lock.lock();
        let Some(expected_entry) = expected_entry.upgrade() else {
            return;
        };
        let is_current = self
            .network_peer_maps
            .get(network_name)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), &expected_entry));
        if !is_current || expected_entry.peer_map.has_peer(peer_id) {
            return;
        }

        let network_removed = self
            .network_peer_maps
            .remove_if(network_name, |_, entry| {
                Arc::ptr_eq(entry, &expected_entry) && entry.peer_map.is_empty()
            })
            .is_some();
        if network_removed {
            self.remove_entry_from_peer_index_locked(network_name, &expected_entry);
            self.network_peer_last_update.remove(network_name);
        } else {
            self.peer_network_map
                .remove_if_mut(&peer_id, |_, networks| {
                    networks.remove(network_name);
                    networks.is_empty()
                });
            expected_entry.indexed_peers.lock().remove(&peer_id);
        }
        shrink_dashmap(&self.peer_network_map, None);
        shrink_dashmap(&self.network_peer_maps, None);
        shrink_dashmap(&self.network_peer_last_update, None);
    }

    async fn clear_no_conn_peer(&self, network_name: &String) {
        let Some(peer_map) = self
            .network_peer_maps
            .get(network_name)
            .map(|v| v.peer_map.clone())
        else {
            return;
        };
        peer_map.clean_peer_without_conn().await;
    }

    fn record_peer_if_current(
        &self,
        network_name: &String,
        expected_entry: &Arc<ForeignNetworkEntry>,
        peer_id: PeerId,
    ) -> bool {
        let _l = self.lock.lock();
        let is_current = self
            .network_peer_maps
            .get(network_name)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), expected_entry));
        if !is_current || !expected_entry.peer_map.has_peer(peer_id) {
            return false;
        }

        self.peer_network_map
            .entry(peer_id)
            .or_default()
            .insert(network_name.clone());
        expected_entry.indexed_peers.lock().insert(peer_id);
        self.network_peer_last_update
            .insert(network_name.clone(), crate::foundation::time::wall_now());
        true
    }

    /// 移除当前记录并关闭其全部节点连接。通过密钥认证的节点可重新连接并建立新记录。
    async fn remove_network_and_close_peers(
        &self,
        network_name: &String,
        expected_entry: &Weak<ForeignNetworkEntry>,
    ) -> bool {
        let Some(entry) = expected_entry.upgrade() else {
            return false;
        };
        let _entry_lock = entry.lock.lock().await;
        if self
            .remove_network_if_current(network_name, expected_entry)
            .is_none()
        {
            return false;
        }

        for peer_id in entry.peer_map.list_peers() {
            let _ = entry.peer_map.close_peer(peer_id).await;
        }
        true
    }

    fn remove_network_if_current(
        &self,
        network_name: &String,
        expected_entry: &Weak<ForeignNetworkEntry>,
    ) -> Option<Arc<ForeignNetworkEntry>> {
        let _l = self.lock.lock();
        let expected_entry = expected_entry.upgrade()?;
        let old = self
            .network_peer_maps
            .remove_if(network_name, |_, entry| Arc::ptr_eq(entry, &expected_entry));
        let (_, old) = old?;

        old.traffic_metrics.clear_peer_cache();
        self.remove_entry_from_peer_index_locked(network_name, &old);
        self.network_peer_last_update.remove(network_name);
        shrink_dashmap(&self.peer_network_map, None);
        shrink_dashmap(&self.network_peer_maps, None);
        shrink_dashmap(&self.network_peer_last_update, None);
        Some(old)
    }

    fn remove_empty_network_if_current(
        &self,
        network_name: &String,
        expected_entry: &Weak<ForeignNetworkEntry>,
    ) {
        let _l = self.lock.lock();
        let Some(expected_entry) = expected_entry.upgrade() else {
            return;
        };
        if self
            .network_peer_maps
            .remove_if(network_name, |_, entry| {
                Arc::ptr_eq(entry, &expected_entry)
                    && entry.peer_map.is_empty()
                    && entry.indexed_peers.lock().is_empty()
            })
            .is_some()
        {
            self.network_peer_last_update.remove(network_name);
            shrink_dashmap(&self.network_peer_maps, None);
            shrink_dashmap(&self.network_peer_last_update, None);
        }
    }

    async fn get_or_insert_entry(
        &self,
        network_identity: &NetworkIdentity,
        allow_create: bool,
        create: impl FnOnce() -> ForeignNetworkEntry,
    ) -> Option<(Arc<ForeignNetworkEntry>, bool)> {
        let mut new_added = false;

        let l = self.lock.lock();
        if !allow_create
            && !self
                .network_peer_maps
                .contains_key(&network_identity.network_name)
        {
            return None;
        }
        let entry = self
            .network_peer_maps
            .entry(network_identity.network_name.clone())
            .or_insert_with(|| {
                new_added = true;
                Arc::new(create())
            })
            .clone();

        drop(l);

        if new_added {
            entry.prepare(self.global_peer_map.clone()).await;
        }

        Some((entry, new_added))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForeignNetworkManagerState {
    Running,
    Stopping,
    Stopped,
}

#[derive(Clone)]
struct ForeignNetworkResources {
    rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
    parent_context: Arc<CorePeerContext>,
    foreign_context_default_flags: Flags,
    peer_session_store: Arc<PeerSessionStore>,
    packet_sender_to_mgr: PacketRecvChan,
}

pub(crate) struct ForeignNetworkManager {
    resources: ForeignNetworkResources,

    data: Arc<ForeignNetworkManagerData>,

    tasks: Arc<parking_lot::Mutex<JoinSet<()>>>,
    task_reaper: Mutex<Option<tokio::task::JoinHandle<()>>>,
    lifecycle: RwLock<ForeignNetworkManagerState>,
}

impl ForeignNetworkManager {
    fn should_reject_credential_trust_path(identity_type: PeerIdentityType) -> bool {
        matches!(identity_type, PeerIdentityType::Admin)
    }

    fn credential_pubkey_is_trusted(
        entry: &ForeignNetworkEntry,
        remote_static_pubkey: &[u8],
    ) -> bool {
        remote_static_pubkey.len() == 32
            && entry.peer_context.trust.is_pubkey_trusted_with_source(
                remote_static_pubkey,
                &entry.network.network_name,
                TrustedKeySource::OspfCredential,
            )
    }

    pub fn new(
        rpc_registrar: Arc<dyn ForeignNetworkRpcRegistrar>,
        parent_context: Arc<CorePeerContext>,
        foreign_context_default_flags: Flags,
        peer_session_store: Arc<PeerSessionStore>,
        packet_sender_to_mgr: PacketRecvChan,
        global_peer_map: Weak<PeerMap>,
    ) -> Self {
        let data = Arc::new(ForeignNetworkManagerData {
            network_peer_maps: DashMap::new(),
            peer_network_map: DashMap::new(),
            network_peer_last_update: DashMap::new(),
            global_peer_map,
            lock: parking_lot::Mutex::new(()),
        });

        let tasks = Arc::new(parking_lot::Mutex::new(JoinSet::new()));
        let task_reaper = tokio::spawn(reap_joinset_background(
            Arc::downgrade(&tasks),
            "ForeignNetworkManager",
        ));

        Self {
            resources: ForeignNetworkResources {
                rpc_registrar,
                parent_context,
                foreign_context_default_flags,
                peer_session_store,
                packet_sender_to_mgr,
            },
            data,
            tasks,
            task_reaper: Mutex::new(Some(task_reaper)),
            lifecycle: RwLock::new(ForeignNetworkManagerState::Running),
        }
    }

    async fn admission_guard(
        &self,
    ) -> Result<RwLockReadGuard<'_, ForeignNetworkManagerState>, Error> {
        let guard = self.lifecycle.read().await;
        if *guard != ForeignNetworkManagerState::Running {
            return Err(anyhow::anyhow!("foreign network manager is stopping").into());
        }
        Ok(guard)
    }

    pub async fn stop(&self) {
        let mut lifecycle = self.lifecycle.write().await;
        if *lifecycle == ForeignNetworkManagerState::Stopped {
            return;
        }
        // 首次等待前关闭接纳。即使本次停止被取消，后续停止操作仍可继续幂等清理，期间不再接收新连接。
        *lifecycle = ForeignNetworkManagerState::Stopping;

        let mut reaper = self.task_reaper.lock().await;
        if let Some(reaper) = reaper.as_mut() {
            reaper.abort();
            let _ = reaper.await;
        }
        reaper.take();
        drop(reaper);
        abort_and_join_persistent_tasks(&self.tasks).await;

        let entries = self
            .data
            .network_peer_maps
            .iter()
            .map(|entry| entry.value().clone())
            .collect::<Vec<_>>();
        for entry in entries {
            entry.stop().await;
        }
        // 在嵌套的节点图全部停止前保留可查找的条目。若此操作被取消，下次停止仍可找到尚待清理的资源。
        self.data.peer_network_map.clear();
        self.data.network_peer_maps.clear();
        self.data.network_peer_last_update.clear();
        *lifecycle = ForeignNetworkManagerState::Stopped;
    }

    pub fn get_network_peer_id(&self, network_name: &str) -> Option<PeerId> {
        self.data
            .network_peer_maps
            .get(network_name)
            .map(|v| v.my_peer_id)
    }

    pub fn is_existing_credential_pubkey_trusted(
        &self,
        network_name: &str,
        remote_static_pubkey: &[u8],
    ) -> bool {
        self.data
            .get_network_entry(network_name)
            .is_some_and(|entry| Self::credential_pubkey_is_trusted(&entry, remote_static_pubkey))
    }

    pub async fn add_peer_conn(&self, peer_conn: PeerConn) -> Result<(), Error> {
        let _admission = self.admission_guard().await?;
        let conn_info = peer_conn.get_conn_info();
        let peer_network = peer_conn.get_network_identity();
        let dst_peer_id = peer_conn.get_peer_id();
        let conn_id = peer_conn.get_conn_id();
        tracing::info!(peer_conn = ?conn_info, network = ?peer_network, "add new peer conn in foreign network manager");

        let parent_flags = self.resources.parent_context.settings.flags();
        let ret = check_network_in_relay_whitelist(
            &parent_flags.relay_network_whitelist,
            &peer_network.network_name,
        );
        if ret.is_err() && !parent_flags.relay_all_peer_rpc {
            return ret.map_err(Error::Other);
        }

        let peer_digest_empty =
            crate::config::digest_is_empty(peer_network.network_secret_digest.as_ref());
        let Some((entry, new_added)) = self
            .data
            .get_or_insert_entry(&peer_network, !peer_digest_empty, || {
                ForeignNetworkEntry::new(
                    peer_network.clone(),
                    peer_conn.get_my_peer_id(),
                    ret.is_ok(),
                    self.resources.clone(),
                )
            })
            .await
        else {
            return Err(anyhow::anyhow!(
                "foreign network {} is not established by a secret-verified peer yet",
                peer_network.network_name
            )
            .into());
        };

        defer!(rollback_new_entry => sync [
            data = self.data.clone(),
            network_name = entry.network.network_name.clone(),
            entry_for_rollback = Arc::downgrade(&entry),
            should_rollback = new_added
        ] {
            if should_rollback {
                tracing::warn!(
                    %network_name,
                    "rollback newly added foreign network entry after add_peer_conn returned error"
                );
                data.remove_empty_network_if_current(&network_name, &entry_for_rollback);
            }
        });

        self.ensure_event_handler_started(&entry);

        let same_identity = entry.network == peer_network;
        let peer_identity_type = peer_conn.get_peer_identity_type();
        let credential_peer_trusted = peer_digest_empty
            && Self::credential_pubkey_is_trusted(&entry, &conn_info.noise_remote_static_pubkey);
        let credential_identity_mismatch = credential_peer_trusted
            && Self::should_reject_credential_trust_path(peer_identity_type);

        let _g = entry.lock.lock().await;

        if !self
            .data
            .is_current_entry(&peer_network.network_name, &entry)
        {
            return Err(anyhow::anyhow!(
                "foreign network entry changed while admitting peer, need retry connect"
            )
            .into());
        }

        if (!(same_identity || credential_peer_trusted))
            || credential_identity_mismatch
            || entry.my_peer_id != peer_conn.get_my_peer_id()
        {
            let err = if entry.my_peer_id != peer_conn.get_my_peer_id() {
                anyhow::anyhow!(
                    "my peer id not match. exp: {:?} real: {:?}, need retry connect",
                    entry.my_peer_id,
                    peer_conn.get_my_peer_id()
                )
            } else if credential_identity_mismatch {
                anyhow::anyhow!(
                    "credential-trusted foreign peer has invalid identity type: {:?}",
                    peer_identity_type
                )
            } else {
                anyhow::anyhow!(
                    "foreign peer identity not trusted. exp: {:?} real: {:?}, remote_pubkey_len: {}, credential_trusted: {}",
                    entry.network,
                    peer_network,
                    conn_info.noise_remote_static_pubkey.len(),
                    credential_peer_trusted,
                )
            };
            tracing::error!(?err, "foreign network entry not match, disconnect peer");
            return Err(err.into());
        }

        if !new_added && let Some(peer) = entry.peer_map.get_peer_by_id(dst_peer_id) {
            let direct_conns_len = peer.get_directly_connections().len();
            let max_count = self
                .resources
                .parent_context
                .settings
                .max_direct_conns_per_peer_in_foreign_network();
            if direct_conns_len >= max_count {
                return Err(anyhow::anyhow!(
                    "too many direct conns, cur: {}, max: {}",
                    direct_conns_len,
                    max_count
                )
                .into());
            }
        }

        entry.peer_map.add_new_peer_conn(peer_conn).await?;
        if !self
            .data
            .record_peer_if_current(&peer_network.network_name, &entry, dst_peer_id)
        {
            let _ = entry.peer_map.close_peer_conn(dst_peer_id, &conn_id).await;
            return Err(anyhow::anyhow!(
                "foreign network entry changed while admitting peer, need retry connect"
            )
            .into());
        }
        let _ = rollback_new_entry.defuse();
        Ok(())
    }

    fn ensure_event_handler_started(&self, entry: &Arc<ForeignNetworkEntry>) {
        if entry.event_handler_started.swap(true, Ordering::AcqRel) {
            return;
        }

        let mut s = entry.peer_context.events.subscribe();
        let data = self.data.clone();
        let network_name = entry.network.network_name.clone();
        let entry_for_cleanup = Arc::downgrade(entry);
        let traffic_metrics = Arc::downgrade(&entry.traffic_metrics);
        self.tasks.lock().spawn(async move {
            loop {
                match s.recv().await {
                    Ok(e) => {
                        match &e {
                            PeerContextEvent::PeerRemoved(peer_id) => {
                                tracing::info!(?e, "remove peer from foreign network manager");
                                if let Some(traffic_metrics) = traffic_metrics.upgrade() {
                                    traffic_metrics.remove_peer(*peer_id);
                                }
                                data.network_peer_last_update
                                    .insert(network_name.clone(), crate::foundation::time::wall_now());
                                data.remove_peer(
                                    *peer_id,
                                    &network_name,
                                    &entry_for_cleanup,
                                );
                            }
                            PeerContextEvent::PeerConnRemoved => {
                                tracing::info!(?e, "clear no conn peer from foreign network manager");
                                data.clear_no_conn_peer(&network_name).await;
                            }
                            PeerContextEvent::PeerAdded(_) => {
                                tracing::info!(?e, "add peer to foreign network manager");
                                data.network_peer_last_update
                                    .insert(network_name.clone(), crate::foundation::time::wall_now());
                            }
                            _ => continue,
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            %network_name,
                            skipped,
                            "foreign network event handler lagged; closing the network so peers reconnect"
                        );
                        // 移除过期记录并关闭关联节点。通过密钥验证的节点会重连并建立新记录。
                        let _ = data
                            .remove_network_and_close_peers(
                                &network_name,
                                &entry_for_cleanup,
                            )
                            .await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            tracing::error!("global event handler at foreign network manager exit");
            if let Some(traffic_metrics) = traffic_metrics.upgrade() {
                traffic_metrics.clear_peer_cache();
            }
            let _ = data.remove_network_if_current(&network_name, &entry_for_cleanup);
        });
    }

    /// 按包路由器相同的网关查找规则，判断外部网络能否将包送回目标节点。
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn has_gateway_for_peer(&self, network_name: &str, peer_id: PeerId) -> Option<bool> {
        let item = self
            .data
            .network_peer_maps
            .get(network_name)
            .map(|v| v.clone())?;
        Some(
            item.peer_map
                .get_gateway_peer_id(peer_id, NextHopPolicy::LeastHop)
                .is_some(),
        )
    }

    pub async fn list_foreign_network_infos(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, ForeignNetworkEntryInfo> {
        let mut ret = std::collections::HashMap::new();
        let networks = self
            .data
            .network_peer_maps
            .iter()
            .map(|v| v.key().clone())
            .collect::<Vec<_>>();

        for network_name in networks {
            let Some(item) = self
                .data
                .network_peer_maps
                .get(&network_name)
                .map(|v| v.clone())
            else {
                continue;
            };

            let mut entry = ForeignNetworkEntryInfo {
                network_secret_digest: item
                    .network
                    .network_secret_digest
                    .unwrap_or_default()
                    .to_vec(),
                my_peer_id_for_this_network: item.my_peer_id,
                peers: Default::default(),
                trusted_keys: if include_trusted_keys {
                    item.peer_context
                        .trust
                        .list_trusted_keys(&item.network.network_name)
                        .into_iter()
                        .map(|(pubkey, metadata)| ForeignNetworkTrustedKeyInfo {
                            pubkey,
                            source: metadata.source,
                            expiry_unix: metadata.expiry_unix,
                        })
                        .collect()
                } else {
                    Default::default()
                },
            };
            for peer in item.peer_map.list_peers() {
                let peer_info = ForeignNetworkPeerInfo {
                    peer_id: peer,
                    conns: item
                        .peer_map
                        .list_peer_conns(peer)
                        .await
                        .unwrap_or_default(),
                };
                entry.peers.push(peer_info);
            }

            ret.insert(network_name, entry);
        }
        ret
    }

    pub fn list_foreign_network_route_infos(&self) -> Vec<ForeignNetworkRouteInfo> {
        self.data
            .network_peer_maps
            .iter()
            .map(|entry| {
                let item = entry.value();
                ForeignNetworkRouteInfo {
                    network_name: entry.key().clone(),
                    peer_ids: item.peer_map.list_peers(),
                    network_secret_digest: item
                        .network
                        .network_secret_digest
                        .unwrap_or_default()
                        .to_vec(),
                    my_peer_id_for_this_network: item.my_peer_id,
                }
            })
            .collect()
    }

    pub fn get_foreign_network_last_update(&self, network_name: &str) -> Option<SystemTime> {
        self.data
            .network_peer_last_update
            .get(network_name)
            .map(|v| *v)
    }

    pub async fn forward_foreign_network_packet(
        &self,
        network_name: &str,
        verified_parent_peer_id: Option<PeerId>,
        dst_peer_id: PeerId,
        msg: ZCPacket,
    ) -> Result<(), Error> {
        if let Some(entry) = self.data.get_network_entry(network_name) {
            if dst_peer_id == entry.my_peer_id {
                entry.peer_map.send_msg_to_self_with_ingress(
                    msg,
                    PeerPacketIngress::ForeignParent {
                        peer_id: verified_parent_peer_id,
                    },
                );
                return Ok(());
            }
            let packet_type = msg
                .peer_manager_header()
                .map(|hdr| hdr.packet_type)
                .unwrap_or(0);
            let msg_len = msg.batch_buf_len() as u64;
            let packet_count = msg.batch_len() as u64;
            let send_result = entry
                .peer_map
                .send_msg(msg, dst_peer_id, NextHopPolicy::LeastHop)
                .await;
            if send_result.is_ok() {
                entry
                    .traffic_metrics
                    .record_tx_batch(dst_peer_id, packet_type, msg_len, packet_count)
                    .await;
            }
            send_result
        } else {
            Err(Error::RouteError(Some("network not found".to_string())))
        }
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        let network_names = self.data.get_peer_network(peer_id).unwrap_or_default();
        for network_name in network_names {
            if let Some(entry) = self.data.get_network_entry(&network_name) {
                let ret = entry.peer_map.close_peer_conn(peer_id, conn_id).await;
                if !matches!(ret, Err(Error::NotFound)) {
                    return ret;
                }
            }
        }
        Err(Error::NotFound)
    }
}

impl Drop for ForeignNetworkManager {
    fn drop(&mut self) {
        if let Ok(mut reaper) = self.task_reaper.try_lock()
            && let Some(reaper) = reaper.take()
        {
            reaper.abort();
        }
        self.tasks.lock().abort_all();
        self.data.peer_network_map.clear();
        self.data.network_peer_maps.clear();
    }
}

#[cfg(test)]
mod tests;
