use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    time::Duration,
};

use arc_swap::ArcSwap;
use crossbeam_utils::atomic::AtomicCell;
use futures::Future;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::foundation::time::Instant;
use crate::{
    config::PeerId,
    peers::{
        peer_rpc::PeerRpcManager,
        route::{RouteCostCalculator, RouteCostCalculatorInterface},
    },
    proto::{
        core_peer::peer::Route as CoreRoute,
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, GlobalPeerMap, PeerCenterRpc,
            PeerCenterRpcClientFactory, PeerCenterRpcServer, PeerInfoForGlobalMap,
            ReportPeersRequest,
        },
        rpc_types::controller::BaseController,
    },
};

use super::{Digest, server::PeerCenterServer};

const LATENCY_SHIFT_RATIO_DIVISOR: u32 = 4;
const LATENCY_SHIFT_MIN_DELTA_MS: u32 = 20;

fn latency_delta_significant(prev_ms: i32, curr_ms: i32) -> bool {
    let delta = curr_ms.abs_diff(prev_ms);
    let threshold =
        (prev_ms.unsigned_abs() / LATENCY_SHIFT_RATIO_DIVISOR).max(LATENCY_SHIFT_MIN_DELTA_MS);
    delta >= threshold
}

/// 节点中心获取本地拓扑和 RPC 能力所需的接口。
#[async_trait::async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait PeerCenterPeerManagerTrait: Send + Sync + 'static {
    /// 读取节点及其连接信息。
    async fn list_peers(&self) -> PeerInfoForGlobalMap;
    /// 返回本地节点标识。
    fn my_peer_id(&self) -> PeerId;
    /// 返回所属网络名称。
    fn network_name(&self) -> String;
    /// 取得节点间 RPC 管理器。
    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager>;
    /// 列出当前路由。
    async fn list_routes(&self) -> Vec<CoreRoute>;
    /// 返回本机直连至指定对端的实时有效延迟（毫秒），供本地路由表绕过全局快照滞后。
    fn local_direct_cost(&self, _dst: PeerId) -> Option<i32> {
        None
    }

    /// 本地直连至 `dst` 的全部存活连接是否均已劣化（连续超时或处于高丢包重连考察期）。
    fn is_local_direct_degraded(&self, _dst: PeerId) -> bool {
        false
    }

    /// 返回用于选举中心节点的最小非公共服务器 PeerId；默认回退到 `list_routes`。
    async fn min_non_public_peer_id(&self) -> Option<PeerId> {
        let peers = self.list_routes().await;
        if peers.is_empty() {
            return None;
        }
        let mut min_peer = self.my_peer_id();
        for peer in peers
            .iter()
            .filter(|r| r.feature_flag.map(|r| !r.is_public_server).unwrap_or(true))
        {
            if peer.peer_id < min_peer {
                min_peer = peer.peer_id;
            }
        }
        Some(min_peer)
    }
}

#[derive(Default)]
struct GlobalPeerMapSnapshot {
    map: GlobalPeerMap,
    digest: Digest,
}

/// 维护实例的全局拓扑视图。
pub struct PeerCenterInstance {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
    tasks: Mutex<JoinSet<()>>,
    global_peer_map: Arc<ArcSwap<GlobalPeerMapSnapshot>>,
}

impl PeerCenterInstance {
    /// 创建节点中心实例。
    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        PeerCenterInstance {
            peer_mgr,
            tasks: Mutex::new(JoinSet::new()),
            global_peer_map: Arc::new(ArcSwap::from_pointee(GlobalPeerMapSnapshot::default())),
        }
    }

    /// 获取全局节点连接图快照。
    pub fn global_peer_map_snapshot(&self) -> GetGlobalPeerMapResponse {
        let snapshot = self.global_peer_map.load();
        GetGlobalPeerMapResponse {
            global_peer_map: snapshot.map.map.clone(),
            digest: Some(snapshot.digest),
        }
    }

    /// 启动节点中心及其同步任务。
    pub async fn init(&self) {
        let rpc_mgr = self
            .peer_mgr
            .get_rpc_mgr()
            .upgrade()
            .expect("rpc manager must remain alive during peer center init");
        rpc_mgr.rpc_server().registry().register(
            PeerCenterRpcServer::new(PeerCenterServer::new()),
            &self.peer_mgr.network_name(),
        );
        self.init_get_global_info_job().await;
        self.init_report_peers_job().await;
    }

    /// 停止节点中心服务。
    pub async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    async fn spawn_periodic_job<T, Fut>(
        &self,
        job_ctx: T,
        job_fn: impl Fn(
            Box<dyn PeerCenterRpc<Controller = BaseController> + Send>,
            PeerId,
            PeerId,
            T,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    ) where
        T: Clone + Send + Sync + 'static,
        Fut: Future<Output = u64> + Send + 'static,
    {
        let my_peer_id = self.peer_mgr.my_peer_id();
        let peer_mgr = self.peer_mgr.clone();
        self.tasks.lock().await.spawn(
            async move {
                loop {
                    let Some(center_peer) = peer_mgr.min_non_public_peer_id().await else {
                        tracing::trace!("no center peer found, sleep 1 second");
                        crate::foundation::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    };
                    let Some(rpc_mgr) = peer_mgr.get_rpc_mgr().upgrade() else {
                        tracing::error!("rpc manager is shutdown, exit periodic job");
                        return;
                    };

                    tracing::trace!(?center_peer, "run periodic job");
                    let stub = rpc_mgr
                        .rpc_client()
                        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
                            my_peer_id,
                            center_peer,
                            peer_mgr.network_name(),
                        );
                    let sleep_time_ms =
                        job_fn(stub, my_peer_id, center_peer, job_ctx.clone()).await;
                    if sleep_time_ms > 0 {
                        crate::foundation::time::sleep(Duration::from_millis(sleep_time_ms)).await;
                    }
                }
            }
            .instrument(tracing::info_span!("periodic_job", ?my_peer_id)),
        );
    }

    async fn init_get_global_info_job(&self) {
        struct Ctx {
            global_peer_map: Arc<ArcSwap<GlobalPeerMapSnapshot>>,
            last_fetched_digest: AtomicCell<Digest>,
            last_center_peer: AtomicCell<PeerId>,
        }

        let ctx = Arc::new(Ctx {
            global_peer_map: self.global_peer_map.clone(),
            last_fetched_digest: AtomicCell::new(Digest::default()),
            last_center_peer: AtomicCell::new(PeerId::default()),
        });

        self.spawn_periodic_job(ctx, |client, _my_peer_id, current_center, ctx| async move {
            if ctx.last_center_peer.swap(current_center) != current_center {
                ctx.last_fetched_digest.store(Digest::default());
            }

            let ret = client
                .get_global_peer_map(
                    BaseController::default(),
                    GetGlobalPeerMapRequest {
                        digest: ctx.last_fetched_digest.load(),
                    },
                )
                .await;

            let Ok(resp) = ret else {
                tracing::error!(
                    "get global info from center server got error result: {:?}",
                    ret
                );
                return 10000;
            };

            if resp == GetGlobalPeerMapResponse::default() {
                // 摘要相同，无须更新。
                return 15000;
            }

            tracing::debug!(
                peer_count = resp.global_peer_map.len(),
                digest = ?resp.digest,
                "get global info from center server"
            );
            tracing::trace!(
                global_peer_map = ?resp.global_peer_map,
                digest = ?resp.digest,
                "global peer map snapshot updated"
            );

            let digest = resp.digest.unwrap_or_default();
            ctx.global_peer_map.store(Arc::new(GlobalPeerMapSnapshot {
                map: GlobalPeerMap {
                    map: resp.global_peer_map,
                },
                digest,
            }));
            ctx.last_fetched_digest.store(digest);

            15000
        })
        .await;
    }

    async fn init_report_peers_job(&self) {
        fn latency_shifted_significantly(
            prev: &BTreeMap<PeerId, i32>,
            curr: &BTreeMap<PeerId, i32>,
        ) -> bool {
            prev.len() != curr.len()
                || curr.iter().any(|(peer_id, &curr_ms)| {
                    prev.get(peer_id)
                        .is_none_or(|&prev_ms| latency_delta_significant(prev_ms, curr_ms))
                })
        }

        struct Ctx {
            peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
            last_report_peers: Mutex<BTreeMap<PeerId, i32>>,
            last_center_peer: AtomicCell<PeerId>,
            last_report_time: AtomicCell<Instant>,
        }
        let ctx = Arc::new(Ctx {
            peer_mgr: self.peer_mgr.clone(),
            last_report_peers: Mutex::new(BTreeMap::new()),
            last_center_peer: AtomicCell::new(PeerId::default()),
            last_report_time: AtomicCell::new(Instant::now()),
        });

        self.spawn_periodic_job(ctx, |client, my_peer_id, center_peer, ctx| async move {
            let peers = ctx.peer_mgr.list_peers().await;
            let peer_latencies: BTreeMap<PeerId, i32> = peers
                .direct_peers
                .iter()
                .map(|(&peer_id, info)| (peer_id, info.latency_ms))
                .collect();

            // 中心节点变化、距上次报告超过 60 秒、邻居集合变化或任意直连有效延迟显著变化时报告。
            let unchanged = {
                let prev = ctx.last_report_peers.lock().await;
                center_peer == ctx.last_center_peer.load()
                    && ctx.last_report_time.load().elapsed().as_secs() < 60
                    && !latency_shifted_significantly(&prev, &peer_latencies)
            };
            if unchanged {
                return 5000;
            }

            let ret = client
                .report_peers(
                    BaseController::default(),
                    ReportPeersRequest {
                        my_peer_id,
                        peer_infos: Some(peers),
                    },
                )
                .await;

            if ret.is_ok() {
                ctx.last_center_peer.store(center_peer);
                *ctx.last_report_peers.lock().await = peer_latencies;
                ctx.last_report_time.store(Instant::now());
            } else {
                tracing::error!("report peers to center server got error result: {:?}", ret);
            }

            5000
        })
        .await;
    }

    /// 取得根据全局拓扑计算的链路代价。
    pub fn get_cost_calculator(&self) -> RouteCostCalculator {
        struct RouteCostCalculatorImpl {
            my_peer_id: PeerId,
            peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
            global_peer_map: Arc<ArcSwap<GlobalPeerMapSnapshot>>,

            global_peer_map_snapshot: Arc<GlobalPeerMapSnapshot>,
            cached_local_costs: parking_lot::Mutex<BTreeMap<PeerId, (Option<i32>, bool)>>,
        }

        impl RouteCostCalculatorImpl {
            fn directed_cost(&self, src: PeerId, dst: PeerId) -> Option<i32> {
                if src == self.my_peer_id {
                    let local_cost = self.peer_mgr.local_direct_cost(dst);
                    let local_degraded = self.peer_mgr.is_local_direct_degraded(dst);
                    self.cached_local_costs
                        .lock()
                        .insert(dst, (local_cost, local_degraded));
                    if let Some(cost) = local_cost {
                        return Some(cost);
                    }
                }
                self.global_peer_map_snapshot
                    .map
                    .map
                    .get(&src)
                    .and_then(|src_peer_info| src_peer_info.direct_peers.get(&dst))
                    .map(|info| info.latency_ms)
            }

            fn local_direct_costs_shifted(&self) -> bool {
                let cached = self.cached_local_costs.lock();
                for (&dst, &(prev_cost, prev_degraded)) in cached.iter() {
                    let curr_degraded = self.peer_mgr.is_local_direct_degraded(dst);
                    if curr_degraded != prev_degraded {
                        return true;
                    }
                    let curr_cost = self.peer_mgr.local_direct_cost(dst);
                    match (prev_cost, curr_cost) {
                        (None, None) => {}
                        (Some(prev_ms), Some(curr_ms)) => {
                            if latency_delta_significant(prev_ms, curr_ms) {
                                return true;
                            }
                        }
                        _ => return true,
                    }
                }
                false
            }
        }

        impl RouteCostCalculatorInterface for RouteCostCalculatorImpl {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if let Some(cost) = self.directed_cost(src, dst) {
                    return cost.max(1);
                }
                self.directed_cost(dst, src).unwrap_or(500).max(1)
            }

            fn is_edge_degraded(&self, src: PeerId, dst: PeerId) -> bool {
                src == self.my_peer_id && self.peer_mgr.is_local_direct_degraded(dst)
            }

            fn begin_update(&mut self) {
                self.global_peer_map_snapshot = self.global_peer_map.load_full();
                self.cached_local_costs.lock().clear();
            }

            fn need_update(&self) -> bool {
                !Arc::ptr_eq(&self.global_peer_map_snapshot, &self.global_peer_map.load())
                    || self.local_direct_costs_shifted()
            }
        }

        Box::new(RouteCostCalculatorImpl {
            my_peer_id: self.peer_mgr.my_peer_id(),
            peer_mgr: self.peer_mgr.clone(),
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_snapshot: Arc::new(GlobalPeerMapSnapshot::default()),
            cached_local_costs: parking_lot::Mutex::new(BTreeMap::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::peers::{PeerNetworkConfig, PeerRuntimeSnapshot},
        host::packet::host_packet_channel,
        peers::peer_manager::PeerManagerCore,
        proto::peer_rpc::DirectConnectedPeerInfo,
    };

    #[tokio::test]
    async fn topology_published_during_route_build_requires_another_update() {
        let (sender, _receiver) = host_packet_channel();
        let config = PeerNetworkConfig::for_test(PeerRuntimeSnapshot::default().runtime);
        let manager = PeerManagerCore::new_portable_for_test(config, sender).unwrap();
        let center = PeerCenterInstance::new(Arc::new(manager));
        let mut calculator = center.get_cost_calculator();
        calculator.begin_update();
        let mut map = GlobalPeerMap::default();
        map.map
            .entry(1)
            .or_default()
            .direct_peers
            .insert(2, DirectConnectedPeerInfo { latency_ms: 17 });
        center
            .global_peer_map
            .store(Arc::new(GlobalPeerMapSnapshot { map, digest: 42 }));
        let snap = center.global_peer_map_snapshot();
        assert_eq!(snap.digest, Some(42));
        assert_eq!(snap.global_peer_map[&1].direct_peers[&2].latency_ms, 17);
        assert_eq!(calculator.calculate_cost(1, 2), 500);
        assert!(calculator.need_update());
        calculator.begin_update();
        assert_eq!(calculator.calculate_cost(1, 2), 17);
        assert!(!calculator.need_update());
    }
}
