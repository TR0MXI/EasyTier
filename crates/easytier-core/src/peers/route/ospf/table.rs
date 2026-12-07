//! 根据版本化拓扑快照计算下一跳，并建立虚拟地址和代理网段索引。

use arc_swap::ArcSwap;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use parking_lot::Mutex;
use petgraph::{
    Directed,
    graph::{Graph, NodeIndex},
    visit::EdgeRef,
};
use prefix_trie::PrefixMap;
use rapidhash::fast::RandomState as RapidRandomState;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Add,
    sync::Arc,
};

use super::{Version, cidr_is_subset};
#[cfg(test)]
use crate::peers::route::NextHopPolicy;
use crate::{
    config::PeerId,
    peers::route::{RouteCostCalculatorInterface, graph_algo::dijkstra_with_first_hop},
    proto::{
        common::NatType,
        core_peer::peer::Route as CoreRouteInfo,
        peer_rpc::{PeerIdVersion, RoutePeerInfo},
    },
};

// 退化/单向边在 LeastHop 下施加的额外跳数惩罚：高于正常多跳中继路径，
// 但仍低于 AVOID_RELAY 惩罚，且单路径场景下依然保持可达。
const DEGRADED_EDGE_HOP_PENALTY: u64 = 16;

#[derive(Debug, Clone)]
pub(super) struct OspfPeerInfo {
    pub peer_id: PeerId,
    pub info: RoutePeerInfo,
}

#[derive(Debug, Clone)]
pub(super) struct OspfPeerConnInfo {
    pub peer_id: PeerId,
    pub connected_peers: BTreeSet<PeerId>,
}

#[derive(Debug, Clone)]
pub(super) struct OspfRouteSnapshot {
    pub peer_infos: Vec<OspfPeerInfo>,
    pub conn_map: Vec<OspfPeerConnInfo>,
    pub suppressed_peer_ids: BTreeSet<PeerId>,
    pub version: Version,
}

impl OspfRouteSnapshot {
    fn lookup(&self) -> OspfRouteSnapshotLookup<'_> {
        let mut peer_infos =
            HashMap::with_capacity_and_hasher(self.peer_infos.len(), RapidRandomState::default());
        for entry in &self.peer_infos {
            peer_infos.insert(entry.peer_id, &entry.info);
        }
        let mut conn_map =
            HashMap::with_capacity_and_hasher(self.conn_map.len(), RapidRandomState::default());
        for entry in &self.conn_map {
            conn_map.insert(entry.peer_id, entry);
        }
        OspfRouteSnapshotLookup {
            peer_infos,
            conn_map,
        }
    }
}

struct OspfRouteSnapshotLookup<'a> {
    peer_infos: HashMap<PeerId, &'a RoutePeerInfo, RapidRandomState>,
    conn_map: HashMap<PeerId, &'a OspfPeerConnInfo, RapidRandomState>,
}

impl<'a> OspfRouteSnapshotLookup<'a> {
    fn peer_info(&self, peer_id: PeerId) -> Option<&'a RoutePeerInfo> {
        self.peer_infos.get(&peer_id).copied()
    }

    fn connected_peers(&self, peer_id: PeerId) -> Option<&'a BTreeSet<PeerId>> {
        self.conn_map
            .get(&peer_id)
            .map(|entry| &entry.connected_peers)
    }

    fn get_avoid_relay_data(&self, peer_id: PeerId) -> bool {
        // 配置为避免中继时，为所有出边设置较高的代价。
        self.peer_info(peer_id)
            .and_then(|x| x.feature_flag)
            .map(|x| x.avoid_relay_data)
            .unwrap_or_default()
    }

    fn is_credential_peer(&self, peer_id: PeerId) -> bool {
        self.peer_info(peer_id)
            .and_then(|x| x.feature_flag)
            .map(|x| x.is_credential_peer)
            .unwrap_or_default()
    }
}

#[derive(Copy, Clone, Debug)]
struct EdgeWeight {
    latency_ms: u64,
    degraded: bool,
    avoid_relay: bool,
}

type PeerGraph = Graph<PeerId, EdgeWeight, Directed>;
type PeerIdToNodeIdxMap = HashMap<PeerId, NodeIndex, RapidRandomState>;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct HopLatencyCost {
    avoid_relay_edges: u32,
    hop_cost: u64,
    latency_cost: u64,
}

impl Add for HopLatencyCost {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self {
            avoid_relay_edges: self.avoid_relay_edges.saturating_add(rhs.avoid_relay_edges),
            hop_cost: self.hop_cost.saturating_add(rhs.hop_cost),
            latency_cost: self.latency_cost.saturating_add(rhs.latency_cost),
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct LeastCostKey {
    avoid_relay_edges: u32,
    degraded_edges: u32,
    latency_cost: u64,
}

impl Add for LeastCostKey {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self {
            avoid_relay_edges: self.avoid_relay_edges.saturating_add(rhs.avoid_relay_edges),
            degraded_edges: self.degraded_edges.saturating_add(rhs.degraded_edges),
            latency_cost: self.latency_cost.saturating_add(rhs.latency_cost),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct OspfNextHopInfo {
    pub next_hop_peer_id: PeerId,
    pub path_latency: i32,
    pub path_len: usize, // 路径跳数（1 表示 1-hop 直连）。
}

type NextHopMap = HashMap<PeerId, OspfNextHopInfo, RapidRandomState>;

#[derive(Debug, Default)]
struct OspfRouteTableData {
    peer_infos: HashMap<PeerId, Arc<RoutePeerInfo>, RapidRandomState>,
    next_hop_map: NextHopMap,
    suppressed_peer_ids: HashSet<PeerId, RapidRandomState>,
    /// 本节点直连边处于退化/试用中或单向邻接（半边黑洞）的目标节点集合；健康网络下为空。
    avoid_direct_peers: HashSet<PeerId, RapidRandomState>,
    ipv4_peer_id_map: HashMap<Ipv4Addr, PeerIdVersion, RapidRandomState>,
    ipv6_peer_id_map: HashMap<Ipv6Addr, PeerIdVersion, RapidRandomState>,
    cidr_peer_id_map: PrefixMap<Ipv4Cidr, PeerIdVersion>,
    cidr_v6_peer_id_map: PrefixMap<Ipv6Cidr, PeerIdVersion>,
    version: Version,
}

impl OspfRouteTableData {
    #[inline]
    fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        self.next_hop_map.get(&dst_peer_id).copied()
    }

    #[inline]
    fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        if self.suppressed_peer_ids.contains(&dst_peer_id) {
            return None;
        }
        self.get_topology_next_hop(dst_peer_id)
    }
}

// 由同步状态的快照原子发布，数据面只读查询完全无锁。
#[derive(Debug)]
pub(super) struct OspfRouteTable {
    data: ArcSwap<OspfRouteTableData>,
    build_lock: Mutex<()>,
}

impl OspfRouteTable {
    pub fn new() -> Self {
        OspfRouteTable {
            data: ArcSwap::new(Arc::new(OspfRouteTableData::default())),
            build_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        self.data.load().get_next_hop(dst_peer_id)
    }

    #[inline]
    pub fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        self.data.load().get_topology_next_hop(dst_peer_id)
    }

    #[inline]
    pub fn peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_next_hop(peer_id).is_some()
    }

    #[inline]
    pub fn topology_peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_topology_next_hop(peer_id).is_some()
    }

    #[inline]
    pub fn should_avoid_direct(&self, peer_id: PeerId) -> bool {
        let data = self.data.load();
        !data.avoid_direct_peers.is_empty() && data.avoid_direct_peers.contains(&peer_id)
    }

    pub fn get_udp_nat_type(&self, peer_id: PeerId) -> Option<NatType> {
        self.data
            .load()
            .peer_infos
            .get(&peer_id)
            .map(|x| NatType::try_from(x.udp_nat_type).unwrap_or_default())
    }

    pub fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.data
            .load()
            .peer_infos
            .get(&peer_id)
            .map(|x| (**x).clone())
    }

    #[inline]
    pub fn is_public_server(&self, peer_id: PeerId) -> Option<bool> {
        self.data
            .load()
            .peer_infos
            .get(&peer_id)
            .map(|info| info.feature_flag.is_some_and(|flag| flag.is_public_server))
    }

    /// 零克隆地计算本节点与所有可达非公共服务器节点中的最小 PeerId；若无可达远端节点则返回 None。
    pub fn min_non_public_peer_id(&self, my_peer_id: PeerId) -> Option<PeerId> {
        let data = self.data.load();
        let mut has_remote_route = false;
        let mut min_peer = my_peer_id;
        for (&peer_id, info) in &data.peer_infos {
            if peer_id == my_peer_id || data.get_next_hop(peer_id).is_none() {
                continue;
            }
            has_remote_route = true;
            if info
                .feature_flag
                .map(|flag| !flag.is_public_server)
                .unwrap_or(true)
                && peer_id < min_peer
            {
                min_peer = peer_id;
            }
        }
        has_remote_route.then_some(min_peer)
    }

    #[inline]
    pub fn get_peer_id_by_ipv4(&self, ipv4_addr: &Ipv4Addr) -> Option<PeerId> {
        self.data
            .load()
            .ipv4_peer_id_map
            .get(ipv4_addr)
            .map(|p| p.peer_id)
    }

    #[inline]
    pub fn get_peer_id_by_ipv6(&self, ipv6_addr: &Ipv6Addr) -> Option<PeerId> {
        self.data
            .load()
            .ipv6_peer_id_map
            .get(ipv6_addr)
            .map(|p| p.peer_id)
    }

    pub fn list_broadcast_peer_ids(&self, my_peer_id: PeerId, ipv4_only: bool) -> Vec<PeerId> {
        let data = self.data.load();
        let mut peers = Vec::with_capacity(data.peer_infos.len());
        for (&peer_id, info) in &data.peer_infos {
            if peer_id == my_peer_id || data.get_next_hop(peer_id).is_none() {
                continue;
            }
            if ipv4_only && info.ipv4_addr.is_none() {
                continue;
            }
            peers.push(peer_id);
        }
        peers
    }

    /// 判断 `src -> dst` 的单向邻接是否属于管理员开启 `prefer_peer_relay` 后的合法策略投影：
    /// 管理员（非凭证节点）会隐藏通往被凭证中继覆盖的凭证叶节点的出边，而叶节点仍通告指向管理员的入边。
    fn is_peer_relay_projected_asymmetry(
        lookup: &OspfRouteSnapshotLookup<'_>,
        suppressed_peer_ids: &BTreeSet<PeerId>,
        src_peer_id: PeerId,
        dst_peer_id: PeerId,
        dst_conns: &BTreeSet<PeerId>,
    ) -> bool {
        if !lookup.is_credential_peer(src_peer_id) || lookup.is_credential_peer(dst_peer_id) {
            return false;
        }
        dst_conns.iter().any(|&relay_peer_id| {
            relay_peer_id != src_peer_id
                && !suppressed_peer_ids.contains(&relay_peer_id)
                && lookup.is_credential_peer(relay_peer_id)
                && !lookup.get_avoid_relay_data(relay_peer_id)
                && lookup
                    .connected_peers(relay_peer_id)
                    .is_some_and(|relay_conns| relay_conns.contains(&src_peer_id))
        })
    }

    // 返回拓扑图和代表本节点的起点索引。
    fn build_peer_graph_from_snapshot<T: RouteCostCalculatorInterface>(
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        lookup: &OspfRouteSnapshotLookup<'_>,
        cost_calc: &T,
    ) -> (PeerGraph, NodeIndex) {
        let node_cap = snapshot.peer_infos.len();
        let mut graph: PeerGraph = PeerGraph::with_capacity(node_cap, node_cap.saturating_mul(4));

        let mut start_node_idx = None;
        let mut peer_id_to_node_index =
            PeerIdToNodeIdxMap::with_capacity_and_hasher(node_cap, RapidRandomState::default());
        for entry in &snapshot.peer_infos {
            let peer_id = entry.peer_id;

            if entry.info.version == 0 {
                continue;
            }

            let node_idx = graph.add_node(peer_id);

            peer_id_to_node_index.insert(peer_id, node_idx);
            if peer_id == my_peer_id {
                start_node_idx = Some(node_idx);
            }
        }

        if start_node_idx.is_none() {
            return (graph, NodeIndex::end());
        }

        // 按 PeerId 确定性排序建图，消除随机哈希遍历顺序导致的等开销路由抖动。
        let mut sorted_peers: Vec<(PeerId, NodeIndex)> = peer_id_to_node_index
            .iter()
            .map(|(&peer_id, &node_idx)| (peer_id, node_idx))
            .collect();
        sorted_peers.sort_unstable_by_key(|(peer_id, _)| *peer_id);

        for (src_peer_id, src_node_idx) in sorted_peers {
            if src_peer_id != my_peer_id && snapshot.suppressed_peer_ids.contains(&src_peer_id) {
                continue;
            }
            let Some(connected_peers) = lookup.connected_peers(src_peer_id) else {
                continue;
            };

            // 对要求避免中继的节点提高所有出边的代价。
            let peer_avoid_relay_data = lookup.get_avoid_relay_data(src_peer_id);

            for &dst_peer_id in connected_peers {
                let Some(dst_node_idx) = peer_id_to_node_index.get(&dst_peer_id) else {
                    continue;
                };

                let latency_ms = cost_calc.calculate_cost(src_peer_id, dst_peer_id).max(1) as u64;
                // 单向邻接（对端已通告非空邻居表但不包含本端，如半边黑洞中对端先摘除直连）
                // 或本端实时链路探测已判定退化/试用中：施加惩罚而非删除边，单路径仍保持可达。
                // 排除管理员 `prefer_peer_relay` 策略性隐藏凭证叶节点出边造成的合法单向邻接。
                let asymmetric = lookup
                    .connected_peers(dst_peer_id)
                    .is_some_and(|dst_conns| {
                        !dst_conns.is_empty()
                            && !dst_conns.contains(&src_peer_id)
                            && !Self::is_peer_relay_projected_asymmetry(
                                lookup,
                                &snapshot.suppressed_peer_ids,
                                src_peer_id,
                                dst_peer_id,
                                dst_conns,
                            )
                    });
                let degraded = asymmetric || cost_calc.is_edge_degraded(src_peer_id, dst_peer_id);

                graph.add_edge(
                    src_node_idx,
                    *dst_node_idx,
                    EdgeWeight {
                        latency_ms,
                        degraded,
                        avoid_relay: peer_avoid_relay_data,
                    },
                );
            }
        }

        (
            graph,
            start_node_idx.expect("my_peer_id is always inserted into route graph"),
        )
    }

    fn compute_next_hop_map_with_cost<K>(
        graph: &PeerGraph,
        start_node: NodeIndex,
        version: Version,
        label: &str,
        edge_cost: impl FnMut(petgraph::graph::EdgeReference<'_, EdgeWeight>) -> K,
        latency_of: impl Fn(K) -> u64,
    ) -> NextHopMap
    where
        K: petgraph::algo::Measure + Copy,
    {
        if graph.node_weight(start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for {label} route rebuild"
            );
            return NextHopMap::default();
        }
        let (costs, next_hops) = dijkstra_with_first_hop(graph, start_node, edge_cost);
        let mut map =
            NextHopMap::with_capacity_and_hasher(next_hops.len(), RapidRandomState::default());
        for (dst, (next_hop, path_len)) in next_hops {
            let (Some(&next_hop_peer_id), Some(&cost), Some(&dst_peer_id)) = (
                graph.node_weight(next_hop),
                costs.get(&dst),
                graph.node_weight(dst),
            ) else {
                continue;
            };
            map.insert(
                dst_peer_id,
                OspfNextHopInfo {
                    next_hop_peer_id,
                    path_latency: latency_of(cost).min(i32::MAX as u64) as i32,
                    path_len,
                },
            );
        }
        map
    }

    fn compute_next_hop_map_least_hop(
        graph: &PeerGraph,
        start_node: NodeIndex,
        version: Version,
    ) -> NextHopMap {
        // 单遍字典序 Dijkstra：优先避开 avoid_relay，再按跳数（退化/单向边加跳数惩罚），
        // 同跳数下选最低延迟。
        Self::compute_next_hop_map_with_cost(
            graph,
            start_node,
            version,
            "least-hop",
            |e| {
                let weight = *e.weight();
                let hop_cost = if weight.degraded {
                    1 + DEGRADED_EDGE_HOP_PENALTY
                } else {
                    1
                };
                HopLatencyCost {
                    avoid_relay_edges: u32::from(weight.avoid_relay),
                    hop_cost,
                    latency_cost: weight.latency_ms,
                }
            },
            |cost| cost.latency_cost,
        )
    }

    fn compute_next_hop_map_least_cost(
        graph: &PeerGraph,
        start_node: NodeIndex,
        version: Version,
        prev_map: Option<&NextHopMap>,
    ) -> NextHopMap {
        let mut map = Self::compute_next_hop_map_with_cost(
            graph,
            start_node,
            version,
            "least-cost",
            |e| {
                let weight = *e.weight();
                LeastCostKey {
                    avoid_relay_edges: u32::from(weight.avoid_relay),
                    degraded_edges: u32::from(weight.degraded),
                    latency_cost: weight.latency_ms,
                }
            },
            |cost| cost.latency_cost,
        );

        // 1-hop 直连 vs 多跳中继迟滞：避免微小延迟抖动把稳定直连频繁切到多跳中继。
        const DIRECT_HYSTERESIS_RATIO_DIVISOR: i32 = 4;
        const DIRECT_HYSTERESIS_MIN_MARGIN_MS: i32 = 20;
        if let Some(prev_map) = prev_map {
            let mut direct_edges =
                HashMap::with_capacity_and_hasher(16, RapidRandomState::default());
            for edge in graph.edges(start_node) {
                if let Some(&dst_peer_id) = graph.node_weight(edge.target()) {
                    let weight = *edge.weight();
                    // 仅对健康直连应用迟滞；退化/单向直连应立即切走。
                    if !weight.degraded {
                        let direct_lat = weight.latency_ms.min(i32::MAX as u64) as i32;
                        direct_edges.insert(dst_peer_id, direct_lat);
                    }
                }
            }

            for (&dst_peer_id, entry) in &mut map {
                if entry.path_len <= 1 {
                    continue;
                }
                let Some(prev) = prev_map.get(&dst_peer_id) else {
                    continue;
                };
                if prev.path_len != 1 || prev.next_hop_peer_id != dst_peer_id {
                    continue;
                }
                let Some(&direct_lat) = direct_edges.get(&dst_peer_id) else {
                    continue;
                };
                let margin = (direct_lat / DIRECT_HYSTERESIS_RATIO_DIVISOR)
                    .max(DIRECT_HYSTERESIS_MIN_MARGIN_MS);
                if entry.path_latency.saturating_add(margin) >= direct_lat {
                    *entry = OspfNextHopInfo {
                        next_hop_peer_id: dst_peer_id,
                        path_latency: direct_lat,
                        path_len: 1,
                    };
                }
            }
        }
        map
    }

    fn collect_avoid_direct_peers(
        graph: &PeerGraph,
        start_node: NodeIndex,
    ) -> HashSet<PeerId, RapidRandomState> {
        let mut avoid = HashSet::with_hasher(RapidRandomState::default());
        for edge in graph.edges(start_node) {
            if edge.weight().degraded
                && let Some(&dst_peer_id) = graph.node_weight(edge.target())
            {
                avoid.insert(dst_peer_id);
            }
        }
        avoid
    }

    fn build_full_data(
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        lookup: &OspfRouteSnapshotLookup<'_>,
        next_hop_map: NextHopMap,
        suppressed_peer_ids: HashSet<PeerId, RapidRandomState>,
        avoid_direct_peers: HashSet<PeerId, RapidRandomState>,
    ) -> OspfRouteTableData {
        let version = snapshot.version;
        let local_proxy_cidrs = lookup
            .peer_info(my_peer_id)
            .into_iter()
            .flat_map(|info| &info.proxy_cidrs)
            .filter_map(|cidr| cidr.parse::<IpCidr>().ok())
            .collect::<Vec<_>>();

        let reachable_cap = next_hop_map.len();
        let mut peer_infos =
            HashMap::with_capacity_and_hasher(reachable_cap, RapidRandomState::default());
        let mut ipv4_peer_id_map: HashMap<Ipv4Addr, PeerIdVersion, RapidRandomState> =
            HashMap::with_capacity_and_hasher(reachable_cap, RapidRandomState::default());
        let mut ipv6_peer_id_map: HashMap<Ipv6Addr, PeerIdVersion, RapidRandomState> =
            HashMap::with_capacity_and_hasher(reachable_cap, RapidRandomState::default());
        let mut cidr_peer_id_map = PrefixMap::new();
        let mut cidr_v6_peer_id_map = PrefixMap::new();

        // 按 PeerId 确定性遍历，同跳数代理 CIDR/IP 按 (path_len, path_latency, peer_id) 稳定决胜。
        let mut sorted_next_hops: Vec<(PeerId, &OspfNextHopInfo)> = next_hop_map
            .iter()
            .map(|(&peer_id, info)| (peer_id, info))
            .collect();
        sorted_next_hops.sort_unstable_by_key(|(peer_id, _)| *peer_id);

        for (peer_id, new_next_hop) in sorted_next_hops {
            if suppressed_peer_ids.contains(&peer_id) {
                continue;
            }
            let Some(info_ref) = lookup.peer_info(peer_id) else {
                continue;
            };
            let info = Arc::new(info_ref.clone());
            peer_infos.insert(peer_id, Arc::clone(&info));

            let peer_id_and_version = PeerIdVersion { peer_id, version };

            let is_new_peer_better = |old_peer: &PeerIdVersion| -> bool {
                if peer_id_and_version.version > old_peer.version {
                    return true;
                }
                if peer_id_and_version.peer_id == old_peer.peer_id {
                    return false;
                }
                let old_next_hop = if suppressed_peer_ids.contains(&old_peer.peer_id) {
                    None
                } else {
                    next_hop_map.get(&old_peer.peer_id)
                };
                old_next_hop.is_none_or(|old| {
                    (
                        new_next_hop.path_len,
                        new_next_hop.path_latency,
                        peer_id_and_version.peer_id,
                    ) < (old.path_len, old.path_latency, old_peer.peer_id)
                })
            };

            let upsert_ip = |map: &mut HashMap<Ipv4Addr, PeerIdVersion, RapidRandomState>,
                             addr: Ipv4Addr| {
                map.entry(addr)
                    .and_modify(|v| {
                        if is_new_peer_better(v) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            };
            let upsert_ipv6 = |map: &mut HashMap<Ipv6Addr, PeerIdVersion, RapidRandomState>,
                               addr: Ipv6Addr| {
                map.entry(addr)
                    .and_modify(|v| {
                        if is_new_peer_better(v) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            };

            if let Some(ipv4_addr) = info.ipv4_addr {
                upsert_ip(&mut ipv4_peer_id_map, ipv4_addr.into());
            }
            if let Some(ipv6_addr) = info.ipv6_addr.and_then(|x| x.address) {
                upsert_ipv6(&mut ipv6_peer_id_map, ipv6_addr.into());
            }
            if let Some(ipv6_addr) = info
                .ipv6_public_addr_lease
                .as_ref()
                .and_then(|addr| addr.address)
            {
                upsert_ipv6(&mut ipv6_peer_id_map, ipv6_addr.into());
            }

            for cidr in &info.proxy_cidrs {
                let Ok(cidr) = cidr.parse::<IpCidr>() else {
                    tracing::warn!("invalid proxy cidr: {:?}, from peer: {:?}", cidr, peer_id);
                    continue;
                };

                if peer_id != my_peer_id
                    && local_proxy_cidrs
                        .iter()
                        .any(|local_cidr| cidr_is_subset(&cidr, local_cidr))
                {
                    tracing::debug!(
                        ?peer_id,
                        ?my_peer_id,
                        ?local_proxy_cidrs,
                        ?cidr,
                        "skip remote proxy cidr covered by local announced proxy cidr while building route table"
                    );
                    continue;
                }
                match cidr {
                    IpCidr::V4(cidr) => {
                        cidr_peer_id_map
                            .entry(cidr)
                            .and_modify(|e| {
                                // 本节点也拥有该网段时，优先保留本节点标识，以便检测转发环路。
                                if peer_id == my_peer_id || is_new_peer_better(e) {
                                    *e = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }

                    IpCidr::V6(cidr) => {
                        cidr_v6_peer_id_map
                            .entry(cidr)
                            .and_modify(|e| {
                                // 本节点也拥有该网段时，优先保留本节点标识，以便检测转发环路。
                                if peer_id == my_peer_id || is_new_peer_better(e) {
                                    *e = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                }
                tracing::debug!(
                    "add cidr: {:?} to peer: {:?}, my peer id: {:?}",
                    cidr,
                    peer_id,
                    my_peer_id
                );
            }
        }

        OspfRouteTableData {
            peer_infos,
            next_hop_map,
            suppressed_peer_ids,
            avoid_direct_peers,
            ipv4_peer_id_map,
            ipv6_peer_id_map,
            cidr_peer_id_map,
            cidr_v6_peer_id_map,
            version,
        }
    }

    fn publish_data(&self, next: OspfRouteTableData) {
        let _guard = self.build_lock.lock();
        if self.data.load().version <= next.version {
            self.data.store(Arc::new(next));
        }
    }

    fn prepare_snapshot_graph<'a, T: RouteCostCalculatorInterface>(
        my_peer_id: PeerId,
        snapshot: &'a OspfRouteSnapshot,
        cost_calc: &T,
    ) -> (
        OspfRouteSnapshotLookup<'a>,
        Option<(PeerGraph, NodeIndex)>,
        HashSet<PeerId, RapidRandomState>,
    ) {
        let lookup = snapshot.lookup();
        let (graph, start_node) =
            Self::build_peer_graph_from_snapshot(my_peer_id, snapshot, &lookup, cost_calc);
        let suppressed: HashSet<PeerId, RapidRandomState> =
            snapshot.suppressed_peer_ids.iter().copied().collect();

        if graph.node_count() == 0 || start_node == NodeIndex::end() {
            if graph.node_count() == 0 {
                tracing::warn!("no peer in graph, cannot build next hop map");
            } else {
                tracing::warn!(
                    ?my_peer_id,
                    version = snapshot.version,
                    "my peer id is missing in graph, skip next-hop rebuild this round"
                );
            }
            return (lookup, None, suppressed);
        }
        (lookup, Some((graph, start_node)), suppressed)
    }

    pub fn build_dual_from_snapshot<T: RouteCostCalculatorInterface>(
        &self,
        cost_table: &Self,
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        cost_calc: &T,
    ) {
        let (lookup, graph_and_start, suppressed) =
            Self::prepare_snapshot_graph(my_peer_id, snapshot, cost_calc);
        let Some((graph, start_node)) = graph_and_start else {
            self.publish_data(OspfRouteTableData {
                suppressed_peer_ids: suppressed.clone(),
                version: snapshot.version,
                ..OspfRouteTableData::default()
            });
            cost_table.publish_data(OspfRouteTableData {
                suppressed_peer_ids: suppressed,
                version: snapshot.version,
                ..OspfRouteTableData::default()
            });
            return;
        };

        let prev_cost_data = cost_table.data.load();
        let least_hop_map =
            Self::compute_next_hop_map_least_hop(&graph, start_node, snapshot.version);
        let least_cost_map = Self::compute_next_hop_map_least_cost(
            &graph,
            start_node,
            snapshot.version,
            Some(&prev_cost_data.next_hop_map),
        );

        let avoid_direct_peers = Self::collect_avoid_direct_peers(&graph, start_node);
        let full_data = Self::build_full_data(
            my_peer_id,
            snapshot,
            &lookup,
            least_hop_map,
            suppressed.clone(),
            avoid_direct_peers,
        );
        // `route_table_with_cost` 仅用于查询 `LeastCost` 下一跳，无需重复构建节点信息、IP 和 CIDR 索引。
        let cost_only_data = OspfRouteTableData {
            next_hop_map: least_cost_map,
            suppressed_peer_ids: suppressed,
            version: snapshot.version,
            ..OspfRouteTableData::default()
        };

        self.publish_data(full_data);
        cost_table.publish_data(cost_only_data);
    }

    #[cfg(test)]
    pub fn build_from_snapshot<T: RouteCostCalculatorInterface>(
        &self,
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        policy: NextHopPolicy,
        cost_calc: &T,
    ) {
        let (lookup, graph_and_start, suppressed) =
            Self::prepare_snapshot_graph(my_peer_id, snapshot, cost_calc);
        let Some((graph, start_node)) = graph_and_start else {
            self.publish_data(OspfRouteTableData {
                suppressed_peer_ids: suppressed,
                version: snapshot.version,
                ..OspfRouteTableData::default()
            });
            return;
        };

        let next_hop_map = if matches!(policy, NextHopPolicy::LeastHop) {
            Self::compute_next_hop_map_least_hop(&graph, start_node, snapshot.version)
        } else {
            let prev = self.data.load();
            Self::compute_next_hop_map_least_cost(
                &graph,
                start_node,
                snapshot.version,
                Some(&prev.next_hop_map),
            )
        };

        let avoid_direct_peers = Self::collect_avoid_direct_peers(&graph, start_node);
        let full_data = Self::build_full_data(
            my_peer_id,
            snapshot,
            &lookup,
            next_hop_map,
            suppressed,
            avoid_direct_peers,
        );
        self.publish_data(full_data);
    }

    pub fn get_peer_id_for_proxy(&self, ip: &IpAddr) -> Option<PeerId> {
        let data = self.data.load();
        match ip {
            IpAddr::V4(ipv4) => data
                .cidr_peer_id_map
                .get_lpm(&Ipv4Cidr::new_host(*ipv4))
                .map(|x| x.1.peer_id),
            IpAddr::V6(ipv6) => data
                .cidr_v6_peer_id_map
                .get_lpm(&Ipv6Cidr::new_host(*ipv6))
                .map(|x| x.1.peer_id),
        }
    }

    pub fn list_routes(
        &self,
        my_peer_id: PeerId,
        route_table_with_cost: &Self,
    ) -> Vec<CoreRouteInfo> {
        let data = self.data.load();
        let cost_data = route_table_with_cost.data.load();
        let mut routes = Vec::with_capacity(data.peer_infos.len());
        for (&peer_id, info) in &data.peer_infos {
            if peer_id == my_peer_id {
                continue;
            }
            let Some(next_hop_peer) = data.get_next_hop(peer_id) else {
                continue;
            };
            let next_hop_peer_latency_first = cost_data.get_next_hop(peer_id);
            let mut route: CoreRouteInfo = (**info).clone().into();
            route.next_hop_peer_id = next_hop_peer.next_hop_peer_id;
            route.cost = next_hop_peer.path_len as i32;
            route.path_latency = next_hop_peer.path_latency;

            route.next_hop_peer_id_latency_first =
                next_hop_peer_latency_first.map(|x| x.next_hop_peer_id);
            route.cost_latency_first = next_hop_peer_latency_first.map(|x| x.path_len as i32);
            route.path_latency_latency_first = next_hop_peer_latency_first.map(|x| x.path_latency);

            route.feature_flag = info.feature_flag;

            routes.push(route);
        }
        routes
    }

    pub fn list_proxy_cidrs_excluding(&self, peer_id: PeerId) -> BTreeSet<Ipv4Cidr> {
        self.data
            .load()
            .cidr_peer_id_map
            .iter()
            .filter(|(_, pv)| pv.peer_id != peer_id)
            .map(|(cidr, _)| cidr)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::route::DefaultRouteCostCalculator;

    fn peer(peer_id: PeerId) -> OspfPeerInfo {
        OspfPeerInfo {
            peer_id,
            info: RoutePeerInfo {
                peer_id,
                version: 1,
                ..Default::default()
            },
        }
    }

    fn connected(
        peer_id: PeerId,
        connected_peers: impl IntoIterator<Item = PeerId>,
    ) -> OspfPeerConnInfo {
        OspfPeerConnInfo {
            peer_id,
            connected_peers: connected_peers.into_iter().collect(),
        }
    }

    #[test]
    fn repeated_avoid_relay_penalties_preserve_routes_and_latency() {
        let mut source = peer(1);
        let mut non_relay = peer(2);
        for peer in [&mut source, &mut non_relay] {
            peer.info
                .feature_flag
                .get_or_insert_default()
                .avoid_relay_data = true;
        }
        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![source, non_relay, peer(3), peer(4), peer(5)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [4, 5]),
                connected(3, [4]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };

        for policy in [NextHopPolicy::LeastCost, NextHopPolicy::LeastHop] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot, policy, &DefaultRouteCostCalculator);

            assert_eq!(table.get_next_hop(2).unwrap().next_hop_peer_id, 2);
            assert_eq!(table.get_next_hop(4).unwrap().next_hop_peer_id, 3);
            // 节点 5 只能经节点 2 到达，两次惩罚均与延迟无关。
            let forced = table.get_next_hop(5).unwrap();
            assert_eq!((forced.next_hop_peer_id, forced.path_latency), (2, 2));
        }
    }

    #[test]
    fn builds_next_hop_and_proxy_lookup_from_snapshot() {
        let mut remote_proxy_peer = peer(3);
        remote_proxy_peer
            .info
            .proxy_cidrs
            .push("10.10.0.0/16".into());

        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), remote_proxy_peer],
            conn_map: vec![connected(1, [2]), connected(2, [1, 3]), connected(3, [2])],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };

        let table = OspfRouteTable::new();
        table.build_from_snapshot(
            1,
            &snapshot,
            NextHopPolicy::LeastHop,
            &DefaultRouteCostCalculator,
        );

        let next_hop = table.get_next_hop(3).unwrap();
        assert_eq!(next_hop.next_hop_peer_id, 2);
        assert_eq!(next_hop.path_len, 2);
        assert_eq!(
            table.get_peer_id_for_proxy(&"10.10.1.1".parse::<IpAddr>().unwrap()),
            Some(3)
        );
    }

    #[test]
    fn asymmetric_direct_edge_fails_over_to_relay_but_stays_reachable_alone() {
        // 场景 1：存在健康中继 3，2 已单向摘除 1（半边黑洞），应立即切至中继 3。
        let snapshot_with_relay = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), peer(3)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [3]),
                connected(3, [1, 2]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };
        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot_with_relay, policy, &DefaultRouteCostCalculator);
            assert!(table.should_avoid_direct(2));
            assert!(!table.should_avoid_direct(3));
            let next = table.get_next_hop(2).unwrap();
            assert_eq!(next.next_hop_peer_id, 3);
            assert_eq!(next.path_len, 2);
        }

        // 场景 2：无中继可用时，单向边仅降权而非删除，保持可达。
        let snapshot_alone = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), peer(4)],
            conn_map: vec![connected(1, [2]), connected(2, [4]), connected(4, [2])],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };
        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot_alone, policy, &DefaultRouteCostCalculator);
            let next = table.get_next_hop(2).unwrap();
            assert_eq!(next.next_hop_peer_id, 2);
            assert_eq!(next.path_len, 1);
        }
    }

    #[test]
    fn peer_relay_projected_asymmetric_edge_is_not_penalized_as_blackhole() {
        let credential_peer = |peer_id: PeerId| {
            let mut info = peer(peer_id);
            info.info.feature_flag = Some(crate::proto::common::PeerFeatureFlag {
                is_credential_peer: true,
                ..Default::default()
            });
            info
        };

        // 1=source(cred), 2=admin(non-cred), 3=relay(cred), 4=target(cred)
        // relay 不再覆盖 target 后，admin 恢复通告 admin->target，但仍因 relay<->source
        // 隐藏 admin->source；source 应通过 admin 两跳到达 target，而非绕行 relay 三跳。
        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![
                credential_peer(1),
                peer(2),
                credential_peer(3),
                credential_peer(4),
            ],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [3, 4]),
                connected(3, [1, 2]),
                connected(4, [2]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };

        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot, policy, &DefaultRouteCostCalculator);
            assert!(!table.should_avoid_direct(2));
            let to_target = table.get_next_hop(4).unwrap();
            assert_eq!(to_target.next_hop_peer_id, 2);
            assert_eq!(to_target.path_len, 2);
        }

        // 若 relay 未覆盖 source（即非凭证中继投影，例如非凭证节点 3 中继），
        // 真实半边黑洞仍应立即惩罚直连并切走。
        let non_credential_relay_snapshot = OspfRouteSnapshot {
            peer_infos: vec![credential_peer(1), peer(2), peer(3), credential_peer(4)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [3, 4]),
                connected(3, [1, 2]),
                connected(4, [2]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };

        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(
                1,
                &non_credential_relay_snapshot,
                policy,
                &DefaultRouteCostCalculator,
            );
            assert!(table.should_avoid_direct(2));
            let to_target = table.get_next_hop(4).unwrap();
            assert_eq!(to_target.next_hop_peer_id, 3);
            assert_eq!(to_target.path_len, 3);
        }
    }

    #[test]
    fn degraded_local_direct_edge_bypasses_hysteresis_while_healthy_high_rtt_stays_direct() {
        struct CustomCost {
            direct_latency: i32,
            relay_leg_latency: i32,
            direct_degraded: bool,
        }
        impl RouteCostCalculatorInterface for CustomCost {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if (src == 1 && dst == 2) || (src == 2 && dst == 1) {
                    self.direct_latency
                } else {
                    self.relay_leg_latency
                }
            }
            fn is_edge_degraded(&self, src: PeerId, dst: PeerId) -> bool {
                self.direct_degraded && src == 1 && dst == 2
            }
        }

        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), peer(3)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [1, 3]),
                connected(3, [1, 2]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            version: 1,
        };

        // 健康高延迟直连（550ms，无退化）在 LeastHop 与带迟滞的 LeastCost（中继 500ms）下都保持直连。
        let healthy_high_rtt_init = CustomCost {
            direct_latency: 550,
            relay_leg_latency: 300,
            direct_degraded: false,
        };
        let healthy_high_rtt_relay_500 = CustomCost {
            direct_latency: 550,
            relay_leg_latency: 250,
            direct_degraded: false,
        };
        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot, policy.clone(), &healthy_high_rtt_init);
            assert_eq!(table.get_next_hop(2).unwrap().next_hop_peer_id, 2);

            let mut next_snapshot = snapshot.clone();
            next_snapshot.version = 2;
            table.build_from_snapshot(1, &next_snapshot, policy, &healthy_high_rtt_relay_500);
            assert_eq!(table.get_next_hop(2).unwrap().next_hop_peer_id, 2);
        }

        // 先建立健康直连（10ms），随后直连退化（如高丢包/试用中）：即使直连历史延迟更低且存在迟滞，也应立即切中继 3。
        let healthy_direct = CustomCost {
            direct_latency: 10,
            relay_leg_latency: 15,
            direct_degraded: false,
        };
        let degraded_direct = CustomCost {
            direct_latency: 10,
            relay_leg_latency: 15,
            direct_degraded: true,
        };
        for policy in [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost] {
            let table = OspfRouteTable::new();
            table.build_from_snapshot(1, &snapshot, policy.clone(), &healthy_direct);
            assert!(!table.should_avoid_direct(2));
            assert_eq!(table.get_next_hop(2).unwrap().next_hop_peer_id, 2);

            let mut next_snapshot = snapshot.clone();
            next_snapshot.version = 2;
            table.build_from_snapshot(1, &next_snapshot, policy, &degraded_direct);
            assert!(table.should_avoid_direct(2));
            let next = table.get_next_hop(2).unwrap();
            assert_eq!(next.next_hop_peer_id, 3);
            assert_eq!(next.path_len, 2);
            assert_eq!(next.path_latency, 30);
        }
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_ospf_rebuild_64_peers() {
        let n = 64u32;
        let mut peer_infos = Vec::with_capacity(n as usize);
        let mut conn_map = Vec::with_capacity(n as usize);
        for id in 1..=n {
            let mut p = peer(id);
            p.info.ipv4_addr = Some(crate::proto::common::Ipv4Addr {
                addr: u32::from(std::net::Ipv4Addr::new(10, 144, 0, id as u8)),
            });
            if id % 8 == 0 {
                p.info.proxy_cidrs.push(format!("172.16.{id}.0/24"));
            }
            peer_infos.push(p);
            let mut neighbors = Vec::new();
            for step in [1, 2, 7] {
                let nb = ((id - 1 + step) % n) + 1;
                if nb != id {
                    neighbors.push(nb);
                }
            }
            conn_map.push(connected(id, neighbors));
        }
        let table = OspfRouteTable::new();
        let mut version = 1u32;

        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..500 {
                let snapshot = OspfRouteSnapshot {
                    peer_infos: peer_infos.clone(),
                    conn_map: conn_map.clone(),
                    suppressed_peer_ids: BTreeSet::new(),
                    version,
                };
                version = version.wrapping_add(1);
                table.build_from_snapshot(
                    1,
                    &snapshot,
                    NextHopPolicy::LeastHop,
                    &DefaultRouteCostCalculator,
                );
            }
            if sample > 0 {
                println!(
                    "ospf_rebuild_64_peers_ns {}",
                    start.elapsed().as_nanos() / 500
                );
            }
        }

        for sample in 0..10 {
            let start = std::time::Instant::now();
            let mut hits = 0usize;
            for i in 0..200_000u32 {
                let dst = (i % (n - 1)) + 2;
                if table.get_next_hop(dst).is_some() {
                    hits += 1;
                }
            }
            assert_eq!(std::hint::black_box(hits), 200_000);
            if sample > 0 {
                println!(
                    "ospf_lookup_next_hop_ns {}",
                    start.elapsed().as_nanos() / 200_000
                );
            }
        }
    }
}
