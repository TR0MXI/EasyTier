//! 根据版本化拓扑快照计算下一跳，并建立虚拟地址和代理网段索引。

use arc_swap::ArcSwap;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use dashmap::DashMap;
use petgraph::{
    Directed,
    algo::dijkstra,
    graph::{Graph, NodeIndex},
    visit::{EdgeRef, IntoNodeReferences},
};
use prefix_trie::PrefixMap;
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use super::{AtomicVersion, Version, cidr_is_subset};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    peers::{
        route::{NextHopPolicy, RouteCostCalculatorInterface, graph_algo::dijkstra_with_first_hop},
        util::shrink_dashmap,
    },
    proto::{
        common::NatType,
        core_peer::peer::Route as CoreRouteInfo,
        peer_rpc::{PeerIdVersion, RoutePeerInfo},
    },
};

// 两条受惩罚的边相加可能超过 u32 的范围。
const AVOID_RELAY_COST: u64 = i32::MAX as u64;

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
        OspfRouteSnapshotLookup {
            peer_infos: self
                .peer_infos
                .iter()
                .map(|entry| (entry.peer_id, &entry.info))
                .collect(),
            conn_map: self
                .conn_map
                .iter()
                .map(|entry| (entry.peer_id, entry))
                .collect(),
        }
    }
}

struct OspfRouteSnapshotLookup<'a> {
    peer_infos: HashMap<PeerId, &'a RoutePeerInfo>,
    conn_map: HashMap<PeerId, &'a OspfPeerConnInfo>,
}

impl OspfRouteSnapshotLookup<'_> {
    fn peer_info(&self, peer_id: PeerId) -> Option<&RoutePeerInfo> {
        self.peer_infos.get(&peer_id).copied()
    }

    fn connected_peers<T: FromIterator<PeerId>>(&self, peer_id: PeerId) -> Option<T> {
        self.conn_map
            .get(&peer_id)
            .map(|entry| entry.connected_peers.iter().copied().collect())
    }

    fn get_avoid_relay_data(&self, peer_id: PeerId) -> bool {
        // 配置为避免中继时，为所有出边设置较高的代价。
        self.peer_info(peer_id)
            .and_then(|x| x.feature_flag)
            .map(|x| x.avoid_relay_data)
            .unwrap_or_default()
    }
}

type PeerGraph = Graph<PeerId, u64, Directed>;
type PeerIdToNodeIdxMap = HashMap<PeerId, NodeIndex>;

#[derive(Debug, Clone, Copy)]
pub(super) struct OspfNextHopInfo {
    pub next_hop_peer_id: PeerId,
    pub path_latency: i32,
    pub path_len: usize, // 路径包含起点和终点。
    pub version: Version,
}

type NextHopMap = DashMap<PeerId, OspfNextHopInfo>;

// 由同步状态的快照计算，用于查找下一跳。
#[derive(Debug)]
pub(super) struct OspfRouteTable {
    peer_infos: DashMap<PeerId, RoutePeerInfo>,
    next_hop_map: NextHopMap,
    suppressed_peer_ids: DashMap<PeerId, ()>,
    ipv4_peer_id_map: DashMap<Ipv4Addr, PeerIdVersion>,
    ipv6_peer_id_map: DashMap<Ipv6Addr, PeerIdVersion>,
    cidr_peer_id_map: ArcSwap<PrefixMap<Ipv4Cidr, PeerIdVersion>>,
    cidr_v6_peer_id_map: ArcSwap<PrefixMap<Ipv6Cidr, PeerIdVersion>>,
    next_hop_map_version: AtomicVersion,
}

impl OspfRouteTable {
    pub fn new() -> Self {
        OspfRouteTable {
            peer_infos: DashMap::with_shard_amount(small_map_shard_amount()),
            next_hop_map: DashMap::with_shard_amount(small_map_shard_amount()),
            suppressed_peer_ids: DashMap::with_shard_amount(small_map_shard_amount()),
            ipv4_peer_id_map: DashMap::with_shard_amount(small_map_shard_amount()),
            ipv6_peer_id_map: DashMap::with_shard_amount(small_map_shard_amount()),
            cidr_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            cidr_v6_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            next_hop_map_version: AtomicVersion::new(),
        }
    }

    pub fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        if self.suppressed_peer_ids.contains_key(&dst_peer_id) {
            return None;
        }
        self.get_topology_next_hop(dst_peer_id)
    }

    pub fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        let cur_version = self.next_hop_map_version.get();
        self.next_hop_map.get(&dst_peer_id).and_then(|x| {
            if x.version >= cur_version {
                Some(*x)
            } else {
                None
            }
        })
    }

    pub fn peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_next_hop(peer_id).is_some()
    }

    pub fn topology_peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_topology_next_hop(peer_id).is_some()
    }

    pub fn get_udp_nat_type(&self, peer_id: PeerId) -> Option<NatType> {
        self.peer_infos
            .get(&peer_id)
            .map(|x| NatType::try_from(x.udp_nat_type).unwrap_or_default())
    }

    pub fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.peer_infos.get(&peer_id).map(|x| x.clone())
    }

    pub fn get_peer_id_by_ipv4(&self, ipv4_addr: &Ipv4Addr) -> Option<PeerId> {
        self.ipv4_peer_id_map.get(ipv4_addr).map(|p| p.peer_id)
    }

    pub fn get_peer_id_by_ipv6(&self, ipv6_addr: &Ipv6Addr) -> Option<PeerId> {
        self.ipv6_peer_id_map.get(ipv6_addr).map(|p| p.peer_id)
    }

    fn sync_suppressed_peer_ids(&self, snapshot: &OspfRouteSnapshot) {
        self.suppressed_peer_ids
            .retain(|peer_id, _| snapshot.suppressed_peer_ids.contains(peer_id));
        for peer_id in &snapshot.suppressed_peer_ids {
            self.suppressed_peer_ids.insert(*peer_id, ());
        }
    }

    // 返回拓扑图和代表本节点的起点索引。
    fn build_peer_graph_from_snapshot<T: RouteCostCalculatorInterface>(
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        lookup: &OspfRouteSnapshotLookup<'_>,
        cost_calc: &T,
    ) -> (PeerGraph, NodeIndex) {
        let mut graph: PeerGraph = PeerGraph::new();

        let mut start_node_idx = None;
        let mut peer_id_to_node_index = PeerIdToNodeIdxMap::new();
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

        for (&src_peer_id, src_node_idx) in &peer_id_to_node_index {
            if src_peer_id != my_peer_id && snapshot.suppressed_peer_ids.contains(&src_peer_id) {
                continue;
            }
            let connected_peers: BTreeSet<_> =
                lookup.connected_peers(src_peer_id).unwrap_or_default();

            // 对要求避免中继的节点提高所有出边的代价。
            let peer_avoid_relay_data = lookup.get_avoid_relay_data(src_peer_id);

            for dst_peer_id in connected_peers.iter() {
                let Some(dst_node_idx) = peer_id_to_node_index.get(dst_peer_id) else {
                    continue;
                };

                let mut cost = cost_calc.calculate_cost(src_peer_id, *dst_peer_id) as u64;
                if peer_avoid_relay_data {
                    cost += AVOID_RELAY_COST;
                }

                graph.add_edge(*src_node_idx, *dst_node_idx, cost);
            }
        }

        (
            graph,
            start_node_idx.expect("my_peer_id is always inserted into route graph"),
        )
    }

    pub fn clean_expired_route_info(&self) {
        let cur_version = self.next_hop_map_version.get();
        self.next_hop_map.retain(|_, v| {
            // 移除不可达节点的下一跳。
            v.version >= cur_version
        });
        self.peer_infos.retain(|k, _| {
            // 移除无法转发到的节点信息。
            self.peer_reachable(*k)
        });
        self.ipv4_peer_id_map.retain(|_, v| {
            // 移除无法转发到的节点的 IPv4 地址映射。
            self.peer_reachable(v.peer_id)
        });
        self.ipv6_peer_id_map.retain(|_, v| {
            // 移除无法转发到的节点的 IPv6 地址映射。
            self.peer_reachable(v.peer_id)
        });

        shrink_dashmap(&self.peer_infos, None);
        shrink_dashmap(&self.next_hop_map, None);
        shrink_dashmap(&self.suppressed_peer_ids, None);
        shrink_dashmap(&self.ipv4_peer_id_map, None);
        shrink_dashmap(&self.ipv6_peer_id_map, None);
    }

    fn gen_next_hop_map_with_least_hop(
        &self,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-hop route rebuild"
            );
            return;
        }
        let normalize_edge_cost = |e: petgraph::graph::EdgeReference<u64>| {
            if *e.weight() >= AVOID_RELAY_COST {
                AVOID_RELAY_COST + 1
            } else {
                1
            }
        };
        // 首次运行 Dijkstra 算法，计算最少跳数。
        let path_len_map = dijkstra(graph, *start_node, None, normalize_edge_cost);

        // 构建仅包含最短跳数路径上的边和需要避免中继的边的子图。
        let mut subgraph: PeerGraph = PeerGraph::new();
        let mut start_node_idx = None;
        for (node_idx, peer_id) in graph.node_references() {
            let new_node_idx = subgraph.add_node(*peer_id);
            if node_idx == *start_node {
                start_node_idx = Some(new_node_idx);
            }
        }

        for edge in graph.edge_references() {
            let (src, tgt) = graph
                .edge_endpoints(edge.id())
                .expect("edge from graph.edge_references exists in graph");
            let Some(src_path_len) = path_len_map.get(&src) else {
                continue;
            };
            let Some(tgt_path_len) = path_len_map.get(&tgt) else {
                continue;
            };
            if *src_path_len + normalize_edge_cost(edge) == *tgt_path_len {
                subgraph.add_edge(src, tgt, *edge.weight());
            }
        }

        // 再对子图运行 Dijkstra 算法，从最少跳数的路径中选取代价最低者。
        if let Some(start_node_idx) = start_node_idx {
            self.gen_next_hop_map_with_least_cost(&subgraph, &start_node_idx, version);
        }
    }

    fn gen_next_hop_map_with_least_cost(
        &self,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-cost route rebuild"
            );
            return;
        }
        let (costs, next_hops) = dijkstra_with_first_hop(graph, *start_node, |e| *e.weight());

        for (dst, (next_hop, path_len)) in next_hops.iter() {
            let Some(&next_hop_peer_id) = graph.node_weight(*next_hop) else {
                continue;
            };
            let Some(&cost) = costs.get(dst) else {
                continue;
            };
            let Some(&dst_peer_id) = graph.node_weight(*dst) else {
                continue;
            };
            let info = OspfNextHopInfo {
                next_hop_peer_id,
                path_latency: (cost % AVOID_RELAY_COST) as i32,
                path_len: *path_len,
                version,
            };
            self.next_hop_map
                .entry(dst_peer_id)
                .and_modify(|x| {
                    if x.version < version {
                        *x = info;
                    }
                })
                .or_insert(info);
        }

        self.next_hop_map_version.set_if_larger(version);
    }

    pub fn build_from_snapshot<T: RouteCostCalculatorInterface>(
        &self,
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        policy: NextHopPolicy,
        cost_calc: &T,
    ) {
        let version = snapshot.version;
        self.sync_suppressed_peer_ids(snapshot);
        let lookup = snapshot.lookup();

        let local_proxy_cidrs = lookup
            .peer_info(my_peer_id)
            .into_iter()
            .flat_map(|info| &info.proxy_cidrs)
            .filter_map(|cidr| cidr.parse::<IpCidr>().ok())
            .collect::<Vec<_>>();

        // 建立下一跳映射。
        let (graph, start_node) =
            Self::build_peer_graph_from_snapshot(my_peer_id, snapshot, &lookup, cost_calc);

        if graph.node_count() == 0 {
            tracing::warn!("no peer in graph, cannot build next hop map");
            self.next_hop_map_version.set_if_larger(version);
            self.clean_expired_route_info();
            return;
        }
        if start_node == NodeIndex::end() {
            tracing::warn!(
                ?my_peer_id,
                version,
                "my peer id is missing in graph, skip next-hop rebuild this round"
            );
            self.next_hop_map_version.set_if_larger(version);
            self.clean_expired_route_info();
            return;
        }

        if matches!(policy, NextHopPolicy::LeastHop) {
            self.gen_next_hop_map_with_least_hop(&graph, &start_node, version);
        } else {
            self.gen_next_hop_map_with_least_cost(&graph, &start_node, version);
        };

        let mut new_cidr_prefix_trie = PrefixMap::new();
        let mut new_cidr_v6_prefix_trie = PrefixMap::new();

        // 只为可达节点建立节点信息、IP 地址和代理网段索引。
        for item in self.next_hop_map.iter() {
            if item.version < version {
                // 下一跳记录已过期，该节点当前不可达。
                continue;
            }

            let peer_id = item.key();
            if !self.peer_reachable(*peer_id) {
                continue;
            }

            let Some(info) = lookup.peer_info(*peer_id).cloned() else {
                continue;
            };

            self.peer_infos.insert(*peer_id, info.clone());

            let peer_id_and_version = PeerIdVersion {
                peer_id: *peer_id,
                version,
            };

            let is_new_peer_better = |old_peer: &PeerIdVersion| -> bool {
                if peer_id_and_version.version > old_peer.version {
                    return true;
                }
                if peer_id_and_version.peer_id == old_peer.peer_id {
                    return false;
                }
                let old_next_hop = self.get_next_hop(old_peer.peer_id);
                let new_next_hop = item.value();
                old_next_hop.is_none_or(|old| new_next_hop.path_len < old.path_len)
            };

            if let Some(ipv4_addr) = info.ipv4_addr {
                self.ipv4_peer_id_map
                    .entry(ipv4_addr.into())
                    .and_modify(|v| {
                        if is_new_peer_better(v) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            if let Some(ipv6_addr) = info.ipv6_addr.and_then(|x| x.address) {
                self.ipv6_peer_id_map
                    .entry(ipv6_addr.into())
                    .and_modify(|v| {
                        if is_new_peer_better(v) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            if let Some(ipv6_addr) = info
                .ipv6_public_addr_lease
                .as_ref()
                .and_then(|addr| addr.address)
            {
                self.ipv6_peer_id_map
                    .entry(ipv6_addr.into())
                    .and_modify(|v| {
                        if is_new_peer_better(v) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            for cidr in info.proxy_cidrs.iter() {
                let Ok(cidr) = cidr.parse::<IpCidr>() else {
                    tracing::warn!("invalid proxy cidr: {:?}, from peer: {:?}", cidr, peer_id);
                    continue;
                };

                if *peer_id != my_peer_id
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
                        new_cidr_prefix_trie
                            .entry(cidr)
                            .and_modify(|e| {
                                // 本节点也拥有该网段时，优先保留本节点标识，以便检测转发环路。
                                if *peer_id == my_peer_id || is_new_peer_better(e) {
                                    *e = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }

                    IpCidr::V6(cidr) => {
                        new_cidr_v6_prefix_trie
                            .entry(cidr)
                            .and_modify(|e| {
                                // 本节点也拥有该网段时，优先保留本节点标识，以便检测转发环路。
                                if *peer_id == my_peer_id || is_new_peer_better(e) {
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

        self.cidr_peer_id_map.store(Arc::new(new_cidr_prefix_trie));
        self.cidr_v6_peer_id_map
            .store(Arc::new(new_cidr_v6_prefix_trie));
        tracing::trace!(
            my_peer_id = my_peer_id,
            cidrs = ?self.cidr_peer_id_map.load(),
            cidrs_v6 = ?self.cidr_v6_peer_id_map.load(),
            "update peer cidr map"
        );
        self.clean_expired_route_info();
    }

    pub fn get_peer_id_for_proxy(&self, ip: &IpAddr) -> Option<PeerId> {
        match ip {
            IpAddr::V4(ipv4) => self
                .cidr_peer_id_map
                .load()
                .get_lpm(&Ipv4Cidr::new_host(*ipv4))
                .map(|x| x.1.peer_id),
            IpAddr::V6(ipv6) => self
                .cidr_v6_peer_id_map
                .load()
                .get_lpm(&Ipv6Cidr::new_host(*ipv6))
                .map(|x| x.1.peer_id),
        }
    }

    pub fn list_routes(
        &self,
        my_peer_id: PeerId,
        route_table_with_cost: &Self,
    ) -> Vec<CoreRouteInfo> {
        let mut routes = Vec::new();
        for item in self.peer_infos.iter() {
            if *item.key() == my_peer_id {
                continue;
            }
            let Some(next_hop_peer) = self.get_next_hop(*item.key()) else {
                continue;
            };
            let next_hop_peer_latency_first = route_table_with_cost.get_next_hop(*item.key());
            let mut route: CoreRouteInfo = item.value().clone().into();
            route.next_hop_peer_id = next_hop_peer.next_hop_peer_id;
            route.cost = next_hop_peer.path_len as i32;
            route.path_latency = next_hop_peer.path_latency;

            route.next_hop_peer_id_latency_first =
                next_hop_peer_latency_first.map(|x| x.next_hop_peer_id);
            route.cost_latency_first = next_hop_peer_latency_first.map(|x| x.path_len as i32);
            route.path_latency_latency_first = next_hop_peer_latency_first.map(|x| x.path_latency);

            route.feature_flag = item.feature_flag;

            routes.push(route);
        }
        routes
    }

    pub fn list_proxy_cidrs_excluding(&self, peer_id: PeerId) -> BTreeSet<Ipv4Cidr> {
        self.cidr_peer_id_map
            .load()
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
