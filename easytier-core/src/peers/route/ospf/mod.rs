//! 通过节点 RPC 同步链路状态，并由拓扑快照构建 OSPF 路由表。

mod synced_route_info;
use crate::peers::context::PeerStunInfoSource;
use synced_route_info::SyncedRouteInfo;
mod sync_session;
use sync_session::{SessionId, SyncRequestSnapshot, SyncRouteSession};
mod service;
use service::PeerRouteServiceImpl;
mod exchange;
mod session_manager;
use session_manager::RouteSessionManager;
mod peer_route;
pub use peer_route::PeerRoute;
mod table;
use table::{OspfPeerConnInfo, OspfPeerInfo, OspfRouteSnapshot, OspfRouteTable};

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use crate::foundation::time::Instant;
use atomic_shim::AtomicU64;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Inet};
use crossbeam_utils::atomic::AtomicCell;
use dashmap::DashMap;
use ordered_hash_map::OrderedHashMap;
use parking_lot::{RwLock, lock_api::RwLockUpgradableReadGuard};
use prost::Message;
use tokio::{
    select,
    sync::{Mutex, RwLock as AsyncRwLock},
    task::{JoinHandle, JoinSet},
};

use crate::{
    config::PeerId,
    config::peers::PeerGroupIdentity,
    foundation::small_map_shard_amount,
    peers::{
        context::{
            CorePeerContext, NetworkIdentity as CoreNetworkIdentity, PeerContextEvent,
            PeerSettings, TrustedKeyMetadata, TrustedKeySource,
        },
        peer_rpc::PeerRpcManager,
        public_ipv6::{
            PublicIpv6PeerRouteInfo, PublicIpv6RouteControl, PublicIpv6Runtime, PublicIpv6Service,
            PublicIpv6SyncTrigger,
        },
        util::shrink_dashmap,
    },
    proto::{
        common::{NatType, RuntimeTimestamp as Timestamp, TimestampExt},
        core_peer::peer::{
            ListPublicIpv6InfoResponse as CoreListPublicIpv6InfoResponse,
            PublicIpv6LeaseInfo as CorePublicIpv6LeaseInfo, Route as CoreRouteInfo,
        },
        peer_rpc::{
            ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, OspfRouteRpc,
            OspfRouteRpcClientFactory, OspfRouteRpcServer, PeerGroupInfo, PeerIdVersion,
            PeerIdentityType, PublicIpv6AddrRpcServer, RouteForeignNetworkInfos,
            RouteForeignNetworkSummary, RoutePeerInfo, RoutePeerInfos, SyncRouteInfoError,
            SyncRouteInfoRequest, SyncRouteInfoResponse, TrustedCredentialPubkey,
            TrustedCredentialPubkeyProof, route_foreign_network_infos,
            route_foreign_network_summary, sync_route_info_request::ConnInfo,
        },
        rpc_types::{
            self,
            controller::{BaseController, Controller},
        },
    },
};

use super::{
    DefaultRouteCostCalculator, ForeignNetworkRouteInfoMap, NextHopPolicy, Route,
    RouteCostCalculator, RouteInterfaceBox,
    route_peer_wire::{
        self, RawRoutePeerInfo, extract_route_peer_infos, patch_credential_route_peer_info,
        raw_credential_bytes, raw_route_peer_info,
    },
};

type Version = u32;

/// 判断子网是否完全包含在指定父网中，两者相同时也返回真。
fn cidr_is_subset(child: &IpCidr, parent: &IpCidr) -> bool {
    match (child, parent) {
        (IpCidr::V4(c), IpCidr::V4(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        (IpCidr::V6(c), IpCidr::V6(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        _ => false, // 地址族不同。
    }
}

/// 解析两个 CIDR 字符串并检查前者是否为后者的子网。
fn cidr_is_subset_str(child: &str, parent: &str) -> bool {
    let Ok(child_cidr) = child.parse::<IpCidr>() else {
        return false;
    };
    let Ok(parent_cidr) = parent.parse::<IpCidr>() else {
        return false;
    };
    cidr_is_subset(&child_cidr, &parent_cidr)
}

#[derive(Debug, Clone)]
struct AtomicVersion(Arc<AtomicU32>);

impl AtomicVersion {
    pub fn new() -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(0)))
    }

    pub fn get(&self) -> Version {
        self.0.load(Ordering::Relaxed)
    }

    pub fn inc(&self) -> Version {
        self.0.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn set_if_larger(&self, version: Version) -> bool {
        self.0.fetch_max(version, Ordering::Relaxed) < version
    }
}

impl From<Version> for AtomicVersion {
    fn from(version: Version) -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(version)))
    }
}

static UPDATE_PEER_INFO_PERIOD: Duration = Duration::from_secs(3600);
static REMOVE_DEAD_PEER_INFO_AFTER: Duration = Duration::from_secs(3660);
static FORCE_USE_CONN_LIST: AtomicBool = AtomicBool::new(false);

// 不可达时间超过阈值后可移除节点记录。此时两个区域之间的旧会话已结束，各会话也已清除对该节点版本的确认；
// 区域重连时，新会话会重新传播节点信息。
static REMOVE_UNREACHABLE_PEER_INFO_AFTER: Duration = Duration::from_secs(90);

fn route_peer_inst_id(info: &RoutePeerInfo) -> Option<uuid::Uuid> {
    info.inst_id.map(Into::into)
}

fn is_foreign_network_info_newer(
    next: &ForeignNetworkRouteInfoEntry,
    prev: &ForeignNetworkRouteInfoEntry,
) -> Option<bool> {
    Some(
        SystemTime::try_from(next.last_update?).ok()?
            > SystemTime::try_from(prev.last_update?).ok()?,
    )
}

#[allow(deprecated)]
fn new_route_peer_info_with_version(easytier_version: String) -> RoutePeerInfo {
    RoutePeerInfo {
        peer_id: 0,
        inst_id: Some(uuid::Uuid::nil().into()),
        cost: 0,
        ipv4_addr: None,
        proxy_cidrs: Vec::new(),
        hostname: None,
        udp_nat_type: 0,
        tcp_nat_type: 0,
        // 取得节点、连接或外部网络记录的锁后再写时间戳，防止新记录的时间早于遍历游标。
        last_update: None,
        version: 0,
        easytier_version,
        feature_flag: None,
        peer_route_id: 0,
        network_length: 24,
        ipv6_addr: None,
        groups: Vec::new(),

        quic_port: None,
        noise_static_pubkey: Vec::new(),
        trusted_credential_pubkeys: Vec::new(),
        ipv6_public_addr_prefix: None,
        ipv6_public_addr_lease: None,
    }
}

/// 用当前上下文中的节点信息生成路由通告。
pub fn new_updated_self_route_peer_info(
    my_peer_id: PeerId,
    peer_route_id: u64,
    context: &PeerSettings,
    trust: &crate::peers::context::PeerTrust,
    public_ipv6_addr_lease: Option<Ipv6Inet>,
) -> RoutePeerInfo {
    let stun_info = context.stun_info();
    let network_identity = context.network_identity();
    let ipv4 = context.ipv4();
    let noise_static_pubkey = context
        .secure_mode()
        .and_then(|cfg| cfg.public_key().ok())
        .map(|pk| pk.as_bytes().to_vec())
        .unwrap_or_default();
    RoutePeerInfo {
        peer_id: my_peer_id,
        inst_id: Some(context.instance_id().into()),
        cost: 0,
        ipv4_addr: ipv4.as_ref().map(|x| x.address().into()),
        proxy_cidrs: context
            .proxy_cidrs()
            .into_iter()
            .map(|x| x.to_string())
            .collect(),
        hostname: Some(context.hostname()),
        udp_nat_type: stun_info.udp_nat_type,
        tcp_nat_type: stun_info.tcp_nat_type,

        // 比较内容时排除版本号和更新时间。
        last_update: None,
        version: 0,

        easytier_version: context.easytier_version(),
        feature_flag: Some(context.feature_flags()),
        peer_route_id,
        network_length: ipv4
            .as_ref()
            .map(|x| x.network_length() as u32)
            .unwrap_or(24),

        ipv6_addr: context.ipv6().map(|x| x.into()),
        ipv6_public_addr_prefix: context.advertised_ipv6_public_addr_prefix().map(|prefix| {
            Ipv6Inet::new(prefix.first_address(), prefix.network_length())
                .unwrap()
                .into()
        }),
        ipv6_public_addr_lease: public_ipv6_addr_lease.map(Into::into),

        groups: context.peer_groups(my_peer_id),

        noise_static_pubkey,

        // 只有持有网络共享密钥的管理节点才发布受信凭证公钥。
        trusted_credential_pubkeys: if let Some(network_secret) =
            network_identity.network_secret.as_deref()
        {
            trust.trusted_credential_pubkeys(network_secret)
        } else {
            Vec::new()
        },

        ..Default::default()
    }
}

type RouteConnBitmap = crate::proto::peer_rpc::RouteConnBitmap;
type RouteConnPeerList = crate::proto::peer_rpc::RouteConnPeerList;
type PeerConnInfo = crate::proto::peer_rpc::route_conn_peer_list::PeerConnInfo;

/// 根据上次通告尝试更新新的节点路由信息。
fn try_update_new_peer_info(old: &RoutePeerInfo, new: &mut RoutePeerInfo) -> bool {
    let need_update_periodically = if let Ok(Ok(d)) =
        SystemTime::try_from(old.last_update.unwrap_or_default()).map(|x| x.elapsed())
    {
        d > UPDATE_PEER_INFO_PERIOD
    } else {
        true
    };

    // 比较内容时排除版本号和更新时间。
    new.version = old.version;
    new.last_update = old.last_update;

    if *new != *old || need_update_periodically {
        new.version += 1;
        true
    } else {
        false
    }
}

type Error = SyncRouteInfoError;

#[derive(Debug, Clone)]
struct RouteConnInfo {
    connected_peers: BTreeSet<PeerId>,
    version: AtomicVersion,
    last_update: SystemTime,
}

impl Default for RouteConnInfo {
    fn default() -> Self {
        Self {
            connected_peers: BTreeSet::new(),
            version: AtomicVersion::new(),
            last_update: crate::foundation::time::wall_now(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct InterfacePeerSnapshot {
    generation: u64,
    peers: BTreeSet<PeerId>,
    identity_types: BTreeMap<PeerId, Option<PeerIdentityType>>,
    public_keys: BTreeMap<PeerId, Option<Vec<u8>>>,
}

#[cfg(test)]
mod tests;
