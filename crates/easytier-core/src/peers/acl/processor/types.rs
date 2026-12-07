use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicUsize, Ordering::Relaxed},
    },
};

use atomic_shim::AtomicU64;
use easytier_proto::acl::*;

use crate::foundation::{RapidDashMap, time::Instant, token_bucket::TokenBucket};

/// 连接跟踪表默认容量上限。
pub(crate) const DEFAULT_MAX_CONN_TRACK: usize = 65_536;
/// 粗粒度时间戳懒刷新的最小间隔（毫秒）。
pub(crate) const TIMESTAMP_REFRESH_INTERVAL_MS: u64 = 1_000;

// 限速键直接保存匹配字段，避免分配字符串。
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct RateLimitKey {
    pub chain_type: ChainType,
    pub rule_priority: u32,
}

impl RateLimitKey {
    pub fn new(chain_type: ChainType, rule_priority: u32) -> Self {
        Self {
            chain_type,
            rule_priority,
        }
    }
}

/// 带粗粒度单调时间戳的限速器记录。
pub struct RateLimitValue {
    pub token_bucket: Arc<TokenBucket>,
    pub last_update_ms: AtomicU64,
}

impl RateLimitValue {
    pub fn new(burst: u64, rate: u64, now_ms: u64) -> Self {
        Self {
            token_bucket: TokenBucket::new(burst, rate),
            last_update_ms: AtomicU64::new(now_ms),
        }
    }

    #[inline]
    pub fn touch(&self, now_ms: u64) {
        let prev = self.last_update_ms.load(Relaxed);
        if now_ms.saturating_sub(prev) >= TIMESTAMP_REFRESH_INTERVAL_MS {
            self.last_update_ms.store(now_ms, Relaxed);
        }
    }
}

/// 零分配五元组连接跟踪键。
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct ConnTrackKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: i32,
}

impl ConnTrackKey {
    #[inline]
    pub fn from_packet_info(packet_info: &PacketInfo) -> Self {
        Self {
            src_ip: packet_info.src_ip,
            dst_ip: packet_info.dst_ip,
            src_port: packet_info.src_port.unwrap_or(0),
            dst_port: packet_info.dst_port.unwrap_or(0),
            protocol: packet_info.protocol as i32,
        }
    }
}

/// 单条连接跟踪状态，热路径更新全部通过原子字段在共享读锁下完成。
pub struct TrackedConn {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    protocol: i32,
    created_at_unix: u64,
    created_at_ms: u64,
    last_seen_ms: AtomicU64,
    packet_count: AtomicU64,
    byte_count: AtomicU64,
    state: AtomicI32,
}

impl TrackedConn {
    fn new(key: ConnTrackKey, now_ms: u64, packet_size: usize) -> Self {
        let created_at_unix = crate::foundation::time::unix_timestamp();
        Self {
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            src_port: key.src_port,
            dst_port: key.dst_port,
            protocol: key.protocol,
            created_at_unix,
            created_at_ms: now_ms,
            last_seen_ms: AtomicU64::new(now_ms),
            packet_count: AtomicU64::new(1),
            byte_count: AtomicU64::new(packet_size as u64),
            state: AtomicI32::new(ConnState::New as i32),
        }
    }

    #[inline]
    fn record_hit(&self, now_ms: u64, packet_size: usize) {
        self.packet_count.fetch_add(1, Relaxed);
        self.byte_count.fetch_add(packet_size as u64, Relaxed);
        if self.state.load(Relaxed) != ConnState::Established as i32 {
            self.state.store(ConnState::Established as i32, Relaxed);
        }
        let prev = self.last_seen_ms.load(Relaxed);
        if now_ms.saturating_sub(prev) >= TIMESTAMP_REFRESH_INTERVAL_MS {
            self.last_seen_ms.store(now_ms, Relaxed);
        }
    }

    pub fn to_proto_entry(&self) -> ConnTrackEntry {
        let last_seen_ms = self.last_seen_ms.load(Relaxed);
        let elapsed_secs = last_seen_ms.saturating_sub(self.created_at_ms) / 1_000;
        ConnTrackEntry {
            src_addr: Some(SocketAddr::new(self.src_ip, self.src_port).into()),
            dst_addr: Some(SocketAddr::new(self.dst_ip, self.dst_port).into()),
            protocol: self.protocol,
            state: self.state.load(Relaxed),
            created_at: self.created_at_unix,
            last_seen: self.created_at_unix.saturating_add(elapsed_secs),
            packet_count: self.packet_count.load(Relaxed),
            byte_count: self.byte_count.load(Relaxed),
        }
    }
}

/// 有界连接跟踪表，使用单调时钟与五元组键，命中路径仅持分片读锁。
pub struct ConnTrackTable {
    entries: RapidDashMap<ConnTrackKey, TrackedConn>,
    len: AtomicUsize,
    max_entries: usize,
    origin: Instant,
}

impl Default for ConnTrackTable {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONN_TRACK)
    }
}

impl ConnTrackTable {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: RapidDashMap::default(),
            len: AtomicUsize::new(0),
            max_entries,
            origin: Instant::now(),
        }
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }

    #[cfg(test)]
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 更新或新建连接跟踪状态。
    pub fn touch(&self, key: ConnTrackKey, packet_size: usize) {
        let now_ms = self.now_ms();
        if let Some(entry) = self.entries.get(&key) {
            entry.record_hit(now_ms, packet_size);
            return;
        }

        if self.len.load(Relaxed) >= self.max_entries {
            return;
        }

        match self.entries.entry(key) {
            dashmap::Entry::Occupied(entry) => {
                entry.get().record_hit(now_ms, packet_size);
            }
            dashmap::Entry::Vacant(slot) => {
                slot.insert(TrackedConn::new(key, now_ms, packet_size));
                self.len.fetch_add(1, Relaxed);
            }
        }
    }

    /// 清除超过指定秒数未活跃的连接记录。
    pub fn cleanup_expired(&self, timeout_secs: u64) {
        let now_ms = self.now_ms();
        let timeout_ms = timeout_secs.saturating_mul(1_000);
        self.entries.retain(|_, entry| {
            now_ms.saturating_sub(entry.last_seen_ms.load(Relaxed)) <= timeout_ms
        });
        self.len.store(self.entries.len(), Relaxed);
        self.entries.shrink_to_fit();
    }

    pub fn snapshot_entries(&self) -> Vec<ConnTrackEntry> {
        self.entries
            .iter()
            .map(|entry| entry.value().to_proto_entry())
            .collect()
    }
}

// 使用数值规则标识，避免分配字符串。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleId {
    Priority(u32),
    Stateful(u32),
    Default,
}

impl RuleId {
    /// 按需构造文本形式的规则描述。
    pub fn to_string_cached(&self) -> String {
        match self {
            RuleId::Priority(p) => p.to_string(),
            RuleId::Stateful(p) => format!("stateful-{}", p),
            RuleId::Default => "default".to_string(),
        }
    }

    /// 获取用于热路径日志的字符串表示。
    pub fn as_str(&self) -> String {
        self.to_string_cached()
    }
}

#[derive(Debug, Default)]
pub(super) struct RuleCounters {
    pub(super) rule: Option<Rule>,
    pub(super) packet_count: AtomicU64,
    pub(super) byte_count: AtomicU64,
}

impl RuleCounters {
    #[inline]
    pub(super) fn record(&self, packet_size: usize) {
        self.packet_count.fetch_add(1, Relaxed);
        self.byte_count.fetch_add(packet_size as u64, Relaxed);
    }

    pub(super) fn snapshot(&self) -> RuleStats {
        RuleStats {
            rule: self.rule.clone(),
            stat: Some(StatItem {
                packet_count: self.packet_count.load(Relaxed),
                byte_count: self.byte_count.load(Relaxed),
            }),
        }
    }
}

// 加速规则匹配的索引。
#[derive(Debug, Clone)]
pub struct FastLookupRule {
    pub priority: u32,
    pub protocol: Protocol,
    pub src_ip_ranges: Vec<cidr::IpCidr>,
    pub dst_ip_ranges: Vec<cidr::IpCidr>,
    pub(super) src_port_ranges: Option<Vec<AclPortRange>>,
    pub(super) dst_port_ranges: Option<Vec<AclPortRange>>,
    pub source_groups: HashSet<String>,
    pub destination_groups: HashSet<String>,
    pub action: Action,
    pub enabled: bool,
    pub stateful: bool,
    pub rate_limit: u32,
    pub burst_limit: u32,
    pub(super) rule_stats: Arc<RuleCounters>,
}

// 将包信息和链类型组合作为缓存键。
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct AclCacheKey {
    pub chain_type: ChainType,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub src_groups: Arc<Vec<String>>,
    pub dst_groups: Arc<Vec<String>>,
}

impl AclCacheKey {
    pub fn from_packet_info(packet_info: &PacketInfo, chain_type: ChainType) -> Self {
        Self {
            chain_type,
            protocol: packet_info.protocol,
            src_ip: packet_info.src_ip,
            dst_ip: packet_info.dst_ip,
            src_port: packet_info.src_port.unwrap_or(0),
            dst_port: packet_info.dst_port.unwrap_or(0),
            src_groups: packet_info.src_groups.clone(),
            dst_groups: packet_info.dst_groups.clone(),
        }
    }
}

// 带粗粒度访问时间戳与直接限速器引用的缓存项，命中时无需持写锁或二次查表。
pub(crate) struct AclCacheEntry {
    pub matched_rule: RuleId,
    pub last_access_ms: AtomicU64,
    // 记录匹配规则是否需要执行有状态连接跟踪。
    pub conn_track_key: Option<ConnTrackKey>,
    pub rate_limiters: Vec<Arc<RateLimitValue>>,
    pub acl_result: AclResult,
    pub(super) rule_stats: Arc<RuleCounters>,
}

impl AclCacheEntry {
    #[inline]
    pub(crate) fn touch(&self, now_ms: u64) {
        let prev = self.last_access_ms.load(Relaxed);
        if now_ms.saturating_sub(prev) >= TIMESTAMP_REFRESH_INTERVAL_MS {
            self.last_access_ms.store(now_ms, Relaxed);
        }
    }
}

// ACL 匹配所用的数据包信息。
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct PacketInfo {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub packet_size: usize,
    pub src_groups: Arc<Vec<String>>,
    pub dst_groups: Arc<Vec<String>>,
}

// ACL 处理结果。
#[derive(Debug, Clone)]
pub struct AclResult {
    pub action: Action,
    pub matched_rule: Option<RuleId>,
    pub should_log: bool,
    pub log_context: Option<AclLogContext>,
}

impl AclResult {
    /// 借用命中规则的文本表示以记录日志。
    pub fn matched_rule_str(&self) -> Option<String> {
        self.matched_rule.as_ref().map(|r| r.as_str())
    }
}

// 延迟构造日志消息所需的上下文。
#[derive(Debug, Clone)]
pub enum AclLogContext {
    StatefulMatch {
        src_ip: IpAddr,
        dst_ip: IpAddr,
    },
    RuleMatch {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        action: Action,
    },
    DefaultDrop,
    DefaultAllow,
    UnsupportedChainType,
    RateLimitDrop,
}

impl AclLogContext {
    pub fn to_message(&self) -> String {
        match self {
            AclLogContext::StatefulMatch { src_ip, dst_ip } => {
                format!("Stateful match: {} -> {}", src_ip, dst_ip)
            }
            AclLogContext::RuleMatch {
                src_ip,
                dst_ip,
                action,
            } => {
                format!("Rule match: {} -> {} action: {:?}", src_ip, dst_ip, action)
            }
            AclLogContext::DefaultDrop => "No matching rule, default drop".to_string(),
            AclLogContext::DefaultAllow => "No matching rule, default allow".to_string(),
            AclLogContext::UnsupportedChainType => "Unsupported chain type".to_string(),
            AclLogContext::RateLimitDrop => "Rate limit drop".to_string(),
        }
    }
}

/// 固定数组实现的无锁 ACL 统计计数器，消除热路径哈希表查找与写锁。
pub struct AclStatsCounters {
    counters: [AtomicU64; AclStatKey::COUNT],
}

impl Default for AclStatsCounters {
    fn default() -> Self {
        Self {
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl AclStatsCounters {
    #[inline]
    pub fn increment(&self, key: AclStatKey) {
        self.counters[key as usize].fetch_add(1, Relaxed);
    }

    #[inline]
    pub fn get(&self, key: AclStatKey) -> u64 {
        self.counters[key as usize].load(Relaxed)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.counters
            .iter()
            .filter(|counter| counter.load(Relaxed) > 0)
            .count()
    }

    pub fn to_map(&self) -> HashMap<String, u64> {
        let mut stats = HashMap::new();
        for key in AclStatKey::ALL {
            let value = self.get(key);
            if value > 0 {
                stats.insert(key.as_str().to_owned(), value);
            }
        }
        stats
    }
}

pub type SharedState = (
    Arc<ConnTrackTable>,
    Arc<RapidDashMap<RateLimitKey, Arc<RateLimitValue>>>,
    Arc<AclStatsCounters>,
);

// 根据规则和连接状态处理数据包。

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
#[repr(usize)]
pub enum AclStatKey {
    // 缓存统计。
    CacheHits = 0,
    CacheSize = 1,
    CacheMaxSize = 2,
    RuleMatches = 3,
    DefaultAllows = 4,
    DefaultDrops = 5,

    // 全局数据包统计。
    PacketsTotal = 6,
    PacketsAllowed = 7,
    PacketsDropped = 8,
    PacketsNoop = 9,

    // 按链统计。
    InboundPacketsTotal = 10,
    InboundPacketsAllowed = 11,
    InboundPacketsDropped = 12,
    InboundPacketsNoop = 13,

    OutboundPacketsTotal = 14,
    OutboundPacketsAllowed = 15,
    OutboundPacketsDropped = 16,
    OutboundPacketsNoop = 17,

    ForwardPacketsTotal = 18,
    ForwardPacketsAllowed = 19,
    ForwardPacketsDropped = 20,
    ForwardPacketsNoop = 21,

    UnknownPacketsTotal = 22,
    UnknownPacketsAllowed = 23,
    UnknownPacketsDropped = 24,
    UnknownPacketsNoop = 25,
}

impl AclStatKey {
    pub const COUNT: usize = 26;

    pub const ALL: [Self; Self::COUNT] = [
        Self::CacheHits,
        Self::CacheSize,
        Self::CacheMaxSize,
        Self::RuleMatches,
        Self::DefaultAllows,
        Self::DefaultDrops,
        Self::PacketsTotal,
        Self::PacketsAllowed,
        Self::PacketsDropped,
        Self::PacketsNoop,
        Self::InboundPacketsTotal,
        Self::InboundPacketsAllowed,
        Self::InboundPacketsDropped,
        Self::InboundPacketsNoop,
        Self::OutboundPacketsTotal,
        Self::OutboundPacketsAllowed,
        Self::OutboundPacketsDropped,
        Self::OutboundPacketsNoop,
        Self::ForwardPacketsTotal,
        Self::ForwardPacketsAllowed,
        Self::ForwardPacketsDropped,
        Self::ForwardPacketsNoop,
        Self::UnknownPacketsTotal,
        Self::UnknownPacketsAllowed,
        Self::UnknownPacketsDropped,
        Self::UnknownPacketsNoop,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CacheHits => "CacheHits",
            Self::CacheSize => "CacheSize",
            Self::CacheMaxSize => "CacheMaxSize",
            Self::RuleMatches => "RuleMatches",
            Self::DefaultAllows => "DefaultAllows",
            Self::DefaultDrops => "DefaultDrops",
            Self::PacketsTotal => "PacketsTotal",
            Self::PacketsAllowed => "PacketsAllowed",
            Self::PacketsDropped => "PacketsDropped",
            Self::PacketsNoop => "PacketsNoop",
            Self::InboundPacketsTotal => "InboundPacketsTotal",
            Self::InboundPacketsAllowed => "InboundPacketsAllowed",
            Self::InboundPacketsDropped => "InboundPacketsDropped",
            Self::InboundPacketsNoop => "InboundPacketsNoop",
            Self::OutboundPacketsTotal => "OutboundPacketsTotal",
            Self::OutboundPacketsAllowed => "OutboundPacketsAllowed",
            Self::OutboundPacketsDropped => "OutboundPacketsDropped",
            Self::OutboundPacketsNoop => "OutboundPacketsNoop",
            Self::ForwardPacketsTotal => "ForwardPacketsTotal",
            Self::ForwardPacketsAllowed => "ForwardPacketsAllowed",
            Self::ForwardPacketsDropped => "ForwardPacketsDropped",
            Self::ForwardPacketsNoop => "ForwardPacketsNoop",
            Self::UnknownPacketsTotal => "UnknownPacketsTotal",
            Self::UnknownPacketsAllowed => "UnknownPacketsAllowed",
            Self::UnknownPacketsDropped => "UnknownPacketsDropped",
            Self::UnknownPacketsNoop => "UnknownPacketsNoop",
        }
    }

    #[inline]
    pub fn from_chain_and_action(chain_type: ChainType, stat_type: AclStatType) -> Self {
        match (chain_type, stat_type) {
            (ChainType::Inbound, AclStatType::Total) => AclStatKey::InboundPacketsTotal,
            (ChainType::Inbound, AclStatType::Allowed) => AclStatKey::InboundPacketsAllowed,
            (ChainType::Inbound, AclStatType::Dropped) => AclStatKey::InboundPacketsDropped,
            (ChainType::Inbound, AclStatType::Noop) => AclStatKey::InboundPacketsNoop,

            (ChainType::Outbound, AclStatType::Total) => AclStatKey::OutboundPacketsTotal,
            (ChainType::Outbound, AclStatType::Allowed) => AclStatKey::OutboundPacketsAllowed,
            (ChainType::Outbound, AclStatType::Dropped) => AclStatKey::OutboundPacketsDropped,
            (ChainType::Outbound, AclStatType::Noop) => AclStatKey::OutboundPacketsNoop,

            (ChainType::Forward, AclStatType::Total) => AclStatKey::ForwardPacketsTotal,
            (ChainType::Forward, AclStatType::Allowed) => AclStatKey::ForwardPacketsAllowed,
            (ChainType::Forward, AclStatType::Dropped) => AclStatKey::ForwardPacketsDropped,
            (ChainType::Forward, AclStatType::Noop) => AclStatKey::ForwardPacketsNoop,

            (_, AclStatType::Total) => AclStatKey::UnknownPacketsTotal,
            (_, AclStatType::Allowed) => AclStatKey::UnknownPacketsAllowed,
            (_, AclStatType::Dropped) => AclStatKey::UnknownPacketsDropped,
            (_, AclStatType::Noop) => AclStatKey::UnknownPacketsNoop,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum AclStatType {
    Total,
    Allowed,
    Dropped,
    Noop,
}
