use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{Arc, atomic::Ordering::Relaxed},
};

use atomic_shim::AtomicU64;
use dashmap::DashMap;
use easytier_proto::acl::*;

use crate::foundation::{RapidDashMap, time::Instant, token_bucket::TokenBucket};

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

/// 带最近更新时间的限速器记录。
pub struct RateLimitValue {
    pub token_bucket: Arc<TokenBucket>,
    pub last_update: Instant,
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

// 带访问时间戳的缓存项，供 LRU 清理。
#[derive(Debug, Clone)]
pub(crate) struct AclCacheEntry {
    pub matched_rule: RuleId,
    pub last_access: Instant,
    // 记录匹配规则是否需要重新执行有状态检查。
    pub conn_track_key: Option<String>,
    pub rate_limit_keys: Vec<RateLimitKey>,
    pub acl_result: Option<AclResult>,
    pub(super) rule_stats: Arc<RuleCounters>,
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

pub type SharedState = (
    Arc<DashMap<String, ConnTrackEntry>>,
    Arc<RapidDashMap<RateLimitKey, RateLimitValue>>,
    Arc<RapidDashMap<AclStatKey, u64>>,
);

// 根据规则和连接状态处理数据包。

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub enum AclStatKey {
    // 缓存统计。
    CacheHits,
    CacheSize,
    CacheMaxSize,
    RuleMatches,
    DefaultAllows,
    DefaultDrops,

    // 全局数据包统计。
    PacketsTotal,
    PacketsAllowed,
    PacketsDropped,
    PacketsNoop,

    // 按链统计。
    InboundPacketsTotal,
    InboundPacketsAllowed,
    InboundPacketsDropped,
    InboundPacketsNoop,

    OutboundPacketsTotal,
    OutboundPacketsAllowed,
    OutboundPacketsDropped,
    OutboundPacketsNoop,

    ForwardPacketsTotal,
    ForwardPacketsAllowed,
    ForwardPacketsDropped,
    ForwardPacketsNoop,

    UnknownPacketsTotal,
    UnknownPacketsAllowed,
    UnknownPacketsDropped,
    UnknownPacketsNoop,
}

impl AclStatKey {
    pub fn as_str(&self) -> String {
        format!("{:?}", self)
    }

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
