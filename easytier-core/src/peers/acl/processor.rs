use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    str::FromStr as _,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use atomic_shim::AtomicU64;
use quanta::Instant;

use crate::foundation::{RapidDashMap, token_bucket::TokenBucket};
use dashmap::DashMap;
use easytier_proto::acl::*;
use tokio::task::JoinSet;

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
struct RuleCounters {
    rule: Option<Rule>,
    packet_count: AtomicU64,
    byte_count: AtomicU64,
}

impl RuleCounters {
    fn record(&self, packet_size: usize) {
        self.packet_count.fetch_add(1, Relaxed);
        self.byte_count.fetch_add(packet_size as u64, Relaxed);
    }

    fn snapshot(&self) -> RuleStats {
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
    src_port_ranges: Option<Vec<AclPortRange>>,
    dst_port_ranges: Option<Vec<AclPortRange>>,
    pub source_groups: HashSet<String>,
    pub destination_groups: HashSet<String>,
    pub action: Action,
    pub enabled: bool,
    pub stateful: bool,
    pub rate_limit: u32,
    pub burst_limit: u32,
    rule_stats: Arc<RuleCounters>,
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
    rule_stats: Arc<RuleCounters>,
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
pub struct AclProcessor {
    // 规则向量创建后保持只读，可直接并发访问。
    inbound_rules: Vec<FastLookupRule>,
    outbound_rules: Vec<FastLookupRule>,
    forward_rules: Vec<FastLookupRule>,

    default_inbound_action: Action,
    default_outbound_action: Action,
    default_forward_action: Action,

    default_rule_stats: Arc<RuleCounters>,

    // 多个处理器可共用连接跟踪表。
    conn_track: Arc<DashMap<String, ConnTrackEntry>>,

    // 按规则保存限速令牌桶。
    rate_limiters: Arc<RapidDashMap<RateLimitKey, RateLimitValue>>,

    // 支持 LRU 清理的规则查找缓存。
    rule_cache: Arc<DashMap<AclCacheKey, AclCacheEntry>>,
    cache_max_size: usize,
    cache_cleanup_interval: Duration,

    // 统计计数。
    stats: Arc<RapidDashMap<AclStatKey, u64>>,

    tasks: JoinSet<()>,
}

impl AclProcessor {
    /// 使用预先构建的不可变规则创建 ACL 处理器。
    pub fn new(acl_config: Acl) -> Self {
        Self::new_with_shared_state(acl_config, None, None, None)
    }

    /// 创建复用现有连接跟踪和限速状态的处理器，用于热更新规则。
    pub fn new_with_shared_state(
        acl_config: Acl,
        conn_track: Option<Arc<DashMap<String, ConnTrackEntry>>>,
        rate_limiters: Option<Arc<RapidDashMap<RateLimitKey, RateLimitValue>>>,
        stats: Option<Arc<RapidDashMap<AclStatKey, u64>>>,
    ) -> Self {
        let (inbound_rules, outbound_rules, forward_rules) = Self::build_rules(&acl_config);
        let (default_inbound_action, default_outbound_action, default_forward_action) =
            Self::build_default_actions(&acl_config);
        let tasks = JoinSet::new();

        let mut processor = Self {
            inbound_rules,
            outbound_rules,
            forward_rules,

            default_inbound_action,
            default_outbound_action,
            default_forward_action,

            default_rule_stats: Arc::default(),
            conn_track: conn_track.unwrap_or_else(|| Arc::new(DashMap::new())),
            rate_limiters: rate_limiters.unwrap_or_default(),
            rule_cache: Arc::new(DashMap::new()), // 新处理器使用空缓存。
            cache_max_size: 1024,                 // 缓存上限为 1000 个条目。
            cache_cleanup_interval: Duration::from_secs(20), // 每五分钟清理一次。
            stats: stats.unwrap_or_default(),
            tasks,
        };

        processor.start_cache_cleanup_task();
        processor
    }

    fn build_default_actions(acl_config: &Acl) -> (Action, Action, Action) {
        let default_inbound_action = acl_config
            .acl_v1
            .as_ref()
            .and_then(|v1| {
                v1.chains
                    .iter()
                    .find(|c| c.enabled && c.chain_type == ChainType::Inbound as i32)
            })
            .map(|c| c.default_action())
            .unwrap_or(Action::Allow);

        let default_outbound_action = acl_config
            .acl_v1
            .as_ref()
            .and_then(|v1| {
                v1.chains
                    .iter()
                    .find(|c| c.enabled && c.chain_type == ChainType::Outbound as i32)
            })
            .map(|c| c.default_action())
            .unwrap_or(Action::Allow);

        let default_forward_action = acl_config
            .acl_v1
            .as_ref()
            .and_then(|v1| {
                v1.chains
                    .iter()
                    .find(|c| c.enabled && c.chain_type == ChainType::Forward as i32)
            })
            .map(|c| c.default_action())
            .unwrap_or(Action::Allow);

        (
            default_inbound_action,
            default_outbound_action,
            default_forward_action,
        )
    }

    /// 根据配置构建用于查找的规则集合。
    fn build_rules(
        acl_config: &Acl,
    ) -> (
        Vec<FastLookupRule>,
        Vec<FastLookupRule>,
        Vec<FastLookupRule>,
    ) {
        let mut inbound_rules = Vec::new();
        let mut outbound_rules = Vec::new();
        let mut forward_rules = Vec::new();

        if let Some(ref acl_v1) = acl_config.acl_v1 {
            for chain in &acl_v1.chains {
                if !chain.enabled {
                    continue;
                }

                let mut rules = chain
                    .rules
                    .iter()
                    .filter(|rule| rule.enabled)
                    .map(Self::convert_to_fast_lookup_rule)
                    .collect::<Vec<_>>();

                // 优先匹配高优先级规则。
                rules.sort_by_key(|r| std::cmp::Reverse(r.priority));

                match chain.chain_type() {
                    ChainType::Inbound => inbound_rules.extend(rules),
                    ChainType::Outbound => outbound_rules.extend(rules),
                    ChainType::Forward => forward_rules.extend(rules),
                    _ => {}
                }
            }
        }

        tracing::info!(
            "ACL rules built: {} inbound, {} outbound, {} forward",
            inbound_rules.len(),
            outbound_rules.len(),
            forward_rules.len(),
        );

        (inbound_rules, outbound_rules, forward_rules)
    }

    /// 启动周期性缓存清理任务。
    fn start_cache_cleanup_task(&mut self) {
        let rate_limiters = self.rate_limiters.clone();
        let rule_cache = self.rule_cache.clone();
        let cache_max_size = self.cache_max_size;
        let cleanup_interval = self.cache_cleanup_interval;

        self.tasks.spawn(async move {
            let mut interval = crate::foundation::time::interval(cleanup_interval);
            loop {
                interval.tick().await;
                Self::cleanup_cache(&rule_cache, cache_max_size);
                rule_cache.shrink_to_fit();

                rate_limiters.retain(|_, v| v.last_update.elapsed() < cleanup_interval);
                rate_limiters.shrink_to_fit();
            }
        });

        let conn_track = self.conn_track.clone();
        self.tasks.spawn(async move {
            let mut interval = crate::foundation::time::interval(cleanup_interval);
            loop {
                interval.tick().await;
                Self::cleanup_expired_connections(conn_track.clone(), 60);
                conn_track.shrink_to_fit();
            }
        });
    }

    /// 按最近使用情况清理缓存。
    fn cleanup_cache(cache: &DashMap<AclCacheKey, AclCacheEntry>, max_size: usize) {
        // 移除最近 15 秒未访问的条目。
        let expired_timepoint = Instant::now()
            .checked_sub(Duration::from_secs(15))
            .unwrap_or(Instant::now());
        cache.retain(|_, entry| entry.last_access > expired_timepoint);

        let current_size = cache.len();
        if current_size <= max_size {
            return;
        }

        // 淘汰最久未使用的条目。
        let mut entries: Vec<(AclCacheKey, Instant)> = cache
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().last_access))
            .collect();

        // 按最近访问时间从早到晚排序。
        entries.sort_by_key(|(_, last_access)| *last_access);

        // 移除最旧的 20% 条目。
        let to_remove = current_size - max_size + (max_size / 5);
        for (key, _) in entries.into_iter().take(to_remove) {
            cache.remove(&key);
        }

        tracing::debug!(
            "Cache cleanup completed: removed {} entries, current size: {}",
            to_remove,
            cache.len()
        );
    }

    pub(crate) fn process_packet_with_cache_entry(
        &self,
        packet_info: &PacketInfo,
        cache_entry: &AclCacheEntry,
    ) -> AclResult {
        for rate_limit_key in cache_entry.rate_limit_keys.iter() {
            // 令牌桶已存在，速率和突发容量仅用于首次创建。
            if !self.check_rate_limit(rate_limit_key, 1, 1, false) {
                return AclResult {
                    action: Action::Drop,
                    matched_rule: Some(cache_entry.matched_rule.clone()),
                    should_log: false,
                    log_context: Some(AclLogContext::RateLimitDrop),
                };
            }
        }

        if let Some(conn_track_key) = cache_entry.conn_track_key.as_ref() {
            self.check_connection_state(conn_track_key, packet_info);
        }

        cache_entry.rule_stats.record(packet_info.packet_size);

        cache_entry.acl_result.clone().unwrap()
    }

    pub fn get_rules_stats(&self) -> Vec<RuleStats> {
        self.inbound_rules
            .iter()
            .chain(&self.outbound_rules)
            .chain(&self.forward_rules)
            .map(|rule| rule.rule_stats.snapshot())
            .collect()
    }

    /// 通过当前规则集检查数据包。
    pub fn process_packet(&self, packet_info: &PacketInfo, chain_type: ChainType) -> AclResult {
        let cache_key = AclCacheKey::from_packet_info(packet_info, chain_type);

        // 命中缓存且允许跳过动态检查时，直接返回缓存结果。
        if let Some(mut cached) = self.rule_cache.get_mut(&cache_key) {
            // 刷新最近访问时间。
            cached.last_access = Instant::now();

            self.increment_stat(AclStatKey::CacheHits);
            return self.process_packet_with_cache_entry(packet_info, &cached);
        }

        let rules = match chain_type {
            ChainType::Inbound => &self.inbound_rules,
            ChainType::Outbound => &self.outbound_rules,
            ChainType::Forward => &self.forward_rules,
            _ => {
                return AclResult {
                    action: Action::Drop,
                    matched_rule: Some(RuleId::Default),
                    should_log: false,
                    log_context: Some(AclLogContext::UnsupportedChainType),
                };
            }
        };

        let matched_rule = rules
            .iter()
            .find(|rule| rule.enabled && self.rule_matches(rule, packet_info));
        let mut cache_entry = AclCacheEntry {
            matched_rule: RuleId::Default,
            last_access: Instant::now(),
            conn_track_key: None,
            rate_limit_keys: vec![],
            acl_result: None,
            rule_stats: Arc::clone(
                matched_rule.map_or(&self.default_rule_stats, |r| &r.rule_stats),
            ),
        };

        if let Some(rule) = matched_rule {
            // 已配置限速时检查剩余令牌。
            if rule.rate_limit > 0 {
                let rule_key = RateLimitKey::new(chain_type, rule.priority);
                cache_entry.rate_limit_keys.push(rule_key.clone());
                if !self.check_rate_limit(&rule_key, rule.rate_limit, rule.burst_limit, true) {
                    // 超过速率上限，丢弃此包。
                    return AclResult {
                        action: Action::Drop,
                        matched_rule: Some(RuleId::Priority(rule.priority)),
                        should_log: false,
                        log_context: Some(AclLogContext::RateLimitDrop),
                    };
                }
            }

            if rule.stateful && rule.action == Action::Allow {
                let conn_track_key = self.conn_track_key(packet_info);
                self.check_connection_state(&conn_track_key, packet_info);
                cache_entry.matched_rule = RuleId::Stateful(rule.priority);
                cache_entry.conn_track_key = Some(conn_track_key);
                cache_entry.acl_result = Some(AclResult {
                    action: Action::Allow,
                    matched_rule: Some(RuleId::Stateful(rule.priority)),
                    should_log: false,
                    log_context: Some(AclLogContext::StatefulMatch {
                        src_ip: packet_info.src_ip,
                        dst_ip: packet_info.dst_ip,
                    }),
                });
            } else {
                // 规则匹配，返回该规则的动作。
                cache_entry.matched_rule = RuleId::Priority(rule.priority);
                cache_entry.acl_result = Some(AclResult {
                    action: rule.action,
                    matched_rule: Some(RuleId::Priority(rule.priority)),
                    should_log: false,
                    log_context: Some(AclLogContext::RuleMatch {
                        src_ip: packet_info.src_ip,
                        dst_ip: packet_info.dst_ip,
                        action: rule.action,
                    }),
                });
            }

            // 缓存匹配结果及其对应规则。
            self.increment_stat(AclStatKey::RuleMatches);
            cache_entry.rule_stats.record(packet_info.packet_size);
            self.cache_result(&cache_key, cache_entry.clone());
            return cache_entry.acl_result.clone().unwrap();
        }

        let default_action = match chain_type {
            ChainType::Inbound => self.default_inbound_action,
            ChainType::Outbound => self.default_outbound_action,
            ChainType::Forward => self.default_forward_action,
            _ => Action::Allow,
        };

        // 没有规则匹配，使用默认丢弃策略。
        if default_action == Action::Drop {
            self.increment_stat(AclStatKey::DefaultDrops);
        } else {
            self.increment_stat(AclStatKey::DefaultAllows);
        }

        let log_context = if default_action == Action::Drop {
            AclLogContext::DefaultDrop
        } else {
            AclLogContext::DefaultAllow
        };

        cache_entry.matched_rule = RuleId::Default;
        cache_entry.acl_result = Some(AclResult {
            action: default_action,
            matched_rule: Some(RuleId::Default),
            should_log: false,
            log_context: Some(log_context),
        });

        // 超出容量上限时触发清理。
        cache_entry.rule_stats.record(packet_info.packet_size);
        self.cache_result(&cache_key, cache_entry.clone());
        cache_entry.acl_result.clone().unwrap()
    }

    /// 取得热更新时可复用的共享状态。
    pub fn get_shared_state(&self) -> SharedState {
        (
            self.conn_track.clone(),
            self.rate_limiters.clone(),
            self.stats.clone(),
        )
    }

    /// 缓存一次 ACL 判定结果。
    fn cache_result(&self, cache_key: &AclCacheKey, cache_entry: AclCacheEntry) {
        self.rule_cache.insert(cache_key.clone(), cache_entry);

        // 检查协议。
        if self.rule_cache.len() > self.cache_max_size * 2 {
            let cache = self.rule_cache.clone();
            let max_size = self.cache_max_size;
            Self::cleanup_cache(&cache, max_size);
        }
    }

    /// 检查数据包是否满足规则的匹配条件。
    fn rule_matches(&self, rule: &FastLookupRule, packet_info: &PacketInfo) -> bool {
        // 检查源地址。
        if rule.protocol != Protocol::Any && rule.protocol as i32 != packet_info.protocol as i32 {
            return false;
        }

        // 检查目标地址。
        if !rule.src_ip_ranges.is_empty() {
            let matches = rule
                .src_ip_ranges
                .iter()
                .any(|cidr| match (cidr, packet_info.src_ip) {
                    (cidr::IpCidr::V4(v4_cidr), IpAddr::V4(v4_addr)) => v4_cidr.contains(&v4_addr),
                    (cidr::IpCidr::V6(v6_cidr), IpAddr::V6(v6_addr)) => v6_cidr.contains(&v6_addr),
                    _ => false,
                });
            if !matches {
                return false;
            }
        }

        // 检查来源组。
        if !rule.dst_ip_ranges.is_empty() {
            let matches = rule
                .dst_ip_ranges
                .iter()
                .any(|cidr| match (cidr, packet_info.dst_ip) {
                    (cidr::IpCidr::V4(v4_cidr), IpAddr::V4(v4_addr)) => v4_cidr.contains(&v4_addr),
                    (cidr::IpCidr::V6(v6_cidr), IpAddr::V6(v6_addr)) => v6_cidr.contains(&v6_addr),
                    _ => false,
                });
            if !matches {
                return false;
            }
        }

        if let (Some(port), Some(ranges)) = (packet_info.src_port, &rule.src_port_ranges)
            && !ranges.iter().any(|range| range.contains(port))
        {
            return false;
        }
        if let (Some(port), Some(ranges)) = (packet_info.dst_port, &rule.dst_port_ranges)
            && !ranges.iter().any(|range| range.contains(port))
        {
            return false;
        }

        // 检查目标组。
        if !rule.source_groups.is_empty() {
            let matches = packet_info
                .src_groups
                .iter()
                .any(|group| rule.source_groups.contains(group));
            if !matches {
                return false;
            }
        }

        // 未设置限速。
        if !rule.destination_groups.is_empty() {
            let matches = packet_info
                .dst_groups
                .iter()
                .any(|group| rule.destination_groups.contains(group));
            if !matches {
                return false;
            }
        }

        true
    }

    fn conn_track_key(&self, packet_info: &PacketInfo) -> String {
        format!(
            "{}:{}->{}:{}",
            packet_info.src_ip,
            packet_info.src_port.unwrap_or(0),
            packet_info.dst_ip,
            packet_info.dst_port.unwrap_or(0)
        )
    }

    /// 检查有状态规则需要的连接状态。
    fn check_connection_state(&self, conn_track_key: &str, packet_info: &PacketInfo) {
        self.conn_track
            .entry(conn_track_key.to_string())
            .and_modify(|x| {
                x.last_seen = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                x.packet_count += 1;
                x.byte_count += packet_info.packet_size as u64;
                x.state = ConnState::Established as i32;
            })
            .or_insert_with(|| ConnTrackEntry {
                src_addr: Some(
                    SocketAddr::new(packet_info.src_ip, packet_info.src_port.unwrap_or(0)).into(),
                ),
                dst_addr: Some(
                    SocketAddr::new(packet_info.dst_ip, packet_info.dst_port.unwrap_or(0)).into(),
                ),
                protocol: packet_info.protocol as i32,
                state: ConnState::New as i32,
                created_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                last_seen: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                packet_count: 1,
                byte_count: packet_info.packet_size as u64,
            });
    }

    /// 根据规则检查当前流量额度。
    fn check_rate_limit(
        &self,
        rule_key: &RateLimitKey,
        rate: u32,
        burst: u32,
        allow_create: bool,
    ) -> bool {
        if rate == 0 {
            return true; // 每个包消耗一个令牌。
        }

        let mut rate_limiter = self
            .rate_limiters
            .entry(rule_key.clone())
            .or_insert_with(|| {
                if !allow_create {
                    panic!("Rate limit bucket not found");
                }
                RateLimitValue {
                    token_bucket: TokenBucket::new(burst as u64, rate as u64),
                    last_update: Instant::now(),
                }
            });

        // 使用枚举键记录缓存统计。
        rate_limiter.last_update = Instant::now();
        rate_limiter.token_bucket.try_consume(1)
    }

    /// 将协议规则编译为可快速查询的规则。
    fn convert_to_fast_lookup_rule(rule: &Rule) -> FastLookupRule {
        let src_ip_ranges = rule
            .source_ips
            .iter()
            .filter_map(|x| Self::convert_ip_inet_to_cidr(x.as_str()))
            .collect();

        let dst_ip_ranges = rule
            .destination_ips
            .iter()
            .filter_map(|x| Self::convert_ip_inet_to_cidr(x.as_str()))
            .collect();

        FastLookupRule {
            priority: rule.priority,
            protocol: rule.protocol(),
            src_ip_ranges,
            dst_ip_ranges,
            src_port_ranges: compile_rule_ports(&rule.source_ports),
            dst_port_ranges: compile_rule_ports(&rule.ports),
            source_groups: rule.source_groups.iter().cloned().collect(),
            destination_groups: rule.destination_groups.iter().cloned().collect(),
            action: rule.action(),
            enabled: rule.enabled,
            stateful: rule.stateful,
            rate_limit: rule.rate_limit,
            burst_limit: rule.burst_limit,
            rule_stats: Arc::new(RuleCounters {
                rule: Some(rule.clone()),
                ..Default::default()
            }),
        }
    }

    /// 将带地址的前缀转换为用于网段查询的 CIDR。
    fn convert_ip_inet_to_cidr(input: &str) -> Option<cidr::IpCidr> {
        cidr::IpCidr::from_str(input).ok()
    }

    /// 增加访问控制统计计数。
    pub fn increment_stat(&self, key: AclStatKey) {
        self.stats
            .entry(key)
            .and_modify(|counter| *counter += 1)
            .or_insert(1);
    }

    /// 读取访问控制统计。
    pub fn get_stats(&self) -> HashMap<String, u64> {
        let mut stats = self
            .stats
            .iter()
            .map(|entry| (entry.key().as_str(), *entry.value()))
            .collect::<HashMap<_, _>>();

        // 使用枚举键记录缓存统计。
        stats.insert(AclStatKey::CacheSize.as_str(), self.rule_cache.len() as u64);
        stats.insert(
            AclStatKey::CacheMaxSize.as_str(),
            self.cache_max_size as u64,
        );

        stats
    }

    /// 清除已过期的连接跟踪记录。
    pub fn cleanup_expired_connections(
        conn_track: Arc<DashMap<String, ConnTrackEntry>>,
        timeout_secs: u64,
    ) {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let keys_to_remove: Vec<String> = conn_track
            .iter()
            .filter_map(|entry| {
                if current_time - entry.last_seen > timeout_secs {
                    Some(entry.key().clone())
                } else {
                    None
                }
            })
            .collect();

        for key in keys_to_remove {
            conn_track.remove(&key);
        }
    }
}

fn compile_rule_ports(ports: &[String]) -> Option<Vec<AclPortRange>> {
    let mut ranges = Vec::new();
    let mut has_reversed_range = false;
    for port in ports {
        match AclPortRange::parse_rule_port(port) {
            Ok(range) => ranges.push(range),
            Err(AclPortRangeError::Reversed) => has_reversed_range = true,
            Err(AclPortRangeError::InvalidPort(_)) => {}
        }
    }
    // 原始 ACL 忽略格式错误的条目。端点倒置的数字范围为空；仅包含这种范围的列表不能匹配任何端口。
    (has_reversed_range || !ranges.is_empty()).then_some(ranges)
}

// 统计项的枚举键。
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{Hash, Hasher};
    use std::net::{IpAddr, Ipv4Addr};

    impl AclProcessor {
        fn get_cache_hit_rate(&self) -> f64 {
            let cache_hits = self
                .stats
                .get(&AclStatKey::CacheHits)
                .map(|v| *v.value())
                .unwrap_or(0);
            let total_requests = cache_hits
                + self
                    .stats
                    .get(&AclStatKey::RuleMatches)
                    .map(|v| *v.value())
                    .unwrap_or(0);

            if total_requests == 0 {
                0.0
            } else {
                cache_hits as f64 / total_requests as f64
            }
        }
    }

    #[tokio::test]
    async fn raw_acl_ports_preserve_match_semantics() {
        for (ports, expected) in [
            (vec![], Action::Allow),
            (vec!["invalid"], Action::Allow),
            (vec!["90-80"], Action::Drop),
            (vec!["90-80", " 0 - 80 "], Action::Allow),
            (vec!["0-79"], Action::Drop),
        ] {
            let mut acl = create_test_acl_config();
            let chain = &mut acl.acl_v1.as_mut().unwrap().chains[0];
            chain.default_action = Action::Drop as i32;
            chain.rules[0].ports = ports.into_iter().map(str::to_owned).collect();
            let processor = AclProcessor::new(acl);
            assert_eq!(
                processor
                    .process_packet(&create_test_packet_info(), ChainType::Inbound)
                    .action,
                expected
            );
        }
    }

    #[test]
    fn test_default_actions_skip_disabled_chains() {
        let chains = [
            (ChainType::Inbound, false, Action::Drop),
            (ChainType::Outbound, false, Action::Allow),
            (ChainType::Outbound, true, Action::Drop),
            (ChainType::Forward, false, Action::Drop),
            (ChainType::Forward, true, Action::Allow),
            (ChainType::Forward, true, Action::Drop),
        ]
        .into_iter()
        .map(|(chain_type, enabled, default_action)| Chain {
            chain_type: chain_type as i32,
            enabled,
            default_action: default_action as i32,
            ..Default::default()
        })
        .collect();
        let acl_config = Acl {
            acl_v1: Some(AclV1 {
                chains,
                ..Default::default()
            }),
        };

        assert_eq!(
            AclProcessor::build_default_actions(&acl_config),
            (Action::Allow, Action::Drop, Action::Allow),
        );
    }

    #[tokio::test]
    async fn test_group_based_acl_rules() {
        let mut acl_config = Acl::default();
        let mut acl_v1 = AclV1::default();
        let mut chain = Chain {
            name: "group_test_chain".to_string(),
            chain_type: ChainType::Inbound as i32,
            enabled: true,
            default_action: Action::Drop as i32,
            ..Default::default()
        };

        // 规则列表。
        chain.rules.push(Rule {
            name: "allow_admins_to_db".to_string(),
            priority: 100,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            source_groups: vec!["admin".to_string()],
            destination_groups: vec!["db-server".to_string()],
            ..Default::default()
        });
        chain.rules.push(Rule {
            name: "allow_devs_from_anywhere".to_string(),
            priority: 90,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            source_groups: vec!["dev".to_string()],
            ..Default::default()
        });
        chain.rules.push(Rule {
            name: "deny_guests_to_db".to_string(),
            priority: 80,
            enabled: true,
            action: Action::Drop as i32,
            protocol: Protocol::Any as i32,
            source_groups: vec!["guest".to_string()],
            destination_groups: vec!["db-server".to_string()],
            ..Default::default()
        });
        chain.rules.push(Rule {
            name: "allow_specific_ip".to_string(),
            priority: 70,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            source_ips: vec!["1.2.3.4/32".to_string()],
            ..Default::default()
        });

        acl_v1.chains.push(chain);
        acl_config.acl_v1 = Some(acl_v1);

        let processor = AclProcessor::new(acl_config);

        // 来源组匹配，开发组允许从任意地址访问。
        let mut packet_info = create_test_packet_info();
        packet_info.src_groups = Arc::new(vec!["dev".to_string()]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Allow);
        assert_eq!(result.matched_rule, Some(RuleId::Priority(90)));

        // 来源组不匹配。
        packet_info.src_groups = Arc::new(vec!["guest".to_string()]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Drop); // 默认丢弃。
        assert_eq!(result.matched_rule, Some(RuleId::Default));

        // 目的组匹配，禁止访客访问数据库。
        packet_info.src_groups = Arc::new(vec!["guest".to_string()]);
        packet_info.dst_groups = Arc::new(vec!["db-server".to_string()]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Drop);
        assert_eq!(result.matched_rule, Some(RuleId::Priority(80)));

        // 来源组和目的组均匹配。
        packet_info.src_groups = Arc::new(vec!["admin".to_string()]);
        packet_info.dst_groups = Arc::new(vec!["db-server".to_string()]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Allow);
        assert_eq!(result.matched_rule, Some(RuleId::Priority(100)));

        // 仅部分匹配，管理组访问网页服务器。
        packet_info.src_groups = Arc::new(vec!["admin".to_string()]);
        packet_info.dst_groups = Arc::new(vec!["web-server".to_string()]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Drop); // 默认丢弃。
        assert_eq!(result.matched_rule, Some(RuleId::Default));

        // 规则未指定组。
        packet_info.src_ip = "1.2.3.4".parse().unwrap();
        packet_info.src_groups = Arc::new(vec!["admin".to_string()]);
        packet_info.dst_groups = Arc::new(vec![]);
        let result = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result.action, Action::Allow);
        assert_eq!(result.matched_rule, Some(RuleId::Priority(70)));
    }

    #[tokio::test]
    async fn test_forward_acl_source_ip_whitelist() {
        let mut acl_config = Acl::default();
        let mut acl_v1 = AclV1::default();
        let mut chain = Chain {
            name: "subnet_proxy_protect".to_string(),
            chain_type: ChainType::Forward as i32,
            enabled: true,
            default_action: Action::Drop as i32,
            ..Default::default()
        };

        chain.rules.push(Rule {
            name: "allow_my_devices".to_string(),
            priority: 1000,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            source_ips: vec!["10.172.192.2/32".to_string()],
            ..Default::default()
        });
        acl_v1.chains.push(chain);
        acl_config.acl_v1 = Some(acl_v1);

        let processor = AclProcessor::new(acl_config);
        let mut packet_info = create_test_packet_info();
        packet_info.dst_ip = "192.168.1.10".parse().unwrap();

        packet_info.src_ip = "10.172.192.2".parse().unwrap();
        let result = processor.process_packet(&packet_info, ChainType::Forward);
        assert_eq!(result.action, Action::Allow);
        assert_eq!(result.matched_rule, Some(RuleId::Priority(1000)));

        packet_info.src_ip = "10.172.192.3".parse().unwrap();
        let result = processor.process_packet(&packet_info, ChainType::Forward);
        assert_eq!(result.action, Action::Drop);
        assert_eq!(result.matched_rule, Some(RuleId::Default));
    }

    fn create_test_acl_config() -> Acl {
        let mut acl_config = Acl::default();

        let mut acl_v1 = AclV1::default();

        let mut chain = Chain {
            name: "test_inbound".to_string(),
            chain_type: ChainType::Inbound as i32,
            enabled: true,
            ..Default::default()
        };

        let rule = Rule {
            name: "allow_all".to_string(),
            priority: 100,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            ..Default::default()
        };

        chain.rules.push(rule);
        acl_v1.chains.push(chain);
        acl_config.acl_v1 = Some(acl_v1);

        acl_config
    }

    fn create_test_packet_info() -> PacketInfo {
        PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: Some(12345),
            dst_port: Some(80),
            protocol: Protocol::Tcp,
            packet_size: 1024,
            src_groups: Arc::new(vec![]),
            dst_groups: Arc::new(vec![]),
        }
    }

    #[test]
    fn test_acl_cache_key_creation() {
        let packet_info = create_test_packet_info();
        let cache_key = AclCacheKey::from_packet_info(&packet_info, ChainType::Inbound);

        assert_eq!(cache_key.chain_type, ChainType::Inbound);
        assert_eq!(cache_key.protocol, Protocol::Tcp);
        assert_eq!(
            cache_key.src_ip,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))
        );
        assert_eq!(cache_key.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(cache_key.src_port, 12345);
        assert_eq!(cache_key.dst_port, 80);
    }

    #[test]
    fn test_acl_cache_key_equality() {
        let packet_info1 = create_test_packet_info();
        let packet_info2 = create_test_packet_info();

        let key1 = AclCacheKey::from_packet_info(&packet_info1, ChainType::Inbound);
        let key2 = AclCacheKey::from_packet_info(&packet_info2, ChainType::Inbound);

        assert_eq!(key1, key2);

        use std::collections::hash_map::DefaultHasher;
        let mut hasher1 = DefaultHasher::new();
        let mut hasher2 = DefaultHasher::new();
        key1.hash(&mut hasher1);
        key2.hash(&mut hasher2);
        assert_eq!(hasher1.finish(), hasher2.finish());
    }

    #[tokio::test]
    async fn test_acl_processor_basic_functionality() {
        let acl_config = create_test_acl_config();
        let processor = AclProcessor::new(acl_config);
        let packet_info = create_test_packet_info();

        let result = processor.process_packet(&packet_info, ChainType::Inbound);

        assert_eq!(result.action, Action::Allow);
        assert!(result.matched_rule.is_some());
    }

    #[tokio::test]
    async fn test_acl_cache_hit() {
        let acl_config = create_test_acl_config();
        let processor = AclProcessor::new(acl_config);
        let packet_info = create_test_packet_info();

        // 第一次请求尚无缓存。
        let result1 = processor.process_packet(&packet_info, ChainType::Inbound);

        // 第二次请求应命中缓存。
        let result2 = processor.process_packet(&packet_info, ChainType::Inbound);

        assert_eq!(result1.action, result2.action);
        assert_eq!(result1.matched_rule, result2.matched_rule);

        let stats = processor.get_stats();
        assert_eq!(stats.get(&AclStatKey::CacheHits.as_str()).unwrap_or(&0), &1);
        assert!(processor.get_cache_hit_rate() > 0.0);
    }

    #[tokio::test]
    async fn concurrent_flows_count_against_the_same_rule() {
        let processor = AclProcessor::new(create_test_acl_config());
        std::thread::scope(|scope| {
            for port in 1..=4 {
                let mut packet = create_test_packet_info();
                packet.src_port = Some(port);
                packet.packet_size = usize::from(port) * 100;
                let processor = &processor;
                scope.spawn(move || {
                    for _ in 0..1_000 {
                        processor.process_packet(&packet, ChainType::Inbound);
                    }
                });
            }
        });

        let stats = processor.get_rules_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].rule.as_ref().unwrap().name, "allow_all");
        let counts = stats[0].stat.as_ref().unwrap();
        assert_eq!(counts.packet_count, 4_000);
        assert_eq!(counts.byte_count, 1_000_000);
    }

    #[tokio::test]
    async fn test_lock_free_hot_reload_demo() {
        println!("\n=== ACL 优化演示：无锁热加载 ===");

        // 创建初始配置
        let initial_config = create_test_acl_config();
        let processor = AclProcessor::new(initial_config);
        let packet_info = create_test_packet_info();

        // 处理一些数据包
        println!("1. 处理初始数据包...");
        let result1 = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result1.action, Action::Allow);
        println!("   ✓ 数据包被允许通过");

        // 获取共享状态
        let (conn_track, rate_limiters, stats) = processor.get_shared_state();
        println!("2. 保存连接跟踪和统计状态...");
        println!("   ✓ 连接数: {}", conn_track.len());
        println!("   ✓ 限流器数量: {}", rate_limiters.len());
        println!("   ✓ 统计计数器数量: {}", stats.len());

        // 创建新配置（模拟热加载）
        let mut new_config = create_test_acl_config();
        if let Some(ref mut acl_v1) = new_config.acl_v1 {
            let drop_rule = Rule {
                name: "drop_all".to_string(),
                priority: 200,
                enabled: true,
                action: Action::Drop as i32,
                protocol: Protocol::Any as i32,
                ..Default::default()
            };
            acl_v1.chains[0].rules.push(drop_rule);
        }

        // 创建新的处理器实例（热加载）
        println!("3. 执行热加载（创建新的处理器实例）...");
        let new_processor = AclProcessor::new_with_shared_state(
            new_config,
            Some(conn_track.clone()),
            Some(rate_limiters.clone()),
            Some(stats.clone()),
        );

        // 验证新处理器的行为
        let result2 = new_processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result2.action, Action::Drop); // 新规则应该拒绝
        println!("   ✓ 新规则生效：数据包被拒绝");

        // 验证状态被保留
        let (new_conn_track, new_rate_limiters, new_stats) = new_processor.get_shared_state();
        assert!(Arc::ptr_eq(&conn_track, &new_conn_track));
        assert!(Arc::ptr_eq(&rate_limiters, &new_rate_limiters));
        assert!(Arc::ptr_eq(&stats, &new_stats));
        println!("   ✓ 连接状态和统计信息被完整保留");

        println!("\n=== 性能优化效果 ===");
        println!("✓ 无锁访问：处理器内部不再有任何锁");
        println!("✓ 零拷贝：规则访问直接引用，无需克隆Arc");
        println!("✓ 热加载：创建新实例替换，保留所有状态");
        println!("✓ 内存效率：消除了多层Arc包装的开销");
    }

    #[tokio::test]
    async fn test_performance_and_security_balance() {
        // 配置具有不同匹配条件的规则。
        let mut acl_config = Acl::default();

        let mut acl_v1 = AclV1::default();
        let mut chain = Chain {
            name: "performance_test".to_string(),
            chain_type: ChainType::Inbound as i32,
            enabled: true,
            ..Default::default()
        };

        // 高优先级 UDP 规则允许直接复用缓存结果。
        let simple_rule = Rule {
            name: "simple_udp".to_string(),
            priority: 300,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Udp as i32,
            ..Default::default()
        };
        // 无需跟踪连接状态或重新限速。
        chain.rules.push(simple_rule);

        // 中优先级 TCP 规则需要跟踪状态并执行限速。
        let security_rule = Rule {
            name: "security_tcp".to_string(),
            priority: 200,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Tcp as i32,
            stateful: true,
            rate_limit: 100,
            burst_limit: 200,
            ..Default::default()
        };
        chain.rules.push(security_rule);

        // 低优先级规则默认放行其他协议。
        let default_rule = Rule {
            name: "default_allow".to_string(),
            priority: 100,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Any as i32,
            ..Default::default()
        };
        chain.rules.push(default_rule);

        acl_v1.chains.push(chain);
        acl_config.acl_v1 = Some(acl_v1);

        let processor = AclProcessor::new(acl_config);

        // UDP 包应匹配高优先级规则并缓存结果。
        let udp_packet = PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: Some(12345),
            dst_port: Some(53),      // DNS 端口。
            protocol: Protocol::Udp, // UDP 协议号。
            packet_size: 512,
            src_groups: Arc::new(vec![]),
            dst_groups: Arc::new(vec![]),
        };

        // TCP 包命中需要跟踪状态和限速的规则。
        let tcp_packet = PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: Some(12345),
            dst_port: Some(80),      // HTTP 端口。
            protocol: Protocol::Tcp, // TCP 协议号。
            packet_size: 1024,
            src_groups: Arc::new(vec![]),
            dst_groups: Arc::new(vec![]),
        };

        println!("\n=== Performance Test Results ===");
        for i in 1..=5 {
            let result = processor.process_packet(&udp_packet, ChainType::Inbound);
            assert_eq!(result.action, Action::Allow);
            // 若多条规则均接受当前协议，UDP 包应命中优先级最高的匹配规则。
            println!(
                "UDP packet {}: Allowed by rule (priority {:?})",
                i, result.matched_rule
            );
        }

        // 对重复的 TCP 包仍需跟踪状态并执行限速。
        for i in 1..=3 {
            let result = processor.process_packet(&tcp_packet, ChainType::Inbound);
            println!(
                "TCP packet {}: {:?} by rule (priority {:?})",
                i, result.action, result.matched_rule
            );
        }

        let stats = processor.get_stats();
        println!("\nStatistics:");
        println!(
            "  Cache hits: {}",
            stats.get(&AclStatKey::CacheHits.as_str()).unwrap_or(&0)
        );
        println!(
            "  Rule matches: {}",
            stats.get(&AclStatKey::RuleMatches.as_str()).unwrap_or(&0)
        );
        println!(
            "  Cache hit rate: {:.1}%",
            processor.get_cache_hit_rate() * 100.0
        );

        println!("\n✓ Stateful + rate-limited rules: Always processed for security");
        println!("✓ Simple rules: Cached for performance");
        println!(
            "✓ Cache hit rate: {:.1}%",
            processor.get_cache_hit_rate() * 100.0
        );
    }

    #[test]
    fn test_rate_limit_drop_log_context() {
        // 验证限速丢包时生成的日志上下文。
        let context = AclLogContext::RateLimitDrop;
        let message = context.to_message();
        assert_eq!(message, "Rate limit drop");
    }

    #[tokio::test]
    async fn test_rate_limit_drop_behavior() {
        let mut acl_config = create_test_acl_config();

        if let Some(ref mut acl_v1) = acl_config.acl_v1 {
            let rule = Rule {
                name: "strict_rate_limit".to_string(),
                priority: 200,
                enabled: true,
                action: Action::Allow as i32,
                protocol: Protocol::Any as i32,
                rate_limit: 1,  // 每秒放行一个包。
                burst_limit: 2, // 突发容量为两个包。
                ..Default::default()
            };
            acl_v1.chains[0].rules.push(rule);
        }

        let processor = AclProcessor::new(acl_config);
        let packet_info = create_test_packet_info();

        // 首个请求应获准。
        let result1 = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result1.action, Action::Allow);
        assert_eq!(result1.matched_rule, Some(RuleId::Priority(200)));

        // 缓存的规则允许发送突发窗口内的第二个包。
        assert_eq!(
            processor
                .process_packet(&packet_info, ChainType::Inbound)
                .action,
            Action::Allow
        );

        // 下一请求将触发限速。
        let result2 = processor.process_packet(&packet_info, ChainType::Inbound);
        assert_eq!(result2.action, Action::Drop);
        assert_eq!(result2.matched_rule, Some(RuleId::Priority(200)));
        assert!(!result2.should_log);

        let stats = processor.get_rules_stats();
        let counts = stats[0].stat.as_ref().unwrap();
        assert_eq!(counts.packet_count, 2);
        assert_eq!(counts.byte_count, 2 * packet_info.packet_size as u64);

        assert!(matches!(
            result2.log_context,
            Some(AclLogContext::RateLimitDrop)
        ));
    }
}
