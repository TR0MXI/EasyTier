mod matcher;
#[cfg(test)]
mod tests;
mod types;

use std::{sync::Arc, time::Duration};

use dashmap::DashMap;
use easytier_proto::acl::*;
use tokio::task::JoinSet;

use crate::foundation::{RapidDashMap, time::Instant};

pub(crate) use types::AclCacheEntry;
use types::RuleCounters;
pub use types::{
    AclCacheKey, AclLogContext, AclResult, AclStatKey, AclStatType, FastLookupRule, PacketInfo,
    RateLimitKey, RateLimitValue, RuleId, SharedState,
};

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
}
