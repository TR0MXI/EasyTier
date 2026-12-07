mod matcher;
#[cfg(test)]
mod tests;
mod types;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use atomic_shim::AtomicU64;
use easytier_proto::acl::*;
use tokio::task::JoinSet;

use crate::foundation::{RapidDashMap, time::Instant};

pub(crate) use types::AclCacheEntry;
use types::RuleCounters;
pub use types::{
    AclCacheKey, AclLogContext, AclResult, AclStatKey, AclStatType, AclStatsCounters, ConnTrackKey,
    ConnTrackTable, FastLookupRule, PacketInfo, RateLimitKey, RateLimitValue, RuleId, SharedState,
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
    conn_track: Arc<ConnTrackTable>,

    // 按规则保存限速令牌桶。
    rate_limiters: Arc<RapidDashMap<RateLimitKey, Arc<RateLimitValue>>>,

    // 支持近似 LRU 后台清理的规则查找缓存。
    rule_cache: Arc<RapidDashMap<AclCacheKey, Arc<AclCacheEntry>>>,
    rule_cache_len: Arc<AtomicUsize>,
    cache_max_size: usize,
    cache_cleanup_interval: Duration,
    cache_origin: Instant,

    // 固定数组原子统计计数。
    stats: Arc<AclStatsCounters>,

    tasks: JoinSet<()>,
}

impl AclProcessor {
    /// 使用预先构建的不可变规则创建 ACL 处理器。
    #[cfg(test)]
    pub fn new(acl_config: Acl) -> Self {
        Self::new_with_shared_state(acl_config, None, None, None)
    }

    /// 创建禁用状态的空处理器，不启动任何后台清理任务。
    pub fn new_disabled(shared_state: Option<SharedState>) -> Self {
        let (conn_track, rate_limiters, stats) = match shared_state {
            Some((conn_track, rate_limiters, stats)) => (conn_track, rate_limiters, stats),
            None => (
                Arc::new(ConnTrackTable::default()),
                Arc::default(),
                Arc::default(),
            ),
        };
        Self {
            inbound_rules: Vec::new(),
            outbound_rules: Vec::new(),
            forward_rules: Vec::new(),
            default_inbound_action: Action::Allow,
            default_outbound_action: Action::Allow,
            default_forward_action: Action::Allow,
            default_rule_stats: Arc::default(),
            conn_track,
            rate_limiters,
            rule_cache: Arc::default(),
            rule_cache_len: Arc::new(AtomicUsize::new(0)),
            cache_max_size: 1024,
            cache_cleanup_interval: Duration::from_secs(20),
            cache_origin: Instant::now(),
            stats,
            tasks: JoinSet::new(),
        }
    }

    /// 创建复用现有连接跟踪和限速状态的处理器，用于热更新规则。
    pub fn new_with_shared_state(
        acl_config: Acl,
        conn_track: Option<Arc<ConnTrackTable>>,
        rate_limiters: Option<Arc<RapidDashMap<RateLimitKey, Arc<RateLimitValue>>>>,
        stats: Option<Arc<AclStatsCounters>>,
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
            conn_track: conn_track.unwrap_or_else(|| Arc::new(ConnTrackTable::default())),
            rate_limiters: rate_limiters.unwrap_or_default(),
            rule_cache: Arc::default(), // 新处理器使用空缓存。
            rule_cache_len: Arc::new(AtomicUsize::new(0)),
            cache_max_size: 1024,
            cache_cleanup_interval: Duration::from_secs(20),
            cache_origin: Instant::now(),
            stats: stats.unwrap_or_default(),
            tasks,
        };

        processor.start_cache_cleanup_task();
        processor
    }

    #[inline]
    pub(super) fn now_ms(&self) -> u64 {
        self.cache_origin.elapsed().as_millis() as u64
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
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let rate_limiters = self.rate_limiters.clone();
        let rule_cache = self.rule_cache.clone();
        let rule_cache_len = self.rule_cache_len.clone();
        let cache_max_size = self.cache_max_size;
        let cleanup_interval = self.cache_cleanup_interval;
        let cache_origin = self.cache_origin;
        let conn_track = self.conn_track.clone();

        self.tasks.spawn(async move {
            let mut interval = crate::foundation::time::interval(cleanup_interval);
            let cleanup_interval_ms = cleanup_interval.as_millis() as u64;
            loop {
                interval.tick().await;
                let now_ms = cache_origin.elapsed().as_millis() as u64;
                Self::cleanup_cache(&rule_cache, &rule_cache_len, cache_max_size, now_ms);
                rule_cache.shrink_to_fit();

                rate_limiters.retain(|_, v| {
                    now_ms.saturating_sub(v.last_update_ms.load(Relaxed)) < cleanup_interval_ms
                });
                rate_limiters.shrink_to_fit();

                conn_track.cleanup_expired(60);
            }
        });
    }

    /// 按最近使用情况在后台清理缓存，不在数据面热路径执行同步排序。
    fn cleanup_cache(
        cache: &RapidDashMap<AclCacheKey, Arc<AclCacheEntry>>,
        cache_len: &AtomicUsize,
        max_size: usize,
        now_ms: u64,
    ) {
        // 移除最近 15 秒未访问的条目。
        const CACHE_TTL_MS: u64 = 15_000;
        cache.retain(|_, entry| {
            now_ms.saturating_sub(entry.last_access_ms.load(Relaxed)) < CACHE_TTL_MS
        });

        let current_size = cache.len();
        if current_size <= max_size {
            cache_len.store(current_size, Relaxed);
            return;
        }

        // 后台任务中按最近访问时间淘汰最旧的条目。
        let mut entries: Vec<(AclCacheKey, u64)> = cache
            .iter()
            .map(|entry| {
                (
                    entry.key().clone(),
                    entry.value().last_access_ms.load(Relaxed),
                )
            })
            .collect();

        entries.sort_by_key(|(_, last_access_ms)| *last_access_ms);

        let to_remove = current_size - max_size + (max_size / 5);
        for (key, _) in entries.into_iter().take(to_remove) {
            cache.remove(&key);
        }

        let remaining = cache.len();
        cache_len.store(remaining, Relaxed);
        tracing::debug!(
            "Cache cleanup completed: removed {} entries, current size: {}",
            to_remove,
            remaining
        );
    }

    pub(crate) fn process_packet_with_cache_entry(
        &self,
        packet_info: &PacketInfo,
        cache_entry: &AclCacheEntry,
        now_ms: u64,
    ) -> AclResult {
        for rate_limiter in &cache_entry.rate_limiters {
            rate_limiter.touch(now_ms);
            if !rate_limiter.token_bucket.try_consume(1) {
                return AclResult {
                    action: Action::Drop,
                    matched_rule: Some(cache_entry.matched_rule.clone()),
                    should_log: false,
                    log_context: Some(AclLogContext::RateLimitDrop),
                };
            }
        }

        if let Some(conn_track_key) = cache_entry.conn_track_key {
            self.check_connection_state(conn_track_key, packet_info);
        }

        cache_entry.rule_stats.record(packet_info.packet_size);

        cache_entry.acl_result.clone()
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

        // 命中缓存时仅使用共享读锁并立即释放，再执行无锁动态检查。
        if let Some(cached) = self
            .rule_cache
            .get(&cache_key)
            .map(|entry| Arc::clone(entry.value()))
        {
            let now_ms = self.now_ms();
            cached.touch(now_ms);
            self.increment_stat(AclStatKey::CacheHits);
            return self.process_packet_with_cache_entry(packet_info, &cached, now_ms);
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
        let now_ms = self.now_ms();
        let rule_stats =
            Arc::clone(matched_rule.map_or(&self.default_rule_stats, |r| &r.rule_stats));

        if let Some(rule) = matched_rule {
            let mut rate_limiters = Vec::new();
            // 已配置限速时获取或创建限速桶并检查剩余令牌。
            if rule.rate_limit > 0 {
                let rule_key = RateLimitKey::new(chain_type, rule.priority);
                let rate_limiter = self.get_or_create_rate_limiter(
                    &rule_key,
                    rule.rate_limit,
                    rule.burst_limit,
                    now_ms,
                );
                let allowed = rate_limiter.token_bucket.try_consume(1);
                rate_limiters.push(rate_limiter);
                if !allowed {
                    // 超过速率上限，丢弃此包。
                    return AclResult {
                        action: Action::Drop,
                        matched_rule: Some(RuleId::Priority(rule.priority)),
                        should_log: false,
                        log_context: Some(AclLogContext::RateLimitDrop),
                    };
                }
            }

            let (matched_rule_id, conn_track_key, acl_result) =
                if rule.stateful && rule.action == Action::Allow {
                    let conn_track_key = ConnTrackKey::from_packet_info(packet_info);
                    self.check_connection_state(conn_track_key, packet_info);
                    (
                        RuleId::Stateful(rule.priority),
                        Some(conn_track_key),
                        AclResult {
                            action: Action::Allow,
                            matched_rule: Some(RuleId::Stateful(rule.priority)),
                            should_log: false,
                            log_context: Some(AclLogContext::StatefulMatch {
                                src_ip: packet_info.src_ip,
                                dst_ip: packet_info.dst_ip,
                            }),
                        },
                    )
                } else {
                    (
                        RuleId::Priority(rule.priority),
                        None,
                        AclResult {
                            action: rule.action,
                            matched_rule: Some(RuleId::Priority(rule.priority)),
                            should_log: false,
                            log_context: Some(AclLogContext::RuleMatch {
                                src_ip: packet_info.src_ip,
                                dst_ip: packet_info.dst_ip,
                                action: rule.action,
                            }),
                        },
                    )
                };

            self.increment_stat(AclStatKey::RuleMatches);
            rule_stats.record(packet_info.packet_size);
            self.cache_result(
                cache_key,
                AclCacheEntry {
                    matched_rule: matched_rule_id,
                    last_access_ms: AtomicU64::new(now_ms),
                    conn_track_key,
                    rate_limiters,
                    acl_result: acl_result.clone(),
                    rule_stats,
                },
            );
            return acl_result;
        }

        let default_action = match chain_type {
            ChainType::Inbound => self.default_inbound_action,
            ChainType::Outbound => self.default_outbound_action,
            ChainType::Forward => self.default_forward_action,
            _ => Action::Allow,
        };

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

        let acl_result = AclResult {
            action: default_action,
            matched_rule: Some(RuleId::Default),
            should_log: false,
            log_context: Some(log_context),
        };

        rule_stats.record(packet_info.packet_size);
        self.cache_result(
            cache_key,
            AclCacheEntry {
                matched_rule: RuleId::Default,
                last_access_ms: AtomicU64::new(now_ms),
                conn_track_key: None,
                rate_limiters: Vec::new(),
                acl_result: acl_result.clone(),
                rule_stats,
            },
        );
        acl_result
    }

    /// 取得热更新时可复用的共享状态。
    pub fn get_shared_state(&self) -> SharedState {
        (
            self.conn_track.clone(),
            self.rate_limiters.clone(),
            self.stats.clone(),
        )
    }

    /// 缓存一次 ACL 判定结果；达到硬上限时跳过写入，由后台清理任务统一淘汰。
    fn cache_result(&self, cache_key: AclCacheKey, cache_entry: AclCacheEntry) {
        let hard_cap = self.cache_max_size.saturating_mul(2);
        if self.rule_cache_len.load(Relaxed) >= hard_cap {
            return;
        }
        if self
            .rule_cache
            .insert(cache_key, Arc::new(cache_entry))
            .is_none()
        {
            self.rule_cache_len.fetch_add(1, Relaxed);
        }
    }
}
