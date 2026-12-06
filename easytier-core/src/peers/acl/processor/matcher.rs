use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    str::FromStr as _,
    sync::Arc,
};

use dashmap::DashMap;
use easytier_proto::acl::*;

use crate::foundation::{time::Instant, token_bucket::TokenBucket};

use super::{
    AclProcessor, AclStatKey, FastLookupRule, PacketInfo, RateLimitKey, RateLimitValue,
    RuleCounters,
};

impl AclProcessor {
    pub(super) fn rule_matches(&self, rule: &FastLookupRule, packet_info: &PacketInfo) -> bool {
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

    pub(super) fn conn_track_key(&self, packet_info: &PacketInfo) -> String {
        format!(
            "{}:{}->{}:{}",
            packet_info.src_ip,
            packet_info.src_port.unwrap_or(0),
            packet_info.dst_ip,
            packet_info.dst_port.unwrap_or(0)
        )
    }

    /// 检查有状态规则需要的连接状态。
    pub(super) fn check_connection_state(&self, conn_track_key: &str, packet_info: &PacketInfo) {
        self.conn_track
            .entry(conn_track_key.to_string())
            .and_modify(|x| {
                x.last_seen = crate::foundation::time::unix_timestamp();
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
                created_at: crate::foundation::time::unix_timestamp(),
                last_seen: crate::foundation::time::unix_timestamp(),
                packet_count: 1,
                byte_count: packet_info.packet_size as u64,
            });
    }

    /// 根据规则检查当前流量额度。
    pub(super) fn check_rate_limit(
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
    pub(super) fn convert_to_fast_lookup_rule(rule: &Rule) -> FastLookupRule {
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
        let current_time = crate::foundation::time::unix_timestamp();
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
