use std::{collections::HashMap, net::IpAddr, str::FromStr as _, sync::Arc};

use easytier_proto::acl::*;

use super::{
    AclProcessor, AclStatKey, ConnTrackKey, FastLookupRule, PacketInfo, RateLimitKey,
    RateLimitValue, RuleCounters,
};

fn ip_matches_ranges(ranges: &[cidr::IpCidr], ip: IpAddr) -> bool {
    ranges.is_empty()
        || ranges.iter().any(|cidr| match (cidr, ip) {
            (cidr::IpCidr::V4(v4_cidr), IpAddr::V4(v4_addr)) => v4_cidr.contains(&v4_addr),
            (cidr::IpCidr::V6(v6_cidr), IpAddr::V6(v6_addr)) => v6_cidr.contains(&v6_addr),
            _ => false,
        })
}

fn port_matches_ranges(ranges: Option<&[AclPortRange]>, port: Option<u16>) -> bool {
    ranges.is_none_or(|ranges| {
        port.is_some_and(|port| ranges.iter().any(|range| range.contains(port)))
    })
}

fn groups_match(allowed: &std::collections::HashSet<String>, packet_groups: &[String]) -> bool {
    allowed.is_empty() || packet_groups.iter().any(|group| allowed.contains(group))
}

impl AclProcessor {
    pub(super) fn rule_matches(&self, rule: &FastLookupRule, packet_info: &PacketInfo) -> bool {
        if rule.protocol != Protocol::Any && rule.protocol as i32 != packet_info.protocol as i32 {
            return false;
        }
        if !ip_matches_ranges(&rule.src_ip_ranges, packet_info.src_ip)
            || !ip_matches_ranges(&rule.dst_ip_ranges, packet_info.dst_ip)
        {
            return false;
        }
        if !port_matches_ranges(rule.src_port_ranges.as_deref(), packet_info.src_port)
            || !port_matches_ranges(rule.dst_port_ranges.as_deref(), packet_info.dst_port)
        {
            return false;
        }
        groups_match(&rule.source_groups, &packet_info.src_groups)
            && groups_match(&rule.destination_groups, &packet_info.dst_groups)
    }

    /// 检查有状态规则需要的连接状态。
    #[inline]
    pub(super) fn check_connection_state(
        &self,
        conn_track_key: ConnTrackKey,
        packet_info: &PacketInfo,
    ) {
        self.conn_track
            .touch(conn_track_key, packet_info.packet_size);
    }

    /// 获取或创建规则对应的限速器，缓存项将直接持有其 `Arc`，避免热路径二次查表与清理竞态。
    pub(super) fn get_or_create_rate_limiter(
        &self,
        rule_key: &RateLimitKey,
        rate: u32,
        burst: u32,
        now_ms: u64,
    ) -> Arc<RateLimitValue> {
        if let Some(existing) = self.rate_limiters.get(rule_key) {
            let limiter = Arc::clone(existing.value());
            limiter.touch(now_ms);
            return limiter;
        }

        let limiter = Arc::clone(
            self.rate_limiters
                .entry(rule_key.clone())
                .or_insert_with(|| Arc::new(RateLimitValue::new(burst as u64, rate as u64, now_ms)))
                .value(),
        );
        limiter.touch(now_ms);
        limiter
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
    #[inline]
    pub fn increment_stat(&self, key: AclStatKey) {
        self.stats.increment(key);
    }

    /// 读取访问控制统计。
    pub fn get_stats(&self) -> HashMap<String, u64> {
        let mut stats = self.stats.to_map();

        stats.insert(
            AclStatKey::CacheSize.as_str().to_owned(),
            self.rule_cache.len() as u64,
        );
        stats.insert(
            AclStatKey::CacheMaxSize.as_str().to_owned(),
            self.cache_max_size as u64,
        );

        stats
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
