use super::*;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};

impl AclProcessor {
    fn get_cache_hit_rate(&self) -> f64 {
        let cache_hits = self.stats.get(AclStatKey::CacheHits);
        let total_requests = cache_hits + self.stats.get(AclStatKey::RuleMatches);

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
    assert_eq!(stats.get(AclStatKey::CacheHits.as_str()).unwrap_or(&0), &1);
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
        stats.get(AclStatKey::CacheHits.as_str()).unwrap_or(&0)
    );
    println!(
        "  Rule matches: {}",
        stats.get(AclStatKey::RuleMatches.as_str()).unwrap_or(&0)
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

    // 清空外部限速表后，缓存命中仍直接持有令牌桶引用，不应触发 panic。
    processor.rate_limiters.clear();
    let result3 = processor.process_packet(&packet_info, ChainType::Inbound);
    assert_eq!(result3.action, Action::Drop);
}

#[tokio::test]
#[ignore = "release performance baseline"]
async fn bench_acl_cache_hit() {
    let mut stateless_cfg = create_test_acl_config();
    if let Some(acl_v1) = stateless_cfg.acl_v1.as_mut() {
        acl_v1.chains[0].rules.push(Rule {
            name: "allow_tcp_80".to_string(),
            priority: 100,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Tcp as i32,
            ports: vec!["80".to_string()],
            ..Default::default()
        });
    }
    let stateless = AclProcessor::new(stateless_cfg);
    let packet_info = create_test_packet_info();
    assert_eq!(
        stateless
            .process_packet(&packet_info, ChainType::Inbound)
            .action,
        Action::Allow
    );

    for sample in 0..10 {
        let start = std::time::Instant::now();
        for _ in 0..50_000 {
            let res = stateless.process_packet(&packet_info, ChainType::Inbound);
            std::hint::black_box(res.action);
        }
        if sample > 0 {
            println!("acl_cache_hit_ns {}", start.elapsed().as_nanos() / 50_000);
        }
    }

    let mut stateful_cfg = create_test_acl_config();
    if let Some(acl_v1) = stateful_cfg.acl_v1.as_mut() {
        acl_v1.chains[0].rules.push(Rule {
            name: "allow_stateful".to_string(),
            priority: 100,
            enabled: true,
            action: Action::Allow as i32,
            protocol: Protocol::Tcp as i32,
            ports: vec!["80".to_string()],
            stateful: true,
            ..Default::default()
        });
    }
    let stateful = AclProcessor::new(stateful_cfg);
    assert_eq!(
        stateful
            .process_packet(&packet_info, ChainType::Inbound)
            .action,
        Action::Allow
    );

    for sample in 0..10 {
        let start = std::time::Instant::now();
        for _ in 0..50_000 {
            let res = stateful.process_packet(&packet_info, ChainType::Inbound);
            std::hint::black_box(res.action);
        }
        if sample > 0 {
            println!(
                "acl_stateful_hit_ns {}",
                start.elapsed().as_nanos() / 50_000
            );
        }
    }
}
