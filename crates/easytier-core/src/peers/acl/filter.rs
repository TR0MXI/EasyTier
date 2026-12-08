use parking_lot::Mutex;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    net::IpAddr,
    sync::{Arc, atomic::AtomicBool},
};

use crate::foundation::{
    RapidDashMap,
    time::{AtomicTimestampMs, CoarseClock},
};
use arc_swap::ArcSwap;
use easytier_proto::acl::{Acl, AclStats, Action, ChainType, Protocol};
use tokio_util::task::AbortOnDropHandle;

const DEFAULT_MAX_OUTBOUND_ALLOW_RECORDS: usize = 65_536;
const OUTBOUND_ALLOW_TTL_MS: u64 = 30_000;
const OUTBOUND_ALLOW_REFRESH_MS: u64 = 1_000;

use crate::{
    packet::{
        PacketType, ZCPacket,
        ip::{
            IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_TCP, IP_PROTO_UDP, IP_PROTO_UNSPECIFIED,
            ParsedIpPacket, parse_ip_packet, parse_transport_ports,
        },
    },
    peers::acl::processor::{AclProcessor, AclResult, AclStatKey, AclStatType, PacketInfo},
};

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

impl ParsedIpPacket<'_> {
    fn can_use_allow_record(&self, is_in: bool) -> bool {
        let expected_type = match (self.protocol, is_in) {
            (IP_PROTO_ICMP, false) => ICMP_ECHO_REQUEST,
            (IP_PROTO_ICMP, true) => ICMP_ECHO_REPLY,
            (IP_PROTO_ICMPV6, false) => ICMPV6_ECHO_REQUEST,
            (IP_PROTO_ICMPV6, true) => ICMPV6_ECHO_REPLY,
            (IP_PROTO_UNSPECIFIED, _) => return false,
            _ => return true,
        };
        if self.is_non_initial_fragment {
            // 尾片没有 ICMP 首部，可使用已有响应记录，但不能新建。反向请求的首片仍需获准，对端才可能完成重组。
            return is_in;
        }
        self.transport_payload.len() >= 8
            && self.transport_payload[0] == expected_type
            && self.transport_payload[1] == 0
    }
}

fn acl_protocol(protocol: u8) -> Protocol {
    match protocol {
        IP_PROTO_TCP => Protocol::Tcp,
        IP_PROTO_UDP => Protocol::Udp,
        IP_PROTO_ICMP => Protocol::Icmp,
        IP_PROTO_ICMPV6 => Protocol::IcmPv6,
        _ => Protocol::Unspecified,
    }
}

#[derive(Debug, Eq, PartialEq, Hash)]
struct OutboundAllowRecord {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: Protocol,
}

impl OutboundAllowRecord {
    fn new_from_inbound_packet(p: &PacketInfo) -> Self {
        Self {
            src_ip: p.src_ip,
            dst_ip: p.dst_ip,
            src_port: p.src_port,
            dst_port: p.dst_port,
            protocol: p.protocol,
        }
    }

    fn new_from_outbound_packet(p: &PacketInfo) -> Self {
        Self {
            src_ip: p.dst_ip,
            dst_ip: p.src_ip,
            src_port: p.dst_port,
            dst_port: p.src_port,
            protocol: p.protocol,
        }
    }
}

/// 可注册到包处理链中的 ACL 过滤器，通过原子替换处理器热更新规则。
pub struct AclFilter {
    // 使用 ArcSwap 在热加载期间原子替换处理器。
    acl_processor: ArcSwap<AclProcessor>,
    acl_enabled: AtomicBool,

    // 跟踪已放行的出站包，以便放行对应入站响应。
    outbound_allow_records: Arc<RapidDashMap<OutboundAllowRecord, AtomicTimestampMs>>,
    outbound_allow_len: Arc<AtomicUsize>,
    clock: CoarseClock,
    clean_task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl Default for AclFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl AclFilter {
    pub fn new() -> Self {
        Self {
            acl_processor: ArcSwap::from(Arc::new(AclProcessor::new_disabled(None))),
            acl_enabled: AtomicBool::new(false),
            outbound_allow_records: Arc::default(),
            outbound_allow_len: Arc::new(AtomicUsize::new(0)),
            clock: CoarseClock::new(),
            clean_task: Mutex::new(None),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn start_cleanup_task_if_needed(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut guard = self.clean_task.lock();
        if guard.is_some() {
            return;
        }
        let records = self.outbound_allow_records.clone();
        let len = self.outbound_allow_len.clone();
        let clock = self.clock;
        *guard = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(30)).await;
                let now_ms = clock.now_ms();
                records.retain(|_, v| now_ms.saturating_sub(v.load()) < OUTBOUND_ALLOW_TTL_MS);
                len.store(records.len(), Ordering::Relaxed);
                records.shrink_to_fit();
            }
        })));
    }

    pub(crate) async fn stop_cleanup_task(&self) {
        let task = self.clean_task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        // 同时释放处理器内部的周期清理任务，保留统计和连接跟踪状态。
        let shared_state = self.acl_processor.load().get_shared_state();
        self.acl_processor
            .store(Arc::new(AclProcessor::new_disabled(Some(shared_state))));
    }

    /// 构建新处理器并原子切换规则，保留连接跟踪和限速状态。
    pub fn reload_rules(&self, acl_config: Option<&Acl>) {
        self.outbound_allow_records.clear();
        self.outbound_allow_len.store(0, Ordering::Relaxed);

        let current_processor = self.acl_processor.load();
        let (conn_track, rate_limiters, stats) = current_processor.get_shared_state();

        let Some(acl_config) = acl_config else {
            self.acl_enabled.store(false, Ordering::Relaxed);
            self.acl_processor
                .store(Arc::new(AclProcessor::new_disabled(Some((
                    conn_track,
                    rate_limiters,
                    stats,
                )))));
            if let Some(task) = self.clean_task.lock().take() {
                task.abort();
            }
            return;
        };

        // 将共享状态交给新处理器。
        let new_processor = AclProcessor::new_with_shared_state(
            acl_config.clone(),
            Some(conn_track),
            Some(rate_limiters),
            Some(stats),
        );

        // 原子发布新处理器并按需启动清理任务。
        self.acl_processor.store(Arc::new(new_processor));
        self.acl_enabled.store(true, Ordering::Relaxed);
        self.start_cleanup_task_if_needed();

        tracing::info!("ACL rules hot reloaded with preserved state (lock-free)");
    }

    /// 取得处理本次数据包所用的规则快照。
    pub fn get_processor(&self) -> Arc<AclProcessor> {
        self.acl_processor.load_full()
    }

    pub fn get_stats(&self) -> AclStats {
        let processor = self.get_processor();
        let global_stats = processor.get_stats();
        let (conn_track, _, _) = processor.get_shared_state();
        let rules_stats = processor.get_rules_stats();

        AclStats {
            global: global_stats.into_iter().collect(),
            conn_track: conn_track.snapshot_entries(),
            rules: rules_stats,
        }
    }

    /// 提取 ACL 判定所需的包头信息。
    fn extract_packet_info(
        &self,
        packet: &ZCPacket,
        is_in: bool,
        route: &(dyn crate::peers::route::Route + Send + Sync + 'static),
    ) -> Option<(PacketInfo, bool)> {
        let payload = packet.payload();

        let parsed = parse_ip_packet(payload)?;
        let (protocol, (src_port, dst_port), can_use_allow_record) =
            match parse_transport_ports(parsed.protocol, parsed.transport_payload) {
                Some(ports) => (
                    acl_protocol(parsed.protocol),
                    ports,
                    parsed.can_use_allow_record(is_in),
                ),
                // IP 地址仍可用于链判定；缺少传输首部时不匹配端口或登记响应记录。
                None => (Protocol::Unspecified, (None, None), false),
            };

        let src_groups = packet
            .get_src_peer_id()
            .map(|peer_id| route.get_peer_groups(peer_id))
            .unwrap_or_else(|| Arc::new(Vec::new()));
        let dst_groups = packet
            .get_dst_peer_id()
            .map(|peer_id| route.get_peer_groups(peer_id))
            .unwrap_or_else(|| Arc::new(Vec::new()));

        Some((
            PacketInfo {
                src_ip: parsed.src_ip,
                dst_ip: parsed.dst_ip,
                src_port,
                dst_port,
                protocol,
                packet_size: payload.len(),
                src_groups,
                dst_groups,
            },
            can_use_allow_record,
        ))
    }

    /// 处理 ACL 判定结果，并按配置记录日志。
    pub fn handle_acl_result(
        &self,
        result: &AclResult,
        packet_info: &PacketInfo,
        chain_type: ChainType,
        processor: &AclProcessor,
    ) {
        if result.should_log
            && let Some(ref log_context) = result.log_context
        {
            let log_message = log_context.to_message();
            tracing::info!(
                src_ip = %packet_info.src_ip,
                dst_ip = %packet_info.dst_ip,
                src_port = packet_info.src_port,
                dst_port = packet_info.dst_port,
                src_group = packet_info.src_groups.join(","),
                dst_group = packet_info.dst_groups.join(","),
                protocol = ?packet_info.protocol,
                action = ?result.action,
                rule = result.matched_rule_str().as_deref().unwrap_or("unknown"),
                chain_type = ?chain_type,
                "ACL: {}", log_message
            );
        }

        // 更新处理器中的全局统计。
        match result.action {
            Action::Allow => {
                processor.increment_stat(AclStatKey::PacketsAllowed);
                processor.increment_stat(AclStatKey::from_chain_and_action(
                    chain_type,
                    AclStatType::Allowed,
                ));
                tracing::trace!("ACL: Packet allowed");
            }
            Action::Drop => {
                processor.increment_stat(AclStatKey::PacketsDropped);
                processor.increment_stat(AclStatKey::from_chain_and_action(
                    chain_type,
                    AclStatType::Dropped,
                ));
                tracing::debug!("ACL: Packet dropped");
            }
            Action::Noop => {
                processor.increment_stat(AclStatKey::PacketsNoop);
                processor.increment_stat(AclStatKey::from_chain_and_action(
                    chain_type,
                    AclStatType::Noop,
                ));
                tracing::trace!("ACL: No operation");
            }
        }

        // 按链统计处理包数。
        processor.increment_stat(AclStatKey::from_chain_and_action(
            chain_type,
            AclStatType::Total,
        ));
        processor.increment_stat(AclStatKey::PacketsTotal);
    }

    fn classify_chain_type(
        is_in: bool,
        packet_info: &PacketInfo,
        my_ipv4: impl FnOnce() -> Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool,
    ) -> ChainType {
        if !is_in {
            return ChainType::Outbound;
        }

        let is_local_dst = match packet_info.dst_ip {
            IpAddr::V4(dst) => my_ipv4().is_some_and(|local| dst == local),
            IpAddr::V6(dst) => is_local_ipv6(dst),
        };

        if is_local_dst {
            ChainType::Inbound
        } else {
            ChainType::Forward
        }
    }

    /// 执行节点和网卡共用的访问控制逻辑。
    pub fn process_packet_with_acl(
        &self,
        packet: &ZCPacket,
        is_in: bool,
        my_ipv4: impl FnOnce() -> Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool,
        route: &(dyn crate::peers::route::Route + Send + Sync + 'static),
    ) -> bool {
        if !self.acl_enabled.load(Ordering::Relaxed) {
            return true;
        }

        let Some(pm_header) = packet.peer_manager_header() else {
            return true;
        };
        if pm_header.packet_type != PacketType::Data as u8 {
            return true;
        }

        let (packet_info, can_use_allow_record) =
            match self.extract_packet_info(packet, is_in, route) {
                Some(info) => info,
                None => {
                    tracing::warn!(
                        "Failed to extract packet info from {:?} packet, header: {:?}",
                        if is_in { "inbound" } else { "outbound" },
                        packet.peer_manager_header()
                    );
                    // 放行未知包。
                    return true;
                }
            };

        let chain_type = Self::classify_chain_type(is_in, &packet_info, my_ipv4, is_local_ipv6);

        let processor = self.get_processor();

        let acl_result = processor.process_packet(&packet_info, chain_type);

        self.handle_acl_result(&acl_result, &packet_info, chain_type, &processor);

        match acl_result.action {
            Action::Allow | Action::Noop => {
                if matches!(chain_type, ChainType::Outbound) && can_use_allow_record {
                    let record = OutboundAllowRecord::new_from_outbound_packet(&packet_info);
                    let now_ms = self.now_ms();
                    if let Some(existing) = self.outbound_allow_records.get(&record) {
                        existing.value().touch(now_ms, OUTBOUND_ALLOW_REFRESH_MS);
                    } else if self.outbound_allow_len.load(Ordering::Relaxed)
                        < DEFAULT_MAX_OUTBOUND_ALLOW_RECORDS
                        && self
                            .outbound_allow_records
                            .insert(record, AtomicTimestampMs::new(now_ms))
                            .is_none()
                    {
                        self.outbound_allow_len.fetch_add(1, Ordering::Relaxed);
                    }
                }
                true
            }
            Action::Drop => {
                if is_in && can_use_allow_record {
                    let record = OutboundAllowRecord::new_from_inbound_packet(&packet_info);
                    if let Some(entry) = self.outbound_allow_records.get(&record) {
                        let now_ms = self.now_ms();
                        let prev = entry.value().load();
                        if now_ms.saturating_sub(prev) < OUTBOUND_ALLOW_TTL_MS {
                            entry.value().touch(now_ms, OUTBOUND_ALLOW_REFRESH_MS);
                            tracing::trace!(
                                "ACL: Allowing {:?} packet from {} to {} because of existing allow record, chain_type: {:?}",
                                packet_info.protocol,
                                packet_info.src_ip,
                                packet_info.dst_ip,
                                chain_type,
                            );
                            return true;
                        }
                    }
                }

                tracing::trace!(
                    "ACL: Dropping {:?} packet from {} to {}, chain_type: {:?}",
                    packet_info.protocol,
                    packet_info.src_ip,
                    packet_info.dst_ip,
                    chain_type,
                );

                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::Arc,
    };

    use crate::foundation::time::Instant;

    use easytier_proto::acl::{Acl, AclV1, Action, Chain, ChainType, Protocol, Rule};

    use crate::{
        packet::ip::{
            IPV6_AUTHENTICATION, IPV6_DESTINATION_OPTIONS, IPV6_FRAGMENT, IPV6_HOP_BY_HOP,
            IPV6_ROUTING,
        },
        peers::acl::processor::PacketInfo,
    };

    use super::{
        AclFilter, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
        IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_TCP, IP_PROTO_UDP, IP_PROTO_UNSPECIFIED,
        OutboundAllowRecord, PacketType, ZCPacket, acl_protocol, parse_ip_packet,
        parse_transport_ports,
    };

    impl AclFilter {
        pub(crate) fn cleanup_task_is_stopped(&self) -> bool {
            self.clean_task.lock().is_none()
        }
    }

    fn packet_info(dst_ip: IpAddr) -> PacketInfo {
        PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip,
            src_port: Some(1234),
            dst_port: Some(80),
            protocol: Protocol::Tcp,
            packet_size: 64,
            src_groups: Arc::new(Vec::new()),
            dst_groups: Arc::new(Vec::new()),
        }
    }

    #[test]
    fn parse_ipv4_tcp_packet_extracts_addrs_and_ports() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = IP_PROTO_TCP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&80u16.to_be_bytes());

        let parsed = parse_ip_packet(&packet).unwrap();
        let (src_port, dst_port) =
            parse_transport_ports(parsed.protocol, parsed.transport_payload).unwrap();

        assert_eq!(parsed.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parsed.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(acl_protocol(parsed.protocol), Protocol::Tcp);
        assert_eq!(src_port, Some(1234));
        assert_eq!(dst_port, Some(80));
    }

    #[test]
    fn parse_ipv6_udp_packet_extracts_addrs_and_ports() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8u16.to_be_bytes());
        packet[6] = IP_PROTO_UDP;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet[40..42].copy_from_slice(&5353u16.to_be_bytes());
        packet[42..44].copy_from_slice(&53u16.to_be_bytes());

        let parsed = parse_ip_packet(&packet).unwrap();
        let (src_port, dst_port) =
            parse_transport_ports(parsed.protocol, parsed.transport_payload).unwrap();

        assert_eq!(parsed.src_ip, IpAddr::V6(src));
        assert_eq!(parsed.dst_ip, IpAddr::V6(dst));
        assert_eq!(acl_protocol(parsed.protocol), Protocol::Udp);
        assert_eq!(src_port, Some(5353));
        assert_eq!(dst_port, Some(53));
    }

    #[test]
    fn parse_ipv4_uses_declared_total_length() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet[9] = IP_PROTO_TCP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&80u16.to_be_bytes());

        let parsed = parse_ip_packet(&packet).unwrap();

        assert_eq!(parsed.transport_payload.len(), 4);
        assert!(parse_transport_ports(parsed.protocol, parsed.transport_payload).is_none());
    }

    #[test]
    fn parse_ipv6_uses_declared_payload_length() {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&4u16.to_be_bytes());
        packet[6] = IP_PROTO_UDP;
        packet[40..42].copy_from_slice(&5353u16.to_be_bytes());
        packet[42..44].copy_from_slice(&53u16.to_be_bytes());

        let parsed = parse_ip_packet(&packet).unwrap();

        assert_eq!(parsed.transport_payload.len(), 4);
        assert!(parse_transport_ports(parsed.protocol, parsed.transport_payload).is_none());
    }

    #[test]
    fn parse_ipv4_keeps_pnet_ihl_less_than_five_behavior() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x44;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = IP_PROTO_TCP;
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&80u16.to_be_bytes());

        let parsed = parse_ip_packet(&packet).unwrap();
        let (src_port, dst_port) =
            parse_transport_ports(parsed.protocol, parsed.transport_payload).unwrap();

        assert_eq!(parsed.transport_payload.len(), 20);
        assert_eq!(src_port, Some(1234));
        assert_eq!(dst_port, Some(80));
    }

    #[test]
    fn parse_ipv4_keeps_pnet_truncated_options_behavior() {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x4f;
        packet[2..4].copy_from_slice(&60u16.to_be_bytes());
        packet[9] = IP_PROTO_ICMP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);

        let parsed = parse_ip_packet(&packet).unwrap();
        let (src_port, dst_port) =
            parse_transport_ports(parsed.protocol, parsed.transport_payload).unwrap();

        assert_eq!(parsed.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parsed.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(acl_protocol(parsed.protocol), Protocol::Icmp);
        assert!(parsed.transport_payload.is_empty());
        assert_eq!(src_port, None);
        assert_eq!(dst_port, None);
    }

    #[test]
    fn classify_chain_type_keeps_unspecified_ipv4_as_forward_when_no_local_ipv4() {
        let packet_info = packet_info(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let chain = AclFilter::classify_chain_type(true, &packet_info, || None, |_| false);

        assert_eq!(chain, ChainType::Forward);
    }

    #[test]
    fn ipv4_non_initial_fragments_do_not_spoof_ports_or_fail_open_acl() {
        let filter = AclFilter::new();
        filter.reload_rules(Some(&Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    name: "inbound".into(),
                    chain_type: ChainType::Inbound as i32,
                    enabled: true,
                    default_action: Action::Drop as i32,
                    rules: vec![Rule {
                        name: "allow_tcp_8081".into(),
                        enabled: true,
                        action: Action::Allow as i32,
                        protocol: Protocol::Tcp as i32,
                        ports: vec!["8081".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }));

        for payload_len in [8usize, 24usize] {
            let total_len = 20 + payload_len;
            let mut bytes = vec![0u8; total_len];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            // 非首片（offset = 1 * 8 = 8）。
            bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
            bytes[9] = IP_PROTO_TCP;
            bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
            bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
            // 在分片载荷前 4 字节伪造被放行的端口 8081。
            bytes[20..22].copy_from_slice(&12345u16.to_be_bytes());
            bytes[22..24].copy_from_slice(&8081u16.to_be_bytes());

            let mut packet = ZCPacket::new_with_payload(&bytes);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            let (info, can_use_allow_record) = filter
                .extract_packet_info(&packet, true, &TestRoute)
                .expect("non-initial IPv4 fragment must still produce ACL info");
            assert_eq!(info.protocol, Protocol::Unspecified);
            assert_eq!((info.src_port, info.dst_port), (None, None));
            assert!(!can_use_allow_record);
            assert!(!filter.process_packet_with_acl(
                &packet,
                true,
                || Some(Ipv4Addr::new(10, 0, 0, 2)),
                |_| false,
                &TestRoute,
            ));
        }
    }

    #[test]
    fn classify_chain_type_treats_public_ipv6_lease_as_inbound() {
        let leased_ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0x123);
        let packet_info = packet_info(IpAddr::V6(leased_ipv6));

        let chain =
            AclFilter::classify_chain_type(true, &packet_info, || None, |ip| ip == leased_ipv6);

        assert_eq!(chain, ChainType::Inbound);
    }

    #[test]
    fn classify_chain_type_keeps_non_local_ipv6_as_forward() {
        let leased_ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0x123);
        let packet_info = packet_info(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0xffff, 2, 0, 0, 0, 0x100,
        )));

        let chain =
            AclFilter::classify_chain_type(true, &packet_info, || None, |ip| ip == leased_ipv6);

        assert_eq!(chain, ChainType::Forward);
    }

    // IPv6 测试包同时包含扩展首部和分片首部，偏移为零表示原子分片；IPv4 使用未分片包。
    fn icmp_packet(ipv6: bool, message_type: u8, fragment_offset: u16) -> Vec<u8> {
        let mut packet = if ipv6 {
            let mut packet = vec![0u8; 64];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&24u16.to_be_bytes());
            packet[6] = IPV6_HOP_BY_HOP;
            packet[40] = IPV6_FRAGMENT;
            packet[48] = IP_PROTO_ICMPV6;
            packet[50..52].copy_from_slice(&(fragment_offset << 3).to_be_bytes());
            packet
        } else {
            let mut packet = vec![0u8; 28];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&28u16.to_be_bytes());
            packet[6..8].copy_from_slice(&fragment_offset.to_be_bytes());
            packet[9] = IP_PROTO_ICMP;
            packet
        };
        let icmp_offset = packet.len() - 8;
        packet[icmp_offset] = message_type;
        packet
    }

    #[test]
    fn icmp_allow_records_only_accept_requests_outbound_and_replies_inbound() {
        for (ipv6, request, reply) in [
            (false, ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY),
            (true, ICMPV6_ECHO_REQUEST, ICMPV6_ECHO_REPLY),
        ] {
            for (message_type, is_in) in [(request, false), (reply, true)] {
                let mut packet = icmp_packet(ipv6, message_type, 0);
                let parsed = parse_ip_packet(&packet).unwrap();
                assert!(parsed.can_use_allow_record(is_in));
                assert!(!parsed.can_use_allow_record(!is_in));

                // 后续还有数据的首片也须执行相同检查。
                if ipv6 {
                    packet[51] |= 1;
                } else {
                    packet[6] |= 0x20;
                }
                let parsed = parse_ip_packet(&packet).unwrap();
                assert!(!parsed.is_non_initial_fragment);
                assert!(parsed.can_use_allow_record(is_in));
                assert!(!parsed.can_use_allow_record(!is_in));

                let code_offset = packet.len() - 7;
                packet[code_offset] = 1;
                assert!(
                    !parse_ip_packet(&packet)
                        .unwrap()
                        .can_use_allow_record(is_in)
                );
                packet[code_offset] = 0;
                packet.pop();
                assert!(
                    !parse_ip_packet(&packet)
                        .unwrap()
                        .can_use_allow_record(is_in)
                );
            }
            let packet = icmp_packet(ipv6, 3, 0);
            let parsed = parse_ip_packet(&packet).unwrap();
            assert!(!parsed.can_use_allow_record(false));
            assert!(!parsed.can_use_allow_record(true));

            // 尾片数据即使外观像请求，也不能作为 ICMP 首部解析。
            let packet = icmp_packet(ipv6, request, 1);
            let parsed = parse_ip_packet(&packet).unwrap();
            assert!(parsed.is_non_initial_fragment);
            assert!(parsed.can_use_allow_record(true));
            assert!(!parsed.can_use_allow_record(false));
        }
    }

    #[test]
    fn ipv6_fragment_tails_do_not_infer_icmp_from_payload() {
        let mut packet = icmp_packet(true, ICMPV6_ECHO_REPLY, 1);
        packet[48] = IPV6_DESTINATION_OPTIONS;
        packet[56] = IP_PROTO_ICMPV6;
        let parsed = parse_ip_packet(&packet).unwrap();
        assert_eq!(parsed.protocol, IP_PROTO_UNSPECIFIED);
        assert!(!parsed.can_use_allow_record(true));

        packet[48] = IP_PROTO_UDP;
        let parsed = parse_ip_packet(&packet).unwrap();
        assert_eq!(acl_protocol(parsed.protocol), Protocol::Unspecified);
        assert!(!parsed.can_use_allow_record(true));
    }

    #[test]
    fn parse_ipv6_keeps_addresses_when_fragment_header_exceeds_declared_payload() {
        let mut packet = icmp_packet(true, ICMPV6_ECHO_REPLY, 0);
        packet[4..6].copy_from_slice(&12u16.to_be_bytes());
        let parsed = parse_ip_packet(&packet).unwrap();
        assert_eq!(parsed.protocol, IP_PROTO_UNSPECIFIED);
        assert!(!parsed.can_use_allow_record(true));
    }

    struct TestRoute;

    #[async_trait::async_trait]
    impl crate::peers::route::Route for TestRoute {
        async fn open(&self, _: crate::peers::route::RouteInterfaceBox) -> Result<u8, ()> {
            unreachable!()
        }
        async fn close(&self) {
            unreachable!()
        }
        fn get_next_hop(&self, _: u32) -> Option<u32> {
            unreachable!()
        }
        async fn list_routes(&self) -> Vec<crate::proto::core_peer::peer::Route> {
            unreachable!()
        }
        async fn list_proxy_cidrs(&self) -> std::collections::BTreeSet<cidr::Ipv4Cidr> {
            unreachable!()
        }
        async fn get_peer_info(&self, _: u32) -> Option<crate::proto::peer_rpc::RoutePeerInfo> {
            unreachable!()
        }
        async fn get_peer_info_last_update_time(&self) -> Instant {
            unreachable!()
        }
        fn get_peer_groups(&self, _: u32) -> Arc<Vec<String>> {
            Arc::new(vec![])
        }
    }

    fn assert_ipv6_unknown_payload_follows_acl(next_header: u8, payload: &[u8]) {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes[6] = next_header;
        bytes[8..24].copy_from_slice(&src.octets());
        bytes[24..40].copy_from_slice(&dst.octets());
        bytes.extend_from_slice(payload);
        let mut packet = ZCPacket::new_with_payload(&bytes);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let filter = AclFilter::new();
        let (info, can_use_allow_record) = filter
            .extract_packet_info(&packet, true, &TestRoute)
            .unwrap();
        assert_eq!(info.src_ip, IpAddr::V6(src));
        assert_eq!(info.dst_ip, IpAddr::V6(dst));
        assert_eq!(info.protocol, Protocol::Unspecified);
        assert_eq!((info.src_port, info.dst_port), (None, None));
        assert!(!can_use_allow_record);

        // 未知载荷仍须遵守链策略，不能把碰巧类似端口的字节用来匹配传输层规则。
        for action in [Action::Drop, Action::Allow] {
            filter.reload_rules(Some(&Acl {
                acl_v1: Some(AclV1 {
                    chains: vec![Chain {
                        name: "inbound".into(),
                        chain_type: ChainType::Inbound as i32,
                        enabled: true,
                        default_action: action as i32,
                        rules: [Protocol::Tcp, Protocol::Udp, Protocol::Any]
                            .into_iter()
                            .map(|protocol| Rule {
                                name: format!("allow_{protocol:?}_8081"),
                                enabled: true,
                                action: Action::Allow as i32,
                                protocol: protocol as i32,
                                ports: vec!["8081".into()],
                                ..Default::default()
                            })
                            .collect(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            }));
            assert_eq!(
                filter.process_packet_with_acl(&packet, true, || None, |ip| ip == dst, &TestRoute),
                action == Action::Allow,
            );
            assert!(filter.process_packet_with_acl(&packet, false, || None, |_| false, &TestRoute));
            assert!(filter.outbound_allow_records.is_empty());
        }
    }

    #[test]
    fn incomplete_transport_headers_follow_the_ip_acl() {
        for protocol in [IP_PROTO_TCP, IP_PROTO_UDP] {
            assert_ipv6_unknown_payload_follows_acl(protocol, &[]);
        }
    }

    #[tokio::test]
    async fn ipv6_malformed_extension_headers_follow_acl() {
        for protocol in [
            IPV6_HOP_BY_HOP,
            IPV6_ROUTING,
            IPV6_DESTINATION_OPTIONS,
            IPV6_AUTHENTICATION,
            IPV6_FRAGMENT,
        ] {
            for len in [0, 1, 4, 7] {
                assert_ipv6_unknown_payload_follows_acl(protocol, &vec![0; len]);
            }
        }
        // 长度字段超出实际可用的选项或 AH 首部。
        for protocol in [IPV6_HOP_BY_HOP, IPV6_AUTHENTICATION] {
            assert_ipv6_unknown_payload_follows_acl(protocol, &[IP_PROTO_UDP, 2, 0, 0, 0, 0, 0, 0]);
        }
        // 第二个分片首部不应进入全局解析失败的处理分支。
        assert_ipv6_unknown_payload_follows_acl(
            IPV6_FRAGMENT,
            &[
                IPV6_FRAGMENT,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                IP_PROTO_ICMPV6,
                0,
                0,
                0,
                0,
                0,
                0,
                2,
            ],
        );
        // 扩展首部有效，后续传输层首部被截断。
        for protocol in [IP_PROTO_TCP, IP_PROTO_UDP] {
            assert_ipv6_unknown_payload_follows_acl(
                IPV6_HOP_BY_HOP,
                &[protocol, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x1f, 0x91],
            );
        }
    }

    #[tokio::test]
    async fn ipv6_transport_fragment_tails_follow_acl() {
        for protocol in [IP_PROTO_TCP, IP_PROTO_UDP] {
            for len in [4, 8, 24] {
                let mut payload = vec![protocol, 0, 0, 8, 0, 0, 0, 1];
                payload.extend_from_slice(&[0x12, 0x34, 0x1f, 0x91]);
                payload.resize(8 + len, 0);
                assert_ipv6_unknown_payload_follows_acl(IPV6_FRAGMENT, &payload);
            }
        }
    }

    #[tokio::test]
    async fn reload_rules_clears_outbound_allow_records() {
        let filter = AclFilter::new();
        assert!(filter.cleanup_task_is_stopped());
        filter.outbound_allow_records.insert(
            OutboundAllowRecord {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                src_port: Some(1234),
                dst_port: Some(80),
                protocol: Protocol::Tcp,
            },
            super::AtomicTimestampMs::new(0),
        );
        assert_eq!(filter.outbound_allow_records.len(), 1);

        filter.reload_rules(Some(&Acl::default()));
        assert!(!filter.cleanup_task_is_stopped());

        assert_eq!(filter.outbound_allow_records.len(), 0);

        filter.outbound_allow_records.insert(
            OutboundAllowRecord {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                src_port: Some(4321),
                dst_port: Some(443),
                protocol: Protocol::Tcp,
            },
            super::AtomicTimestampMs::new(0),
        );
        assert_eq!(filter.outbound_allow_records.len(), 1);

        filter.reload_rules(None);
        assert!(filter.cleanup_task_is_stopped());

        assert_eq!(filter.outbound_allow_records.len(), 0);
    }

    #[tokio::test]
    async fn reload_rules_applies_updated_rate_and_burst_limit_for_same_priority() {
        let make_acl = |rate_limit: u32, burst_limit: u32| Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    name: "inbound".to_owned(),
                    chain_type: ChainType::Inbound as i32,
                    default_action: Action::Drop as i32,
                    enabled: true,
                    rules: vec![Rule {
                        name: "limited".to_owned(),
                        priority: 10,
                        action: Action::Allow as i32,
                        protocol: Protocol::Tcp as i32,
                        enabled: true,
                        rate_limit,
                        burst_limit,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };

        let filter = AclFilter::new();
        filter.reload_rules(Some(&make_acl(100, 100)));

        let packet_info = crate::peers::acl::processor::PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: Some(12345),
            dst_port: Some(80),
            protocol: Protocol::Tcp,
            packet_size: 64,
            src_groups: Arc::new(Vec::new()),
            dst_groups: Arc::new(Vec::new()),
        };

        // 在旧规则下消耗 1 个令牌，缓存下 burst=100 的令牌桶。
        assert_eq!(
            filter
                .get_processor()
                .process_packet(&packet_info, ChainType::Inbound)
                .action,
            Action::Allow
        );

        // 热更新同一优先级规则，将限速与突发收紧为 1。
        filter.reload_rules(Some(&make_acl(1, 1)));
        let processor = filter.get_processor();
        assert_eq!(
            processor
                .process_packet(&packet_info, ChainType::Inbound)
                .action,
            Action::Allow
        );
        assert_eq!(
            processor
                .process_packet(&packet_info, ChainType::Inbound)
                .action,
            Action::Drop,
            "tightened burst_limit=1 on same priority must take effect immediately after reload"
        );
    }
}
