//! 节点管理所需的可序列化配置快照。依赖节点运行状态的归一化和推导由 [`crate::peers`] 完成。

use cidr::Ipv6Cidr;
use easytier_proto::common::{Flags, PeerFeatureFlag, SecureModeConfig, StunInfo};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

use crate::proto::acl::{
    Acl, AclPortRange, AclV1, Action, Chain, ChainType, GroupInfo, Protocol, Rule,
};

use super::{
    CoreConfig, NetworkIdentity, NodeConfig, PeerPolicyConfig, RouteConfig, TrafficConfig,
};

/// 用于生成节点运行版本的产品配置和宿主输入。宿主归一化平台相关的节点、路由、身份和能力，核心根据标志和 ACL 推导节点策略。
#[derive(Debug, Clone)]
pub struct PeerRuntimeSnapshotInput {
    /// 本地节点配置。
    pub node: NodeConfig,
    /// 虚拟地址和对外通告的路由。
    pub routes: RouteConfig,
    /// 当前网络的认证身份。
    pub network_identity: NetworkIdentity,
    /// STUN 探测状态。
    pub stun_info: StunInfo,
    /// 协议和服务功能开关。
    pub flags: Flags,
    /// 节点认证使用的安全模式参数。
    pub secure_mode: Option<SecureModeConfig>,
    /// 宿主的地址选择和转发策略。
    pub host_routing: HostRoutingPolicy,
    /// 访问控制配置。
    pub acl: Option<Acl>,
    /// 向邻居通告的软件版本。
    pub easytier_version: String,
    /// 固定连接的端点和公钥。
    pub pinned_peers: Vec<(url::Url, Option<String>)>,
    /// 本地外部网络信息的 OSPF 更新间隔，单位为秒。
    pub ospf_update_my_foreign_network_interval_sec: u64,
    /// 外部网络中每个对端的直连上限。
    pub max_direct_conns_per_peer_in_foreign_network: usize,
    /// 是否使用 HMAC 密钥摘要。
    pub hmac_secret_digest: bool,
}

/// 实例选用的路由算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingAlgorithm {
    /// 启用 OSPF 路由。
    Ospf,
    /// 禁用动态路由。
    None,
}

/// 构建可移植节点管理器所需的配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerNetworkConfig {
    /// 用于初始化节点的运行快照。
    pub snapshot: PeerRuntimeSnapshot,
    /// 要启用的路由算法。
    pub route_algo: RoutingAlgorithm,
    /// 出口节点的地址集合。
    pub exit_nodes: Vec<IpAddr>,
    /// 传递给外部网络上下文的默认值。外部网络参与相同的握手，但只继承明确选择的策略标志。
    pub foreign_context_default_flags: Flags,
}

impl PeerNetworkConfig {
    /// 构建节点管理配置并归一化身份。
    pub fn new(mut runtime: PeerRuntimeConfig) -> Self {
        let policy = &runtime.core.peer_policy;
        let traffic = &runtime.core.traffic;
        let flags = Flags {
            enable_encryption: policy.encryption_required,
            encryption_algorithm: crate::config::EncryptionAlgorithm::default().to_string(),
            disable_p2p: !policy.p2p_enabled,
            relay_all_peer_rpc: policy.relay_peer_rpc,
            disable_relay_data: !policy.relay_data,
            latency_first: policy.latency_first,
            data_compress_algo: crate::proto::common::CompressionAlgoPb::None.into(),
            mtu: traffic.mtu.map(u32::from).unwrap_or_default(),
            instance_recv_bps_limit: traffic.instance_recv_bps_limit.unwrap_or_default(),
            foreign_relay_bps_limit: traffic.foreign_relay_bps_limit.unwrap_or_default(),
            ..Default::default()
        };
        runtime.feature_flags.disable_p2p = flags.disable_p2p;
        runtime.feature_flags.avoid_relay_data |= flags.disable_relay_data;
        let foreign_context_default_flags = flags.clone();
        Self {
            snapshot: PeerRuntimeSnapshot::new(runtime, flags),
            route_algo: RoutingAlgorithm::Ospf,
            exit_nodes: Vec::new(),
            foreign_context_default_flags,
        }
    }
}

/// 用于构建节点 ACL 的规则及端口白名单。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AclRuleConfig {
    /// 显式配置的访问控制规则。
    pub acl: Option<Acl>,
    /// 允许访问的 TCP 端口范围。
    pub tcp_whitelist: Vec<String>,
    /// 允许访问的 UDP 端口范围。
    pub udp_whitelist: Vec<String>,
    /// 生成白名单规则使用的优先级。
    pub whitelist_priority: Option<u32>,
}

/// 已配置的两类传输端口白名单。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AclWhitelistSnapshot {
    /// TCP 端口范围。
    pub tcp_ports: Vec<String>,
    /// UDP 端口范围。
    pub udp_ports: Vec<String>,
}

impl From<&AclRuleConfig> for AclWhitelistSnapshot {
    fn from(config: &AclRuleConfig) -> Self {
        Self {
            tcp_ports: config.tcp_whitelist.clone(),
            udp_ports: config.udp_whitelist.clone(),
        }
    }
}

impl AclRuleConfig {
    fn parse_port_list(port_list: &[String]) -> anyhow::Result<Vec<String>> {
        port_list
            .iter()
            .map(|spec| {
                let range = spec
                    .parse::<AclPortRange>()
                    .map_err(|e| anyhow::anyhow!("{e}: {spec}"))?;
                // 白名单范围也会返回管理客户端。
                Ok(if spec.contains('-') {
                    spec.clone()
                } else {
                    range.start().to_string()
                })
            })
            .collect()
    }

    fn generate_acl_from_whitelists(&mut self) -> anyhow::Result<()> {
        if self.tcp_whitelist.is_empty() && self.udp_whitelist.is_empty() {
            return Ok(());
        }

        let mut inbound_chain = Chain {
            name: "inbound_whitelist".to_string(),
            chain_type: ChainType::Inbound as i32,
            description: "Auto-generated inbound whitelist from CLI".to_string(),
            enabled: true,
            rules: vec![],
            default_action: Action::Allow as i32,
        };

        let mut rule_priority = self.whitelist_priority.unwrap_or(1000u32);

        if !self.tcp_whitelist.is_empty() {
            let tcp_ports = Self::parse_port_list(&self.tcp_whitelist)?;
            inbound_chain.rules.push(Rule {
                name: "tcp_whitelist".to_string(),
                description: "Auto-generated TCP whitelist rule".to_string(),
                priority: rule_priority,
                enabled: true,
                protocol: Protocol::Tcp as i32,
                ports: tcp_ports,
                source_ips: vec![],
                destination_ips: vec![],
                source_ports: vec![],
                action: Action::Allow as i32,
                rate_limit: 0,
                burst_limit: 0,
                stateful: true,
                source_groups: vec![],
                destination_groups: vec![],
            });
            inbound_chain.rules.push(Rule {
                name: "tcp_whitelist_deny_other".to_string(),
                description: "Auto-generated TCP whitelist rule to deny other ports".to_string(),
                priority: 0,
                enabled: true,
                protocol: Protocol::Tcp as i32,
                ports: vec!["0-65535".to_string()],
                source_ips: vec![],
                destination_ips: vec![],
                source_ports: vec![],
                action: Action::Drop as i32,
                rate_limit: 0,
                burst_limit: 0,
                stateful: false,
                source_groups: vec![],
                destination_groups: vec![],
            });
            rule_priority -= 1;
        }

        if !self.udp_whitelist.is_empty() {
            let udp_ports = Self::parse_port_list(&self.udp_whitelist)?;
            inbound_chain.rules.push(Rule {
                name: "udp_whitelist".to_string(),
                description: "Auto-generated UDP whitelist rule".to_string(),
                priority: rule_priority,
                enabled: true,
                protocol: Protocol::Udp as i32,
                ports: udp_ports,
                source_ips: vec![],
                destination_ips: vec![],
                source_ports: vec![],
                action: Action::Allow as i32,
                rate_limit: 0,
                burst_limit: 0,
                stateful: false,
                source_groups: vec![],
                destination_groups: vec![],
            });
            inbound_chain.rules.push(Rule {
                name: "udp_whitelist_deny_other".to_string(),
                description: "Auto-generated UDP whitelist rule to deny other ports".to_string(),
                priority: 0,
                enabled: true,
                protocol: Protocol::Udp as i32,
                ports: vec!["0-65535".to_string()],
                source_ips: vec![],
                destination_ips: vec![],
                source_ports: vec![],
                action: Action::Drop as i32,
                rate_limit: 0,
                burst_limit: 0,
                stateful: false,
                source_groups: vec![],
                destination_groups: vec![],
            });
        }

        if self.acl.is_none() {
            self.acl = Some(Acl::default());
        }

        let acl = self.acl.as_mut().expect("ACL was initialized above");
        if let Some(acl_v1) = acl.acl_v1.as_mut() {
            acl_v1.chains.push(inbound_chain);
        } else {
            acl.acl_v1 = Some(AclV1 {
                chains: vec![inbound_chain],
                group: Some(GroupInfo {
                    declares: vec![],
                    members: vec![],
                }),
            });
        }

        Ok(())
    }

    pub(crate) fn for_credential_peer(&self) -> Self {
        let mut config = self.clone();
        if let Some(acl) = config.acl.as_mut().and_then(|acl| acl.acl_v1.as_mut()) {
            acl.group = None;
        }
        config
    }

    /// 合并白名单和显式规则，生成生效的 ACL。
    pub fn build(&self) -> anyhow::Result<Option<Acl>> {
        let mut config = self.clone();
        config.generate_acl_from_whitelists()?;
        Ok(config.acl)
    }
}

/// 公网 IPv6 前缀提供方配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIpv6ProviderConfig {
    /// 是否启用前缀提供服务。
    pub provider_enabled: bool,
    /// 显式配置的公网 IPv6 前缀。
    pub configured_prefix: Option<Ipv6Cidr>,
    /// 宿主是否支持提供前缀。
    pub provider_supported: bool,
}

impl PublicIpv6ProviderConfig {
    /// 判断是否应同步前缀分配状态。
    pub fn should_run_reconcile(self) -> bool {
        self.provider_enabled
    }
}

/// 构建节点管理器所需的运行配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRuntimeConfig {
    /// 节点及网络的基础配置。
    pub core: CoreConfig,
    /// 握手时使用的网络身份。
    pub network_identity: NetworkIdentity,
    /// 当前 STUN 探测结果。
    pub stun_info: StunInfo,
    /// 本节点通告的能力标志。
    pub feature_flags: PeerFeatureFlag,
    /// 可选的安全模式配置。
    pub secure_mode: Option<SecureModeConfig>,
    /// 宿主参与选路时使用的策略。
    pub host_routing: HostRoutingPolicy,
}

/// 由宿主决定的路由行为。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRoutingPolicy {
    /// 将没有其他可用路由的外部 IPv4 流量送到本节点，使本地交付的包可进入宿主 TUN 或代理路径。
    pub local_exit_node_fallback: bool,
}

/// 宿主一次提交的完整节点配置版本。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRuntimeSnapshot {
    /// 当前节点的运行参数。
    pub runtime: PeerRuntimeConfig,
    /// 通告给对端的 EasyTier 版本。
    pub easytier_version: String,
    /// 倾向于避免中继数据流量。
    pub avoid_relay_data_preference: bool,
    /// 与实例共享的协议及服务开关。
    pub flags: Flags,
    /// 指定地址及可选公钥的固定节点。
    pub pinned_peers: Vec<(url::Url, Option<String>)>,
    /// 本节点声明加入的身份组。
    pub peer_group_memberships: Vec<PeerGroupIdentity>,
    /// ACL 所识别的组声明。
    pub acl_group_declarations: Vec<PeerGroupIdentity>,
    /// 发布本地外部网络信息的间隔，单位为秒。
    pub ospf_update_my_foreign_network_interval_sec: u64,
    /// 每个外部网络节点允许建立的最大直连数。
    pub max_direct_conns_per_peer_in_foreign_network: usize,
    /// 是否使用 HMAC 密钥摘要。
    pub hmac_secret_digest: bool,
}

impl PeerRuntimeSnapshot {
    /// 根据运行参数和功能标志建立节点配置快照。
    pub fn new(runtime: PeerRuntimeConfig, flags: Flags) -> Self {
        let avoid_relay_data_preference = runtime.feature_flags.avoid_relay_data;
        Self {
            runtime,
            easytier_version: env!("CARGO_PKG_VERSION").to_owned(),
            avoid_relay_data_preference,
            flags,
            pinned_peers: Vec::new(),
            peer_group_memberships: Vec::new(),
            acl_group_declarations: Vec::new(),
            ospf_update_my_foreign_network_interval_sec: 10,
            max_direct_conns_per_peer_in_foreign_network: 3,
            hmac_secret_digest: false,
        }
    }

    /// 从宿主输入构建节点上下文配置。
    pub fn from_host_input(input: PeerRuntimeSnapshotInput) -> Self {
        let PeerRuntimeSnapshotInput {
            node,
            routes,
            network_identity,
            stun_info,
            flags,
            secure_mode,
            host_routing,
            acl,
            easytier_version,
            pinned_peers,
            ospf_update_my_foreign_network_interval_sec,
            max_direct_conns_per_peer_in_foreign_network,
            hmac_secret_digest,
        } = input;
        let feature_flags = PeerFeatureFlag {
            kcp_input: !flags.disable_kcp_input,
            no_relay_kcp: flags.disable_relay_kcp,
            support_conn_list_sync: true,
            quic_input: !flags.disable_quic_input,
            no_relay_quic: flags.disable_relay_quic,
            need_p2p: flags.need_p2p,
            disable_p2p: flags.disable_p2p,
            avoid_relay_data: flags.disable_relay_data,
            ..Default::default()
        };
        let peer_policy = PeerPolicyConfig {
            p2p_enabled: !flags.disable_p2p,
            relay_peer_rpc: flags.relay_all_peer_rpc,
            relay_data: !flags.disable_relay_data,
            latency_first: flags.latency_first,
            encryption_required: flags.enable_encryption,
        };
        let traffic = TrafficConfig {
            mtu: u16::try_from(flags.mtu)
                .ok()
                .filter(|configured| *configured != 0),
            instance_recv_bps_limit: (flags.instance_recv_bps_limit != u64::MAX)
                .then_some(flags.instance_recv_bps_limit),
            foreign_relay_bps_limit: (flags.foreign_relay_bps_limit != u64::MAX)
                .then_some(flags.foreign_relay_bps_limit),
        };
        let avoid_relay_data_preference = check_network_in_relay_whitelist(
            &flags.relay_network_whitelist,
            &network_identity.network_name,
        )
        .is_err();
        let (acl_group_declarations, peer_group_memberships) = peer_acl_groups(acl.as_ref());

        Self {
            runtime: PeerRuntimeConfig {
                core: CoreConfig {
                    node,
                    routes,
                    peer_policy,
                    traffic,
                },
                network_identity,
                stun_info,
                feature_flags,
                secure_mode,
                host_routing,
            },
            easytier_version,
            avoid_relay_data_preference,
            flags,
            pinned_peers,
            peer_group_memberships,
            acl_group_declarations,
            ospf_update_my_foreign_network_interval_sec,
            max_direct_conns_per_peer_in_foreign_network,
            hmac_secret_digest,
        }
    }
}

/// 检查目标网络名是否命中中继白名单模式。
pub(crate) fn check_network_in_relay_whitelist(
    relay_network_whitelist: &str,
    network_name: &str,
) -> Result<(), anyhow::Error> {
    if relay_network_whitelist
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(wildmatch::WildMatch::new)
        .any(|whitelist| whitelist.matches(network_name))
    {
        Ok(())
    } else {
        Err(anyhow::anyhow!("network {} not in whitelist", network_name))
    }
}

pub(crate) fn peer_acl_groups(
    acl: Option<&Acl>,
) -> (Vec<PeerGroupIdentity>, Vec<PeerGroupIdentity>) {
    let group = acl
        .and_then(|acl| acl.acl_v1.as_ref())
        .and_then(|acl| acl.group.as_ref());
    let declarations = group.map_or_else(Vec::new, |group| {
        group
            .declares
            .iter()
            .map(|identity| PeerGroupIdentity {
                group_name: identity.group_name.clone(),
                group_secret: identity.group_secret.clone(),
            })
            .collect()
    });
    let memberships = group.map_or_else(Vec::new, |group| {
        group
            .declares
            .iter()
            .filter(|identity| group.members.contains(&identity.group_name))
            .map(|identity| PeerGroupIdentity {
                group_name: identity.group_name.clone(),
                group_secret: identity.group_secret.clone(),
            })
            .collect()
    });
    (declarations, memberships)
}

impl Default for PeerRuntimeSnapshot {
    fn default() -> Self {
        Self::new(
            PeerRuntimeConfig {
                core: CoreConfig::default(),
                network_identity: NetworkIdentity::default(),
                stun_info: StunInfo::default(),
                feature_flags: PeerFeatureFlag::default(),
                secure_mode: None,
                host_routing: HostRoutingPolicy::default(),
            },
            Flags::default(),
        )
    }
}

/// 用于验证组成员身份的名称和密钥。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGroupIdentity {
    /// 身份组名称。
    pub group_name: String,
    /// 验证组身份使用的共享密钥。
    pub group_secret: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_rules_are_built_in_core() {
        let acl = AclRuleConfig {
            tcp_whitelist: vec!["80".to_string(), "8000-9000".to_string()],
            udp_whitelist: vec!["53".to_string()],
            ..Default::default()
        }
        .build()
        .unwrap()
        .unwrap();

        let chain = &acl.acl_v1.unwrap().chains[0];
        assert_eq!(chain.name, "inbound_whitelist");
        assert_eq!(chain.rules.len(), 4);
        assert_eq!(chain.rules[0].ports, ["80", "8000-9000"]);
        assert_eq!(chain.rules[2].ports, ["53"]);
    }

    #[test]
    fn whitelist_port_list_preserves_range_spelling() {
        let ports = ["0", "0080", "0081-0082"].map(str::to_owned);
        assert_eq!(
            AclRuleConfig::parse_port_list(&ports).unwrap(),
            ["0", "80", "0081-0082"]
        );
        assert!(AclRuleConfig::parse_port_list(&[" 80 ".into()]).is_err());
    }

    #[test]
    fn invalid_whitelist_range_is_rejected() {
        let error = AclRuleConfig {
            tcp_whitelist: vec!["9000-8000".to_string()],
            ..Default::default()
        }
        .build()
        .unwrap_err();

        assert!(error.to_string().contains("Start port must be <= end port"));
    }

    #[test]
    fn credential_peer_acl_preserves_chains_without_group_secrets() {
        let config = AclRuleConfig {
            acl: Some(Acl {
                acl_v1: Some(AclV1 {
                    chains: vec![Chain {
                        name: "forward".to_owned(),
                        chain_type: ChainType::Forward as i32,
                        rules: vec![Rule {
                            action: Action::Drop as i32,
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    group: Some(GroupInfo {
                        declares: vec![crate::proto::acl::GroupIdentity {
                            group_name: "ops".to_owned(),
                            group_secret: "secret".to_owned(),
                        }],
                        members: vec!["ops".to_owned()],
                    }),
                }),
            }),
            tcp_whitelist: vec!["22".to_owned()],
            ..Default::default()
        };

        let sanitized = config.for_credential_peer();

        let acl = sanitized.acl.unwrap().acl_v1.unwrap();
        assert_eq!(acl.chains.len(), 1);
        assert_eq!(acl.chains[0].name, "forward");
        assert_eq!(acl.chains[0].rules[0].action, Action::Drop as i32);
        assert!(acl.group.is_none());
        assert_eq!(sanitized.tcp_whitelist, ["22"]);
        assert!(config.acl.unwrap().acl_v1.unwrap().group.is_some());
    }
}
