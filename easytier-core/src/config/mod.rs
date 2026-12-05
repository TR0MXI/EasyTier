//! 组网配置的数据模型、输入校验和运行时快照。

#[cfg(any(feature = "web-client", feature = "browser-config"))]
pub mod api_input;
#[cfg(all(
    feature = "browser-config",
    target_arch = "wasm32",
    target_os = "unknown"
))]
mod browser;
mod dhcp;
pub mod dns;
mod encryption;
/// 网关服务和代理的运行配置。
pub mod gateway;
mod identity;
pub mod peers;
mod protobuf;
pub mod runtime;
pub mod toml;

pub use dhcp::DhcpConfig;
pub(crate) use dhcp::valid_ipv6_subnet;
pub use encryption::EncryptionAlgorithm;
pub(crate) use identity::digest_is_empty;
pub use identity::{NetworkIdentity, NetworkSecretDigest};

pub(crate) const DEFAULT_UDP_STUN_SERVERS: &[&str] = &[
    "txt:stun.easytier.cn",
    "stun.miwifi.com",
    "stun.chat.bilibili.com",
    "stun.hitv.com",
];
pub(crate) const DEFAULT_TCP_STUN_SERVERS: &[&str] = &[
    "txt:stun-tcp.easytier.cn",
    "stun.hot-chilli.net",
    "stun.fitauto.ru",
    "fwa.lifesizecloud.com",
    "global.turn.twilio.com",
    "turn.cloudflare.com",
    "stun.voip.blackberry.com",
    "stun.radiojar.com",
];
pub(crate) const DEFAULT_UDP_V6_STUN_SERVERS: &[&str] = &["txt:stun-v6.easytier.cn"];
pub(crate) const DEFAULT_TCP_V6_STUN_SERVERS: &[&str] = &["txt:stun-tcp-v6.easytier.cn"];

pub(crate) fn default_stun_servers(servers: &[&str]) -> Vec<String> {
    servers.iter().map(ToString::to_string).collect()
}

use std::{collections::BTreeSet, net::IpAddr};

use anyhow::Context as _;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use cidr::{IpInet, Ipv4Cidr, Ipv4Inet, Ipv6Inet};
use easytier_proto::{common as common_pb, core_config as pb};
use serde::{Deserialize, Serialize};
use url::Url;

/// 标识组网中的一个节点。
pub type PeerId = u32;

/// 一条节点连接的标识。
pub type PeerConnId = uuid::Uuid;

/// 在本地创建节点连接的入口类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerConnectionOrigin {
    Manual,
    Direct,
    Listener,
    TcpHolePunch,
    UdpHolePunch,
    Attached,
}

/// 校验映射监听地址时使用的宿主协议能力。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappedListenerPolicy {
    implicit_port_schemes: BTreeSet<String>,
}

impl MappedListenerPolicy {
    /// 指定哪些监听协议允许在映射地址中省略端口。
    pub fn new<I, S>(implicit_port_schemes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            implicit_port_schemes: implicit_port_schemes
                .into_iter()
                .map(Into::into)
                .map(|scheme: String| scheme.to_ascii_lowercase())
                .collect(),
        }
    }

    /// 检查映射监听地址的协议和端口。
    pub fn validate(&self, url: &Url) -> anyhow::Result<()> {
        if url.port().is_none() && !self.implicit_port_schemes.contains(url.scheme()) {
            anyhow::bail!("mapped listener port is missing: {}", url);
        }

        Ok(())
    }

    /// 解析并校验所有映射监听地址。
    pub fn parse_urls(&self, mapped_listeners: &[String]) -> anyhow::Result<Vec<Url>> {
        mapped_listeners
            .iter()
            .map(|value| {
                let url: Url = value
                    .parse()
                    .with_context(|| format!("mapped listener is not a valid url: {}", value))?;
                self.validate(&url)?;
                Ok(url)
            })
            .collect()
    }
}

/// 补全安全模式密钥，并校验配置中的公钥与私钥匹配。
pub fn normalize_secure_mode_config(
    mut config: common_pb::SecureModeConfig,
) -> anyhow::Result<common_pb::SecureModeConfig> {
    if !config.enabled {
        return Ok(config);
    }

    let private_key = if config.local_private_key.is_none() {
        let private = x25519_dalek::StaticSecret::random();
        config.local_private_key = Some(BASE64_STANDARD.encode(private.as_bytes()));
        private
    } else {
        config.private_key()?
    };
    let generated_public_key = x25519_dalek::PublicKey::from(&private_key);
    let generated_public_key = BASE64_STANDARD.encode(generated_public_key.as_bytes());

    match config.local_public_key.as_ref() {
        None => config.local_public_key = Some(generated_public_key),
        Some(configured_public_key) => {
            config.public_key()?;
            if configured_public_key != &generated_public_key {
                anyhow::bail!(
                    "local public key {} does not match generated public key {}",
                    configured_public_key,
                    generated_public_key
                );
            }
        }
    }

    Ok(config)
}

/// 可移植核心使用的基础组网配置。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CoreConfig {
    /// 本地节点标识与名称。
    pub node: NodeConfig,
    /// 虚拟地址与通告的网段。
    pub routes: RouteConfig,
    /// 对端连接和中继策略。
    pub peer_policy: PeerPolicyConfig,
    /// 流量限制与 MTU。
    pub traffic: TrafficConfig,
}

/// 本地节点的身份配置。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NodeConfig {
    /// 显式分配的节点标识。
    pub peer_id: Option<PeerId>,
    /// 实例 UUID 的原始字节。
    pub instance_id: Option<[u8; 16]>,
    /// 向对端通告的主机名。
    pub hostname: Option<String>,
    /// 节点所属网络的名称。
    pub network_name: String,
}

/// 节点地址与路由通告配置。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteConfig {
    /// 带前缀长度的虚拟 IPv4 地址。
    pub ipv4: Option<Ipv4Inet>,
    /// 带前缀长度的虚拟 IPv6 地址。
    pub ipv6: Option<Ipv6Inet>,
    /// 向网络通告的路由。
    pub advertised_routes: Vec<IpInet>,
    /// 本节点代理的网段及映射。
    pub proxy_networks: Vec<ProxyNetworkConfig>,
    /// 可经本节点访问的外部网络。
    pub foreign_networks: Vec<ForeignNetworkConfig>,
}

/// 实际网段及其可选的对外映射。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyNetworkConfig {
    /// 代理实际访问的网段。
    pub real: IpInet,
    /// 向对端展示的映射网段。
    pub mapped: Option<IpInet>,
}

pub(crate) fn checked_ipv4_cidr(prefix: IpInet) -> Option<Ipv4Cidr> {
    let IpInet::V4(inet) = prefix else {
        return None;
    };
    Ipv4Cidr::new(inet.address(), inet.network_length()).ok()
}

/// 外部网络名称及其可达网段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignNetworkConfig {
    /// 外部网络名称。
    pub name: String,
    /// 可通过该外部网络访问的网段。
    pub cidrs: Vec<IpInet>,
}

/// 决定直连、中继、路由和加密的策略。
#[optionize::optionized]
#[optionize(object = pb::PeerPolicyConfig)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPolicyConfig {
    /// 允许建立点对点连接。
    pub p2p_enabled: bool,
    /// 允许转发节点间 RPC。
    pub relay_peer_rpc: bool,
    /// 允许中继数据包。
    pub relay_data: bool,
    /// 选路时优先考虑延迟。
    pub latency_first: bool,
    /// 要求连接使用加密。
    pub encryption_required: bool,
}

impl Default for PeerPolicyConfig {
    fn default() -> Self {
        Self {
            p2p_enabled: true,
            relay_peer_rpc: false,
            relay_data: true,
            latency_first: false,
            encryption_required: true,
        }
    }
}

/// 控制直连和 NAT 穿透的运行标志。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct P2pPolicyFlags {
    /// 禁用 UDP 打洞。
    pub disable_udp_hole_punching: bool,
    /// 禁用对称 NAT 打洞。
    pub disable_sym_hole_punching: bool,
    /// 禁用 UPnP 端口映射。
    pub disable_upnp: bool,
    /// 出现流量需求时再尝试直连。
    pub lazy_p2p: bool,
    /// 禁用点对点连接。
    pub disable_p2p: bool,
    /// 要求点对点连接。
    pub need_p2p: bool,
}

/// 实例的 MTU 和限速配置。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficConfig {
    /// 虚拟网络接口的最大传输单元。
    pub mtu: Option<u16>,
    /// 实例接收流量的速率上限。
    pub instance_recv_bps_limit: Option<u64>,
    /// 外部网络中继流量的速率上限。
    pub foreign_relay_bps_limit: Option<u64>,
}

/// 基础组网配置的校验错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// 缺少必需的配置项。
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    /// IPv4 地址或前缀长度无效。
    #[error("invalid IPv4 prefix: {0}/{1}")]
    InvalidIpv4Prefix(IpAddr, u32),
    /// IPv6 地址或前缀长度无效。
    #[error("invalid IPv6 prefix: {0}/{1}")]
    InvalidIpv6Prefix(IpAddr, u32),
    /// MTU 超出支持范围。
    #[error("invalid MTU: {0}")]
    InvalidMtu(u32),
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::BASE64_STANDARD;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn mapped_listener_policy_uses_explicit_host_capabilities() {
        let policy = MappedListenerPolicy::new(["tcp", "ws", "wss"]);
        let parsed = policy
            .parse_urls(&[
                "tcp://127.0.0.1".to_string(),
                "ws://example.com".to_string(),
                "wss://example.com/path".to_string(),
                "ring://peer-id:1000".to_string(),
            ])
            .unwrap();

        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].scheme(), "tcp");
        assert_eq!(parsed[1].scheme(), "ws");
        assert_eq!(parsed[2].scheme(), "wss");
        assert_eq!(parsed[3].port(), Some(1000));

        let error = policy
            .parse_urls(&["ring://peer-id".to_string()])
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("mapped listener port is missing")
        );
    }

    #[test]
    fn secure_mode_normalization_generates_missing_key_pair() {
        let normalized = normalize_secure_mode_config(common_pb::SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
        })
        .unwrap();

        let private_key = normalized.private_key().unwrap();
        let public_key = normalized.public_key().unwrap();
        assert_eq!(public_key, PublicKey::from(&private_key));
    }

    #[test]
    fn secure_mode_normalization_preserves_existing_key_configuration() {
        let private_key = StaticSecret::from([7; 32]);
        let public_key = PublicKey::from(&private_key);
        let config = common_pb::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private_key.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public_key.as_bytes())),
        };

        assert_eq!(
            normalize_secure_mode_config(config.clone()).unwrap(),
            config
        );
    }

    #[test]
    fn secure_mode_normalization_rejects_mismatched_public_key() {
        let private_key = StaticSecret::from([7; 32]);
        let other_public_key = PublicKey::from(&StaticSecret::from([9; 32]));
        let error = normalize_secure_mode_config(common_pb::SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private_key.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(other_public_key.as_bytes())),
        })
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("does not match generated public key"),
            "{error}"
        );
    }

    #[test]
    fn disabled_secure_mode_does_not_validate_keys() {
        let config = common_pb::SecureModeConfig {
            enabled: false,
            local_private_key: Some("not-base64".to_string()),
            local_public_key: Some("not-base64".to_string()),
        };

        assert_eq!(
            normalize_secure_mode_config(config.clone()).unwrap(),
            config
        );
    }
}
