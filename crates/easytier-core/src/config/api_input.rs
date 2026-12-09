//! 管理接口的 NetworkConfig 与共享 TOML 模型之间的转换。

use std::net::SocketAddr;

use anyhow::Context;
use easytier_proto::{api::manage, common::FlagsPatch};

#[cfg(feature = "browser-config")]
use easytier_proto::common::Flags;
use optionize::{Optionizable, Optionized};

use crate::config::{
    MappedListenerPolicy, normalize_secure_mode_config,
    toml::{
        NetworkIdentity, PeerConfig, PortForwardConfig, TomlConfig, TomlConfigLoader,
        VpnPortalClientConfig, VpnPortalConfig,
    },
};

fn parse_mapped_listener_urls(mapped_listeners: &[String]) -> Result<Vec<url::Url>, anyhow::Error> {
    MappedListenerPolicy::new(["tcp", "udp", "wg", "quic", "ws", "wss", "faketcp"])
        .parse_urls(mapped_listeners)
}

/// 将代理网段及其可选映射加入配置。
pub fn add_proxy_network_to_config(
    proxy_network: &str,
    cfg: &TomlConfigLoader,
) -> Result<(), anyhow::Error> {
    let parts: Vec<&str> = proxy_network.split("->").collect();
    let real_cidr = parts[0]
        .parse()
        .with_context(|| format!("failed to parse proxy network: {}", parts[0]))?;

    if parts.len() > 2 {
        return Err(anyhow::anyhow!(
                    "invalid proxy network format: {}, support format: <real_cidr> or <real_cidr>-><mapped_cidr>, example:
                    10.0.0.0/24 or 10.0.0.0/24->192.168.0.0/24",
                    proxy_network
                ));
    }

    let mapped_cidr = if parts.len() == 2 {
        Some(
            parts[1]
                .parse()
                .with_context(|| format!("failed to parse mapped network: {}", parts[1]))?,
        )
    } else {
        None
    };
    cfg.add_proxy_cidr(real_cidr, mapped_cidr)?;
    Ok(())
}

/// 创建网络时选用的连接方式。
pub type NetworkingMethod = easytier_proto::api::manage::NetworkingMethod;
/// 管理接口接收的网络配置。
pub type NetworkConfig = easytier_proto::api::manage::NetworkConfig;

fn set_network_flags(result: &mut NetworkConfig, flags: FlagsPatch) {
    result.latency_first = flags.latency_first;
    result.dev_name = flags.dev_name;
    result.use_smoltcp = flags.use_smoltcp;
    result.disable_ipv6 = flags.enable_ipv6.map(|enabled| !enabled);
    result.enable_kcp_proxy = flags.enable_kcp_proxy;
    result.disable_kcp_input = flags.disable_kcp_input;
    result.enable_quic_proxy = flags.enable_quic_proxy;
    result.disable_quic_input = flags.disable_quic_input;
    result.disable_p2p = flags.disable_p2p;
    result.p2p_only = flags.p2p_only;
    result.lazy_p2p = flags.lazy_p2p;
    result.bind_device = flags.bind_device;
    result.socket_mark = flags.socket_mark;
    result.no_tun = flags.no_tun;
    result.enable_exit_node = flags.enable_exit_node;
    result.relay_all_peer_rpc = flags.relay_all_peer_rpc;
    result.need_p2p = flags.need_p2p;
    result.multi_thread = flags.multi_thread;
    result.proxy_forward_by_system = flags.proxy_forward_by_system;
    result.disable_encryption = flags.enable_encryption.map(|enabled| !enabled);
    result.disable_tcp_hole_punching = flags.disable_tcp_hole_punching;
    result.disable_udp_hole_punching = flags.disable_udp_hole_punching;
    result.disable_upnp = flags.disable_upnp;
    result.disable_relay_data = flags.disable_relay_data;
    result.prefer_peer_relay = flags.prefer_peer_relay;
    result.enable_udp_broadcast_relay = flags.enable_udp_broadcast_relay;
    result.enable_udp_fec = flags.enable_udp_fec;
    result.enable_udp_fec_kcp = flags.enable_udp_fec_kcp;
    result.enable_udp_fec_quic = flags.enable_udp_fec_quic;
    result.disable_sym_hole_punching = flags.disable_sym_hole_punching;
    result.enable_magic_dns = flags.accept_dns;
    #[allow(deprecated)]
    {
        result.tld_dns_zone = flags.tld_dns_zone;
    }
    result.mtu = flags.mtu.map(|mtu| mtu as i32);
    result.data_compress_algo = flags.data_compress_algo;
    result.encryption_algorithm = flags.encryption_algorithm;
    result.instance_recv_bps_limit = flags.instance_recv_bps_limit;
    result.enable_private_mode = flags.private_mode;

    result.enable_relay_network_whitelist = flags
        .relay_network_whitelist
        .as_ref()
        .map(|list| list != "*");
    result.relay_network_whitelist = flags
        .relay_network_whitelist
        .filter(|list| list != "*")
        .map(|list| list.split_whitespace().map(ToOwned::to_owned).collect())
        .unwrap_or_default();
}

#[cfg(feature = "browser-config")]
const FORM_MANAGED_TOML_FIELDS: &[&str] = &[
    "hostname",
    "dns",
    "instance_id",
    "ipv4",
    "ipv6_public_addr_provider",
    "ipv6_public_addr_auto",
    "ipv6_public_addr_prefix",
    "dhcp",
    "dhcpv6",
    "network_identity",
    "listeners",
    "mapped_listeners",
    "exit_nodes",
    "peer",
    "proxy_network",
    "vpn_portal_config",
    "routes",
    "socks5_proxy",
    "port_forward",
    "secure_mode",
    "acl",
    "credential_file",
    "managed_credentials",
];

#[cfg(feature = "browser-config")]
/// 将表单管理的字段写回 TOML，并保留未在表单中建模的配置。
pub fn merge_network_config_toml(
    original_toml: &str,
    config: &NetworkConfig,
) -> Result<String, anyhow::Error> {
    let generated_toml = TomlConfig::try_from(config)?.dump();
    let mut original = toml::from_str::<toml::Table>(original_toml)
        .context("failed to parse the original TOML document")?;
    let mut generated = toml::from_str::<toml::Table>(&generated_toml)
        .context("failed to parse the generated TOML document")?;

    for (key, value) in original.iter() {
        if key != "flags" && !FORM_MANAGED_TOML_FIELDS.contains(&key.as_str()) {
            generated.insert(key.clone(), value.clone());
        }
    }
    if !original.contains_key("instance_name") {
        generated.remove("instance_name");
    }

    let mut merged_flags: toml::Table = original
        .remove("flags")
        .and_then(|value| value.try_into().ok())
        .unwrap_or_default();
    let generated_flags: toml::Table = generated
        .remove("flags")
        .and_then(|value| value.try_into().ok())
        .unwrap_or_default();

    // 将原 [flags] 中的驼峰别名还原为规范字段名，使合并后的表中每个字段只出现一次。
    for field in Flags::flags() {
        if let (Some(name), Some(json_name)) = (field.name.as_deref(), field.json_name.as_deref())
            && name != json_name
            && let Some(val) = merged_flags.remove(json_name)
        {
            merged_flags.entry(name.to_owned()).or_insert(val);
        }
    }

    // 表单管理的选项由模式中带有 (easytier.flag) 标记的字段决定。
    for key in Flags::form() {
        if let Some(value) = generated_flags.get(*key) {
            merged_flags.insert((*key).to_owned(), value.clone());
        } else {
            merged_flags.remove(*key);
        }
    }
    if !merged_flags.is_empty() {
        generated.insert("flags".to_owned(), toml::Value::Table(merged_flags));
    }

    toml::to_string_pretty(&generated).context("failed to serialize the merged TOML document")
}

fn parse_peer_entry(
    uri: &str,
    peer_public_key: Option<String>,
) -> Result<Option<PeerConfig>, anyhow::Error> {
    let uri = uri.trim();
    if uri.is_empty() {
        return Ok(None);
    }
    Ok(Some(PeerConfig {
        uri: uri
            .parse()
            .with_context(|| format!("failed to parse peer uri: {}", uri))?,
        peer_public_key,
    }))
}

fn parse_peers(peers: &[manage::NetworkPeerConfig]) -> Result<Vec<PeerConfig>, anyhow::Error> {
    peers
        .iter()
        .filter_map(|peer| parse_peer_entry(&peer.uri, peer.peer_public_key.clone()).transpose())
        .collect()
}

fn parse_peer_urls(peer_urls: &[String]) -> Result<Vec<PeerConfig>, anyhow::Error> {
    peer_urls
        .iter()
        .filter_map(|uri| parse_peer_entry(uri, None).transpose())
        .collect()
}

fn parse_port_forward_addr(ip: &str, port: u32) -> Option<SocketAddr> {
    format!("{ip}:{port}")
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            let ip: std::net::IpAddr = ip.parse().ok()?;
            let port = u16::try_from(port).ok()?;
            Some(SocketAddr::new(ip, port))
        })
}

fn format_port_forward_ip(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => format!("[{}%{}]", v6.ip(), v6.scope_id()),
        _ => addr.ip().to_string(),
    }
}

impl TryFrom<&NetworkConfig> for TomlConfig {
    type Error = anyhow::Error;

    #[allow(deprecated)]
    fn try_from(config: &NetworkConfig) -> Result<Self, Self::Error> {
        if let Some(dns) = &config.dns {
            super::dns::compile_dns(dns)?;
        }
        let cfg = Self::default();
        cfg.set_dns(config.dns.clone());
        cfg.set_id(
            config
                .instance_id
                .clone()
                .unwrap_or(uuid::Uuid::new_v4().to_string())
                .parse()
                .with_context(|| {
                    format!("failed to parse instance id: {:?}", config.instance_id)
                })?,
        );
        cfg.set_hostname(config.hostname.clone());
        cfg.set_dhcp(config.dhcp.unwrap_or(config.dhcp_ipv4_cidr.is_some()));
        if cfg.get_dhcp()
            && let Some(cidr) = &config.dhcp_ipv4_cidr
        {
            cfg.set_dhcp_config(super::DhcpConfig::from_cidr(cidr)?);
        }
        cfg.set_dhcpv6(config.dhcpv6.unwrap_or(config.dhcp_ipv6_cidr.is_some()));
        if cfg.get_dhcpv6()
            && let Some(cidr) = &config.dhcp_ipv6_cidr
        {
            cfg.set_dhcpv6_config(super::DhcpConfig::from_cidr(cidr)?);
        }
        cfg.set_inst_name(config.network_name.clone().unwrap_or_default());

        // 网页不直接编辑凭证。导入和保存 NetworkConfig 时仍需保留凭证模式使用的私钥和空网络密钥。
        let credential_secret = if config.network_secret.is_some() {
            None
        } else {
            config
                .secure_mode
                .as_ref()
                .and_then(|mode| mode.local_private_key.clone())
                .filter(|s| !s.is_empty())
        };

        if credential_secret.is_some() {
            cfg.set_network_identity(NetworkIdentity::new_credential(
                config.network_name.clone().unwrap_or_default(),
            ));
        } else {
            cfg.set_network_identity(NetworkIdentity::new(
                config.network_name.clone().unwrap_or_default(),
                config.network_secret.clone().unwrap_or_default(),
            ));
        }

        if !cfg.get_dhcp() {
            let virtual_ipv4 = config.virtual_ipv4.clone().unwrap_or_default();
            if !virtual_ipv4.is_empty() {
                let ip = format!("{}/{}", virtual_ipv4, config.network_length.unwrap_or(24))
                    .parse()
                    .with_context(|| {
                        format!(
                            "failed to parse ipv4 inet address: {}, {:?}",
                            virtual_ipv4, config.network_length
                        )
                    })?;
                cfg.set_ipv4(Some(ip));
            }
        }

        match NetworkingMethod::try_from(config.networking_method.unwrap_or_default())
            .unwrap_or_default()
        {
            NetworkingMethod::PublicServer => {
                let peers = parse_peers(&config.peers)?;
                if peers.is_empty() {
                    let public_server_url = config.public_server_url.clone().unwrap_or_default();
                    cfg.set_peers(vec![PeerConfig {
                        uri: public_server_url.parse().with_context(|| {
                            format!("failed to parse public server uri: {}", public_server_url)
                        })?,
                        peer_public_key: None,
                    }]);
                } else {
                    cfg.set_peers(peers);
                }
            }
            NetworkingMethod::Manual => {
                let mut peers = parse_peers(&config.peers)?;
                if peers.is_empty() {
                    peers = parse_peer_urls(&config.peer_urls)?;
                }
                if !peers.is_empty() {
                    cfg.set_peers(peers);
                }
            }
            NetworkingMethod::Standalone => {}
        }

        let mut listener_urls = vec![];
        for listener_url in config.listener_urls.iter() {
            if listener_url.is_empty() {
                continue;
            }
            listener_urls.push(
                listener_url
                    .parse()
                    .with_context(|| format!("failed to parse listener uri: {}", listener_url))?,
            );
        }
        cfg.set_listeners(listener_urls);

        for n in config.proxy_cidrs.iter() {
            add_proxy_network_to_config(n, &cfg)?;
        }

        if !config.port_forwards.is_empty() {
            cfg.set_port_forwards(
                config
                    .port_forwards
                    .iter()
                    .filter(|pf| !pf.bind_ip.is_empty() && !pf.dst_ip.is_empty())
                    .filter_map(|pf| {
                        Some(PortForwardConfig {
                            bind_addr: parse_port_forward_addr(&pf.bind_ip, pf.bind_port)?,
                            dst_addr: parse_port_forward_addr(&pf.dst_ip, pf.dst_port)?,
                            proto: pf.proto.clone(),
                        })
                    })
                    .collect::<Vec<_>>(),
            );
        }

        if config.enable_vpn_portal == Some(true) {
            anyhow::bail!(
                "legacy VPN portal configuration is no longer supported; configure vpn_portal_config with named clients"
            );
        }

        if let Some(vpn_config) = &config.vpn_portal_config {
            cfg.set_vpn_portal_config(VpnPortalConfig {
                enabled: vpn_config.enabled,
                wireguard_listen: vpn_config.wireguard_listen.parse().with_context(|| {
                    format!(
                        "failed to parse vpn portal wireguard listen address: {}",
                        vpn_config.wireguard_listen
                    )
                })?,
                wireguard_private_key: vpn_config.wireguard_private_key.clone(),
                clients: vpn_config
                    .clients
                    .iter()
                    .map(|client| {
                        Ok(VpnPortalClientConfig {
                            name: client.name.clone(),
                            virtual_ip: client.virtual_ip.parse().with_context(|| {
                                format!(
                                    "failed to parse vpn portal virtual IP for client {}: {}",
                                    client.name, client.virtual_ip
                                )
                            })?,
                            groups: client.groups.clone(),
                        })
                    })
                    .collect::<Result<Vec<_>, anyhow::Error>>()?,
            });
        }

        if config.enable_manual_routes.unwrap_or_default() {
            let mut routes = Vec::<cidr::Ipv4Cidr>::with_capacity(config.routes.len());
            for route in config.routes.iter() {
                routes.push(
                    route
                        .parse()
                        .with_context(|| format!("failed to parse route: {}", route))?,
                );
            }
            cfg.set_routes(Some(routes));
        }

        if !config.exit_nodes.is_empty() {
            let mut exit_nodes = Vec::<std::net::IpAddr>::with_capacity(config.exit_nodes.len());
            for node in config.exit_nodes.iter() {
                exit_nodes.push(
                    node.parse()
                        .with_context(|| format!("failed to parse exit node: {}", node))?,
                );
            }
            cfg.set_exit_nodes(exit_nodes);
        }

        if config.enable_socks5.unwrap_or_default()
            && let Some(socks5_port) = config.socks5_port
        {
            let socks5_port = u16::try_from(socks5_port)
                .with_context(|| format!("invalid socks5_port: {socks5_port}"))?;
            cfg.set_socks5_portal(Some(
                format!("socks5://0.0.0.0:{socks5_port}")
                    .parse()
                    .context("failed to build socks5 portal url")?,
            ));
        }

        if !config.mapped_listeners.is_empty() {
            let mapped_listeners = parse_mapped_listener_urls(&config.mapped_listeners)?;
            cfg.set_mapped_listeners(Some(mapped_listeners));
        }

        if let Some(credential_file) = config
            .credential_file
            .as_ref()
            .filter(|path| !path.is_empty())
        {
            cfg.set_credential_file(Some(credential_file.into()));
        }

        cfg.set_managed_credentials(
            config
                .managed_credentials
                .iter()
                .map(|credential| credential.clone().upgrade())
                .collect::<Result<Vec<_>, _>>()?,
        );

        if let Some(credential_secret) = credential_secret {
            cfg.set_secure_mode(Some(normalize_secure_mode_config(
                easytier_proto::common::SecureModeConfig {
                    enabled: true,
                    local_private_key: Some(credential_secret),
                    local_public_key: None,
                },
            )?));
        } else {
            cfg.set_secure_mode(
                config
                    .secure_mode
                    .clone()
                    .map(normalize_secure_mode_config)
                    .transpose()?,
            );
        }

        if let Some(ipv6_public_addr_provider) = config.ipv6_public_addr_provider {
            cfg.set_ipv6_public_addr_provider(ipv6_public_addr_provider);
        }

        if let Some(ipv6_public_addr_auto) = config.ipv6_public_addr_auto {
            cfg.set_ipv6_public_addr_auto(ipv6_public_addr_auto);
        }

        if let Some(ipv6_public_addr_prefix) = config
            .ipv6_public_addr_prefix
            .as_ref()
            .filter(|prefix| !prefix.is_empty())
        {
            cfg.set_ipv6_public_addr_prefix(Some(ipv6_public_addr_prefix.parse().with_context(
                || format!("failed to parse ipv6 public address prefix: {ipv6_public_addr_prefix}"),
            )?));
        }

        if let Some(acl) = config.acl.as_ref()
            && !acl.is_empty()
        {
            cfg.set_acl(Some(acl.clone()));
        }

        cfg.patch_flags(FlagsPatch {
            dev_name: config.dev_name.clone(),
            enable_ipv6: config.disable_ipv6.map(|disabled| !disabled),
            socket_mark: config.socket_mark,
            enable_encryption: config.disable_encryption.map(|disabled| !disabled),
            relay_network_whitelist: config.enable_relay_network_whitelist.map(|enabled| {
                if enabled {
                    config.relay_network_whitelist.join(" ")
                } else {
                    "*".to_owned()
                }
            }),
            accept_dns: config.enable_magic_dns,
            #[allow(deprecated)]
            tld_dns_zone: config.tld_dns_zone.clone(),
            mtu: config
                .mtu
                .map(u32::try_from)
                .transpose()
                .context("invalid mtu: expected a non-negative integer")?,
            private_mode: config.enable_private_mode,
            encryption_algorithm: config.encryption_algorithm.clone(),
            data_compress_algo: config.data_compress_algo.map(|algorithm| algorithm.max(1)),
            latency_first: config.latency_first,
            use_smoltcp: config.use_smoltcp,
            enable_kcp_proxy: config.enable_kcp_proxy,
            disable_kcp_input: config.disable_kcp_input,
            enable_quic_proxy: config.enable_quic_proxy,
            disable_quic_input: config.disable_quic_input,
            disable_p2p: config.disable_p2p,
            p2p_only: config.p2p_only,
            lazy_p2p: config.lazy_p2p,
            bind_device: config.bind_device,
            no_tun: config.no_tun,
            enable_exit_node: config.enable_exit_node,
            relay_all_peer_rpc: config.relay_all_peer_rpc,
            need_p2p: config.need_p2p,
            multi_thread: config.multi_thread,
            proxy_forward_by_system: config.proxy_forward_by_system,
            disable_tcp_hole_punching: config.disable_tcp_hole_punching,
            disable_udp_hole_punching: config.disable_udp_hole_punching,
            disable_upnp: config.disable_upnp,
            disable_relay_data: config.disable_relay_data,
            prefer_peer_relay: config.prefer_peer_relay,
            enable_udp_broadcast_relay: config.enable_udp_broadcast_relay,
            enable_udp_fec: config.enable_udp_fec,
            enable_udp_fec_kcp: config.enable_udp_fec_kcp,
            enable_udp_fec_quic: config.enable_udp_fec_quic,
            disable_sym_hole_punching: config.disable_sym_hole_punching,
            instance_recv_bps_limit: config.instance_recv_bps_limit,
            ..Default::default()
        });
        Ok(cfg)
    }
}

impl From<&TomlConfig> for NetworkConfig {
    fn from(config: &TomlConfig) -> Self {
        let default_config = TomlConfig::default();

        let mut result = Self {
            ..Default::default()
        };

        result.dns = config.get_dns();
        result.instance_id = Some(config.get_id().to_string());
        if config.get_hostname() != default_config.get_hostname() {
            result.hostname = Some(config.get_hostname());
        }

        result.dhcp = Some(config.get_dhcp());
        result.dhcp_ipv4_cidr = config.get_dhcp_config().cidr().map(|cidr| cidr.to_string());
        result.dhcpv6 = Some(config.get_dhcpv6());
        result.dhcp_ipv6_cidr = config
            .get_dhcpv6_config()
            .cidr()
            .map(|cidr| cidr.to_string());

        let network_identity = config.get_network_identity();
        result.network_name = Some(network_identity.network_name);
        result.network_secret = network_identity.network_secret;

        if let Some(ipv4) = config.get_ipv4() {
            result.virtual_ipv4 = Some(ipv4.address().to_string());
            result.network_length = Some(ipv4.network_length() as i32);
        }

        if config.get_ipv6_public_addr_provider() != default_config.get_ipv6_public_addr_provider()
        {
            result.ipv6_public_addr_provider = Some(config.get_ipv6_public_addr_provider());
        }
        if config.get_ipv6_public_addr_auto() != default_config.get_ipv6_public_addr_auto() {
            result.ipv6_public_addr_auto = Some(config.get_ipv6_public_addr_auto());
        }
        result.ipv6_public_addr_prefix = config
            .get_ipv6_public_addr_prefix()
            .map(|prefix| prefix.to_string());

        let peers = config.get_peers();
        result.networking_method = Some(NetworkingMethod::Manual as i32);
        if !peers.is_empty() {
            result.peer_urls = peers.iter().map(|p| p.uri.to_string()).collect();
            result.peers = peers
                .iter()
                .map(|p| manage::NetworkPeerConfig {
                    uri: p.uri.to_string(),
                    peer_public_key: p.peer_public_key.clone(),
                })
                .collect();
        }

        result.listener_urls = config
            .get_listeners()
            .unwrap_or_default()
            .iter()
            .map(|l| l.to_string())
            .collect();

        result.proxy_cidrs = config
            .get_proxy_cidrs()
            .iter()
            .map(|c| {
                if let Some(mapped) = c.mapped_cidr {
                    format!("{}->{}", c.cidr, mapped)
                } else {
                    c.cidr.to_string()
                }
            })
            .collect();

        let port_forwards = config.get_port_forwards();
        if !port_forwards.is_empty() {
            result.port_forwards = port_forwards
                .iter()
                .map(|f| manage::PortForwardConfig {
                    proto: f.proto.clone(),
                    bind_ip: format_port_forward_ip(f.bind_addr),
                    bind_port: f.bind_addr.port() as u32,
                    dst_ip: format_port_forward_ip(f.dst_addr),
                    dst_port: f.dst_addr.port() as u32,
                })
                .collect();
        }

        if let Some(vpn_config) = config.get_vpn_portal_config() {
            result.vpn_portal_config = Some(manage::VpnPortalConfig {
                enabled: vpn_config.enabled,
                wireguard_listen: vpn_config.wireguard_listen.to_string(),
                wireguard_private_key: vpn_config.wireguard_private_key,
                clients: vpn_config
                    .clients
                    .into_iter()
                    .map(|client| manage::VpnPortalClientConfig {
                        name: client.name,
                        virtual_ip: client.virtual_ip.to_string(),
                        groups: client.groups,
                    })
                    .collect(),
            });
        }

        if let Some(routes) = config.get_routes() {
            result.enable_manual_routes = Some(true);
            result.routes = routes.iter().map(|r| r.to_string()).collect();
        }

        let exit_nodes = config.get_exit_nodes();
        if !exit_nodes.is_empty() {
            result.exit_nodes = exit_nodes.iter().map(|n| n.to_string()).collect();
        }

        if let Some(socks5_portal) = config.get_socks5_portal() {
            result.enable_socks5 = Some(true);
            result.socks5_port = socks5_portal.port().map(|p| p as i32);
        }

        let mapped_listeners = config.get_mapped_listeners();
        if !mapped_listeners.is_empty() {
            result.mapped_listeners = mapped_listeners.iter().map(|l| l.to_string()).collect();
        }

        result.secure_mode = config.get_secure_mode();
        result.credential_file = config
            .get_credential_file()
            .map(|path| path.to_string_lossy().into_owned());
        result.managed_credentials = config
            .get_managed_credentials()
            .into_iter()
            .map(|credential| credential.downgrade())
            .collect();
        set_network_flags(&mut result, config.get_flags_patch());
        result.acl = config.get_acl();

        result
    }
}

impl From<TomlConfig> for NetworkConfig {
    fn from(config: TomlConfig) -> Self {
        Self::from(&config)
    }
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)]

    use super::*;
    use easytier_proto::common::Flags;

    #[test]
    fn dns_records_survive_toml_and_form_edits() {
        for dns in [
            "",
            "[dns]\n",
            "[dns]\ndomain = 'mesh.test.'\n",
            "[[dns.zone]]\norigin = 'example.test.'\nttl = 0\nrecords = [{ name = 'nas', type = 'A', value = '10.0.0.8' }, { name = 'nas', type = 'AAAA', value = 'fd00::8' }]\n",
        ] {
            let config = TomlConfigLoader::new_from_str(dns).unwrap();
            let expected = config.get_dns();
            config.set_hostname(Some("changed".to_owned()));
            assert_eq!(config.get_dns(), expected);
            #[cfg(feature = "config-write")]
            assert_eq!(
                TomlConfigLoader::new_from_str(&config.dump())
                    .unwrap()
                    .get_dns(),
                expected
            );
            #[cfg(feature = "browser-config")]
            {
                let api = NetworkConfig::from(&config);
                let merged = merge_network_config_toml(dns, &api).unwrap();
                let restored = TomlConfigLoader::new_from_str(&merged).unwrap();
                assert_eq!(restored.get_dns(), expected);
                assert_eq!(restored.get_hostname(), "changed");
            }
        }
    }

    #[cfg(feature = "browser-config")]
    #[test]
    fn dns_raw_presence_survives_management_json_and_file_roundtrips() {
        for input in [
            "",
            "[dns]\n",
            "[dns]\ndomain = 'mesh.test.'\n",
            "[dns]\nzone = []\n",
            "[[dns.zone]]\norigin = 'example.test.'\n",
            "[[dns.zone]]\norigin = 'example.test.'\nttl = 0\nrecords = []\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = [{ name = '@', type = 'A', value = '192.0.2.1' }]\n",
            r#"[[dns.zone]]
origin = 'example.test.'
ttl = 60
records = [
    { name = '@', type = 'MX', value = '10 mail' },
    { name = 'info', type = 'TXT', ttl = 0, value = '"quote\" slash\\ ;" "" "tail"' },
]
"#,
        ] {
            let config = TomlConfigLoader::new_from_str(input).unwrap();
            let expected = config.get_dns();
            let network = NetworkConfig::from(&config);
            assert_eq!(network.dns, expected, "{input}");
            let json = serde_json::to_value(&network).unwrap();
            if let Some(records) = expected.as_ref().and_then(|dns| dns.zone.as_ref()) {
                assert_eq!(
                    json["dns"]["zone"].as_array().unwrap().len(),
                    records.items.len()
                );
            }
            if let Some(domain) = expected.as_ref().and_then(|dns| dns.domain.as_deref()) {
                assert_eq!(json["dns"]["domain"].as_str(), Some(domain));
            }
            let network: NetworkConfig = serde_json::from_value(json).unwrap();
            let restored = TomlConfig::try_from(&network).unwrap();
            assert_eq!(restored.get_dns(), expected, "{input}");
            assert_eq!(
                TomlConfigLoader::new_from_str(&restored.dump())
                    .unwrap()
                    .get_dns(),
                expected
            );
            let merged = merge_network_config_toml(input, &network).unwrap();
            assert_eq!(
                TomlConfigLoader::new_from_str(&merged).unwrap().get_dns(),
                expected
            );
        }
        let missing = TomlConfigLoader::new_from_str("[dns]\n")
            .unwrap()
            .get_dns()
            .unwrap();
        let empty = TomlConfigLoader::new_from_str("[dns]\nzone = []\n")
            .unwrap()
            .get_dns()
            .unwrap();
        assert!(missing.zone.is_none());
        assert!(empty.zone.unwrap().items.is_empty());

        let input = "[[dns.zone]]\norigin = 'example.test.'\nrecords = []\n";
        let mut network = NetworkConfig::from(TomlConfigLoader::new_from_str(input).unwrap());
        network.dns = None;
        let cleared = merge_network_config_toml(input, &network).unwrap();
        assert!(
            TomlConfigLoader::new_from_str(&cleared)
                .unwrap()
                .get_dns()
                .is_none()
        );
    }

    #[test]
    fn dns_file_input_rejects_unknown_fields_and_invalid_shapes() {
        for input in [
            "[dns]\nzoen = []\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecrods = []\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = {}\n",
            "[[dns.zone]]\norigin = 'example.test.'\nttl = -1\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = [{ name = '@', type = 'A', value = '192.0.2.1', txt = { segments = ['x'] } }]\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = [{ name = '@', type = 'UNKNOWN', value = 'x' }]\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = [{ name = '@', type = 'TXT', value = '' }]\n",
            "[[dns.zone]]\norigin = 'example.test.'\nrecords = ['@ IN A 192.0.2.1']\n",
        ] {
            assert!(
                TomlConfigLoader::new_from_str(input).is_err(),
                "accepted {input}"
            );
        }
    }

    #[test]
    fn dns_alpn_errors_use_file_and_management_field_paths() {
        let long_alpn = format!("1 . \"alpn=a ( {})\"", "b ".repeat(1500));
        for kind in ["HTTPS", "SVCB"] {
            for (value, valid) in [
                ("1 . alpn=,", false),
                ("1 . alpn=h2,,h3", false),
                (r#"1 . alpn="h2,,h3""#, false),
                (r"1 . alpn=\@,h2", false),
                (r"1 . alpn=\(h2", false),
                (r"1 . alpn=\$TTL", false),
                (r#"1 . "alpn=;h2""#, false),
                (r#"1 . "alpn= h2""#, false),
                (r#"1 . alpn=\"unterminated"#, false),
                ("1 . alpn=\\\"\\\\\u{0663}ab\\\"", false),
                ("1 . alpn=\"\\\"\\\\\u{0663}ab\\\"\"", false),
                ("1 . alpn=\"", false),
                ("1 . port=\"", false),
                (r#"1 target key65400="unterminated"#, false),
                (r#"1 target key65400="tail\""#, false),
                ("1 target alpn=h2,h3 port=443", true),
                ("1 target alpn=h\u{0663} port=443", true),
                (r#"1 target alpn="h2,h3" port=443"#, true),
                (r#"1 target alpn="f\\\\oo\,bar,h2" port=443"#, true),
                (r"1 target alpn=\, port=443", true),
                ("1 target alpn=h2, port=443", true),
                (long_alpn.as_str(), true),
                (r#"1 target key65400="complete""#, true),
                (r#"1 target key65400="tail\\""#, true),
            ] {
                let network: NetworkConfig = serde_json::from_value(serde_json::json!({
                    "networking_method": NetworkingMethod::Standalone as i32,
                    "dns": { "zone": [{
                        "origin": "example.test.",
                        "records": [{ "name": "svc", "type": kind, "value": value }]
                    }] }
                }))
                .unwrap();
                let file = format!(
                    "[[dns.zone]]\norigin = 'example.test.'\nrecords = [\
                     {{ name = 'svc', type = '{kind}', value = '{value}' }}]\n"
                );
                for result in [
                    TomlConfig::try_from(&network),
                    TomlConfigLoader::new_from_str(&file),
                ] {
                    if valid {
                        assert!(result.is_ok(), "{kind} {value}: {result:?}");
                    } else {
                        let error = result.unwrap_err().to_string();
                        assert!(
                            error.contains("dns.zone[0].records[0].value"),
                            "{kind} {value}: {error}"
                        );
                    }
                }
            }
        }
    }

    fn api_portal_config() -> manage::VpnPortalConfig {
        manage::VpnPortalConfig {
            enabled: None,
            wireguard_listen: "0.0.0.0:51820".to_owned(),
            wireguard_private_key: Some("server-private-key".to_owned()),
            clients: vec![manage::VpnPortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.144.144.10/16".to_owned(),
                groups: vec!["staff".to_owned()],
            }],
        }
    }

    fn standalone_config() -> NetworkConfig {
        NetworkConfig {
            networking_method: Some(NetworkingMethod::Standalone as i32),
            ..Default::default()
        }
    }

    #[test]
    fn udp_fec_flags_preserve_presence_through_api_and_toml() {
        let values = |config: &NetworkConfig| {
            [
                config.enable_udp_fec,
                config.enable_udp_fec_kcp,
                config.enable_udp_fec_quic,
            ]
        };
        for enabled in [
            [None; 3],
            [Some(false); 3],
            [Some(true); 3],
            [Some(true), None, None],
            [None, Some(true), None],
            [None, None, Some(true)],
            [Some(true), Some(false), Some(true)],
        ] {
            let input = NetworkConfig {
                enable_udp_fec: enabled[0],
                enable_udp_fec_kcp: enabled[1],
                enable_udp_fec_quic: enabled[2],
                ..standalone_config()
            };
            let config = TomlConfig::try_from(&input).unwrap();
            let patch = config.get_flags_patch();
            assert_eq!(
                [
                    patch.enable_udp_fec,
                    patch.enable_udp_fec_kcp,
                    patch.enable_udp_fec_quic,
                ],
                enabled
            );
            let flags = config.get_flags();
            assert_eq!(
                [
                    flags.enable_udp_fec,
                    flags.enable_udp_fec_kcp,
                    flags.enable_udp_fec_quic,
                ],
                enabled.map(|value| value.unwrap_or(false))
            );
            #[cfg(feature = "config-write")]
            {
                let restored = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
                assert_eq!(values(&NetworkConfig::from(restored)), enabled);
            }
            let output = NetworkConfig::from(config);
            assert_eq!(values(&output), enabled);
        }
    }

    #[test]
    fn manual_routes_preserve_empty_and_automatic_modes() {
        for routes in [Vec::new(), vec!["10.20.0.0/24".to_owned()]] {
            for enabled in [None, Some(false), Some(true)] {
                let mut input = standalone_config();
                input.enable_manual_routes = enabled;
                input.routes = routes.clone();
                let config = TomlConfig::try_from(&input).unwrap();
                let expected = if enabled == Some(true) {
                    Some(routes.iter().map(|route| route.parse().unwrap()).collect())
                } else {
                    None
                };
                assert_eq!(config.get_routes(), expected);
                let readback = NetworkConfig::from(&config);
                assert_eq!(
                    readback.enable_manual_routes,
                    enabled.filter(|value| *value)
                );
                assert_eq!(
                    TomlConfig::try_from(&readback).unwrap().get_routes(),
                    expected
                );
                assert_eq!(
                    TomlConfigLoader::new_from_str(&config.dump())
                        .unwrap()
                        .get_routes(),
                    expected
                );
            }
        }
    }

    #[test]
    fn dhcp_cidr_survives_api_and_toml_round_trips() {
        let mut input = standalone_config();
        input.dhcp_ipv4_cidr = Some("192.168.100.0/24".to_owned());
        for enabled in [None, Some(true), Some(false)] {
            input.dhcp = enabled;
            let config = TomlConfig::try_from(&input).unwrap();
            assert_eq!(config.get_dhcp(), enabled.unwrap_or(true));
            let readback = NetworkConfig::from(&config);
            let expected_cidr = if enabled == Some(false) {
                None
            } else {
                input.dhcp_ipv4_cidr.clone()
            };
            assert_eq!(readback.dhcp_ipv4_cidr, expected_cidr);
            assert_eq!(
                TomlConfigLoader::new_from_str(&config.dump())
                    .unwrap()
                    .get_dhcp_config(),
                TomlConfig::try_from(&readback).unwrap().get_dhcp_config()
            );
        }
    }

    #[test]
    fn dhcpv6_cidr_survives_management_round_trips() {
        let mut input = NetworkConfig {
            dhcp: Some(true),
            dhcp_ipv6_cidr: Some("fd12::/64".to_owned()),
            ..standalone_config()
        };
        for enabled in [None, Some(true), Some(false)] {
            input.dhcpv6 = enabled;
            let config = TomlConfig::try_from(&input).unwrap();
            assert_eq!(config.get_dhcpv6(), enabled.unwrap_or(true));
            let readback = NetworkConfig::from(&config);
            assert_eq!(readback.dhcpv6, Some(enabled.unwrap_or(true)));
            assert_eq!(
                readback.dhcp_ipv6_cidr,
                if enabled == Some(false) {
                    None
                } else {
                    input.dhcp_ipv6_cidr.clone()
                }
            );
            assert_eq!(
                TomlConfig::try_from(&readback).unwrap().get_dhcpv6_config(),
                config.get_dhcpv6_config()
            );
        }
    }

    #[test]
    fn dhcp_api_rejects_invalid_or_unusable_subnets() {
        let mut input = standalone_config();
        for value in [
            "true",
            "false",
            "yes",
            "::/64",
            "192.168.100.0/31",
            "192.168.100.1/32",
        ] {
            input.dhcp_ipv4_cidr = Some(value.to_owned());
            assert!(TomlConfig::try_from(&input).is_err(), "accepted {value}");
        }
    }

    /// 验证管理配置的标志映射。切换注解指定的选项时，对应字段应按注解声明的方向变化。
    #[test]
    fn declared_api_names_match_the_projection() {
        use prost_reflect::{DescriptorPool, Value};

        let pool = DescriptorPool::decode(easytier_proto::ALL_DESCRIPTOR_BYTES).unwrap();
        let flags = pool.get_message_by_name("common.Flags").unwrap();
        let extension = pool.get_extension_by_name("easytier.flag").unwrap();

        // 补丁显式记录各字段，避免 protobuf 的 JSON 编码省略零值。
        let patch: FlagsPatch = Flags::defaults().downgrade();
        let defaults = serde_json::to_value(&patch).unwrap();

        for field in flags.fields() {
            let name = field.name();
            let options = field.options();
            let annotation = options.get_extension(&extension).into_owned();
            let Value::Message(meta) = annotation else {
                panic!("{name}: the annotation is not a message");
            };
            if !meta.has_field_by_name("api") {
                continue;
            }
            let Value::Message(spelling) = meta.get_field_by_name("api").unwrap().into_owned()
            else {
                panic!("{name}: the api spelling is not a message");
            };
            let api_field = match spelling.get_field_by_name("field").as_deref() {
                Some(Value::String(api_field)) if !api_field.is_empty() => api_field.clone(),
                _ => continue,
            };
            let negate = matches!(
                spelling.get_field_by_name("negate").as_deref(),
                Some(Value::Bool(true))
            );

            let declared = defaults[name]
                .as_bool()
                .unwrap_or_else(|| panic!("{name} is not a boolean flag"));

            let mut flipped = defaults.clone();
            flipped[name] = serde_json::json!(!declared);
            let patch: FlagsPatch = serde_json::from_value(flipped).unwrap();

            let mut projected = NetworkConfig::default();
            set_network_flags(&mut projected, patch);

            // protobuf 的 JSON 编码省略零值字段。
            let projected = serde_json::to_value(&projected).unwrap();
            let value = projected[&api_field].as_bool().unwrap_or(false);
            assert_eq!(
                value,
                if negate { declared } else { !declared },
                "flipping {name} should leave {api_field} as the annotation declares"
            );
        }
    }

    #[cfg(feature = "config-write")]
    #[test]
    fn api_flags_round_trip_preserves_missing_default_and_custom_values() {
        for disabled in [None, Some(false), Some(true)] {
            for whitelist in [None, Some(false), Some(true)] {
                let input = NetworkConfig {
                    disable_encryption: disabled,
                    enable_relay_network_whitelist: whitelist,
                    latency_first: Some(false),
                    mtu: Some(0),
                    instance_recv_bps_limit: Some(u64::MAX),
                    ..standalone_config()
                };
                let config = TomlConfig::try_from(&input).unwrap();
                let config = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
                let output = NetworkConfig::from(&config);
                assert_eq!(output.disable_encryption, disabled);
                assert_eq!(output.enable_relay_network_whitelist, whitelist);
                assert_eq!(output.latency_first, Some(false));
                assert_eq!(output.mtu, Some(0));
                assert_eq!(output.instance_recv_bps_limit, Some(u64::MAX));
                assert_eq!(output.disable_ipv6, None);
                assert_eq!(output.encryption_algorithm, None);
            }
        }
        assert!(
            TomlConfig::try_from(&NetworkConfig {
                mtu: Some(-1),
                ..standalone_config()
            })
            .is_err()
        );
    }

    #[test]
    fn vpn_portal_api_config_round_trips_through_toml_model() {
        let input = NetworkConfig {
            vpn_portal_config: Some(api_portal_config()),
            ..standalone_config()
        };

        let config = TomlConfig::try_from(&input).unwrap();
        let portal = config.get_vpn_portal_config().unwrap();
        assert_eq!(portal.wireguard_listen, "0.0.0.0:51820".parse().unwrap());
        assert_eq!(
            portal.wireguard_private_key.as_deref(),
            Some("server-private-key")
        );
        assert_eq!(portal.clients[0].name, "alice");
        assert_eq!(portal.clients[0].virtual_ip.to_string(), "10.144.144.10/16");
        assert_eq!(portal.clients[0].groups, vec!["staff".to_owned()]);

        let output = NetworkConfig::from(&config);
        assert_eq!(output.vpn_portal_config, input.vpn_portal_config);
        assert_eq!(output.enable_vpn_portal, None);
    }

    #[test]
    fn disabled_vpn_portal_preserves_clients_and_key_without_a_runtime() {
        let mut portal = api_portal_config();
        portal.enabled = Some(false);
        let input = NetworkConfig {
            vpn_portal_config: Some(portal),
            ..standalone_config()
        };
        let config = TomlConfig::try_from(&input).unwrap();
        let restored = crate::config::toml::TomlConfig::new_from_str(&config.dump()).unwrap();
        let output = NetworkConfig::from(&restored);
        assert_eq!(output.vpn_portal_config, input.vpn_portal_config);
        assert!(
            crate::instance::CoreInstanceConfig::from_toml(&restored)
                .unwrap()
                .vpn_portal
                .is_none()
        );

        let mut portal = restored.get_vpn_portal_config().unwrap();
        portal.enabled = Some(true);
        restored.set_vpn_portal_config(portal);
        let runtime = crate::instance::CoreInstanceConfig::from_toml(&restored).unwrap();
        assert_eq!(runtime.vpn_portal.unwrap().clients[0].name, "alice");
    }

    #[test]
    fn managed_credentials_project_and_round_trip_through_toml_model() {
        let config = TomlConfigLoader::default();
        config.set_managed_credentials(vec![crate::config::toml::ManagedCredentialConfig {
            credential_id: "managed-a".to_owned(),
            credential_secret: "credential-secret".to_owned(),
            groups: vec!["ops".to_owned()],
            allow_relay: true,
            allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
            expiry_unix: 2_000_000_000,
            reusable: false,
        }]);
        let projected = NetworkConfig::from(config);
        assert_eq!(projected.managed_credentials.len(), 1);
        assert_eq!(projected.managed_credentials[0].credential_id, "managed-a");
        assert_eq!(projected.managed_credentials[0].reusable, Some(false));

        let mut omitted_reusable = projected.managed_credentials[0].clone();
        omitted_reusable.reusable = None;
        let input = NetworkConfig {
            managed_credentials: vec![omitted_reusable],
            ..standalone_config()
        };
        let output = NetworkConfig::from(&TomlConfig::try_from(&input).unwrap());
        assert_eq!(output.managed_credentials[0].credential_id, "managed-a");
        assert_eq!(output.managed_credentials[0].reusable, Some(true));
    }

    #[test]
    fn ipv6_port_forwards_round_trip_and_preserve_bracketed_scope() {
        let original = TomlConfig::default();
        original.set_port_forwards(vec![PortForwardConfig {
            bind_addr: "[::1]:11011".parse().unwrap(),
            dst_addr: "[2001:db8::2]:8080".parse().unwrap(),
            proto: "tcp".to_owned(),
        }]);
        let exported = NetworkConfig::from(&original);
        assert_eq!(exported.port_forwards[0].bind_ip, "::1");
        assert_eq!(exported.port_forwards[0].dst_ip, "2001:db8::2");
        let restored = TomlConfig::try_from(&exported).unwrap();
        assert_eq!(restored.get_port_forwards(), original.get_port_forwards());

        let scoped = NetworkConfig {
            port_forwards: vec![manage::PortForwardConfig {
                bind_ip: "[fe80::1%3]".to_owned(),
                bind_port: 12000,
                dst_ip: "[::1]".to_owned(),
                dst_port: 80,
                proto: "udp".to_owned(),
            }],
            ..standalone_config()
        };
        let scoped_toml = TomlConfig::try_from(&scoped).unwrap();
        let parsed = scoped_toml.get_port_forwards();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].bind_addr, "[fe80::1%3]:12000".parse().unwrap());
        assert_eq!(parsed[0].dst_addr, "[::1]:80".parse().unwrap());

        let reexported = NetworkConfig::from(&scoped_toml);
        assert_eq!(reexported.port_forwards[0].bind_ip, "[fe80::1%3]");
        assert_eq!(reexported.port_forwards[0].dst_ip, "::1");
        let reparsed = TomlConfig::try_from(&reexported)
            .unwrap()
            .get_port_forwards();
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn invalid_socks5_port_returns_error_instead_of_panicking() {
        for bad_port in [-1, 65_536] {
            let input = NetworkConfig {
                enable_socks5: Some(true),
                socks5_port: Some(bad_port),
                ..standalone_config()
            };
            assert!(TomlConfig::try_from(&input).is_err(), "port {bad_port}");
        }
        let disabled = NetworkConfig {
            enable_socks5: Some(false),
            socks5_port: Some(-1),
            ..standalone_config()
        };
        assert!(TomlConfig::try_from(&disabled).is_ok());
    }

    #[test]
    fn peer_relay_preference_round_trips_independently() {
        let input = NetworkConfig {
            disable_relay_data: Some(false),
            prefer_peer_relay: Some(true),
            ..standalone_config()
        };

        let config = TomlConfig::try_from(&input).unwrap();
        let flags = config.get_flags();
        assert!(!flags.disable_relay_data);
        assert!(flags.prefer_peer_relay);

        let output = NetworkConfig::from(&config);
        assert_eq!(output.disable_relay_data, Some(false));
        assert_eq!(output.prefer_peer_relay, Some(true));
    }

    #[test]
    fn legacy_enabled_vpn_portal_config_reports_migration_error() {
        let error = TomlConfig::try_from(&NetworkConfig {
            enable_vpn_portal: Some(true),
            ..standalone_config()
        })
        .unwrap_err()
        .to_string();

        assert!(error.contains("legacy VPN portal"), "{error}");
    }

    #[test]
    fn legacy_disabled_vpn_portal_defaults_are_ignored() {
        let config = TomlConfig::try_from(&NetworkConfig {
            enable_vpn_portal: Some(false),
            vpn_portal_listen_port: Some(0),
            vpn_portal_client_network_addr: Some(String::new()),
            vpn_portal_client_network_len: Some(0),
            ..standalone_config()
        })
        .unwrap();

        assert!(config.get_vpn_portal_config().is_none());
    }

    #[cfg(feature = "browser-config")]
    #[test]
    fn browser_merge_reconciles_renamed_flags() {
        let original = r#"
[flags]
default_protocol = "udp"
enable_encryption = false
enable_ipv6 = false
accept_dns = false
private_mode = false
"#;

        for value in [Some(false), Some(true), None] {
            let network_config = NetworkConfig {
                disable_encryption: value,
                disable_ipv6: value,
                enable_magic_dns: value,
                enable_private_mode: value,
                ..standalone_config()
            };
            let merged = merge_network_config_toml(original, &network_config).unwrap();
            let merged: toml::Table = toml::from_str(&merged).unwrap();
            let flags = merged["flags"].as_table().unwrap();

            assert_eq!(flags["default_protocol"].as_str(), Some("udp"));
            for (field, expected) in [
                ("enable_encryption", value.map(|disabled| !disabled)),
                ("enable_ipv6", value.map(|disabled| !disabled)),
                ("accept_dns", value),
                ("private_mode", value),
            ] {
                assert_eq!(
                    flags.get(field).and_then(toml::Value::as_bool),
                    expected,
                    "merging {field} from API value {value:?}"
                );
            }
        }
    }

    #[cfg(feature = "browser-config")]
    #[test]
    fn browser_merge_preserves_fields_outside_the_shared_form() {
        let original = r#"
instance_name = "module-instance"
rpc_portal = "0.0.0.0:15888"
tcp_whitelist = ["22"]
stun_servers = ["custom.example.com:3478"]

[network_identity]
network_name = "old-network"
network_secret = "secret"

[flags]
default_protocol = "udp"
disable_p2p = true
"#;
        let parsed = TomlConfigLoader::new_from_str(original).unwrap();
        let mut network_config = NetworkConfig::from(&parsed);
        network_config.network_name = Some("edited-network".to_owned());
        network_config.disable_p2p = Some(false);

        let merged = merge_network_config_toml(original, &network_config).unwrap();
        let merged: toml::Table = toml::from_str(&merged).unwrap();

        assert_eq!(merged["instance_name"].as_str(), Some("module-instance"));
        assert_eq!(merged["rpc_portal"].as_str(), Some("0.0.0.0:15888"));
        assert_eq!(merged["tcp_whitelist"][0].as_str(), Some("22"));
        assert_eq!(
            merged["stun_servers"][0].as_str(),
            Some("custom.example.com:3478")
        );
        assert_eq!(
            merged["network_identity"]["network_name"].as_str(),
            Some("edited-network")
        );
        assert_eq!(merged["flags"]["default_protocol"].as_str(), Some("udp"));
        assert_eq!(merged["flags"]["disable_p2p"].as_bool(), Some(false));
    }

    #[cfg(feature = "browser-config")]
    #[test]
    fn browser_merge_normalizes_camel_case_flag_aliases() {
        let cases = [
            (
                "[flags]\ndisableP2p = true\nenableEncryption = false\nforeignRelayBpsLimit = 1234\n",
                None,
                true,
            ),
            ("[flags]\ndisableP2p = false\n", Some("new-hostname"), false),
        ];
        for (original, hostname, check_extras) in cases {
            let mut network_config = if let Some(host) = hostname {
                let mut cfg = standalone_config();
                cfg.hostname = Some(host.to_owned());
                cfg
            } else {
                NetworkConfig::from(&TomlConfigLoader::new_from_str(original).unwrap())
            };
            network_config.disable_p2p = Some(false);

            let merged = merge_network_config_toml(original, &network_config).unwrap();
            let parsed = TomlConfigLoader::new_from_str(&merged)
                .expect("merged config should be parseable without duplicate-field error");
            assert!(!parsed.get_flags().disable_p2p);

            let merged_table: toml::Table = toml::from_str(&merged).unwrap();
            let flags = merged_table["flags"].as_table().unwrap();
            assert_eq!(
                flags.get("disable_p2p").and_then(toml::Value::as_bool),
                Some(false)
            );
            assert!(flags.get("disableP2p").is_none());
            if check_extras {
                assert!(!parsed.get_flags().enable_encryption);
                assert_eq!(parsed.get_flags().foreign_relay_bps_limit, 1234);
                assert_eq!(
                    flags
                        .get("enable_encryption")
                        .and_then(toml::Value::as_bool),
                    Some(false)
                );
                assert!(flags.get("enableEncryption").is_none());
                assert_eq!(
                    flags
                        .get("foreign_relay_bps_limit")
                        .and_then(toml::Value::as_integer),
                    Some(1234)
                );
                assert!(flags.get("foreignRelayBpsLimit").is_none());
            }
        }
    }
}
