//! 将 Cargo 特性映射为实例能力，使所有构建使用同一条配置校验路径。

use crate::config::{peers::PeerRuntimeSnapshot, runtime::CoreRuntimeConfig};

use super::{CoreInstanceConfig, InstanceError};

const DHCP_IPV4_AVAILABLE: bool = cfg!(feature = "dhcp-ipv4");
const DHCP_IPV6_AVAILABLE: bool = cfg!(feature = "dhcp-ipv6");
const SMOLTCP_GATEWAY_AVAILABLE: bool = cfg!(feature = "proxy-smoltcp-stack");
const PACKET_PROXY_AVAILABLE: bool = cfg!(feature = "proxy-packet");
const PROXY_CIDR_MONITOR_AVAILABLE: bool = cfg!(feature = "proxy-cidr-monitor");
const WRAPPED_TRANSPORT_AVAILABLE: bool = cfg!(feature = "wrapped-transport");
const PUBLIC_IPV6_AVAILABLE: bool = cfg!(feature = "public-ipv6-provider");
const VPN_PORTAL_AVAILABLE: bool = cfg!(feature = "vpn-portal");

fn require(
    available: bool,
    requested: bool,
    capability: &'static str,
) -> Result<(), InstanceError> {
    if requested && !available {
        return Err(InstanceError::CapabilityUnavailable { capability });
    }
    Ok(())
}

fn validate_snapshot(
    runtime: &CoreRuntimeConfig,
    peer: &PeerRuntimeSnapshot,
) -> Result<(), InstanceError> {
    let core = &peer.runtime.core;
    require(DHCP_IPV4_AVAILABLE, runtime.dhcp_ipv4, "DHCP IPv4")?;
    require(DHCP_IPV6_AVAILABLE, runtime.dhcp_ipv6, "DHCP IPv6")?;
    require(
        SMOLTCP_GATEWAY_AVAILABLE,
        runtime.gateway.socks5_bind.is_some() || !runtime.gateway.port_forwards.is_empty(),
        "the smoltcp gateway",
    )?;
    require(
        PROXY_CIDR_MONITOR_AVAILABLE,
        runtime
            .manual_routes
            .as_ref()
            .is_some_and(|routes| !routes.is_empty()),
        "the proxy CIDR monitor",
    )?;
    require(
        WRAPPED_TRANSPORT_AVAILABLE,
        !core.routes.proxy_networks.is_empty(),
        "proxy routing services",
    )?;
    require(
        PACKET_PROXY_AVAILABLE,
        runtime
            .proxy
            .should_start(!core.routes.proxy_networks.is_empty()),
        "packet proxy services",
    )?;
    require(
        PUBLIC_IPV6_AVAILABLE,
        runtime.public_ipv6_auto
            || runtime.public_ipv6_provider.provider_enabled
            || runtime.public_ipv6_provider.configured_prefix.is_some(),
        "public IPv6 services",
    )?;
    Ok(())
}

pub(super) fn validate(config: &CoreInstanceConfig) -> Result<(), InstanceError> {
    validate_snapshot(&config.connectivity.runtime, &config.peer.snapshot)?;
    require(
        VPN_PORTAL_AVAILABLE,
        config.vpn_portal.is_some(),
        "the VPN portal",
    )
}

pub(super) fn validate_runtime(
    config: &crate::config::runtime::CoreInstanceRuntimeConfig,
) -> Result<(), InstanceError> {
    validate_snapshot(&config.services, &config.peer)
}
