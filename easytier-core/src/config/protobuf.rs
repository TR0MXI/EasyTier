//! 核心配置与 protobuf 消息的转换，校验地址族、前缀长度和 MTU。

use super::{
    ConfigError, CoreConfig, ForeignNetworkConfig, NodeConfig, PeerPolicyConfig,
    ProxyNetworkConfig, RouteConfig, TrafficConfig,
};
use cidr::{IpInet, Ipv4Inet, Ipv6Inet};
use easytier_proto::{CollectionExt, common as common_pb, core_config as pb};
use optionize::Optionizable;
use std::net::IpAddr;

impl TryFrom<pb::CoreConfig> for CoreConfig {
    type Error = ConfigError;

    fn try_from(value: pb::CoreConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            node: value
                .node
                .map(TryInto::try_into)
                .transpose()?
                .unwrap_or_default(),
            routes: value
                .routes
                .map(TryInto::try_into)
                .transpose()?
                .unwrap_or_default(),
            peer_policy: value.peer_policy.map(Into::into).unwrap_or_default(),
            traffic: value
                .traffic
                .map(TryInto::try_into)
                .transpose()?
                .unwrap_or_default(),
        })
    }
}

impl From<CoreConfig> for pb::CoreConfig {
    fn from(value: CoreConfig) -> Self {
        Self {
            node: Some(value.node.into()),
            routes: Some(value.routes.into()),
            peer_policy: Some(value.peer_policy.into()),
            traffic: Some(value.traffic.into()),
        }
    }
}

impl TryFrom<pb::NodeConfig> for NodeConfig {
    type Error = ConfigError;

    fn try_from(value: pb::NodeConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            peer_id: value.peer_id,
            instance_id: value.instance_id.map(uuid_to_bytes),
            hostname: value.hostname,
            network_name: value.network_name,
        })
    }
}

impl From<NodeConfig> for pb::NodeConfig {
    fn from(value: NodeConfig) -> Self {
        Self {
            peer_id: value.peer_id,
            instance_id: value.instance_id.map(uuid_from_bytes),
            hostname: value.hostname,
            network_name: value.network_name,
        }
    }
}

impl TryFrom<pb::RouteConfig> for RouteConfig {
    type Error = ConfigError;

    fn try_from(value: pb::RouteConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            ipv4: value.ipv4.map(decode_ipv4_prefix).transpose()?,
            ipv6: value.ipv6.map(decode_ipv6_prefix).transpose()?,
            advertised_routes: value
                .advertised_routes
                .into_iter()
                .map(decode_ip_prefix)
                .collect::<Result<_, _>>()?,
            proxy_networks: value.proxy_networks.try_convert()?,
            foreign_networks: value.foreign_networks.try_convert()?,
        })
    }
}

impl From<RouteConfig> for pb::RouteConfig {
    fn from(value: RouteConfig) -> Self {
        Self {
            ipv4: value.ipv4.map(encode_ip_prefix),
            ipv6: value.ipv6.map(encode_ip_prefix),
            advertised_routes: value
                .advertised_routes
                .into_iter()
                .map(encode_ip_prefix)
                .collect(),
            proxy_networks: value.proxy_networks.convert(),
            foreign_networks: value.foreign_networks.convert(),
        }
    }
}

fn prefix_address(prefix: &pb::IpPrefix) -> Result<IpAddr, ConfigError> {
    let address = prefix
        .address
        .ok_or(ConfigError::MissingField("IpPrefix.address"))?;
    match address.ip.ok_or(ConfigError::MissingField("IpAddr.ip"))? {
        common_pb::ip_addr::Ip::Ipv4(addr) => Ok(IpAddr::V4(addr.into())),
        common_pb::ip_addr::Ip::Ipv6(addr) => Ok(IpAddr::V6(addr.into())),
    }
}

fn checked_inet<T: cidr::Inet>(address: T::Address, prefix_len: u32) -> Option<T> {
    T::new(address, u8::try_from(prefix_len).ok()?).ok()
}

fn decode_ipv4_prefix(prefix: pb::IpPrefix) -> Result<Ipv4Inet, ConfigError> {
    let address = prefix_address(&prefix)?;
    let invalid = ConfigError::InvalidIpv4Prefix(address, prefix.prefix_len);
    let IpAddr::V4(ip) = address else {
        return Err(invalid);
    };
    checked_inet(ip, prefix.prefix_len).ok_or(invalid)
}

fn decode_ipv6_prefix(prefix: pb::IpPrefix) -> Result<Ipv6Inet, ConfigError> {
    let address = prefix_address(&prefix)?;
    let invalid = ConfigError::InvalidIpv6Prefix(address, prefix.prefix_len);
    let IpAddr::V6(ip) = address else {
        return Err(invalid);
    };
    checked_inet(ip, prefix.prefix_len).ok_or(invalid)
}

fn decode_ip_prefix(prefix: pb::IpPrefix) -> Result<IpInet, ConfigError> {
    let address = prefix_address(&prefix)?;
    let length = prefix.prefix_len;
    checked_inet(address, length).ok_or(match address {
        IpAddr::V4(_) => ConfigError::InvalidIpv4Prefix(address, length),
        IpAddr::V6(_) => ConfigError::InvalidIpv6Prefix(address, length),
    })
}

fn encode_ip_prefix(inet: impl Into<IpInet>) -> pb::IpPrefix {
    let inet = inet.into();
    pb::IpPrefix {
        address: Some(inet.address().into()),
        prefix_len: inet.network_length().into(),
    }
}

impl TryFrom<pb::ProxyNetworkConfig> for ProxyNetworkConfig {
    type Error = ConfigError;

    fn try_from(value: pb::ProxyNetworkConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            real: decode_ip_prefix(
                value
                    .real
                    .ok_or(ConfigError::MissingField("ProxyNetworkConfig.real"))?,
            )?,
            mapped: value.mapped.map(decode_ip_prefix).transpose()?,
        })
    }
}

impl<'m> TryFrom<&'m pb::ProxyNetworkConfig> for ProxyNetworkConfig {
    type Error = ConfigError;

    fn try_from(value: &'m pb::ProxyNetworkConfig) -> Result<Self, Self::Error> {
        (*value).try_into()
    }
}

impl From<ProxyNetworkConfig> for pb::ProxyNetworkConfig {
    fn from(value: ProxyNetworkConfig) -> Self {
        Self {
            real: Some(encode_ip_prefix(value.real)),
            mapped: value.mapped.map(encode_ip_prefix),
        }
    }
}

impl TryFrom<pb::ForeignNetworkConfig> for ForeignNetworkConfig {
    type Error = ConfigError;

    fn try_from(value: pb::ForeignNetworkConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            name: value.name,
            cidrs: value
                .cidrs
                .into_iter()
                .map(decode_ip_prefix)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl<'m> TryFrom<&'m pb::ForeignNetworkConfig> for ForeignNetworkConfig {
    type Error = ConfigError;

    fn try_from(value: &'m pb::ForeignNetworkConfig) -> Result<Self, Self::Error> {
        value.clone().try_into()
    }
}

impl From<ForeignNetworkConfig> for pb::ForeignNetworkConfig {
    fn from(value: ForeignNetworkConfig) -> Self {
        Self {
            name: value.name,
            cidrs: value.cidrs.into_iter().map(encode_ip_prefix).collect(),
        }
    }
}

impl From<pb::PeerPolicyConfig> for PeerPolicyConfig {
    fn from(value: pb::PeerPolicyConfig) -> Self {
        let mut config = Self::default();
        config.load(value);
        config
    }
}

impl From<PeerPolicyConfig> for pb::PeerPolicyConfig {
    fn from(value: PeerPolicyConfig) -> Self {
        value.downgrade()
    }
}

impl TryFrom<pb::TrafficConfig> for TrafficConfig {
    type Error = ConfigError;

    fn try_from(value: pb::TrafficConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            mtu: value
                .mtu
                .map(|mtu| u16::try_from(mtu).map_err(|_| ConfigError::InvalidMtu(mtu)))
                .transpose()?,
            instance_recv_bps_limit: value.instance_recv_bps_limit,
            foreign_relay_bps_limit: value.foreign_relay_bps_limit,
        })
    }
}

impl From<TrafficConfig> for pb::TrafficConfig {
    fn from(value: TrafficConfig) -> Self {
        Self {
            mtu: value.mtu.map(Into::into),
            instance_recv_bps_limit: value.instance_recv_bps_limit,
            foreign_relay_bps_limit: value.foreign_relay_bps_limit,
        }
    }
}

fn uuid_to_bytes(value: common_pb::Uuid) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[0..4].copy_from_slice(&value.part1.to_be_bytes());
    bytes[4..8].copy_from_slice(&value.part2.to_be_bytes());
    bytes[8..12].copy_from_slice(&value.part3.to_be_bytes());
    bytes[12..16].copy_from_slice(&value.part4.to_be_bytes());
    bytes
}

fn uuid_from_bytes(bytes: [u8; 16]) -> common_pb::Uuid {
    common_pb::Uuid {
        part1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        part2: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        part3: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        part4: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ip_prefix_lengths() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        for (address, prefix_len, expected) in [
            (v4, 24, Ok(())),
            (v4, 33, Err(ConfigError::InvalidIpv4Prefix(v4, 33))),
            (v6, 64, Ok(())),
            (v6, 129, Err(ConfigError::InvalidIpv6Prefix(v6, 129))),
        ] {
            let prefix = pb::IpPrefix {
                address: Some(address.into()),
                prefix_len,
            };
            assert_eq!(decode_ip_prefix(prefix).map(|_| ()), expected);
        }
    }

    #[test]
    fn converts_core_config_from_proto_defaults() {
        let config = CoreConfig::try_from(pb::CoreConfig {
            node: Some(pb::NodeConfig {
                peer_id: Some(7),
                instance_id: None,
                hostname: Some("node-a".to_string()),
                network_name: "net".to_string(),
            }),
            routes: None,
            peer_policy: None,
            traffic: Some(pb::TrafficConfig {
                mtu: Some(1380),
                instance_recv_bps_limit: Some(100),
                foreign_relay_bps_limit: None,
            }),
        })
        .unwrap();

        assert_eq!(config.node.peer_id, Some(7));
        assert_eq!(config.node.hostname.as_deref(), Some("node-a"));
        assert!(config.peer_policy.p2p_enabled);
        assert_eq!(config.traffic.mtu, Some(1380));
    }

    #[test]
    fn converts_ip_prefix_round_trip() {
        let routes = RouteConfig {
            ipv4: Some("10.1.0.1/16".parse().unwrap()),
            ipv6: Some("2001:db8::1/64".parse().unwrap()),
            ..Default::default()
        };
        let pb = pb::RouteConfig::from(routes.clone());
        assert_eq!(RouteConfig::try_from(pb.clone()).unwrap(), routes);
        for (ipv4, ipv6, expected) in [
            (
                pb.ipv6,
                None,
                ConfigError::InvalidIpv4Prefix("2001:db8::1".parse().unwrap(), 64),
            ),
            (
                None,
                pb.ipv4,
                ConfigError::InvalidIpv6Prefix("10.1.0.1".parse().unwrap(), 16),
            ),
        ] {
            let invalid = pb::RouteConfig {
                ipv4,
                ipv6,
                ..Default::default()
            };
            assert_eq!(RouteConfig::try_from(invalid), Err(expected));
        }
    }
}
