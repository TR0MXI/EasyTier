use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use easytier_proto::common::{PortForwardConfigPb, SocketType};

/// 核心 SOCKS 服务与端口转发网关的运行配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRuntimeConfig {
    /// SOCKS5 服务的可选监听地址。
    pub socks5_bind: Option<SocketAddr>,
    /// 实例需要安装的端口转发规则。
    pub port_forwards: Vec<PortForwardConfig>,
}

/// 一条 TCP 或 UDP 端口转发规则。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortForwardConfig {
    /// 转发服务监听的本地地址。
    pub bind_addr: SocketAddr,
    /// 接收流量的目标地址。
    pub dst_addr: SocketAddr,
    /// 转发使用的传输协议。
    pub proto: String,
}

#[cfg(feature = "web-client")]
fn decode_port_forward_socket_addr(
    addr: Option<easytier_proto::common::SocketAddr>,
    field: &str,
) -> anyhow::Result<SocketAddr> {
    let addr = addr.ok_or_else(|| anyhow::anyhow!("port forward {field} is missing"))?;
    let port = u16::try_from(addr.port)
        .map_err(|_| anyhow::anyhow!("port forward {field} port out of range: {}", addr.port))?;
    let ip = match addr
        .ip
        .ok_or_else(|| anyhow::anyhow!("port forward {field} has no IP address"))?
    {
        easytier_proto::common::socket_addr::Ip::Ipv4(ip) => std::net::IpAddr::V4(ip.into()),
        easytier_proto::common::socket_addr::Ip::Ipv6(ip) => std::net::IpAddr::V6(ip.into()),
    };
    Ok(SocketAddr::new(ip, port))
}

impl PortForwardConfig {
    #[cfg(feature = "web-client")]
    pub(crate) fn try_from_pb(cfg: PortForwardConfigPb) -> anyhow::Result<Self> {
        let bind_addr = decode_port_forward_socket_addr(cfg.bind_addr, "bind_addr")?;
        let dst_addr = decode_port_forward_socket_addr(cfg.dst_addr, "dst_addr")?;
        let proto = match SocketType::try_from(cfg.socket_type) {
            Ok(SocketType::Tcp) => "tcp".to_owned(),
            Ok(SocketType::Udp) => "udp".to_owned(),
            _ => anyhow::bail!("invalid port forward socket_type: {}", cfg.socket_type),
        };
        Ok(Self {
            bind_addr,
            dst_addr,
            proto,
        })
    }
}

impl From<PortForwardConfigPb> for PortForwardConfig {
    fn from(config: PortForwardConfigPb) -> Self {
        Self {
            bind_addr: config.bind_addr.unwrap_or_default().into(),
            dst_addr: config.dst_addr.unwrap_or_default().into(),
            proto: match SocketType::try_from(config.socket_type) {
                Ok(SocketType::Tcp) => "tcp".to_string(),
                Ok(SocketType::Udp) => "udp".to_string(),
                _ => "tcp".to_string(),
            },
        }
    }
}

impl From<PortForwardConfig> for PortForwardConfigPb {
    fn from(config: PortForwardConfig) -> Self {
        Self {
            bind_addr: Some(config.bind_addr.into()),
            dst_addr: Some(config.dst_addr.into()),
            socket_type: match config.proto.to_lowercase().as_str() {
                "tcp" => SocketType::Tcp as i32,
                "udp" => SocketType::Udp as i32,
                _ => SocketType::Tcp as i32,
            },
        }
    }
}

/// 决定代理服务启动条件及转发方式的配置。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRuntimeConfig {
    /// 允许本节点作为出口节点。
    pub enable_exit_node: bool,
    /// 以无 TUN 设备模式运行。
    pub no_tun: bool,
    /// 将流量转发交给操作系统。
    pub forward_by_system: bool,
    /// 强制使用 smoltcp 协议栈。
    pub force_smoltcp: bool,
    /// ICMP 初始化失败时终止代理启动。
    pub icmp_failure_is_fatal: bool,
    /// 构造 UDP 响应时使用的 IPv4 MTU。
    pub udp_response_ipv4_mtu: usize,
}

impl ProxyRuntimeConfig {
    /// 根据代理网段及当前运行模式判断是否启动代理。
    pub fn should_start(self, has_proxy_networks: bool) -> bool {
        if !has_proxy_networks && !self.enable_exit_node && !self.no_tun {
            return false;
        }

        !self.forward_by_system || self.no_tun
    }
}

impl Default for ProxyRuntimeConfig {
    fn default() -> Self {
        Self {
            enable_exit_node: false,
            no_tun: false,
            forward_by_system: false,
            force_smoltcp: false,
            icmp_failure_is_fatal: false,
            udp_response_ipv4_mtu: 1280,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyRuntimeConfig;

    #[test]
    fn proxy_startup_policy_preserves_runtime_modes() {
        assert!(!ProxyRuntimeConfig::default().should_start(false));
        assert!(ProxyRuntimeConfig::default().should_start(true));
        assert!(
            ProxyRuntimeConfig {
                enable_exit_node: true,
                ..Default::default()
            }
            .should_start(false)
        );
        assert!(
            ProxyRuntimeConfig {
                no_tun: true,
                ..Default::default()
            }
            .should_start(false)
        );
    }

    #[test]
    fn proxy_startup_policy_preserves_system_forwarding_rules() {
        assert!(
            !ProxyRuntimeConfig {
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(true)
        );
        assert!(
            !ProxyRuntimeConfig {
                enable_exit_node: true,
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(false)
        );
        assert!(
            ProxyRuntimeConfig {
                no_tun: true,
                forward_by_system: true,
                ..Default::default()
            }
            .should_start(false)
        );
    }

    #[test]
    fn proxy_runtime_defaults_preserve_udp_mtu() {
        assert_eq!(ProxyRuntimeConfig::default().udp_response_ipv4_mtu, 1280);
    }
}
