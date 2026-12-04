//! VPN 入口的宿主协议、配置与客户端快照。

use crate::{config::runtime::CoreInstanceRuntimeConfig, socket::SocketListener};
use async_trait::async_trait;
use cidr::Ipv4Inet;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr};
use tokio::sync::{mpsc, watch};

#[cfg(any(feature = "vpn-portal", test))]
mod runtime;
#[cfg(feature = "vpn-portal")]
pub(crate) use runtime::PortalModule;
#[cfg(any(feature = "vpn-portal", test))]
pub(crate) use runtime::{PortalDelivery, PortalNetwork, PortalPeerSession};

/// 单个 VPN 入口允许配置的客户端数上限。
pub const MAX_VPN_PORTAL_CLIENTS: usize = 64;

/// 一个 VPN 客户端在组网内的身份配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalClientConfig {
    /// 客户端名称。
    pub name: String,
    /// 分配给客户端的虚拟 IPv4 地址和前缀。
    pub virtual_ip: Ipv4Inet,
    /// 该客户端所属的 ACL 组。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// 启动 VPN 入口的运行配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalRuntimeConfig {
    /// 获得接入授权的客户端。
    pub clients: Vec<PortalClientConfig>,
}

/// 协议适配器交付的一代已认证客户端会话。重新认证和端点漫游由适配器处理，会话通过 watch 发布最新认证端点。通道携带去掉协议封装的完整 IPv4 包。
pub struct PortalSession {
    /// 目标客户端名称。
    pub client_name: String,
    /// 订阅已认证客户端的当前端点及其后续更新。
    pub endpoint: watch::Receiver<String>,
    /// 用于身份认证的私钥。
    pub identity_private_key: [u8; 32],
    /// 接收客户端发往虚拟网络的 IPv4 包。
    pub from_client: mpsc::Receiver<Vec<u8>>,
    /// 将虚拟网络的 IPv4 包发回客户端。
    pub to_client: mpsc::Sender<Vec<u8>>,
}

impl std::fmt::Debug for PortalSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let endpoint = self.endpoint.borrow();
        formatter
            .debug_struct("PortalSession")
            .field("client_name", &self.client_name)
            .field("endpoint", &endpoint.as_str())
            .finish_non_exhaustive()
    }
}

/// VPN 入口使用的监听端点。
pub type PortalListener = Box<dyn SocketListener<Accepted = PortalSession>>;

/// 为一个客户端生成配置时的参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalClientConfigPlan {
    /// 客户端名称。
    pub name: String,
    /// 客户端接口地址。
    pub address: Ipv4Addr,
    /// 允许通过隧道访问的网段。
    pub allowed_ips: Vec<String>,
    /// VPN 入口的监听 URL。
    pub listener_url: url::Url,
}

/// 客户端的实时连接阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalClientState {
    /// 当前未连接。
    Offline,
    /// 正在建立客户端连接。
    Connecting,
    /// 客户端在线。
    Online,
    /// 客户端连接失败。
    Error,
}

/// 单个客户端的运行快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalClientInfoSnapshot {
    /// 客户端名称。
    pub name: String,
    /// 分配给客户端的虚拟 IPv4 地址和前缀。
    pub virtual_ip: Ipv4Addr,
    /// 该客户端所属的 ACL 组。
    pub groups: Vec<String>,
    /// 采样时的连接状态。
    pub state: PortalClientState,
    /// 关联的组网节点标识。
    pub peer_id: Option<u32>,
    /// 客户端最近一次报告的端点。
    pub endpoint: Option<String>,
    /// 隧道内使用的地址。
    pub tunnel_ip: Option<Ipv4Addr>,
    /// 生成的客户端配置内容。
    pub client_config: String,
    /// 最近一次错误。
    pub error: Option<String>,
}

/// VPN 入口及其客户端状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalInfoSnapshot {
    /// VPN 协议类型。
    pub vpn_type: String,
    /// 获得接入授权的客户端。
    pub clients: Vec<PortalClientInfoSnapshot>,
    /// 入口的监听地址。
    pub listener: Option<String>,
}

/// 为 VPN 入口提供协议能力的宿主。
#[async_trait]
pub trait PortalHost: Send + Sync + 'static {
    /// 启动共享的协议引擎。核心接管新一代会话并维护对应附属节点的生命周期。
    async fn start_listeners(&self) -> anyhow::Result<Vec<PortalListener>>;

    /// 客户端名称。
    fn name(&self) -> String;

    /// 生成可供 VPN 客户端使用的配置。
    fn render_client_config(&self, plan: &PortalClientConfigPlan) -> String;

    /// 热替换客户端配置，监听器继续运行。保留配置相同的客户端会话，对已移除或变更的客户端按通道关闭流程清理。
    async fn update_clients(&self, clients: &[PortalClientConfig]) -> anyhow::Result<()> {
        let _ = clients;
        anyhow::bail!("portal host does not support runtime client updates")
    }
}

/// 校验入口客户端集合。所有生命周期阶段都允许空集合，此时保留监听器并拒绝接入，重新创建实例也能加载该配置。
pub fn validate_clients(
    config: &PortalRuntimeConfig,
    runtime_config: &CoreInstanceRuntimeConfig,
) -> anyhow::Result<()> {
    if config.clients.len() > MAX_VPN_PORTAL_CLIENTS {
        anyhow::bail!("VPN portal supports at most {MAX_VPN_PORTAL_CLIENTS} clients");
    }
    validate_runtime_compatibility(config, runtime_config)?;
    let snapshot = runtime_config;
    let declared_groups = snapshot
        .peer
        .acl_group_declarations
        .iter()
        .map(|group| group.group_name.as_str())
        .collect::<BTreeSet<_>>();
    let mut names = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for client in &config.clients {
        validate_client_name(&client.name)?;
        if !names.insert(client.name.as_str()) {
            anyhow::bail!("duplicate VPN portal client name: {}", client.name);
        }
        if !addresses.insert(client.virtual_ip.address()) {
            anyhow::bail!("duplicate VPN portal virtual IP: {}", client.virtual_ip);
        }
        for group in &client.groups {
            if !declared_groups.contains(group.as_str()) {
                anyhow::bail!(
                    "VPN portal client {} uses unknown ACL group {group}",
                    client.name
                );
            }
        }
    }
    Ok(())
}

fn validate_runtime_compatibility(
    config: &PortalRuntimeConfig,
    runtime_config: &CoreInstanceRuntimeConfig,
) -> anyhow::Result<()> {
    let snapshot = runtime_config;
    if snapshot
        .peer
        .runtime
        .network_identity
        .network_secret
        .as_deref()
        .is_none_or(str::is_empty)
    {
        anyhow::bail!("VPN portal requires an admin node with a non-empty network secret");
    }
    let host_address = snapshot
        .peer
        .runtime
        .core
        .routes
        .ipv4
        .map(|inet| inet.address());
    for client in &config.clients {
        let address = client.virtual_ip.address();
        let network = client.virtual_ip.network();
        if host_address == Some(address)
            || address == network.first_address()
            || address == network.last_address()
        {
            anyhow::bail!(
                "VPN portal client {} has an unusable virtual IP {}",
                client.name,
                address
            );
        }
    }
    Ok(())
}

fn validate_client_name(name: &str) -> anyhow::Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric);
    if !valid {
        anyhow::bail!("invalid VPN portal client name: {name}");
    }
    Ok(())
}
