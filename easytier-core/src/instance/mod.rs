//! 可移植 EasyTier 实例的构建、启动、停止和资源管理。
//!
//! 宿主将传输、DNS、出站收包和可选服务装入 [`CoreHostAdapters`]，再从 TOML 或
//! [`CoreInstanceConfig`] 构建实例。下例由调用方传入平台适配器和关停信号。
//!
//! ```no_run
//! use std::sync::Arc;
//! use easytier_core::{
//!     config::toml::TomlConfig,
//!     connectivity::{manual::ManualEndpointResolver, stun::StunDnsRuntime},
//!     host::packet::PacketSink,
//!     instance::{CoreHostAdapters, CoreInstance, CoreInstanceHost},
//!     process_runtime::CoreProcessRuntime,
//! };
//!
//! async fn run<H: CoreInstanceHost>(
//!     config: TomlConfig,
//!     host: Arc<H>,
//!     dns: Arc<dyn StunDnsRuntime>,
//!     sink: Arc<dyn PacketSink>,
//!     resolver: Arc<dyn ManualEndpointResolver>,
//!     shutdown: impl Future<Output = ()>,
//! ) -> anyhow::Result<()> {
//!     let mut adapters = CoreHostAdapters::new(host, dns, sink, CoreProcessRuntime::new());
//!     adapters.connectivity.endpoint_resolver = Some(resolver);
//!     let instance = CoreInstance::from_toml(config, adapters)?;
//!     instance.start().await?;
//!     shutdown.await;
//!     instance.stop().await;
//!     Ok(())
//! }
//! ```

mod adapters;
mod build_capabilities;
mod connectivity;
mod gateway;
mod host;
use connectivity::{ConnectivityBootstrap, ConnectivityRuntime};
use gateway::GatewayRuntime;
pub use host::{
    ConnectivityAdapters, CoreHostAdapters, CoreInstanceHost, GatewayAdapters, InstanceRuntimeHost,
};
mod config;
#[cfg(feature = "proxy-smoltcp-stack")]
mod data_plane_extension;
mod lifecycle;
mod management;
#[cfg(feature = "web-client")]
mod management_extension;
#[cfg(feature = "web-client")]
mod management_state;
pub mod manager;
#[cfg(feature = "web-client")]
mod running_info;
#[cfg(feature = "web-client")]
pub use running_info::network_instance_running_info;
mod packet_io;
mod packet_plane;
#[cfg(feature = "proxy-packet")]
mod packet_proxy_extension;
#[cfg(feature = "public-ipv6-provider")]
mod public_ipv6_extension;
#[cfg(feature = "vpn-portal")]
mod vpn_portal_extension;

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
#[cfg(feature = "test-utils")]
use std::sync::atomic::AtomicUsize;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use url::Url;

#[cfg(feature = "public-ipv6-provider")]
use crate::peers::public_ipv6::provider::PublicIpv6ProviderRuntime;
use crate::{
    config::{
        peers::PeerNetworkConfig,
        runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig, CoreRuntimeConfigStore},
        toml::TomlConfig,
    },
    connectivity::{
        direct::DirectConnectorOptions,
        manual::{ManualConnectorOptions, discovery::ManualEndpointDiscoveryConfig},
        stun::StunServerConfig,
    },
    events::CoreEventSink,
    gateway::vpn_portal::PortalRuntimeConfig,
    host::packet::{HostPacketReceiver, host_packet_channel},
    listener::plan::ListenerRuntimeConfig,
    peers::{
        context::CorePeerContextAdapters,
        peer_center::instance::PeerCenterInstance,
        peer_manager::PeerManagerCore,
        public_ipv6::{CorePublicIpv6Runtime, PublicIpv6Host},
    },
};
pub use config::CoreInstanceHostConfig;
#[cfg(feature = "web-client")]
use management_state::ManagementState;
pub use packet_io::PacketEgressHost;
pub use packet_plane::CorePacketPlane;

/// 核心实例的生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoreInstanceState {
    /// 实例已创建。
    Created,
    /// 正在启动服务。
    Starting,
    /// 实例正在运行。
    Running,
    /// 正在停止并回收服务。
    Stopping,
    /// 实例已停止。
    Stopped,
}

impl CoreInstanceState {
    fn from_u8(value: u8) -> Self {
        match value {
            value if value == Self::Created as u8 => Self::Created,
            value if value == Self::Starting as u8 => Self::Starting,
            value if value == Self::Running as u8 => Self::Running,
            value if value == Self::Stopping as u8 => Self::Stopping,
            value if value == Self::Stopped as u8 => Self::Stopped,
            _ => unreachable!("invalid core instance state"),
        }
    }
}

fn default_true() -> bool {
    true
}

/// 指定实例启动时启用的服务和连接模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreInstanceStartupPlan {
    /// 启动网关服务。
    #[serde(default = "default_true")]
    pub gateway: bool,
    /// 启动数据包代理。
    #[serde(default = "default_true")]
    pub packet_proxy: bool,
    /// 实例使用的连接策略。
    #[serde(default)]
    pub connectivity: CoreConnectivityMode,
}

impl CoreInstanceStartupPlan {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

impl Default for CoreInstanceStartupPlan {
    fn default() -> Self {
        Self {
            gateway: true,
            packet_proxy: true,
            connectivity: CoreConnectivityMode::Full,
        }
    }
}

/// 指定实例启用哪些连接服务。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreConnectivityMode {
    /// 启用完整的连接管理。
    #[default]
    Full,
    /// 只向配置的节点拨号，跳过监听、发现和节点直连。
    OutboundOnly,
    /// 接受宿主注册的入站连接，省去出站套接字服务。
    InboundOnly,
}

/// 监听、发现和拨号所需的连接配置。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreConnectivityConfig {
    /// 启动时需要连接的端点。
    pub initial_peers: Vec<Url>,
    /// 需要启动的监听端点。
    pub listeners: Option<ListenerRuntimeConfig>,
    /// 连接运行参数。
    pub runtime: CoreRuntimeConfig,
    /// 实例的启动计划。
    #[serde(default, skip_serializing_if = "CoreInstanceStartupPlan::is_default")]
    pub startup_plan: CoreInstanceStartupPlan,
    /// STUN 探测服务器配置。
    pub stun: StunServerConfig,
    /// 手动端点发现参数。
    pub endpoint_discovery: ManualEndpointDiscoveryConfig,
    /// 手动拨号及重试参数。
    pub manual: ManualConnectorOptions,
    /// 节点直连策略。
    pub direct: DirectConnectorOptions,
}

/// 构建一个核心实例所需的完整配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreInstanceConfig {
    /// 管理接口显示的实例名。
    #[serde(default = "crate::config::toml::default_instance_name")]
    pub instance_name: String,
    /// 节点管理和路由配置。
    pub peer: PeerNetworkConfig,
    /// 实例使用的连接策略。
    pub connectivity: CoreConnectivityConfig,
    /// 可选的 VPN 入口配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_portal: Option<PortalRuntimeConfig>,
    /// 实例加载的受管凭证。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_credentials: Vec<crate::config::toml::ManagedCredentialConfig>,
}

#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRelaySessionSnapshot {
    pub has_state: bool,
    pub has_session: bool,
}

struct ServiceContext<'a, H: CoreInstanceHost> {
    platform: &'a host::InstancePlatform<H>,
    events: &'a Arc<dyn CoreEventSink>,
    peers: &'a Arc<PeerManagerCore>,
    config: &'a CoreRuntimeConfigStore,
    #[cfg(feature = "proxy-smoltcp-stack")]
    executor: Option<tokio::runtime::Handle>,
}

/// 持有一个实例的节点与连接运行时。每个实例只启动一次，停止后应创建新实例以重新组网。
pub struct CoreInstance<H>
where
    H: CoreInstanceHost,
{
    instance_name: String,
    #[cfg(feature = "web-client")]
    management: ManagementState,
    pub(crate) instance_runtime: Arc<dyn InstanceRuntimeHost>,
    state: AtomicU8,
    latest_error: RwLock<Option<String>>,
    pub(super) operation: Mutex<()>,
    cancel: CancellationToken,
    peer_manager: Arc<PeerManagerCore>,
    packet_plane: Arc<CorePacketPlane>,
    connectivity: ConnectivityRuntime<H>,
    gateway: GatewayRuntime<H>,
    packet_egress: Arc<dyn PacketEgressHost>,
    packet_receiver: Mutex<Option<HostPacketReceiver>>,
    peer_center: Arc<PeerCenterInstance>,
    #[cfg(feature = "public-ipv6-provider")]
    public_ipv6_provider: PublicIpv6ProviderRuntime,
    runtime_config: CoreRuntimeConfigStore,
    #[cfg(feature = "test-utils")]
    acl_reload_count: AtomicUsize,
}

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 使用归一化配置及宿主适配器构建实例的全部运行服务。创建后以该配置作为实例状态的依据。
    pub fn new(
        config: CoreInstanceConfig,
        adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::new_inner(config, None, adapters)
    }

    /// 从共享 TOML 模型创建实例，并将该模型作为管理操作的配置来源。
    pub fn from_toml(
        toml_config: TomlConfig,
        adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        let config = CoreInstanceConfig::from_toml_with_host(&toml_config, &adapters.config)?;
        Self::new_inner(config, Some(toml_config), adapters)
    }

    fn new_inner(
        config: CoreInstanceConfig,
        toml_config: Option<TomlConfig>,
        mut adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        #[cfg(not(feature = "web-client"))]
        let _ = toml_config;
        build_capabilities::validate(&config)?;
        let instance_name = config.instance_name;
        let (packet_tx, packet_rx) = host_packet_channel();
        let runtime_config = CoreRuntimeConfigStore::new(
            config.connectivity.runtime.clone(),
            Arc::new(config.peer.snapshot.clone()),
        );
        let events = adapters.events.clone();
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_host: Arc<dyn PublicIpv6Host> = adapters
            .public_ipv6_host
            .take()
            .unwrap_or_else(|| Arc::new(()));
        #[cfg(not(feature = "public-ipv6-provider"))]
        let public_ipv6_host: Arc<dyn PublicIpv6Host> = Arc::new(());
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_events = events.clone();
        #[cfg(not(feature = "public-ipv6-provider"))]
        let public_ipv6_events: Arc<dyn CoreEventSink> = Arc::new(());
        let public_ipv6_runtime = CorePublicIpv6Runtime::new(
            runtime_config.clone(),
            public_ipv6_host,
            public_ipv6_events,
        );
        let bootstrap = ConnectivityBootstrap::new(
            &adapters.platform,
            &mut adapters.connectivity,
            &config.connectivity,
        );
        let peer_manager = Arc::new(PeerManagerCore::new(
            config.peer,
            config.managed_credentials,
            runtime_config.clone(),
            CorePeerContextAdapters {
                stun_info_source: Some(bootstrap.peer_stun()),
                events: events.clone(),
                credential_storage: adapters.credential_storage.take(),
            },
            packet_tx,
            public_ipv6_runtime.clone(),
            bootstrap.foreign_registrar(&adapters.platform.host),
        )?);
        let services = ServiceContext {
            platform: &adapters.platform,
            events: &events,
            peers: &peer_manager,
            config: &runtime_config,
            #[cfg(feature = "proxy-smoltcp-stack")]
            executor: adapters.instance_runtime.runtime_handle(),
        };
        let gateway = GatewayRuntime::new(
            &services,
            adapters.gateway,
            #[cfg(feature = "proxy-packet")]
            &config.connectivity,
            #[cfg(feature = "proxy-packet")]
            &bootstrap.running_listeners,
            #[cfg(feature = "vpn-portal")]
            config.vpn_portal,
        )?;
        let connectivity = ConnectivityRuntime::new(
            bootstrap,
            &services,
            adapters.connectivity,
            config.connectivity,
        )?;
        let peer_center = Arc::new(PeerCenterInstance::new(peer_manager.clone()));
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_provider = PublicIpv6ProviderRuntime::new(
            adapters.public_ipv6_provider,
            runtime_config.clone(),
            public_ipv6_runtime,
        );
        let packet_plane = Arc::new(CorePacketPlane::new(
            peer_manager.clone(),
            runtime_config.clone(),
            gateway.proxy_cidr_monitor_available(),
        ));

        Ok(Arc::new(Self {
            instance_name,
            #[cfg(feature = "web-client")]
            management: ManagementState::new(toml_config, adapters.config),
            instance_runtime: adapters.instance_runtime,
            state: AtomicU8::new(CoreInstanceState::Created as u8),
            latest_error: RwLock::new(None),
            operation: Mutex::new(()),
            cancel: CancellationToken::new(),
            peer_manager,
            packet_plane,
            connectivity,
            gateway,
            packet_egress: adapters.packet_egress,
            packet_receiver: Mutex::new(Some(packet_rx)),
            peer_center,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_provider,
            runtime_config,
            #[cfg(feature = "test-utils")]
            acl_reload_count: AtomicUsize::new(0),
        }))
    }

    /// 读取当前实例的生命周期状态。
    pub fn state(&self) -> CoreInstanceState {
        CoreInstanceState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// 接入宿主监听器已经接受的隧道，例如共享 Web 监听器按网络名分派的连接。
    /// 调用方在实例运行期间传入隧道；服务端握手与节点注册完成后返回，失败时返回对应的节点错误。
    pub async fn accept_peer_tunnel(
        &self,
        tunnel: Box<dyn crate::tunnel::Tunnel>,
    ) -> Result<(), crate::peers::error::Error> {
        self.peer_manager.add_tunnel_as_server(tunnel).await
    }

    fn set_state(&self, state: CoreInstanceState) {
        self.state.store(state as u8, Ordering::Release);
    }

    /// 提交完整实例配置的新版本。宿主修改在提交后才对实例生效。
    pub async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        self.update_runtime_config_under_operation(config).await
    }

    pub(crate) async fn update_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        if matches!(
            self.state(),
            CoreInstanceState::Stopping | CoreInstanceState::Stopped
        ) {
            anyhow::bail!("runtime config cannot update while instance is stopping or stopped");
        }
        self.validate_runtime_config_capabilities(&config)?;
        #[cfg(feature = "proxy-smoltcp-stack")]
        let prepared = self.prepare_port_forwards(&config).await?;
        self.commit_runtime_config_under_operation(
            config,
            #[cfg(feature = "proxy-smoltcp-stack")]
            prepared,
            || (),
        )
        .await
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(crate) async fn prepare_port_forwards(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Option<crate::gateway::PreparedPortForwards<H>>> {
        self.gateway
            .port_forward_adapter
            .prepare(&config.services.gateway.port_forwards)
            .await
    }

    pub(crate) async fn commit_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
        #[cfg(feature = "proxy-smoltcp-stack")] prepared: Option<
            crate::gateway::PreparedPortForwards<H>,
        >,
        commit_config: impl FnOnce(),
    ) -> anyhow::Result<()> {
        #[cfg(feature = "test-utils")]
        let reload_acl = self.runtime_config.snapshot().services.acl != config.services.acl;
        let (published, cleanup) = self
            .peer_manager
            .update_runtime_config_with(config, || {
                #[cfg(feature = "proxy-smoltcp-stack")]
                let cleanup = prepared.map(|prepared| prepared.commit());
                #[cfg(not(feature = "proxy-smoltcp-stack"))]
                let cleanup: Option<tokio::task::JoinHandle<()>> = None;
                commit_config();
                cleanup
            })
            .await?;
        #[cfg(feature = "test-utils")]
        if reload_acl {
            self.acl_reload_count.fetch_add(1, Ordering::Relaxed);
        }
        self.gateway.update_proxy_cidrs(&published);
        if let Some(cleanup) = cleanup {
            let _ = cleanup.await;
        }
        #[cfg(feature = "proxy-packet")]
        if self.state() == CoreInstanceState::Running && self.gateway.startup_plan.packet_proxy {
            // 运行中的实例可能在此获得首个代理网段。与初次启动一样，从已发布配置创建资源。
            self.gateway
                .start_packet_proxy(&self.runtime_config, self.runtime_handle())
                .await?;
        }
        Ok(())
    }

    pub(crate) fn validate_runtime_config_capabilities(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        build_capabilities::validate_runtime(config)?;
        #[cfg(feature = "vpn-portal")]
        self.gateway.vpn_portal.validate_runtime_config(config)?;
        Ok(())
    }

    /// 等待实例任务结束。
    pub async fn wait(&self) {
        self.peer_manager.wait().await;
    }
}

impl<H> Drop for CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn drop(&mut self) {
        self.cancel.cancel();
        self.instance_runtime.request_shutdown();
        self.packet_egress.request_stop();
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils;

#[cfg(test)]
mod tests;
