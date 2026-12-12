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
mod error;
mod gateway;
mod host;
use connectivity::{ConnectivityBootstrap, ConnectivityRuntime};
pub use error::InstanceError;
use gateway::GatewayRuntime;
pub use host::{
    ConnectivityAdapters, CoreHostAdapters, CoreInstanceHost, GatewayAdapters, InstanceRuntimeHost,
};
mod config;
#[cfg(feature = "web-client")]
mod config_patch;
#[cfg(feature = "web-client")]
pub use config_patch::ConfigPatchPersistence;
mod lifecycle;
mod management;
pub mod manager;
#[cfg(feature = "web-client")]
mod running_info;
#[cfg(feature = "web-client")]
pub use running_info::network_instance_running_info;
mod packet_io;
mod packet_plane;
mod views;
#[cfg(feature = "proxy-smoltcp-stack")]
pub use views::CoreInstanceDataPlane;
pub use views::{CoreInstanceConnectors, CoreInstanceCredentials, CoreInstanceDiagnostics};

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
        context::CorePeerContextAdapters, peer_center::instance::PeerCenterInstance,
        peer_manager::PeerManagerCore,
    },
};
pub use config::CoreInstanceHostConfig;
pub use packet_io::PacketEgressHost;
pub use packet_plane::{CorePacketPlane, TunMetrics};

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
    #[cfg(any(feature = "vpn-portal", feature = "wrapped-transport"))]
    config: &'a CoreRuntimeConfigStore,
}

/// 持有一个实例的节点与连接运行时。每个实例只启动一次，停止后应创建新实例以重新组网。
pub struct CoreInstance<H>
where
    H: CoreInstanceHost,
{
    instance_name: String,
    #[cfg(feature = "web-client")]
    toml_config: Option<TomlConfig>,
    #[cfg(feature = "web-client")]
    host_config: CoreInstanceHostConfig,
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
    ) -> Result<Arc<Self>, InstanceError> {
        Self::new_inner(config, None, adapters)
    }

    /// 从共享 TOML 模型创建实例，并将该模型作为管理操作的配置来源。
    pub fn from_toml(
        toml_config: TomlConfig,
        adapters: CoreHostAdapters<H>,
    ) -> Result<Arc<Self>, InstanceError> {
        let config = CoreInstanceConfig::from_toml_with_host(&toml_config, &adapters.config)
            .map_err(InstanceError::ConfigInvalid)?;
        Self::new_inner(config, Some(toml_config), adapters)
    }

    fn new_inner(
        config: CoreInstanceConfig,
        toml_config: Option<TomlConfig>,
        mut adapters: CoreHostAdapters<H>,
    ) -> Result<Arc<Self>, InstanceError> {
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
        let (public_ipv6_runtime, public_ipv6_provider) = PublicIpv6ProviderRuntime::assemble(
            &runtime_config,
            adapters.public_ipv6_host,
            adapters.public_ipv6_provider,
            &events,
        );
        #[cfg(not(feature = "public-ipv6-provider"))]
        let (public_ipv6_runtime, public_ipv6_provider) =
            PublicIpv6ProviderRuntime::assemble(&runtime_config, (), (), &events);
        let bootstrap = ConnectivityBootstrap::new(
            &adapters.platform,
            &mut adapters.connectivity,
            &config.connectivity,
        );
        let peer_manager = Arc::new(
            PeerManagerCore::new(
                config.peer,
                config.managed_credentials,
                runtime_config.clone(),
                CorePeerContextAdapters {
                    stun_info_source: Some(bootstrap.peer_stun()),
                    events: events.clone(),
                    credential_storage: adapters.credential_storage.take(),
                    aead_factory: adapters.aead_factory.take(),
                },
                packet_tx,
                public_ipv6_runtime,
                bootstrap.foreign_registrar(&adapters.platform.host),
            )
            .map_err(InstanceError::ConfigInvalid)?,
        );
        let services = ServiceContext {
            platform: &adapters.platform,
            events: &events,
            peers: &peer_manager,
            #[cfg(any(feature = "vpn-portal", feature = "wrapped-transport"))]
            config: &runtime_config,
        };
        let gateway = GatewayRuntime::new(
            &services,
            adapters.gateway,
            adapters.instance_runtime.as_ref(),
            &config.connectivity,
            &bootstrap.running_listeners,
            config.vpn_portal,
        )
        .map_err(InstanceError::ConfigInvalid)?;
        let connectivity = ConnectivityRuntime::new(
            bootstrap,
            &services,
            adapters.connectivity,
            config.connectivity,
        )
        .map_err(InstanceError::ConfigInvalid)?;
        let peer_center = Arc::new(PeerCenterInstance::new(peer_manager.clone()));
        let packet_plane = Arc::new(CorePacketPlane::new(
            peer_manager.clone(),
            runtime_config.clone(),
            gateway.proxy_cidr_monitor_available(),
        ));

        Ok(Arc::new(Self {
            instance_name,
            #[cfg(feature = "web-client")]
            toml_config,
            #[cfg(feature = "web-client")]
            host_config: adapters.config,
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

    #[cfg(feature = "web-client")]
    pub(crate) fn toml_config(&self) -> Option<TomlConfig> {
        self.toml_config.clone()
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn host_config(&self) -> &CoreInstanceHostConfig {
        &self.host_config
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
    ) -> Result<(), InstanceError> {
        let _operation = self.operation.lock().await;
        self.update_runtime_config_under_operation(config).await
    }

    pub(crate) async fn update_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> Result<(), InstanceError> {
        let state = self.state();
        if matches!(
            state,
            CoreInstanceState::Stopping | CoreInstanceState::Stopped
        ) {
            return Err(InstanceError::InvalidState {
                operation: "update runtime config",
                state,
            });
        }
        self.validate_runtime_config_capabilities(&config)?;
        let prepared = self
            .prepare_port_forwards(&config)
            .await
            .map_err(InstanceError::HostPrepareFailed)?;
        self.commit_runtime_config_under_operation(config, prepared, || ())
            .await
            .map_err(InstanceError::HostPrepareFailed)
    }

    pub(crate) async fn prepare_port_forwards(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<gateway::PortForwardUpdate<H>> {
        self.gateway.stack.prepare(config).await
    }

    pub(crate) async fn commit_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
        prepared: gateway::PortForwardUpdate<H>,
        commit_config: impl FnOnce(),
    ) -> anyhow::Result<()> {
        #[cfg(feature = "test-utils")]
        let reload_acl = self.runtime_config.snapshot().services.acl != config.services.acl;
        let (published, cleanup) = self
            .peer_manager
            .update_runtime_config_with(config, || {
                let cleanup = prepared.commit();
                commit_config();
                cleanup
            })
            .await?;
        #[cfg(feature = "test-utils")]
        if reload_acl {
            self.acl_reload_count.fetch_add(1, Ordering::Relaxed);
        }
        self.gateway.packet_proxy.update_proxy_cidrs(&published);
        if let Some(cleanup) = cleanup {
            let _ = cleanup.await;
        }
        if self.state() == CoreInstanceState::Running {
            // 运行中的实例可能在此获得首个代理网段。与初次启动一样，从已发布配置创建资源。
            self.gateway
                .packet_proxy
                .start(&self.runtime_config, self.instance_runtime.as_ref())
                .await?;
        }
        Ok(())
    }

    pub(crate) fn validate_runtime_config_capabilities(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> Result<(), InstanceError> {
        build_capabilities::validate_runtime(config)?;
        self.gateway
            .vpn_portal
            .validate_runtime_config(config)
            .map_err(InstanceError::ConfigInvalid)?;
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
