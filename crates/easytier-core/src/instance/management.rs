#[cfg(feature = "web-client")]
use std::net::IpAddr;
use std::{any::Any, sync::Arc};

#[cfg(feature = "proxy-smoltcp-stack")]
use super::CoreInstanceDataPlane;
use super::{
    CoreInstance, CoreInstanceConnectors, CoreInstanceCredentials, CoreInstanceDiagnostics,
    CoreInstanceHost, CorePacketPlane,
};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 返回实例 UUID。
    pub fn instance_id(&self) -> uuid::Uuid {
        self.peer_manager.instance_id()
    }

    /// 返回实例名称。
    pub fn instance_name(&self) -> &str {
        &self.instance_name
    }

    /// 返回本地节点标识。
    pub fn peer_id(&self) -> crate::config::PeerId {
        self.peer_manager.my_peer_id()
    }

    /// 取得实例的数据包处理接口。
    pub fn packet_plane(&self) -> Arc<CorePacketPlane> {
        self.packet_plane.clone()
    }

    /// 为平台集成取得宿主运行时适配器的具体类型。
    pub fn runtime_host<T: super::InstanceRuntimeHost>(&self) -> Option<&T> {
        let runtime_host: &dyn Any = self.instance_runtime.as_ref();
        runtime_host.downcast_ref()
    }

    /// 读取最近一次运行错误。
    pub fn latest_error(&self) -> Option<String> {
        self.latest_error.read().clone()
    }

    /// 判断实例是否就绪。
    pub fn is_ready(&self) -> bool {
        self.state() == super::CoreInstanceState::Running
    }

    /// 获取连接器与监听端点操作子视图。
    pub fn connectors(&self) -> CoreInstanceConnectors<'_, H> {
        CoreInstanceConnectors::new(self)
    }

    /// 获取受管凭证操作子视图。
    pub fn credentials(&self) -> CoreInstanceCredentials<'_, H> {
        CoreInstanceCredentials::new(self)
    }

    /// 获取只读诊断、快照与指标子视图。
    pub fn diagnostics(&self) -> CoreInstanceDiagnostics<'_, H> {
        CoreInstanceDiagnostics::new(self)
    }

    /// 获取用户态数据面操作子视图。
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub fn data_plane(&self) -> CoreInstanceDataPlane<'_, H> {
        CoreInstanceDataPlane::new(self)
    }

    /// 将宿主提供的 TUN 描述符连接到实例。
    pub(crate) fn attach_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.instance_runtime.attach_tun_fd(fd)
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn credential_manager(
        &self,
    ) -> Arc<crate::peers::credential_manager::CredentialManager> {
        self.peer_manager.credential_manager()
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn notify_credential_changed(&self) {
        self.peer_manager.notify_credential_changed();
    }

    /// 更新出口节点地址集合。
    #[cfg(feature = "web-client")]
    pub(crate) async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        self.peer_manager.update_exit_nodes(exit_nodes).await;
    }
}
