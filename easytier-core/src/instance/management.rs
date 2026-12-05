use std::{any::Any, net::IpAddr, sync::Arc};

use url::Url;

use crate::{
    config::{PeerConnId, peers::AclWhitelistSnapshot},
    connectivity::manual::ManualConnectorSnapshot,
    foundation::stats::MetricSnapshot,
    peers::{
        PeerSnapshot,
        credential_manager::{
            CredentialCreateOptions, CredentialInfo, CredentialUpsertOptions, GeneratedCredential,
        },
    },
};

use super::{CoreInstance, CoreInstanceHost, CorePacketPlane};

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

    /// 添加需要持续拨号的端点。
    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        self.connectivity
            .manual
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("inbound-only connectivity has no outbound connectors"))?
            .add_connector(url)
    }

    /// 移除指定的手动端点。
    pub fn remove_connector(&self, url: &Url) -> bool {
        self.connectivity
            .manual
            .as_ref()
            .is_some_and(|manual| manual.remove_connector(url))
    }

    /// 清除手动连接端点。
    pub fn clear_connectors(&self) {
        if let Some(manual) = &self.connectivity.manual {
            manual.clear_connectors();
        }
    }

    /// 读取手动连接器的状态。
    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        self.connectivity
            .manual
            .as_ref()
            .map(|manual| manual.list_connectors())
            .unwrap_or_default()
    }

    /// 列出实际运行的监听端点。
    pub fn running_listeners(&self) -> Vec<Url> {
        self.connectivity.running_listeners.running_listeners()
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

    /// 将宿主提供的 TUN 描述符连接到实例。
    pub fn attach_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.instance_runtime.attach_tun_fd(fd)
    }

    /// 读取最近一次运行错误。
    pub fn latest_error(&self) -> Option<String> {
        self.latest_error.read().clone()
    }

    /// 判断实例是否就绪。
    pub fn is_ready(&self) -> bool {
        self.state() == super::CoreInstanceState::Running
    }

    /// 获取实例管理事件。
    pub fn management_events(&self) -> Vec<String> {
        self.instance_runtime.management_events()
    }

    /// 读取节点中心的全局连接图。
    pub fn global_peer_map_snapshot(&self) -> crate::proto::peer_rpc::GetGlobalPeerMapResponse {
        self.peer_center.global_peer_map_snapshot()
    }

    /// 读取已知节点及连接的快照。
    pub async fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        self.peer_manager.list_peer_snapshots().await
    }

    /// 读取本地节点状态。
    pub async fn node_snapshot(&self) -> crate::peers::NodeSnapshot {
        let mut snapshot = self
            .peer_manager
            .node_snapshot(self.running_listeners())
            .await;
        if let Some(direct) = &self.connectivity.direct {
            snapshot.ip_list = direct
                .local_address_observations_with_stun(&snapshot.stun_info)
                .await;
        }
        snapshot
    }

    /// 列出当前路由快照。
    pub async fn route_snapshots(&self) -> Vec<crate::proto::core_peer::peer::Route> {
        self.peer_manager.list_route_snapshots().await
    }

    /// 导出路由诊断信息。
    pub async fn dump_route(&self) -> String {
        self.peer_manager.dump_route().await
    }

    /// 读取本节点的公网 IPv6 状态。
    pub async fn local_public_ipv6_info(
        &self,
    ) -> crate::proto::core_peer::peer::ListPublicIpv6InfoResponse {
        self.peer_manager.local_public_ipv6_info().await
    }

    /// 查询外部网络路由详情。
    pub async fn foreign_network_route_infos(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkInfos {
        self.peer_manager.foreign_network_route_infos().await
    }

    /// 列出外部网络状态。
    pub async fn foreign_network_snapshots(
        &self,
        include_trusted_keys: bool,
    ) -> std::collections::HashMap<String, crate::peers::ForeignNetworkEntryInfo> {
        self.peer_manager
            .list_foreign_network_infos(include_trusted_keys)
            .await
    }

    /// 汇总外部网络可达情况。
    pub async fn foreign_network_route_summary(
        &self,
    ) -> crate::proto::peer_rpc::RouteForeignNetworkSummary {
        self.peer_manager.foreign_network_route_summary().await
    }

    /// 读取访问控制统计。
    pub fn acl_stats(&self) -> crate::proto::acl::AclStats {
        self.peer_manager.acl_stats()
    }

    /// 读取当前 ACL 端口白名单。
    pub fn acl_whitelist_snapshot(&self) -> AclWhitelistSnapshot {
        let config = self.runtime_config.snapshot();
        AclWhitelistSnapshot::from(&config.services.acl)
    }

    /// 签发新的受管凭证。
    pub fn generate_credential(
        &self,
        options: CredentialCreateOptions,
    ) -> anyhow::Result<GeneratedCredential> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can generate credentials");
        }
        if options.ttl.is_zero() {
            anyhow::bail!("ttl_seconds must be positive");
        }
        let generated = self
            .peer_manager
            .credential_manager()
            .generate_credential_with_options(options)
            .map_err(anyhow::Error::msg)?;
        self.peer_manager.notify_credential_changed();
        Ok(generated)
    }

    /// 撤销指定凭证。
    pub fn revoke_credential(&self, credential_id: &str) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can revoke credentials");
        }
        let revoked = self
            .peer_manager
            .credential_manager()
            .revoke_credential(credential_id)
            .map_err(anyhow::Error::msg)?;
        if revoked {
            self.peer_manager.notify_credential_changed();
        }
        Ok(revoked)
    }

    /// 新增或更新受管凭证。
    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> anyhow::Result<bool> {
        if !self.peer_manager.can_manage_credentials() {
            anyhow::bail!("only admin nodes (with network_secret) can import credentials");
        }
        let changed = self
            .peer_manager
            .credential_manager()
            .upsert_credential(options)
            .map_err(anyhow::Error::msg)?;
        if changed {
            self.peer_manager.notify_credential_changed();
        }
        Ok(changed)
    }

    /// 读取受管凭证快照。
    pub fn credential_snapshots(&self) -> Vec<CredentialInfo> {
        self.peer_manager.credential_manager().list_credentials()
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

    /// 收集当前指标采样。
    pub fn metric_snapshots(&self) -> Vec<MetricSnapshot> {
        self.peer_manager.stats_manager().get_all_metrics()
    }

    /// 导出 Prometheus 格式的指标。
    pub fn prometheus_metrics(&self) -> String {
        self.peer_manager.stats_manager().export_prometheus()
    }

    /// 关闭指定的节点连接。
    pub async fn close_peer_conn(
        &self,
        peer_id: crate::config::PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), crate::peers::error::Error> {
        self.peer_manager.close_peer_conn(peer_id, conn_id).await
    }

    /// 更新出口节点地址集合。
    pub async fn update_exit_nodes(&self, exit_nodes: Vec<IpAddr>) {
        self.peer_manager.update_exit_nodes(exit_nodes).await;
    }

    /// 刷新节点运行时使用的 ACL 组身份。
    pub async fn refresh_acl_groups(&self) {
        self.peer_manager.get_route().refresh_acl_groups().await;
    }
}
