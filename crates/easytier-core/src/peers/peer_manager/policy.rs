//! 运行时配置、网络策略和短期凭证的更新。
use super::PeerManagerCore;
#[cfg(any(feature = "vpn-portal", test))]
use crate::config::{peers::PeerGroupIdentity, runtime::CoreRuntimeConfigStore};
use crate::events::CoreEventSink;
use crate::{
    config::{P2pPolicyFlags, PeerId, peers::AclRuleConfig, runtime::CoreInstanceRuntimeConfig},
    peers::credential_manager::CredentialManager,
};
#[cfg(any(feature = "vpn-portal", test))]
use std::collections::BTreeSet;
use std::{net::IpAddr, sync::Arc};

#[cfg(any(feature = "vpn-portal", test))]
fn matching_group_memberships(
    declarations: &[PeerGroupIdentity],
    configured_groups: &[String],
) -> Vec<PeerGroupIdentity> {
    let configured = configured_groups.iter().collect::<BTreeSet<_>>();
    declarations
        .iter()
        .filter(|declaration| configured.contains(&declaration.group_name))
        .cloned()
        .collect()
}

#[cfg(any(feature = "vpn-portal", test))]
fn first_missing_group<'a>(
    memberships: &[PeerGroupIdentity],
    configured_groups: &'a [String],
) -> Option<&'a str> {
    let resolved = memberships
        .iter()
        .map(|membership| membership.group_name.as_str())
        .collect::<BTreeSet<_>>();
    configured_groups
        .iter()
        .map(String::as_str)
        .find(|group| !resolved.contains(group))
}

fn retain_runtime_owned_peer_state(
    current: &CoreInstanceRuntimeConfig,
    next: &mut CoreInstanceRuntimeConfig,
    peer_id: PeerId,
) {
    let next_peer = Arc::make_mut(&mut next.peer);
    next_peer.runtime.core.node.peer_id = Some(peer_id);
    next_peer.runtime.core.node.instance_id = current.peer.runtime.core.node.instance_id;
    next_peer.runtime.stun_info = current.peer.runtime.stun_info.clone();
    if current.services.dhcp_ipv4 && next.services.dhcp_ipv4 {
        next_peer.runtime.core.routes.ipv4 = current.peer.runtime.core.routes.ipv4;
    }
    if current.services.dhcp_ipv6 && next.services.dhcp_ipv6 {
        next_peer.runtime.core.routes.ipv6 = current.peer.runtime.core.routes.ipv6;
    }
}

impl PeerManagerCore {
    pub(crate) fn credential_manager(&self) -> Arc<CredentialManager> {
        self.context.trust.credential_manager()
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> anyhow::Result<uuid::Uuid> {
        let credential_id = self
            .credential_manager()
            .register_ephemeral_credential(public_key, groups)
            .map_err(anyhow::Error::msg)?;
        self.notify_credential_changed();
        Ok(credential_id)
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) async fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let changed = self
            .credential_manager()
            .update_ephemeral_credential_groups(credential_id, groups)?;
        if changed {
            self.notify_credential_changed();
            self.route.refresh_acl_groups().await;
        }
        Some(changed)
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        let revoked = self
            .credential_manager()
            .revoke_ephemeral_credential(credential_id);
        if revoked {
            self.notify_credential_changed();
        }
        revoked
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) async fn revoke_ephemeral_credential_and_refresh(
        &self,
        credential_id: uuid::Uuid,
    ) -> bool {
        let revoked = self.revoke_ephemeral_credential(credential_id);
        if revoked {
            self.route.refresh_acl_groups().await;
        }
        revoked
    }

    /// 判断当前身份是否有权管理凭证。
    pub fn can_manage_credentials(&self) -> bool {
        self.context
            .settings
            .network_identity()
            .network_secret
            .is_some()
    }

    pub(crate) fn set_avoid_relay_data_preference(&self, avoid_relay_data: bool) {
        self.context
            .settings
            .set_avoid_relay_data_preference(avoid_relay_data);
    }

    /// 通知相关任务凭证已变更。
    pub fn notify_credential_changed(&self) {
        self.context
            .events
            .emit(crate::events::CoreEvent::CredentialChanged);
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Arc<CoreInstanceRuntimeConfig>> {
        self.update_runtime_config_with(config, || ())
            .await
            .map(|(published, ())| published)
    }

    pub(crate) async fn update_runtime_config_with<T>(
        &self,
        config: CoreInstanceRuntimeConfig,
        before_publish: impl FnOnce() -> T,
    ) -> anyhow::Result<(Arc<CoreInstanceRuntimeConfig>, T)> {
        let _update = self.runtime_config_update.lock().await;
        let current = self.runtime_config.snapshot();
        let refresh_acl_groups = current.peer.peer_group_memberships
            != config.peer.peer_group_memberships
            || current.peer.acl_group_declarations != config.peer.acl_group_declarations;
        let reload_acl = current.services.acl != config.services.acl;
        let next_acl = reload_acl.then(|| config.services.acl.clone());
        let next_built_acl = next_acl.as_ref().map(AclRuleConfig::build).transpose()?;

        // 所有可能失败的校验通过后再提交宿主资源。从提交到发布配置之间不得引入取消点。
        let committed = before_publish();
        self.set_avoid_relay_data_preference(config.peer.avoid_relay_data_preference);
        let published = self
            .runtime_config
            .replace_with_current(config, |current, next| {
                retain_runtime_owned_peer_state(current, next, self.my_peer_id);
            });
        if let Some(acl) = next_built_acl.as_ref() {
            self.reload_acl(acl.as_ref());
        }
        if refresh_acl_groups {
            self.route.refresh_acl_groups().await;
        }
        Ok((published, committed))
    }

    /// 持续从网络策略源同步 ACL 规则和组分配。管理器持有该订阅，并随其他运行任务一同停止。
    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) async fn follow_network_policy(
        self: &Arc<Self>,
        source: CoreRuntimeConfigStore,
        configured_groups: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut peer_changes = source.subscribe_peer_runtime_changes();
        let mut service_changes = source.subscribe_service_runtime_changes();
        let configured_groups: Arc<[String]> = configured_groups.into();
        self.apply_network_policy(&source, &configured_groups)
            .await?;

        let peer_manager = Arc::downgrade(self);
        self.tasks.lock().spawn(async move {
            loop {
                let changed = tokio::select! {
                    changed = peer_changes.changed() => changed,
                    changed = service_changes.changed() => changed,
                };
                if changed.is_err() {
                    return;
                }
                let _ = peer_changes.borrow_and_update();
                let _ = service_changes.borrow_and_update();
                let Some(peer_manager) = peer_manager.upgrade() else {
                    return;
                };
                if let Err(error) = peer_manager
                    .apply_network_policy(&source, &configured_groups)
                    .await
                {
                    tracing::warn!(
                        ?error,
                        peer_id = peer_manager.my_peer_id,
                        "failed to apply peer manager network policy"
                    );
                }
            }
        });
        Ok(())
    }

    #[cfg(any(feature = "vpn-portal", test))]
    async fn apply_network_policy(
        &self,
        source: &CoreRuntimeConfigStore,
        configured_groups: &[String],
    ) -> anyhow::Result<()> {
        let source = source.snapshot();
        let credential_peer = self.context.settings.feature_flags().is_credential_peer;
        let acl = if credential_peer {
            source.services.acl.for_credential_peer()
        } else {
            source.services.acl.clone()
        };
        let (declarations, memberships, missing_group) = if credential_peer {
            (Vec::new(), Vec::new(), None)
        } else {
            let declarations = source.peer.acl_group_declarations.clone();
            let memberships = matching_group_memberships(&declarations, configured_groups);
            let missing_group = first_missing_group(&memberships, configured_groups);
            (declarations, memberships, missing_group)
        };
        let current = self.runtime_config.snapshot();
        if current.services.acl == acl
            && current.peer.acl_group_declarations == declarations
            && current.peer.peer_group_memberships == memberships
        {
            return Ok(());
        }

        let mut next = current.as_ref().clone();
        next.services.acl = acl;
        let peer = Arc::make_mut(&mut next.peer);
        peer.acl_group_declarations = declarations;
        peer.peer_group_memberships = memberships;
        self.update_runtime_config(next).await?;
        if let Some(group) = missing_group {
            tracing::warn!(
                peer_id = self.my_peer_id,
                group,
                "configured peer ACL group is no longer declared"
            );
        }
        Ok(())
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(crate) fn runtime_config_store(&self) -> CoreRuntimeConfigStore {
        self.runtime_config.clone()
    }

    /// 读取当前点对点连接策略。
    pub fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        let flags = self.context.settings.flags();
        P2pPolicyFlags {
            disable_udp_hole_punching: flags.disable_udp_hole_punching,
            disable_sym_hole_punching: flags.disable_sym_hole_punching,
            disable_upnp: flags.disable_upnp,
            lazy_p2p: flags.lazy_p2p,
            disable_p2p: flags.disable_p2p,
            need_p2p: flags.need_p2p,
        }
    }

    /// 判断是否禁用了 TCP 打洞。
    #[cfg(feature = "tcp-hole-punch")]
    pub fn tcp_hole_punching_disabled(&self) -> bool {
        self.context.settings.flags().disable_tcp_hole_punching
    }

    pub(crate) fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.context.settings.is_ip_local_virtual_ip(ip)
    }

    pub(super) fn reload_acl(&self, acl: Option<&crate::proto::acl::Acl>) {
        self.acl_filter.reload_rules(acl);
    }
}
