use std::{fmt::Debug, sync::Arc};

use anyhow::Context as _;
use easytier_proto::api::config::{
    self, AclPatch, ConfigPatchAction, ExitNodePatch, InstanceConfigPatch, Patchable,
    PortForwardPatch, ProxyNetworkPatch, RoutePatch, UrlPatch, VpnPortalClientPatch,
};
use easytier_proto::common::FlagsPatch;
use optionize::Optionized as _;

use crate::{
    config::{
        peers::AclRuleConfig,
        runtime::CoreInstanceRuntimeConfig,
        toml::{ConfigLoader as _, TomlConfig},
    },
    instance::{CoreInstance, CoreInstanceConfig, CoreInstanceHost, CoreInstanceState},
    peers::credential_manager::CredentialManager,
};

/// 保存增量配置变更的接口。
#[async_trait::async_trait]
pub trait ConfigPatchPersistence: Send + Sync {
    /// 持久化本次变更后的配置。
    async fn persist(&self, instance_id: uuid::Uuid, config: &TomlConfig) -> anyhow::Result<()>;
}

/// 校验配置补丁并应用到实例。
pub async fn apply_config_patch<H>(
    instance: &Arc<CoreInstance<H>>,
    patch: InstanceConfigPatch,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<()>
where
    H: CoreInstanceHost,
{
    let _operation = instance.operation.lock().await;
    if instance.state() != CoreInstanceState::Running {
        anyhow::bail!("instance is not ready; config patch rejected");
    }

    let config = instance
        .toml_config()
        .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
    let candidate = config.detached_snapshot();
    let parsed_prefix =
        parse_ipv6_public_addr_prefix_patch(patch.ipv6_public_addr_prefix.as_deref())?;
    // 先取出凭证集合，避免后续构造宿主副本时复制密钥材料。
    let mut patch = patch;
    let managed_credentials = patch.managed_credentials.take();
    let patch_for_host = patch_without_managed_credentials(&patch);

    // 依序应用子补丁；后续失败时，之前成功提交的修改仍然有效。
    let patch_result: anyhow::Result<(bool, bool)> = async {
        if !patch.port_forwards.is_empty() {
            patch_port_forwards(&candidate, patch.port_forwards)?;
            // 端口转发需要先预留宿主资源，再持久化并一并发布资源和读回配置。绑定或持久化失败后原规则仍须可用。
            let normalized = validate_candidate(instance, &candidate)?;
            let runtime = runtime_config_from_normalized(&normalized);
            #[cfg(feature = "proxy-smoltcp-stack")]
            let prepared = instance.prepare_port_forwards(&runtime).await?;
            persist_candidate_if_changed(instance, &config, &candidate, persistence).await?;
            instance
                .commit_runtime_config_under_operation(
                    runtime,
                    #[cfg(feature = "proxy-smoltcp-stack")]
                    prepared,
                    || config.replace_from_snapshot(&candidate),
                )
                .await?;
        }

        let result = patch_acl(&candidate, patch.acl);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        let result = patch_proxy_networks(&candidate, patch.proxy_networks);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        let result = patch_routes(&candidate, patch.routes, patch.enable_manual_routes);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        let result = patch_exit_nodes_config(&candidate, patch.exit_nodes);
        let normalized =
            validate_persist_and_commit_candidate(instance, &config, &candidate, persistence)
                .await?;
        result?;
        instance
            .update_exit_nodes(normalized.peer.exit_nodes.clone())
            .await;

        let result = patch_mapped_listeners(&candidate, patch.mapped_listeners);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        patch_connectors(instance, patch.connectors)?;

        let mut provider_config_changed = false;
        if let Some(hostname) = patch.hostname {
            candidate.set_hostname(Some(hostname));
        }
        if let Some(dns) = &patch.dns {
            patch_dns(&candidate, dns)?;
        }
        if let Some(ipv4) = patch.ipv4
            && !candidate.get_dhcp()
        {
            candidate.set_ipv4(Some(ipv4.into()));
        }
        if let Some(ipv6) = patch.ipv6
            && !candidate.get_dhcpv6()
        {
            candidate.set_ipv6(Some(ipv6.into()));
        }
        candidate.patch_flags(FlagsPatch {
            disable_relay_data: patch.disable_relay_data,
            prefer_peer_relay: patch.prefer_peer_relay,
            ..Default::default()
        });
        if let Some(enabled) = patch.ipv6_public_addr_provider {
            candidate.set_ipv6_public_addr_provider(enabled);
            provider_config_changed = true;
        }
        if let Some(enabled) = patch.ipv6_public_addr_auto {
            candidate.set_ipv6_public_addr_auto(enabled);
        }
        if let Some(prefix) = parsed_prefix {
            candidate.set_ipv6_public_addr_prefix(prefix);
            provider_config_changed = true;
        }
        let mut managed_credentials_changed = false;

        // 最后验证客户端，使其能看到同一补丁已设置的路由和节点 IPv4 地址。
        if !patch.vpn_portal_clients.is_empty() {
            #[cfg(feature = "vpn-portal")]
            let previous = config.detached_snapshot();
            apply_vpn_portal_client_patches(&candidate, patch.vpn_portal_clients)?;
            // 先完整校验并持久化，再应用到运行中的入口。写入失败时维持现状；宿主拒绝更新时先恢复旧的持久化快照，防止重启加载被拒绝的客户端集。
            let normalized = validate_candidate(instance, &candidate)?;
            persist_candidate_if_changed(instance, &config, &candidate, persistence).await?;
            #[cfg(feature = "vpn-portal")]
            {
                let portal = normalized
                    .vpn_portal
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("VPN portal is not configured"))?;
                if let Err(error) = instance
                    .update_vpn_portal_clients(
                        portal.clients,
                        &runtime_config_from_normalized(&normalized),
                    )
                    .await
                {
                    if let Some(persistence) = persistence
                        && let Err(rollback_error) =
                            persistence.persist(instance.instance_id(), &previous).await
                    {
                        return Err(error.context(format!(
                            "failed to restore durable configuration after VPN portal update: \
                             {rollback_error:#}"
                        )));
                    }
                    return Err(error);
                }
            }
            #[cfg(not(feature = "vpn-portal"))]
            {
                let _ = normalized;
            }
            config.replace_from_snapshot(&candidate);
        }

        if let Some(managed) = &managed_credentials {
            // 先校验并预留凭证集，再持久化，最后安装。预留期间禁止其他基线或临时凭证修改，等待写入时无需持有同步锁。安装前释放替换对象即可解除预留。
            // 调用方取消 RPC 后，持久化仍可能完成。此时运行中实例沿用旧凭证，文件可能已更新；重试、控制器重新协调或重启后才能收敛。在此之前已移除的凭证仍可能被信任。
            // 此操作与进程级实例覆盖可并发。网页协调器只串行处理自身操作，多个独立管理 RPC 以最后一次写入为准，内存与文件可能属于不同版本。重启会加载文件，恢复控制器期望的版本则需要重新协调。
            let credential_manager = instance.credential_manager();
            let entries = managed
                .entries
                .iter()
                .map(|credential| credential.clone().upgrade())
                .collect::<Result<Vec<_>, _>>()?;
            let replacement = credential_manager
                .validate_managed_credentials(&entries)
                .map_err(anyhow::Error::msg)?;
            candidate.set_managed_credentials(entries);
            validate_candidate(instance, &candidate)?;
            // 配有持久化存储时，先写盘再安装凭证，使成功替换的授权可经重启保留。
            if let Some(persistence) = persistence {
                persistence
                    .persist(instance.instance_id(), &candidate)
                    .await?;
            }
            config.replace_from_snapshot(&candidate);
            managed_credentials_changed =
                CredentialManager::install_managed_credentials(replacement);
        } else {
            validate_persist_and_commit_candidate(instance, &config, &candidate, persistence)
                .await?;
        }
        let normalized = validate_candidate(instance, &candidate)?;
        let runtime = runtime_config_from_normalized(&normalized);
        if patch_for_host != InstanceConfigPatch::default() {
            instance
                .instance_runtime
                .synchronize_config(&patch_for_host, &runtime);
        }
        Ok((provider_config_changed, managed_credentials_changed))
    }
    .await;

    instance
        .update_runtime_config_under_operation(runtime_config_from_toml(instance, &config)?)
        .await?;
    let (provider_config_changed, managed_credentials_changed) = patch_result?;
    if patch_for_host != InstanceConfigPatch::default() {
        instance
            .instance_runtime
            .publish_config_patch(patch_for_host);
    }
    if managed_credentials_changed {
        instance.notify_credential_changed();
    }
    #[cfg(feature = "public-ipv6-provider")]
    if provider_config_changed && instance.state() == CoreInstanceState::Running {
        instance.reconcile_public_ipv6_provider().await;
    }
    #[cfg(not(feature = "public-ipv6-provider"))]
    let _ = provider_config_changed;
    Ok(())
}

fn patch_dns(
    candidate: &TomlConfig,
    patch: &easytier_proto::core_config::DnsConfigRaw,
) -> anyhow::Result<()> {
    if patch.zone.is_none() && patch.domain.is_none() {
        return Ok(());
    }

    let mut dns = candidate.get_dns().unwrap_or_default();
    if let Some(zones) = &patch.zone {
        dns.zone = Some(zones.clone());
    }
    if let Some(domain) = &patch.domain {
        dns.domain = Some(domain.clone());
    }
    crate::config::dns::compile_dns(&dns)?;
    candidate.set_dns(Some(dns));
    Ok(())
}

fn patch_without_managed_credentials(patch: &InstanceConfigPatch) -> InstanceConfigPatch {
    let mut patch = patch.clone();
    patch.managed_credentials = None;
    patch
}

fn validate_candidate<H>(
    instance: &CoreInstance<H>,
    candidate: &TomlConfig,
) -> anyhow::Result<CoreInstanceConfig>
where
    H: CoreInstanceHost,
{
    let normalized = CoreInstanceConfig::from_toml_with_host(candidate, instance.host_config())?;
    let runtime = runtime_config_from_normalized(&normalized);
    runtime.services.public_ipv6_provider.validate()?;
    instance.validate_runtime_config_capabilities(&runtime)?;
    Ok(normalized)
}

async fn validate_persist_and_commit_candidate<H>(
    instance: &CoreInstance<H>,
    shared: &TomlConfig,
    candidate: &TomlConfig,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<CoreInstanceConfig>
where
    H: CoreInstanceHost,
{
    let normalized = validate_candidate(instance, candidate)?;
    if persist_candidate_if_changed(instance, shared, candidate, persistence).await? {
        shared.replace_from_snapshot(candidate);
    }
    Ok(normalized)
}

async fn persist_candidate_if_changed<H>(
    instance: &CoreInstance<H>,
    shared: &TomlConfig,
    candidate: &TomlConfig,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<bool>
where
    H: CoreInstanceHost,
{
    if shared.dump() == candidate.dump() {
        return Ok(false);
    }
    if let Some(persistence) = persistence {
        persistence
            .persist(instance.instance_id(), candidate)
            .await?;
    }
    Ok(true)
}

fn runtime_config_from_toml<H>(
    instance: &CoreInstance<H>,
    config: &TomlConfig,
) -> anyhow::Result<CoreInstanceRuntimeConfig>
where
    H: CoreInstanceHost,
{
    let normalized = CoreInstanceConfig::from_toml_with_host(config, instance.host_config())?;
    Ok(runtime_config_from_normalized(&normalized))
}

pub(super) fn runtime_config_from_normalized(
    config: &CoreInstanceConfig,
) -> CoreInstanceRuntimeConfig {
    CoreInstanceRuntimeConfig {
        services: config.connectivity.runtime.clone(),
        peer: Arc::new(config.peer.snapshot.clone()),
    }
}

fn parse_ipv6_public_addr_prefix_patch(
    prefix: Option<&str>,
) -> anyhow::Result<Option<Option<cidr::Ipv6Cidr>>> {
    let Some(prefix) = prefix else {
        return Ok(None);
    };
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return Ok(Some(None));
    }
    Ok(Some(Some(prefix.parse().with_context(|| {
        format!("failed to parse ipv6 public address prefix: {prefix}")
    })?)))
}

fn trace_patchables<T: Debug>(patches: &[Patchable<T>]) {
    for patch in patches {
        match patch.action {
            Some(ConfigPatchAction::Add) | Some(ConfigPatchAction::Remove) => {
                if let Some(value) = &patch.value {
                    tracing::info!(?patch.action, ?value, "applying configuration patch");
                } else {
                    tracing::warn!(?patch.action, "ignored configuration patch without value");
                }
            }
            Some(ConfigPatchAction::Clear) => {
                tracing::info!("clearing configuration collection");
            }
            None => tracing::warn!("ignored invalid configuration patch action"),
        }
    }
}

#[cfg(test)]
mod managed_credential_tests {
    use easytier_proto::api::manage::ManagedCredentialSet;

    use super::*;

    #[test]
    fn event_patch_drops_managed_credential_secrets() {
        let patch = InstanceConfigPatch {
            managed_credentials: Some(ManagedCredentialSet::default()),
            ..Default::default()
        };

        assert!(
            patch_without_managed_credentials(&patch)
                .managed_credentials
                .is_none()
        );
    }
}

fn patch_port_forwards(config: &TomlConfig, patches: Vec<PortForwardPatch>) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut current = config.get_port_forwards();
    let patches = patches
        .into_iter()
        .map(|patch| Patchable {
            action: ConfigPatchAction::try_from(patch.action).ok(),
            value: patch.cfg.map(Into::into),
        })
        .collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_port_forwards(current);
    Ok(())
}

fn patch_acl(config: &TomlConfig, patch: Option<AclPatch>) -> anyhow::Result<()> {
    let Some(patch) = patch else {
        return Ok(());
    };
    let mut acl = AclRuleConfig {
        acl: config.get_acl(),
        tcp_whitelist: config.get_tcp_whitelist(),
        udp_whitelist: config.get_udp_whitelist(),
        whitelist_priority: None,
    };
    if let Some(next) = patch.acl {
        acl.acl = Some(next);
    }
    if !patch.tcp_whitelist.is_empty() {
        let patches = patch
            .tcp_whitelist
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        trace_patchables(&patches);
        config::patch_vec(&mut acl.tcp_whitelist, patches);
    }
    if !patch.udp_whitelist.is_empty() {
        let patches = patch
            .udp_whitelist
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        trace_patchables(&patches);
        config::patch_vec(&mut acl.udp_whitelist, patches);
    }
    acl.build()?;
    config.set_acl(acl.acl);
    config.set_tcp_whitelist(acl.tcp_whitelist);
    config.set_udp_whitelist(acl.udp_whitelist);
    Ok(())
}

fn patch_proxy_networks(
    config: &TomlConfig,
    patches: Vec<ProxyNetworkPatch>,
) -> anyhow::Result<()> {
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(cidr) = patch.cidr.map(Into::into) else {
                    tracing::warn!("ignored proxy-network add without CIDR");
                    continue;
                };
                config.add_proxy_cidr(cidr, patch.mapped_cidr.map(Into::into))?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(cidr) = patch.cidr.map(Into::into) else {
                    tracing::warn!("ignored proxy-network remove without CIDR");
                    continue;
                };
                config.remove_proxy_cidr(cidr);
            }
            Ok(ConfigPatchAction::Clear) => config.clear_proxy_cidrs(),
            Err(_) => tracing::warn!(
                action = patch.action,
                "ignored invalid proxy-network action"
            ),
        }
    }
    Ok(())
}

fn patch_routes(
    config: &TomlConfig,
    patches: Vec<RoutePatch>,
    enable_manual_routes: Option<bool>,
) -> anyhow::Result<()> {
    if patches.is_empty() && enable_manual_routes.is_none() {
        return Ok(());
    }
    let mut current = config.get_routes().unwrap_or_default();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    // 模式与路由列表共同构成一次更新；显式模式支持空的手动路由，省略模式时沿用旧语义。
    config.set_routes(
        enable_manual_routes
            .unwrap_or(!current.is_empty())
            .then_some(current),
    );
    Ok(())
}

fn patch_exit_nodes_config(
    config: &TomlConfig,
    patches: Vec<ExitNodePatch>,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    if patches.is_empty() {
        return Ok(config.get_exit_nodes());
    }
    let mut current = config.get_exit_nodes();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_exit_nodes(current.clone());
    Ok(current)
}

fn patch_mapped_listeners(config: &TomlConfig, patches: Vec<UrlPatch>) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut current = config.get_mapped_listeners();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_mapped_listeners((!current.is_empty()).then_some(current));
    Ok(())
}

/// 在候选 TOML 模型上应用入口客户端补丁。调用方在提交后更新运行中的入口，使深层校验基于最终配置。
pub(super) fn apply_vpn_portal_client_patches(
    config: &TomlConfig,
    patches: Vec<VpnPortalClientPatch>,
) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut portal = config
        .get_vpn_portal_config()
        .ok_or_else(|| anyhow::anyhow!("VPN portal is not configured; cannot patch its clients"))?;
    anyhow::ensure!(
        portal.enabled != Some(false),
        "VPN portal is disabled; cannot patch its clients"
    );
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(client) = patch.client else {
                    tracing::warn!("ignored VPN portal client add without client");
                    continue;
                };
                let virtual_ip =
                    client
                        .virtual_ip
                        .parse::<cidr::Ipv4Inet>()
                        .with_context(|| {
                            format!(
                                "invalid VPN portal client virtual CIDR: {}",
                                client.virtual_ip
                            )
                        })?;
                portal
                    .clients
                    .push(crate::config::toml::VpnPortalClientConfig {
                        name: client.name,
                        virtual_ip,
                        groups: client.groups,
                    });
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(client) = patch.client else {
                    tracing::warn!("ignored VPN portal client remove without client");
                    continue;
                };
                let before = portal.clients.len();
                portal
                    .clients
                    .retain(|existing| existing.name != client.name);
                if portal.clients.len() == before {
                    anyhow::bail!("VPN portal client not found: {}", client.name);
                }
            }
            Ok(ConfigPatchAction::Clear) => portal.clients.clear(),
            Err(_) => tracing::warn!(
                action = patch.action,
                "ignored invalid VPN portal client action"
            ),
        }
    }
    config.set_vpn_portal_config(portal);
    Ok(())
}

fn patch_connectors<H>(instance: &CoreInstance<H>, patches: Vec<UrlPatch>) -> anyhow::Result<()>
where
    H: CoreInstanceHost,
{
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(url) = patch.url.map(Into::<url::Url>::into) else {
                    tracing::warn!("ignored connector add without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                instance.add_connector(url)?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(url) = patch.url.map(Into::<url::Url>::into) else {
                    tracing::warn!("ignored connector remove without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                if !instance.remove_connector(&url) {
                    anyhow::bail!("connector not found: {url}");
                }
            }
            Ok(ConfigPatchAction::Clear) => instance.clear_connectors(),
            Err(_) => tracing::warn!(action = patch.action, "ignored invalid connector action"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::toml::{VpnPortalClientConfig, VpnPortalConfig};
    use easytier_proto::api::manage::VpnPortalClientConfig as ClientPb;

    fn portal_config() -> TomlConfig {
        let config = TomlConfig::default();
        config.set_vpn_portal_config(VpnPortalConfig {
            enabled: None,
            wireguard_listen: "0.0.0.0:51820".parse().unwrap(),
            wireguard_private_key: None,
            clients: vec![VpnPortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.0.0.2/24".parse().unwrap(),
                groups: Vec::new(),
            }],
        });
        config
    }

    fn configured_names(config: &TomlConfig) -> Vec<String> {
        config
            .get_vpn_portal_config()
            .unwrap()
            .clients
            .into_iter()
            .map(|client| client.name)
            .collect()
    }

    fn add(name: &str, ip: &str) -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Add as i32,
            client: Some(ClientPb {
                name: name.to_owned(),
                virtual_ip: ip.to_owned(),
                groups: Vec::new(),
            }),
        }
    }

    fn remove(name: &str) -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Remove as i32,
            client: Some(ClientPb {
                name: name.to_owned(),
                virtual_ip: String::new(),
                groups: Vec::new(),
            }),
        }
    }

    #[test]
    fn vpn_portal_client_patches_add_remove_and_clear() {
        let config = portal_config();

        apply_vpn_portal_client_patches(&config, vec![add("bob", "10.0.0.3/24")]).unwrap();
        assert_eq!(configured_names(&config), ["alice", "bob"]);

        apply_vpn_portal_client_patches(&config, vec![remove("alice")]).unwrap();
        assert_eq!(configured_names(&config), ["bob"]);

        apply_vpn_portal_client_patches(
            &config,
            vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Clear as i32,
                client: None,
            }],
        )
        .unwrap();
        assert!(configured_names(&config).is_empty());
    }

    #[test]
    fn vpn_portal_client_patches_preserve_disabled_configuration() {
        let config = portal_config();
        let mut portal = config.get_vpn_portal_config().unwrap();
        portal.enabled = Some(false);
        config.set_vpn_portal_config(portal.clone());
        let error = apply_vpn_portal_client_patches(&config, vec![remove("alice")]).unwrap_err();
        assert!(error.to_string().contains("disabled"));
        assert_eq!(config.get_vpn_portal_config(), Some(portal));
    }

    #[test]
    fn vpn_portal_client_patches_reject_missing_prerequisites() {
        let bare = TomlConfig::default();
        let error =
            apply_vpn_portal_client_patches(&bare, vec![add("alice", "10.0.0.2")]).unwrap_err();
        assert!(error.to_string().contains("not configured"));

        let config = portal_config();
        let error = apply_vpn_portal_client_patches(&config, vec![remove("ghost")]).unwrap_err();
        assert!(error.to_string().contains("not found"));

        let error =
            apply_vpn_portal_client_patches(&config, vec![add("bob", "not-an-ip")]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid VPN portal client virtual CIDR")
        );
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    #[test]
    fn dns_patch_preserves_omissions_and_replaces_complete_zone_list() {
        use easytier_proto::core_config::DnsConfigRaw;

        let absent = TomlConfig::default();
        patch_dns(&absent, &DnsConfigRaw::default()).unwrap();
        assert!(absent.get_dns().is_none());

        let config = TomlConfig::new_from_str(
            "[dns]\ndomain = 'mesh.test'\n[[dns.zone]]\norigin = 'records.test'\nrecords = [{name = 'host', type = 'A', value = '10.0.0.1'}]",
        )
        .unwrap();
        let original = config.get_dns().unwrap();
        patch_dns(&config, &DnsConfigRaw::default()).unwrap();
        assert_eq!(config.get_dns(), Some(original.clone()));
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: Some("new.test".to_owned()),
                zone: None,
            },
        )
        .unwrap();
        assert_eq!(config.get_dns().unwrap().zone, original.zone);
        let replacement = easytier_proto::core_config::DnsZoneConfigRaw {
            origin: "new-origin.test".to_owned(),
            ..Default::default()
        };
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: None,
                zone: Some(vec![replacement.clone()].into()),
            },
        )
        .unwrap();
        assert_eq!(config.get_dns().unwrap().zone.unwrap().items, [replacement]);
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: None,
                zone: Some(Default::default()),
            },
        )
        .unwrap();
        let cleared = config.get_dns().unwrap();
        assert_eq!(cleared.domain.as_deref(), Some("new.test"));
        assert!(cleared.zone.as_ref().unwrap().items.is_empty());
        for domain in ["", "."] {
            assert!(
                patch_dns(
                    &config,
                    &DnsConfigRaw {
                        domain: Some(domain.to_owned()),
                        zone: None,
                    }
                )
                .is_err()
            );
            assert_eq!(config.get_dns(), Some(cleared.clone()));
        }
        assert!(
            patch_dns(
                &config,
                &DnsConfigRaw {
                    domain: None,
                    zone: Some(
                        vec![easytier_proto::core_config::DnsZoneConfigRaw {
                            origin: "bad.test".to_owned(),
                            records: Some(
                                vec![easytier_proto::core_config::DnsRecordRaw {
                                    name: "host".to_owned(),
                                    r#type: easytier_proto::core_config::DnsRecordType::A as i32,
                                    value: Some("not-an-ip".to_owned()),
                                    ..Default::default()
                                }]
                                .into(),
                            ),
                            ..Default::default()
                        }]
                        .into()
                    ),
                }
            )
            .is_err()
        );
        assert_eq!(config.get_dns(), Some(cleared));
    }
}
