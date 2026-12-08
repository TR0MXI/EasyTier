use std::{fmt::Debug, sync::Arc};

use anyhow::Context as _;
use easytier_proto::api::config::{
    self, AclPatch, ConfigPatchAction, ExitNodePatch, InstanceConfigPatch, Patchable,
    PortForwardPatch, ProxyNetworkPatch, RoutePatch, UrlPatch,
};
use easytier_proto::common::{self, FlagsPatch};
use optionize::Optionized as _;

use crate::{
    config::{peers::AclRuleConfig, runtime::CoreInstanceRuntimeConfig, toml::TomlConfig},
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
impl<H: CoreInstanceHost> CoreInstance<H> {
    /// 按顺序校验、持久化并应用子补丁。失败时保留先前已提交的子补丁。
    pub async fn apply_config_patch(
        &self,
        patch: InstanceConfigPatch,
        persistence: Option<&dyn ConfigPatchPersistence>,
    ) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        if self.state() != CoreInstanceState::Running {
            anyhow::bail!("instance is not ready; config patch rejected");
        }

        let config = self
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        let candidate = config.detached_snapshot();
        let parsed_prefix =
            parse_ipv6_public_addr_prefix_patch(patch.ipv6_public_addr_prefix.as_deref())?;
        // 先取出凭证集合，避免后续构造宿主副本时复制密钥材料。
        let mut patch = patch;
        let managed_credentials = patch.managed_credentials.take();
        let patch_for_host = patch.clone();

        // 按资源预留边界分批校验、持久化并提交：
        // 1. 端口转发独立预留宿主监听资源；
        // 2. 纯配置段合并为单次校验、持久化与提交，未触碰段跳过；
        // 3. VPN 入口客户端与托管凭证各自保持既有的预留/回滚语义。
        let mut latest_runtime: Option<CoreInstanceRuntimeConfig> = None;
        let mut pending_runtime: Option<CoreInstanceRuntimeConfig> = None;
        let patch_result: anyhow::Result<(bool, bool)> = async {
            if !patch.port_forwards.is_empty() {
                patch_port_forwards(&candidate, patch.port_forwards)?;
                // 端口转发需要先预留宿主资源，再持久化并一并发布资源和读回配置。绑定或持久化失败后原规则仍须可用。
                let normalized = validate_candidate(self, &candidate)?;
                let runtime = normalized.runtime_snapshot();
                let prepared = self.prepare_port_forwards(&runtime).await?;
                persist_candidate_if_changed(self, &config, &candidate, persistence).await?;
                self.commit_runtime_config_under_operation(runtime.clone(), prepared, || {
                    config.replace_from_snapshot(&candidate)
                })
                .await?;
                latest_runtime = Some(runtime);
            }

            let mut pure_config_dirty = false;
            let mut exit_nodes_changed = false;
            if patch.acl.is_some() {
                patch_acl(&candidate, patch.acl)?;
                pure_config_dirty = true;
            }
            if !patch.proxy_networks.is_empty() {
                patch_proxy_networks(&candidate, patch.proxy_networks)?;
                pure_config_dirty = true;
            }
            if !patch.routes.is_empty() || patch.enable_manual_routes.is_some() {
                patch_routes(&candidate, patch.routes, patch.enable_manual_routes)?;
                pure_config_dirty = true;
            }
            if !patch.exit_nodes.is_empty() {
                patch_exit_nodes_config(&candidate, patch.exit_nodes)?;
                pure_config_dirty = true;
                exit_nodes_changed = true;
            }
            if !patch.mapped_listeners.is_empty() {
                patch_mapped_listeners(&candidate, patch.mapped_listeners)?;
                pure_config_dirty = true;
            }

            let mut provider_config_changed = false;
            if let Some(hostname) = patch.hostname {
                candidate.set_hostname(Some(hostname));
                pure_config_dirty = true;
            }
            if let Some(dns) = &patch.dns
                && patch_dns(&candidate, dns)?
            {
                pure_config_dirty = true;
            }
            if let Some(ipv4) = patch.ipv4
                && !candidate.get_dhcp()
            {
                candidate.set_ipv4(Some(cidr::Ipv4Inet::new(
                    ipv4.address.unwrap_or_default().into(),
                    ipv4.network_length.try_into()?,
                )?));
                pure_config_dirty = true;
            }
            if let Some(ipv6) = patch.ipv6
                && !candidate.get_dhcpv6()
            {
                candidate.set_ipv6(Some(cidr::Ipv6Inet::new(
                    ipv6.address.unwrap_or_default().into(),
                    ipv6.network_length.try_into()?,
                )?));
                pure_config_dirty = true;
            }
            if patch.disable_relay_data.is_some() || patch.prefer_peer_relay.is_some() {
                candidate.patch_flags(FlagsPatch {
                    disable_relay_data: patch.disable_relay_data,
                    prefer_peer_relay: patch.prefer_peer_relay,
                    ..Default::default()
                });
                pure_config_dirty = true;
            }
            if let Some(enabled) = patch.ipv6_public_addr_provider {
                candidate.set_ipv6_public_addr_provider(enabled);
                provider_config_changed = true;
                pure_config_dirty = true;
            }
            if let Some(enabled) = patch.ipv6_public_addr_auto {
                candidate.set_ipv6_public_addr_auto(enabled);
                pure_config_dirty = true;
            }
            if let Some(prefix) = parsed_prefix {
                candidate.set_ipv6_public_addr_prefix(prefix);
                provider_config_changed = true;
                pure_config_dirty = true;
            }

            if !patch.connectors.is_empty() {
                patch_connectors(self, patch.connectors)?;
            }

            let mut managed_credentials_changed = false;

            // 最后验证客户端，使其能看到同一补丁已设置的路由和节点 IPv4 地址。
            if !patch.vpn_portal_clients.is_empty() {
                #[cfg(feature = "vpn-portal")]
                let previous = config.detached_snapshot();
                candidate.apply_vpn_portal_client_patches(patch.vpn_portal_clients)?;
                // 先完整校验并持久化，再应用到运行中的入口。写入失败时维持现状；宿主拒绝更新时先恢复旧的持久化快照，防止重启加载被拒绝的客户端集。
                let normalized = validate_candidate(self, &candidate)?;
                let runtime = normalized.runtime_snapshot();
                persist_candidate_if_changed(self, &config, &candidate, persistence).await?;
                #[cfg(feature = "vpn-portal")]
                {
                    let portal = normalized
                        .vpn_portal
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("VPN portal is not configured"))?;
                    if let Err(error) = self
                        .update_vpn_portal_clients(portal.clients, &runtime)
                        .await
                    {
                        if let Some(persistence) = persistence
                            && let Err(rollback_error) =
                                persistence.persist(self.instance_id(), &previous).await
                        {
                            return Err(error.context(format!(
                                "failed to restore durable configuration after VPN portal update: \
                             {rollback_error:#}"
                            )));
                        }
                        return Err(error);
                    }
                }
                config.replace_from_snapshot(&candidate);
                if exit_nodes_changed {
                    self.update_exit_nodes(normalized.peer.exit_nodes.clone())
                        .await;
                    exit_nodes_changed = false;
                }
                latest_runtime = Some(runtime.clone());
                pending_runtime = Some(runtime);
                pure_config_dirty = false;
            }

            if let Some(managed) = &managed_credentials {
                // 先校验并预留凭证集，再持久化，最后安装。预留期间禁止其他基线或临时凭证修改，等待写入时无需持有同步锁。安装前释放替换对象即可解除预留。
                // 调用方取消 RPC 后，持久化仍可能完成。此时运行中实例沿用旧凭证，文件可能已更新；重试、控制器重新协调或重启后才能收敛。在此之前已移除的凭证仍可能被信任。
                // 此操作与进程级实例覆盖可并发。网页协调器只串行处理自身操作，多个独立管理 RPC 以最后一次写入为准，内存与文件可能属于不同版本。重启会加载文件，恢复控制器期望的版本则需要重新协调。
                let credential_manager = self.credential_manager();
                let entries = managed
                    .entries
                    .iter()
                    .map(|credential| credential.clone().upgrade())
                    .collect::<Result<Vec<_>, _>>()?;
                let replacement = credential_manager
                    .validate_managed_credentials(&entries)
                    .map_err(anyhow::Error::msg)?;
                candidate.set_managed_credentials(entries);
                let normalized = validate_candidate(self, &candidate)?;
                // 配有持久化存储时，先写盘再安装凭证，使成功替换的授权可经重启保留。
                if let Some(persistence) = persistence {
                    persistence.persist(self.instance_id(), &candidate).await?;
                }
                config.replace_from_snapshot(&candidate);
                managed_credentials_changed =
                    CredentialManager::install_managed_credentials(replacement);
                if exit_nodes_changed {
                    self.update_exit_nodes(normalized.peer.exit_nodes.clone())
                        .await;
                }
                let runtime = normalized.runtime_snapshot();
                latest_runtime = Some(runtime.clone());
                pending_runtime = Some(runtime);
            } else if pure_config_dirty {
                let normalized =
                    validate_persist_and_commit_candidate(self, &config, &candidate, persistence)
                        .await?;
                if exit_nodes_changed {
                    self.update_exit_nodes(normalized.peer.exit_nodes.clone())
                        .await;
                }
                let runtime = normalized.runtime_snapshot();
                latest_runtime = Some(runtime.clone());
                pending_runtime = Some(runtime);
            }

            if patch_for_host != InstanceConfigPatch::default() {
                let runtime_for_host = latest_runtime
                    .clone()
                    .unwrap_or_else(|| (*self.runtime_config.snapshot()).clone());
                self.instance_runtime
                    .synchronize_config(&patch_for_host, &runtime_for_host);
            }
            Ok((provider_config_changed, managed_credentials_changed))
        }
        .await;

        if let Some(runtime) = pending_runtime {
            self.update_runtime_config_under_operation(runtime).await?;
        }
        let (provider_config_changed, managed_credentials_changed) = patch_result?;
        if patch_for_host != InstanceConfigPatch::default() {
            self.instance_runtime.publish_config_patch(patch_for_host);
        }
        if managed_credentials_changed {
            self.notify_credential_changed();
        }
        #[cfg(feature = "public-ipv6-provider")]
        if provider_config_changed && self.state() == CoreInstanceState::Running {
            self.reconcile_public_ipv6_provider().await;
        }
        #[cfg(not(feature = "public-ipv6-provider"))]
        let _ = provider_config_changed;
        Ok(())
    }
}

fn patch_dns(
    candidate: &TomlConfig,
    patch: &easytier_proto::core_config::DnsConfigRaw,
) -> anyhow::Result<bool> {
    if patch.zone.is_none() && patch.domain.is_none() {
        return Ok(false);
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
    Ok(true)
}

fn validate_candidate<H>(
    instance: &CoreInstance<H>,
    candidate: &TomlConfig,
) -> anyhow::Result<CoreInstanceConfig>
where
    H: CoreInstanceHost,
{
    let normalized = CoreInstanceConfig::from_toml_with_host(candidate, instance.host_config())?;
    let runtime = normalized.runtime_snapshot();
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

impl CoreInstanceConfig {
    /// 从已规范化的实例配置生成可发布的运行时快照。
    pub fn runtime_snapshot(&self) -> CoreInstanceRuntimeConfig {
        CoreInstanceRuntimeConfig {
            services: self.connectivity.runtime.clone(),
            peer: Arc::new(self.peer.snapshot.clone()),
        }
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

fn patch_socket_addr(
    addr: Option<common::SocketAddr>,
    field: &str,
) -> anyhow::Result<std::net::SocketAddr> {
    let addr = addr.ok_or_else(|| anyhow::anyhow!("port forward {field} is missing"))?;
    let port = u16::try_from(addr.port)
        .map_err(|_| anyhow::anyhow!("port forward {field} port out of range: {}", addr.port))?;
    let ip = match addr
        .ip
        .ok_or_else(|| anyhow::anyhow!("port forward {field} has no IP address"))?
    {
        common::socket_addr::Ip::Ipv4(ip) => std::net::IpAddr::V4(ip.into()),
        common::socket_addr::Ip::Ipv6(ip) => std::net::IpAddr::V6(ip.into()),
    };
    Ok(std::net::SocketAddr::new(ip, port))
}

fn patch_port_forward_config(
    cfg: common::PortForwardConfigPb,
) -> anyhow::Result<crate::config::gateway::PortForwardConfig> {
    let bind_addr = patch_socket_addr(cfg.bind_addr, "bind_addr")?;
    let dst_addr = patch_socket_addr(cfg.dst_addr, "dst_addr")?;
    let proto = match common::SocketType::try_from(cfg.socket_type) {
        Ok(common::SocketType::Tcp) => "tcp".to_owned(),
        Ok(common::SocketType::Udp) => "udp".to_owned(),
        _ => anyhow::bail!("invalid port forward socket_type: {}", cfg.socket_type),
    };
    Ok(crate::config::gateway::PortForwardConfig {
        bind_addr,
        dst_addr,
        proto,
    })
}

fn patch_port_forwards(config: &TomlConfig, patches: Vec<PortForwardPatch>) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut current = config.get_port_forwards();
    let patches = patches
        .into_iter()
        .map(|patch| collection_patch(patch.action, patch.cfg, patch_port_forward_config))
        .collect::<anyhow::Result<Vec<_>>>()?;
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

fn patch_cidr(prefix: common::Ipv4Inet) -> anyhow::Result<cidr::Ipv4Cidr> {
    Ok(cidr::Ipv4Cidr::new(
        prefix.address.unwrap_or_default().into(),
        prefix.network_length.try_into()?,
    )?)
}

fn collection_patch<T, U>(
    action: i32,
    value: Option<T>,
    decode: impl FnOnce(T) -> anyhow::Result<U>,
) -> anyhow::Result<Patchable<U>> {
    let action = ConfigPatchAction::try_from(action).ok();
    let value = match action {
        Some(ConfigPatchAction::Add | ConfigPatchAction::Remove) => {
            value.map(decode).transpose()?
        }
        _ => None,
    };
    Ok(Patchable { action, value })
}

fn patch_proxy_networks(
    config: &TomlConfig,
    patches: Vec<ProxyNetworkPatch>,
) -> anyhow::Result<()> {
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(cidr) = patch.cidr.map(patch_cidr).transpose()? else {
                    tracing::warn!("ignored proxy-network add without CIDR");
                    continue;
                };
                config.add_proxy_cidr(cidr, patch.mapped_cidr.map(patch_cidr).transpose()?)?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(cidr) = patch.cidr.map(patch_cidr).transpose()? else {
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
    let patches = patches
        .into_iter()
        .map(|p| collection_patch(p.action, p.cidr, patch_cidr))
        .collect::<anyhow::Result<Vec<_>>>()?;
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
    let patches = patches
        .into_iter()
        .map(|p| {
            collection_patch(p.action, p.node, |addr| {
                anyhow::ensure!(addr.ip.is_some(), "exit node has no IP address");
                Ok(addr.into())
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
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
    let patches = patches
        .into_iter()
        .map(|p| collection_patch(p.action, p.url, |url| Ok((&url).try_into()?)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_mapped_listeners((!current.is_empty()).then_some(current));
    Ok(())
}

fn patch_connectors<H>(instance: &CoreInstance<H>, patches: Vec<UrlPatch>) -> anyhow::Result<()>
where
    H: CoreInstanceHost,
{
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(url) = patch.url.as_ref().map(url::Url::try_from).transpose()? else {
                    tracing::warn!("ignored connector add without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                instance.connectors().add_connector(url)?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(url) = patch.url.as_ref().map(url::Url::try_from).transpose()? else {
                    tracing::warn!("ignored connector remove without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                if !instance.connectors().remove_connector(&url) {
                    anyhow::bail!("connector not found: {url}");
                }
            }
            Ok(ConfigPatchAction::Clear) => instance.connectors().clear_connectors(),
            Err(_) => tracing::warn!(action = patch.action, "ignored invalid connector action"),
        }
    }
    Ok(())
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
