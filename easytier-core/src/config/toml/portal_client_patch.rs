use super::{ConfigLoader as _, TomlConfig};
use anyhow::Context as _;
use easytier_proto::api::config::{ConfigPatchAction, VpnPortalClientPatch};

impl TomlConfig {
    /// 在候选 TOML 模型上应用入口客户端补丁。调用方在提交后更新运行中的入口，使深层校验基于最终配置。
    pub fn apply_vpn_portal_client_patches(
        &self,
        patches: Vec<VpnPortalClientPatch>,
    ) -> anyhow::Result<()> {
        if patches.is_empty() {
            return Ok(());
        }
        let mut portal = self.get_vpn_portal_config().ok_or_else(|| {
            anyhow::anyhow!("VPN portal is not configured; cannot patch its clients")
        })?;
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
        self.set_vpn_portal_config(portal);
        Ok(())
    }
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

        config
            .apply_vpn_portal_client_patches(vec![add("bob", "10.0.0.3/24")])
            .unwrap();
        assert_eq!(configured_names(&config), ["alice", "bob"]);

        config
            .apply_vpn_portal_client_patches(vec![remove("alice")])
            .unwrap();
        assert_eq!(configured_names(&config), ["bob"]);

        config
            .apply_vpn_portal_client_patches(vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Clear as i32,
                client: None,
            }])
            .unwrap();
        assert!(configured_names(&config).is_empty());
    }

    #[test]
    fn vpn_portal_client_patches_preserve_disabled_configuration() {
        let config = portal_config();
        let mut portal = config.get_vpn_portal_config().unwrap();
        portal.enabled = Some(false);
        config.set_vpn_portal_config(portal.clone());
        let error = config
            .apply_vpn_portal_client_patches(vec![remove("alice")])
            .unwrap_err();
        assert!(error.to_string().contains("disabled"));
        assert_eq!(config.get_vpn_portal_config(), Some(portal));
    }

    #[test]
    fn vpn_portal_client_patches_reject_missing_prerequisites() {
        let bare = TomlConfig::default();
        let error = bare
            .apply_vpn_portal_client_patches(vec![add("alice", "10.0.0.2")])
            .unwrap_err();
        assert!(error.to_string().contains("not configured"));

        let config = portal_config();
        let error = config
            .apply_vpn_portal_client_patches(vec![remove("ghost")])
            .unwrap_err();
        assert!(error.to_string().contains("not found"));

        let error = config
            .apply_vpn_portal_client_patches(vec![add("bob", "not-an-ip")])
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid VPN portal client virtual CIDR")
        );
    }
}
