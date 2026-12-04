use async_trait::async_trait;
use uuid::Uuid;

use easytier_proto::{
    api::config::{ConfigRpc, InstanceConfigPatch, PatchConfigRequest, VpnPortalClientPatch},
    api::instance::{InstanceIdentifier, instance_identifier},
    api::manage::{
        CollectNetworkInfoRequest, CollectNetworkInfoResponse, DeleteNetworkInstanceRequest,
        GetNetworkInstanceConfigRequest, ListNetworkInstanceMetaRequest,
        ListNetworkInstanceRequest, NetworkConfig, NetworkMeta, RunNetworkInstanceRequest,
        ValidateConfigRequest, ValidateConfigResponse, WebClientService,
    },
    rpc_types::controller::BaseController,
};

use crate::config::toml::{ConfigSource, TomlConfig};

use super::{config_source_from_rpc, config_source_to_rpc};

/// 通过远端 RPC 和存储协调网络配置的管理接口。
#[async_trait]
pub trait RemoteClientManager<T, C, E>
where
    T: Clone + Send + 'static,
    C: PersistentConfig<E> + Send + 'static,
    E: Send + 'static,
{
    /// 查找指定客户端的实例管理 RPC 接口。
    fn get_rpc_client(
        &self,
        identify: T,
    ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>>;

    /// 取得网络配置持久化接口。
    fn get_storage(&self) -> &impl Storage<T, C, E>;

    /// 查找指定客户端的配置 RPC 接口。
    fn get_config_rpc_client(
        &self,
        identify: T,
    ) -> Option<Box<dyn ConfigRpc<Controller = BaseController> + Send>>;

    /// 合并指定客户端的 VPN 入口变更并同步到运行配置。
    async fn handle_patch_vpn_portal_clients(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        patches: Vec<VpnPortalClientPatch>,
    ) -> Result<(), RemoteClientError<E>> {
        // 调用方须与其他设备修改串行执行；网页端还需与期望配置更新和运行状态协调互斥。
        if patches.is_empty() {
            return Ok(());
        }
        let stored = self
            .get_storage()
            .get_network_config(identify.clone(), &inst_id.to_string())
            .await
            .map_err(RemoteClientError::PersistentError)?;
        let mut desired = None;
        if let Some(stored) = stored {
            let mut config = stored
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?;
            let candidate = TomlConfig::try_from(&config)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            super::config_patch::apply_vpn_portal_client_patches(&candidate, patches.clone())
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let normalized = crate::instance::CoreInstanceConfig::from_toml(&candidate)
                .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            // 待应用的已保存客户端、地址和 ACL 声明可能不同于运行状态，也要校验实际的待保存配置。
            crate::gateway::vpn_portal::validate_clients(
                normalized.vpn_portal.as_ref().unwrap(),
                &super::config_patch::runtime_config_from_normalized(&normalized),
            )
            .map_err(|e| RemoteClientError::Other(e.to_string()))?;
            let updated = NetworkConfig::from(candidate);
            // 保留尚未应用的监听器和密钥等配置，仅修改本次请求指定的设备属性。
            config.vpn_portal_config.as_mut().unwrap().clients =
                updated.vpn_portal_config.unwrap().clients;
            desired = Some((config, stored.get_network_config_source()));
        }
        let client = self
            .get_config_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        client
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: Some(InstanceIdentifier {
                        selector: Some(instance_identifier::Selector::Id(inst_id.into())),
                    }),
                    patch: Some(InstanceConfigPatch {
                        vpn_portal_clients: patches,
                        ..Default::default()
                    }),
                },
            )
            .await?;

        // 存在实例 TOML 文件时 PatchConfig 会持久化该文件；图形和网页客户端各自保存的配置也须保留本次变更。
        let (config, source) = if let Some(desired) = desired {
            desired
        } else {
            let rpc = self
                .get_rpc_client(identify.clone())
                .ok_or(RemoteClientError::ClientNotFound)?;
            let response = rpc
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await?;
            let config = response.config.ok_or_else(|| {
                RemoteClientError::NotFound(format!("No running network instance: {inst_id}"))
            })?;
            let source = config_source_from_rpc(response.source).unwrap_or(ConfigSource::User);
            (config, source)
        };
        self.get_storage()
            .insert_or_update_user_network_config(identify, inst_id, config, source)
            .await
            .map_err(RemoteClientError::PersistentError)
    }

    /// 通过远端管理服务校验配置。
    async fn handle_validate_config(
        &self,
        identify: T,
        config: NetworkConfig,
    ) -> Result<ValidateConfigResponse, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify)
            .ok_or(RemoteClientError::ClientNotFound)?;
        client
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    config: Some(config),
                },
            )
            .await
            .map_err(RemoteClientError::RpcError)
    }

    /// 在目标客户端上运行指定网络实例。
    async fn handle_run_network_instance(
        &self,
        identify: T,
        config: NetworkConfig,
        save: bool,
    ) -> Result<(), RemoteClientError<E>> {
        self.handle_run_network_instance_with_source(identify, config, save, ConfigSource::User)
            .await
    }

    /// 使用指定来源的配置在客户端上启动网络实例。
    async fn handle_run_network_instance_with_source(
        &self,
        identify: T,
        config: NetworkConfig,
        save: bool,
        source: ConfigSource,
    ) -> Result<(), RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        let resp = client
            .run_network_instance(
                BaseController::default(),
                RunNetworkInstanceRequest {
                    inst_id: None,
                    config: Some(config.clone()),
                    overwrite: true,
                    source: config_source_to_rpc(source),
                },
            )
            .await?;

        if save {
            self.get_storage()
                .insert_or_update_user_network_config(
                    identify,
                    resp.inst_id.unwrap_or_default().into(),
                    config,
                    source,
                )
                .await
                .map_err(RemoteClientError::PersistentError)?;
        }

        Ok(())
    }

    /// 查询客户端上运行实例的网络信息。
    async fn handle_collect_network_info(
        &self,
        identify: T,
        inst_ids: Option<Vec<uuid::Uuid>>,
    ) -> Result<CollectNetworkInfoResponse, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify)
            .ok_or(RemoteClientError::ClientNotFound)?;
        let resp = client
            .collect_network_info(
                BaseController::default(),
                CollectNetworkInfoRequest {
                    inst_ids: inst_ids
                        .unwrap_or_default()
                        .into_iter()
                        .map(|id| id.into())
                        .collect(),
                },
            )
            .await?;

        Ok(resp)
    }

    /// 根据启用状态列出网络实例标识。
    async fn handle_list_network_instance_ids(
        &self,
        identify: T,
    ) -> Result<ListNetworkInstanceIdsJsonResp, RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        let ret = client
            .list_network_instance(BaseController::default(), ListNetworkInstanceRequest {})
            .await?;

        let running_inst_ids = ret.inst_ids.clone().into_iter().collect();

        // 收集已停用的网络。
        let disabled_inst_ids = self
            .get_storage()
            .list_network_configs(identify, ListNetworkProps::All)
            .await
            .map_err(RemoteClientError::PersistentError)?
            .iter()
            .map(|x| {
                Into::<easytier_proto::common::Uuid>::into(x.get_network_inst_id().to_string())
            })
            .filter(|id| !ret.inst_ids.contains(id))
            .collect::<Vec<_>>();

        Ok(ListNetworkInstanceIdsJsonResp {
            running_inst_ids,
            disabled_inst_ids,
        })
    }

    /// 从指定客户端移除网络实例及其配置。
    async fn handle_remove_network_instances(
        &self,
        identify: T,
        inst_ids: Vec<uuid::Uuid>,
    ) -> Result<(), RemoteClientError<E>> {
        if inst_ids.is_empty() {
            return Ok(());
        }
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;
        self.get_storage()
            .delete_network_configs(identify, &inst_ids)
            .await
            .map_err(RemoteClientError::PersistentError)?;

        client
            .delete_network_instance(
                BaseController::default(),
                DeleteNetworkInstanceRequest {
                    inst_ids: inst_ids.into_iter().map(|id| id.into()).collect(),
                },
            )
            .await?;

        Ok(())
    }

    /// 更新实例的期望启用状态并同步到客户端。
    async fn handle_update_network_state(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        disabled: bool,
    ) -> Result<(), RemoteClientError<E>> {
        let client = self
            .get_rpc_client(identify.clone())
            .ok_or(RemoteClientError::ClientNotFound)?;

        let (cfg, source) = self
            .handle_get_network_config_with_source(identify.clone(), inst_id)
            .await?;

        if disabled {
            self.get_storage()
                .insert_or_update_user_network_config(
                    identify.clone(),
                    inst_id,
                    cfg.clone(),
                    source,
                )
                .await
                .map_err(RemoteClientError::PersistentError)?;

            client
                .delete_network_instance(
                    BaseController::default(),
                    DeleteNetworkInstanceRequest {
                        inst_ids: vec![inst_id.into()],
                    },
                )
                .await?;
        } else {
            client
                .run_network_instance(
                    BaseController::default(),
                    RunNetworkInstanceRequest {
                        inst_id: Some(inst_id.into()),
                        config: Some(cfg),
                        overwrite: true,
                        source: config_source_to_rpc(source),
                    },
                )
                .await?;
        }

        self.get_storage()
            .update_network_config_state(identify, inst_id, disabled)
            .await
            .map_err(RemoteClientError::PersistentError)?;

        Ok(())
    }

    /// 汇总客户端的网络元数据。
    async fn handle_get_network_metas(
        &self,
        identify: T,
        inst_ids: Vec<uuid::Uuid>,
    ) -> Result<GetNetworkMetasResponse, RemoteClientError<E>> {
        let mut metas = std::collections::HashMap::new();

        if let Some(client) = self.get_rpc_client(identify.clone())
            && let Ok(resp) = client
                .list_network_instance_meta(
                    BaseController::default(),
                    ListNetworkInstanceMetaRequest {
                        inst_ids: inst_ids.iter().cloned().map(|id| id.into()).collect(),
                    },
                )
                .await
        {
            for meta in resp.metas {
                if let Some(inst_id) = meta.inst_id.as_ref() {
                    let inst_id: uuid::Uuid = (*inst_id).into();
                    metas.insert(inst_id, meta);
                }
            }
        }

        for instance_id in inst_ids {
            if metas.contains_key(&instance_id) {
                continue;
            }
            let (config, source) = self
                .handle_get_network_config_with_source(identify.clone(), instance_id)
                .await?;
            let network_name = config.network_name.unwrap_or_default();
            metas.insert(
                instance_id,
                NetworkMeta {
                    inst_id: Some(instance_id.into()),
                    network_name: network_name.clone(),
                    config_permission: 0,
                    instance_name: network_name,
                    source: config_source_to_rpc(source),
                },
            );
        }

        Ok(GetNetworkMetasResponse { metas })
    }

    /// 保存指定网络实例的配置。
    async fn handle_save_network_config(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        config: NetworkConfig,
    ) -> Result<(), RemoteClientError<E>> {
        self.handle_save_network_config_with_source(identify, inst_id, config, ConfigSource::User)
            .await
    }

    /// 将网络配置及其来源一并保存。
    async fn handle_save_network_config_with_source(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
        config: NetworkConfig,
        source: ConfigSource,
    ) -> Result<(), RemoteClientError<E>> {
        self.get_storage()
            .insert_or_update_user_network_config(identify.clone(), inst_id, config, source)
            .await
            .map_err(RemoteClientError::PersistentError)?;
        self.get_storage()
            .update_network_config_state(identify, inst_id, true)
            .await
            .map_err(RemoteClientError::PersistentError)?;
        Ok(())
    }

    /// 读取实例关联的网络配置。
    async fn handle_get_network_config(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
    ) -> Result<NetworkConfig, RemoteClientError<E>> {
        self.handle_get_network_config_with_source(identify, inst_id)
            .await
            .map(|(config, _)| config)
    }

    /// 读取网络配置并保留其管理来源。
    async fn handle_get_network_config_with_source(
        &self,
        identify: T,
        inst_id: uuid::Uuid,
    ) -> Result<(NetworkConfig, ConfigSource), RemoteClientError<E>> {
        if let Some(client) = self.get_rpc_client(identify.clone())
            && let Ok(resp) = client
                .get_network_instance_config(
                    BaseController::default(),
                    GetNetworkInstanceConfigRequest {
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await
            && let Some(config) = resp.config
        {
            let source = if let Some(source) = config_source_from_rpc(resp.source) {
                source
            } else {
                self.get_storage()
                    .get_network_config(identify.clone(), &inst_id.to_string())
                    .await
                    .map_err(RemoteClientError::PersistentError)?
                    .map(|cfg| cfg.get_runtime_network_config_source())
                    .unwrap_or(ConfigSource::User)
            };
            return Ok((config, source));
        }

        let inst_id = inst_id.to_string();

        let db_row = self
            .get_storage()
            .get_network_config(identify, &inst_id)
            .await
            .map_err(RemoteClientError::PersistentError)?
            .ok_or(RemoteClientError::NotFound(format!(
                "No such network instance: {}",
                inst_id
            )))?;

        Ok((
            db_row
                .get_network_config()
                .map_err(RemoteClientError::PersistentError)?,
            db_row.get_runtime_network_config_source(),
        ))
    }
}

/// 远端管理或存储访问返回的错误。
#[derive(Debug, thiserror::Error)]
pub enum RemoteClientError<E> {
    /// 找不到对应的远端客户端。
    #[error("Client not found")]
    ClientNotFound,
    /// 找不到指定的网络或实例。
    #[error("Not found: {0}")]
    NotFound(String),
    /// 远端 RPC 调用失败。
    #[error(transparent)]
    RpcError(#[from] easytier_proto::rpc_types::error::Error),
    /// 网络配置持久化失败。
    #[error(transparent)]
    PersistentError(E),
    /// 其他管理错误。
    #[error("Other error: {0}")]
    Other(String),
}

/// 列出网络时采用的状态筛选条件。
pub enum ListNetworkProps {
    /// 包含所有网络。
    All,
    /// 只包含已启用的网络。
    EnabledOnly,
    /// 只包含已停用的网络。
    DisabledOnly,
}

/// 实例标识列表的 JSON 响应。
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct ListNetworkInstanceIdsJsonResp {
    running_inst_ids: Vec<easytier_proto::common::Uuid>,
    disabled_inst_ids: Vec<easytier_proto::common::Uuid>,
}

/// 网络元数据查询结果。
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct GetNetworkMetasResponse {
    metas: std::collections::HashMap<uuid::Uuid, NetworkMeta>,
}

/// 保存于宿主存储中的一份网络配置。
pub trait PersistentConfig<E> {
    /// 返回配置关联的实例标识。
    fn get_network_inst_id(&self) -> &str;
    /// 读取可用于启动网络的配置。
    fn get_network_config(&self) -> Result<NetworkConfig, E>;
    /// 读取持久化配置的来源。
    fn get_network_config_source(&self) -> ConfigSource;
    /// 返回运行时应使用的配置来源。
    fn get_runtime_network_config_source(&self) -> ConfigSource {
        self.get_network_config_source()
    }
}

/// 存取客户端网络配置的接口。
#[async_trait]
pub trait Storage<T, C, E>: Send + Sync
where
    C: PersistentConfig<E>,
{
    /// 插入网络配置或更新已有记录。
    async fn insert_or_update_user_network_config(
        &self,
        identify: T,
        network_inst_id: Uuid,
        network_config: NetworkConfig,
        source: ConfigSource,
    ) -> Result<(), E>;

    /// 删除指定的网络配置记录。
    async fn delete_network_configs(&self, identify: T, network_inst_ids: &[Uuid])
    -> Result<(), E>;

    /// 更新持久化的网络启用状态。
    async fn update_network_config_state(
        &self,
        identify: T,
        network_inst_id: Uuid,
        disabled: bool,
    ) -> Result<(), E>;

    /// 按条件列出网络配置。
    async fn list_network_configs(&self, identify: T, props: ListNetworkProps)
    -> Result<Vec<C>, E>;

    /// 读取可用于启动网络的配置。
    async fn get_network_config(&self, identify: T, network_inst_id: &str) -> Result<Option<C>, E>;
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use easytier_proto::api::{
        config::{ConfigPatchAction, GetConfigRequest, GetConfigResponse, PatchConfigResponse},
        manage::{NetworkingMethod, VpnPortalClientConfig, VpnPortalConfig},
    };

    use super::*;

    #[derive(Clone)]
    struct SavedConfig(NetworkConfig, ConfigSource);

    impl PersistentConfig<anyhow::Error> for SavedConfig {
        fn get_network_inst_id(&self) -> &str {
            self.0.instance_id.as_deref().unwrap()
        }

        fn get_network_config(&self) -> anyhow::Result<NetworkConfig> {
            Ok(self.0.clone())
        }

        fn get_network_config_source(&self) -> ConfigSource {
            self.1
        }
    }

    #[async_trait]
    impl Storage<(), SavedConfig, anyhow::Error> for Mutex<Option<SavedConfig>> {
        async fn insert_or_update_user_network_config(
            &self,
            _: (),
            _: Uuid,
            config: NetworkConfig,
            source: ConfigSource,
        ) -> anyhow::Result<()> {
            *self.lock().unwrap() = Some(SavedConfig(config, source));
            Ok(())
        }

        async fn get_network_config(&self, _: (), _: &str) -> anyhow::Result<Option<SavedConfig>> {
            Ok(self.lock().unwrap().clone())
        }

        async fn delete_network_configs(&self, _: (), _: &[Uuid]) -> anyhow::Result<()> {
            unreachable!()
        }

        async fn update_network_config_state(&self, _: (), _: Uuid, _: bool) -> anyhow::Result<()> {
            unreachable!()
        }

        async fn list_network_configs(
            &self,
            _: (),
            _: ListNetworkProps,
        ) -> anyhow::Result<Vec<SavedConfig>> {
            unreachable!()
        }
    }

    struct PatchRpc {
        fail: bool,
    }

    #[async_trait]
    impl ConfigRpc for PatchRpc {
        type Controller = BaseController;

        async fn patch_config(
            &self,
            _: BaseController,
            _: PatchConfigRequest,
        ) -> easytier_proto::rpc_types::error::Result<PatchConfigResponse> {
            if self.fail {
                Err(easytier_proto::rpc_types::error::Error::Shutdown)
            } else {
                Ok(PatchConfigResponse::default())
            }
        }

        async fn get_config(
            &self,
            _: BaseController,
            _: GetConfigRequest,
        ) -> easytier_proto::rpc_types::error::Result<GetConfigResponse> {
            unreachable!()
        }
    }

    struct ClientManager {
        storage: Mutex<Option<SavedConfig>>,
        patch_fails: bool,
    }

    #[async_trait]
    impl RemoteClientManager<(), SavedConfig, anyhow::Error> for ClientManager {
        fn get_rpc_client(
            &self,
            _: (),
        ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>> {
            // 执行 PatchConfig 后，读取会话已不可用。
            None
        }

        fn get_storage(&self) -> &impl Storage<(), SavedConfig, anyhow::Error> {
            &self.storage
        }

        fn get_config_rpc_client(
            &self,
            _: (),
        ) -> Option<Box<dyn ConfigRpc<Controller = BaseController> + Send>> {
            Some(Box::new(PatchRpc {
                fail: self.patch_fails,
            }))
        }
    }

    fn saved_config() -> NetworkConfig {
        NetworkConfig {
            instance_id: Some(Uuid::new_v4().to_string()),
            hostname: Some("pending-hostname".to_owned()),
            network_secret: Some("network-secret".to_owned()),
            networking_method: Some(NetworkingMethod::Standalone as i32),
            vpn_portal_config: Some(VpnPortalConfig {
                wireguard_listen: "0.0.0.0:51821".to_owned(),
                wireguard_private_key: Some(
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=".to_owned(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn add_client() -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Add as i32,
            client: Some(VpnPortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.0.0.2/24".to_owned(),
                groups: Vec::new(),
            }),
        }
    }

    #[tokio::test]
    async fn portal_patch_persists_saved_config_without_a_followup_rpc() {
        for source in [ConfigSource::Web, ConfigSource::User] {
            let mut expected = saved_config();
            let manager = ClientManager {
                storage: Mutex::new(Some(SavedConfig(expected.clone(), source))),
                patch_fails: false,
            };
            manager
                .handle_patch_vpn_portal_clients(
                    (),
                    expected.instance_id.as_ref().unwrap().parse().unwrap(),
                    vec![add_client()],
                )
                .await
                .unwrap();

            expected.vpn_portal_config.as_mut().unwrap().clients =
                vec![add_client().client.unwrap()];
            let saved = manager.storage.lock().unwrap();
            let saved = saved.as_ref().unwrap();
            assert_eq!(saved.0, expected);
            assert_eq!(saved.1, source);
        }
    }

    #[tokio::test]
    async fn portal_patch_failure_preserves_saved_config() {
        for source in [ConfigSource::Web, ConfigSource::User] {
            let config = saved_config();
            let manager = ClientManager {
                storage: Mutex::new(Some(SavedConfig(config.clone(), source))),
                patch_fails: true,
            };
            let result = manager
                .handle_patch_vpn_portal_clients(
                    (),
                    config.instance_id.as_ref().unwrap().parse().unwrap(),
                    vec![add_client()],
                )
                .await;

            assert!(matches!(result, Err(RemoteClientError::RpcError(_))));
            let saved = manager.storage.lock().unwrap();
            let saved = saved.as_ref().unwrap();
            assert_eq!(saved.0, config);
            assert_eq!(saved.1, source);
        }
    }

    #[tokio::test]
    async fn portal_patch_without_saved_config_requires_runtime_config() {
        let manager = ClientManager {
            storage: Mutex::new(None),
            patch_fails: false,
        };
        let result = manager
            .handle_patch_vpn_portal_clients((), Uuid::new_v4(), vec![add_client()])
            .await;

        assert!(matches!(result, Err(RemoteClientError::ClientNotFound)));
        assert!(manager.storage.lock().unwrap().is_none());
    }
}
