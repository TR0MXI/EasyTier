use async_trait::async_trait;
use easytier_core::{
    gateway::dhcp::DhcpHost,
    host::{
        packet::PacketSink,
        testkit::{TestDns, TestHost},
    },
    instance::{CoreHostAdapters, CoreInstance, CorePacketPlane, InstanceRuntimeHost},
    process_runtime::CoreProcessRuntime,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

fn adapters(
    packet_sink: Arc<dyn PacketSink>,
    process_runtime: Arc<CoreProcessRuntime>,
) -> CoreHostAdapters<TestHost> {
    CoreHostAdapters::new(
        Arc::new(TestHost::default()),
        Arc::new(TestDns),
        packet_sink,
        process_runtime,
    )
}

#[cfg(all(feature = "proxy-packet", feature = "management-server"))]
#[tokio::test]
async fn process_management_rpc_resolves_and_calls_core_instance_directly() {
    use crate::InstanceManagementRpc;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{InstanceFactory, InstanceManager},
    };
    use easytier_proto::{
        api::config::{ConfigRpc, GetConfigRequest, InstanceConfigPatch, PatchConfigRequest},
        api::instance::{
            PeerManageRpc, ShowNodeInfoRequest,
            instance_identifier::{InstanceSelector, Selector},
        },
        api::manage::{ManagedCredentialConfig, ManagedCredentialSet},
        rpc_types::controller::BaseController,
    };

    struct ManagementTestFactory;

    impl InstanceFactory for ManagementTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let mut adapters = adapters(Arc::new(packet_sink), CoreProcessRuntime::new());
            adapters.config.force_exit_node = true;
            adapters.config.public_ipv6_provider_supported = true;
            adapters.config.easytier_version = "host-version".to_owned();
            Ok(CoreInstance::from_toml(config, adapters)?)
        }
    }

    let manager = Arc::new(InstanceManager::new(ManagementTestFactory, None));
    let config = TomlConfig::new_from_str(
        r#"
instance_name = "managed-by-name"
hostname = "core-owned-config"
[flags]
encryption_algorithm = "xor"

[network_identity]
network_name = "managed-network"
network_secret = "network-secret"
"#,
    )
    .unwrap();
    let instance = manager.create(config, ()).unwrap();
    instance.start().await.unwrap();
    let rpc = InstanceManagementRpc::<ManagementTestFactory>::new(manager);

    let response = rpc
        .show_node_info(
            BaseController::default(),
            ShowNodeInfoRequest {
                instance: Some(easytier_proto::api::instance::InstanceIdentifier {
                    selector: Some(Selector::InstanceSelector(InstanceSelector {
                        name: Some("managed-by-name".to_owned()),
                    })),
                }),
            },
        )
        .await
        .unwrap();

    let node = response.node_info.unwrap();
    assert_eq!(node.hostname, "core-owned-config");
    assert!(node.config.contains("instance_name = \"managed-by-name\""));

    let selector = || easytier_proto::api::instance::InstanceIdentifier {
        selector: Some(Selector::InstanceSelector(InstanceSelector {
            name: Some("managed-by-name".to_owned()),
        })),
    };
    rpc.patch_config(
        BaseController::default(),
        PatchConfigRequest {
            patch: Some(InstanceConfigPatch {
                hostname: Some("patched-in-core".to_owned()),
                dns: Some(easytier_proto::core_config::DnsConfigRaw {
                    domain: Some("saved.test".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            instance: Some(selector()),
        },
    )
    .await
    .unwrap();
    let response = rpc
        .get_config(
            BaseController::default(),
            GetConfigRequest {
                instance: Some(selector()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        response.config.as_ref().unwrap().hostname.as_deref(),
        Some("patched-in-core")
    );
    assert_eq!(
        response.config.unwrap().dns.unwrap().domain.as_deref(),
        Some("saved.test")
    );
    assert!(response.toml_config.contains("saved.test"));

    let secret = BASE64_STANDARD.encode([9u8; 32]);
    rpc.patch_config(
        BaseController::default(),
        PatchConfigRequest {
            patch: Some(InstanceConfigPatch {
                managed_credentials: Some(ManagedCredentialSet {
                    entries: vec![ManagedCredentialConfig {
                        credential_id: "pathless".to_owned(),
                        credential_secret: secret.clone(),
                        expiry_unix: i64::MAX,
                        ..Default::default()
                    }],
                }),
                ..Default::default()
            }),
            instance: Some(selector()),
        },
    )
    .await
    .unwrap();
    let response = rpc
        .get_config(
            BaseController::default(),
            GetConfigRequest {
                instance: Some(selector()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        response.config.unwrap().managed_credentials,
        vec![ManagedCredentialConfig {
            credential_id: "pathless".to_owned(),
            credential_secret: secret,
            expiry_unix: i64::MAX,
            reusable: Some(true),
            ..Default::default()
        }]
    );
    let runtime = instance.runtime_config_for_test();
    assert!(runtime.services.proxy.enable_exit_node);
    assert!(runtime.services.public_ipv6_provider.provider_supported);
    assert_eq!(runtime.peer.easytier_version, "host-version");
}

#[cfg(feature = "management-server")]
#[tokio::test]
async fn cancelled_delete_finishes_stop_and_keeps_wait_blocked() {
    use std::{path::Path, path::PathBuf};

    use crate::{ConfigFileStorage, InstanceMutationHooks, ProcessManagementRpc};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{
            ConfigFileControl, ConfigFilePermission, InstanceFactory, InstanceManager,
        },
    };
    use easytier_proto::{
        api::manage::{DeleteNetworkInstanceRequest, WebClientService},
        rpc_types::controller::BaseController,
    };

    #[derive(Default)]
    struct BlockingRuntimeHost {
        shutdown_started: Notify,
        shutdown_release: Notify,
    }

    #[async_trait]
    impl InstanceRuntimeHost for BlockingRuntimeHost {
        async fn prepare(
            &self,
            _packet_plane: Arc<CorePacketPlane>,
        ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
            Ok(None)
        }

        async fn shutdown(&self) {
            self.shutdown_started.notify_one();
            self.shutdown_release.notified().await;
        }
    }

    struct BlockingFactory {
        runtime_host: Arc<BlockingRuntimeHost>,
        process_runtime: Arc<CoreProcessRuntime>,
    }

    impl InstanceFactory for BlockingFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let mut adapters = adapters(Arc::new(packet_sink), self.process_runtime.clone());
            adapters.instance_runtime = self.runtime_host.clone();
            Ok(CoreInstance::from_toml(config, adapters)?)
        }
    }

    impl easytier_core::instance::manager::ProcessRuntimeProvider for BlockingFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.process_runtime.clone()
        }
    }

    #[derive(Default)]
    struct RecordingStorage(AtomicBool);

    #[async_trait]
    impl ConfigFileStorage for RecordingStorage {
        async fn inspect(&self, path: &Path) -> ConfigFileControl {
            ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
        }

        async fn read(&self, _path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn write(&self, _path: &Path, _contents: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }

        async fn remove(&self, _path: &Path) -> anyhow::Result<()> {
            self.0.store(true, Ordering::Release);
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingHooks(AtomicBool);

    #[async_trait]
    impl InstanceMutationHooks for RecordingHooks {
        async fn post_remove_network_instances(
            &self,
            _instance_ids: &[uuid::Uuid],
        ) -> Result<(), String> {
            self.0.store(true, Ordering::Release);
            Ok(())
        }
    }

    let runtime_host = Arc::new(BlockingRuntimeHost::default());
    let process_runtime = CoreProcessRuntime::new();
    let instances = Arc::new(InstanceManager::new(
        BlockingFactory {
            runtime_host: runtime_host.clone(),
            process_runtime,
        },
        Some(tokio::runtime::Handle::current()),
    ));
    let config = TomlConfig::new_from_str(
        r#"[flags]
encryption_algorithm = "xor""#,
    )
    .unwrap();
    config.set_listeners(Vec::new());
    let instance_id = config.get_id();
    instances
        .run_network_instance(
            config,
            ConfigFileControl::new(
                Some(PathBuf::from("cancelled-delete.toml")),
                ConfigFilePermission::default(),
            ),
        )
        .unwrap();
    let storage = Arc::new(RecordingStorage::default());
    let hooks = Arc::new(RecordingHooks::default());
    let rpc = ProcessManagementRpc::<BlockingFactory>::new(
        instances.clone(),
        hooks.clone(),
        storage.clone(),
    );

    let deletion = tokio::spawn(async move {
        rpc.delete_network_instance(
            BaseController::default(),
            DeleteNetworkInstanceRequest {
                inst_ids: vec![instance_id.into()],
            },
        )
        .await
    });
    runtime_host.shutdown_started.notified().await;
    deletion.abort();
    assert!(deletion.await.unwrap_err().is_cancelled());

    let mut wait = tokio::spawn({
        let instances = instances.clone();
        async move { instances.wait().await }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut wait)
            .await
            .is_err()
    );

    runtime_host.shutdown_release.notify_one();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !storage.0.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), wait)
        .await
        .unwrap()
        .unwrap();
    assert!(hooks.0.load(Ordering::Acquire));
    assert!(instances.instances().is_empty());
}

#[cfg(feature = "web-client")]
#[tokio::test]
async fn process_management_rpc_owns_instance_create_list_and_delete() {
    use crate::{ProcessManagementRpc, UnsupportedConfigFileStorage, register_web_client_rpc};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{InstanceFactory, InstanceManager},
        rpc::service_registry::ServiceRegistry,
    };
    use easytier_proto::{
        api::manage::{
            DeleteNetworkInstanceRequest, ListNetworkInstanceRequest, NetworkConfig,
            NetworkingMethod, RunNetworkInstanceRequest, WebClientService,
        },
        common::RpcDescriptor,
        rpc_types::controller::BaseController,
    };

    struct ManagementTestFactory(Arc<CoreProcessRuntime>);

    impl InstanceFactory for ManagementTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            Ok(CoreInstance::from_toml(
                config,
                adapters(Arc::new(packet_sink), self.0.clone()),
            )?)
        }
    }

    impl easytier_core::instance::manager::ProcessRuntimeProvider for ManagementTestFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.0.clone()
        }
    }

    let instances = Arc::new(InstanceManager::new(
        ManagementTestFactory(CoreProcessRuntime::new()),
        Some(tokio::runtime::Handle::current()),
    ));
    let registry = ServiceRegistry::new();
    register_web_client_rpc(
        instances.clone(),
        &registry,
        Arc::new(()),
        Arc::new(UnsupportedConfigFileStorage),
    );
    assert_eq!(
        registry.get_method_name(&RpcDescriptor {
            domain_name: String::new(),
            service_name: "ConfigRpc".to_owned(),
            proto_name: "ConfigRpc".to_owned(),
            method_index: 2,
        }),
        Some("get_config".to_owned())
    );
    assert_eq!(
        registry.get_method_name(&RpcDescriptor {
            domain_name: String::new(),
            service_name: "WebClientService".to_owned(),
            proto_name: "WebClientService".to_owned(),
            method_index: 1,
        }),
        Some("validate_config".to_owned())
    );
    #[cfg(feature = "management-server")]
    {
        let services = ServiceRegistry::new();
        crate::register_instance_management_rpc(
            instances.clone(),
            &services,
            Arc::new(UnsupportedConfigFileStorage),
        );
        let method = services.get_method_name(&RpcDescriptor {
            domain_name: String::new(),
            service_name: "VpnPortalRpc".to_owned(),
            proto_name: "VpnPortalRpc".to_owned(),
            method_index: 1,
        });
        assert_eq!(method.is_some(), cfg!(feature = "vpn-portal"));
    }
    let rpc = ProcessManagementRpc::<ManagementTestFactory>::new(
        instances.clone(),
        Arc::new(()),
        Arc::new(UnsupportedConfigFileStorage),
    );
    let created = rpc
        .run_network_instance(
            BaseController::default(),
            RunNetworkInstanceRequest {
                config: Some(NetworkConfig {
                    network_name: Some("managed-process-rpc".to_owned()),
                    encryption_algorithm: Some("xor".to_owned()),
                    networking_method: Some(NetworkingMethod::Standalone.into()),
                    ..Default::default()
                }),
                overwrite: true,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .inst_id
        .unwrap();

    let listed = rpc
        .list_network_instance(BaseController::default(), ListNetworkInstanceRequest {})
        .await
        .unwrap();
    assert_eq!(listed.inst_ids, vec![created]);

    let deleted = rpc
        .delete_network_instance(
            BaseController::default(),
            DeleteNetworkInstanceRequest {
                inst_ids: vec![created],
            },
        )
        .await
        .unwrap();
    assert!(deleted.remain_inst_ids.is_empty());
    assert!(instances.instances().is_empty());
}

#[cfg(feature = "web-client")]
#[tokio::test]
async fn process_management_rpc_collects_only_requested_instances() {
    use std::{collections::VecDeque, sync::Mutex as StdMutex};

    use crate::{ProcessManagementRpc, UnsupportedConfigFileStorage};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{InstanceFactory, InstanceManager},
    };
    use easytier_proto::{
        api::manage::{CollectNetworkInfoRequest, WebClientService},
        rpc_types::controller::BaseController,
    };

    #[derive(Default)]
    struct RecordingRuntimeHost {
        collection_count: AtomicUsize,
    }

    #[async_trait]
    impl InstanceRuntimeHost for RecordingRuntimeHost {
        async fn prepare(
            &self,
            _packet_plane: Arc<CorePacketPlane>,
        ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
            Ok(None)
        }

        async fn shutdown(&self) {}

        fn management_events(&self) -> Vec<String> {
            self.collection_count.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }
    }

    struct RecordingFactory {
        process_runtime: Arc<CoreProcessRuntime>,
        runtime_hosts: StdMutex<VecDeque<Arc<RecordingRuntimeHost>>>,
    }

    impl InstanceFactory for RecordingFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let runtime_host = self.runtime_hosts.lock().unwrap().pop_front().unwrap();
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            let mut adapters = adapters(Arc::new(packet_sink), self.process_runtime.clone());
            adapters.instance_runtime = runtime_host;
            Ok(CoreInstance::from_toml(config, adapters)?)
        }
    }

    let requested_runtime = Arc::new(RecordingRuntimeHost::default());
    let unrequested_runtime = Arc::new(RecordingRuntimeHost::default());
    let instances = Arc::new(InstanceManager::new(
        RecordingFactory {
            process_runtime: CoreProcessRuntime::new(),
            runtime_hosts: StdMutex::new(VecDeque::from([
                requested_runtime.clone(),
                unrequested_runtime.clone(),
            ])),
        },
        Some(tokio::runtime::Handle::current()),
    ));
    let requested_id = uuid::Uuid::new_v4();
    let unrequested_id = uuid::Uuid::new_v4();
    for instance_id in [requested_id, unrequested_id] {
        let config = TomlConfig::new_from_str(
            r#"[flags]
encryption_algorithm = "xor""#,
        )
        .unwrap();
        config.set_id(instance_id);
        config.set_listeners(Vec::new());
        instances.create(config, ()).unwrap().start().await.unwrap();
    }
    let rpc = ProcessManagementRpc::<RecordingFactory>::new(
        instances,
        Arc::new(()),
        Arc::new(UnsupportedConfigFileStorage),
    );

    let response = rpc
        .collect_network_info(
            BaseController::default(),
            CollectNetworkInfoRequest {
                inst_ids: vec![
                    requested_id.into(),
                    requested_id.into(),
                    uuid::Uuid::new_v4().into(),
                ],
            },
        )
        .await
        .unwrap();
    let info = response.info.unwrap().map;
    assert_eq!(info.len(), 1);
    assert!(info.contains_key(&requested_id.to_string()));
    assert_eq!(
        requested_runtime.collection_count.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        unrequested_runtime.collection_count.load(Ordering::Relaxed),
        0
    );

    let response = rpc
        .collect_network_info(
            BaseController::default(),
            CollectNetworkInfoRequest::default(),
        )
        .await
        .unwrap();
    assert_eq!(response.info.unwrap().map.len(), 2);
    assert_eq!(
        requested_runtime.collection_count.load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        unrequested_runtime.collection_count.load(Ordering::Relaxed),
        1
    );
}

#[cfg(feature = "management-server")]
#[tokio::test]
async fn owned_selection_and_cleanup_share_the_canonical_transaction() {
    use crate::{InstanceMutationHooks, ProcessManagement, UnsupportedConfigFileStorage};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{ConfigFileControl, InstanceFactory, InstanceManager},
    };

    struct ManagementTestFactory(Arc<CoreProcessRuntime>);

    impl InstanceFactory for ManagementTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            Ok(CoreInstance::from_toml(
                config,
                adapters(Arc::new(packet_sink), self.0.clone()),
            )?)
        }
    }

    impl easytier_core::instance::manager::ProcessRuntimeProvider for ManagementTestFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.0.clone()
        }
    }

    #[derive(Default)]
    struct BlockingRemovalHook {
        entered: Notify,
        release: Notify,
        removed: std::sync::Mutex<Vec<Vec<uuid::Uuid>>>,
    }

    #[async_trait]
    impl InstanceMutationHooks for BlockingRemovalHook {
        async fn post_remove_network_instances(
            &self,
            instance_ids: &[uuid::Uuid],
        ) -> Result<(), String> {
            self.removed.lock().unwrap().push(instance_ids.to_vec());
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    let instances = Arc::new(InstanceManager::new(
        ManagementTestFactory(CoreProcessRuntime::new()),
        Some(tokio::runtime::Handle::current()),
    ));
    let config = TomlConfig::new_from_str(
        r#"[flags]
encryption_algorithm = "xor""#,
    )
    .unwrap();
    config.set_listeners(Vec::new());
    let instance_id = config.get_id();
    instances
        .run_network_instance(config, ConfigFileControl::STATIC_CONFIG)
        .unwrap();
    let hooks = Arc::new(BlockingRemovalHook::default());
    let management = ProcessManagement::<ManagementTestFactory>::new(
        instances.clone(),
        hooks.clone(),
        Arc::new(UnsupportedConfigFileStorage),
    );

    let deletion_management = management.clone();
    let deletion = tokio::spawn(async move {
        deletion_management
            .delete_owned_network_instances(vec![instance_id, uuid::Uuid::new_v4()])
            .await
    });
    hooks.entered.notified().await;
    assert!(instances.mutation_lock().try_lock().is_err());
    assert_eq!(
        hooks.removed.lock().unwrap().as_slice(),
        &[vec![instance_id]]
    );
    hooks.release.notify_one();

    let result = deletion.await.unwrap().unwrap();
    assert_eq!(result.removed_instance_ids, vec![instance_id]);
    assert_eq!(hooks.removed.lock().unwrap().len(), 1);

    let old_name = format!("old-{instance_id}");
    let new_name = format!("new-{instance_id}");
    let old_config = TomlConfig::new_from_str(
        r#"[flags]
encryption_algorithm = "xor""#,
    )
    .unwrap();
    old_config.set_id(instance_id);
    old_config.set_inst_name(old_name.clone());
    old_config.set_listeners(Vec::new());
    instances
        .run_network_instance(old_config, ConfigFileControl::STATIC_CONFIG)
        .unwrap();

    let mutation_guard = instances.mutation_lock().lock_owned().await;
    let deletion = management.delete_owned_network_instances_by_name(vec![old_name]);
    tokio::pin!(deletion);
    assert!(matches!(
        futures::poll!(deletion.as_mut()),
        std::task::Poll::Pending
    ));

    instances
        .delete_network_instances([instance_id])
        .await
        .unwrap();
    let new_config = TomlConfig::new_from_str(
        r#"[flags]
encryption_algorithm = "xor""#,
    )
    .unwrap();
    new_config.set_id(instance_id);
    new_config.set_inst_name(new_name.clone());
    new_config.set_listeners(Vec::new());
    instances
        .run_network_instance(new_config, ConfigFileControl::STATIC_CONFIG)
        .unwrap();

    drop(mutation_guard);
    hooks.release.notify_one();
    let result = deletion.await.unwrap();
    assert!(result.removed_instance_ids.is_empty());
    assert_eq!(
        instances
            .instance(instance_id)
            .map(|instance| instance.instance_name().to_owned())
            .as_deref(),
        Some(new_name.as_str())
    );
    assert_eq!(
        hooks.removed.lock().unwrap().as_slice(),
        &[vec![instance_id], Vec::new()]
    );
    instances
        .delete_network_instances([instance_id])
        .await
        .unwrap();

    let selection_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let selection_ran_for_call = selection_ran.clone();
    let mutation_guard = instances.mutation_lock().lock_owned().await;
    let deletion = management.delete_owned_network_instances_selected_by(move || {
        selection_ran_for_call.store(true, std::sync::atomic::Ordering::Release);
        Vec::new()
    });
    tokio::pin!(deletion);
    assert!(matches!(
        futures::poll!(deletion.as_mut()),
        std::task::Poll::Pending
    ));
    assert!(!selection_ran.load(std::sync::atomic::Ordering::Acquire));
    drop(mutation_guard);
    hooks.release.notify_one();
    deletion.await.unwrap();
    assert!(selection_ran.load(std::sync::atomic::Ordering::Acquire));
}

#[cfg(feature = "management-server")]
#[tokio::test]
async fn process_management_rpc_rolls_back_instance_and_file_on_hook_failure() {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Mutex as StdMutex,
    };

    use crate::{ConfigFileStorage, InstanceMutationHooks, ProcessManagementRpc};
    use easytier_core::{
        config::toml::TomlConfig,
        instance::manager::{
            ConfigFileControl, ConfigFilePermission, InstanceFactory, InstanceManager,
        },
    };
    use easytier_proto::{
        api::manage::{
            NetworkConfig, NetworkingMethod, RunNetworkInstanceRequest, WebClientService,
        },
        rpc_types::controller::BaseController,
    };

    struct ManagementTestFactory(Arc<CoreProcessRuntime>);

    impl InstanceFactory for ManagementTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            Ok(CoreInstance::from_toml(
                config,
                adapters(Arc::new(packet_sink), self.0.clone()),
            )?)
        }
    }

    impl easytier_core::instance::manager::ProcessRuntimeProvider for ManagementTestFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.0.clone()
        }
    }

    #[derive(Default)]
    struct MemoryStorage(StdMutex<HashMap<PathBuf, Vec<u8>>>);

    #[async_trait]
    impl ConfigFileStorage for MemoryStorage {
        async fn inspect(&self, path: &Path) -> ConfigFileControl {
            ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
        }

        async fn read(&self, path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().get(path).cloned())
        }

        async fn write(&self, path: &Path, contents: &[u8]) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert(path.to_owned(), contents.to_vec());
            Ok(())
        }

        async fn remove(&self, path: &Path) -> anyhow::Result<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct RejectPostRun;

    #[async_trait]
    impl InstanceMutationHooks for RejectPostRun {
        fn manages_remote_config_instances(&self) -> bool {
            true
        }

        async fn post_run_network_instance(&self, _instance_id: &uuid::Uuid) -> Result<(), String> {
            Err("rejected for rollback test".to_owned())
        }
    }

    let instances = Arc::new(InstanceManager::new(
        ManagementTestFactory(CoreProcessRuntime::new()),
        Some(tokio::runtime::Handle::current()),
    ));
    let storage = Arc::new(MemoryStorage::default());
    let instance_id = uuid::Uuid::new_v4();
    let config_path = PathBuf::from("managed-process-rpc.toml");
    let original_file = b"original configuration".to_vec();
    storage
        .0
        .lock()
        .unwrap()
        .insert(config_path.clone(), original_file.clone());
    let original = TomlConfig::new_from_str(
        r#"[flags]
encryption_algorithm = "xor""#,
    )
    .unwrap();
    original.set_id(instance_id);
    original.set_inst_name("original-instance".to_owned());
    original.set_listeners(Vec::new());
    instances
        .run_network_instance(
            original,
            ConfigFileControl::new(Some(config_path.clone()), ConfigFilePermission::default()),
        )
        .unwrap();
    let rpc = ProcessManagementRpc::<ManagementTestFactory>::new(
        instances.clone(),
        Arc::new(RejectPostRun),
        storage.clone(),
    );

    let result = rpc
        .run_network_instance(
            BaseController::default(),
            RunNetworkInstanceRequest {
                inst_id: Some(instance_id.into()),
                config: Some(NetworkConfig {
                    network_name: Some("replacement".to_owned()),
                    encryption_algorithm: Some("xor".to_owned()),
                    networking_method: Some(NetworkingMethod::Standalone.into()),
                    ..Default::default()
                }),
                overwrite: true,
                ..Default::default()
            },
        )
        .await;

    assert!(result.is_err());
    assert_eq!(
        instances
            .instance(instance_id)
            .map(|instance| instance.instance_name().to_owned())
            .as_deref(),
        Some("original-instance")
    );
    assert_eq!(
        storage.0.lock().unwrap().get(&config_path),
        Some(&original_file)
    );
    instances
        .delete_network_instances([instance_id])
        .await
        .unwrap();
}
