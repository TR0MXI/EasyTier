use std::sync::Arc;

use easytier_proto::{
    api::{
        config::ConfigRpcServer,
        instance::{
            AclManageRpcServer, ConnectorManageRpcServer, CredentialManageRpcServer,
            MappedListenerManageRpcServer, PeerManageRpcServer, PortForwardManageRpcServer,
            StatsRpcServer,
        },
    },
    peer_rpc::PeerCenterRpcServer,
};

use super::super::instance_rpc::InstanceManagementRpc;
use super::ConfigFileStorage;
use easytier_core::{
    instance::{
        CoreInstance, CoreInstanceHost,
        manager::{InstanceFactory, InstanceManager},
    },
    rpc::service_registry::ServiceRegistry,
};

/// 为整个进程的实例集合统一注册面向实例的管理协议。
pub fn register_instance_management_rpc<F, H>(
    manager: Arc<InstanceManager<F>>,
    registry: &ServiceRegistry,
    storage: Arc<dyn ConfigFileStorage>,
) where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    let rpc = InstanceManagementRpc::<F>::new_with_config_storage(manager.clone(), storage);
    registry.register(PeerManageRpcServer::new(rpc.clone()), "");
    registry.register(ConnectorManageRpcServer::new(rpc.clone()), "");
    registry.register(MappedListenerManageRpcServer::new(rpc.clone()), "");
    #[cfg(feature = "vpn-portal")]
    registry.register(
        easytier_proto::api::instance::VpnPortalRpcServer::new(rpc.clone()),
        "",
    );
    super::packet_proxy::register(manager.clone(), registry);
    registry.register(AclManageRpcServer::new(rpc.clone()), "");
    registry.register(PortForwardManageRpcServer::new(rpc.clone()), "");
    registry.register(StatsRpcServer::new(rpc.clone()), "");
    registry.register(ConfigRpcServer::new(rpc.clone()), "");
    registry.register(CredentialManageRpcServer::new(rpc.clone()), "");
    registry.register(PeerCenterRpcServer::new(rpc), "");
}
