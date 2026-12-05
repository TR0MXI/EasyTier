use std::marker::PhantomData;

use async_trait::async_trait;
use bytes::Bytes;

use easytier_core::rpc::service_registry::ServiceRegistry;
use easytier_proto::{
    api::{
        config::ConfigRpcDescriptor,
        instance::{ConnectorManageRpcDescriptor, PeerManageRpcDescriptor},
    },
    rpc_types::{
        controller::BaseController,
        descriptor::{MethodDescriptor, ServiceDescriptor},
        error,
        handler::Handler,
    },
};

#[async_trait]
/// 向另一个运行时转交已编码的实例管理请求。
pub trait ManagementRpcForwarder: Clone + Send + Sync + 'static {
    /// 调用完整方法名对应的 RPC 并返回编码响应。
    async fn forward(&self, full_method_name: String, input: Bytes) -> error::Result<Bytes>;
}

struct ForwardedManagementHandler<F, D> {
    forwarder: F,
    _descriptor: PhantomData<fn() -> D>,
}

impl<F, D> ForwardedManagementHandler<F, D> {
    fn new(forwarder: F) -> Self {
        Self {
            forwarder,
            _descriptor: PhantomData,
        }
    }
}

impl<F, D> Clone for ForwardedManagementHandler<F, D>
where
    F: Clone,
{
    fn clone(&self) -> Self {
        Self::new(self.forwarder.clone())
    }
}

#[async_trait]
impl<F, D> Handler for ForwardedManagementHandler<F, D>
where
    F: ManagementRpcForwarder,
    D: ServiceDescriptor + Default + 'static,
{
    type Descriptor = D;
    type Controller = BaseController;

    async fn call(
        &self,
        _: Self::Controller,
        method: D::Method,
        input: Bytes,
    ) -> error::Result<Bytes> {
        let descriptor = D::default();
        let full_method_name = if descriptor.package().is_empty() {
            format!("{}.{}", descriptor.proto_name(), method.proto_name())
        } else {
            format!(
                "{}.{}.{}",
                descriptor.package(),
                descriptor.proto_name(),
                method.proto_name()
            )
        };
        self.forwarder.forward(full_method_name, input).await
    }
}

/// 注册当前 WASI RPC ABI 支持的实例管理服务。
pub fn register_forwarded_instance_management_rpc<F>(forwarder: F, registry: &ServiceRegistry)
where
    F: ManagementRpcForwarder,
{
    registry.register(
        ForwardedManagementHandler::<F, PeerManageRpcDescriptor>::new(forwarder.clone()),
        "",
    );
    registry.register(
        ForwardedManagementHandler::<F, ConnectorManageRpcDescriptor>::new(forwarder.clone()),
        "",
    );
    registry.register(
        ForwardedManagementHandler::<F, ConfigRpcDescriptor>::new(forwarder),
        "",
    );
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct RecordingForwarder {
        calls: Arc<Mutex<Vec<(String, Bytes)>>>,
    }

    #[async_trait]
    impl ManagementRpcForwarder for RecordingForwarder {
        async fn forward(&self, full_method_name: String, input: Bytes) -> error::Result<Bytes> {
            self.calls
                .lock()
                .unwrap()
                .push((full_method_name, input.clone()));
            Ok(input)
        }
    }

    #[tokio::test]
    async fn registers_and_forwards_bound_instance_management_services() {
        let forwarder = RecordingForwarder::default();
        let registry = ServiceRegistry::new();
        register_forwarded_instance_management_rpc(forwarder.clone(), &registry);

        fn descriptor<S: ServiceDescriptor>(
            service: S,
            method: &str,
        ) -> easytier_proto::common::RpcDescriptor
        where
            S::Method: 'static,
        {
            let method = service
                .methods()
                .iter()
                .find(|item| item.proto_name() == method)
                .unwrap();
            easytier_proto::common::RpcDescriptor {
                domain_name: String::new(),
                proto_name: service.proto_name().to_owned(),
                service_name: service.name().to_owned(),
                method_index: method.index().into(),
            }
        }
        let methods = [
            (
                "api.instance.PeerManageRpc.ListPeer",
                descriptor(PeerManageRpcDescriptor, "ListPeer"),
            ),
            (
                "api.instance.ConnectorManageRpc.ListConnector",
                descriptor(ConnectorManageRpcDescriptor, "ListConnector"),
            ),
            (
                "api.config.ConfigRpc.GetConfig",
                descriptor(ConfigRpcDescriptor, "GetConfig"),
            ),
        ];
        for (index, (_, descriptor)) in methods.iter().enumerate() {
            let descriptor = descriptor.clone();
            let request = Bytes::from(vec![index as u8]);
            let response = registry
                .call_method(descriptor, BaseController::default(), request.clone())
                .await
                .unwrap();
            assert_eq!(response, request);
        }

        let calls = forwarder.calls.lock().unwrap();
        assert_eq!(calls.len(), methods.len());
        for ((actual, _), (expected, _)) in calls.iter().zip(methods) {
            assert_eq!(actual, expected);
        }
    }
}
