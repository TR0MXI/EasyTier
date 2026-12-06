use std::sync::Arc;

use easytier_utils::collections::SharedArcMap;

use crate::proto::common::RpcDescriptor;
use crate::proto::rpc_types;
#[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
use crate::proto::rpc_types::descriptor::MethodDescriptor;
use crate::proto::rpc_types::descriptor::ServiceDescriptor;
use crate::proto::rpc_types::handler::{Handler, HandlerExt};

use super::RpcController;

/// 注册服务时用于定位实现的标识。
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct ServiceKey {
    /// 服务所在的业务域。
    pub domain_name: String,
    /// 服务名称。
    pub service_name: String,
    /// 协议描述中的名称。
    pub proto_name: String,
}

impl From<&RpcDescriptor> for ServiceKey {
    fn from(desc: &RpcDescriptor) -> Self {
        Self {
            domain_name: desc.domain_name.to_string(),
            service_name: desc.service_name.to_string(),
            proto_name: desc.proto_name.to_string(),
        }
    }
}

struct ServiceEntry {
    service: Box<dyn HandlerExt<Controller = RpcController>>,
    #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
    methods: Vec<(String, u8)>,
}

impl ServiceEntry {
    fn new<H: Handler<Controller = RpcController>>(h: H) -> Self {
        #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
        let descriptor = h.service_descriptor();
        #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
        let service_name = match descriptor.package() {
            "" => descriptor.proto_name().to_owned(),
            package => format!("{package}.{}", descriptor.proto_name()),
        };
        #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
        let methods = descriptor
            .methods()
            .iter()
            .map(|method| {
                (
                    format!("{service_name}.{}", method.proto_name()),
                    method.index(),
                )
            })
            .collect();
        Self {
            service: Box::new(h),
            #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
            methods,
        }
    }

    async fn call_method(
        &self,
        ctrl: RpcController,
        method_index: u8,
        input: bytes::Bytes,
    ) -> rpc_types::error::Result<bytes::Bytes> {
        self.service.call_method(ctrl, method_index, input).await
    }
}

/// 按域和服务名分派 RPC 的注册表。
pub struct ServiceRegistry {
    table: SharedArcMap<ServiceKey, ServiceEntry>,
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceRegistry {
    /// 创建空服务注册表。
    pub fn new() -> Self {
        Self {
            table: SharedArcMap::default(),
        }
    }

    /// 使用另一注册表的服务替换现有注册。
    pub fn replace_registry(&self, registry: &ServiceRegistry) {
        self.unregister_all();
        for (key, entry) in registry.table.snapshot() {
            self.table.insert(key, entry);
        }
    }

    /// 注册服务实现。
    pub fn register<H: Handler<Controller = RpcController>>(&self, h: H, domain_name: &str) {
        let desc = h.service_descriptor();
        let key = ServiceKey {
            domain_name: domain_name.to_string(),
            service_name: desc.name().to_string(),
            proto_name: desc.proto_name().to_string(),
        };
        let entry = ServiceEntry::new(h);
        self.table.insert(key, Arc::new(entry));
    }

    /// 查询指定方法编号对应的名称。
    pub fn get_method_name(&self, rpc_desc: &RpcDescriptor) -> Option<String> {
        let service_key = ServiceKey::from(rpc_desc);
        let entry = self.table.get(&service_key)?;
        let method_index = rpc_desc.method_index as u8;
        let method_name = entry.service.get_method_name(method_index).ok()?;
        Some(method_name)
    }

    #[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
    pub(crate) fn resolve_method(
        &self,
        domain_name: &str,
        full_method_name: &str,
    ) -> Option<RpcDescriptor> {
        self.table.find_map(|key, entry| {
            if key.domain_name != domain_name {
                return None;
            }
            let method_index = entry
                .methods
                .iter()
                .find_map(|(name, index)| (name == full_method_name).then_some(*index))?;
            Some(RpcDescriptor {
                domain_name: domain_name.to_owned(),
                proto_name: key.proto_name.clone(),
                service_name: key.service_name.clone(),
                method_index: method_index.into(),
            })
        })
    }

    /// 移除指定的服务注册。
    pub fn unregister<H: Handler<Controller = RpcController>>(
        &self,
        h: H,
        domain_name: &str,
    ) -> Option<()> {
        let desc = h.service_descriptor();
        let key = ServiceKey {
            domain_name: domain_name.to_string(),
            service_name: desc.name().to_string(),
            proto_name: desc.proto_name().to_string(),
        };
        self.table.remove(&key).map(|_| ())
    }

    /// 移除指定业务域的服务。
    pub fn unregister_by_domain(&self, domain_name: &str) {
        self.table.remove_keys(|key| key.domain_name == domain_name);
    }

    /// 移除全部服务注册。
    pub fn unregister_all(&self) {
        self.table.remove_keys(|_| true);
    }

    /// 查找并调用请求指定的方法。
    pub async fn call_method(
        &self,
        rpc_desc: RpcDescriptor,
        ctrl: RpcController,
        input: bytes::Bytes,
    ) -> rpc_types::error::Result<bytes::Bytes> {
        let service_key = ServiceKey::from(&rpc_desc);
        let method_index = rpc_desc.method_index as u8;
        let entry =
            self.table
                .get(&service_key)
                .ok_or(rpc_types::error::Error::InvalidServiceKey(
                    service_key.service_name.clone(),
                    service_key.proto_name.clone(),
                ))?;
        entry.call_method(ctrl, method_index, input).await
    }
}
