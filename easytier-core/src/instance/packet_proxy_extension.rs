use crate::gateway::proxy::{
    tcp_proxy_engine::TcpNatEntrySnapshot,
    wrapped_transport::{WrappedTransportKind, WrappedTransportRole},
};

use super::{CoreInstance, CoreInstanceHost};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 读取 TCP 代理映射表快照。
    pub fn tcp_proxy_entry_snapshots(&self) -> Vec<TcpNatEntrySnapshot> {
        self.gateway.packet_proxy.module.tcp_entry_snapshots()
    }

    /// 读取封装传输的 TCP 代理映射。
    pub fn wrapped_tcp_proxy_entry_snapshots(
        &self,
        transport: WrappedTransportKind,
        role: WrappedTransportRole,
    ) -> Vec<TcpNatEntrySnapshot> {
        self.gateway
            .wrapped_transport
            .module
            .as_ref()
            .map_or_else(Vec::new, |proxy| match role {
                WrappedTransportRole::Source => proxy.source_entry_snapshots(transport),
                WrappedTransportRole::Destination => proxy.destination_entry_snapshots(transport),
            })
    }

    /// 判断指定的封装传输代理是否已启动。
    pub fn wrapped_transport_is_started(
        &self,
        transport: WrappedTransportKind,
        role: WrappedTransportRole,
    ) -> bool {
        self.gateway
            .wrapped_transport
            .module
            .as_ref()
            .is_some_and(|proxy| match role {
                WrappedTransportRole::Source => proxy.source_is_started(transport),
                WrappedTransportRole::Destination => proxy.destination_is_started(transport),
            })
    }
}
