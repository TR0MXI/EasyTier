//! 为 VPN 入口提供创建附属节点和查询通告的能力。
use crate::gateway::vpn_portal::{PortalClientConfig, PortalDelivery, PortalPeerSession};
use crate::peers::attached::{AttachedPeerConfig, AttachedPeerRuntime};
use crate::peers::peer_manager::PeerManagerCore;
use std::sync::Arc;

impl crate::gateway::vpn_portal::PortalNetwork for PeerManagerCore {
    type Session = AttachedPeerRuntime;

    async fn advertised_proxy_cidrs(&self) -> std::collections::BTreeSet<String> {
        self.list_route_snapshots()
            .await
            .into_iter()
            .flat_map(|route| route.proxy_cidrs)
            .collect()
    }

    async fn attach(
        self: Arc<Self>,
        client: &PortalClientConfig,
        key: [u8; 32],
    ) -> anyhow::Result<Arc<AttachedPeerRuntime>> {
        let config = AttachedPeerConfig {
            name: client.name.clone(),
            virtual_ip: client.virtual_ip,
            groups: client.groups.clone(),
            identity_private_key: key,
        };
        let store = self.runtime_config_store();
        AttachedPeerRuntime::connect(self, store, config).await
    }
}

impl PortalPeerSession for AttachedPeerRuntime {
    fn peer_id(&self) -> u32 {
        self.peer_id()
    }

    async fn send_packet(&self, payload: &[u8]) -> anyhow::Result<PortalDelivery> {
        match self.send_packet(payload).await {
            Ok(()) => Ok(PortalDelivery::Delivered),
            Err(error)
                if matches!(
                    error.downcast_ref::<crate::peers::error::Error>(),
                    Some(crate::peers::error::Error::Tunnel(
                        crate::tunnel::TunnelError::BufferFull
                    ))
                ) =>
            {
                Ok(PortalDelivery::QueueFull)
            }
            Err(error) => Err(error),
        }
    }

    async fn recv_packet(&self) -> Option<Vec<u8>> {
        self.recv_packet()
            .await
            .map(|packet| packet.into_core_packet().payload_bytes().into())
    }

    async fn close(&self) {
        self.close().await;
    }
}
