use async_trait::async_trait;

use crate::config::PeerConnectionOrigin;

use crate::tunnel::Tunnel;

pub(crate) mod policy;
/// UDP 网关端口映射的建立、续约与释放。
pub mod port_mapping;
#[cfg(feature = "tcp-hole-punch")]
pub(crate) mod tcp;
pub(crate) mod udp;

#[async_trait]
pub(crate) trait HolePunchTunnelSink: Send + Sync + 'static {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;
}
