use std::{net::SocketAddr, sync::Arc, time::Duration};

use crate::gateway::{
    DataPlaneError, DataPlaneSession, DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket,
};

use super::{CoreInstance, CoreInstanceHost};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 获取实例的数据面会话。
    pub fn data_plane_session(&self) -> Arc<DataPlaneSession<H>> {
        self.gateway.stack.data_plane_session.clone()
    }

    /// 通过实例数据面连接 TCP 端点。
    pub async fn data_plane_tcp_connect(
        &self,
        dst_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<DataPlaneTcpStream, DataPlaneError> {
        self.gateway
            .stack
            .data_plane_runtime
            .data_plane_tcp_connect(dst_addr, timeout)
            .await
    }

    /// 通过实例数据面绑定 TCP 监听器。
    pub async fn data_plane_tcp_bind(
        &self,
        local_port: u16,
        timeout: Duration,
    ) -> Result<DataPlaneTcpListener, DataPlaneError> {
        self.gateway
            .stack
            .data_plane_runtime
            .data_plane_tcp_bind(local_port, timeout)
            .await
    }

    /// 通过实例数据面绑定 UDP 套接字。
    pub async fn data_plane_udp_bind(
        &self,
        local_port: u16,
        timeout: Duration,
    ) -> Result<DataPlaneUdpSocket, DataPlaneError> {
        self.gateway
            .stack
            .data_plane_runtime
            .data_plane_udp_bind(local_port, timeout)
            .await
    }
}
