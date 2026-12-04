//! 数据面提供的 UDP 套接字。

use std::{net::SocketAddr, sync::Arc};

use super::{DataPlaneIoGuard, DataPlaneLease, DataPlaneUdpIo, FlowData, FlowLease};

/// 覆盖网络数据面的 UDP 套接字。
pub struct DataPlaneUdpSocket {
    pub(super) socket: Arc<DataPlaneUdpIo>,
    pub(super) _bind_flow: FlowLease<FlowData>,
    pub(super) local_addr: SocketAddr,
    pub(super) _data_plane_lease: DataPlaneLease,
    pub(super) generation: DataPlaneIoGuard,
}

impl DataPlaneUdpSocket {
    /// 返回实际绑定的本地地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 向指定端点发送数据报。
    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize, std::io::Error> {
        self.generation
            .ensure_open()
            .map_err(|error| error.into_io_error())?;
        tokio::select! {
            biased;
            _ = self.generation.closed() => Err(self.generation.closed_io_error()),
            result = self.socket.send_to(buf, addr) => result,
        }
    }

    /// 接收数据报并取得发送方地址。
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), std::io::Error> {
        self.generation
            .ensure_open()
            .map_err(|error| error.into_io_error())?;
        tokio::select! {
            biased;
            _ = self.generation.closed() => Err(self.generation.closed_io_error()),
            result = self.socket.recv_from(buf) => result,
        }
    }

    pub(super) async fn recv_from_limited(
        &self,
        max_len: usize,
    ) -> Result<(Vec<u8>, SocketAddr, bool), std::io::Error> {
        self.generation
            .ensure_open()
            .map_err(|error| error.into_io_error())?;
        tokio::select! {
            biased;
            _ = self.generation.closed() => Err(self.generation.closed_io_error()),
            result = self.socket.recv_from_limited(max_len) => result,
        }
    }
}
