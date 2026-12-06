use std::{net::SocketAddr, sync::Arc, time::Duration};

use crate::socket::{
    tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
    udp::VirtualUdpSocketFactory,
};

use super::{
    super::{
        DataPlaneDeadline, DataPlaneErrorKind, DataPlaneResult,
        operation::{DataPlaneOperationId, DataPlaneOperationKind, DataPlaneResourceId},
    },
    DataPlaneSession,
    resource_table::{PendingOperationResult, ResourceIo},
};

impl<H> DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    /// 提交 UDP 绑定操作。
    pub fn submit_udp_bind(
        self: &Arc<Self>,
        local_port: u16,
        timeout: Option<Duration>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let deadline = DataPlaneDeadline::from_optional_timeout(timeout);
        let runtime = self.runtime()?;
        let (operation_id, cancel) = {
            let mut state = self.lock_state();
            self.admit_locked(&mut state, DataPlaneOperationKind::UdpBind, None, 0, true)?
        };
        self.spawn_operation(operation_id, async move {
            let socket = Self::run_operation(
                cancel,
                deadline,
                runtime.data_plane_udp_bind_with_deadline(local_port, deadline),
            )
            .await?;
            Ok(PendingOperationResult::UdpBound(socket))
        });
        Ok(operation_id)
    }

    /// 提交数据报接收请求。
    pub fn submit_udp_receive(
        self: &Arc<Self>,
        socket_id: DataPlaneResourceId,
        max_len: usize,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        self.require_read_size(max_len)?;
        let (socket, operation_id, cancel) = {
            let mut state = self.lock_state();
            let socket = Self::require_udp(&state, socket_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::UdpReceive,
                Some(socket_id),
                max_len,
                false,
            )?;
            (socket, operation_id, cancel)
        };
        self.spawn_operation(operation_id, async move {
            let (data, peer_addr, truncated) = socket
                .read_deadline
                .run(cancel, async {
                    let _read = socket.read.lock().await;
                    socket.socket.recv_from_limited(max_len).await
                })
                .await?;
            Ok(PendingOperationResult::UdpReceived {
                data,
                peer_addr,
                truncated,
            })
        });
        Ok(operation_id)
    }

    /// 提交数据报发送请求。
    pub fn submit_udp_send(
        self: &Arc<Self>,
        socket_id: DataPlaneResourceId,
        peer_addr: SocketAddr,
        data: Vec<u8>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let (socket, operation_id, cancel) = {
            let mut state = self.lock_state();
            let socket = Self::require_udp(&state, socket_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::UdpSend,
                Some(socket_id),
                0,
                false,
            )?;
            (socket, operation_id, cancel)
        };
        self.spawn_operation(operation_id, async move {
            let len = socket
                .write_deadline
                .run(cancel, async {
                    let _write = socket.write.lock().await;
                    socket.socket.send_to(&data, peer_addr).await
                })
                .await?;
            Ok(PendingOperationResult::UdpSent(len))
        });
        Ok(operation_id)
    }

    /// 设置指定资源读写操作的超时。
    pub fn set_resource_deadline(
        &self,
        resource_id: DataPlaneResourceId,
        read: bool,
        write: bool,
        timeout: Option<Duration>,
    ) -> DataPlaneResult<()> {
        Self::ensure_executor()?;
        let resource = {
            let state = self.lock_state();
            Self::resource_io(&state, resource_id)?
        };
        match resource {
            ResourceIo::Tcp(resource) => {
                if read {
                    resource.read_deadline.set_timeout(timeout);
                }
                if write {
                    resource.write_deadline.set_timeout(timeout);
                }
            }
            ResourceIo::Udp(resource) => {
                if read {
                    resource.read_deadline.set_timeout(timeout);
                }
                if write {
                    resource.write_deadline.set_timeout(timeout);
                }
            }
            ResourceIo::TcpListener(_) => {
                return Err(Self::error(
                    DataPlaneErrorKind::HandleClosed,
                    "data-plane resource does not support I/O deadlines",
                ));
            }
        }
        Ok(())
    }
}
