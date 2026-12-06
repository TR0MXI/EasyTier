use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::socket::{
    tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
    udp::VirtualUdpSocketFactory,
};

use super::{
    super::{
        DataPlaneDeadline, DataPlaneError, DataPlaneIoDeadline, DataPlaneResult,
        DataPlaneTcpConnectOptions,
        operation::{DataPlaneOperationId, DataPlaneOperationKind, DataPlaneResourceId},
    },
    DataPlaneSession,
    resource_table::PendingOperationResult,
};

pub(super) async fn write_tcp_payload(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    data: &[u8],
    cancel: &CancellationToken,
    deadline: &DataPlaneIoDeadline,
) -> DataPlaneResult<usize> {
    let mut written = 0;
    while written < data.len() {
        let result = deadline
            .run(cancel.clone(), writer.write(&data[written..]))
            .await;
        match result {
            Ok(0) if written == 0 => {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            Ok(0) | Err(_) if written > 0 => return Ok(written),
            Ok(len) => written += len,
            Err(error) => return Err(error),
        }
    }
    Ok(written)
}

impl<H> DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    /// 提交连接远端 TCP 地址的操作。
    pub fn submit_tcp_connect(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        timeout: Option<Duration>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let deadline = DataPlaneDeadline::from_optional_timeout(timeout);
        let runtime = self.runtime()?;
        let (operation_id, cancel) = {
            let mut state = self.lock_state();
            self.admit_locked(
                &mut state,
                DataPlaneOperationKind::TcpConnect,
                None,
                0,
                true,
            )?
        };
        self.spawn_operation(operation_id, async move {
            let options = DataPlaneTcpConnectOptions::public_with_deadline(deadline);
            let stream =
                Self::run_operation(cancel, deadline, runtime.connect_tcp(peer_addr, options))
                    .await?;
            Ok(PendingOperationResult::TcpConnected { stream, peer_addr })
        });
        Ok(operation_id)
    }

    /// 提交绑定 TCP 监听器的操作。
    pub fn submit_tcp_bind(
        self: &Arc<Self>,
        local_port: u16,
        timeout: Option<Duration>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let deadline = DataPlaneDeadline::from_optional_timeout(timeout);
        let runtime = self.runtime()?;
        let (operation_id, cancel) = {
            let mut state = self.lock_state();
            self.admit_locked(&mut state, DataPlaneOperationKind::TcpBind, None, 0, true)?
        };
        self.spawn_operation(operation_id, async move {
            let listener = Self::run_operation(
                cancel,
                deadline,
                runtime.data_plane_tcp_bind_with_deadline(local_port, deadline),
            )
            .await?;
            Ok(PendingOperationResult::TcpBound(listener))
        });
        Ok(operation_id)
    }

    /// 提交接受下一个 TCP 连接的操作。
    pub fn submit_tcp_accept(
        self: &Arc<Self>,
        listener_id: DataPlaneResourceId,
        timeout: Option<Duration>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let deadline = DataPlaneDeadline::from_optional_timeout(timeout);
        let (listener, operation_id, cancel) = {
            let mut state = self.lock_state();
            let listener = Self::require_tcp_listener(&state, listener_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::TcpAccept,
                Some(listener_id),
                0,
                true,
            )?;
            (listener, operation_id, cancel)
        };
        self.spawn_operation(operation_id, async move {
            let (stream, peer_addr) = Self::run_operation(cancel, deadline, async move {
                listener.lock().await.accept().await
            })
            .await?;
            Ok(PendingOperationResult::TcpAccepted { stream, peer_addr })
        });
        Ok(operation_id)
    }

    /// 提交流读取请求。
    pub fn submit_tcp_read(
        self: &Arc<Self>,
        stream_id: DataPlaneResourceId,
        max_len: usize,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        self.require_read_size(max_len)?;
        let (stream, operation_id, cancel) = {
            let mut state = self.lock_state();
            let stream = Self::require_tcp(&state, stream_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::TcpRead,
                Some(stream_id),
                max_len,
                false,
            )?;
            (stream, operation_id, cancel)
        };
        if max_len == 0 {
            self.complete_operation(
                operation_id,
                Ok(PendingOperationResult::TcpRead {
                    data: Vec::new(),
                    eof: false,
                }),
            );
            return Ok(operation_id);
        }
        self.spawn_operation(operation_id, async move {
            let (data, eof) = stream
                .read_deadline
                .run(cancel, async {
                    let mut reader = stream.read.lock().await;
                    let mut data = vec![0u8; max_len];
                    let len = reader.read(&mut data).await?;
                    data.truncate(len);
                    Ok::<_, std::io::Error>((data, len == 0))
                })
                .await?;
            Ok(PendingOperationResult::TcpRead { data, eof })
        });
        Ok(operation_id)
    }

    /// 提交流写入请求。
    pub fn submit_tcp_write(
        self: &Arc<Self>,
        stream_id: DataPlaneResourceId,
        data: Vec<u8>,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let (stream, operation_id, cancel) = {
            let mut state = self.lock_state();
            let stream = Self::require_tcp(&state, stream_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::TcpWrite,
                Some(stream_id),
                0,
                false,
            )?;
            (stream, operation_id, cancel)
        };
        self.spawn_operation(operation_id, async move {
            let mut writer = stream
                .write_deadline
                .run(cancel.clone(), async {
                    Ok::<_, DataPlaneError>(stream.write.lock().await)
                })
                .await?;
            let len =
                write_tcp_payload(&mut *writer, &data, &cancel, &stream.write_deadline).await?;
            Ok(PendingOperationResult::TcpWritten(len))
        });
        Ok(operation_id)
    }

    /// 提交关闭流写方向的请求。
    pub fn submit_tcp_shutdown_write(
        self: &Arc<Self>,
        stream_id: DataPlaneResourceId,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        Self::ensure_executor()?;
        let (stream, operation_id, cancel) = {
            let mut state = self.lock_state();
            let stream = Self::require_tcp(&state, stream_id)?;
            let (operation_id, cancel) = self.admit_locked(
                &mut state,
                DataPlaneOperationKind::TcpShutdownWrite,
                Some(stream_id),
                0,
                false,
            )?;
            (stream, operation_id, cancel)
        };
        self.spawn_operation(operation_id, async move {
            stream
                .write_deadline
                .run(cancel, async {
                    stream.write.lock().await.shutdown().await?;
                    Ok::<_, std::io::Error>(())
                })
                .await?;
            Ok(PendingOperationResult::TcpWriteShutdown)
        });
        Ok(operation_id)
    }
}
