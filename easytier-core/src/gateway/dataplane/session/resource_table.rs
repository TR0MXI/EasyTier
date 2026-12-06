use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
};

use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::Mutex as AsyncMutex,
};

use crate::foundation::operation_broker::OperationBroker;

use super::super::{
    DataPlaneIoDeadline, DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket,
    operation::{
        DataPlaneOperationId, DataPlaneOperationKind, DataPlaneOperationOutcome,
        DataPlaneResourceId,
    },
};

const DEFAULT_MAX_RESOURCES: usize = 4_096;
const DEFAULT_MAX_OPERATIONS: usize = 4_096;
const DEFAULT_MAX_RESULT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_READ_SIZE: usize = 1024 * 1024;

/// 单个数据面会话的资源配额。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataPlaneSessionLimits {
    /// 同时保留的资源数上限。
    pub max_resources: usize,
    /// 同时保留的操作数上限。
    pub max_operations: usize,
    /// 结果缓冲区可占用的总字节数。
    pub max_result_bytes: usize,
    /// 单次读取允许的最大长度。
    pub max_read_size: usize,
}

impl Default for DataPlaneSessionLimits {
    fn default() -> Self {
        Self {
            max_resources: DEFAULT_MAX_RESOURCES,
            max_operations: DEFAULT_MAX_OPERATIONS,
            max_result_bytes: DEFAULT_MAX_RESULT_BYTES,
            max_read_size: DEFAULT_MAX_READ_SIZE,
        }
    }
}

pub(super) struct TcpResource {
    pub(super) read: AsyncMutex<ReadHalf<DataPlaneTcpStream>>,
    pub(super) write: AsyncMutex<WriteHalf<DataPlaneTcpStream>>,
    pub(super) read_deadline: DataPlaneIoDeadline,
    pub(super) write_deadline: DataPlaneIoDeadline,
}

pub(super) struct UdpResource {
    pub(super) socket: Arc<DataPlaneUdpSocket>,
    pub(super) read: AsyncMutex<()>,
    pub(super) write: AsyncMutex<()>,
    pub(super) read_deadline: DataPlaneIoDeadline,
    pub(super) write_deadline: DataPlaneIoDeadline,
}

#[derive(Clone)]
pub(super) enum ResourceIo {
    Tcp(Arc<TcpResource>),
    TcpListener(Arc<AsyncMutex<DataPlaneTcpListener>>),
    Udp(Arc<UdpResource>),
}

pub(super) struct ResourceEntry {
    pub(super) io: ResourceIo,
    pub(super) pending_operations: HashSet<DataPlaneOperationId>,
}

#[derive(Default)]
pub(super) struct ResourceTable {
    pub(super) next_resource_id: u64,
    pub(super) entries: HashMap<DataPlaneResourceId, ResourceEntry>,
    pub(super) reserved: usize,
}

pub(super) struct OperationMetadata {
    pub(super) target: Option<DataPlaneResourceId>,
    pub(super) reserved_result_bytes: usize,
    pub(super) reserves_resource: bool,
}

pub(super) type DataPlaneOperationBroker =
    OperationBroker<DataPlaneOperationKind, DataPlaneOperationOutcome, OperationMetadata>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SessionLifecycle {
    Created,
    Running,
    Stopped,
}

pub(super) struct SessionState {
    pub(super) lifecycle: SessionLifecycle,
    pub(super) resources: ResourceTable,
    pub(super) broker: DataPlaneOperationBroker,
    pub(super) retained_result_bytes: usize,
}

impl SessionState {
    pub(super) fn new(max_operations: usize) -> Self {
        Self {
            lifecycle: SessionLifecycle::Created,
            resources: ResourceTable {
                next_resource_id: 1,
                ..ResourceTable::default()
            },
            broker: OperationBroker::new(max_operations),
            retained_result_bytes: 0,
        }
    }
}

pub(super) enum PendingOperationResult {
    TcpConnected {
        stream: DataPlaneTcpStream,
        peer_addr: SocketAddr,
    },
    TcpBound(DataPlaneTcpListener),
    TcpAccepted {
        stream: DataPlaneTcpStream,
        peer_addr: SocketAddr,
    },
    TcpRead {
        data: Vec<u8>,
        eof: bool,
    },
    TcpWritten(usize),
    TcpWriteShutdown,
    UdpBound(DataPlaneUdpSocket),
    UdpReceived {
        data: Vec<u8>,
        peer_addr: SocketAddr,
        truncated: bool,
    },
    UdpSent(usize),
}

use super::super::{DataPlaneErrorKind, DataPlaneResult};
use super::DataPlaneSession;
use crate::socket::{
    tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
    udp::VirtualUdpSocketFactory,
};

impl<H> DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(super) fn unlink_target_locked(
        resources: &mut ResourceTable,
        operation_id: DataPlaneOperationId,
        target: Option<DataPlaneResourceId>,
    ) {
        if let Some(resource_id) = target
            && let Some(resource) = resources.entries.get_mut(&resource_id)
        {
            resource.pending_operations.remove(&operation_id);
        }
    }

    pub(super) fn release_result_reservation_locked(
        retained_result_bytes: &mut usize,
        metadata: &mut OperationMetadata,
    ) {
        *retained_result_bytes =
            retained_result_bytes.saturating_sub(metadata.reserved_result_bytes);
        metadata.reserved_result_bytes = 0;
    }

    pub(super) fn release_resource_reservation_locked(
        resources: &mut ResourceTable,
        metadata: &mut OperationMetadata,
    ) {
        if metadata.reserves_resource {
            resources.reserved = resources.reserved.saturating_sub(1);
            metadata.reserves_resource = false;
        }
    }

    pub(super) fn insert_tcp_resource_locked(
        resources: &mut ResourceTable,
        stream: DataPlaneTcpStream,
    ) -> DataPlaneResult<DataPlaneResourceId> {
        let resource_id = Self::next_resource_id(resources)?;
        let (read, write) = tokio::io::split(stream);
        resources.entries.insert(
            resource_id,
            ResourceEntry {
                io: ResourceIo::Tcp(Arc::new(TcpResource {
                    read: AsyncMutex::new(read),
                    write: AsyncMutex::new(write),
                    read_deadline: DataPlaneIoDeadline::default(),
                    write_deadline: DataPlaneIoDeadline::default(),
                })),
                pending_operations: HashSet::new(),
            },
        );
        Ok(resource_id)
    }

    pub(super) fn insert_listener_resource_locked(
        resources: &mut ResourceTable,
        listener: DataPlaneTcpListener,
    ) -> DataPlaneResult<DataPlaneResourceId> {
        let resource_id = Self::next_resource_id(resources)?;
        resources.entries.insert(
            resource_id,
            ResourceEntry {
                io: ResourceIo::TcpListener(Arc::new(AsyncMutex::new(listener))),
                pending_operations: HashSet::new(),
            },
        );
        Ok(resource_id)
    }

    pub(super) fn insert_udp_resource_locked(
        resources: &mut ResourceTable,
        socket: DataPlaneUdpSocket,
    ) -> DataPlaneResult<DataPlaneResourceId> {
        let resource_id = Self::next_resource_id(resources)?;
        resources.entries.insert(
            resource_id,
            ResourceEntry {
                io: ResourceIo::Udp(Arc::new(UdpResource {
                    socket: Arc::new(socket),
                    read: AsyncMutex::new(()),
                    write: AsyncMutex::new(()),
                    read_deadline: DataPlaneIoDeadline::default(),
                    write_deadline: DataPlaneIoDeadline::default(),
                })),
                pending_operations: HashSet::new(),
            },
        );
        Ok(resource_id)
    }

    pub(super) fn close_resource_locked(
        state: &mut SessionState,
        resource_id: DataPlaneResourceId,
        pending_kind: DataPlaneErrorKind,
    ) -> bool {
        let Some(resource) = state.resources.entries.remove(&resource_id) else {
            return false;
        };
        let mut notify = false;
        for operation_id in resource.pending_operations {
            notify |= Self::queue_error_locked(state, operation_id, pending_kind);
        }
        notify
    }

    pub(super) fn discard_outcome_locked(
        state: &mut SessionState,
        outcome: DataPlaneOperationOutcome,
    ) -> bool {
        match outcome {
            Ok(result) => result.created_resource().is_some_and(|resource_id| {
                Self::close_resource_locked(state, resource_id, DataPlaneErrorKind::HandleClosed)
            }),
            Err(_) => false,
        }
    }
}
