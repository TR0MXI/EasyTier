//! 按实例管理数据面资源、异步操作和完成通知。

mod resource_table;
mod tcp_ops;
#[cfg(test)]
mod tests;
mod udp_ops;

use std::{
    future::Future,
    sync::{Arc, Weak},
    time::Duration,
};

use parking_lot::{Condvar, Mutex, MutexGuard};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::{
    foundation::operation_broker::{AccessError as OperationAccessError, AdmissionError},
    socket::{
        tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
        udp::VirtualUdpSocketFactory,
    },
};

use super::{
    DataPlaneConsumerLease, DataPlaneDeadline, DataPlaneError, DataPlaneErrorKind, DataPlaneResult,
    DataPlaneRuntime, DataPlaneTcpListener,
    operation::{
        DataPlaneCompletionDescriptor, DataPlaneCompletionStatus, DataPlaneOperationId,
        DataPlaneOperationKind, DataPlaneOperationOutcome, DataPlaneOperationResult,
        DataPlaneResourceId,
    },
};

pub use resource_table::DataPlaneSessionLimits;
use resource_table::{
    OperationMetadata, PendingOperationResult, ResourceIo, ResourceTable, SessionLifecycle,
    SessionState, TcpResource, UdpResource,
};

/// 管理调用方的异步网络操作和资源句柄。
pub struct DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    runtime: Weak<DataPlaneRuntime<H>>,
    consumer_lease: Mutex<Option<DataPlaneConsumerLease>>,
    limits: DataPlaneSessionLimits,
    state: Mutex<SessionState>,
    completion_condvar: Condvar,
    completion_notify: tokio::sync::Notify,
}

impl<H> DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(crate) fn new(runtime: &Arc<DataPlaneRuntime<H>>) -> Arc<Self> {
        Self::with_runtime(Arc::downgrade(runtime), DataPlaneSessionLimits::default())
    }

    fn with_runtime(
        runtime: Weak<DataPlaneRuntime<H>>,
        limits: DataPlaneSessionLimits,
    ) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            consumer_lease: Mutex::new(None),
            limits,
            state: Mutex::new(SessionState::new(limits.max_operations)),
            completion_condvar: Condvar::new(),
            completion_notify: tokio::sync::Notify::new(),
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, SessionState> {
        self.state.lock()
    }

    pub(super) fn error(kind: DataPlaneErrorKind, message: &'static str) -> DataPlaneError {
        DataPlaneError::new(kind, message)
    }

    pub(super) fn ensure_executor() -> DataPlaneResult<()> {
        tokio::runtime::Handle::try_current()
            .map(|_| ())
            .map_err(|_| {
                Self::error(
                    DataPlaneErrorKind::PathNotReady,
                    "data-plane operations require an active Tokio runtime",
                )
            })
    }

    pub(super) fn runtime(&self) -> DataPlaneResult<Arc<DataPlaneRuntime<H>>> {
        let runtime = self.runtime.upgrade().ok_or_else(|| {
            Self::error(
                DataPlaneErrorKind::InstanceStopped,
                "data-plane runtime is no longer available",
            )
        })?;
        let mut lease = self.consumer_lease.lock();
        if lease.is_none() {
            lease.replace(runtime.acquire_consumer_lease()?);
        }
        Ok(runtime)
    }

    pub(crate) fn start(&self) -> DataPlaneResult<()> {
        let mut state = self.lock_state();
        match state.lifecycle {
            SessionLifecycle::Created => {
                state.lifecycle = SessionLifecycle::Running;
                Ok(())
            }
            SessionLifecycle::Running => Ok(()),
            SessionLifecycle::Stopped => Err(Self::error(
                DataPlaneErrorKind::InstanceStopped,
                "data-plane session is stopped",
            )),
        }
    }

    /// 返回会话生效的配额。
    pub fn limits(&self) -> DataPlaneSessionLimits {
        self.limits
    }

    fn next_resource_id(resources: &mut ResourceTable) -> DataPlaneResult<DataPlaneResourceId> {
        let id = DataPlaneResourceId::from_raw(resources.next_resource_id).ok_or_else(|| {
            Self::error(
                DataPlaneErrorKind::ResourceLimit,
                "data-plane resource ID space is exhausted",
            )
        })?;
        resources.next_resource_id =
            resources.next_resource_id.checked_add(1).ok_or_else(|| {
                Self::error(
                    DataPlaneErrorKind::ResourceLimit,
                    "data-plane resource ID space is exhausted",
                )
            })?;
        Ok(id)
    }

    fn admit_locked(
        &self,
        state: &mut SessionState,
        kind: DataPlaneOperationKind,
        target: Option<DataPlaneResourceId>,
        reserved_result_bytes: usize,
        reserves_resource: bool,
    ) -> DataPlaneResult<(DataPlaneOperationId, CancellationToken)> {
        if state.lifecycle != SessionLifecycle::Running {
            return Err(Self::error(
                DataPlaneErrorKind::InstanceStopped,
                "data-plane session is not running",
            ));
        }
        let retained_result_bytes = state
            .retained_result_bytes
            .checked_add(reserved_result_bytes)
            .ok_or_else(|| {
                Self::error(
                    DataPlaneErrorKind::ResourceLimit,
                    "data-plane result-byte accounting overflow",
                )
            })?;
        if retained_result_bytes > self.limits.max_result_bytes {
            return Err(Self::error(
                DataPlaneErrorKind::ResourceLimit,
                "data-plane retained-result limit reached",
            ));
        }
        if reserves_resource {
            let resource_usage = state
                .resources
                .entries
                .len()
                .checked_add(state.resources.reserved)
                .ok_or_else(|| {
                    Self::error(
                        DataPlaneErrorKind::ResourceLimit,
                        "data-plane resource accounting overflow",
                    )
                })?;
            if resource_usage >= self.limits.max_resources {
                return Err(Self::error(
                    DataPlaneErrorKind::ResourceLimit,
                    "too many open data-plane resources",
                ));
            }
        }

        let admission = state
            .broker
            .admit(
                kind,
                OperationMetadata {
                    target,
                    reserved_result_bytes,
                    reserves_resource,
                },
            )
            .map_err(|error| match error {
                AdmissionError::AtCapacity => Self::error(
                    DataPlaneErrorKind::ResourceLimit,
                    "too many outstanding data-plane operations",
                ),
                AdmissionError::IdExhausted => Self::error(
                    DataPlaneErrorKind::ResourceLimit,
                    "data-plane operation ID space is exhausted",
                ),
            })?;
        let operation_id = DataPlaneOperationId::from_broker(admission.id);
        state.retained_result_bytes = retained_result_bytes;
        if reserves_resource {
            state.resources.reserved += 1;
        }
        if let Some(resource_id) = target {
            state
                .resources
                .entries
                .get_mut(&resource_id)
                .expect("target resource was validated before admission")
                .pending_operations
                .insert(operation_id);
        }
        Ok((operation_id, admission.cancellation))
    }

    fn admit_resource<R>(
        &self,
        resource_id: DataPlaneResourceId,
        kind: DataPlaneOperationKind,
        reserved_result_bytes: usize,
        reserves_resource: bool,
        lookup: impl FnOnce(&SessionState, DataPlaneResourceId) -> DataPlaneResult<R>,
    ) -> DataPlaneResult<(R, DataPlaneOperationId, CancellationToken)> {
        let mut state = self.lock_state();
        let resource = lookup(&state, resource_id)?;
        let (operation_id, cancel) = self.admit_locked(
            &mut state,
            kind,
            Some(resource_id),
            reserved_result_bytes,
            reserves_resource,
        )?;
        Ok((resource, operation_id, cancel))
    }

    pub(super) fn require_read_size(&self, max_len: usize) -> DataPlaneResult<()> {
        if max_len > self.limits.max_read_size {
            return Err(Self::error(
                DataPlaneErrorKind::ResourceLimit,
                "data-plane read allocation exceeds the per-operation limit",
            ));
        }
        Ok(())
    }

    fn resource_io(
        state: &SessionState,
        resource_id: DataPlaneResourceId,
    ) -> DataPlaneResult<ResourceIo> {
        state
            .resources
            .entries
            .get(&resource_id)
            .map(|resource| resource.io.clone())
            .ok_or_else(|| {
                Self::error(
                    DataPlaneErrorKind::HandleClosed,
                    "data-plane resource is closed",
                )
            })
    }

    fn require_tcp(
        state: &SessionState,
        resource_id: DataPlaneResourceId,
    ) -> DataPlaneResult<Arc<TcpResource>> {
        match Self::resource_io(state, resource_id)? {
            ResourceIo::Tcp(resource) => Ok(resource),
            ResourceIo::TcpListener(_) | ResourceIo::Udp(_) => Err(Self::error(
                DataPlaneErrorKind::HandleClosed,
                "data-plane resource is not a TCP stream",
            )),
        }
    }

    fn require_tcp_listener(
        state: &SessionState,
        resource_id: DataPlaneResourceId,
    ) -> DataPlaneResult<Arc<AsyncMutex<DataPlaneTcpListener>>> {
        match Self::resource_io(state, resource_id)? {
            ResourceIo::TcpListener(resource) => Ok(resource),
            ResourceIo::Tcp(_) | ResourceIo::Udp(_) => Err(Self::error(
                DataPlaneErrorKind::HandleClosed,
                "data-plane resource is not a TCP listener",
            )),
        }
    }

    fn require_udp(
        state: &SessionState,
        resource_id: DataPlaneResourceId,
    ) -> DataPlaneResult<Arc<UdpResource>> {
        match Self::resource_io(state, resource_id)? {
            ResourceIo::Udp(resource) => Ok(resource),
            ResourceIo::Tcp(_) | ResourceIo::TcpListener(_) => Err(Self::error(
                DataPlaneErrorKind::HandleClosed,
                "data-plane resource is not a UDP socket",
            )),
        }
    }

    pub(super) async fn run_operation<T, E>(
        cancel: CancellationToken,
        deadline: DataPlaneDeadline,
        future: impl Future<Output = Result<T, E>>,
    ) -> DataPlaneResult<T>
    where
        E: Into<DataPlaneError>,
    {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Self::error(
                DataPlaneErrorKind::Cancelled,
                "data-plane operation cancelled",
            )),
            result = deadline.run(future) => result,
        }
    }

    fn spawn_operation(
        self: &Arc<Self>,
        operation_id: DataPlaneOperationId,
        future: impl Future<Output = DataPlaneResult<PendingOperationResult>> + Send + 'static,
    ) {
        let session = Arc::downgrade(self);
        tokio::spawn(async move {
            let result = future.await;
            if let Some(session) = session.upgrade() {
                session.complete_operation(operation_id, result);
            }
        });
    }

    fn finalize_success_locked(
        resources: &mut ResourceTable,
        retained_result_bytes: &mut usize,
        metadata: &mut OperationMetadata,
        result: PendingOperationResult,
    ) -> DataPlaneResult<DataPlaneOperationResult> {
        let result = match result {
            PendingOperationResult::TcpConnected { stream, peer_addr } => {
                let local_addr = stream.local_addr();
                let stream = Self::insert_resource_locked(resources, ResourceIo::tcp(stream))?;
                DataPlaneOperationResult::TcpConnected {
                    stream,
                    local_addr,
                    peer_addr,
                }
            }
            PendingOperationResult::TcpBound(listener) => {
                let local_addr = listener.local_addr();
                let listener =
                    Self::insert_resource_locked(resources, ResourceIo::tcp_listener(listener))?;
                DataPlaneOperationResult::TcpBound {
                    listener,
                    local_addr,
                }
            }
            PendingOperationResult::TcpAccepted { stream, peer_addr } => {
                let local_addr = stream.local_addr();
                let stream = Self::insert_resource_locked(resources, ResourceIo::tcp(stream))?;
                DataPlaneOperationResult::TcpAccepted {
                    stream,
                    local_addr,
                    peer_addr,
                }
            }
            PendingOperationResult::TcpRead { data, eof } => {
                DataPlaneOperationResult::TcpRead { data, eof }
            }
            PendingOperationResult::TcpWritten(len) => DataPlaneOperationResult::TcpWritten { len },
            PendingOperationResult::TcpWriteShutdown => DataPlaneOperationResult::TcpWriteShutdown,
            PendingOperationResult::UdpBound(socket) => {
                let local_addr = socket.local_addr();
                let socket = Self::insert_resource_locked(resources, ResourceIo::udp(socket))?;
                DataPlaneOperationResult::UdpBound { socket, local_addr }
            }
            PendingOperationResult::UdpReceived {
                data,
                peer_addr,
                truncated,
            } => DataPlaneOperationResult::UdpReceived {
                data,
                peer_addr,
                truncated,
            },
            PendingOperationResult::UdpSent(len) => DataPlaneOperationResult::UdpSent { len },
        };

        let retained_bytes = result.retained_bytes();
        if retained_bytes > metadata.reserved_result_bytes {
            return Err(Self::error(
                DataPlaneErrorKind::ResourceLimit,
                "data-plane operation exceeded its reserved result bytes",
            ));
        }
        *retained_result_bytes -= metadata.reserved_result_bytes - retained_bytes;
        metadata.reserved_result_bytes = retained_bytes;
        Self::release_resource_reservation_locked(resources, metadata);
        Ok(result)
    }

    fn complete_operation(
        &self,
        operation_id: DataPlaneOperationId,
        result: DataPlaneResult<PendingOperationResult>,
    ) {
        let mut state = self.lock_state();
        let SessionState {
            resources,
            broker,
            retained_result_bytes,
            ..
        } = &mut *state;
        let notify = broker.complete_with(operation_id.broker_id(), |kind, metadata| {
            Self::unlink_target_locked(resources, operation_id, metadata.target);
            match result {
                Ok(result) => match Self::finalize_success_locked(
                    resources,
                    retained_result_bytes,
                    metadata,
                    result,
                ) {
                    Ok(result) => Ok(result),
                    Err(error) => {
                        Self::release_result_reservation_locked(retained_result_bytes, metadata);
                        Self::release_resource_reservation_locked(resources, metadata);
                        Err(error.kind())
                    }
                },
                Err(error) => {
                    tracing::debug!(
                        ?operation_id,
                        ?kind,
                        error = %error,
                        "data-plane operation failed"
                    );
                    Self::release_result_reservation_locked(retained_result_bytes, metadata);
                    Self::release_resource_reservation_locked(resources, metadata);
                    Err(error.kind())
                }
            }
        });
        drop(state);
        if notify {
            self.notify_completion();
        }
    }

    fn queue_error_locked(
        state: &mut SessionState,
        operation_id: DataPlaneOperationId,
        error_kind: DataPlaneErrorKind,
    ) -> bool {
        let SessionState {
            resources,
            broker,
            retained_result_bytes,
            ..
        } = state;
        broker.cancel_with(operation_id.broker_id(), |_, metadata| {
            Self::unlink_target_locked(resources, operation_id, metadata.target);
            Self::release_result_reservation_locked(retained_result_bytes, metadata);
            Self::release_resource_reservation_locked(resources, metadata);
            Err(error_kind)
        })
    }

    fn notify_completion(&self) {
        self.completion_condvar.notify_all();
        self.completion_notify.notify_one();
    }

    /// 请求取消指定操作。
    pub fn cancel_operation(&self, operation_id: DataPlaneOperationId) {
        let mut state = self.lock_state();
        let broker_id = operation_id.broker_id();
        let notify =
            if state.broker.pending_kind(broker_id) == Some(DataPlaneOperationKind::TcpWrite) {
                state.broker.request_cancellation(broker_id);
                false
            } else {
                Self::queue_error_locked(&mut state, operation_id, DataPlaneErrorKind::Cancelled)
            };
        drop(state);
        if notify {
            self.notify_completion();
        }
    }

    /// 丢弃指定操作及其保留结果。
    pub fn free_operation(&self, operation_id: DataPlaneOperationId) {
        let mut state = self.lock_state();
        let Some(mut released) = state.broker.free(operation_id.broker_id()) else {
            return;
        };
        Self::unlink_target_locked(&mut state.resources, operation_id, released.metadata.target);
        Self::release_result_reservation_locked(
            &mut state.retained_result_bytes,
            &mut released.metadata,
        );
        Self::release_resource_reservation_locked(&mut state.resources, &mut released.metadata);
        let notify = released
            .outcome
            .is_some_and(|outcome| Self::discard_outcome_locked(&mut state, outcome));
        drop(state);
        if notify {
            self.notify_completion();
        }
    }

    /// 关闭句柄对应的网络资源。
    pub fn close_resource(&self, resource_id: DataPlaneResourceId) {
        let mut state = self.lock_state();
        let notify =
            Self::close_resource_locked(&mut state, resource_id, DataPlaneErrorKind::HandleClosed);
        drop(state);
        if notify {
            self.notify_completion();
        }
    }

    /// 按数量上限取出完成通知。
    pub fn drain_completions(&self, max_count: usize) -> Vec<DataPlaneCompletionDescriptor> {
        let mut state = self.lock_state();
        state
            .broker
            .drain(max_count, |outcome| match outcome {
                Ok(_) => DataPlaneCompletionStatus::Success,
                Err(kind) => DataPlaneCompletionStatus::Error(*kind),
            })
            .into_iter()
            .map(|completion| DataPlaneCompletionDescriptor {
                operation_id: DataPlaneOperationId::from_broker(completion.operation_id),
                kind: completion.kind,
                status: completion.status,
            })
            .collect()
    }

    /// 判断队列是否有未取的完成通知。
    pub fn has_completions(&self) -> bool {
        self.lock_state().broker.has_completions()
    }

    /// 等待完成通知或超时。
    pub fn completion_wait(&self, timeout: Option<Duration>) -> bool {
        self.completion_wait_after_ready(timeout, || {})
    }

    fn completion_wait_after_ready(&self, timeout: Option<Duration>, ready: impl FnOnce()) -> bool {
        let state = self.lock_state();
        if state.broker.has_completions() {
            return true;
        }
        if state.lifecycle == SessionLifecycle::Stopped {
            return false;
        }
        let wake_generation = state.broker.wake_generation();
        ready();

        let mut state = state;
        let should_wait = |state: &mut SessionState| {
            !state.broker.has_completions()
                && state.lifecycle != SessionLifecycle::Stopped
                && state.broker.wake_generation() == wake_generation
        };
        match timeout {
            Some(timeout) => {
                self.completion_condvar
                    .wait_while_for(&mut state, should_wait, timeout);
            }
            None => {
                self.completion_condvar.wait_while(&mut state, should_wait);
            }
        }
        state.broker.has_completions()
    }

    /// 释放会话持有的操作和资源。
    pub fn discard_all(&self) {
        let mut state = self.lock_state();
        state.broker.discard_all();
        state.resources.entries.clear();
        state.resources.reserved = 0;
        state.retained_result_bytes = 0;
        drop(state);
        self.notify_completion();
    }

    /// 异步等待完成队列的通知。
    pub async fn completion_notified(&self) {
        loop {
            if self.has_completions() {
                return;
            }
            {
                let state = self.lock_state();
                if state.lifecycle == SessionLifecycle::Stopped {
                    return;
                }
            }
            self.completion_notify.notified().await;
        }
    }

    /// 查询操作结果占用的缓冲区容量。
    pub fn result_retained_bytes(
        &self,
        operation_id: DataPlaneOperationId,
    ) -> DataPlaneResult<usize> {
        let state = self.lock_state();
        state
            .broker
            .with_drained(operation_id.broker_id(), |_, metadata, _| {
                metadata.reserved_result_bytes
            })
            .map_err(Self::operation_access_error)
    }

    /// 查询结果中的有效载荷长度。
    pub fn result_payload_bytes(
        &self,
        operation_id: DataPlaneOperationId,
    ) -> DataPlaneResult<usize> {
        let state = self.lock_state();
        state
            .broker
            .with_drained(operation_id.broker_id(), |_, _, outcome| match outcome {
                Ok(result) => result.payload_bytes(),
                Err(_) => 0,
            })
            .map_err(Self::operation_access_error)
    }

    /// 查询操作的类型。
    pub fn operation_kind(
        &self,
        operation_id: DataPlaneOperationId,
    ) -> DataPlaneResult<DataPlaneOperationKind> {
        let state = self.lock_state();
        state
            .broker
            .with_drained(operation_id.broker_id(), |kind, _, _| kind)
            .map_err(Self::operation_access_error)
    }

    /// 通过回调读取指定操作的最终结果。
    pub fn take_result_with<R>(
        &self,
        operation_id: DataPlaneOperationId,
        take: impl FnOnce(&DataPlaneOperationOutcome) -> Option<R>,
    ) -> DataPlaneResult<Option<R>> {
        let mut state = self.lock_state();
        let taken = state
            .broker
            .take_with(operation_id.broker_id(), take)
            .map_err(Self::operation_access_error)?;
        let Some(mut taken) = taken else {
            return Ok(None);
        };
        Self::release_result_reservation_locked(
            &mut state.retained_result_bytes,
            &mut taken.metadata,
        );
        Ok(Some(taken.value))
    }

    fn operation_access_error(error: OperationAccessError) -> DataPlaneError {
        match error {
            OperationAccessError::Missing => Self::error(
                DataPlaneErrorKind::HandleClosed,
                "data-plane operation result is unavailable",
            ),
            OperationAccessError::NotDrained => Self::error(
                DataPlaneErrorKind::PathNotReady,
                "data-plane operation result has not been drained",
            ),
        }
    }

    pub(crate) fn stop(&self) {
        let mut state = self.lock_state();
        if state.lifecycle == SessionLifecycle::Stopped {
            return;
        }
        state.lifecycle = SessionLifecycle::Stopped;
        state.broker.invalidate_waiters();
        let pending = state.broker.pending_ids();
        let mut notify = false;
        for operation_id in pending {
            notify |= Self::queue_error_locked(
                &mut state,
                DataPlaneOperationId::from_broker(operation_id),
                DataPlaneErrorKind::InstanceStopped,
            );
        }
        state.resources.entries.clear();
        drop(state);
        self.consumer_lease.lock().take();
        self.notify_completion();
        if notify {
            tracing::trace!("data-plane session queued stop completions");
        }
    }

    #[cfg(test)]
    fn admit_test_operation(
        &self,
        kind: DataPlaneOperationKind,
        reserved_result_bytes: usize,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        let mut state = self.lock_state();
        self.admit_locked(&mut state, kind, None, reserved_result_bytes, false)
            .map(|(operation_id, _)| operation_id)
    }

    #[cfg(test)]
    fn admit_test_resource_operation(
        &self,
        kind: DataPlaneOperationKind,
    ) -> DataPlaneResult<DataPlaneOperationId> {
        let mut state = self.lock_state();
        self.admit_locked(&mut state, kind, None, 0, true)
            .map(|(operation_id, _)| operation_id)
    }

    #[cfg(test)]
    fn complete_test_operation(
        &self,
        operation_id: DataPlaneOperationId,
        result: DataPlaneResult<PendingOperationResult>,
    ) {
        self.complete_operation(operation_id, result);
    }
}

impl<H> Drop for DataPlaneSession<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    fn drop(&mut self) {
        let state = self.state.get_mut();
        state.broker.discard_all();
        state.resources.entries.clear();
    }
}
