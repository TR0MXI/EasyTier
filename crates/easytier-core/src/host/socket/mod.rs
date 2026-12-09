//! 宿主套接字接口。核心负责调度、背压和协议状态。宿主实现 [`HostSocketIo`] 和 [`HostTcpIo`]，通过 [`HostSocketHandle`] 和 [`HostOperationId`] 关联资源与操作。
//!
//! [`HostSocketRuntime`] 分派完成通知，[`HostTcpStream`] 将宿主 TCP 流接入核心。套接字创建、TCP 监听及 UDP 收发分别位于 [`factory`]、[`listener`] 和 [`udp`]。

use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt, io,
    io::IoSlice,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock, atomic::Ordering},
    task::{Context, Poll, Waker},
};

use atomic_shim::AtomicU64;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::socket::tcp::VirtualTcpSocket;

/// 宿主套接字工厂与连接结果。
pub mod factory;
/// 宿主 TCP 监听器适配。
pub mod listener;
/// 宿主 UDP 数据报适配。
pub mod udp;

static NEXT_HOST_OPERATION: LazyLock<AtomicU64> = LazyLock::new(|| AtomicU64::new(1));

/// 由宿主分配的套接字标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostSocketHandle(pub u64);

/// 跨宿主边界关联提交和完成的操作标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostOperationId(pub u64);

/// 宿主执行的底层套接字操作。
pub trait HostSocketIo: Send + Sync + 'static {
    /// 取消并清理指定的宿主操作。
    fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()>;

    /// 关闭同一句柄可重复调用。
    fn close(&self, handle: HostSocketHandle) -> io::Result<()>;
}

/// 宿主执行的异步 TCP 流操作。提交后立即返回。`submit_write` 在返回前接管全部输入，所有字节写完或出现错误时才完成操作。完成结果由宿主持有，不得保留借用的来宾内存。
pub trait HostTcpIo: HostSocketIo {
    /// 提交异步流读取。
    fn submit_read(
        &self,
        handle: HostSocketHandle,
        operation: HostOperationId,
        capacity: usize,
    ) -> io::Result<()>;

    /// 轮询并取回读取结果。
    fn take_read(&self, operation: HostOperationId) -> Poll<io::Result<Vec<u8>>>;

    /// 提交异步流写入。
    fn submit_write(
        &self,
        handle: HostSocketHandle,
        operation: HostOperationId,
        source: &[u8],
    ) -> io::Result<()>;

    /// 轮询并取回写入结果。
    fn take_write(&self, operation: HostOperationId) -> Poll<io::Result<()>>;
}

#[derive(Default)]
pub(in crate::host) struct WakerRegistry {
    wakers: Mutex<HashMap<HostOperationId, Waker>>,
}

impl WakerRegistry {
    fn register(&self, operation: HostOperationId, waker: &Waker) {
        let mut wakers = self.wakers.lock();
        match wakers.get_mut(&operation) {
            Some(registered) if registered.will_wake(waker) => {}
            Some(registered) => *registered = waker.clone(),
            None => {
                wakers.insert(operation, waker.clone());
            }
        }
    }

    pub(in crate::host) fn remove(&self, operation: HostOperationId) {
        self.wakers.lock().remove(&operation);
    }

    fn wake_all(&self) {
        let wakers = {
            let mut registered = self.wakers.lock();
            std::mem::take(&mut *registered)
        };
        for waker in wakers.into_values() {
            waker.wake();
        }
    }
}

#[cfg(test)]
macro_rules! impl_unsupported_host_tcp_io {
    ($ty:ty) => {
        impl crate::host::socket::HostTcpIo for $ty {
            fn submit_read(
                &self,
                _handle: crate::host::socket::HostSocketHandle,
                _operation: crate::host::socket::HostOperationId,
                _capacity: usize,
            ) -> std::io::Result<()> {
                Err(std::io::ErrorKind::Unsupported.into())
            }

            fn take_read(
                &self,
                _operation: crate::host::socket::HostOperationId,
            ) -> std::task::Poll<std::io::Result<Vec<u8>>> {
                std::task::Poll::Ready(Err(std::io::ErrorKind::Unsupported.into()))
            }

            fn submit_write(
                &self,
                _handle: crate::host::socket::HostSocketHandle,
                _operation: crate::host::socket::HostOperationId,
                _source: &[u8],
            ) -> std::io::Result<()> {
                Err(std::io::ErrorKind::Unsupported.into())
            }

            fn take_write(
                &self,
                _operation: crate::host::socket::HostOperationId,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::ErrorKind::Unsupported.into()))
            }
        }
    };
}
#[cfg(test)]
pub(in crate::host::socket) use impl_unsupported_host_tcp_io;

pub(in crate::host) struct HostSocketRuntimeInner {
    pub(in crate::host) completion_epoch: AtomicU64,
    pub(in crate::host) wakers: WakerRegistry,
}

/// 将宿主完成通知转换为任务唤醒的运行时。
#[derive(Clone)]
pub struct HostSocketRuntime {
    pub(in crate::host) inner: Arc<HostSocketRuntimeInner>,
}

impl Default for HostSocketRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl HostSocketRuntime {
    /// 初始化宿主套接字运行时。
    pub fn new() -> Self {
        Self {
            inner: Arc::new(HostSocketRuntimeInner {
                completion_epoch: AtomicU64::new(0),
                wakers: WakerRegistry::default(),
            }),
        }
    }

    /// 将已连接的宿主句柄包装为异步 TCP 流。
    pub fn tcp_stream(
        &self,
        io: Arc<dyn HostTcpIo>,
        handle: HostSocketHandle,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        transport_label: Option<String>,
    ) -> HostTcpStream {
        HostTcpStream {
            runtime: self.clone(),
            io,
            handle,
            local_addr,
            peer_addr,
            transport_label,
            read_operation: None,
            read_buffer: None,
            read_eof: false,
            write_operation: None,
            closed: false,
        }
    }

    /// 在宿主报告完成事件后唤醒等待套接字的任务。
    pub fn notify_completions(&self) {
        self.inner.completion_epoch.fetch_add(1, Ordering::SeqCst);
        self.inner.wakers.wake_all();
    }

    pub(in crate::host) fn next_operation(&self) -> HostOperationId {
        loop {
            let operation = NEXT_HOST_OPERATION.fetch_add(1, Ordering::Relaxed);
            if operation != 0 {
                return HostOperationId(operation);
            }
        }
    }

    pub(in crate::host) fn register_pending(
        &self,
        operation: HostOperationId,
        observed_epoch: u64,
        context: &Context<'_>,
    ) {
        self.inner.wakers.register(operation, context.waker());
        if self.inner.completion_epoch.load(Ordering::SeqCst) != observed_epoch {
            self.inner.wakers.remove(operation);
            context.waker().wake_by_ref();
        }
    }

    /// 提交宿主操作并等待完成通知；取消等待时同时取消宿主操作。
    pub async fn run_operation<I, T>(
        &self,
        io: Arc<I>,
        submit: impl FnOnce(&I, HostOperationId) -> io::Result<()>,
        take: impl Fn(&I, HostOperationId) -> Poll<io::Result<T>>,
        cancel: fn(&I, HostOperationId) -> io::Result<()>,
    ) -> io::Result<T>
    where
        I: ?Sized + Send + Sync + 'static,
    {
        let operation = self.next_operation();
        submit(io.as_ref(), operation)?;
        let mut pending = PendingHostOperation::new(self.clone(), io, operation, cancel);
        futures::future::poll_fn(|context| {
            pending.poll(context, |io, operation| take(io, operation))
        })
        .await
    }
}

pub(in crate::host) struct PendingHostOperation<I>
where
    I: ?Sized,
{
    runtime: HostSocketRuntime,
    io: Arc<I>,
    operation: HostOperationId,
    cancel: fn(&I, HostOperationId) -> io::Result<()>,
    registered: bool,
    completed: bool,
}

impl<I> PendingHostOperation<I>
where
    I: ?Sized,
{
    pub(in crate::host) fn new(
        runtime: HostSocketRuntime,
        io: Arc<I>,
        operation: HostOperationId,
        cancel: fn(&I, HostOperationId) -> io::Result<()>,
    ) -> Self {
        Self {
            runtime,
            io,
            operation,
            cancel,
            registered: false,
            completed: false,
        }
    }

    fn poll<T>(
        &mut self,
        context: &Context<'_>,
        take: impl FnOnce(&I, HostOperationId) -> Poll<T>,
    ) -> Poll<T> {
        let epoch = self.runtime.inner.completion_epoch.load(Ordering::SeqCst);
        match take(self.io.as_ref(), self.operation) {
            Poll::Pending => {
                self.registered = true;
                self.runtime
                    .register_pending(self.operation, epoch, context);
                Poll::Pending
            }
            Poll::Ready(result) => {
                self.complete();
                Poll::Ready(result)
            }
        }
    }

    fn complete(&mut self) {
        if self.registered {
            self.runtime.inner.wakers.remove(self.operation);
            self.registered = false;
        }
        self.completed = true;
    }

    fn cancel(mut self) -> io::Result<()> {
        if self.registered {
            self.runtime.inner.wakers.remove(self.operation);
            self.registered = false;
        }
        self.completed = true;
        (self.cancel)(self.io.as_ref(), self.operation)
    }
}

impl<I> Drop for PendingHostOperation<I>
where
    I: ?Sized,
{
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if self.registered {
            self.runtime.inner.wakers.remove(self.operation);
            self.registered = false;
        }
        let _ = (self.cancel)(self.io.as_ref(), self.operation);
    }
}

struct ReadBuffer {
    data: Vec<u8>,
    offset: usize,
}

/// 由宿主句柄驱动的异步 TCP 流。
pub struct HostTcpStream {
    runtime: HostSocketRuntime,
    io: Arc<dyn HostTcpIo>,
    handle: HostSocketHandle,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    transport_label: Option<String>,
    read_operation: Option<PendingHostOperation<dyn HostTcpIo>>,
    read_buffer: Option<ReadBuffer>,
    read_eof: bool,
    write_operation: Option<PendingHostOperation<dyn HostTcpIo>>,
    closed: bool,
}

const HOST_TCP_READ_CAPACITY: usize = 64 * 1024;

impl HostTcpStream {
    fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }

        let mut first_error = None;
        for pending in [self.read_operation.take(), self.write_operation.take()]
            .into_iter()
            .flatten()
        {
            if let Err(error) = pending.cancel()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }

        match self.io.close(self.handle) {
            Ok(()) => self.closed = true,
            Err(error) if first_error.is_none() => first_error = Some(error),
            Err(_) => {}
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn copy_buffered_read(&mut self, buffer: &mut ReadBuf<'_>) -> bool {
        let Some(pending) = &mut self.read_buffer else {
            return false;
        };
        let remaining = &pending.data[pending.offset..];
        let copy_len = remaining.len().min(buffer.remaining());
        buffer.put_slice(&remaining[..copy_len]);
        pending.offset += copy_len;
        if pending.offset == pending.data.len() {
            self.read_buffer = None;
        }
        true
    }

    fn poll_write_completion(&mut self, context: &Context<'_>) -> Poll<io::Result<()>> {
        let Some(pending) = &mut self.write_operation else {
            return Poll::Ready(Ok(()));
        };
        match pending.poll(context, |io, operation| io.take_write(operation)) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.write_operation = None;
                Poll::Ready(result)
            }
        }
    }

    fn poll_submit_write(
        &mut self,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "host TCP stream is closed",
            )));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match self.poll_write_completion(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        let operation = self.runtime.next_operation();
        if let Err(error) = self.io.submit_write(self.handle, operation, buffer) {
            return Poll::Ready(Err(error));
        }
        self.write_operation = Some(PendingHostOperation::new(
            self.runtime.clone(),
            self.io.clone(),
            operation,
            |io, operation| io.cancel_operation(operation),
        ));
        Poll::Ready(Ok(buffer.len()))
    }
}

impl fmt::Debug for HostTcpStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostTcpStream")
            .field("handle", &self.handle)
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .field("transport_label", &self.transport_label)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for HostTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 || self.closed || self.read_eof {
            return Poll::Ready(Ok(()));
        }
        if self.copy_buffered_read(buffer) {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.read_operation.is_none() {
                let operation = self.runtime.next_operation();
                if let Err(error) = self.io.submit_read(
                    self.handle,
                    operation,
                    buffer.remaining().max(HOST_TCP_READ_CAPACITY),
                ) {
                    return Poll::Ready(Err(error));
                }
                self.read_operation = Some(PendingHostOperation::new(
                    self.runtime.clone(),
                    self.io.clone(),
                    operation,
                    |io, operation| io.cancel_operation(operation),
                ));
            }

            let completion = self
                .read_operation
                .as_mut()
                .expect("read operation was just installed")
                .poll(context, |io, operation| io.take_read(operation));
            match completion {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    self.read_operation = None;
                    match result {
                        Ok(data) if data.is_empty() => {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Ok(data) => {
                            self.read_buffer = Some(ReadBuffer { data, offset: 0 });
                            if self.copy_buffered_read(buffer) {
                                return Poll::Ready(Ok(()));
                            }
                        }
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for HostTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_submit_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if buffers.len() == 1 {
            return self.poll_submit_write(context, &buffers[0]);
        }
        let length = buffers.iter().map(|buffer| buffer.len()).sum();
        if length == 0 {
            return self.poll_submit_write(context, &[]);
        }

        let mut combined = Vec::with_capacity(length);
        for buffer in buffers {
            combined.extend_from_slice(buffer);
        }
        self.poll_submit_write(context, &combined)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_completion(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flush_error = match self.poll_write_completion(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => None,
            Poll::Ready(Err(error)) => Some(error),
        };
        let close_result = self.close();
        match (flush_error, close_result) {
            (Some(error), _) => Poll::Ready(Err(error)),
            (None, result) => Poll::Ready(result),
        }
    }
}

impl VirtualTcpSocket for HostTcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }

    fn transport_label(&self) -> Option<&str> {
        self.transport_label.as_deref()
    }
}

impl Drop for HostTcpStream {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::atomic::AtomicBool};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    impl WakerRegistry {
        pub(crate) fn len(&self) -> usize {
            self.wakers.lock().len()
        }
    }

    enum TestOperation {
        Read {
            capacity: usize,
            result: Option<io::Result<Vec<u8>>>,
        },
        Write {
            source: Vec<u8>,
            result: Option<io::Result<()>>,
        },
    }

    #[derive(Default)]
    struct TestHostIo {
        operations: Mutex<HashMap<HostOperationId, TestOperation>>,
        cancelled: Mutex<Vec<HostOperationId>>,
        closed: Mutex<HashSet<HostSocketHandle>>,
        notify_during_take: AtomicBool,
        runtime: Mutex<Option<HostSocketRuntime>>,
    }

    impl TestHostIo {
        fn operation(&self, read: bool) -> HostOperationId {
            self.operations
                .lock()
                .iter()
                .find_map(|(id, operation)| match (read, operation) {
                    (true, TestOperation::Read { .. }) | (false, TestOperation::Write { .. }) => {
                        Some(*id)
                    }
                    _ => None,
                })
                .expect("operation was not submitted")
        }

        fn write_source(&self, operation: HostOperationId) -> Vec<u8> {
            let operations = self.operations.lock();
            let TestOperation::Write { source, .. } = operations.get(&operation).unwrap() else {
                panic!("operation is not a write");
            };
            source.clone()
        }

        fn read_capacity(&self, operation: HostOperationId) -> usize {
            let operations = self.operations.lock();
            let TestOperation::Read { capacity, .. } = operations.get(&operation).unwrap() else {
                panic!("operation is not a read");
            };
            *capacity
        }

        fn complete_read(&self, operation: HostOperationId, data: Vec<u8>) {
            let mut operations = self.operations.lock();
            let TestOperation::Read { result, .. } = operations.get_mut(&operation).unwrap() else {
                panic!("operation is not a read");
            };
            *result = Some(Ok(data));
        }

        fn complete_write(&self, operation: HostOperationId) {
            let mut operations = self.operations.lock();
            let TestOperation::Write { result, .. } = operations.get_mut(&operation).unwrap()
            else {
                panic!("operation is not a write");
            };
            *result = Some(Ok(()));
        }

        fn fail_write(&self, operation: HostOperationId) {
            let mut operations = self.operations.lock();
            let TestOperation::Write { result, .. } = operations.get_mut(&operation).unwrap()
            else {
                panic!("operation is not a write");
            };
            *result = Some(Err(io::Error::other("write failed")));
        }
    }

    impl HostSocketIo for TestHostIo {
        fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()> {
            self.operations.lock().remove(&operation);
            self.cancelled.lock().push(operation);
            Ok(())
        }

        fn close(&self, handle: HostSocketHandle) -> io::Result<()> {
            self.closed.lock().insert(handle);
            Ok(())
        }
    }

    impl HostTcpIo for TestHostIo {
        fn submit_read(
            &self,
            _handle: HostSocketHandle,
            operation: HostOperationId,
            capacity: usize,
        ) -> io::Result<()> {
            self.operations.lock().insert(
                operation,
                TestOperation::Read {
                    capacity,
                    result: None,
                },
            );
            Ok(())
        }

        fn take_read(&self, operation: HostOperationId) -> Poll<io::Result<Vec<u8>>> {
            if self.notify_during_take.swap(false, Ordering::SeqCst) {
                self.runtime.lock().as_ref().unwrap().notify_completions();
                return Poll::Pending;
            }
            let mut operations = self.operations.lock();
            let Some(TestOperation::Read { result, .. }) = operations.get_mut(&operation) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "read operation is missing",
                )));
            };
            let Some(result) = result.take() else {
                return Poll::Pending;
            };
            operations.remove(&operation);
            Poll::Ready(result)
        }

        fn submit_write(
            &self,
            _handle: HostSocketHandle,
            operation: HostOperationId,
            source: &[u8],
        ) -> io::Result<()> {
            self.operations.lock().insert(
                operation,
                TestOperation::Write {
                    source: source.to_vec(),
                    result: None,
                },
            );
            Ok(())
        }

        fn take_write(&self, operation: HostOperationId) -> Poll<io::Result<()>> {
            let mut operations = self.operations.lock();
            let Some(TestOperation::Write { result, .. }) = operations.get_mut(&operation) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "write operation is missing",
                )));
            };
            let Some(result) = result.take() else {
                return Poll::Pending;
            };
            operations.remove(&operation);
            Poll::Ready(result)
        }
    }

    fn test_stream(io: Arc<TestHostIo>) -> (HostSocketRuntime, HostTcpStream) {
        let runtime = HostSocketRuntime::new();
        *io.runtime.lock() = Some(runtime.clone());
        let stream = runtime.tcp_stream(
            io,
            HostSocketHandle(7),
            "192.0.2.1:10000".parse().unwrap(),
            "192.0.2.2:11013".parse().unwrap(),
            Some("host-test".to_owned()),
        );
        (runtime, stream)
    }

    #[tokio::test]
    async fn pending_completions_wake_reads_and_apply_write_backpressure() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, stream) = test_stream(io.clone());
        assert_eq!(stream.transport_label(), Some("host-test"));
        let (mut reader, mut writer) = tokio::io::split(stream);

        let read_task = tokio::spawn(async move {
            let mut data = [0_u8; 3];
            reader.read_exact(&mut data).await.unwrap();
            data
        });
        tokio::task::yield_now().await;
        let read_operation = io.operation(true);
        io.complete_read(read_operation, b"abc".to_vec());
        runtime.notify_completions();
        assert_eq!(read_task.await.unwrap(), *b"abc");

        let write_task = tokio::spawn(async move {
            writer.write_all(b"one").await.unwrap();
            writer.write_all(b"two").await.unwrap();
            writer.shutdown().await.unwrap();
        });
        tokio::task::yield_now().await;
        let first_write = io.operation(false);
        assert_eq!(io.write_source(first_write), b"one");
        io.complete_write(first_write);
        runtime.notify_completions();
        tokio::task::yield_now().await;
        let second_write = io.operation(false);
        assert_ne!(second_write, first_write);
        assert_eq!(io.write_source(second_write), b"two");
        io.complete_write(second_write);
        runtime.notify_completions();
        write_task.await.unwrap();

        assert!(io.closed.lock().contains(&HostSocketHandle(7)));
    }

    #[tokio::test]
    async fn small_reads_submit_one_bounded_read_ahead_operation() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        let mut first = [0_u8; 1];
        let mut read = Box::pin(stream.read(&mut first));
        assert!(futures::poll!(&mut read).is_pending());

        let operation = io.operation(true);
        assert_eq!(io.read_capacity(operation), HOST_TCP_READ_CAPACITY);
        io.complete_read(operation, b"abc".to_vec());
        runtime.notify_completions();
        assert_eq!(read.await.unwrap(), 1);
        assert_eq!(&first, b"a");

        let mut remainder = [0_u8; 2];
        stream.read_exact(&mut remainder).await.unwrap();
        assert_eq!(&remainder, b"bc");
    }

    #[tokio::test]
    async fn vectored_write_submits_one_ordered_host_operation() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        assert!(stream.is_write_vectored());

        let buffers = [IoSlice::new(b"one"), IoSlice::new(b"two")];
        assert_eq!(stream.write_vectored(&buffers).await.unwrap(), 6);
        let operation = io.operation(false);
        assert_eq!(io.write_source(operation), b"onetwo");

        io.complete_write(operation);
        runtime.notify_completions();
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_read_keeps_owned_completion_remainder() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        let mut large = [0_u8; 4];
        let mut first_read = Box::pin(stream.read(&mut large));
        assert!(futures::poll!(&mut first_read).is_pending());
        drop(first_read);

        let operation = io.operation(true);
        io.complete_read(operation, b"abcd".to_vec());
        runtime.notify_completions();
        let mut first = [0_u8; 1];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"a");
        let mut remainder = [0_u8; 3];
        stream.read_exact(&mut remainder).await.unwrap();
        assert_eq!(&remainder, b"bcd");
    }

    #[tokio::test]
    async fn empty_read_completion_reports_eof() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        let read_task = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            stream.read(&mut byte).await.unwrap()
        });
        tokio::task::yield_now().await;
        let operation = io.operation(true);
        io.complete_read(operation, Vec::new());
        runtime.notify_completions();

        assert_eq!(read_task.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn shutdown_closes_handle_after_buffered_write_error() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        stream.write_all(b"data").await.unwrap();
        let operation = io.operation(false);
        io.fail_write(operation);
        runtime.notify_completions();

        let error = stream.shutdown().await.unwrap_err();
        assert_eq!(error.to_string(), "write failed");
        assert!(io.closed.lock().contains(&HostSocketHandle(7)));
    }

    #[tokio::test]
    async fn completion_between_poll_and_registration_is_not_lost() {
        let io = Arc::new(TestHostIo::default());
        let (_runtime, mut stream) = test_stream(io.clone());
        let operation = {
            let mut byte = [0_u8; 1];
            let mut read = Box::pin(stream.read(&mut byte));
            assert!(futures::poll!(&mut read).is_pending());
            io.operation(true)
        };
        io.complete_read(operation, b"x".to_vec());
        io.notify_during_take.store(true, Ordering::SeqCst);

        let mut byte = [0_u8; 1];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_exact(&mut byte),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&byte, b"x");
    }

    #[tokio::test]
    async fn dropping_pending_stream_removes_waker_cancels_and_closes() {
        let io = Arc::new(TestHostIo::default());
        let (runtime, mut stream) = test_stream(io.clone());
        let read_task = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            let _ = stream.read(&mut byte).await;
        });
        tokio::task::yield_now().await;
        let operation = io.operation(true);
        assert_eq!(runtime.inner.wakers.len(), 1);
        read_task.abort();
        let _ = read_task.await;

        assert_eq!(runtime.inner.wakers.len(), 0);
        assert_eq!(*io.cancelled.lock(), vec![operation]);
        assert!(io.closed.lock().contains(&HostSocketHandle(7)));
    }

    #[test]
    fn shared_host_io_receives_unique_operation_ids() {
        let runtime_a = HostSocketRuntime::new();
        let runtime_b = HostSocketRuntime::new();
        assert_ne!(runtime_a.next_operation(), runtime_b.next_operation());
    }
}
