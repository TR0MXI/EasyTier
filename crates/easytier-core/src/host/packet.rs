use std::{fmt, io, sync::Arc, task::Poll};

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::packet::{ZCPacket, ZCPacketType};

use super::socket::{HostOperationId, HostSocketRuntime};

/// 在宿主边界移交所有权的原始 IP 包。核心管理底层缓冲区和首部预留空间。原生适配器可直接移动包，ABI 适配器可在复制前借用 [`Self::payload`]。
pub struct HostPacket {
    inner: ZCPacket,
}

pub(crate) type HostPacketSender = mpsc::Sender<HostPacket>;

/// 实例出站包的有界接收端。宿主在整个实例生命周期内持有它，队列保留核心的背压约束。
pub struct HostPacketReceiver {
    receiver: mpsc::Receiver<HostPacket>,
}

impl HostPacketReceiver {
    /// 包装宿主自己的有界队列，用于从进程内包输出端接收具有所有权的 [`HostPacket`]。
    pub fn new(receiver: mpsc::Receiver<HostPacket>) -> Self {
        Self { receiver }
    }

    /// 等待接收下一个 IP 数据包。
    pub async fn recv(&mut self) -> Option<HostPacket> {
        self.receiver.recv().await
    }

    /// 批量接收最多 `limit` 个 IP 数据包。
    pub async fn recv_many(&mut self, buffer: &mut Vec<HostPacket>, limit: usize) -> usize {
        self.receiver.recv_many(buffer, limit).await
    }
}

pub(crate) fn host_packet_channel() -> (HostPacketSender, HostPacketReceiver) {
    let (sender, receiver) = mpsc::channel(256);
    (sender, HostPacketReceiver::new(receiver))
}

impl HostPacket {
    /// 将原始 IP 字节复制到核心缓冲区。原生 TUN 设备可用 [`Self::from_tun_packet`] 直接移交所有权。
    pub fn copy_from_payload(payload: &[u8]) -> Self {
        Self {
            inner: ZCPacket::new_with_payload(payload),
        }
    }

    /// 接管从原生 TUN 设备读取的数据包。
    pub fn from_tun_packet(packet: ZCPacket) -> Self {
        debug_assert_eq!(packet.packet_type(), ZCPacketType::NIC);
        Self { inner: packet }
    }

    /// 借用数据包的有效载荷。
    pub fn payload(&self) -> &[u8] {
        self.inner.payload()
    }

    /// 返回有效载荷的字节数。
    pub fn len(&self) -> usize {
        self.inner.payload_len()
    }

    /// 判断数据包是否为空。
    pub fn is_empty(&self) -> bool {
        self.inner.payload().is_empty()
    }

    /// 将包移交给原生 TUN 适配器。移交前清除核心首部并保留载荷偏移，写入方可以复用预留空间填充设备帧头。
    pub fn into_tun_packet(mut self) -> ZCPacket {
        let payload_offset = self.inner.payload_offset();
        self.inner.mut_inner()[..payload_offset].fill(0);
        self.inner
    }

    pub(crate) fn from_core_packet(packet: ZCPacket) -> Self {
        Self { inner: packet }
    }

    pub(crate) fn into_core_packet(self) -> ZCPacket {
        self.inner
    }
}

impl fmt::Debug for HostPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostPacket")
            .field("len", &self.len())
            .finish()
    }
}

/// 同步尝试向宿主写入数据包的结果。
pub enum PacketSinkTryWriteResult {
    /// 数据包已被宿主同步接管。
    Written,
    /// 宿主当前不可写，归还数据包供异步路径等待发送。
    WouldBlock(HostPacket),
}

/// 接收从组网发出的 IP 包并接管其所有权。宿主决定将包交给 TUN、Go 回调或其他后端。
#[async_trait]
pub trait PacketSink: Send + Sync + 'static {
    /// 同步快路径：队列未满或底层可写时直接交付，避免每包异步装箱。
    fn try_write_packet(&self, packet: HostPacket) -> anyhow::Result<PacketSinkTryWriteResult> {
        Ok(PacketSinkTryWriteResult::WouldBlock(packet))
    }

    /// 将一个数据包写入宿主。
    async fn write_packet(&self, packet: HostPacket) -> anyhow::Result<()>;
}

#[async_trait]
impl PacketSink for mpsc::Sender<Vec<u8>> {
    fn try_write_packet(&self, packet: HostPacket) -> anyhow::Result<PacketSinkTryWriteResult> {
        match self.try_send(packet.payload().to_vec()) {
            Ok(()) => Ok(PacketSinkTryWriteResult::Written),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Ok(PacketSinkTryWriteResult::WouldBlock(packet))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(anyhow::anyhow!("packet sink channel is closed"))
            }
        }
    }

    async fn write_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        self.send(packet.payload().to_vec())
            .await
            .map_err(|_| anyhow::anyhow!("packet sink channel is closed"))
    }
}

/// 在原生进程内移交数据包所有权的队列适配器。
pub struct HostPacketChannelSink {
    sender: mpsc::Sender<HostPacket>,
}

impl HostPacketChannelSink {
    /// 将核心输出的数据包写入给定通道。
    pub fn new(sender: mpsc::Sender<HostPacket>) -> Self {
        Self { sender }
    }
}

#[async_trait]
impl PacketSink for HostPacketChannelSink {
    fn try_write_packet(&self, packet: HostPacket) -> anyhow::Result<PacketSinkTryWriteResult> {
        match self.sender.try_send(packet) {
            Ok(()) => Ok(PacketSinkTryWriteResult::Written),
            Err(mpsc::error::TrySendError::Full(packet)) => {
                Ok(PacketSinkTryWriteResult::WouldBlock(packet))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(anyhow::anyhow!("packet sink channel is closed"))
            }
        }
    }

    async fn write_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        self.sender
            .send(packet)
            .await
            .map_err(|_| anyhow::anyhow!("packet sink channel is closed"))
    }
}

/// 宿主侧数据包输出端的句柄。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostPacketSinkHandle(pub u64);

/// 宿主数据包输出接口。`try_write_packet` 返回成功前必须完整接管包的副本，返回 `WouldBlock` 时不得产生副作用。可写通知只表示可以重试。
pub trait HostPacketIo: Send + Sync + 'static {
    /// 尝试立即写入一个完整数据包。
    fn try_write_packet(&self, handle: HostPacketSinkHandle, packet: &[u8]) -> io::Result<()>;

    /// 提交等待输出端可写的操作。
    fn submit_write_ready(
        &self,
        handle: HostPacketSinkHandle,
        operation: HostOperationId,
    ) -> io::Result<()>;

    /// 轮询并取回可写通知。
    fn take_write_ready(&self, operation: HostOperationId) -> Poll<io::Result<()>>;

    /// 取消尚未取走的输出操作。
    fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()>;
}

/// 将宿主写入能力适配为数据包输出接口。
pub struct HostPacketSink<I>
where
    I: HostPacketIo,
{
    runtime: HostSocketRuntime,
    io: Arc<I>,
    handle: HostPacketSinkHandle,
}

impl<I> Clone for HostPacketSink<I>
where
    I: HostPacketIo,
{
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            io: self.io.clone(),
            handle: self.handle,
        }
    }
}

impl<I> HostPacketSink<I>
where
    I: HostPacketIo,
{
    /// 创建通过指定宿主句柄提交数据包的输出端。
    pub fn new(runtime: HostSocketRuntime, io: Arc<I>, handle: HostPacketSinkHandle) -> Self {
        Self {
            runtime,
            io,
            handle,
        }
    }

    async fn wait_writable(&self) -> io::Result<()> {
        self.runtime
            .run_operation(
                self.io.clone(),
                |io, operation| io.submit_write_ready(self.handle, operation),
                |io, operation| io.take_write_ready(operation),
                |io, operation| io.cancel_operation(operation),
            )
            .await
    }
}

#[async_trait]
impl<I> PacketSink for HostPacketSink<I>
where
    I: HostPacketIo,
{
    fn try_write_packet(&self, packet: HostPacket) -> anyhow::Result<PacketSinkTryWriteResult> {
        match self.io.try_write_packet(self.handle, packet.payload()) {
            Ok(()) => Ok(PacketSinkTryWriteResult::Written),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Ok(PacketSinkTryWriteResult::WouldBlock(packet))
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn write_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        loop {
            match self.io.try_write_packet(self.handle, packet.payload()) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait_writable().await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::*;

    #[derive(Default)]
    struct TestPacketState {
        writable: bool,
        packets: Vec<(HostPacketSinkHandle, Vec<u8>)>,
        waiters: HashMap<HostOperationId, bool>,
        cancelled: Vec<HostOperationId>,
    }

    #[derive(Default)]
    struct TestPacketIo {
        state: Mutex<TestPacketState>,
    }

    impl TestPacketIo {
        fn set_writable(&self) {
            let mut state = self.state.lock().unwrap();
            state.writable = true;
            for ready in state.waiters.values_mut() {
                *ready = true;
            }
        }

        fn waiter(&self) -> HostOperationId {
            *self.state.lock().unwrap().waiters.keys().next().unwrap()
        }
    }

    impl HostPacketIo for TestPacketIo {
        fn try_write_packet(&self, handle: HostPacketSinkHandle, packet: &[u8]) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            if !state.writable {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            state.writable = false;
            state.packets.push((handle, packet.to_vec()));
            Ok(())
        }

        fn submit_write_ready(
            &self,
            _handle: HostPacketSinkHandle,
            operation: HostOperationId,
        ) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            let ready = state.writable;
            state.waiters.insert(operation, ready);
            Ok(())
        }

        fn take_write_ready(&self, operation: HostOperationId) -> Poll<io::Result<()>> {
            let mut state = self.state.lock().unwrap();
            match state.waiters.get(&operation) {
                Some(true) => {
                    state.waiters.remove(&operation);
                    Poll::Ready(Ok(()))
                }
                Some(false) => Poll::Pending,
                None => Poll::Ready(Err(io::ErrorKind::NotFound.into())),
            }
        }

        fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.waiters.remove(&operation);
            state.cancelled.push(operation);
            Ok(())
        }
    }

    fn test_sink(
        writable: bool,
    ) -> (
        HostSocketRuntime,
        Arc<TestPacketIo>,
        HostPacketSink<TestPacketIo>,
    ) {
        let runtime = HostSocketRuntime::new();
        let io = Arc::new(TestPacketIo::default());
        io.state.lock().unwrap().writable = writable;
        let sink = HostPacketSink::new(runtime.clone(), io.clone(), HostPacketSinkHandle(41));
        (runtime, io, sink)
    }

    #[tokio::test]
    async fn admits_complete_packet_without_readiness_wait() {
        let (_runtime, io, sink) = test_sink(true);
        sink.write_packet(HostPacket::copy_from_payload(&[1, 2, 3, 4]))
            .await
            .unwrap();

        let state = io.state.lock().unwrap();
        assert_eq!(
            state.packets,
            vec![(HostPacketSinkHandle(41), vec![1, 2, 3, 4])]
        );
        assert!(state.waiters.is_empty());
    }

    #[tokio::test]
    async fn waits_for_capacity_then_admits_packet_once() {
        let (runtime, io, sink) = test_sink(false);
        let task = tokio::spawn(async move {
            sink.write_packet(HostPacket::copy_from_payload(&[5, 6, 7]))
                .await
        });
        tokio::task::yield_now().await;
        assert!(io.state.lock().unwrap().packets.is_empty());
        assert_eq!(runtime.inner.wakers.len(), 1);

        io.set_writable();
        runtime.notify_completions();
        task.await.unwrap().unwrap();

        let state = io.state.lock().unwrap();
        assert_eq!(
            state.packets,
            vec![(HostPacketSinkHandle(41), vec![5, 6, 7])]
        );
        assert!(state.waiters.is_empty());
        assert!(state.cancelled.is_empty());
        assert_eq!(runtime.inner.wakers.len(), 0);
    }

    #[tokio::test]
    async fn dropping_pending_waiter_removes_waker_and_host_state() {
        let (runtime, io, sink) = test_sink(false);
        let operation = {
            let mut write = Box::pin(sink.write_packet(HostPacket::copy_from_payload(&[7, 8])));
            assert!(futures::poll!(&mut write).is_pending());
            assert_eq!(runtime.inner.wakers.len(), 1);
            let operation = io.waiter();
            drop(write);
            operation
        };

        let state = io.state.lock().unwrap();
        assert!(state.packets.is_empty());
        assert!(state.waiters.is_empty());
        assert_eq!(state.cancelled, vec![operation]);
        assert_eq!(runtime.inner.wakers.len(), 0);
    }

    #[tokio::test]
    async fn dropping_ready_waiter_does_not_admit_packet() {
        let (runtime, io, sink) = test_sink(false);
        let operation = {
            let mut write = Box::pin(sink.write_packet(HostPacket::copy_from_payload(&[8, 9])));
            assert!(futures::poll!(&mut write).is_pending());
            let operation = io.waiter();
            io.set_writable();
            runtime.notify_completions();
            drop(write);
            operation
        };

        {
            let state = io.state.lock().unwrap();
            assert!(state.packets.is_empty());
            assert!(state.waiters.is_empty());
            assert_eq!(state.cancelled, vec![operation]);
        }
        sink.write_packet(HostPacket::copy_from_payload(&[8, 9]))
            .await
            .unwrap();
        assert_eq!(
            io.state.lock().unwrap().packets,
            vec![(HostPacketSinkHandle(41), vec![8, 9])]
        );
    }

    #[test]
    fn native_packet_round_trip_preserves_allocation_and_hides_headers() {
        let mut core_packet = ZCPacket::new_with_payload(b"owned payload");
        let payload_offset = core_packet.payload_offset();
        core_packet.mut_inner()[..payload_offset].fill(0xa5);
        let payload_pointer = core_packet.payload().as_ptr();

        let host_packet = HostPacket::from_core_packet(core_packet);
        assert_eq!(host_packet.payload().as_ptr(), payload_pointer);
        assert_eq!(host_packet.payload(), b"owned payload");

        let tun_packet = host_packet.into_tun_packet();
        assert_eq!(tun_packet.payload().as_ptr(), payload_pointer);
        assert_eq!(tun_packet.payload(), b"owned payload");
        assert!(
            tun_packet.inner()[..payload_offset]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn tun_packet_moves_into_core_without_copying_payload() {
        let tun_packet = ZCPacket::new_with_payload(b"from tun");
        let payload_pointer = tun_packet.payload().as_ptr();

        let host_packet = HostPacket::from_tun_packet(tun_packet);
        assert_eq!(host_packet.payload().as_ptr(), payload_pointer);
        let core_packet = host_packet.into_core_packet();

        assert_eq!(core_packet.payload().as_ptr(), payload_pointer);
        assert_eq!(core_packet.payload(), b"from tun");
    }
}
