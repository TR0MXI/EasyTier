use super::{
    device::BufferDevice,
    socket::TCP_LISTENER_MAX_PENDING,
    socket_allocator::{
        BufferSize, SocketAllocator, SocketHandle as OwnedSocketHandle, TCP_LISTENER_TIMEOUT,
        TCP_TIMEOUT,
    },
};
use futures::{FutureExt, SinkExt, StreamExt, stream::iter};
use parking_lot::{MappedMutexGuard, Mutex, MutexGuard};
use smoltcp::{
    iface::{
        Context, Interface, PollIngressSingleResult, PollResult, SocketHandle as SmolSocketHandle,
        SocketSet,
    },
    socket::{AnySocket, Socket, tcp},
    time::{Duration, Instant},
    wire::{
        IpAddress, IpEndpoint, IpProtocol, Ipv4Packet, Ipv6ExtHeader, Ipv6ExtHeaderRepr,
        Ipv6Packet, TcpPacket,
    },
};
use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    io,
    sync::Arc,
    task::{Context as TaskContext, Poll, Waker},
};
use tokio::{
    pin, select,
    sync::{Notify, mpsc},
};

use crate::StackTimer;

pub(crate) type BufferInterface = Arc<Mutex<Interface>>;
const MAX_BURST_SIZE: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TcpListenerId(u64);

struct TcpListenerEntry {
    id: TcpListenerId,
    local_endpoint: IpEndpoint,
    // 原始句柄由监听器持有，直到 accept 将其移交给 TcpStream。
    pending: Vec<SmolSocketHandle>,
    accept_waker: Option<Waker>,
}

#[derive(Default)]
struct TcpListenerRegistry {
    next_id: u64,
    entries: Vec<TcpListenerEntry>,
}

type SharedTcpListenerRegistry = Arc<Mutex<TcpListenerRegistry>>;

struct ClosingTcpSocket {
    handle: OwnedSocketHandle,
    deadline: Instant,
    _keep_alive: Box<dyn Send>,
}

pub(crate) struct Reactor {
    notify: Arc<Notify>,
    iface: BufferInterface,
    socket_allocator: SocketAllocator,
    tcp_listeners: SharedTcpListenerRegistry,
    closing_tcp: mpsc::UnboundedSender<ClosingTcpSocket>,
}

fn tcp_syn_endpoints(packet: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let (src_addr, dst_addr, payload) = match packet.first()? >> 4 {
        4 => {
            let packet = Ipv4Packet::new_checked(packet).ok()?;
            if packet.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddress::Ipv4(packet.src_addr()),
                IpAddress::Ipv4(packet.dst_addr()),
                packet.payload(),
            )
        }
        6 => {
            let packet = Ipv6Packet::new_checked(packet).ok()?;
            let mut next_header = packet.next_header();
            let mut payload = packet.payload();
            if next_header == IpProtocol::HopByHop {
                let header = Ipv6ExtHeader::new_checked(payload).ok()?;
                let repr = Ipv6ExtHeaderRepr::parse(&header).ok()?;
                next_header = repr.next_header;
                payload = &payload[repr.header_len() + repr.data.len()..];
            }
            if next_header != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddress::Ipv6(packet.src_addr()),
                IpAddress::Ipv6(packet.dst_addr()),
                payload,
            )
        }
        _ => return None,
    };
    let packet = TcpPacket::new_checked(payload).ok()?;
    if !packet.syn() || packet.ack() || packet.rst() || packet.fin() {
        return None;
    }
    Some((
        IpEndpoint::new(src_addr, packet.src_port()),
        IpEndpoint::new(dst_addr, packet.dst_port()),
    ))
}

fn rebuild_active_tcp_tuples(
    sockets: &SocketSet<'_>,
    active_tcp_tuples: &mut HashSet<(IpEndpoint, IpEndpoint)>,
) {
    active_tcp_tuples.clear();
    for (_, socket) in sockets.iter() {
        let Socket::Tcp(socket) = socket else {
            continue;
        };
        if socket.state() != smoltcp::socket::tcp::State::Closed
            && let (Some(remote), Some(local)) = (socket.remote_endpoint(), socket.local_endpoint())
        {
            active_tcp_tuples.insert((remote, local));
        }
    }
}

fn tcp_listener_connection_ready(state: tcp::State) -> bool {
    matches!(state, tcp::State::Established | tcp::State::CloseWait)
}

fn prepare_tcp_listener_socket(
    remote_endpoint: IpEndpoint,
    local_endpoint: IpEndpoint,
    listeners: &mut TcpListenerRegistry,
    sockets: &mut SocketSet<'static>,
    socket_allocator: &SocketAllocator,
    active_tcp_tuples: &mut HashSet<(IpEndpoint, IpEndpoint)>,
) -> bool {
    let Some(listener) = listeners
        .entries
        .iter_mut()
        .find(|listener| listener.local_endpoint == local_endpoint)
    else {
        return false;
    };
    if listener.pending.len() >= TCP_LISTENER_MAX_PENDING {
        return false;
    }
    if socket_allocator.take_tcp_tuples_dirty() {
        rebuild_active_tcp_tuples(sockets, active_tcp_tuples);
    }
    // 拒绝的 SYN 无需全局查找。待接队列已满时，重传包仍可匹配已有套接字，无需新建监听套接字。
    if active_tcp_tuples.contains(&(remote_endpoint, local_endpoint)) {
        return false;
    }
    // 此套接字仅用于当前包。若 smoltcp 未将其绑定到 SYN 的四元组，update_tcp_listeners 会将其移除。
    match socket_allocator.add_tcp_listener_socket(sockets, local_endpoint) {
        Ok(handle) => {
            listener.pending.push(handle);
            true
        }
        Err(error) => {
            tracing::error!(
                target: "easytier_core::gateway::smoltcp",
                ?error,
                ?local_endpoint,
                "failed to allocate TCP listener socket"
            );
            false
        }
    }
}

fn update_tcp_listeners(
    listeners: &mut TcpListenerRegistry,
    sockets: &mut SocketSet<'static>,
    socket_allocator: &SocketAllocator,
    aborted_closed: &mut HashSet<SmolSocketHandle>,
) -> Vec<Waker> {
    let mut wakers = Vec::new();
    for listener in &mut listeners.entries {
        let mut index = 0;
        let mut ready = false;
        while index < listener.pending.len() {
            let handle = listener.pending[index];
            let state = sockets.get::<tcp::Socket>(handle).state();
            if matches!(state, tcp::State::Closed | tcp::State::Listen) {
                listener.pending.swap_remove(index);
                aborted_closed.remove(&handle);
                socket_allocator.remove_tcp_socket(sockets, handle);
                continue;
            }
            if tcp_listener_connection_ready(state) {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if socket.timeout() == Some(TCP_LISTENER_TIMEOUT) {
                    socket.set_timeout(Some(TCP_TIMEOUT));
                }
                ready = true;
            }
            index += 1;
        }
        if ready && let Some(waker) = listener.accept_waker.take() {
            wakers.push(waker);
        }
    }
    wakers
}

struct ReactorSockets {
    allocator: SocketAllocator,
    listeners: SharedTcpListenerRegistry,
    closing: mpsc::UnboundedReceiver<ClosingTcpSocket>,
}

async fn run<T: StackTimer>(
    mut async_iface: impl super::device::AsyncDevice,
    iface: BufferInterface,
    mut device: BufferDevice,
    sockets: ReactorSockets,
    notify: Arc<Notify>,
    stopper: Arc<Notify>,
    sleep: impl FnOnce(std::time::Duration) -> T,
) -> io::Result<()> {
    let ReactorSockets {
        allocator: socket_allocator,
        listeners: tcp_listeners,
        closing: mut closing_tcp,
    } = sockets;
    let default_timeout = Duration::from_secs(60);
    let timer = sleep(default_timeout.into());
    let max_burst_size = async_iface
        .capabilities()
        .max_burst_size
        .unwrap_or(MAX_BURST_SIZE);
    let mut sends = VecDeque::with_capacity(max_burst_size);
    let mut recv_buf = VecDeque::with_capacity(max_burst_size);
    let mut ingress_open = true;
    let mut closing = Vec::<ClosingTcpSocket>::new();
    let mut closed = Vec::new();
    let mut active_tcp_tuples = HashSet::<(IpEndpoint, IpEndpoint)>::new();
    let mut aborted_closed = HashSet::<SmolSocketHandle>::new();
    pin!(timer);

    loop {
        device.swap_send_queue(&mut sends);

        async_iface
            .send_all(&mut iter(sends.drain(..)).map(Ok))
            .await?;
        // 保留路由及协议栈租约直到最后一个协议包离开设备队列。在套接字集合锁外释放句柄。
        closed.clear();
        while let Ok(socket) = closing_tcp.try_recv() {
            closing.push(socket);
        }

        if recv_buf.is_empty() && device.need_wait() {
            let start = Instant::now();
            let mut deadline = {
                iface
                    .lock()
                    .poll_delay(start, &socket_allocator.sockets().lock())
                    .unwrap_or(default_timeout)
            };
            for socket in &closing {
                deadline = deadline.min(if socket.deadline <= start {
                    Duration::ZERO
                } else {
                    socket.deadline - start
                });
            }

            if deadline != Duration::ZERO {
                timer.as_mut().reset_after(deadline.into());
                select! {
                    _ = &mut timer => {},
                    packet = async_iface.next(), if ingress_open => match packet {
                        Some(packet) => recv_buf.push_back(packet?),
                        None => ingress_open = false,
                    },
                    _ = notify.notified() => {}
                    Some(socket) = closing_tcp.recv() => closing.push(socket),
                    _ = stopper.notified() => break,
                };
            }

            while ingress_open && recv_buf.len() < max_burst_size {
                match async_iface.next().now_or_never() {
                    Some(Some(packet)) => recv_buf.push_back(packet?),
                    Some(None) => ingress_open = false,
                    None => break,
                }
            }
        }

        let now = Instant::now();
        let mut iface = iface.lock();
        let mut listeners = tcp_listeners.lock();
        let mut sockets = socket_allocator.sockets().lock();
        let recv_count = device.available_recv_queue().min(recv_buf.len());
        let mut listener_wakers = Vec::new();
        let mut state_changed = false;
        for packet in recv_buf.drain(..recv_count) {
            let syn_endpoints = if listeners.entries.is_empty() {
                None
            } else {
                tcp_syn_endpoints(&packet)
            };
            let listener_socket_added =
                if let Some((remote_endpoint, local_endpoint)) = syn_endpoints {
                    // 提供通用监听套接字前推进计时器、回收过期待接套接字，并保持数据包顺序。
                    if iface.poll(now, &mut device, &mut sockets) == PollResult::SocketStateChanged
                    {
                        state_changed = true;
                    }
                    listener_wakers.extend(update_tcp_listeners(
                        &mut listeners,
                        &mut sockets,
                        &socket_allocator,
                        &mut aborted_closed,
                    ));
                    prepare_tcp_listener_socket(
                        remote_endpoint,
                        local_endpoint,
                        &mut listeners,
                        &mut sockets,
                        &socket_allocator,
                        &mut active_tcp_tuples,
                    )
                } else {
                    false
                };
            device.push_recv_queue(std::iter::once(packet));
            if listener_socket_added {
                // 在分派下一包前，将通用监听套接字绑定到当前 SYN。
                if iface.poll_ingress_single(now, &mut device, &mut sockets)
                    == PollIngressSingleResult::SocketStateChanged
                {
                    state_changed = true;
                }
                listener_wakers.extend(update_tcp_listeners(
                    &mut listeners,
                    &mut sockets,
                    &socket_allocator,
                    &mut aborted_closed,
                ));
                if let Some(endpoints) = syn_endpoints {
                    active_tcp_tuples.insert(endpoints);
                }
            }
        }

        if iface.poll(now, &mut device, &mut sockets) == PollResult::SocketStateChanged {
            state_changed = true;
        }
        if !listeners.entries.is_empty() {
            listener_wakers.extend(update_tcp_listeners(
                &mut listeners,
                &mut sockets,
                &socket_allocator,
                &mut aborted_closed,
            ));
        }

        if !closing.is_empty() {
            if prepare_tcp_close(now, &closing, &mut sockets)
                && iface.poll(now, &mut device, &mut sockets) == PollResult::SocketStateChanged
            {
                state_changed = true;
            }
            let mut index = 0;
            while index < closing.len() {
                let handle = *closing[index].handle;
                let socket = sockets.get::<tcp::Socket>(handle);
                // Closed 状态仍可能需要发送 RST。TIME-WAIT 状态也须保留，以确认对端重传的 FIN。
                if socket.state() == tcp::State::Closed && socket.remote_endpoint().is_none() {
                    aborted_closed.remove(&handle);
                    closed.push(closing.swap_remove(index));
                } else {
                    index += 1;
                }
            }
        }

        // 仅在存在 TCP 套接字且本轮状态有变化时扫描已关闭连接并唤醒一次，避免每轮全量遍历。
        if state_changed && socket_allocator.tcp_socket_count() > 0 {
            let mut any_closed = false;
            for (handle, socket) in sockets.iter_mut() {
                if let Socket::Tcp(tcp) = socket
                    && tcp.state() == smoltcp::socket::tcp::State::Closed
                    && aborted_closed.insert(handle)
                {
                    tcp.abort();
                    any_closed = true;
                }
            }
            if any_closed {
                socket_allocator.mark_tcp_tuples_dirty();
            }
        } else if !aborted_closed.is_empty() && socket_allocator.tcp_socket_count() == 0 {
            aborted_closed.clear();
        }
        drop(sockets);
        drop(listeners);
        drop(iface);
        for waker in listener_wakers {
            waker.wake();
        }
    }

    Ok(())
}

fn prepare_tcp_close(
    now: Instant,
    closing: &[ClosingTcpSocket],
    sockets: &mut SocketSet<'static>,
) -> bool {
    let mut changed = false;
    for entry in closing {
        let socket = sockets.get_mut::<tcp::Socket>(*entry.handle);
        // 应用读取端已释放，保持接收窗口打开，避免对端因排队数据未发完而无法发送 FIN。
        if socket.can_recv() {
            let _ = socket.recv(|data| (data.len(), ()));
            changed = true;
        }
        // 常规 TCP 空闲超时可被 ACK 延长；应用资源释放后应使用绝对清理期限。
        if now >= entry.deadline && socket.state() != tcp::State::Closed {
            socket.abort();
            changed = true;
        }
    }
    changed
}

impl Reactor {
    pub fn new<T: StackTimer>(
        async_device: impl super::device::AsyncDevice,
        iface: Interface,
        device: BufferDevice,
        buffer_size: BufferSize,
        stopper: Arc<Notify>,
        sleep: impl FnOnce(std::time::Duration) -> T + Send,
    ) -> (Self, impl Future<Output = io::Result<()>> + Send) {
        let iface = Arc::new(Mutex::new(iface));
        let notify = Arc::new(Notify::new());
        let socket_allocator = SocketAllocator::new(buffer_size);
        let tcp_listeners = Arc::new(Mutex::new(TcpListenerRegistry::default()));
        let (closing_tx, closing_rx) = mpsc::unbounded_channel();
        let fut = run(
            async_device,
            iface.clone(),
            device,
            ReactorSockets {
                allocator: socket_allocator.clone(),
                listeners: tcp_listeners.clone(),
                closing: closing_rx,
            },
            notify.clone(),
            stopper,
            sleep,
        );

        (
            Reactor {
                notify,
                iface,
                socket_allocator,
                tcp_listeners,
                closing_tcp: closing_tx,
            },
            fut,
        )
    }
    pub fn get_socket<T: AnySocket<'static>>(
        &self,
        handle: SmolSocketHandle,
    ) -> MappedMutexGuard<'_, T> {
        MutexGuard::map(
            self.socket_allocator.sockets().lock(),
            |sockets: &mut smoltcp::iface::SocketSet<'_>| sockets.get_mut::<T>(handle),
        )
    }
    pub(super) fn close_tcp(
        &self,
        handle: OwnedSocketHandle,
        keep_alive: Box<dyn Send>,
        deadline: Instant,
    ) {
        self.get_socket::<tcp::Socket>(*handle).close();
        // 接收端和正在关闭的套接字由 run 持有，停止事件循环即可释放，不需要另建清理任务。
        let _ = self.closing_tcp.send(ClosingTcpSocket {
            handle,
            deadline,
            _keep_alive: keep_alive,
        });
    }
    pub fn context(&self) -> MappedMutexGuard<'_, Context> {
        MutexGuard::map(self.iface.lock(), |iface| iface.context())
    }
    pub fn socket_allocator(&self) -> &SocketAllocator {
        &self.socket_allocator
    }
    pub(super) fn register_tcp_listener(
        &self,
        local_endpoint: IpEndpoint,
    ) -> io::Result<TcpListenerId> {
        let mut listeners = self.tcp_listeners.lock();
        if listeners
            .entries
            .iter()
            .any(|listener| listener.local_endpoint == local_endpoint)
        {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let id = TcpListenerId(listeners.next_id);
        listeners.next_id += 1;
        listeners.entries.push(TcpListenerEntry {
            id,
            local_endpoint,
            pending: Vec::new(),
            accept_waker: None,
        });
        Ok(id)
    }
    pub(super) fn poll_tcp_accept(
        &self,
        id: TcpListenerId,
        cx: &TaskContext<'_>,
    ) -> Poll<io::Result<(OwnedSocketHandle, IpEndpoint, IpEndpoint)>> {
        let mut listeners = self.tcp_listeners.lock();
        let Some(listener) = listeners
            .entries
            .iter_mut()
            .find(|listener| listener.id == id)
        else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let mut sockets = self.socket_allocator.sockets().lock();
        let mut index = 0;
        while index < listener.pending.len() {
            let handle = listener.pending[index];
            let (state, endpoints) = {
                let socket = sockets.get::<tcp::Socket>(handle);
                (
                    socket.state(),
                    (socket.remote_endpoint(), socket.local_endpoint()),
                )
            };
            if matches!(state, tcp::State::Closed | tcp::State::Listen) {
                listener.pending.swap_remove(index);
                self.socket_allocator.remove_tcp_socket(&mut sockets, handle);
                continue;
            }
            if tcp_listener_connection_ready(state) {
                let handle = listener.pending.swap_remove(index);
                let (Some(remote_endpoint), Some(local_endpoint)) = endpoints else {
                    self.socket_allocator.remove_tcp_socket(&mut sockets, handle);
                    return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
                };
                drop(sockets);
                drop(listeners);
                return Poll::Ready(Ok((
                    self.socket_allocator.own_socket(handle),
                    remote_endpoint,
                    local_endpoint,
                )));
            }
            index += 1;
        }
        if listener
            .accept_waker
            .as_ref()
            .is_none_or(|waker| !waker.will_wake(cx.waker()))
        {
            listener.accept_waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
    pub(super) fn unregister_tcp_listener(&self, id: TcpListenerId) {
        let mut listeners = self.tcp_listeners.lock();
        let Some(index) = listeners
            .entries
            .iter()
            .position(|listener| listener.id == id)
        else {
            return;
        };
        let listener = listeners.entries.swap_remove(index);
        let mut sockets = self.socket_allocator.sockets().lock();
        for handle in listener.pending {
            self.socket_allocator.remove_tcp_socket(&mut sockets, handle);
        }
    }
    #[cfg(test)]
    pub(super) fn tcp_listener_handles(&self, id: TcpListenerId) -> Vec<SmolSocketHandle> {
        self.tcp_listeners
            .lock()
            .entries
            .iter()
            .find(|listener| listener.id == id)
            .map(|listener| listener.pending.clone())
            .unwrap_or_default()
    }
    pub fn notify(&self) {
        // WASI 由外部驱动，套接字入队后运行时可能立即挂起。事件循环尚未进入 select 时须保留一次通知，notify_waiters 会丢失这次唤醒。
        self.notify.notify_one();
    }
    pub fn iface(&self) -> &BufferInterface {
        &self.iface
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        for (_, socket) in self.socket_allocator.sockets().lock().iter_mut() {
            if let Socket::Tcp(tcp) = socket {
                tcp.close()
            }
        }
    }
}
