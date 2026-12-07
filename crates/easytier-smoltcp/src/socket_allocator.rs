use parking_lot::Mutex;
use smoltcp::{
    iface::{SocketHandle as InnerSocketHandle, SocketSet},
    socket::{tcp, udp},
    time::Duration,
    wire::IpEndpoint,
};
use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(super) const TCP_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const TCP_LISTENER_TIMEOUT: Duration = Duration::from_secs(5);

/// 指定套接字缓冲区的容量。
#[derive(Debug, Clone, Copy)]
pub struct BufferSize {
    /// TCP 接收容量，单位字节。
    pub tcp_rx_size: usize,
    /// TCP 发送容量，单位字节。
    pub tcp_tx_size: usize,

    /// UDP 接收容量，单位字节。
    pub udp_rx_size: usize,
    /// UDP 发送容量，单位字节。
    pub udp_tx_size: usize,
    /// UDP 接收队列的数据报槽位数。
    pub udp_rx_meta_size: usize,
    /// UDP 发送队列的数据报槽位数。
    pub udp_tx_meta_size: usize,
    /// TCP 延迟 ACK 时长；`None` 表示禁用延迟 ACK（适用于本地回环代理栈）。
    pub tcp_ack_delay: Option<Duration>,
}

impl Default for BufferSize {
    fn default() -> Self {
        BufferSize {
            tcp_rx_size: 8192,
            tcp_tx_size: 8192,

            udp_rx_size: 8192,
            udp_tx_size: 8192,
            udp_rx_meta_size: 32,
            udp_tx_meta_size: 32,
            tcp_ack_delay: Some(Duration::from_millis(10)),
        }
    }
}

type SharedSocketSet = Arc<Mutex<SocketSet<'static>>>;

#[derive(Clone)]
pub struct SocketAllocator {
    sockets: SharedSocketSet,
    buffer_size: BufferSize,
    tcp_socket_count: Arc<AtomicUsize>,
    tcp_tuples_dirty: Arc<AtomicBool>,
}

impl SocketAllocator {
    pub(crate) fn new(buffer_size: BufferSize) -> SocketAllocator {
        let sockets = Arc::new(Mutex::new(SocketSet::new(Vec::new())));
        SocketAllocator {
            sockets,
            buffer_size,
            tcp_socket_count: Arc::new(AtomicUsize::new(0)),
            tcp_tuples_dirty: Arc::new(AtomicBool::new(false)),
        }
    }
    pub(crate) fn sockets(&self) -> &SharedSocketSet {
        &self.sockets
    }
    pub(crate) fn tcp_socket_count(&self) -> usize {
        self.tcp_socket_count.load(Ordering::Acquire)
    }
    pub(crate) fn mark_tcp_tuples_dirty(&self) {
        self.tcp_tuples_dirty.store(true, Ordering::Release);
    }
    pub(crate) fn take_tcp_tuples_dirty(&self) -> bool {
        self.tcp_tuples_dirty.swap(false, Ordering::AcqRel)
    }
    pub fn new_tcp_socket(&self) -> SocketHandle {
        let mut set = self.sockets.lock();
        let handle = set.add(self.alloc_tcp_socket());
        self.tcp_socket_count.fetch_add(1, Ordering::Release);
        self.tcp_tuples_dirty.store(true, Ordering::Release);
        SocketHandle::new_tcp(
            handle,
            self.sockets.clone(),
            self.tcp_socket_count.clone(),
            self.tcp_tuples_dirty.clone(),
        )
    }
    pub(super) fn add_tcp_listener_socket(
        &self,
        sockets: &mut SocketSet<'static>,
        local_endpoint: IpEndpoint,
    ) -> Result<InnerSocketHandle, tcp::ListenError> {
        let mut socket = self.alloc_tcp_socket();
        socket.set_timeout(Some(TCP_LISTENER_TIMEOUT));
        socket.listen(local_endpoint)?;
        self.tcp_socket_count.fetch_add(1, Ordering::Release);
        self.tcp_tuples_dirty.store(true, Ordering::Release);
        Ok(sockets.add(socket))
    }
    pub(super) fn remove_tcp_socket(
        &self,
        sockets: &mut SocketSet<'static>,
        handle: InnerSocketHandle,
    ) {
        sockets.remove(handle);
        self.tcp_socket_count.fetch_sub(1, Ordering::Release);
        self.tcp_tuples_dirty.store(true, Ordering::Release);
    }
    pub(super) fn own_socket(&self, handle: InnerSocketHandle) -> SocketHandle {
        SocketHandle::new_tcp(
            handle,
            self.sockets.clone(),
            self.tcp_socket_count.clone(),
            self.tcp_tuples_dirty.clone(),
        )
    }
    fn alloc_tcp_socket(&self) -> tcp::Socket<'static> {
        let rx_buffer = tcp::SocketBuffer::new(vec![0; self.buffer_size.tcp_rx_size]);
        let tx_buffer = tcp::SocketBuffer::new(vec![0; self.buffer_size.tcp_tx_size]);
        let mut tcp = tcp::Socket::new(rx_buffer, tx_buffer);
        tcp.set_nagle_enabled(false);
        tcp.set_ack_delay(self.buffer_size.tcp_ack_delay);
        tcp.set_keep_alive(Some(Duration::from_secs(10)));
        tcp.set_timeout(Some(TCP_TIMEOUT));

        tcp
    }

    pub fn new_udp_socket(&self) -> SocketHandle {
        let mut set = self.sockets.lock();
        let handle = set.add(self.alloc_udp_socket());
        SocketHandle::new_udp(handle, self.sockets.clone())
    }

    fn alloc_udp_socket(&self) -> udp::Socket<'static> {
        let rx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.buffer_size.udp_rx_meta_size],
            vec![0; self.buffer_size.udp_rx_size],
        );
        let tx_buffer = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.buffer_size.udp_tx_meta_size],
            vec![0; self.buffer_size.udp_tx_size],
        );

        udp::Socket::new(rx_buffer, tx_buffer)
    }
}

pub struct SocketHandle {
    handle: InnerSocketHandle,
    sockets: SharedSocketSet,
    tcp_tracking: Option<(Arc<AtomicUsize>, Arc<AtomicBool>)>,
}

impl SocketHandle {
    fn new_tcp(
        handle: InnerSocketHandle,
        sockets: SharedSocketSet,
        tcp_socket_count: Arc<AtomicUsize>,
        tcp_tuples_dirty: Arc<AtomicBool>,
    ) -> SocketHandle {
        SocketHandle {
            handle,
            sockets,
            tcp_tracking: Some((tcp_socket_count, tcp_tuples_dirty)),
        }
    }

    fn new_udp(handle: InnerSocketHandle, sockets: SharedSocketSet) -> SocketHandle {
        SocketHandle {
            handle,
            sockets,
            tcp_tracking: None,
        }
    }
}

impl Drop for SocketHandle {
    fn drop(&mut self) {
        let mut iface = self.sockets.lock();
        iface.remove(self.handle);
        if let Some((count, dirty)) = &self.tcp_tracking {
            count.fetch_sub(1, Ordering::Release);
            dirty.store(true, Ordering::Release);
        }
    }
}

impl Deref for SocketHandle {
    type Target = InnerSocketHandle;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

impl DerefMut for SocketHandle {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}
