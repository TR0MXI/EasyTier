// 主要代码源自 https://github.com/spacemeowx2/tokio-smoltcp

//! smoltcp 协议栈的异步接口。通过设备移交入站 IP 缓冲区，使用 Tokio 套接字接口访问栈内 TCP 和 UDP。
#![deny(missing_docs, clippy::too_many_arguments)]

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};

use device::BufferDevice;
use reactor::Reactor;
pub use smoltcp;

use std::{future::Future, pin::Pin, time::Duration};

use smoltcp::{
    iface::{Config, Interface},
    time::Instant,
    wire::{IpAddress, IpCidr},
};
pub use socket::{TcpListener, TcpStream, UdpSocket};
pub use socket_allocator::BufferSize;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;

/// 协议栈使用的异步网络设备。
pub mod channel_device;
/// 设备的输入输出契约。
pub mod device;
mod reactor;
mod socket;
mod socket_allocator;
/// 构造和读取用于协议栈测试的 TCP 数据包。
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

/// 可重复设置截止时间的休眠任务。反应器为整个栈复用同一个任务。
pub trait StackTimer: Future<Output = ()> + Send + 'static {
    /// 重新设置从现在起的等待时间。
    fn reset_after(self: Pin<&mut Self>, delay: Duration);
}

impl StackTimer for tokio::time::Sleep {
    fn reset_after(self: Pin<&mut Self>, delay: Duration) {
        self.reset(tokio::time::Instant::now() + delay);
    }
}

/// 创建 `Net` 时使用的网络配置。
#[non_exhaustive]
pub struct NetConfig {
    /// 设备介质、随机种子等 smoltcp 接口参数。
    pub interface_config: Config,
    /// 接口绑定的主机地址及前缀。
    pub ip_addr: IpCidr,
    /// 为各地址族配置的默认网关。
    pub gateway: Vec<IpAddress>,
    /// 新套接字的收发缓冲区容量。
    pub buffer_size: BufferSize,
}

impl NetConfig {
    /// 使用接口、地址及网关创建配置，缺省缓冲区容量由协议栈提供。
    pub fn new(
        interface_config: Config,
        ip_addr: IpCidr,
        gateway: Vec<IpAddress>,
        buffer_size: Option<BufferSize>,
    ) -> Self {
        Self {
            interface_config,
            ip_addr,
            gateway,
            buffer_size: buffer_size.unwrap_or_default(),
        }
    }
}

/// 协议栈的套接字创建与配置入口。释放 `Net` 时关闭全部套接字并停止协议栈。
pub struct Net {
    reactor: Arc<Reactor>,
    ip_addr: IpCidr,
    from_port: AtomicU16,
    stopper: Arc<Notify>,
    _fut: AbortOnDropHandle<io::Result<()>>,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net")
            .field("ip_addr", &self.ip_addr)
            .field("from_port", &self.from_port)
            .finish()
    }
}

impl Net {
    const EPHEMERAL_PORT_START: u16 = 10000;
    const EPHEMERAL_PORT_END: u16 = 60001;

    /// 创建网络协议栈。
    ///
    /// # Panics
    ///
    /// 设备的链路介质不受支持时触发 panic。
    pub fn new<D: device::AsyncDevice + 'static>(device: D, config: NetConfig) -> Net {
        Self::with_timer(device, config, tokio::time::sleep)
    }

    /// 创建网络协议栈，并在反应器运行时使用宿主提供的计时器。
    pub fn with_timer<D, T>(
        device: D,
        config: NetConfig,
        timer: impl FnOnce(Duration) -> T + Send + 'static,
    ) -> Net
    where
        D: device::AsyncDevice + 'static,
        T: StackTimer,
    {
        let mut buffer_device = BufferDevice::new(
            device.capabilities().clone(),
            device.tx_headroom(),
            device.tx_tailroom(),
        );
        let mut iface = Interface::new(config.interface_config, &mut buffer_device, Instant::now());
        let ip_addr = config.ip_addr;
        iface.update_ip_addrs(|ip_addrs| {
            ip_addrs.push(ip_addr).unwrap();
        });
        for gateway in config.gateway {
            match gateway {
                IpAddress::Ipv4(v4) => {
                    iface.routes_mut().add_default_ipv4_route(v4).unwrap();
                }
                IpAddress::Ipv6(v6) => {
                    iface.routes_mut().add_default_ipv6_route(v6).unwrap();
                }
            };
        }

        let stopper = Arc::new(Notify::new());
        let (reactor, fut) = Reactor::new(
            device,
            iface,
            buffer_device,
            config.buffer_size,
            stopper.clone(),
            timer,
        );

        Net {
            reactor: Arc::new(reactor),
            ip_addr: config.ip_addr,
            from_port: AtomicU16::new(Self::EPHEMERAL_PORT_START + 1),
            stopper,
            _fut: AbortOnDropHandle::new(tokio::spawn(fut)),
        }
    }
    fn next_port(port: u16) -> u16 {
        if port >= Self::EPHEMERAL_PORT_END {
            Self::EPHEMERAL_PORT_START
        } else {
            port + 1
        }
    }

    /// 领取下一个轮转的临时端口。
    pub fn get_port(&self) -> u16 {
        self.from_port
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |port| {
                Some(Self::next_port(port))
            })
            .unwrap()
    }
    /// 遍历每个临时端口一次，并发分配不会扰乱本次遍历。
    pub fn ephemeral_ports(&self) -> impl Iterator<Item = u16> {
        let start = self.get_port();
        std::iter::once(start).chain(
            (start + 1..=Self::EPHEMERAL_PORT_END)
                .chain(Self::EPHEMERAL_PORT_START..start)
                .inspect(|&port| {
                    // 跟随扫描进度，避免覆盖其他分配器已推进的位置。
                    let _ = self.from_port.compare_exchange(
                        port,
                        Self::next_port(port),
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }),
        )
    }

    /// 创建 TCP 监听器并绑定到指定地址。
    pub async fn tcp_bind(&self, addr: SocketAddr) -> io::Result<TcpListener> {
        let addr = self.set_address(addr);
        TcpListener::new(self.reactor.clone(), socket_addr_to_endpoint(addr)).await
    }
    /// 打开通向远端主机的 TCP 连接。
    pub async fn tcp_connect(&self, addr: SocketAddr, local_port: u16) -> io::Result<TcpStream> {
        TcpStream::connect(
            self.reactor.clone(),
            (self.ip_addr.address(), local_port).into(),
            socket_addr_to_endpoint(addr),
        )
        .await
    }

    /// 创建 UDP 套接字并尝试绑定到指定地址。
    pub async fn udp_bind(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        let addr = self.set_address(addr);
        UdpSocket::new(self.reactor.clone(), socket_addr_to_endpoint(addr)).await
    }

    fn set_address(&self, mut addr: SocketAddr) -> SocketAddr {
        if addr.ip().is_unspecified() {
            addr.set_ip(self.ip_addr.address().into());
        }
        if addr.port() == 0 {
            addr.set_port(self.get_port());
        }
        addr
    }

    /// 设置是否启用 AnyIP。
    pub fn set_any_ip(&self, any_ip: bool) {
        let iface = self.reactor.iface().clone();
        let mut iface: parking_lot::lock_api::MutexGuard<'_, parking_lot::RawMutex, Interface> =
            iface.lock();
        iface.set_any_ip(any_ip);
    }
}

fn socket_addr_to_endpoint(addr: SocketAddr) -> smoltcp::wire::IpEndpoint {
    match addr {
        SocketAddr::V4(addr) => addr.into(),
        SocketAddr::V6(addr) => addr.into(),
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stopper.notify_waiters()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::{phy::Medium, wire::HardwareAddress};

    #[tokio::test]
    async fn ingress_burst_preserves_the_next_packet() {
        use test_utils::{TcpPackets, recv_tcp};
        let local = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let remote = std::net::Ipv4Addr::new(192, 0, 2, 2);
        let mut caps = device::DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps.max_burst_size = Some(2);
        let (device, input, mut output) = channel_device::ChannelDevice::new(caps);
        let net = Net::new(
            device,
            NetConfig::new(
                Config::new(HardwareAddress::Ip),
                "192.0.2.1/24".parse().unwrap(),
                Vec::new(),
                None,
            ),
        );
        let _listener = net.tcp_bind((local, 9000).into()).await.unwrap();
        let packets = TcpPackets::new(local, 9000);
        for port in 40000..40005 {
            input.try_send(Ok(packets.syn(remote, port, 1000))).unwrap();
        }
        let mut ports = Vec::new();
        for _ in 0..5 {
            ports.push(recv_tcp(&mut output).await.dst_port);
        }
        ports.sort_unstable();
        assert_eq!(ports, [40000, 40001, 40002, 40003, 40004]);
    }

    #[test]
    fn port_allocation_returns_previous_value_and_wraps() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let mut capabilities = device::DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1280;
        let (device, _ingress, _egress) = channel_device::ChannelDevice::new(capabilities);
        let net = Net::new(
            device,
            NetConfig::new(
                Config::new(HardwareAddress::Ip),
                "10.126.126.1/24".parse().unwrap(),
                Vec::new(),
                None,
            ),
        );

        assert_eq!(net.get_port(), 10001);
        assert_eq!(net.get_port(), 10002);

        net.from_port.store(60000, Ordering::SeqCst);
        assert_eq!(net.get_port(), 60000);
        assert_eq!(net.get_port(), 60001);
        assert_eq!(net.get_port(), 10000);
        assert_eq!(net.get_port(), 10001);
    }
}
