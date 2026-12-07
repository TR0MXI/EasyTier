#[cfg(unix)]
#[path = "unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

#[cfg(not(any(unix, windows)))]
#[path = "fallback.rs"]
mod platform;

pub(crate) use platform::*;

pub(crate) fn send_to(
    socket: &tokio::net::UdpSocket,
    data: &[u8],
    addr: std::net::SocketAddr,
    meta: easytier_core::socket::udp::UdpSocketSendMeta,
) -> std::io::Result<usize> {
    use std::{
        io,
        net::{IpAddr, SocketAddr},
    };
    match (meta.src_ip, addr) {
        (None, _) => socket2::SockRef::from(socket).send_to(data, &addr.into()),
        (Some(IpAddr::V6(src)), SocketAddr::V6(dst)) => {
            platform::send_to_with_src_ipv6(socket, src, meta.src_ifindex.unwrap_or(0), dst, data)
        }
        (Some(IpAddr::V4(src)), _) if addr.ip().to_canonical().is_ipv4() => {
            platform::send_to_with_src_ipv4_addr(socket, src, addr, data)
        }
        (Some(src), _) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source address {src} does not match destination {addr} family"),
        )),
    }
}
