//! quinn-udp enables QUIC path-MTU probing when attaching to a socket.
//! EasyTier shares this descriptor with control traffic and retains its original policy.

use std::io;

use tokio::net::UdpSocket;

#[cfg(unix)]
use nix::libc;
#[cfg(windows)]
use windows::Win32::Networking::WinSock;

#[derive(Debug, PartialEq)]
pub(super) struct FragmentationPolicy(Vec<(i32, i32, i32)>);

impl FragmentationPolicy {
    pub(super) fn capture(socket: &UdpSocket) -> io::Result<Self> {
        let ipv4 = socket.local_addr()?.is_ipv4();
        let mut options = Vec::new();
        let mut save = |level, name| {
            match get(socket, level, name) {
                Ok(value) => options.push((level, name, value)),
                #[cfg(unix)]
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)) => {}
                Err(e) => return Err(e),
            }
            Ok(())
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            save(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)?;
            if !ipv4 {
                save(libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)?;
            }
        }
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        if ipv4 {
            save(libc::IPPROTO_IP, libc::IP_DONTFRAG)?;
        }
        #[cfg(unix)]
        if !ipv4 {
            #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
            let opt = 62; // IPV6_DONTFRAG in netinet6/in6.h
            #[cfg(not(any(target_os = "openbsd", target_os = "netbsd")))]
            let opt = libc::IPV6_DONTFRAG;
            save(libc::IPPROTO_IPV6, opt)?;
        }
        #[cfg(windows)]
        {
            if ipv4 || !socket2::SockRef::from(socket).only_v6()? {
                save(WinSock::IPPROTO_IP.0, WinSock::IP_DONTFRAGMENT)?;
            }
            if !ipv4 {
                save(WinSock::IPPROTO_IPV6.0, WinSock::IPV6_DONTFRAG)?;
            }
        }
        Ok(Self(options))
    }

    pub(super) fn restore(&self, socket: &UdpSocket) -> io::Result<()> {
        let mut first_error = None;
        for &(level, name, value) in &self.0 {
            let result = set(socket, level, name, value).and_then(|()| {
                if get(socket, level, name)? == value {
                    Ok(())
                } else {
                    Err(io::Error::other("UDP fragmentation policy changed"))
                }
            });
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(unix)]
fn get(socket: &UdpSocket, level: i32, name: i32) -> io::Result<i32> {
    use std::os::fd::AsRawFd;
    let mut value = 0i32;
    let mut len = size_of_val(&value) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

#[cfg(unix)]
fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of_val(&value) as _,
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn get(socket: &UdpSocket, level: i32, name: i32) -> io::Result<i32> {
    use std::os::windows::io::AsRawSocket;
    let mut value = 0i32;
    let mut len = size_of_val(&value) as i32;
    unsafe {
        let rc = WinSock::getsockopt(
            WinSock::SOCKET(socket.as_raw_socket() as _),
            level,
            name,
            windows::core::PSTR((&raw mut value).cast()),
            &mut len,
        );
        if rc == WinSock::SOCKET_ERROR {
            Err(io::Error::from_raw_os_error(WinSock::WSAGetLastError().0))
        } else {
            Ok(value)
        }
    }
}

#[cfg(windows)]
fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    unsafe {
        let rc = WinSock::setsockopt(
            WinSock::SOCKET(socket.as_raw_socket() as _),
            level,
            name,
            Some(&value.to_ne_bytes()),
        );
        if rc == WinSock::SOCKET_ERROR {
            Err(io::Error::from_raw_os_error(WinSock::WSAGetLastError().0))
        } else {
            Ok(())
        }
    }
}
