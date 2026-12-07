use bytes::Bytes;
use bytes::BytesMut;
use nix::libc;
use std::ffi::CString;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::bpf_common::{
    BPF_ABS, BPF_H, BPF_K, BPF_LD, BPF_RET, BPF_W, BpfBuilder, BpfInsn, ETH_HDR_LEN,
    check_addr_family_match, emit_tcp_filter_body, ja, stmt,
};
use crate::socket::fake_tcp::stack;

const ETH_TYPE_OFFSET: u32 = 12;
const ETHERTYPE_IPV4: u32 = 0x0800;
const ETHERTYPE_IPV6: u32 = 0x86DD;

const DLT_EN10MB: u32 = 1;
const DLT_NULL: u32 = 4;
const DLT_RAW: u32 = 12;
const DLT_LOOP: u32 = 108;

const BPF_GROUP: u8 = b'B';

const BIOCGBLEN_NUM: u8 = 102;
const BIOCSBLEN_NUM: u8 = 102;
const BIOCSETF_NUM: u8 = 103;
const BIOCFLUSH_NUM: u8 = 104;
const BIOCGDLT_NUM: u8 = 106;
const BIOCSETIF_NUM: u8 = 108;
const BIOCSRTIMEOUT_NUM: u8 = 109;
const BIOCIMMEDIATE_NUM: u8 = 112;
const BIOCSHDRCMPLT_NUM: u8 = 117;
const BIOCSSEESENT_NUM: u8 = 119;

const IOCPARM_MASK: u32 = 0x1fff;
const IOC_VOID: u32 = 0x2000_0000;
const IOC_OUT: u32 = 0x4000_0000;
const IOC_IN: u32 = 0x8000_0000;
const IOC_INOUT: u32 = IOC_IN | IOC_OUT;

#[derive(Clone, Copy)]
enum LinkType {
    En10Mb,
    Null,
    Raw,
    Loop,
    Utun,
}

impl LinkType {
    fn from_dlt(dlt: u32) -> Option<Self> {
        match dlt {
            DLT_EN10MB => Some(Self::En10Mb),
            DLT_NULL => Some(Self::Null),
            DLT_RAW => Some(Self::Raw),
            DLT_LOOP => Some(Self::Loop),
            _ => None,
        }
    }
}

fn looks_like_ip(packet: &[u8]) -> bool {
    matches!(packet.first().map(|b| b >> 4), Some(4 | 6))
}

fn maybe_unwrap_utun_payload(packet: &[u8]) -> Option<&[u8]> {
    if looks_like_ip(packet) {
        return Some(packet);
    }
    if packet.len() < 5 {
        return None;
    }
    let payload = &packet[4..];
    if !looks_like_ip(payload) {
        return None;
    }
    Some(payload)
}

fn ether_type_from_ip_packet(ip: &[u8]) -> Option<u16> {
    let v = *ip.first()?;
    match v >> 4 {
        4 => Some(0x0800),
        6 => Some(0x86DD),
        _ => None,
    }
}

fn wrap_ip_with_ethernet(ip: &[u8]) -> Option<Vec<u8>> {
    let ether_type = ether_type_from_ip_packet(ip)?;
    let mut out = vec![0u8; ETH_HDR_LEN + ip.len()];
    out[12..14].copy_from_slice(&ether_type.to_be_bytes());
    out[ETH_HDR_LEN..].copy_from_slice(ip);
    Some(out)
}

fn family_word_for_null(family: u32) -> u32 {
    u32::from_be_bytes(family.to_ne_bytes())
}

#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *mut BpfInsn,
}

fn read_u16_ne(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn read_u32_ne(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn bpf_word_align_with(align: usize, x: usize) -> usize {
    (x + (align - 1)) & !(align - 1)
}

fn parse_bpf_record(buf: &[u8], align: usize) -> Option<(usize, std::ops::Range<usize>, u16, u32)> {
    let max_shift = std::cmp::min(align, buf.len());
    for shift in 0..max_shift {
        let rest = &buf[shift..];

        for ts_len in [8usize, 16] {
            let base_hdr_len = ts_len + 10;
            if rest.len() < base_hdr_len {
                continue;
            }
            let caplen = read_u32_ne(rest.get(ts_len..ts_len + 4)?) as usize;
            let datalen = read_u32_ne(rest.get(ts_len + 4..ts_len + 8)?) as usize;
            let hdrlen = read_u16_ne(rest.get(ts_len + 8..ts_len + 10)?) as usize;
            if hdrlen < base_hdr_len || hdrlen > 512 || caplen > datalen {
                continue;
            }
            let pkt_start = shift + hdrlen;
            let Some(pkt_end) = pkt_start.checked_add(caplen) else {
                continue;
            };
            if pkt_end > buf.len() {
                continue;
            }
            let advance = shift + bpf_word_align_with(align, hdrlen + caplen);
            return Some((advance, pkt_start..pkt_end, hdrlen as u16, caplen as u32));
        }
    }
    None
}

fn ioc(inout: u32, group: u8, num: u8, len: u32) -> libc::c_ulong {
    (inout | ((len & IOCPARM_MASK) << 16) | ((group as u32) << 8) | (num as u32)) as libc::c_ulong
}

fn io(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_VOID, group, num, 0)
}

fn ior<T>(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_OUT, group, num, mem::size_of::<T>() as u32)
}

fn iow<T>(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_IN, group, num, mem::size_of::<T>() as u32)
}

fn iowr<T>(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_INOUT, group, num, mem::size_of::<T>() as u32)
}

/// # Safety
/// The caller must keep `fd` open for the call and provide an argument, including
/// any memory it points to, with the layout and access required by `req`.
unsafe fn ioctl_ptr<T>(fd: libc::c_int, req: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // SAFETY: The caller provides the descriptor and argument required by the request.
    let ret = unsafe { libc::ioctl(fd, req, arg) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// # Safety
/// The caller must keep `fd` open for the call and pass a request that takes no argument.
unsafe fn ioctl_void(fd: libc::c_int, req: libc::c_ulong) -> io::Result<()> {
    // SAFETY: The caller guarantees that this request takes no third argument.
    let ret = unsafe { libc::ioctl(fd, req) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn build_tcp_filter_ethernet(
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Vec<BpfInsn>> {
    check_addr_family_match(src_addr, dst_addr)?;

    let mut b = BpfBuilder::new();
    let l_check_ipv6 = b.new_label();
    let l_ipv4 = b.new_label();
    let l_ipv6 = b.new_label();
    let l_accept = b.new_label();
    let l_reject = b.new_label();

    b.push(stmt(BPF_LD | BPF_H | BPF_ABS, ETH_TYPE_OFFSET));
    b.push_jeq(ETHERTYPE_IPV4, l_ipv4, l_check_ipv6);

    b.set_label(l_check_ipv6);
    b.push_jeq(ETHERTYPE_IPV6, l_ipv6, l_reject);

    b.set_label(if dst_addr.is_ipv4() { l_ipv4 } else { l_ipv6 });
    emit_tcp_filter_body(
        &mut b,
        ETH_HDR_LEN as u32,
        src_addr,
        dst_addr,
        l_accept,
        l_reject,
    );

    b.set_label(l_accept);
    b.push(stmt(BPF_RET | BPF_K, 0xFFFF));

    b.set_label(l_reject);
    b.set_label(if dst_addr.is_ipv4() { l_ipv6 } else { l_ipv4 });
    b.push(stmt(BPF_RET | BPF_K, 0));

    b.finish()
}

fn build_tcp_filter_ip(
    base: u32,
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
    family_word: Option<u32>,
) -> io::Result<Vec<BpfInsn>> {
    check_addr_family_match(src_addr, dst_addr)?;

    let mut b = BpfBuilder::new();
    let l_accept = b.new_label();
    let l_reject = b.new_label();

    if let Some(family_word) = family_word {
        let l_family_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));
        b.push_jeq(family_word, l_family_ok, l_reject);
        b.set_label(l_family_ok);
    }

    emit_tcp_filter_body(&mut b, base, src_addr, dst_addr, l_accept, l_reject);

    b.set_label(l_accept);
    b.push(stmt(BPF_RET | BPF_K, 0xFFFF));

    b.set_label(l_reject);
    b.push(stmt(BPF_RET | BPF_K, 0));

    b.finish()
}

fn build_tcp_filter_utun(
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Vec<BpfInsn>> {
    let raw = build_tcp_filter_ip(0, src_addr, dst_addr, None)?;

    let family = if dst_addr.is_ipv4() {
        libc::AF_INET as u32
    } else {
        libc::AF_INET6 as u32
    };
    let family_hdr =
        build_tcp_filter_ip(4, src_addr, dst_addr, Some(family_word_for_null(family)))?;

    if raw.is_empty() {
        return Ok(family_hdr);
    }

    let mut combined = raw;
    if let Some(last) = combined.last_mut() {
        if last.code == (BPF_RET | BPF_K) && last.k == 0 {
            *last = ja(0);
        } else {
            combined.push(ja(0));
        }
    }
    combined.extend(family_hdr);
    Ok(combined)
}

fn build_tcp_filter(
    link_type: LinkType,
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Vec<BpfInsn>> {
    match link_type {
        LinkType::En10Mb => build_tcp_filter_ethernet(src_addr, dst_addr),
        LinkType::Raw => build_tcp_filter_ip(0, src_addr, dst_addr, None),
        LinkType::Null => {
            let family = if dst_addr.is_ipv4() {
                libc::AF_INET as u32
            } else {
                libc::AF_INET6 as u32
            };
            build_tcp_filter_ip(4, src_addr, dst_addr, Some(family_word_for_null(family)))
        }
        LinkType::Loop => {
            let family = if dst_addr.is_ipv4() {
                libc::AF_INET as u32
            } else {
                libc::AF_INET6 as u32
            };
            build_tcp_filter_ip(4, src_addr, dst_addr, Some(family))
        }
        LinkType::Utun => build_tcp_filter_utun(src_addr, dst_addr),
    }
}

fn open_bpf_device() -> io::Result<OwnedFd> {
    let mut last_err: Option<io::Error> = None;
    for i in 0..256 {
        let path = format!("/dev/bpf{}", i);
        let c_path = CString::new(path.as_str())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path"))?;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR) };
        if fd >= 0 {
            debug!(path, "opened bpf device");
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            last_err = Some(err);
            continue;
        }
        last_err = Some(err);
    }
    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no available /dev/bpf device")))
}

fn set_ifreq_name(ifr: &mut libc::ifreq, interface_name: &str) -> io::Result<()> {
    let bytes = interface_name.as_bytes();
    let ifnamsiz = libc::IFNAMSIZ;
    if bytes.len() >= ifnamsiz {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    for i in 0..ifnamsiz {
        ifr.ifr_name[i] = 0;
    }
    for (i, &b) in bytes.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    Ok(())
}

pub struct MacosBpfTun {
    fd: OwnedFd,
    link_type: LinkType,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    recv_queue: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl MacosBpfTun {
    pub fn new(
        interface_name: &str,
        src_addr: Option<SocketAddr>,
        dst_addr: SocketAddr,
    ) -> io::Result<Self> {
        let fd = open_bpf_device()?;
        let raw_fd = fd.as_raw_fd();

        let mut buf_len: libc::c_uint = 0;
        unsafe {
            ioctl_ptr(
                raw_fd,
                ior::<libc::c_uint>(BPF_GROUP, BIOCGBLEN_NUM),
                &mut buf_len,
            )
        }?;
        if buf_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bpf buffer length is zero",
            ));
        }

        let mut desired_buf_len: libc::c_uint = buf_len;
        let _ = unsafe {
            ioctl_ptr(
                raw_fd,
                iowr::<libc::c_uint>(BPF_GROUP, BIOCSBLEN_NUM),
                &mut desired_buf_len,
            )
        };

        let mut immediate: libc::c_uint = 1;
        unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<libc::c_uint>(BPF_GROUP, BIOCIMMEDIATE_NUM),
                &mut immediate,
            )
        }?;

        let mut seesent: libc::c_uint = 0;
        unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<libc::c_uint>(BPF_GROUP, BIOCSSEESENT_NUM),
                &mut seesent,
            )
        }?;

        let mut hdr_complete: libc::c_uint = 1;
        match unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<libc::c_uint>(BPF_GROUP, BIOCSHDRCMPLT_NUM),
                &mut hdr_complete,
            )
        } {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
            Err(e) => return Err(e),
        }

        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        let mut timeout_mut = timeout;
        unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<libc::timeval>(BPF_GROUP, BIOCSRTIMEOUT_NUM),
                &mut timeout_mut,
            )
        }?;

        unsafe { ioctl_void(raw_fd, io(BPF_GROUP, BIOCFLUSH_NUM)) }?;

        let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
        set_ifreq_name(&mut ifr, interface_name)?;
        unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<libc::ifreq>(BPF_GROUP, BIOCSETIF_NUM),
                &mut ifr,
            )
        }?;

        let mut dlt: libc::c_uint = 0;
        unsafe {
            ioctl_ptr(
                raw_fd,
                ior::<libc::c_uint>(BPF_GROUP, BIOCGDLT_NUM),
                &mut dlt,
            )
        }?;

        let link_type = if interface_name.starts_with("utun") {
            LinkType::Utun
        } else {
            LinkType::from_dlt(dlt as u32).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported datalink type {}", dlt),
                )
            })?
        };

        let filter = build_tcp_filter(link_type, src_addr, dst_addr)?;

        let mut bpf_insns: Vec<BpfInsn> = filter;
        let mut prog = BpfProgram {
            bf_len: bpf_insns
                .len()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf program too long"))?,
            bf_insns: bpf_insns.as_mut_ptr(),
        };
        unsafe {
            ioctl_ptr(
                raw_fd,
                iow::<BpfProgram>(BPF_GROUP, BIOCSETF_NUM),
                &mut prog,
            )
        }?;

        info!(
            interface_name,
            ?src_addr,
            ?dst_addr,
            dlt,
            link_type = match link_type {
                LinkType::En10Mb => "en10mb",
                LinkType::Null => "null",
                LinkType::Raw => "raw",
                LinkType::Loop => "loop",
                LinkType::Utun => "utun",
            },
            filter_len = bpf_insns.len(),
            buf_len,
            desired_buf_len,
            "MacosBpfTun created"
        );

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let stop_clone = stop.clone();
        let read_fd = raw_fd;
        let worker_link_type = link_type;
        let worker = std::thread::spawn(move || {
            let mut buf = vec![0u8; desired_buf_len as usize];
            let mut wrap_fail_logs_left: u8 = 5;
            let mut bad_record_logs_left: u8 = 8;
            let mut shifted_record_logs_left: u8 = 8;
            let align = mem::size_of::<libc::c_long>();
            while !stop_clone.load(AtomicOrdering::Relaxed) {
                let n = unsafe {
                    libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    warn!(?err, "MacosBpfTun bpf read failed");
                    break;
                }
                if n == 0 {
                    continue;
                }
                let mut off = 0usize;
                let n = n as usize;
                while off < n {
                    let window = &buf[off..n];
                    let Some((advance, pkt_range, hdr_len, cap_len)) =
                        parse_bpf_record(window, align)
                    else {
                        if bad_record_logs_left > 0 {
                            bad_record_logs_left -= 1;
                            let preview_len = std::cmp::min(window.len(), 48);
                            let preview = &window[..preview_len];
                            warn!(off, read_len = n, preview = ?preview, "MacosBpfTun failed to parse bpf records");
                        }
                        break;
                    };

                    let pkt_start = off + pkt_range.start;
                    let pkt_end = off + pkt_range.end;
                    let shift = pkt_range.start.saturating_sub(hdr_len as usize);
                    if shift != 0 && shifted_record_logs_left > 0 {
                        shifted_record_logs_left -= 1;
                        warn!(
                            off,
                            record_start = off + shift,
                            shift,
                            hdr_len,
                            cap_len,
                            read_len = n,
                            "MacosBpfTun parsed bpf record with non-zero offset"
                        );
                    }

                    let packet = &buf[pkt_start..pkt_end];
                    let framed = match worker_link_type {
                        LinkType::En10Mb => Some(packet.to_vec()),
                        LinkType::Raw => wrap_ip_with_ethernet(packet),
                        LinkType::Null | LinkType::Loop => {
                            if packet.len() < 4 {
                                None
                            } else {
                                wrap_ip_with_ethernet(&packet[4..])
                            }
                        }
                        LinkType::Utun => {
                            maybe_unwrap_utun_payload(packet).and_then(wrap_ip_with_ethernet)
                        }
                    };
                    if let Some(framed) = framed {
                        if tx.blocking_send(framed).is_err() {
                            return;
                        }
                    } else if wrap_fail_logs_left > 0 {
                        wrap_fail_logs_left -= 1;
                        warn!(
                            link_type = match worker_link_type {
                                LinkType::En10Mb => "en10mb",
                                LinkType::Null => "null",
                                LinkType::Raw => "raw",
                                LinkType::Loop => "loop",
                                LinkType::Utun => "utun",
                            },
                            packet_len = packet.len(),
                            "MacosBpfTun failed to wrap packet"
                        );
                    }
                    if advance == 0 {
                        break;
                    }
                    off = off.saturating_add(advance);
                }
            }
        });

        Ok(Self {
            fd,
            link_type,
            stop,
            worker: Some(worker),
            recv_queue: Mutex::new(rx),
        })
    }
}

impl Drop for MacosBpfTun {
    fn drop(&mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[async_trait::async_trait]
impl stack::Tun for MacosBpfTun {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error> {
        let mut rx = self.recv_queue.lock().await;
        match rx.recv().await {
            Some(data) => {
                packet.extend_from_slice(&data);
                Ok(data.len())
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "MacosBpfTun channel closed",
            )),
        }
    }

    #[tracing::instrument(ret, skip(self))]
    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error> {
        if packet.len() < ETH_HDR_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "packet too short",
            ));
        }
        let payload = &packet[ETH_HDR_LEN..];
        let write_all = |ptr: *const u8, len: usize| -> Result<(), std::io::Error> {
            let ret = unsafe { libc::write(self.fd.as_raw_fd(), ptr as *const libc::c_void, len) };
            if ret < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };

        let mut out_len: usize;
        let res = match self.link_type {
            LinkType::En10Mb => {
                out_len = packet.len();
                write_all(packet.as_ptr(), packet.len())
            }
            LinkType::Raw => {
                out_len = payload.len();
                write_all(payload.as_ptr(), payload.len())
            }
            LinkType::Null | LinkType::Loop | LinkType::Utun => {
                let family = match payload.first().map(|b| b >> 4) {
                    Some(4) => libc::AF_INET as u32,
                    Some(6) => libc::AF_INET6 as u32,
                    _ => {
                        warn!(
                            first_byte = payload.first().copied(),
                            payload_len = payload.len(),
                            "MacosBpfTun try_send invalid ip version"
                        );
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid ip version",
                        ));
                    }
                };

                let primary_hdr = match self.link_type {
                    LinkType::Null => family.to_ne_bytes(),
                    LinkType::Loop => family.to_be_bytes(),
                    LinkType::Utun => family.to_ne_bytes(),
                    _ => unreachable!(),
                };

                let mut out = vec![0u8; 4 + payload.len()];
                out[..4].copy_from_slice(&primary_hdr);
                out[4..].copy_from_slice(payload);
                out_len = out.len();

                match write_all(out.as_ptr(), out.len()) {
                    Ok(()) => Ok(()),
                    Err(e)
                        if matches!(self.link_type, LinkType::Utun)
                            && e.raw_os_error() == Some(libc::EINVAL)
                            && primary_hdr != family.to_be_bytes() =>
                    {
                        let mut out = vec![0u8; 4 + payload.len()];
                        out[..4].copy_from_slice(&family.to_be_bytes());
                        out[4..].copy_from_slice(payload);
                        out_len = out.len();
                        write_all(out.as_ptr(), out.len())
                    }
                    Err(e) => Err(e),
                }
            }
        };

        if let Err(err) = res {
            warn!(
                ?err,
                link_type = match self.link_type {
                    LinkType::En10Mb => "en10mb",
                    LinkType::Null => "null",
                    LinkType::Raw => "raw",
                    LinkType::Loop => "loop",
                    LinkType::Utun => "utun",
                },
                in_len = packet.len(),
                out_len,
                "MacosBpfTun bpf write failed"
            );
            return Err(err);
        }

        Ok(())
    }

    fn driver_type(&self) -> &'static str {
        "macos_bpf"
    }
}
