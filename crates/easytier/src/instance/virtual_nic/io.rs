use std::{
    io::{self, ErrorKind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::BytesMut;
use easytier_core::{
    packet::{TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
    tunnel::StreamItem,
};
use futures::{Stream, ready};
use tun_rs::AsyncDevice;

pub(crate) const TUN_BATCH_LIMIT: usize = 64;
const TUN_BLOCK_SIZE: usize = 64 * 1024;
const TUN_READ_SIZE: usize = 2500;
const MAX_CONSECUTIVE_ERRORS: u8 = 8;

pub struct TunDeviceIo {
    pub reader: TunReader,
    pub writer: TunWriter,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    extra_readers: Vec<TunReader>,
}

impl TunDeviceIo {
    fn queue(device: AsyncDevice, has_packet_info: bool, mtu: u32) -> (TunReader, TunWriterQueue) {
        let device = Arc::new(device);
        let reader = TunReader {
            stream: TunStream::with_mtu(device.clone(), has_packet_info, mtu),
            terminal: None,
            failures: 0,
            errors: 0,
        };
        let writer = TunWriterQueue {
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            gro: None,
            device,
            has_packet_info,
        };
        (reader, writer)
    }

    pub(in crate::instance) fn new(device: AsyncDevice, has_packet_info: bool, mtu: u32) -> Self {
        let (reader, queue) = Self::queue(device, has_packet_info, mtu);
        Self {
            reader,
            writer: TunWriter {
                queues: vec![queue],
                #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
                buckets: Vec::new(),
                failures: 0,
            },
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            extra_readers: Vec::new(),
        }
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub(super) fn new_multi_queue(
        mut devices: Vec<AsyncDevice>,
        has_packet_info: bool,
        mtu: u32,
    ) -> Self {
        assert!(!devices.is_empty());
        let mut io = Self::new(devices.remove(0), has_packet_info, mtu);
        for dev in devices {
            let (reader, queue) = Self::queue(dev, has_packet_info, mtu);
            io.extra_readers.push(reader);
            io.writer.queues.push(queue);
        }
        if io.writer.queues.len() > 1 {
            io.writer.buckets.resize_with(io.writer.queues.len(), || {
                Vec::with_capacity(TUN_BATCH_LIMIT)
            });
        }
        io
    }

    #[cfg(any(not(mobile), target_os = "macos"))]
    pub(super) fn device(&self) -> &AsyncDevice {
        &self.reader.stream.device
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos"), not(mobile)))]
    pub(super) fn queue_count(&self) -> usize {
        self.writer.queues.len()
    }

    pub fn split(self) -> (TunReader, TunWriter) {
        (self.reader, self.writer)
    }

    pub(super) fn split_queues(self) -> (impl Iterator<Item = TunReader>, TunWriter) {
        let readers = std::iter::once(self.reader);
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        let readers = readers.chain(self.extra_readers);
        (readers, self.writer)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TunIoError {
    #[error("TUN device I/O failed: {0}")]
    Device(#[from] io::Error),
    #[error("repeated TUN I/O failures: {0}")]
    Repeated(#[source] io::Error),
}

// Only ambiguous device errors need a circuit breaker. Malformed datagrams
// are consumed individually and must not take down a shared interface.
fn packet_error(err: io::Error, failures: &mut u8) -> Result<(), TunIoError> {
    // WSAEMSGSIZE and WSAENOBUFS.
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10040 | 10055)) {
        return Ok(());
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(nix::libc::EBADF | nix::libc::ENODEV | nix::libc::ENXIO)
    ) {
        return Err(err.into());
    }
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(nix::libc::EBADFD) {
        return Err(err.into());
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(nix::libc::EMSGSIZE | nix::libc::ENOBUFS)
    ) {
        return Ok(());
    }
    match err.kind() {
        ErrorKind::InvalidData => Ok(()),
        ErrorKind::InvalidInput | ErrorKind::Other => {
            *failures += 1;
            if *failures >= MAX_CONSECUTIVE_ERRORS {
                Err(TunIoError::Repeated(err))
            } else {
                Ok(())
            }
        }
        _ => Err(err.into()),
    }
}

pub struct TunStream {
    device: Arc<AsyncDevice>,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    gso: Option<Box<linux::Gso>>,
    buf: BytesMut,
    prefix: usize,
    end: usize,
    block_size: usize,
}

impl TunStream {
    pub fn new(device: Arc<AsyncDevice>, has_packet_info: bool) -> Self {
        Self::with_mtu(device, has_packet_info, 0)
    }

    pub fn with_mtu(device: Arc<AsyncDevice>, has_packet_info: bool, mtu: u32) -> Self {
        let offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let prefix = if has_packet_info { offset - 4 } else { offset };
        let read_size = TUN_READ_SIZE.max(mtu.min(u16::MAX.into()) as usize + 64);
        let end = prefix + read_size;
        Self {
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            gso: device
                .tcp_gso()
                .then(|| Box::new(linux::Gso::new(offset, read_size))),
            device,
            buf: BytesMut::new(),
            prefix,
            end,
            block_size: TUN_BLOCK_SIZE.max((end + TAIL_RESERVED_SIZE).next_power_of_two()),
        }
    }

    fn prepare(&mut self) {
        let required = self.end + TAIL_RESERVED_SIZE;
        if self.buf.capacity() < required {
            self.buf.clear();
            self.buf.reserve(self.block_size);
        }
        // Keep the initialized suffix across packets and Pending polls.
        self.buf.resize(required, 0);
    }

    fn finish(&mut self, n: usize) -> io::Result<ZCPacket> {
        let len = self.prefix + n;
        if len <= ZCPacketType::NIC.get_packet_offsets().payload_offset {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "short TUN packet information header",
            ));
        }
        let mut packet = self.buf.split_to(len + TAIL_RESERVED_SIZE);
        packet.truncate(len);
        packet[..self.prefix].fill(0);
        Ok(ZCPacket::new_from_buf(packet, ZCPacketType::NIC))
    }

    #[cfg(not(windows))]
    fn try_read(&mut self, out: &mut Vec<ZCPacket>) -> io::Result<bool> {
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if let Some(gso) = &mut self.gso {
            gso.try_recv(&self.device)?;
            // Even a zero-segment GSO record was consumed; it is not EOF.
            out.extend(gso.by_ref());
            return Ok(true);
        }
        self.prepare();
        let n = self.device.try_recv(&mut self.buf[self.prefix..self.end])?;
        if n == 0 {
            return Ok(false);
        }
        out.push(self.finish(n)?);
        Ok(true)
    }
}

impl Stream for TunStream {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<StreamItem>> {
        let this = self.get_mut();
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if let Some(gso) = &mut this.gso {
            loop {
                if let Some(packet) = gso.next() {
                    return Poll::Ready(Some(Ok(packet)));
                }
                ready!(this.device.poll_readable(cx))?;
                match gso.try_recv(&this.device) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    }
                    Err(err) => return Poll::Ready(Some(Err(err.into()))),
                }
            }
        }
        this.prepare();
        let n = ready!(
            this.device
                .poll_recv(cx, &mut this.buf[this.prefix..this.end])
        )?;
        if n == 0 {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(this.finish(n).map_err(Into::into)))
    }
}

pub struct TunReader {
    stream: TunStream,
    terminal: Option<Result<usize, TunIoError>>,
    failures: u8,
    pub(crate) errors: u64,
}

impl TunReader {
    /// Append ready packets without waiting for a full batch. Zero means EOF.
    /// A single GSO record may take the batch past max_batch; never split its delivery.
    pub async fn read_batch(
        &mut self,
        out: &mut Vec<ZCPacket>,
        max_batch: usize,
    ) -> Result<usize, TunIoError> {
        assert!(max_batch > 0);
        if let Some(end) = self.terminal.take() {
            return end;
        }
        let stream = &mut self.stream;
        let start = out.len();
        loop {
            // A continuously ready Wintun ring otherwise never enters Tokio.
            tokio::task::consume_budget().await;
            #[cfg(not(windows))]
            stream.device.readable().await?;
            for _index in 0..max_batch {
                #[cfg(windows)]
                let result = {
                    stream.prepare();
                    let buf = &mut stream.buf[stream.prefix..stream.end];
                    let read = if _index == 0 {
                        // poll_recv keeps the pending Wintun read across select! cancellations.
                        futures::future::poll_fn(|cx| stream.device.poll_recv(cx, buf)).await
                    } else {
                        stream.device.try_recv(buf)
                    };
                    match read {
                        Ok(0) => Ok(false),
                        Ok(n) => stream.finish(n).map(|packet| {
                            out.push(packet);
                            true
                        }),
                        Err(err) => Err(err),
                    }
                };
                #[cfg(not(windows))]
                let result = stream.try_read(out);
                let end = match result {
                    Ok(false) => Ok(0),
                    Ok(true) => {
                        self.failures = 0;
                        if out.len() - start >= max_batch {
                            break;
                        }
                        continue;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => match packet_error(err, &mut self.failures) {
                        Ok(()) => {
                            self.errors += 1;
                            continue;
                        }
                        Err(err) => Err(err),
                    },
                };
                if out.len() == start {
                    return end;
                }
                // No await after the first packet: cancellation in select! must
                // never discard a partially filled batch.
                self.terminal = Some(end);
                break;
            }
            if out.len() != start {
                return Ok(out.len() - start);
            }
        }
    }
}

pub struct TunWriter {
    queues: Vec<TunWriterQueue>,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    buckets: Vec<Vec<ZCPacket>>,
    failures: u8,
}

struct TunWriterQueue {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    gro: Option<Box<linux::Gro>>,
    device: Arc<AsyncDevice>,
    has_packet_info: bool,
}

#[derive(Default, Debug)]
pub struct TunWriteBatchOutcome {
    pub written: u64,
    pub errors: u64,
    pub fatal: Option<TunIoError>,
}

impl TunWriterQueue {
    fn validate_ip(payload: &[u8]) -> io::Result<()> {
        match payload.first().map(|b| b >> 4) {
            Some(4 | 6) => Ok(()),
            _ => Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid TUN IP version",
            )),
        }
    }

    async fn write_one(&self, mut packet: ZCPacket) -> io::Result<()> {
        let wire = if self.has_packet_info {
            let offset = packet.payload_offset();
            let pi = packet_info(packet.payload())?;
            let wire = &mut packet.mut_inner()[offset - 4..];
            wire[..4].copy_from_slice(&pi);
            &wire[..]
        } else {
            let payload = packet.payload();
            Self::validate_ip(payload)?;
            payload
        };
        self.send_wire(wire).await
    }

    async fn send_wire(&self, wire: &[u8]) -> io::Result<()> {
        loop {
            let sent = match self.device.try_send(wire) {
                Err(err) if err.kind() == ErrorKind::WouldBlock => self.device.send(wire).await,
                result => result,
            };
            match sent {
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Ok(n) if n != 0 && n == wire.len() => return Ok(()),
                Ok(_) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "incomplete TUN packet write",
                    ));
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn flush_batch(
        &mut self,
        packets: &mut Vec<ZCPacket>,
        failures: &mut u8,
        batch: &mut TunWriteBatchOutcome,
    ) {
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if self.device.tcp_gso() {
            let count = packets.len();
            let result = self.write_offload(packets).await;
            // send_multiple may already have injected part of a failed batch.
            packets.clear();
            match result {
                Ok(()) => {
                    *failures = 0;
                    batch.written += count as u64;
                }
                Err(err) => {
                    batch.errors += 1;
                    batch.fatal = packet_error(err, failures).err();
                }
            }
            return;
        }
        for packet in packets.drain(..) {
            match self.write_one(packet).await {
                Ok(()) => {
                    *failures = 0;
                    batch.written += 1;
                }
                Err(err) => {
                    batch.errors += 1;
                    if let Err(fatal) = packet_error(err, failures) {
                        batch.fatal = Some(fatal);
                        break;
                    }
                }
            }
        }
    }
}

impl TunWriter {
    /// Drain once, reporting progress even when a later packet closes the device.
    pub async fn write_batch(&mut self, packets: &mut Vec<ZCPacket>) -> TunWriteBatchOutcome {
        let mut batch = TunWriteBatchOutcome::default();
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if self.queues.len() > 1 {
            // Linux tun_flow_update steers replies to the fd used for injection.
            for packet in packets.drain(..) {
                if let Some(hash) = symmetric_flow_hash(packet.payload()) {
                    self.buckets[hash as usize % self.queues.len()].push(packet);
                } else {
                    batch.errors += 1;
                }
            }
            for (queue, bucket) in self.queues.iter_mut().zip(&mut self.buckets) {
                if !bucket.is_empty() {
                    queue
                        .flush_batch(bucket, &mut self.failures, &mut batch)
                        .await;
                    if batch.fatal.is_some() {
                        break;
                    }
                }
            }
            return batch;
        }
        let queue = &mut self.queues[0];
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if queue.device.tcp_gso() {
            let total = packets.len();
            packets.retain(|packet| TunWriterQueue::validate_ip(packet.payload()).is_ok());
            batch.errors = (total - packets.len()) as u64;
        }
        if !packets.is_empty() {
            queue
                .flush_batch(packets, &mut self.failures, &mut batch)
                .await;
        }
        batch
    }
}

#[cfg(any(test, all(target_os = "linux", not(target_env = "ohos"))))]
fn symmetric_flow_hash(payload: &[u8]) -> Option<u64> {
    let (src, dst, proto, transport) = match payload.first()? >> 4 {
        4 => {
            let ip = payload.first_chunk::<20>()?;
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            let frag_off = u16::from_be_bytes([ip[6], ip[7]]);
            let transport = if ihl >= 20 && frag_off & 0x1fff == 0 {
                payload.get(ihl..)
            } else {
                None
            };
            (&ip[12..16], &ip[16..20], ip[9], transport)
        }
        6 => {
            let (ip, transport) = payload.split_first_chunk::<40>()?;
            (&ip[8..24], &ip[24..40], ip[6], Some(transport))
        }
        _ => return None,
    };
    let (sport, dport) = match (proto, transport) {
        (6 | 17, Some([a, b, c, d, ..])) => {
            (u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d]))
        }
        _ => (0, 0),
    };
    let mut a = (src, sport);
    let mut b = (dst, dport);
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    let mut hash = (u64::from(proto) << 32) | (u64::from(a.1) << 16) | u64::from(b.1);
    for addr in [a.0, b.0] {
        for word in addr.as_chunks::<4>().0 {
            hash = (hash.rotate_left(5) ^ u64::from(u32::from_be_bytes(*word)))
                .wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    Some(hash ^ (hash >> 32))
}

#[cfg(windows)]
fn packet_info(_: &[u8]) -> io::Result<[u8; 4]> {
    unreachable!("Wintun does not use packet information headers")
}

#[cfg(unix)]
fn packet_info(payload: &[u8]) -> io::Result<[u8; 4]> {
    let proto = match payload.first().map(|b| b >> 4) {
        #[cfg(any(target_os = "linux", target_os = "android", target_env = "ohos"))]
        Some(4) => nix::libc::ETH_P_IP,
        #[cfg(any(target_os = "linux", target_os = "android", target_env = "ohos"))]
        Some(6) => nix::libc::ETH_P_IPV6,
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        Some(4) => nix::libc::PF_INET,
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        Some(6) => nix::libc::PF_INET6,
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid TUN IP version",
            ));
        }
    };
    Ok(proto.to_be_bytes())
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod linux {
    use super::*;
    use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

    pub(super) struct Gso {
        original: Vec<u8>,
        bufs: Vec<BytesMut>,
        sizes: [usize; IDEAL_BATCH_SIZE],
        ready: std::ops::Range<usize>,
        slab: BytesMut,
        offset: usize,
        end: usize,
    }

    impl Gso {
        pub(super) fn new(offset: usize, read_size: usize) -> Self {
            let end = offset + read_size;
            let mut slab = BytesMut::new();
            let mut bufs = Vec::with_capacity(IDEAL_BATCH_SIZE);
            bufs.push(BytesMut::new());
            bufs.extend((1..IDEAL_BATCH_SIZE).map(|_| Self::slot(&mut slab, end)));
            Self {
                original: vec![0; VIRTIO_NET_HDR_LEN + usize::from(u16::MAX)],
                bufs,
                sizes: [0; IDEAL_BATCH_SIZE],
                ready: 0..0,
                slab,
                offset,
                end,
            }
        }

        fn slot(slab: &mut BytesMut, end: usize) -> BytesMut {
            let size = end + TAIL_RESERVED_SIZE;
            if slab.len() < size {
                *slab = BytesMut::zeroed(256 * 1024);
            }
            let mut slot = slab.split_to(size);
            slot.truncate(end);
            slot
        }

        pub(super) fn try_recv(&mut self, device: &AsyncDevice) -> io::Result<()> {
            // GSO_NONE only consumes the actual packet length from the first slab.
            let first = &mut self.bufs[0];
            let required = self.end + TAIL_RESERVED_SIZE;
            if first.capacity() < required {
                first.clear();
                first.reserve(TUN_BLOCK_SIZE.max(required));
            }
            first.resize(self.end, 0);
            let n = match device.try_recv_multiple(
                &mut self.original,
                &mut self.bufs,
                &mut self.sizes,
                self.offset,
            ) {
                // tun-rs 2.8.18 keeps GsoOutputCapacity private. The record is
                // already consumed, not a repeated device EINVAL.
                Err(err)
                    if err.kind() == ErrorKind::InvalidInput
                        && err.to_string() == "too many GSO segments" =>
                {
                    return Err(io::Error::new(ErrorKind::InvalidData, err));
                }
                result => result?,
            };
            self.ready = 0..n;
            Ok(())
        }
    }

    // A Stream poll takes one segment; read_batch drains the entire record.
    impl Iterator for Gso {
        type Item = ZCPacket;

        fn next(&mut self) -> Option<Self::Item> {
            let i = self.ready.next()?;
            let len = self.offset + self.sizes[i];
            let mut packet = if i == 0 {
                let first = &mut self.bufs[0];
                let size = len + TAIL_RESERVED_SIZE;
                if first.len() < size {
                    first.resize(size, 0);
                }
                first.split_to(size)
            } else {
                std::mem::replace(&mut self.bufs[i], Self::slot(&mut self.slab, self.end))
            };
            packet.truncate(len);
            packet[..self.offset].fill(0);
            Some(ZCPacket::new_from_buf(packet, ZCPacketType::NIC))
        }
    }

    pub(super) struct Gro {
        table: GROTable,
        bufs: Vec<BytesMut>,
    }

    impl TunWriterQueue {
        pub(super) async fn write_offload(&mut self, packets: &mut [ZCPacket]) -> io::Result<()> {
            let count = packets.len();
            match packets {
                [packet] => {
                    let offset = packet.payload_offset();
                    debug_assert!(offset >= VIRTIO_NET_HDR_LEN);
                    let wire = &mut packet.mut_inner()[offset - VIRTIO_NET_HDR_LEN..];
                    wire[..VIRTIO_NET_HDR_LEN].fill(0);
                    self.send_wire(wire).await
                }
                packets => {
                    let gro = self.gro.get_or_insert_with(|| {
                        Box::new(Gro {
                            table: GROTable::new(),
                            bufs: Vec::with_capacity(TUN_BATCH_LIMIT),
                        })
                    });
                    // tun-rs coalescing requires capacity >= 2 * offset + IP length.
                    while gro.bufs.len() < count {
                        gro.bufs.push(BytesMut::with_capacity(65_600));
                    }
                    let bufs = &mut gro.bufs[..count];
                    for (buf, packet) in bufs.iter_mut().zip(packets) {
                        buf.clear();
                        buf.resize(VIRTIO_NET_HDR_LEN, 0);
                        buf.extend_from_slice(packet.payload());
                    }
                    self.device
                        .send_multiple(&mut gro.table, bufs, VIRTIO_NET_HDR_LEN)
                        .await
                        .map(|_| ())
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn tune_utun_buffers(device: &AsyncDevice) {
    use std::os::fd::{AsRawFd, BorrowedFd};
    // SAFETY: the borrowed utun socket remains owned by device for this call.
    let fd = unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) };
    let socket = socket2::SockRef::from(&fd);
    for receive in [true, false] {
        let current = if receive {
            socket.recv_buffer_size()
        } else {
            socket.send_buffer_size()
        };
        let current = match current {
            Ok(n) => n,
            Err(err) => {
                tracing::debug!(?err, receive, "cannot query utun socket buffer");
                continue;
            }
        };
        for size in [2 << 20, 1 << 20, 512 << 10] {
            if size <= current {
                break;
            }
            let result = if receive {
                socket.set_recv_buffer_size(size)
            } else {
                socket.set_send_buffer_size(size)
            };
            match result {
                Ok(()) => break,
                Err(err) => {
                    tracing::debug!(?err, receive, size, "cannot enlarge utun socket buffer")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_hash_is_symmetric_and_distinguishes_ports_and_protocols() {
        for v6 in [false, true] {
            let mut packet = vec![0; if v6 { 40 } else { 24 }];
            let (proto, src, dst) = if v6 { (6, 23, 39) } else { (9, 15, 19) };
            packet[0] = if v6 { 0x60 } else { 0x46 }; // IPv4 includes four option bytes.
            packet[src] = 1;
            packet[dst] = 2;
            let ports = packet.len();
            packet.extend_from_slice(&[0x12, 0x34, 0xab, 0xcd]);
            let mut previous = None;
            for protocol in [6, 17] {
                packet[proto] = protocol;
                let hash = symmetric_flow_hash(&packet);
                assert_ne!(hash, previous);
                previous = hash;
                packet.swap(src, dst);
                packet[ports..].rotate_left(2);
                assert_eq!(hash, symmetric_flow_hash(&packet));
                packet[ports] ^= 1;
                assert_ne!(hash, symmetric_flow_hash(&packet));
                packet[ports] ^= 1;
            }
        }
    }

    #[test]
    fn flow_hash_ignores_noninitial_fragment_ports() {
        let mut packet = [0; 24];
        packet[0] = 0x45;
        packet[7] = 1;
        packet[9] = 17;
        packet[20..].copy_from_slice(&[1, 2, 3, 4]);
        let fragment = symmetric_flow_hash(&packet);
        assert!(fragment.is_some());
        assert_eq!(fragment, symmetric_flow_hash(&packet[..20]));
        packet[7] = 0;
        assert_ne!(fragment, symmetric_flow_hash(&packet));
        assert_eq!(fragment, symmetric_flow_hash(&packet[..23]));
        assert_eq!(symmetric_flow_hash(&packet[..19]), None);
        assert_eq!(symmetric_flow_hash(&[]), None);
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[tokio::test]
    async fn linux_offload_forwards_single_and_coalesced_tcp_records() -> anyhow::Result<()> {
        linux_offload_roundtrip(1).await
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[tokio::test]
    async fn linux_multi_queue_steers_reverse_flows_to_the_writing_fd() -> anyhow::Result<()> {
        linux_offload_roundtrip(2).await
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    async fn linux_offload_roundtrip(queues: usize) -> anyhow::Result<()> {
        use super::super::{VirtualNic, VirtualNicConfig};
        use smoltcp::wire::{
            IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket, TcpSeqNumber,
        };
        use std::{process::Command, time::Duration};

        let namespace = format!("tun-{}", uuid::Uuid::new_v4());
        anyhow::ensure!(
            Command::new("ip")
                .args(["netns", "add", &namespace])
                .status()?
                .success()
        );
        guarden::defer! {
            let _ = Command::new("ip").args(["netns", "del", &namespace]).status();
        }
        let ns = crate::common::netns::NetNS::new(Some(namespace.clone()));
        {
            let _guard = ns.guard();
            std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
            // Suppress link-local traffic so the next record must be our test packet.
            std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1")?;
        }
        // Enter the namespace only via create_tun, including for try_clone.
        let nic =
            |name: &str| VirtualNic::new(VirtualNicConfig::new(name.into(), 1500, ns.clone()));
        let input = nic("tunin").create_tun(queues).await?;
        let output = nic("tunout").create_tun(1).await?;
        assert!(input.device().tcp_gso() && output.device().tcp_gso());
        assert_eq!(input.queue_count(), queues);
        {
            let _guard = ns.guard();
            for (name, address) in [("tunin", "192.0.2.1/24"), ("tunout", "198.51.100.1/24")] {
                anyhow::ensure!(
                    Command::new("ip")
                        .args(["addr", "add", address, "dev", name])
                        .status()?
                        .success()
                );
            }
        }
        let (readers, mut writer) = input.split_queues();
        let mut readers: Vec<_> = readers.collect();
        assert_eq!(readers.len(), queues);
        let (mut reader, mut reply_writer) = output.split();
        let src = Ipv4Address::new(192, 0, 2, 2);
        let dst = Ipv4Address::new(198, 51, 100, 2);
        let segment = |i: usize, port: u16, reply: bool| {
            let (src, dst, sport, dport) = if reply {
                (dst, src, 443, port)
            } else {
                (src, dst, port, 443)
            };
            let mut bytes = [0; 1340];
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(1340);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp);
            ip.set_src_addr(src);
            ip.set_dst_addr(dst);
            ip.fill_checksum();
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_header_len(20);
            tcp.set_src_port(sport);
            tcp.set_dst_port(dport);
            tcp.set_ack(true);
            tcp.set_seq_number(TcpSeqNumber((i * 1300) as i32));
            tcp.set_window_len(65535);
            tcp.payload_mut().fill(i as u8);
            tcp.fill_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst));
            ZCPacket::new_with_payload(&bytes)
        };

        // These two ports map to separate buckets; interleave them before GRO.
        let ports = &([12345, 12346][..queues]);
        let check = |rx: &[ZCPacket], port: u16, reply: bool| -> anyhow::Result<()> {
            for (i, packet) in rx.iter().enumerate() {
                let ip = Ipv4Packet::new_checked(packet.payload())?;
                assert!(ip.verify_checksum());
                let tcp = TcpPacket::new_checked(ip.payload())?;
                assert!(tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
                assert_eq!(
                    if reply {
                        tcp.dst_port()
                    } else {
                        tcp.src_port()
                    },
                    port
                );
                assert_eq!(tcp.seq_number(), TcpSeqNumber((i * 1300) as i32));
                assert_eq!(tcp.payload(), &[i as u8; 1300]);
            }
            Ok(())
        };
        for count in [1, 48 / queues, 4] {
            let mut tx = vec![ZCPacket::new_with_payload(&[])];
            for i in 0..count {
                tx.extend(ports.iter().map(|&port| segment(i, port, false)));
            }
            let result = writer.write_batch(&mut tx).await;
            assert!(result.fatal.is_none(), "{result:?}");
            assert_eq!(result.errors, 1);
            assert_eq!(result.written, (count * queues) as u64);
            assert!(writer.queues.iter().all(|q| q.gro.is_some() == (count > 1)));
            assert!(tx.is_empty());

            // One record per flow proves coalescing followed by GSO split.
            let mut flows = Vec::new();
            for _ in ports {
                let mut rx = Vec::new();
                let n = tokio::time::timeout(Duration::from_secs(2), reader.read_batch(&mut rx, 1))
                    .await??;
                assert_eq!(n, count);
                assert_eq!(reader.errors, 0);
                let ip = Ipv4Packet::new_checked(rx[0].payload())?;
                let port = TcpPacket::new_checked(ip.payload())?.src_port();
                check(&rx, port, false)?;
                flows.push(port);
            }
            flows.sort_unstable();
            assert_eq!(flows, ports);
            if queues == 1 {
                continue;
            }

            // The reverse direction must return on the fd that injected this flow.
            for &port in ports {
                tx.extend((0..count).map(|i| segment(i, port, true)));
            }
            let result = reply_writer.write_batch(&mut tx).await;
            assert_eq!(result.written, (count * queues) as u64, "{result:?}");
            for (q, reader) in readers.iter_mut().enumerate() {
                let mut rx = Vec::new();
                let n = tokio::time::timeout(Duration::from_secs(2), reader.read_batch(&mut rx, 1))
                    .await??;
                assert_eq!(n, count);
                assert_eq!(reader.errors, 0);
                check(&rx, ports[q], true)?;
            }
        }
        Ok(())
    }

    #[test]
    fn device_failures_are_fatal_but_packet_errors_are_isolated() {
        let mut failures = 0;
        for _ in 0..MAX_CONSECUTIVE_ERRORS {
            assert!(packet_error(ErrorKind::InvalidData.into(), &mut failures).is_ok());
        }
        assert_eq!(failures, 0);
        assert!(matches!(
            packet_error(ErrorKind::BrokenPipe.into(), &mut failures),
            Err(TunIoError::Device(_))
        ));
        for _ in 1..MAX_CONSECUTIVE_ERRORS {
            assert!(packet_error(ErrorKind::InvalidInput.into(), &mut failures).is_ok());
        }
        assert!(matches!(
            packet_error(io::Error::other("device error"), &mut failures),
            Err(TunIoError::Repeated(_))
        ));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn no_pi_rejects_empty_and_invalid_versions_without_tripping_breaker()
    -> anyhow::Result<()> {
        use std::os::{fd::IntoRawFd, unix::net::UnixDatagram};
        let (socket, peer) = UnixDatagram::pair()?;
        // SAFETY: into_raw_fd transfers sole ownership of this endpoint.
        let device = unsafe { AsyncDevice::from_fd(socket.into_raw_fd()) }?;
        device.set_ignore_packet_info(false);
        let (_, mut writer) = TunDeviceIo::new(device, false, 1500).split();
        let mut batch = vec![ZCPacket::new_with_payload(&[])];
        batch.extend((0..MAX_CONSECUTIVE_ERRORS).map(|_| ZCPacket::new_with_payload(&[0x50])));
        batch.push(ZCPacket::new_with_payload(&[0x45]));
        let result = writer.write_batch(&mut batch).await;
        assert!(result.fatal.is_none());
        assert_eq!(result.errors, u64::from(MAX_CONSECUTIVE_ERRORS) + 1);
        assert_eq!(result.written, 1);
        peer.set_nonblocking(true)?;
        let mut wire = [0; 4];
        let n = peer.recv(&mut wire)?;
        assert_eq!(&wire[..n], &[0x45]);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn batch_drain_stops_at_limit_and_preserves_packets_before_eof() -> anyhow::Result<()> {
        use std::os::{fd::IntoRawFd, unix::net::UnixDatagram};
        let (rx, peer) = UnixDatagram::pair()?;
        // SAFETY: into_raw_fd transfers sole ownership of the datagram endpoint.
        let device = unsafe { AsyncDevice::from_fd(rx.into_raw_fd()) }?;
        device.set_ignore_packet_info(false);
        let (mut reader, _) = TunDeviceIo::new(device, true, 1500).split();
        let mut batch = Vec::new();
        for seq in 0..3 {
            peer.send(&[0, 0, 0, 2, 0x45, seq])?;
        }
        assert_eq!(reader.read_batch(&mut batch, 2).await?, 2);
        assert_eq!(batch[0].payload(), &[0x45, 0]);
        assert_eq!(batch[1].payload(), &[0x45, 1]);
        assert_eq!(reader.read_batch(&mut batch, 32).await?, 1);
        assert_eq!(batch[2].payload(), &[0x45, 2]);
        peer.send(&[0, 0])?;
        peer.send(&[0, 0, 0, 2, 0x45, 3])?;
        peer.send(&[])?;
        assert_eq!(reader.read_batch(&mut batch, 32).await?, 1);
        assert_eq!(reader.errors, 1);
        assert_eq!(batch[3].payload(), &[0x45, 3]);
        assert_eq!(reader.read_batch(&mut batch, 32).await?, 0);
        Ok(())
    }
}
