use std::{
    any::Any,
    collections::VecDeque,
    io::IoSlice,
    pin::Pin,
    task::{Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{Sink, Stream};
use pin_project_lite::pin_project;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::{poll_read_buf, poll_write_buf};
use zerocopy::FromBytes as _;

use crate::{
    packet::{
        PEER_MANAGER_HEADER_SIZE, TCP_TUNNEL_HEADER_SIZE, TCPTunnelHeader, ZCPacket, ZCPacketType,
    },
    tunnel::{SinkError, SinkItem, StreamItem, TunnelError},
};

/// TCP 隧道缓冲分配使用的参考帧长。
pub const TCP_MTU_BYTES: usize = 2000;
const MIN_READ_SLAB_BYTES: usize = 32 * 1024;

/// 剩余可写空间小于下限时，为后续数据预留至少 `max_size` 字节的可写空间。
pub fn reserve_buf(buf: &mut BytesMut, min_size: usize, max_size: usize) {
    if buf.capacity().saturating_sub(buf.len()) < min_size {
        buf.reserve(max_size);
    }
}

pin_project! {
    /// 从异步字节流中取出带长度前缀的节点包。
    pub struct FramedReader<R> {
        #[pin]
        reader: R,
        buf: BytesMut,
        max_packet_size: usize,
        _associate_data: Option<Box<dyn Any + Send + 'static>>,
        error: Option<TunnelError>,
    }
}

impl<R> FramedReader<R> {
    /// 从字节流读取帧，并限制单个数据包的大小。
    pub fn new(reader: R, max_packet_size: usize) -> Self {
        Self::new_with_associate_data(reader, max_packet_size, None)
    }

    /// 创建携带关联状态的帧处理器。
    pub fn new_with_associate_data(
        reader: R,
        max_packet_size: usize,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(max_packet_size),
            max_packet_size,
            _associate_data: associate_data,
            error: None,
        }
    }

    /// 从缓冲区提取一帧完整数据。
    pub fn extract_one_packet(
        buf: &mut BytesMut,
        max_packet_size: usize,
    ) -> Option<Result<ZCPacket, TunnelError>> {
        if buf.len() < TCP_TUNNEL_HEADER_SIZE {
            return None;
        }

        let header = TCPTunnelHeader::ref_from_prefix(&buf[..]).unwrap().0;
        let body_len = header.len.get() as usize;
        if body_len > max_packet_size {
            return Some(Err(TunnelError::InvalidPacket("body too long".to_owned())));
        }

        if body_len < PEER_MANAGER_HEADER_SIZE {
            return Some(Err(TunnelError::InvalidPacket("body too short".to_owned())));
        }

        if buf.len() < TCP_TUNNEL_HEADER_SIZE + body_len {
            return None;
        }

        let packet_buf = buf.split_to(TCP_TUNNEL_HEADER_SIZE + body_len);
        Some(Ok(ZCPacket::new_from_buf(packet_buf, ZCPacketType::TCP)))
    }
}

impl<R> Stream for FramedReader<R>
where
    R: AsyncRead + Send + 'static + Unpin,
{
    type Item = StreamItem;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let mut this = self.project();

        loop {
            if let Some(error) = this.error.as_ref() {
                tracing::warn!("poll_next on a failed FramedReader, {:?}", error);
                return Poll::Ready(None);
            }

            if let Some(packet) = Self::extract_one_packet(this.buf, *this.max_packet_size) {
                if let Err(TunnelError::InvalidPacket(msg)) = packet.as_ref() {
                    this.error.replace(TunnelError::InvalidPacket(msg.clone()));
                }
                return Poll::Ready(Some(packet));
            }

            let min_size = this.max_packet_size.saturating_add(TCP_TUNNEL_HEADER_SIZE);
            let alloc_size = min_size.saturating_mul(4).max(MIN_READ_SLAB_BYTES);
            reserve_buf(this.buf, min_size, alloc_size);

            match ready!(poll_read_buf(this.reader.as_mut(), cx, this.buf)) {
                Ok(0) => return Poll::Ready(None),
                Ok(_) => {}
                Err(error) => return Poll::Ready(Some(Err(TunnelError::IOError(error)))),
            }
        }
    }
}

/// 将节点包转换为传输字节的接口。
pub trait ZCPacketToBytes {
    /// 消费节点包并返回编码后的帧。
    fn zcpacket_into_bytes(&self, zc_packet: ZCPacket) -> Result<Bytes, TunnelError>;
}

/// 为 TCP 隧道添加长度首部的转换器。
pub struct TcpZCPacketToBytes;

impl ZCPacketToBytes for TcpZCPacketToBytes {
    fn zcpacket_into_bytes(&self, item: ZCPacket) -> Result<Bytes, TunnelError> {
        let mut item = item.convert_type(ZCPacketType::TCP);

        let tcp_len = PEER_MANAGER_HEADER_SIZE + item.payload_len();
        let Some(header) = item.mut_tcp_tunnel_header() else {
            return Err(TunnelError::InvalidPacket("packet too short".to_owned()));
        };
        let tcp_len_u32: u32 = tcp_len
            .try_into()
            .map_err(|_| TunnelError::ExceedMaxPacketSize(u32::MAX as usize, tcp_len))?;
        header.len.set(tcp_len_u32);

        Ok(item.into_bytes())
    }
}

struct SendBufs {
    bufs: VecDeque<Bytes>,
}

impl SendBufs {
    fn new() -> Self {
        Self {
            bufs: VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.bufs.len()
    }

    fn push(&mut self, buf: Bytes) {
        debug_assert!(buf.has_remaining());
        self.bufs.push_back(buf);
    }
}

impl Buf for SendBufs {
    fn remaining(&self) -> usize {
        self.bufs.iter().map(Buf::remaining).sum()
    }

    fn chunk(&self) -> &[u8] {
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    fn advance(&mut self, mut cnt: usize) {
        while cnt > 0 {
            let Some(front) = self.bufs.front_mut() else {
                return;
            };
            let rem = front.remaining();
            if rem > cnt {
                front.advance(cnt);
                return;
            }
            front.advance(rem);
            cnt -= rem;
            self.bufs.pop_front();
        }
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        if dst.is_empty() {
            return 0;
        }

        let mut count = 0;
        for buf in &self.bufs {
            count += buf.chunks_vectored(&mut dst[count..]);
            if count == dst.len() {
                break;
            }
        }
        count
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        match self.bufs.front_mut() {
            Some(front) if front.remaining() == len => {
                let bytes = front.copy_to_bytes(len);
                self.bufs.pop_front();
                bytes
            }
            Some(front) if front.remaining() > len => front.copy_to_bytes(len),
            _ => {
                assert!(len <= self.remaining(), "len greater than remaining");
                let mut bytes = BytesMut::with_capacity(len);
                bytes.put(self.take(len));
                bytes.freeze()
            }
        }
    }
}

pin_project! {
    /// 编码节点包并将完整帧写入异步字节流。
    pub struct FramedWriter<W, C> {
        #[pin]
        writer: W,
        sending_bufs: SendBufs,
        _associate_data: Option<Box<dyn Any + Send + 'static>>,
        converter: C,
    }
}

impl<W, C> FramedWriter<W, C> {
    fn max_buffer_count(&self) -> usize {
        64
    }
}

impl<W> FramedWriter<W, TcpZCPacketToBytes> {
    /// 创建向异步字节流写入帧的发送端。
    pub fn new(writer: W) -> Self {
        Self::new_with_associate_data(writer, None)
    }

    /// 创建携带关联状态的帧处理器。
    pub fn new_with_associate_data(
        writer: W,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            writer,
            sending_bufs: SendBufs::new(),
            _associate_data: associate_data,
            converter: TcpZCPacketToBytes,
        }
    }
}

impl<W, C: ZCPacketToBytes + Send + 'static> FramedWriter<W, C> {
    /// 使用指定转换器创建写入端。
    pub fn new_with_converter(writer: W, converter: C) -> Self {
        Self::new_with_converter_and_associate_data(writer, converter, None)
    }

    /// 创建带自定义转换器及关联状态的写入端。
    pub fn new_with_converter_and_associate_data(
        writer: W,
        converter: C,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            writer,
            sending_bufs: SendBufs::new(),
            _associate_data: associate_data,
            converter,
        }
    }
}

impl<W, C> Sink<SinkItem> for FramedWriter<W, C>
where
    W: AsyncWrite + Send + 'static,
    C: ZCPacketToBytes + Send + 'static,
{
    type Error = SinkError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let max_buffer_count = self.max_buffer_count();
        if self.sending_bufs.len() >= max_buffer_count {
            self.as_mut().poll_flush(cx)
        } else {
            tracing::trace!(bufs_cnt = self.sending_bufs.len(), "ready to send");
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(self: Pin<&mut Self>, item: SinkItem) -> Result<(), Self::Error> {
        let this = self.project();
        this.sending_bufs
            .push(this.converter.zcpacket_into_bytes(item)?);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let mut this = self.project();
        let mut remaining = this.sending_bufs.remaining();
        while remaining != 0 {
            let n = ready!(poll_write_buf(this.writer.as_mut(), cx, this.sending_bufs))?;
            if n == 0 {
                return Poll::Ready(Err(TunnelError::IOError(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write frame to transport",
                ))));
            }
            remaining -= n;
        }

        tracing::trace!(?remaining, "flushed");
        ready!(this.writer.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.project().writer.poll_shutdown(cx))?;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framed_reader_rejects_short_peer_manager_body() {
        let mut buf = BytesMut::new();
        buf.put_u32_le((PEER_MANAGER_HEADER_SIZE - 1) as u32);
        buf.resize(TCP_TUNNEL_HEADER_SIZE + PEER_MANAGER_HEADER_SIZE - 1, 0);

        let ret = FramedReader::<tokio::io::Empty>::extract_one_packet(&mut buf, 2000);

        assert!(matches!(
            ret,
            Some(Err(TunnelError::InvalidPacket(msg))) if msg == "body too short"
        ));
    }

    #[test]
    fn send_bufs_exposes_all_queued_buffers_for_vectored_write() {
        let mut bufs = SendBufs::new();
        bufs.push(Bytes::from_static(b"abc"));
        bufs.push(Bytes::from_static(b"defg"));

        let mut slices = [IoSlice::new(&[]); 4];
        let count = bufs.chunks_vectored(&mut slices);

        assert_eq!(count, 2);
        assert_eq!(&*slices[0], b"abc");
        assert_eq!(&*slices[1], b"defg");
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    use futures::StreamExt;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn reads_fragmented_and_buffered_frames() {
        let (reader, mut writer) = tokio::io::duplex(256);
        let mut frames = FramedReader::new(reader, 64);
        let encode = |payload: &[u8]| {
            TcpZCPacketToBytes
                .zcpacket_into_bytes(ZCPacket::new_with_payload(payload))
                .unwrap()
        };
        let first = encode(&[1; 64 - PEER_MANAGER_HEADER_SIZE]);
        let second = encode(b"second");

        writer.write_all(&first[..1]).await.unwrap();
        assert!(futures::poll!(frames.next()).is_pending());
        writer.write_all(&first[1..64]).await.unwrap();
        assert!(futures::poll!(frames.next()).is_pending());
        writer.write_all(&first[64..]).await.unwrap();
        writer.write_all(&second).await.unwrap();
        drop(writer);

        assert_eq!(
            frames.next().await.unwrap().unwrap().payload(),
            &[1; 64 - PEER_MANAGER_HEADER_SIZE]
        );
        assert_eq!(frames.next().await.unwrap().unwrap().payload(), b"second");
        assert!(frames.next().await.is_none());
    }

    #[tokio::test]
    #[ignore = "release performance baseline"]
    async fn bench_framed_read_1400() {
        let mut template = ZCPacket::new_with_payload(&vec![0x3cu8; 1400]);
        template.fill_peer_manager_hdr(1, 2, 1);
        let frame = TcpZCPacketToBytes.zcpacket_into_bytes(template).unwrap();
        let frame_count = 2_000usize;
        let mut wire = Vec::with_capacity(frame.len() * frame_count);
        for _ in 0..frame_count {
            wire.extend_from_slice(&frame);
        }

        let wire = Bytes::from(wire);
        for sample in 0..10 {
            let start = std::time::Instant::now();
            let mut frames = FramedReader::new(std::io::Cursor::new(wire.clone()), TCP_MTU_BYTES);
            let mut count = 0usize;
            while let Some(item) = frames.next().await {
                let pkt = item.unwrap();
                std::hint::black_box(pkt.payload().len());
                count += 1;
            }
            assert_eq!(count, frame_count);
            if sample > 0 {
                println!(
                    "framed_read_1400_ns {}",
                    start.elapsed().as_nanos() / frame_count as u128
                );
            }
        }
    }
}
