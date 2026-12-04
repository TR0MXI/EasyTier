use futures::{Sink, Stream};
pub use smoltcp::phy::DeviceCapabilities;
use smoltcp::{
    phy::{Device, RxToken, TxToken},
    time::Instant,
};
use std::{collections::VecDeque, io};

/// 设备默认的最大突发包数。
pub(crate) const DEFAULT_MAX_BURST_SIZE: usize = 100;

/// 调用方移交给协议栈的入站缓冲区。支持带偏移的载荷视图。
pub type Packet = bytes::BytesMut;

/// 异步收发数据包的设备接口。
pub trait AsyncDevice:
    Stream<Item = io::Result<Packet>> + Sink<Vec<u8>, Error = io::Error> + Send + Unpin
{
    /// 查询设备支持的能力。
    fn capabilities(&self) -> &DeviceCapabilities;
}

impl<T> AsyncDevice for Box<T>
where
    T: AsyncDevice,
{
    fn capabilities(&self) -> &DeviceCapabilities {
        (**self).capabilities()
    }
}

/// 同步收发数据包的设备接口。
pub(crate) struct BufferDevice {
    caps: DeviceCapabilities,
    max_burst_size: usize,
    recv_queue: VecDeque<Packet>,
    send_queue: VecDeque<Vec<u8>>,
}

/// 缓冲设备提供的收包令牌。
pub(crate) struct BufferRxToken(Packet);

impl RxToken for BufferRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// 缓冲设备提供的发包令牌。
pub(crate) struct BufferTxToken<'a>(&'a mut BufferDevice);

impl<'d> TxToken for BufferTxToken<'d> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);

        self.0.send_queue.push_back(buffer);

        result
    }
}

impl Device for BufferDevice {
    type RxToken<'a>
        = BufferRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = BufferTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.recv_queue
            .pop_front()
            .map(|p| (BufferRxToken(p), BufferTxToken(self)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.send_queue.len() < self.max_burst_size {
            Some(BufferTxToken(self))
        } else {
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.caps.clone()
    }
}

impl BufferDevice {
    pub(crate) fn new(caps: DeviceCapabilities) -> BufferDevice {
        let max_burst_size = caps.max_burst_size.unwrap_or(DEFAULT_MAX_BURST_SIZE);
        BufferDevice {
            caps,
            max_burst_size,
            recv_queue: VecDeque::with_capacity(max_burst_size),
            send_queue: VecDeque::with_capacity(max_burst_size),
        }
    }
    pub(crate) fn swap_send_queue(&mut self, drained: &mut VecDeque<Vec<u8>>) {
        std::mem::swap(&mut self.send_queue, drained);
    }
    pub(crate) fn push_recv_queue(&mut self, p: impl Iterator<Item = Packet>) {
        self.recv_queue.extend(p.take(self.available_recv_queue()));
    }
    pub(crate) fn available_recv_queue(&self) -> usize {
        self.max_burst_size - self.recv_queue.len()
    }
    pub(crate) fn need_wait(&self) -> bool {
        self.recv_queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;

    #[test]
    fn ingress_token_borrows_the_original_payload() {
        let mut packet = Packet::from(&b"headpayload"[..]);
        packet.advance(4);
        let start = packet.as_ptr();
        let mut device = BufferDevice::new(DeviceCapabilities::default());
        device.push_recv_queue(std::iter::once(packet));
        let (token, _) = device.receive(Instant::from_millis(0)).unwrap();
        token.consume(|bytes| {
            assert_eq!(bytes, b"payload");
            assert_eq!(bytes.as_ptr(), start);
        });
    }
}
