use futures::{Sink, Stream};
use smoltcp::phy::DeviceCapabilities;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio_util::sync::{PollSendError, PollSender};

use super::device::AsyncDevice;

/// 使用通道收发数据包的网络设备。
pub struct ChannelDevice {
    recv: Receiver<io::Result<super::device::Packet>>,
    send: PollSender<Vec<u8>>,
    caps: DeviceCapabilities,
}

/// 网络设备、接收外部 IP 包的发送端，以及输出已编码 IP 包的接收端。
pub type DeviceChannels = (
    ChannelDevice,
    Sender<io::Result<super::device::Packet>>,
    Receiver<Vec<u8>>,
);

impl ChannelDevice {
    /// 从收发通道创建网络设备。`caps` 描述设备能力，调用方须设置 `DeviceCapabilities::max_transmission_unit`。
    pub fn new(caps: DeviceCapabilities) -> DeviceChannels {
        let (tx1, rx1) = channel(1000);
        let (tx2, rx2) = channel(1000);
        (
            ChannelDevice {
                send: PollSender::new(tx1),
                recv: rx2,
                caps,
            },
            tx2,
            rx1,
        )
    }
}

impl Stream for ChannelDevice {
    type Item = io::Result<super::device::Packet>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.recv.poll_recv(cx)
    }
}

fn map_err(e: PollSendError<Vec<u8>>) -> io::Error {
    io::Error::other(e)
}

impl Sink<Vec<u8>> for ChannelDevice {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.send.poll_reserve(cx).map_err(map_err)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        self.send.send_item(item).map_err(map_err)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.send).poll_flush(cx).map_err(map_err)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.send).poll_close(cx).map_err(map_err)
    }
}

impl AsyncDevice for ChannelDevice {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}
