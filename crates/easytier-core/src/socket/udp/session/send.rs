use std::{collections::VecDeque, io, net::SocketAddr, sync::Arc};

use futures::StreamExt;

use super::{SendCompletion, UdpSessionClose, UdpSessionCodec, UdpSessionOutbound};
use crate::socket::{ring::RingSocketReceiver, udp::VirtualUdpSocket};

// 限制每次为单个对端处理的工作量，以及每个繁忙会话保留的临时缓冲空间。
const MAX_BATCH_PACKETS: usize = 16;
const MAX_BATCH_BYTES: usize = 64 * 1024;

fn complete(completion: Option<SendCompletion>, result: io::Result<()>) {
    if let Some((notify, payload_len)) = completion {
        let _ = notify.send(result.map(|()| payload_len));
    }
}

/// 同一会话中等待发送的一批数据报，各自保留报文边界。
pub struct UdpSessionSendBurst<'a> {
    current: &'a mut UdpSessionOutbound,
    outgoing: &'a mut RingSocketReceiver<UdpSessionOutbound>,
    close: &'a UdpSessionClose,
    packets_left: usize,
}

impl UdpSessionSendBurst<'_> {
    pub(crate) async fn send_one<S: VirtualUdpSocket>(
        &mut self,
        socket: &S,
        addr: SocketAddr,
    ) -> io::Result<()> {
        let bytes = &self.current.bytes;
        let sent = socket.send_session_datagram(bytes, addr, None).await?;
        check_datagram_sent(sent, bytes.len())
    }

    /// 在可写回调中发送。遇到 `WouldBlock` 时保留当前数据报以便重试。每次成功后先确认再推进，回调返回时由写入器完成当前数据包。
    pub fn try_send_with(
        &mut self,
        mut send: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        while self.packets_left > 0 {
            if *self.close.close.borrow() {
                return Err(super::udp_session_closed_error());
            }
            send(&self.current.bytes)?;
            self.packets_left -= 1;
            if self.packets_left > 0
                && let Some(next) = self.outgoing.try_recv_if(|p| p.segment_size.is_none())
            {
                complete(self.current.completion.take(), Ok(()));
                *self.current = next;
            } else {
                self.packets_left = 0;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct SendBatch {
    bytes: Vec<u8>,
    completions: VecDeque<Option<SendCompletion>>,
}

impl SendBatch {
    fn push(&mut self, packet: UdpSessionOutbound) {
        self.bytes.extend_from_slice(&packet.bytes);
        self.completions.push_back(packet.completion);
    }

    async fn send<S: VirtualUdpSocket>(
        &mut self,
        socket: &S,
        addr: SocketAddr,
        stride: usize,
        allow_gso: &mut bool,
        close: &UdpSessionClose,
    ) -> io::Result<()> {
        let mut remaining = self.bytes.as_slice();
        while !remaining.is_empty() {
            if *close.close.borrow() {
                return Err(super::udp_session_closed_error());
            }
            let segmented = *allow_gso && self.completions.len() > 1;
            let bytes = if segmented {
                remaining
            } else {
                &remaining[..stride.min(remaining.len())]
            };
            let result = socket
                .send_session_datagram(bytes, addr, segmented.then_some(stride))
                .await;
            let accepted = match result {
                Ok(n) if n == bytes.len() || (n > 0 && n < bytes.len() && n % stride == 0) => n,
                Err(err) if segmented && err.kind() == io::ErrorKind::Unsupported => {
                    *allow_gso = false;
                    continue;
                }
                result => {
                    let err = result.err().unwrap_or_else(invalid_send_count);
                    // GSO 提交失败涉及批次中所有剩余项，单包失败只影响自身。未尝试的发送按正常关闭处理。
                    let count = if segmented { self.completions.len() } else { 1 };
                    let err = Arc::new(err);
                    for completion in self.completions.drain(..count) {
                        complete(completion, Err(io::Error::new(err.kind(), err.clone())));
                    }
                    return Err(io::Error::new(err.kind(), err));
                }
            };
            for completion in self.completions.drain(..accepted.div_ceil(stride)) {
                complete(completion, Ok(()));
            }
            remaining = &remaining[accepted..];
        }
        self.bytes.clear();
        Ok(())
    }
}

fn invalid_send_count() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "UDP send did not report a prefix of whole datagrams",
    )
}

pub(super) async fn forward_udp_session_to_socket<S: VirtualUdpSocket>(
    socket: Arc<S>,
    peer_addr: SocketAddr,
    codec: UdpSessionCodec,
    mut outgoing: RingSocketReceiver<UdpSessionOutbound>,
    close: UdpSessionClose,
) {
    let mut allow_gso = socket.max_gso_segments() > 1;
    let mut batch = SendBatch::default();
    while let Some(item) = outgoing.next().await {
        let Ok(mut packet) = item else {
            close.close();
            break;
        };
        if *close.close.borrow() {
            break;
        }
        if let Some(stride) = packet.segment_size {
            let result = send_segmented_identity(
                &*socket,
                peer_addr,
                &packet.bytes,
                stride,
                &mut allow_gso,
                &close,
            )
            .await;
            match result {
                Ok(()) => complete(packet.completion, Ok(())),
                Err(err) => {
                    tracing::debug!(?err, ?peer_addr, "udp session segmented send error");
                    complete(packet.completion, Err(err));
                    close.close();
                    break;
                }
            }
            continue;
        }
        let stride = packet.bytes.len();
        let limit = if allow_gso && matches!(codec, UdpSessionCodec::EasyTierData { .. }) {
            socket.max_gso_segments().min(MAX_BATCH_PACKETS)
        } else {
            1
        };
        let take_next = |outgoing: &mut RingSocketReceiver<UdpSessionOutbound>, budget: usize| {
            outgoing.try_recv_if(|next| {
                next.segment_size.is_none()
                    && !next.bytes.is_empty()
                    && next.bytes.len() <= stride.min(budget)
            })
        };

        if limit > 1
            && let Some(second) = take_next(&mut outgoing, MAX_BATCH_BYTES - stride)
        {
            batch.push(packet);
            batch.push(second);
            while batch.completions.len() < limit && batch.bytes.len() % stride == 0 {
                let Some(next) = take_next(&mut outgoing, MAX_BATCH_BYTES - batch.bytes.len())
                else {
                    break;
                };
                batch.push(next);
            }
            if let Err(err) = batch
                .send(&*socket, peer_addr, stride, &mut allow_gso, &close)
                .await
            {
                tracing::debug!(?err, ?peer_addr, "udp session batch send error");
                close.close();
                break;
            }
        } else {
            let result = match codec {
                UdpSessionCodec::EasyTierData { .. } => {
                    let mut burst = UdpSessionSendBurst {
                        current: &mut packet,
                        outgoing: &mut outgoing,
                        close: &close,
                        packets_left: MAX_BATCH_PACKETS,
                    };
                    socket.send_session_burst(peer_addr, &mut burst).await
                }
                UdpSessionCodec::Identity if packet.completion.is_none() => {
                    let mut burst = UdpSessionSendBurst {
                        current: &mut packet,
                        outgoing: &mut outgoing,
                        close: &close,
                        packets_left: MAX_BATCH_PACKETS,
                    };
                    socket.send_session_burst(peer_addr, &mut burst).await
                }
                UdpSessionCodec::Identity => socket
                    .send_to(&packet.bytes, peer_addr)
                    .await
                    .and_then(|n| check_datagram_sent(n, stride)),
            };
            match result {
                Ok(()) => complete(packet.completion, Ok(())),
                Err(err) => {
                    tracing::debug!(?err, ?peer_addr, "udp session send error");
                    complete(packet.completion, Err(err));
                    close.close();
                    break;
                }
            }
        }
    }
}

async fn send_segmented_identity<S: VirtualUdpSocket>(
    socket: &S,
    peer_addr: SocketAddr,
    bytes: &[u8],
    stride: usize,
    allow_gso: &mut bool,
    close: &UdpSessionClose,
) -> io::Result<()> {
    if stride == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero UDP GSO segment size",
        ));
    }
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if *close.close.borrow() {
            return Err(super::udp_session_closed_error());
        }
        let max_gso_bytes = socket
            .max_gso_segments()
            .min(MAX_BATCH_PACKETS)
            .saturating_mul(stride)
            .min(MAX_BATCH_BYTES);
        let segmented = *allow_gso && remaining.len() > stride && max_gso_bytes > stride;
        let chunk = if segmented {
            &remaining[..remaining.len().min(max_gso_bytes)]
        } else {
            &remaining[..stride.min(remaining.len())]
        };
        let result = socket
            .send_session_datagram(chunk, peer_addr, segmented.then_some(stride))
            .await;
        match result {
            Ok(n)
                if n == chunk.len()
                    || (segmented && n > 0 && n < chunk.len() && n % stride == 0) =>
            {
                remaining = &remaining[n..];
            }
            Err(err) if segmented && err.kind() == io::ErrorKind::Unsupported => {
                *allow_gso = false;
            }
            Err(err) => return Err(err),
            Ok(_) => return Err(invalid_send_count()),
        }
    }
    Ok(())
}

fn check_datagram_sent(sent: usize, len: usize) -> io::Result<()> {
    if sent == len {
        Ok(())
    } else {
        Err(invalid_send_count())
    }
}
