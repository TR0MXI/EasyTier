use parking_lot::Mutex;
use std::{
    fmt::Debug,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use async_ringbuf::{AsyncHeapCons, AsyncHeapProd, AsyncHeapRb, traits::*};
use futures::{Sink, SinkExt, Stream, StreamExt};
use uuid::Uuid;

/// 环形套接字队列的默认容量。
pub const RING_SOCKET_CAPACITY: usize = 128;
const RING_SOCKET_RESERVED_CAPACITY: usize = 4;

/// 区分进程内套接字端点的 UUID。
pub type RingSocketId = Uuid;

/// 环形套接字的状态错误。
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum RingSocketError {
    /// 该端点已经拆分。
    #[error("ring socket already split")]
    AlreadySplit,
    /// 对端已关闭。
    #[error("ring socket closed")]
    Closed,
    /// 队列容量已用完。
    #[error("ring socket full")]
    Full,
}

/// 携带未发送元素的写入错误。
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum RingSocketSendError<T> {
    /// 对端已关闭。
    #[error("ring socket closed")]
    Closed(T),
    /// 队列容量已用完。
    #[error("ring socket full")]
    Full(T),
}

/// 从环形队列读取的元素或错误。
pub type RingSocketStreamItem<T> = Result<T, RingSocketError>;

/// 进程内通信的环形套接字。需要节点连接时，由 Ring 隧道层包装该端点并提供协议元数据。
pub struct RingSocket<T> {
    id: RingSocketId,
    parts: Mutex<Option<RingSocketParts<T>>>,
}

struct RingSocketParts<T> {
    recv: AsyncHeapCons<T>,
    send: AsyncHeapProd<T>,
}

impl<T> RingSocket<T> {
    /// 创建单向环形通道（仅分配 1 个底层环形缓冲区，零 UUID 生成与 Mutex 包装）。
    pub fn unidirectional(capacity: usize) -> (RingSocketSender<T>, RingSocketReceiver<T>) {
        Self::unidirectional_with_reserved(capacity, RING_SOCKET_RESERVED_CAPACITY)
    }

    /// 创建带自定义预留控制容量的单向环形通道。
    pub fn unidirectional_with_reserved(
        capacity: usize,
        reserved: usize,
    ) -> (RingSocketSender<T>, RingSocketReceiver<T>) {
        let capacity = std::cmp::max(reserved.saturating_mul(2).max(8), capacity);
        let rb = AsyncHeapRb::new(capacity);
        let (send, recv) = rb.split();
        let id = Uuid::nil();
        (
            RingSocketSender { id, send, reserved },
            RingSocketReceiver { id, recv },
        )
    }

    /// 创建指定容量的互连端点对。
    pub fn pair(capacity: usize) -> (Arc<Self>, Arc<Self>) {
        Self::pair_with_ids(Uuid::new_v4(), Uuid::new_v4(), capacity)
    }

    /// 使用指定端点标识创建互连端点对。
    pub fn pair_with_ids(
        first_id: RingSocketId,
        second_id: RingSocketId,
        capacity: usize,
    ) -> (Arc<Self>, Arc<Self>) {
        let capacity = std::cmp::max(RING_SOCKET_RESERVED_CAPACITY * 2, capacity);
        let first_to_second = AsyncHeapRb::new(capacity);
        let second_to_first = AsyncHeapRb::new(capacity);
        let (first_to_second_send, first_to_second_recv) = first_to_second.split();
        let (second_to_first_send, second_to_first_recv) = second_to_first.split();

        (
            Arc::new(Self {
                id: first_id,
                parts: Mutex::new(Some(RingSocketParts {
                    recv: second_to_first_recv,
                    send: first_to_second_send,
                })),
            }),
            Arc::new(Self {
                id: second_id,
                parts: Mutex::new(Some(RingSocketParts {
                    recv: first_to_second_recv,
                    send: second_to_first_send,
                })),
            }),
        )
    }

    /// 返回本端标识。
    pub fn id(&self) -> RingSocketId {
        self.id
    }

    /// 取得端点的接收端和发送端。
    pub fn split(&self) -> (RingSocketReceiver<T>, RingSocketSender<T>) {
        self.try_split().expect("RingSocket can only be split once")
    }

    /// 尝试拆分端点，重复拆分时返回错误。
    pub fn try_split(
        &self,
    ) -> Result<(RingSocketReceiver<T>, RingSocketSender<T>), RingSocketError> {
        let parts = self
            .parts
            .lock()
            .take()
            .ok_or(RingSocketError::AlreadySplit)?;

        Ok((
            RingSocketReceiver {
                id: self.id,
                recv: parts.recv,
            },
            RingSocketSender {
                id: self.id,
                send: parts.send,
                reserved: RING_SOCKET_RESERVED_CAPACITY,
            },
        ))
    }
}

impl<T> Debug for RingSocket<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingSocket")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// 从环形队列中读取元素的接收端。
pub struct RingSocketReceiver<T> {
    id: RingSocketId,
    recv: AsyncHeapCons<T>,
}

impl<T> RingSocketReceiver<T> {
    pub(crate) fn try_recv(&mut self) -> Option<T> {
        self.recv.try_pop()
    }

    pub(crate) fn try_recv_if(&mut self, accept: impl FnOnce(&T) -> bool) -> Option<T> {
        if self.recv.try_peek().is_some_and(accept) {
            self.try_recv()
        } else {
            None
        }
    }
}

impl<T> Stream for RingSocketReceiver<T> {
    type Item = RingSocketStreamItem<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match ready!(self.get_mut().recv.poll_next_unpin(cx)) {
            Some(item) => Poll::Ready(Some(Ok(item))),
            None => Poll::Ready(None),
        }
    }
}

impl<T> Debug for RingSocketReceiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingSocketReceiver")
            .field("id", &self.id)
            .field("len", &self.recv.base().occupied_len())
            .field("cap", &self.recv.base().capacity())
            .finish()
    }
}

/// 将元素写入环形队列的发送端。
pub struct RingSocketSender<T> {
    id: RingSocketId,
    send: AsyncHeapProd<T>,
    reserved: usize,
}

impl<T> RingSocketSender<T> {
    /// 返回发送环当前是否未关闭且至少存在一个空闲槽位。
    #[inline]
    pub fn has_vacant_slot(&self) -> bool {
        !self.send.is_closed() && self.send.base().vacant_len() > 0
    }

    /// 尝试立即入队，队满时返回原元素。
    pub fn try_send(&mut self, item: T) -> Result<(), RingSocketSendError<T>> {
        if self.send.is_closed() {
            return Err(RingSocketSendError::Closed(item));
        }

        let base = self.send.base();
        if base.occupied_len() >= base.capacity().get().saturating_sub(self.reserved) {
            return Err(RingSocketSendError::Full(item));
        }

        self.send.try_push(item).map_err(|item| {
            if self.send.is_closed() {
                RingSocketSendError::Closed(item)
            } else {
                RingSocketSendError::Full(item)
            }
        })
    }

    /// 尝试写入元素，可使用队列预留容量；队列已满或关闭时返回错误。
    pub fn force_send(&mut self, item: T) -> Result<(), RingSocketSendError<T>> {
        if self.send.is_closed() {
            return Err(RingSocketSendError::Closed(item));
        }

        self.send.try_push(item).map_err(|item| {
            if self.send.is_closed() {
                RingSocketSendError::Closed(item)
            } else {
                RingSocketSendError::Full(item)
            }
        })
    }
}

impl<T> Sink<T> for RingSocketSender<T> {
    type Error = RingSocketError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        ready!(self.get_mut().send.poll_ready_unpin(cx)).map_err(|_| RingSocketError::Closed)?;
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: T) -> Result<(), Self::Error> {
        self.get_mut()
            .force_send(item)
            .map_err(|error| match error {
                RingSocketSendError::Closed(_) => RingSocketError::Closed,
                RingSocketSendError::Full(_) => RingSocketError::Full,
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        ready!(self.get_mut().send.poll_flush_unpin(cx)).map_err(|_| RingSocketError::Closed)?;
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        ready!(self.get_mut().send.poll_close_unpin(cx)).map_err(|_| RingSocketError::Closed)?;
        Poll::Ready(Ok(()))
    }
}

impl<T> Debug for RingSocketSender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingSocketSender")
            .field("id", &self.id)
            .field("len", &self.send.base().occupied_len())
            .field("cap", &self.send.base().capacity())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use crate::packet::ZCPacket;

    use super::*;

    #[tokio::test]
    async fn ring_socket_pair_transfers_packets() {
        let (left, right) = RingSocket::<ZCPacket>::pair(8);
        let (_left_recv, mut left_send) = left.split();
        let (mut right_recv, _right_send) = right.split();

        let packet = ZCPacket::new_with_payload(&[1, 2, 3]);
        left_send.send(packet.clone()).await.unwrap();

        let received = right_recv.next().await.unwrap().unwrap();
        assert_eq!(received.payload(), packet.payload());
    }

    #[test]
    fn ring_socket_split_is_single_use() {
        let (left, _right) = RingSocket::<ZCPacket>::pair(8);

        let _first = left.try_split().unwrap();
        assert_eq!(left.try_split().unwrap_err(), RingSocketError::AlreadySplit);
    }

    #[test]
    fn ring_socket_try_send_reserves_capacity() {
        let (left, _right) = RingSocket::<ZCPacket>::pair(8);
        let (_left_recv, mut left_send) = left.split();

        for _ in 0..4 {
            left_send
                .try_send(ZCPacket::new_with_payload(&[1]))
                .unwrap();
        }

        assert!(
            left_send
                .try_send(ZCPacket::new_with_payload(&[1]))
                .is_err_and(|error| matches!(error, RingSocketSendError::Full(_)))
        );
        assert!(
            left_send
                .force_send(ZCPacket::new_with_payload(&[1]))
                .is_ok()
        );
    }

    #[test]
    fn ring_socket_sync_send_reports_closed_receiver() {
        let (left, right) = RingSocket::<ZCPacket>::pair(8);
        let (_left_recv, mut left_send) = left.split();
        let (right_recv, _right_send) = right.split();
        drop(right_recv);

        assert!(
            left_send
                .try_send(ZCPacket::new_with_payload(&[1]))
                .is_err_and(|error| matches!(error, RingSocketSendError::Closed(_)))
        );
        assert!(
            left_send
                .force_send(ZCPacket::new_with_payload(&[1]))
                .is_err_and(|error| matches!(error, RingSocketSendError::Closed(_)))
        );
    }
}
