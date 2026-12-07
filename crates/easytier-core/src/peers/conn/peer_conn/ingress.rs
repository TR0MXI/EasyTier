//! 握手完成后对数据限速，并在控制处理、直达队列和通用队列之间分流。
use std::{pin::pin, sync::Arc};

use futures::{Stream, StreamExt};
use tokio::sync::broadcast;

use super::{
    DirectPeerData, MpscTunnelSender, PacketRecvChan, PacketType, PeerPacketIngress, TunnelError,
    ZCPacket, data_packet_payload_len, send_peer_packet_to_chan,
};
use crate::{
    foundation::{time::Instant, token_bucket::ArcByteLimiter},
    peers::context::PeerTraffic,
    tunnel::{StreamItem, filter::BudgetedFilterStream},
};

pub(super) struct PacketDispatch {
    pub(super) direct_data: Option<DirectPeerData>,
    pub(super) general: PacketRecvChan,
    pub(super) ingress: PeerPacketIngress,
    pub(super) network_name: String,
    pub(super) traffic: Arc<PeerTraffic>,
    pub(super) control: broadcast::Sender<(ZCPacket, Instant)>,
    pub(super) sink: MpscTunnelSender,
}

// 下游已关闭或首部损坏会终止读循环；只有来自隧道的错误作为任务错误上报。
#[derive(Debug)]
pub(super) enum End {
    Stop,
    Tunnel(TunnelError),
}

impl From<TunnelError> for End {
    fn from(error: TunnelError) -> Self {
        Self::Tunnel(error)
    }
}

impl PacketDispatch {
    async fn consume(&mut self, mut packet: ZCPacket) -> Result<(), End> {
        let Some(header) = packet.peer_manager_header() else {
            tracing::error!(?packet, "cannot decode peer manager header");
            return Err(End::Stop);
        };
        let len = packet.buf_len() as u64;
        if header.packet_type == PacketType::Ping as u8 {
            self.traffic.record_control_rx(&self.network_name, len);
            if let Some(hdr) = packet.mut_peer_manager_header() {
                hdr.packet_type = PacketType::Pong as u8;
            }
            // 使用非阻塞 try_send 回复 Pong，避免出站拥塞或半开锁死整条连接的 RX 循环。
            match self.sink.try_send(packet) {
                Ok(()) => self.traffic.record_control_tx(&self.network_name, len),
                Err(TunnelError::Shutdown) => {
                    tracing::debug!("peer conn sink shut down while replying pong");
                    return Err(End::Stop);
                }
                Err(error) => tracing::debug!(?error, "peer conn drop pong on congested sink"),
            }
        } else if header.packet_type == PacketType::Pong as u8 {
            self.traffic.record_control_rx(&self.network_name, len);
            if let Err(error) = self.control.send((packet, Instant::now())) {
                tracing::debug!(
                    ?error,
                    "peer conn drop pong with no active pinger subscriber"
                );
            }
        } else {
            match &self.direct_data {
                Some(data) if data.accepts(header, packet.batch_len()) => {
                    // 直接投递到本地数据队列；队列满时宁可丢弃可重传数据包，也绝不阻塞同循环内的 Ping/Pong 处理。
                    match data.sender.try_send(packet) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            tracing::trace!("drop direct data packet on full peer receive queue");
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            return Err(End::Stop);
                        }
                    }
                }
                _ => send_peer_packet_to_chan(&self.general, packet, self.ingress)
                    .await
                    .map_err(|_| End::Stop)?,
            }
        }
        Ok(())
    }
}

fn rate_limited_stream(
    stream: impl Stream<Item = StreamItem> + Send,
    limiter: Option<ArcByteLimiter>,
) -> impl Stream<Item = StreamItem> + Send {
    BudgetedFilterStream::new(stream, move |item: StreamItem| match item {
        Ok(packet) => {
            if let Some(limiter) = &limiter
                && let Some(len) = data_packet_payload_len(&packet)
                && !limiter.try_consume(len)
            {
                return None;
            }
            Some(Ok(packet))
        }
        Err(error) => Some(Err(error)),
    })
}

trait PacketConsumer {
    fn consume_packet(&mut self, packet: ZCPacket) -> impl Future<Output = Result<(), End>>;
}

impl PacketConsumer for PacketDispatch {
    fn consume_packet(&mut self, packet: ZCPacket) -> impl Future<Output = Result<(), End>> {
        self.consume(packet)
    }
}

pub(super) async fn run(
    stream: impl Stream<Item = StreamItem> + Send,
    limiter: Option<ArcByteLimiter>,
    dispatch: PacketDispatch,
) -> Result<(), TunnelError> {
    let result = run_loop(stream, limiter, dispatch).await;
    if let Err(error) = &result {
        tracing::error!(?error, "peer conn recv error");
    }
    result
}

async fn run_loop(
    stream: impl Stream<Item = StreamItem> + Send,
    limiter: Option<ArcByteLimiter>,
    mut consumer: impl PacketConsumer,
) -> Result<(), TunnelError> {
    let mut stream = pin!(rate_limited_stream(stream, limiter));
    while let Some(item) = stream.next().await {
        // 完成当前交付再读取下一项，包括下一项是流错误的情况。
        let outcome = match item {
            Ok(packet) => consumer.consume_packet(packet).await,
            Err(error) => Err(End::from(error)),
        };
        match outcome {
            Ok(()) => {}
            Err(End::Stop) => return Ok(()),
            Err(End::Tunnel(error)) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
async fn run_with_consumer<F>(
    stream: impl Stream<Item = StreamItem> + Send,
    limiter: Option<ArcByteLimiter>,
    consume: F,
) -> Result<(), TunnelError>
where
    F: AsyncFnMut(ZCPacket) -> Result<(), End>,
{
    struct FnConsumer<F>(F);
    impl<F: AsyncFnMut(ZCPacket) -> Result<(), End>> PacketConsumer for FnConsumer<F> {
        async fn consume_packet(&mut self, packet: ZCPacket) -> Result<(), End> {
            (self.0)(packet).await
        }
    }
    run_loop(stream, limiter, FnConsumer(consume)).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures::{FutureExt, channel::oneshot, stream};

    use super::*;
    use crate::{foundation::token_bucket::ByteLimiter, tunnel::filter::DEFAULT_RX_POLL_BUDGET};

    struct DropAllLimiter;

    impl ByteLimiter for DropAllLimiter {
        fn try_consume(&self, _bytes: u64) -> bool {
            false
        }
    }

    fn make_data_packet(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet
    }

    #[tokio::test]
    async fn ingress_waits_for_current_delivery_before_reading_terminal_error() {
        let reads = AtomicUsize::new(0);
        let input = stream::iter([
            Ok(make_data_packet(&[7])),
            Err(TunnelError::Shutdown),
            Ok(make_data_packet(&[9])),
        ])
        .inspect(|_| {
            reads.fetch_add(1, Ordering::Relaxed);
        });
        let (open, gate) = oneshot::channel();
        let mut gate = Some(gate);
        let output = std::sync::Mutex::new(Vec::new());

        let result = {
            let mut task = pin!(run_with_consumer(input, None, async |packet| {
                if let Some(gate) = gate.take() {
                    gate.await.unwrap();
                }
                output.lock().unwrap().push(packet.payload()[0]);
                Ok(())
            }));
            assert!(task.as_mut().now_or_never().is_none());
            assert_eq!(reads.load(Ordering::Relaxed), 1);
            open.send(()).unwrap();
            task.await
        };

        assert!(matches!(result, Err(TunnelError::Shutdown)));
        assert_eq!(output.into_inner().unwrap(), vec![7]);
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn rate_limit_drop_storm_yields_after_poll_budget() {
        let limiter: ArcByteLimiter = Arc::new(DropAllLimiter);
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_for_stream = reads.clone();
        let input = stream::iter(
            (0..DEFAULT_RX_POLL_BUDGET * 2).map(|_| Ok(make_data_packet(&[1, 2, 3, 4]))),
        )
        .inspect(move |_| {
            reads_for_stream.fetch_add(1, Ordering::Relaxed);
        });

        let mut limited = pin!(rate_limited_stream(input, Some(limiter.clone())));
        assert!(futures::poll!(limited.next()).is_pending());
        assert_eq!(reads.load(Ordering::Relaxed), DEFAULT_RX_POLL_BUDGET);

        // 验证同线程并发任务在连续超限速丢包风暴下不会被饿死。
        let co_task_ran = Arc::new(AtomicBool::new(false));
        let co_task_flag = co_task_ran.clone();
        let storm_reads = Arc::new(AtomicUsize::new(0));
        let storm_reads_clone = storm_reads.clone();
        let storm_stream = stream::iter(
            (0..DEFAULT_RX_POLL_BUDGET * 3).map(|_| Ok(make_data_packet(&[1, 2, 3, 4]))),
        )
        .inspect(move |_| {
            storm_reads_clone.fetch_add(1, Ordering::Relaxed);
        });

        let storm = tokio::spawn(run_with_consumer(storm_stream, Some(limiter), |_| async {
            Ok(())
        }));
        let peer_task = tokio::spawn(async move {
            co_task_flag.store(true, Ordering::Relaxed);
        });

        peer_task.await.unwrap();
        assert!(co_task_ran.load(Ordering::Relaxed));
        storm.await.unwrap().unwrap();
        assert_eq!(
            storm_reads.load(Ordering::Relaxed),
            DEFAULT_RX_POLL_BUDGET * 3
        );
    }
}
