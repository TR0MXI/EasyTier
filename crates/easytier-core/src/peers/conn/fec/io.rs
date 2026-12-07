use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{SinkExt, Stream};
use tokio::task::JoinHandle;

use crate::{
    foundation::time::{Duration, Instant, sleep_until, timeout},
    packet::ZCPacket,
    tunnel::{
        StreamItem, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        filter::{BudgetedFilterStream, TunnelFilter},
        mpsc::{MpscTunnelReceiver, MpscTunnelSender},
    },
};

use super::{PeerConnFec, send::Tx, wire};

pub(crate) struct PeerConnFecIo {
    sender: Option<MpscTunnelSender>,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
    fec: Arc<PeerConnFec>,
    _tunnel: Box<dyn Tunnel>,
}

struct CloseOnDrop(Arc<PeerConnFec>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl PeerConnFecIo {
    pub(crate) fn new(
        tunnel: Box<dyn Tunnel>,
        filter: impl TunnelFilter + 'static,
        fec: Arc<PeerConnFec>,
    ) -> Self {
        let (stream, sink) = tunnel.split();
        let (sender, receiver) = MpscTunnelReceiver::channel(true);
        let filter = Arc::new(filter);
        let task = tokio::spawn(writer(receiver, sink, filter.clone(), fec.clone()));
        Self {
            sender: Some(sender),
            stream: Some(Box::pin(receive_stream(stream, fec.clone(), filter))),
            task,
            fec,
            _tunnel: tunnel,
        }
    }

    pub(crate) fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub(crate) fn get_sink(&self) -> MpscTunnelSender {
        self.sender.as_ref().unwrap().clone()
    }

    pub(crate) fn close(&mut self) {
        self.sender.take();
        self.fec.close();
        self.task.abort();
    }
}

impl Drop for PeerConnFecIo {
    fn drop(&mut self) {
        self.close();
    }
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn write_one(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    packet: ZCPacket,
    fec: &PeerConnFec,
    tx: &mut Tx,
) -> Result<(), TunnelError> {
    // 缓存维护唤醒后继续轮询原发送操作；重试已被部分接受的 Sink::send 可能重复发包。
    let send = timeout(Duration::from_secs(7), sink.send(packet));
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result?,
            _ = deadline(fec.deadline().into_iter().chain(tx.expiry_deadline()).min()) => {
                let now = Instant::now();
                fec.expire(now);
                tx.expire(now);
            },
            _ = fec.writer_wake.notified() => {
                if fec.closed() { return Err(TunnelError::Shutdown); }
            }
        }
    }
}

async fn write_disabled_loop<F: TunnelFilter + 'static>(
    receiver: &mut MpscTunnelReceiver,
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    filter: &F,
    fec: &PeerConnFec,
) -> Result<(), TunnelError> {
    const DISABLED_BATCH_LIMIT: usize = 32;
    loop {
        if fec.closed() {
            return Ok(());
        }
        let first = tokio::select! {
            biased;
            _ = fec.writer_wake.notified() => {
                if fec.closed() {
                    return Ok(());
                }
                continue;
            }
            packet = receiver.recv() => match packet {
                Some(packet) => packet,
                None => return Ok(()),
            },
        };

        let flush_batch = async {
            let mut fed = 0usize;
            if let Some(packet) = filter.before_send(first) {
                sink.feed(packet).await?;
                fed += 1;
            }
            while fed < DISABLED_BATCH_LIMIT {
                let Some(next) = receiver.try_recv() else {
                    break;
                };
                if let Some(packet) = filter.before_send(next) {
                    sink.feed(packet).await?;
                    fed += 1;
                }
            }
            if fed > 0 {
                sink.flush().await?;
            }
            Ok::<(), TunnelError>(())
        };

        tokio::select! {
            result = timeout(Duration::from_secs(7), flush_batch) => result??,
            _ = fec.writer_wake.notified() => {
                if fec.closed() {
                    return Err(TunnelError::Shutdown);
                }
            }
        }
    }
}

async fn writer<F: TunnelFilter + 'static>(
    mut receiver: MpscTunnelReceiver,
    mut sink: Pin<Box<dyn ZCPacketSink>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
) {
    let _close = CloseOnDrop(fec.clone());
    let mut tx = Tx::new(super::MAX_SYMBOL_SIZE);
    let result: Result<(), TunnelError> = async {
        loop {
            if fec.closed() {
                return Ok(());
            }
            if fec.is_disabled() {
                return write_disabled_loop(&mut receiver, &mut sink, filter.as_ref(), &fec).await;
            }
            let now = Instant::now();
            fec.expire(now);
            tx.expire(now);
            if fec.active() && tx.repairs_due(now) {
                for repair in tx.take_repairs(now) {
                    let bytes = repair.tunnel_payload().len() as u64;
                    write_one(&mut sink, repair, &fec, &mut tx).await?;
                    fec.record_tx_repair(bytes);
                }
            }
            let next_deadline = tx.deadline().into_iter().chain(fec.deadline()).min();
            let packet = tokio::select! {
                biased;
                _ = deadline(next_deadline) => continue,
                _ = fec.writer_wake.notified() => continue,
                packet = receiver.recv() => match packet {
                    Some(packet) => packet,
                    None => return Ok(()),
                },
            };
            let Some(packet) = filter.before_send(packet) else {
                continue;
            };
            if fec.should_encode(&packet)
                && let Some((id, frame)) = tx.prepare(&packet)
            {
                let bytes = frame.tunnel_payload().len() as u64;
                write_one(&mut sink, frame, &fec, &mut tx).await?;
                tx.accepted(id, packet.tunnel_payload(), Instant::now());
                fec.record_tx_source(bytes);
            } else {
                write_one(&mut sink, packet, &fec, &mut tx).await?;
            }
        }
    }
    .await;
    if let Err(error) = result {
        tracing::debug!(?error, "UDP FEC writer stopped");
    }
    receiver.close();
    drop(receiver);
    fec.close();
    let _ = timeout(Duration::from_secs(5), sink.close()).await;
}

// 每次轮询返回一次解码尝试。修复帧、重复帧与下游过滤器丢弃的包共用 64 次轮询预算。
fn receive_stream(
    input: impl Stream<Item = StreamItem> + Send,
    fec: Arc<PeerConnFec>,
    filter: impl TunnelFilter,
) -> impl Stream<Item = StreamItem> + Send {
    let frames = ReceiveFrames {
        input,
        guard: CloseOnDrop(fec),
    };
    BudgetedFilterStream::new(
        frames,
        move |item: Result<Option<ZCPacket>, TunnelError>| filter.after_received(item.transpose()?),
    )
}

pin_project_lite::pin_project! {
    struct ReceiveFrames<S> {
        #[pin]
        input: S,
        guard: CloseOnDrop,
    }
}

impl<S: Stream<Item = StreamItem>> Stream for ReceiveFrames<S> {
    type Item = Result<Option<ZCPacket>, TunnelError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.project();
        let fec = &this.guard.0;
        let phase = fec.phase();
        if phase == super::Phase::Closed {
            return Poll::Ready(None);
        }
        if phase == super::Phase::Disabled {
            let Some(item) = futures::ready!(this.input.poll_next(cx)) else {
                fec.close();
                return Poll::Ready(None);
            };
            return Poll::Ready(Some(item.map(|packet| {
                if wire::classify(&packet) == wire::FrameKind::Plain {
                    Some(packet)
                } else {
                    fec.receive(packet, Instant::now())
                }
            })));
        }
        fec.reader_wake.register(cx.waker());
        if fec.closed() {
            return Poll::Ready(None);
        }
        if let Some(packet) = fec.take_received(Instant::now()) {
            return Poll::Ready(Some(Ok(Some(packet))));
        }
        let Some(item) = futures::ready!(this.input.poll_next(cx)) else {
            fec.close();
            return Poll::Ready(None);
        };
        Poll::Ready(Some(item.map(|packet| {
            if wire::classify(&packet) == wire::FrameKind::Plain {
                Some(packet)
            } else {
                fec.receive(packet, Instant::now())
            }
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::Flags;
    use futures::{StreamExt, stream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropEmptyPayload;
    impl TunnelFilter for DropEmptyPayload {
        type FilterOutput = ();
        fn filter_output(&self) {}

        fn after_received(&self, item: StreamItem) -> Option<StreamItem> {
            item.map(|packet| (!packet.payload().is_empty()).then_some(packet))
                .transpose()
        }
    }

    #[tokio::test]
    async fn fec_and_filter_drops_share_one_poll_budget() {
        let reads = AtomicUsize::new(0);
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        let input = stream::iter((0..65).map(|index| {
            let mut packet = ZCPacket::new_with_payload(if index == 64 { &[42] } else { &[] });
            packet.fill_peer_manager_hdr(1, 2, if index % 2 == 1 { 0xc0 } else { 1 });
            Ok(packet)
        }))
        .inspect(|_| {
            reads.fetch_add(1, Ordering::Relaxed);
        });

        let mut output = std::pin::pin!(receive_stream(input, fec.clone(), DropEmptyPayload));
        assert!(futures::poll!(output.next()).is_pending());
        assert_eq!(reads.load(Ordering::Relaxed), 64);
        assert_eq!(fec.stats().invalid_packets, 32);
        assert_eq!(output.next().await.unwrap().unwrap().payload(), &[42]);
        assert!(output.next().await.is_none());
        assert!(fec.closed());
    }

    struct PassThroughFilter;
    impl TunnelFilter for PassThroughFilter {
        type FilterOutput = ();
        fn filter_output(&self) {}
    }

    #[tokio::test]
    #[ignore = "release performance baseline"]
    async fn bench_udp_fec_disabled_tx_rx() {
        use crate::tunnel::ring::create_ring_tunnel_pair;

        let (a, b) = create_ring_tunnel_pair();
        let fec_a = Arc::new(PeerConnFec::new(&Flags::default(), None));
        let fec_b = Arc::new(PeerConnFec::new(&Flags::default(), None));
        fec_a.set_remote_features(&[]);
        fec_b.set_remote_features(&[]);
        let mut io_a = PeerConnFecIo::new(a, PassThroughFilter, fec_a);
        let mut io_b = PeerConnFecIo::new(b, PassThroughFilter, fec_b);
        let tx = io_a.get_sink();
        let mut rx = io_b.get_stream();

        let mut template = ZCPacket::new_with_payload(&[0x55u8; 64]);
        template.fill_peer_manager_hdr(1, 2, 1);
        let batch = 16usize;
        let rounds = 640usize;
        let total = (batch * rounds) as u128;

        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..rounds {
                for _ in 0..batch {
                    tx.send(template.clone()).await.unwrap();
                }
                for _ in 0..batch {
                    let pkt = rx.next().await.unwrap().unwrap();
                    std::hint::black_box(pkt.payload_len());
                }
            }
            if sample > 0 {
                println!(
                    "udp_fec_disabled_tx_rx_ns {}",
                    start.elapsed().as_nanos() / total
                );
            }
        }
        let _ = io_a.get_stream();
        let _ = io_b.get_sink();
    }
}
