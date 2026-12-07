use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{SinkExt, Stream};
use tokio::task::JoinHandle;

use crate::{
    foundation::time::{Duration, Instant, Sleep, sleep, sleep_until, timeout},
    packet::ZCPacket,
    tunnel::{
        StreamItem, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        filter::{BudgetedFilterStream, TunnelFilter},
        mpsc::{MpscTunnelReceiver, MpscTunnelSender, is_heartbeat},
    },
};

use super::{PeerConnFec, adaptive::TxPolicy, send::Tx, wire};

const TX_WRITE_TIMEOUT: Duration = Duration::from_secs(7);
const DISABLED_BATCH_LIMIT: usize = 32;
const ACTIVE_BATCH_LIMIT: usize = 16;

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
        let sender_for_pressure = sender.clone();
        let filter = Arc::new(filter);
        let task = tokio::spawn(writer(
            receiver,
            sender_for_pressure,
            sink,
            filter.clone(),
            fec.clone(),
        ));
        Self {
            sender: Some(sender),
            stream: Some(Box::pin(receive_stream(stream, fec.clone(), filter))),
            task,
            fec,
            _tunnel: tunnel,
        }
    }

    pub(crate) fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().expect("fec io stream already taken")
    }

    pub(crate) fn get_sink(&self) -> MpscTunnelSender {
        self.sender
            .as_ref()
            .expect("fec io sender already closed")
            .clone()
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

/// 惰性复用单个 `Sleep` 定时器完成发送/刷新超时控制，并在等待背压期间继续维护 FEC 过期缓存。
async fn run_write_with_maintenance<Fut>(
    fut: Fut,
    timeout_sleep: &mut Pin<Box<Sleep>>,
    fec: &PeerConnFec,
    mut tx: Option<&mut Tx>,
) -> Result<(), TunnelError>
where
    Fut: Future<Output = Result<(), TunnelError>>,
{
    tokio::pin!(fut);
    let mut armed = false;
    loop {
        let maint_deadline = match &tx {
            Some(tx) => fec.deadline().into_iter().chain(tx.expiry_deadline()).min(),
            None => fec.deadline(),
        };
        let poll_fut = std::future::poll_fn(|cx: &mut Context<'_>| {
            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(res));
            }
            if !armed {
                timeout_sleep
                    .as_mut()
                    .reset(Instant::now() + TX_WRITE_TIMEOUT);
                armed = true;
            }
            if timeout_sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(()));
            }
            Poll::Pending
        });

        tokio::select! {
            result = poll_fut => {
                return match result {
                    Ok(res) => res,
                    Err(()) => {
                        let Err(elapsed) = timeout(Duration::ZERO, std::future::pending::<()>()).await else {
                            unreachable!("zero-timeout pending future always elapses");
                        };
                        Err(elapsed.into())
                    }
                };
            }
            _ = deadline(maint_deadline) => {
                let now = Instant::now();
                fec.expire(now);
                if let Some(tx) = tx.as_deref_mut() {
                    tx.expire(now);
                }
            }
            _ = fec.writer_wake.notified() => {
                if fec.closed() {
                    return Err(TunnelError::Shutdown);
                }
            }
        }
    }
}

async fn write_disabled_loop<F: TunnelFilter + 'static>(
    receiver: &mut MpscTunnelReceiver,
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    filter: &F,
    fec: &PeerConnFec,
    timeout_sleep: &mut Pin<Box<Sleep>>,
) -> Result<(), TunnelError> {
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
            let first_hb = is_heartbeat(&first);
            if let Some(packet) = filter.before_send(first) {
                sink.feed(packet).await?;
                fed += 1;
            }
            if !first_hb {
                while fed < DISABLED_BATCH_LIMIT {
                    let Some(next) = receiver.try_recv() else {
                        break;
                    };
                    let hb = is_heartbeat(&next);
                    if let Some(packet) = filter.before_send(next) {
                        sink.feed(packet).await?;
                        fed += 1;
                    }
                    if hb {
                        break;
                    }
                }
            }
            if fed > 0 {
                sink.flush().await?;
            }
            Ok::<(), TunnelError>(())
        };

        run_write_with_maintenance(flush_batch, timeout_sleep, fec, None).await?;
    }
}

async fn feed_and_flush(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    frames: &mut Vec<ZCPacket>,
) -> Result<(), TunnelError> {
    for frame in frames.drain(..) {
        sink.feed(frame).await?;
    }
    sink.flush().await
}

async fn writer<F: TunnelFilter + 'static>(
    mut receiver: MpscTunnelReceiver,
    sender_ref: MpscTunnelSender,
    mut sink: Pin<Box<dyn ZCPacketSink>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
) {
    let _close = CloseOnDrop(fec.clone());
    let mut tx = Tx::new(super::MAX_SYMBOL_SIZE);
    let mut timeout_sleep = Box::pin(sleep(Duration::ZERO));
    let mut batch_packets: Vec<ZCPacket> = Vec::with_capacity(ACTIVE_BATCH_LIMIT);
    let mut ctrl_frames: Vec<ZCPacket> = Vec::with_capacity(4);
    let mut outbound: Vec<ZCPacket> = Vec::with_capacity(ACTIVE_BATCH_LIMIT + 4);
    let result: Result<(), TunnelError> = async {
        loop {
            if fec.closed() {
                return Ok(());
            }
            if fec.is_disabled() {
                return write_disabled_loop(
                    &mut receiver,
                    &mut sink,
                    filter.as_ref(),
                    &fec,
                    &mut timeout_sleep,
                )
                .await;
            }
            let now = Instant::now();
            tx.expire(now);
            let (policy, feedback, rx_deadline) =
                fec.prepare_writer_tick(now, sender_ref.queue_pressure_permille());

            // 优先发射到期的方案 B 单向反馈帧与到期修复帧，批量提交到底层 UDP sink。
            ctrl_frames.clear();
            let mut ctrl_repairs = 0u64;
            let mut ctrl_repair_bytes = 0u64;
            if let Some(feedback) = feedback {
                ctrl_frames.push(feedback);
            }
            if tx.repairs_due(now, policy) {
                for repair in tx.take_repairs(now, policy) {
                    ctrl_repairs += 1;
                    ctrl_repair_bytes += repair.tunnel_payload().len() as u64;
                    ctrl_frames.push(repair);
                }
            }
            if !ctrl_frames.is_empty() {
                let flush_ctrl = feed_and_flush(&mut sink, &mut ctrl_frames);
                run_write_with_maintenance(flush_ctrl, &mut timeout_sleep, &fec, Some(&mut tx))
                    .await?;
                fec.record_tx_batch(0, 0, ctrl_repairs, ctrl_repair_bytes);
            }

            let next_deadline = tx.deadline().into_iter().chain(rx_deadline).min();
            let first = tokio::select! {
                biased;
                _ = deadline(next_deadline) => continue,
                _ = fec.writer_wake.notified() => continue,
                packet = receiver.recv() => match packet {
                    Some(packet) => packet,
                    None => return Ok(()),
                },
            };

            batch_packets.clear();
            let first_hb = is_heartbeat(&first);
            batch_packets.push(first);
            if !first_hb {
                while batch_packets.len() < ACTIVE_BATCH_LIMIT {
                    let Some(next) = receiver.try_recv() else {
                        break;
                    };
                    let hb = is_heartbeat(&next);
                    batch_packets.push(next);
                    if hb {
                        break;
                    }
                }
            }

            let now = Instant::now();
            let (policy, feedback): (TxPolicy, Option<ZCPacket>) =
                fec.evaluate_and_take_feedback(now, sender_ref.queue_pressure_permille());

            // 按顺序编码批次：纯 Plain 或编码 Source，并在中途按比例交错插入修复帧后统一 flush。
            outbound.clear();
            let mut batch_sources = 0u64;
            let mut batch_source_bytes = 0u64;
            let mut batch_repairs = 0u64;
            let mut batch_repair_bytes = 0u64;

            for raw in batch_packets.drain(..) {
                let Some(packet) = filter.before_send(raw) else {
                    continue;
                };
                if policy.encode_sources && fec.packet_eligible_for_encoding(&packet) {
                    if let Some((id, frame)) = tx.prepare(&packet) {
                        let bytes = frame.tunnel_payload().len() as u64;
                        // 立即提交至滑动编码窗口，使同一批次内的交错修复帧能够覆盖已入批的源帧。
                        tx.accepted(id, packet.tunnel_payload(), now, policy.repair_ratio_bps);
                        batch_sources += 1;
                        batch_source_bytes += bytes;
                        outbound.push(frame);
                        if tx.repairs_due(now, policy) {
                            for repair in tx.take_repairs(now, policy) {
                                batch_repairs += 1;
                                batch_repair_bytes += repair.tunnel_payload().len() as u64;
                                outbound.push(repair);
                            }
                        }
                    } else {
                        outbound.push(packet);
                    }
                } else {
                    outbound.push(packet);
                }
            }

            if let Some(feedback) = feedback {
                outbound.push(feedback);
            }

            if !outbound.is_empty() {
                // flush 之前先发布 next_source_id，防止低延迟环回/局域网对端在 flush 尚未返回前
                // 收到首批源帧并回发 FeedbackFrame 时被误判为窗口外伪造包。
                if batch_sources > 0 {
                    fec.publish_next_source_id(tx.next_source_id());
                }
                let flush_out = feed_and_flush(&mut sink, &mut outbound);
                run_write_with_maintenance(flush_out, &mut timeout_sleep, &fec, Some(&mut tx))
                    .await?;
                fec.record_tx_batch(
                    batch_sources,
                    batch_source_bytes,
                    batch_repairs,
                    batch_repair_bytes,
                );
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
        let mut this = self.project();
        let fec = &this.guard.0;
        loop {
            let phase = fec.phase();
            if phase == super::Phase::Closed {
                return Poll::Ready(None);
            }
            // 无待取出的恢复/早到包时跳过互斥锁，消除 RX 热路径每包加锁开销。
            if phase != super::Phase::Disabled
                && fec.has_pending_rx()
                && let Some(packet) = fec.take_received(Instant::now())
            {
                return Poll::Ready(Some(Ok(Some(packet))));
            }
            match this.input.as_mut().poll_next(cx) {
                Poll::Ready(Some(item)) => {
                    return Poll::Ready(Some(item.map(|packet| {
                        let kind = wire::classify(&packet);
                        if kind == wire::FrameKind::Plain {
                            Some(packet)
                        } else {
                            fec.receive_classified(kind, packet, Instant::now())
                        }
                    })));
                }
                Poll::Ready(None) => {
                    fec.close();
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    // 仅在底层流挂起（冷路径）时登记 reader_wake 并二次检查关闭/待取队列，
                    // 既覆盖 Disabled 阶段的关闭唤醒，又消除热路径每包 AtomicWaker 开销。
                    fec.reader_wake.register(cx.waker());
                    if fec.closed() {
                        return Poll::Ready(None);
                    }
                    if fec.phase() != super::Phase::Disabled && fec.has_pending_rx() {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures::StreamExt;

    use crate::{
        foundation::time::{Duration, timeout},
        packet::{PacketType, ZCPacket},
        proto::common::Flags,
        tunnel::{
            StreamItem, Tunnel, TunnelError, filter::TunnelFilter, ring::create_ring_tunnel_pair,
        },
    };

    use super::{PeerConnFec, PeerConnFecIo};

    struct PassThroughFilter;

    impl TunnelFilter for PassThroughFilter {
        type FilterOutput = ();
        fn filter_output(&self) {}
    }

    #[tokio::test]
    async fn disabled_fec_forwards_traffic_without_framing() {
        let (a, b) = create_ring_tunnel_pair();
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        fec.set_remote_features(&[]);
        let mut io = PeerConnFecIo::new(a, PassThroughFilter, fec);
        let tx = io.get_sink();
        let mut rx = io.get_stream();
        let (mut b_rx, mut b_tx) = b.split();

        let mut pkt = ZCPacket::new_with_payload(b"bypass-test");
        pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        tx.send(pkt).await.unwrap();

        let received = timeout(Duration::from_secs(1), b_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.payload(), b"bypass-test");
        assert_eq!(received.tunnel_payload()[8], PacketType::Data as u8);

        use futures::SinkExt;
        let mut reply = ZCPacket::new_with_payload(b"reply");
        reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
        b_tx.send(reply).await.unwrap();

        let back: StreamItem = timeout(Duration::from_secs(1), rx.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.unwrap().payload(), b"reply");
        io.close();
    }

    #[tokio::test]
    async fn disabled_fec_close_shuts_down_sender_cleanly() {
        let (a, b) = create_ring_tunnel_pair();
        let fec_a = Arc::new(PeerConnFec::new(&Flags::default(), None));
        let fec_b = Arc::new(PeerConnFec::new(&Flags::default(), None));
        fec_a.set_remote_features(&[]);
        fec_b.set_remote_features(&[]);
        let mut io_a = PeerConnFecIo::new(a, PassThroughFilter, fec_a);
        let mut io_b = PeerConnFecIo::new(b, PassThroughFilter, fec_b);
        let tx_a = io_a.get_sink();
        let mut rx_b = io_b.get_stream();

        let mut pkt = ZCPacket::new_with_payload(b"hello");
        pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        tx_a.send(pkt).await.unwrap();

        let got = timeout(Duration::from_secs(1), rx_b.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got.payload(), b"hello");

        io_a.close();
        tokio::task::yield_now().await;
        let mut after = ZCPacket::new_with_payload(b"after-close");
        after.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        assert!(matches!(tx_a.try_send(after), Err(TunnelError::Shutdown)));
        io_b.close();
    }

    #[tokio::test]
    async fn disabled_fec_close_wakes_parked_receive_stream() {
        let (a, _b) = create_ring_tunnel_pair();
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        fec.set_remote_features(&[]);
        let mut io = PeerConnFecIo::new(a, PassThroughFilter, fec.clone());
        let mut rx = io.get_stream();

        let reader = tokio::spawn(async move { rx.next().await });
        tokio::task::yield_now().await;
        io.close();

        let result = timeout(Duration::from_secs(1), reader)
            .await
            .expect("closing Disabled FEC must wake parked reader")
            .unwrap();
        assert!(result.is_none());
    }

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
        use futures::stream;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let reads = AtomicUsize::new(0);
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        let input = stream::iter((0..65).map(|index| {
            let mut packet = ZCPacket::new_with_payload(if index == 64 { &[42] } else { &[] });
            packet.fill_peer_manager_hdr(1, 2, if index % 2 == 1 { 0xc1 } else { 1 });
            Ok(packet)
        }))
        .inspect(|_| {
            reads.fetch_add(1, Ordering::Relaxed);
        });

        let mut output =
            std::pin::pin!(super::receive_stream(input, fec.clone(), DropEmptyPayload));
        assert!(futures::poll!(output.next()).is_pending());
        assert_eq!(reads.load(Ordering::Relaxed), 64);
        assert_eq!(fec.stats().invalid_packets, 32);
        assert_eq!(output.next().await.unwrap().unwrap().payload(), &[42]);
        assert!(output.next().await.is_none());
        assert!(fec.closed());
    }

    #[tokio::test]
    #[ignore = "release performance baseline"]
    async fn bench_udp_fec_disabled_tx_rx() {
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
