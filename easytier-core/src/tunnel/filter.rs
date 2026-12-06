use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use auto_impl::auto_impl;
use futures::{Sink, SinkExt, Stream, ready};

use crate::{
    packet::ZCPacket,
    proto::common::TunnelInfo,
    tunnel::{
        SinkError, SinkItem, StreamItem, Tunnel, ZCPacketSink, ZCPacketStream, stats::Throughput,
    },
};

/// 对隧道发送和接收执行处理的接口。
#[auto_impl(Arc, Box)]
pub trait TunnelFilter: Send + Sync {
    /// 过滤器对外提供的状态类型。
    type FilterOutput;

    /// 在发送前处理包，返回空值可丢弃它。
    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        Some(data)
    }

    /// 在接收后处理包或错误。
    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        Some(data)
    }

    /// 获取过滤器维护的状态。
    fn filter_output(&self) -> Self::FilterOutput;
}

/// 流式丢包过滤在单次 `poll_next` 中允许连续跳过的最大条目数，防止连续丢包风暴饿死单线程执行器。
pub(crate) const DEFAULT_RX_POLL_BUDGET: usize = 64;

pin_project_lite::pin_project! {
    /// 带显式轮询预算的同步流式过滤器，在连续丢弃达到上限时主动让出执行器。
    pub(crate) struct BudgetedFilterStream<S, F> {
        #[pin]
        input: S,
        filter: F,
        poll_budget: usize,
    }
}

impl<S, F> BudgetedFilterStream<S, F> {
    pub(crate) fn new(input: S, filter: F) -> Self {
        Self::with_budget(input, DEFAULT_RX_POLL_BUDGET, filter)
    }

    pub(crate) fn with_budget(input: S, poll_budget: usize, filter: F) -> Self {
        assert!(poll_budget > 0, "poll_budget must be positive");
        Self {
            input,
            filter,
            poll_budget,
        }
    }
}

impl<S: Stream, O, F: FnMut(S::Item) -> Option<O>> Stream for BudgetedFilterStream<S, F> {
    type Item = O;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<O>> {
        let mut this = self.project();
        for _ in 0..*this.poll_budget {
            let Some(item) = ready!(this.input.as_mut().poll_next(cx)) else {
                return Poll::Ready(None);
            };
            if let Some(output) = (this.filter)(item) {
                return Poll::Ready(Some(output));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// 按发送顺序组合两个双向隧道过滤器：发送依次经过 `A -> B`，接收反向经过 `B -> A`。
pub struct TunnelFilterChain<A, B> {
    a: A,
    b: B,
}

impl<A, B, OA, OB> TunnelFilter for TunnelFilterChain<A, B>
where
    A: TunnelFilter<FilterOutput = OA>,
    B: TunnelFilter<FilterOutput = OB>,
{
    type FilterOutput = (OA, OB);

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        let data = self.a.before_send(data)?;
        self.b.before_send(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        let data = self.b.after_received(data)?;
        self.a.after_received(data)
    }

    fn filter_output(&self) -> Self::FilterOutput {
        (self.a.filter_output(), self.b.filter_output())
    }
}

impl<A, B> TunnelFilterChain<A, B> {
    /// 将两个过滤器组合为发送顺序 `a -> b`、接收顺序 `b -> a` 的双向过滤链。
    pub fn new(a: A, b: B) -> Self {
        Self { a, b }
    }

    /// 在发送顺序末尾追加下一个过滤器（接收时最先经过 `c`）。
    pub fn chain<T: TunnelFilter>(self, c: T) -> TunnelFilterChain<Self, T> {
        TunnelFilterChain::new(self, c)
    }
}

/// 原样传递收发数据的过滤器。
pub struct EmptyFilter;

impl TunnelFilter for EmptyFilter {
    type FilterOutput = ();

    fn filter_output(&self) {}
}

/// 将单个过滤器转换为过滤链的接口。
pub trait ToTunnelChain {
    /// 以当前过滤器创建过滤链。
    fn to_chain(self) -> TunnelFilterChain<EmptyFilter, Self>
    where
        Self: Sized,
    {
        TunnelFilterChain::new(EmptyFilter, self)
    }
}

impl<O, T: TunnelFilter<FilterOutput = O>> ToTunnelChain for T {}

/// 在收发时应用过滤器的隧道。
pub struct TunnelWithFilter<T, F> {
    inner: T,
    filter: Arc<F>,
}

impl<T, F> TunnelWithFilter<T, F>
where
    T: Tunnel + Send + 'static,
    F: TunnelFilter + Send + 'static,
{
    /// 在现有隧道上安装过滤器。
    pub fn new(inner: T, filter: F) -> Self {
        Self {
            inner,
            filter: Arc::new(filter),
        }
    }

    fn wrap_sink<S: ZCPacketSink + Unpin + 'static>(filter: Arc<F>, sink: S) -> impl ZCPacketSink {
        struct SinkWrapper<F, S> {
            sink: S,
            filter: Arc<F>,
        }

        impl<F, S> Sink<ZCPacket> for SinkWrapper<F, S>
        where
            F: TunnelFilter + 'static,
            S: ZCPacketSink + 'static + Unpin,
        {
            type Error = SinkError;

            fn poll_ready(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                self.get_mut().sink.poll_ready_unpin(cx)
            }

            fn start_send(
                self: std::pin::Pin<&mut Self>,
                item: ZCPacket,
            ) -> Result<(), Self::Error> {
                let Some(item) = self.filter.before_send(item) else {
                    return Ok(());
                };
                self.get_mut().sink.start_send_unpin(item)
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                self.get_mut().sink.poll_flush_unpin(cx)
            }

            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                self.get_mut().sink.poll_close_unpin(cx)
            }
        }

        SinkWrapper { sink, filter }
    }
}

impl<T, F> Tunnel for TunnelWithFilter<T, F>
where
    T: Tunnel + Send + 'static,
    F: TunnelFilter + Send + 'static,
{
    fn info(&self) -> Option<TunnelInfo> {
        self.inner.info()
    }

    fn split(
        &self,
    ) -> (
        std::pin::Pin<Box<dyn ZCPacketStream>>,
        std::pin::Pin<Box<dyn ZCPacketSink>>,
    ) {
        let (stream, sink) = self.inner.split();
        let filter = self.filter.clone();
        let rx_filter = filter.clone();
        (
            Box::pin(BudgetedFilterStream::new(stream, move |item| {
                rx_filter.after_received(item)
            })),
            Box::pin(Self::wrap_sink(filter, sink)),
        )
    }
}

/// 保存收发包副本的记录器。
pub struct PacketRecorderTunnelFilter {
    /// 已接收的数据包集合。
    pub received: Arc<parking_lot::Mutex<Vec<ZCPacket>>>,
    /// 已发送的数据包集合。
    pub sent: Arc<parking_lot::Mutex<Vec<ZCPacket>>>,
}

impl TunnelFilter for PacketRecorderTunnelFilter {
    type FilterOutput = (Vec<ZCPacket>, Vec<ZCPacket>);

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.sent.lock().push(data.clone());
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => {
                self.received.lock().push(v.clone());
                Some(Ok(v))
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn filter_output(&self) -> Self::FilterOutput {
        (self.sent.lock().clone(), self.received.lock().clone())
    }
}

impl Default for PacketRecorderTunnelFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketRecorderTunnelFilter {
    /// 创建记录收发数据包的过滤器。
    pub fn new() -> Self {
        Self {
            received: Arc::new(parking_lot::Mutex::new(Vec::new())),
            sent: Arc::new(parking_lot::Mutex::new(Vec::new())),
        }
    }
}

/// 统计隧道吞吐量的过滤器。
pub struct StatsRecorderTunnelFilter {
    throughput: Arc<Throughput>,
}

impl TunnelFilter for StatsRecorderTunnelFilter {
    type FilterOutput = Arc<Throughput>;

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.throughput.record_tx_bytes(data.buf_len() as u64);
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => {
                self.throughput.record_rx_bytes(v.buf_len() as u64);
                Some(Ok(v))
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn filter_output(&self) -> Self::FilterOutput {
        self.throughput.clone()
    }
}

impl Default for StatsRecorderTunnelFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsRecorderTunnelFilter {
    /// 创建记录隧道流量统计的过滤器。
    pub fn new() -> Self {
        Self {
            throughput: Arc::new(Throughput::new()),
        }
    }

    /// 取得共享的吞吐统计。
    pub fn get_throughput(&self) -> Arc<Throughput> {
        self.throughput.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::{StreamExt, stream};

    use super::*;

    struct TagFilter(u8, Arc<parking_lot::Mutex<Vec<(&'static str, u8)>>>);

    impl TunnelFilter for TagFilter {
        type FilterOutput = u8;

        fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
            self.1.lock().push(("tx", self.0));
            Some(data)
        }

        fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
            self.1.lock().push(("rx", self.0));
            Some(data)
        }

        fn filter_output(&self) -> Self::FilterOutput {
            self.0
        }
    }

    #[test]
    fn filter_chain_runs_symmetric_tx_and_rx_orders() {
        let log = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let chain = TunnelFilterChain::new(TagFilter(1, log.clone()), TagFilter(2, log.clone()))
            .chain(TagFilter(3, log.clone()));

        assert_eq!(chain.filter_output(), ((1, 2), 3));
        assert!(
            chain
                .before_send(ZCPacket::new_with_payload(&[1]))
                .is_some()
        );
        assert!(
            chain
                .after_received(Ok(ZCPacket::new_with_payload(&[2])))
                .is_some()
        );
        assert_eq!(
            *log.lock(),
            vec![
                ("tx", 1),
                ("tx", 2),
                ("tx", 3),
                ("rx", 3),
                ("rx", 2),
                ("rx", 1),
            ]
        );
    }

    #[tokio::test]
    async fn budgeted_filter_stream_yields_after_consecutive_drops() {
        let reads = AtomicUsize::new(0);
        let input = stream::iter((0..=DEFAULT_RX_POLL_BUDGET).map(|index| {
            let payload = if index == DEFAULT_RX_POLL_BUDGET {
                &[42u8][..]
            } else {
                &[]
            };
            Ok(ZCPacket::new_with_payload(payload))
        }))
        .inspect(|_| {
            reads.fetch_add(1, Ordering::Relaxed);
        });

        let mut filtered = std::pin::pin!(BudgetedFilterStream::new(input, |item: StreamItem| {
            match item {
                Ok(packet) if packet.payload().is_empty() => None,
                other => Some(other),
            }
        }));

        assert!(futures::poll!(filtered.next()).is_pending());
        assert_eq!(reads.load(Ordering::Relaxed), DEFAULT_RX_POLL_BUDGET);
        assert_eq!(filtered.next().await.unwrap().unwrap().payload(), &[42]);
        assert!(filtered.next().await.is_none());
    }
}
