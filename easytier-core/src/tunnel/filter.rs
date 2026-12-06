use std::{
    sync::Arc,
    task::{Context, Poll},
};

use super::rx_stage::{RxStage, Then, filter_results};
use auto_impl::auto_impl;
use futures::{Sink, SinkExt, Stream};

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

// then 按接收顺序组装，发送沿同一组过滤器反向经过。
impl<A: TunnelFilter, B: TunnelFilter> TunnelFilter for Then<A, B> {
    type FilterOutput = (B::FilterOutput, A::FilterOutput);

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.0.before_send(self.1.before_send(data)?)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        self.1.after_received(self.0.after_received(data)?)
    }

    fn filter_output(&self) -> Self::FilterOutput {
        (self.1.filter_output(), self.0.filter_output())
    }
}

/// 按发送顺序组合两个隧道过滤器。
pub type TunnelFilterChain<A, B> = Then<B, A>;

impl<A, B> TunnelFilterChain<A, B> {
    /// 将两个过滤器组合成一个过滤器。
    pub fn new(a: A, b: B) -> Self {
        Then(b, a)
    }

    /// 将下一过滤器接到链上。
    pub fn chain<T: TunnelFilter>(self, c: T) -> TunnelFilterChain<Self, T> {
        Then(c, self)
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
        Then(self, EmptyFilter)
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

impl<F: TunnelFilter> RxStage for Arc<F> {
    type Input = ZCPacket;
    type Output = ZCPacket;

    fn bind(
        self,
        input: impl Stream<Item = StreamItem> + Send,
    ) -> impl Stream<Item = StreamItem> + Send {
        filter_results(usize::MAX, move |item| self.after_received(item)).bind(input)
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
        (
            Box::pin(filter.clone().bind(stream)),
            Box::pin(Self::wrap_sink(filter, sink)),
        )
    }
}

/// 保存收发包副本的记录器。
pub struct PacketRecorderTunnelFilter {
    /// 已接收的数据包集合。
    pub received: Arc<std::sync::Mutex<Vec<ZCPacket>>>,
    /// 已发送的数据包集合。
    pub sent: Arc<std::sync::Mutex<Vec<ZCPacket>>>,
}

impl TunnelFilter for PacketRecorderTunnelFilter {
    type FilterOutput = (Vec<ZCPacket>, Vec<ZCPacket>);

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.sent.lock().unwrap().push(data.clone());
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => {
                self.received.lock().unwrap().push(v.clone());
                Some(Ok(v))
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn filter_output(&self) -> Self::FilterOutput {
        (
            self.sent.lock().unwrap().clone(),
            self.received.lock().unwrap().clone(),
        )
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
            received: Arc::new(std::sync::Mutex::new(Vec::new())),
            sent: Arc::new(std::sync::Mutex::new(Vec::new())),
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
