//! 按入站顺序组合阶段。错误交给终点，单包丢弃由相应阶段处理。
use std::{
    future::Future,
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use futures::{Stream, StreamExt, ready};

use super::TunnelError;

pub(crate) type RxResult<T> = Result<T, TunnelError>;

/// 每个消费者组装一次。阶段自行决定一个输入产生多少输出。
pub(crate) trait RxStage: Sized + Send {
    type Input: Send;
    type Output: Send;

    fn bind(
        self,
        input: impl Stream<Item = RxResult<Self::Input>> + Send,
    ) -> impl Stream<Item = RxResult<Self::Output>> + Send;

    fn then<B: RxStage<Input = Self::Output>>(self, next: B) -> Then<Self, B> {
        Then(self, next)
    }

    fn finish_with<K>(self, sink: K) -> Delivery<Self, K>
    where
        K: RxSink<Self::Output>,
    {
        Delivery { stage: self, sink }
    }
}

/// 按接收顺序组合的两个阶段。
pub struct Then<A, B>(pub(super) A, pub(super) B);

impl<A: RxStage, B: RxStage<Input = A::Output>> RxStage for Then<A, B> {
    type Input = A::Input;
    type Output = B::Output;

    fn bind(
        self,
        input: impl Stream<Item = RxResult<A::Input>> + Send,
    ) -> impl Stream<Item = RxResult<B::Output>> + Send {
        self.1.bind(self.0.bind(input))
    }
}

/// 终点可以在交付期间借用自己的状态，例如当前工作任务的注册表快照。
pub(crate) trait RxSink<T> {
    type Error;
    fn consume(&mut self, item: T) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn idle(&mut self) {}
}

impl<T, F, Fut, E> RxSink<T> for F
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<(), E>> + Send,
{
    type Error = E;

    fn consume(&mut self, item: T) -> impl Future<Output = Result<(), E>> + Send {
        self(item)
    }
}

pub(crate) struct Delivery<A, K> {
    stage: A,
    sink: K,
}

impl<A: RxStage, K: RxSink<A::Output>> Delivery<A, K> {
    pub(crate) async fn run(
        mut self,
        source: impl Stream<Item = RxResult<A::Input>> + Send,
    ) -> Result<(), K::Error>
    where
        K::Error: From<TunnelError>,
    {
        let mut stream = pin!(self.stage.bind(source));
        while let Some(item) = stream.next().await {
            // 完成当前交付再读取下一项，包括下一项是流错误的情况。
            self.sink.consume(item?).await?;
        }
        Ok(())
    }
}

/// 可原位执行的阶段只借用当前成员，长批次里的异步操作无需逐层搬移包。
pub(crate) trait RxCheck<T>: Send + Sync {
    fn check(&self, item: &mut T) -> impl Future<Output = bool> + Send;
}

impl<T, F: Fn(&mut T) -> bool + Send + Sync> RxCheck<T> for F {
    fn check(&self, item: &mut T) -> impl Future<Output = bool> + Send {
        std::future::ready(self(item))
    }
}

struct InPlace<T, C>(C, PhantomData<fn(T)>);

pub(crate) fn in_place<T: Send, C: RxCheck<T>>(
    check: C,
) -> impl RxStage<Input = T, Output = T> + RxCheck<T> {
    InPlace(check, PhantomData)
}

impl<T, C: RxCheck<T>> RxCheck<T> for InPlace<T, C> {
    fn check(&self, item: &mut T) -> impl Future<Output = bool> + Send {
        self.0.check(item)
    }
}

impl<T: Send, C: RxCheck<T>> RxStage for InPlace<T, C> {
    type Input = T;
    type Output = T;

    fn bind(
        self,
        input: impl Stream<Item = RxResult<T>> + Send,
    ) -> impl Stream<Item = RxResult<T>> + Send {
        async_stream::stream! {
            for await item in input {
                match item {
                    Ok(mut item) => if self.check(&mut item).await { yield Ok(item); },
                    Err(error) => yield Err(error),
                }
            }
        }
    }
}

impl<T: Send, A: RxCheck<T>, B: RxCheck<T>> RxCheck<T> for Then<A, B> {
    async fn check(&self, item: &mut T) -> bool {
        self.0.check(item).await && self.1.check(item).await
    }
}

// 队列和路由已经取出当前成员，可直接驱动同一条链。
impl<T: Send, A: RxCheck<T>, K: RxSink<T> + Send> RxSink<T> for Delivery<A, K> {
    type Error = K::Error;

    async fn consume(&mut self, mut item: T) -> Result<(), Self::Error> {
        if self.stage.check(&mut item).await {
            self.sink.consume(item).await?;
        }
        Ok(())
    }

    fn idle(&mut self) {
        self.sink.idle();
    }
}

struct SyncFilterMap<I, F>(F, usize, PhantomData<fn(I)>);

pub(crate) fn sync_filter_map<I: Send, O: Send>(
    mut filter: impl FnMut(I) -> Option<O> + Send,
) -> impl RxStage<Input = I, Output = O> {
    filter_results(usize::MAX, move |item| item.map(&mut filter).transpose())
}

pub(crate) fn filter_results<I: Send, O: Send>(
    poll_budget: usize,
    filter: impl FnMut(RxResult<I>) -> Option<RxResult<O>> + Send,
) -> impl RxStage<Input = I, Output = O> {
    assert!(poll_budget > 0);
    SyncFilterMap(filter, poll_budget, PhantomData)
}

impl<I: Send, O: Send, F> RxStage for SyncFilterMap<I, F>
where
    F: FnMut(RxResult<I>) -> Option<RxResult<O>> + Send,
{
    type Input = I;
    type Output = O;

    fn bind(
        self,
        input: impl Stream<Item = RxResult<I>> + Send,
    ) -> impl Stream<Item = RxResult<O>> + Send {
        FilteredStream {
            input,
            filter: self.0,
            poll_budget: self.1,
        }
    }
}

pin_project_lite::pin_project! {
    struct FilteredStream<S, F> {
        #[pin]
        input: S,
        filter: F,
        poll_budget: usize,
    }
}

impl<S: Stream, O, F: FnMut(S::Item) -> Option<O>> Stream for FilteredStream<S, F> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{FutureExt, channel::oneshot, stream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn in_place_checks_short_circuit_each_item_on_both_entry_points() {
        let stage = || {
            in_place(|n: &mut u8| *n != 7).then(in_place(|n: &mut u8| {
                assert_ne!(*n, 7);
                *n += 1;
                true
            }))
        };
        let expected: Vec<u8> = (1..=32).filter(|n| *n != 7).map(|n| n + 1).collect();
        let mut received = Vec::new();
        let mut record = |item| {
            received.push(item);
            std::future::ready(Ok::<(), TunnelError>(()))
        };
        {
            let mut worker = stage().finish_with(&mut record);
            for n in 1..=32 {
                worker.consume(n).await.unwrap();
            }
        }
        let input = stream::iter((1..=32).map(Ok).chain([Err(TunnelError::Shutdown), Ok(99)]));
        assert!(matches!(
            stage().finish_with(record).run(input).await,
            Err(TunnelError::Shutdown)
        ));
        assert_eq!(received, expected.repeat(2));
    }

    #[tokio::test]
    async fn delivery_waits_for_the_sink_before_reading_a_terminal_error() {
        let reads = AtomicUsize::new(0);
        let input =
            stream::iter([Ok(0u8), Ok(7), Err(TunnelError::Shutdown), Ok(9)]).inspect(|_| {
                reads.fetch_add(1, Ordering::Relaxed);
            });
        let keep = sync_filter_map(|n| (n != 0).then_some(n));
        let widen = sync_filter_map(|n: u8| Some(u16::from(n)));
        let (open, gate) = oneshot::channel();
        let output = std::sync::Mutex::new(Vec::new());
        let mut gate = Some(gate);
        let terminal = |item| {
            let gate = gate.take();
            let output = &output;
            async move {
                if let Some(gate) = gate {
                    gate.await.unwrap();
                }
                output.lock().unwrap().push(item);
                Ok::<_, TunnelError>(())
            }
        };
        {
            let mut run = pin!(keep.then(widen).finish_with(terminal).run(input));
            assert!(run.as_mut().now_or_never().is_none());
            assert_eq!(reads.load(Ordering::Relaxed), 2);
            open.send(()).unwrap();
            assert!(matches!(run.await, Err(TunnelError::Shutdown)));
        }
        assert_eq!(output.into_inner().unwrap(), [7u16]);
        assert_eq!(reads.load(Ordering::Relaxed), 3);
    }
}
