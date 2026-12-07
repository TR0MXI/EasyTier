use std::{
    fmt::{self, Display},
    future::Future,
    time::Duration,
};

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::time::sleep;

#[derive(Debug)]
pub(super) struct ErrorCollection<E> {
    errors: Vec<E>,
}

impl<E> ErrorCollection<E> {
    fn new() -> Self {
        Self { errors: Vec::new() }
    }

    fn push(&mut self, error: E) {
        self.errors.push(error);
    }
}

impl<E: Display> Display for ErrorCollection<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errors.is_empty() {
            return write!(f, "No errors");
        }

        write!(f, "{} error(s) occurred:", self.errors.len())?;
        for (i, err) in self.errors.iter().enumerate() {
            writeln!(f)?;
            write!(f, "  {}. {}", i + 1, err)?;
        }

        Ok(())
    }
}

impl<E: fmt::Debug + Display> std::error::Error for ErrorCollection<E> {}

pub(super) trait HedgeExt: Iterator + Sized {
    #[allow(dead_code)]
    async fn hedge<T, E>(self, delay: Duration) -> Result<T, ErrorCollection<E>>
    where
        Self::Item: Future<Output = Result<T, E>>,
    {
        self.hedge_with(delay, |_| true).await
    }

    /// 错峰对冲执行多个异步尝试；一旦遇到 `is_retryable(&err) == false` 的确定性错误则立即短路返回，不再启动后续尝试。
    async fn hedge_with<T, E, F>(
        self,
        delay: Duration,
        is_retryable: F,
    ) -> Result<T, ErrorCollection<E>>
    where
        Self::Item: Future<Output = Result<T, E>>,
        F: FnMut(&E) -> bool;
}

impl<I> HedgeExt for I
where
    I: Iterator,
{
    async fn hedge_with<T, E, F>(
        mut self,
        delay: Duration,
        mut is_retryable: F,
    ) -> Result<T, ErrorCollection<E>>
    where
        Self::Item: Future<Output = Result<T, E>>,
        F: FnMut(&E) -> bool,
    {
        let mut tasks = FuturesUnordered::new();
        let mut errors = ErrorCollection::new();
        let mut exhausted = false;

        macro_rules! spawn {
            () => {
                if let Some(fut) = self.next() {
                    tasks.push(fut);
                } else {
                    exhausted = true;
                }
            };
        }

        spawn!();

        while !tasks.is_empty() {
            tokio::select! {
                res = tasks.next() => {
                    match res {
                        Some(Ok(v)) => return Ok(v),
                        Some(Err(e)) => {
                            let retryable = is_retryable(&e);
                            errors.push(e);
                            if !retryable {
                                return Err(errors);
                            }
                        }
                        None => unreachable!(),
                    }

                    if !exhausted && tasks.is_empty() {
                        spawn!();
                    }
                }

                _ = sleep(delay), if !exhausted => {
                    spawn!();
                }
            }
        }

        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    #[tokio::test]
    async fn non_retryable_error_short_circuits_remaining_attempts() {
        let started = Arc::new(AtomicUsize::new(0));
        let result = (0..5)
            .map(|_| {
                let started = started.clone();
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    Err::<(), &'static str>("version-mismatch")
                }
            })
            .hedge_with(Duration::from_secs(1), |err| *err != "version-mismatch")
            .await;
        assert!(result.is_err());
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retryable_slow_attempt_is_hedged_after_delay() {
        let started = Arc::new(AtomicUsize::new(0));
        let value = (0..2)
            .map(|idx| {
                let started = started.clone();
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok::<usize, &'static str>(0)
                    } else {
                        Ok(1)
                    }
                }
            })
            .hedge_with(Duration::from_millis(20), |_| true)
            .await
            .unwrap();
        assert_eq!(value, 1);
        assert_eq!(started.load(Ordering::SeqCst), 2);
    }
}
