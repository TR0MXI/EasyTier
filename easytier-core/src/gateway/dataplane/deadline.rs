//! 数据面控制操作和长期 I/O 资源的截止时间。

use std::{future::Future, time::Duration};

use crate::foundation::time::Instant;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::foundation::time;

use super::{DataPlaneError, DataPlaneResult};

#[derive(Clone, Copy, Debug)]
pub(super) struct DataPlaneDeadline(Option<Instant>);

impl DataPlaneDeadline {
    pub(super) fn from_timeout(timeout: Duration) -> Self {
        Self(Instant::now().checked_add(timeout))
    }

    pub(super) fn from_optional_timeout(timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self::from_timeout(timeout),
            None => Self(None),
        }
    }

    pub(super) fn remaining(self) -> DataPlaneResult<Option<Duration>> {
        let Some(deadline) = self.0 else {
            return Ok(None);
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(DataPlaneError::deadline_exceeded());
        }
        Ok(Some(deadline - now))
    }

    pub(super) async fn run<T, E>(
        self,
        future: impl Future<Output = Result<T, E>>,
    ) -> DataPlaneResult<T>
    where
        E: Into<DataPlaneError>,
    {
        match self.remaining()? {
            Some(remaining) => time::timeout(remaining, future)
                .await
                .map_err(|_| DataPlaneError::deadline_exceeded())?
                .map_err(Into::into),
            None => future.await.map_err(Into::into),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum IoDeadlineState {
    None,
    Expired,
    At(Instant),
}

pub(super) struct DataPlaneIoDeadline {
    deadline: watch::Sender<IoDeadlineState>,
}

impl Default for DataPlaneIoDeadline {
    fn default() -> Self {
        Self {
            deadline: watch::channel(IoDeadlineState::None).0,
        }
    }
}

impl DataPlaneIoDeadline {
    pub(super) fn set_timeout(&self, timeout: Option<Duration>) {
        let next = match timeout {
            None => IoDeadlineState::None,
            Some(timeout) if timeout.is_zero() => IoDeadlineState::Expired,
            Some(timeout) => match time::Instant::now().checked_add(timeout) {
                Some(deadline) => IoDeadlineState::At(deadline),
                None => IoDeadlineState::None,
            },
        };
        self.deadline.send_replace(next);
    }

    pub(super) async fn run<T, E>(
        &self,
        cancel: CancellationToken,
        future: impl Future<Output = Result<T, E>>,
    ) -> DataPlaneResult<T>
    where
        E: Into<DataPlaneError>,
    {
        let mut deadline_rx = self.deadline.subscribe();
        tokio::pin!(future);
        loop {
            let state = *deadline_rx.borrow_and_update();
            match state {
                IoDeadlineState::Expired => {
                    if cancel.is_cancelled() {
                        return Err(DataPlaneError::new(
                            super::DataPlaneErrorKind::Cancelled,
                            "data-plane operation cancelled",
                        ));
                    }
                    return Err(DataPlaneError::deadline_exceeded());
                }
                IoDeadlineState::None => {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(DataPlaneError::new(
                                super::DataPlaneErrorKind::Cancelled,
                                "data-plane operation cancelled",
                            ));
                        }
                        changed = deadline_rx.changed() => {
                            if changed.is_err() {
                                return Err(DataPlaneError::new(
                                    super::DataPlaneErrorKind::HandleClosed,
                                    "data-plane resource is closed",
                                ));
                            }
                        }
                        result = &mut future => return result.map_err(Into::into),
                    }
                }
                IoDeadlineState::At(instant) => {
                    let sleep = time::sleep_until(instant);
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(DataPlaneError::new(
                                super::DataPlaneErrorKind::Cancelled,
                                "data-plane operation cancelled",
                            ));
                        }
                        changed = deadline_rx.changed() => {
                            if changed.is_err() {
                                return Err(DataPlaneError::new(
                                    super::DataPlaneErrorKind::HandleClosed,
                                    "data-plane resource is closed",
                                ));
                            }
                        }
                        _ = &mut sleep => {
                            return Err(DataPlaneError::deadline_exceeded());
                        }
                        result = &mut future => return result.map_err(Into::into),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{future, sync::Arc};

    use super::*;

    #[tokio::test]
    async fn io_deadline_updates_an_active_operation() {
        let deadline = Arc::new(DataPlaneIoDeadline::default());
        let operation = {
            let deadline = deadline.clone();
            tokio::spawn(async move {
                deadline
                    .run(
                        CancellationToken::new(),
                        future::pending::<Result<(), DataPlaneError>>(),
                    )
                    .await
            })
        };
        tokio::task::yield_now().await;

        deadline.set_timeout(Some(Duration::ZERO));

        assert_eq!(
            operation.await.unwrap().unwrap_err().kind(),
            super::super::DataPlaneErrorKind::DeadlineExceeded
        );
    }

    #[tokio::test]
    async fn io_deadline_expires_future_operations_until_cleared() {
        let deadline = DataPlaneIoDeadline::default();
        deadline.set_timeout(Some(Duration::ZERO));

        assert_eq!(
            deadline
                .run(
                    CancellationToken::new(),
                    future::ready(Ok::<_, DataPlaneError>(())),
                )
                .await
                .unwrap_err()
                .kind(),
            super::super::DataPlaneErrorKind::DeadlineExceeded
        );

        deadline.set_timeout(None);
        deadline
            .run(
                CancellationToken::new(),
                future::ready(Ok::<_, DataPlaneError>(())),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn io_deadline_treats_unrepresentable_timeout_as_unbounded() {
        let deadline = DataPlaneIoDeadline::default();
        deadline.set_timeout(Some(Duration::from_millis(u64::MAX - 1)));

        deadline
            .run(
                CancellationToken::new(),
                future::ready(Ok::<_, DataPlaneError>(())),
            )
            .await
            .unwrap();
    }
}
