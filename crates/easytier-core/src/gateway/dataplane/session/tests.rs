use std::{
    pin::Pin,
    sync::{Arc, Barrier},
    task::{Context, Poll},
    thread,
};

use tokio::io::AsyncWrite;

use crate::host::testkit::TestHost;

use super::{super::DataPlaneIoDeadline, tcp_ops::write_tcp_payload, *};
use tokio::io::AsyncReadExt as _;

fn session_with_limits(limits: DataPlaneSessionLimits) -> Arc<DataPlaneSession<TestHost>> {
    let session = DataPlaneSession::with_runtime(Weak::new(), limits);
    session.start().unwrap();
    session
}

fn session() -> Arc<DataPlaneSession<TestHost>> {
    session_with_limits(DataPlaneSessionLimits::default())
}

fn successful_write(len: usize) -> DataPlaneResult<PendingOperationResult> {
    Ok(PendingOperationResult::TcpWritten(len))
}

#[tokio::test]
async fn tcp_write_payload_waits_for_the_full_buffer() {
    let expected = b"larger than the duplex capacity".to_vec();
    let (mut writer, mut reader) = tokio::io::duplex(4);
    let payload = expected.clone();
    let write = tokio::spawn(async move {
        let deadline = DataPlaneIoDeadline::default();
        write_tcp_payload(&mut writer, &payload, &CancellationToken::new(), &deadline)
            .await
            .unwrap()
    });
    let mut received = Vec::new();

    reader.read_to_end(&mut received).await.unwrap();

    assert_eq!(write.await.unwrap(), expected.len());
    assert_eq!(received, expected);
}

struct PrefixThenPendingWriter {
    first_write: Option<tokio::sync::oneshot::Sender<()>>,
    prefix_len: usize,
}

impl AsyncWrite for PrefixThenPendingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Some(first_write) = self.first_write.take() else {
            return Poll::Pending;
        };
        let len = self.prefix_len.min(data.len());
        let _ = first_write.send(());
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tcp_write_payload_reports_progress_when_cancelled() {
    let (first_write_tx, first_write_rx) = tokio::sync::oneshot::channel();
    let mut writer = PrefixThenPendingWriter {
        first_write: Some(first_write_tx),
        prefix_len: 4,
    };
    let cancel = CancellationToken::new();
    let write_cancel = cancel.clone();
    let write = tokio::spawn(async move {
        let deadline = DataPlaneIoDeadline::default();
        write_tcp_payload(&mut writer, b"partial payload", &write_cancel, &deadline).await
    });

    first_write_rx.await.unwrap();
    cancel.cancel();

    assert_eq!(write.await.unwrap().unwrap(), 4);
}

#[tokio::test]
async fn tcp_write_payload_reports_progress_when_deadline_expires() {
    let (first_write_tx, first_write_rx) = tokio::sync::oneshot::channel();
    let mut writer = PrefixThenPendingWriter {
        first_write: Some(first_write_tx),
        prefix_len: 5,
    };
    let write = tokio::spawn(async move {
        let deadline = DataPlaneIoDeadline::default();
        deadline.set_timeout(Some(Duration::from_millis(10)));
        write_tcp_payload(
            &mut writer,
            b"partial payload",
            &CancellationToken::new(),
            &deadline,
        )
        .await
    });

    first_write_rx.await.unwrap();

    assert_eq!(write.await.unwrap().unwrap(), 5);
}

#[test]
fn tcp_write_cancellation_waits_for_the_progress_outcome() {
    let session = session();
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();

    session.cancel_operation(operation_id);
    assert!(session.drain_completions(1).is_empty());

    session.complete_test_operation(operation_id, successful_write(4));
    let completion = session.drain_completions(1).pop().unwrap();
    assert_eq!(completion.status, DataPlaneCompletionStatus::Success);
}

#[test]
fn completion_is_drained_once_and_result_is_taken_once() {
    let session = session();
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();
    session.complete_test_operation(operation_id, successful_write(7));

    let completions = session.drain_completions(8);
    assert_eq!(completions.len(), 1);
    assert_eq!(completions[0].operation_id, operation_id);
    assert_eq!(completions[0].status, DataPlaneCompletionStatus::Success);
    assert!(session.drain_completions(8).is_empty());

    let preserved = session
        .take_result_with(operation_id, |_| None::<usize>)
        .unwrap();
    assert_eq!(preserved, None);
    let len = session
        .take_result_with(operation_id, |outcome| match outcome {
            Ok(DataPlaneOperationResult::TcpWritten { len }) => Some(*len),
            _ => None,
        })
        .unwrap();
    assert_eq!(len, Some(7));
    assert_eq!(
        session
            .take_result_with(operation_id, |_| Some(()))
            .unwrap_err()
            .kind(),
        DataPlaneErrorKind::HandleClosed
    );
}

#[test]
fn free_pending_discards_the_late_completion() {
    let session = session();
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();

    session.free_operation(operation_id);
    session.complete_test_operation(operation_id, successful_write(3));

    assert!(session.drain_completions(8).is_empty());
    assert_eq!(session.lock_state().broker.len(), 0);
}

#[test]
fn free_queued_removes_its_completion_descriptor() {
    let session = session();
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();
    session.complete_test_operation(operation_id, successful_write(3));

    session.free_operation(operation_id);

    assert!(session.drain_completions(8).is_empty());
    assert_eq!(session.lock_state().broker.len(), 0);
}

#[test]
fn cancel_and_complete_race_has_one_terminal_outcome() {
    for _ in 0..128 {
        let session = session();
        let operation_id = session
            .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));

        let cancel_session = session.clone();
        let cancel_barrier = barrier.clone();
        let cancel = thread::spawn(move || {
            cancel_barrier.wait();
            cancel_session.cancel_operation(operation_id);
        });
        let complete_session = session.clone();
        let complete_barrier = barrier.clone();
        let complete = thread::spawn(move || {
            complete_barrier.wait();
            complete_session.complete_test_operation(operation_id, successful_write(9));
        });
        barrier.wait();
        cancel.join().unwrap();
        complete.join().unwrap();

        let completions = session.drain_completions(8);
        assert_eq!(completions.len(), 1);
        assert!(matches!(
            completions[0].status,
            DataPlaneCompletionStatus::Success
                | DataPlaneCompletionStatus::Error(DataPlaneErrorKind::Cancelled)
        ));
    }
}

#[test]
fn blocking_wait_observes_completion_before_and_after_wait_starts() {
    let session = session();
    let first = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();
    session.complete_test_operation(first, successful_write(1));
    assert!(session.completion_wait(Some(Duration::ZERO)));
    session.drain_completions(1);

    let second = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();
    let waiter = {
        let session = session.clone();
        thread::spawn(move || session.completion_wait(Some(Duration::from_secs(1))))
    };
    thread::yield_now();
    session.complete_test_operation(second, successful_write(2));
    assert!(waiter.join().unwrap());
}

#[test]
fn stop_wakes_waiters_and_preserves_terminal_completion() {
    let session = session();
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
        .unwrap();
    let waiter = {
        let session = session.clone();
        thread::spawn(move || session.completion_wait(None))
    };

    session.stop();

    assert!(waiter.join().unwrap());
    let completion = session.drain_completions(1).pop().unwrap();
    assert_eq!(completion.operation_id, operation_id);
    assert_eq!(
        completion.status,
        DataPlaneCompletionStatus::Error(DataPlaneErrorKind::InstanceStopped)
    );
}

#[test]
fn discard_all_wakes_waiters_without_a_completion() {
    let session = session();
    let barrier = Arc::new(Barrier::new(2));
    let waiter = {
        let session = session.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            session.completion_wait_after_ready(None, || {
                barrier.wait();
            })
        })
    };
    barrier.wait();

    session.discard_all();

    assert!(!waiter.join().unwrap());
    assert!(session.drain_completions(1).is_empty());
}

#[test]
fn admission_enforces_operation_and_result_limits() {
    let session = session_with_limits(DataPlaneSessionLimits {
        max_resources: 1,
        max_operations: 1,
        max_result_bytes: 4,
        max_read_size: 4,
    });
    session
        .admit_test_operation(DataPlaneOperationKind::TcpRead, 4)
        .unwrap();

    assert_eq!(
        session
            .admit_test_operation(DataPlaneOperationKind::TcpWrite, 0)
            .unwrap_err()
            .kind(),
        DataPlaneErrorKind::ResourceLimit
    );
    assert_eq!(
        session.require_read_size(5).unwrap_err().kind(),
        DataPlaneErrorKind::ResourceLimit
    );
}

#[test]
fn terminal_errors_release_result_and_resource_reservations() {
    let session = session_with_limits(DataPlaneSessionLimits {
        max_resources: 1,
        max_operations: 4,
        max_result_bytes: 4,
        max_read_size: 4,
    });
    let read = session
        .admit_test_operation(DataPlaneOperationKind::TcpRead, 4)
        .unwrap();
    let resource = session
        .admit_test_resource_operation(DataPlaneOperationKind::TcpConnect)
        .unwrap();

    assert_eq!(
        session
            .admit_test_operation(DataPlaneOperationKind::TcpRead, 1)
            .unwrap_err()
            .kind(),
        DataPlaneErrorKind::ResourceLimit
    );
    assert_eq!(
        session
            .admit_test_resource_operation(DataPlaneOperationKind::TcpBind)
            .unwrap_err()
            .kind(),
        DataPlaneErrorKind::ResourceLimit
    );

    session.cancel_operation(read);
    session.complete_test_operation(
        resource,
        Err(DataPlaneError::new(
            DataPlaneErrorKind::Io,
            "synthetic failure",
        )),
    );

    session
        .admit_test_operation(DataPlaneOperationKind::TcpRead, 4)
        .unwrap();
    session
        .admit_test_resource_operation(DataPlaneOperationKind::TcpBind)
        .unwrap();
}

#[test]
fn short_read_accounts_for_retained_vector_capacity() {
    let session = session_with_limits(DataPlaneSessionLimits {
        max_resources: 1,
        max_operations: 2,
        max_result_bytes: 4,
        max_read_size: 4,
    });
    let operation_id = session
        .admit_test_operation(DataPlaneOperationKind::TcpRead, 4)
        .unwrap();
    let mut data = Vec::with_capacity(4);
    data.push(7);

    session.complete_test_operation(
        operation_id,
        Ok(PendingOperationResult::TcpRead { data, eof: false }),
    );

    assert_eq!(session.lock_state().retained_result_bytes, 4);
    session.drain_completions(1);
    assert_eq!(session.result_retained_bytes(operation_id).unwrap(), 4);
    assert_eq!(session.result_payload_bytes(operation_id).unwrap(), 1);
    session
        .take_result_with(operation_id, |_| Some(()))
        .unwrap();
    assert_eq!(session.lock_state().retained_result_bytes, 0);
}

#[tokio::test]
async fn spawned_operation_does_not_keep_session_alive() {
    let session = session();
    let (operation_id, cancel) = {
        let mut state = session.lock_state();
        session
            .admit_locked(&mut state, DataPlaneOperationKind::TcpWrite, None, 0, false)
            .unwrap()
    };
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    session.spawn_operation(operation_id, async move {
        cancel.cancelled().await;
        let _ = cancelled_tx.send(());
        Err(DataPlaneError::new(
            DataPlaneErrorKind::Cancelled,
            "synthetic cancellation",
        ))
    });
    let weak = Arc::downgrade(&session);

    drop(session);

    tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn deadline_elapsed_before_polling_is_expired() {
    let deadline = DataPlaneDeadline::from_timeout(Duration::from_millis(1));
    thread::sleep(Duration::from_millis(5));

    assert_eq!(
        deadline
            .run(async { Ok::<_, DataPlaneError>(()) })
            .await
            .unwrap_err()
            .kind(),
        DataPlaneErrorKind::DeadlineExceeded
    );
}
