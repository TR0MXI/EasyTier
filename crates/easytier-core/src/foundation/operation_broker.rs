//! 管理外部提交的异步操作的生命周期，保存结果并交付完成通知。

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
};

use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct OperationId(u64);

impl OperationId {
    pub(crate) fn from_raw(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    #[cfg(any(
        feature = "proxy-smoltcp-stack",
        feature = "encoded-rpc-session",
        all(feature = "management-rpc", test)
    ))]
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionError {
    AtCapacity,
    IdExhausted,
}

pub(crate) struct Admission {
    pub(crate) id: OperationId,
    pub(crate) cancellation: CancellationToken,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AccessError {
    Missing,
    NotDrained,
}

pub(crate) struct Completion<K, S> {
    pub(crate) operation_id: OperationId,
    pub(crate) kind: K,
    pub(crate) status: S,
}

pub(crate) struct ReleasedOperation<M, O> {
    pub(crate) metadata: M,
    pub(crate) outcome: Option<O>,
}

pub(crate) struct TakenOperation<M, T> {
    pub(crate) metadata: M,
    pub(crate) value: T,
}

enum OperationPhase<O> {
    Pending,
    Queued(O),
    Drained(O),
}

struct LiveOperation<K, O, M> {
    kind: K,
    metadata: M,
    cancellation: CancellationToken,
    phase: OperationPhase<O>,
}

enum OperationEntry<K, O, M> {
    Live(LiveOperation<K, O, M>),
    Discarding,
}

pub(crate) struct OperationBroker<K, O, M> {
    max_operations: usize,
    next_operation_id: u64,
    operations: HashMap<OperationId, OperationEntry<K, O, M>>,
    completions: VecDeque<OperationId>,
    wake_generation: u64,
}

impl<K, O, M> OperationBroker<K, O, M>
where
    K: Copy,
{
    pub(crate) fn new(max_operations: usize) -> Self {
        Self {
            max_operations,
            next_operation_id: 1,
            operations: HashMap::new(),
            completions: VecDeque::new(),
            wake_generation: 0,
        }
    }

    pub(crate) fn admit(&mut self, kind: K, metadata: M) -> Result<Admission, AdmissionError> {
        if self.operations.len() >= self.max_operations {
            return Err(AdmissionError::AtCapacity);
        }
        let id =
            OperationId::from_raw(self.next_operation_id).ok_or(AdmissionError::IdExhausted)?;
        self.next_operation_id = self
            .next_operation_id
            .checked_add(1)
            .ok_or(AdmissionError::IdExhausted)?;
        let cancellation = CancellationToken::new();
        let replaced = self.operations.insert(
            id,
            OperationEntry::Live(LiveOperation {
                kind,
                metadata,
                cancellation: cancellation.clone(),
                phase: OperationPhase::Pending,
            }),
        );
        debug_assert!(replaced.is_none());
        Ok(Admission { id, cancellation })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.operations.len()
    }

    pub(crate) fn complete_with(
        &mut self,
        operation_id: OperationId,
        complete: impl FnOnce(K, &mut M) -> O,
    ) -> bool {
        self.resolve_pending_with(operation_id, false, complete)
    }

    pub(crate) fn cancel_with(
        &mut self,
        operation_id: OperationId,
        complete: impl FnOnce(K, &mut M) -> O,
    ) -> bool {
        self.resolve_pending_with(operation_id, true, complete)
    }

    fn resolve_pending_with(
        &mut self,
        operation_id: OperationId,
        cancel: bool,
        complete: impl FnOnce(K, &mut M) -> O,
    ) -> bool {
        let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.operations.entry(operation_id)
        else {
            return false;
        };
        match entry.get_mut() {
            OperationEntry::Live(operation)
                if matches!(operation.phase, OperationPhase::Pending) =>
            {
                if cancel {
                    operation.cancellation.cancel();
                }
                let outcome = complete(operation.kind, &mut operation.metadata);
                let notify = self.completions.is_empty();
                operation.phase = OperationPhase::Queued(outcome);
                self.completions.push_back(operation_id);
                notify
            }
            OperationEntry::Discarding => {
                if !cancel {
                    entry.remove();
                }
                false
            }
            OperationEntry::Live(_) => false,
        }
    }

    pub(crate) fn free(&mut self, operation_id: OperationId) -> Option<ReleasedOperation<M, O>> {
        let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.operations.entry(operation_id)
        else {
            return None;
        };
        match entry.get() {
            OperationEntry::Discarding => return None,
            OperationEntry::Live(op) if matches!(op.phase, OperationPhase::Pending) => {
                let OperationEntry::Live(operation) =
                    std::mem::replace(entry.get_mut(), OperationEntry::Discarding)
                else {
                    return None;
                };
                operation.cancellation.cancel();
                return Some(ReleasedOperation {
                    metadata: operation.metadata,
                    outcome: None,
                });
            }
            OperationEntry::Live(_) => {}
        }
        let OperationEntry::Live(operation) = entry.remove() else {
            return None;
        };
        let outcome = match operation.phase {
            OperationPhase::Queued(outcome) => {
                self.completions
                    .retain(|completion| *completion != operation_id);
                Some(outcome)
            }
            OperationPhase::Drained(outcome) => Some(outcome),
            OperationPhase::Pending => None,
        };
        Some(ReleasedOperation {
            metadata: operation.metadata,
            outcome,
        })
    }

    pub(crate) fn drain<S>(
        &mut self,
        max_count: usize,
        mut status: impl FnMut(&O) -> S,
    ) -> Vec<Completion<K, S>> {
        let mut completions = Vec::with_capacity(max_count.min(self.completions.len()));
        while completions.len() < max_count {
            let Some(operation_id) = self.completions.pop_front() else {
                break;
            };
            let Some(OperationEntry::Live(operation)) = self.operations.get_mut(&operation_id)
            else {
                continue;
            };
            let old_phase = std::mem::replace(&mut operation.phase, OperationPhase::Pending);
            match old_phase {
                OperationPhase::Queued(outcome) => {
                    completions.push(Completion {
                        operation_id,
                        kind: operation.kind,
                        status: status(&outcome),
                    });
                    operation.phase = OperationPhase::Drained(outcome);
                }
                other => operation.phase = other,
            }
        }
        completions
    }

    pub(crate) fn has_completions(&self) -> bool {
        !self.completions.is_empty()
    }

    pub(crate) fn pending_kind(&self, operation_id: OperationId) -> Option<K> {
        match self.operations.get(&operation_id) {
            Some(OperationEntry::Live(operation))
                if matches!(operation.phase, OperationPhase::Pending) =>
            {
                Some(operation.kind)
            }
            _ => None,
        }
    }

    pub(crate) fn request_cancellation(&self, operation_id: OperationId) -> bool {
        let Some(OperationEntry::Live(operation)) = self.operations.get(&operation_id) else {
            return false;
        };
        if !matches!(operation.phase, OperationPhase::Pending) {
            return false;
        }
        operation.cancellation.cancel();
        true
    }

    #[cfg(any(
        feature = "proxy-smoltcp-stack",
        feature = "encoded-rpc-session",
        all(feature = "management-rpc", test)
    ))]
    pub(crate) fn with_drained<T>(
        &self,
        operation_id: OperationId,
        inspect: impl FnOnce(K, &M, &O) -> T,
    ) -> Result<T, AccessError> {
        match self.operations.get(&operation_id) {
            Some(OperationEntry::Live(LiveOperation {
                kind,
                metadata,
                phase: OperationPhase::Drained(outcome),
                ..
            })) => Ok(inspect(*kind, metadata, outcome)),
            Some(_) => Err(AccessError::NotDrained),
            None => Err(AccessError::Missing),
        }
    }

    pub(crate) fn take_with<T>(
        &mut self,
        operation_id: OperationId,
        take: impl FnOnce(&O) -> Option<T>,
    ) -> Result<Option<TakenOperation<M, T>>, AccessError> {
        let std::collections::hash_map::Entry::Occupied(entry) =
            self.operations.entry(operation_id)
        else {
            return Err(AccessError::Missing);
        };
        let OperationEntry::Live(LiveOperation {
            phase: OperationPhase::Drained(outcome),
            ..
        }) = entry.get()
        else {
            return Err(AccessError::NotDrained);
        };
        let Some(value) = take(outcome) else {
            return Ok(None);
        };
        let OperationEntry::Live(operation) = entry.remove() else {
            return Err(AccessError::Missing);
        };
        Ok(Some(TakenOperation {
            metadata: operation.metadata,
            value,
        }))
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(crate) fn pending_ids(&self) -> Vec<OperationId> {
        self.operations
            .iter()
            .filter_map(|(operation_id, entry)| match entry {
                OperationEntry::Live(operation)
                    if matches!(operation.phase, OperationPhase::Pending) =>
                {
                    Some(*operation_id)
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn wake_generation(&self) -> u64 {
        self.wake_generation
    }

    pub(crate) fn invalidate_waiters(&mut self) {
        self.wake_generation = self.wake_generation.wrapping_add(1);
    }

    pub(crate) fn discard_all(&mut self) {
        for entry in self.operations.values() {
            if let OperationEntry::Live(operation) = entry {
                operation.cancellation.cancel();
            }
        }
        self.operations.clear();
        self.completions.clear();
        self.invalidate_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Kind {
        Read,
        Write,
    }

    #[test]
    fn completion_is_drained_and_taken_once() {
        let mut broker = OperationBroker::new(4);
        let admission = broker.admit(Kind::Read, "metadata").unwrap();

        assert!(broker.complete_with(admission.id, |_, _| Ok::<_, u8>(7)));
        let completions = broker.drain(4, |outcome| outcome.is_ok());
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].operation_id, admission.id);
        assert_eq!(completions[0].kind, Kind::Read);
        assert!(completions[0].status);
        assert!(broker.drain(4, |_| true).is_empty());

        assert!(
            broker
                .take_with(admission.id, |_| None::<u8>)
                .unwrap()
                .is_none()
        );
        let taken = broker
            .take_with(admission.id, |outcome| outcome.as_ref().ok().copied())
            .unwrap()
            .unwrap();
        assert_eq!(taken.metadata, "metadata");
        assert_eq!(taken.value, 7);
        assert!(matches!(
            broker.take_with(admission.id, |_| Some(())),
            Err(AccessError::Missing)
        ));
    }

    #[test]
    fn free_pending_absorbs_late_completion() {
        let mut broker = OperationBroker::new(4);
        let admission = broker.admit(Kind::Write, 9).unwrap();

        let released = broker.free(admission.id).unwrap();
        assert_eq!(released.metadata, 9);
        assert!(released.outcome.is_none());
        assert!(admission.cancellation.is_cancelled());
        assert!(!broker.complete_with(admission.id, |_, _| 3));

        assert_eq!(broker.len(), 0);
        assert!(!broker.has_completions());
    }

    #[test]
    fn cancellation_and_completion_have_one_terminal_outcome() {
        let mut cancelled_first = OperationBroker::new(4);
        let cancelled = cancelled_first.admit(Kind::Read, ()).unwrap();
        assert!(cancelled_first.cancel_with(cancelled.id, |_, _| Err::<u8, _>("cancelled")));
        assert!(!cancelled_first.complete_with(cancelled.id, |_, _| Ok(1)));
        let completions = cancelled_first.drain(4, |outcome| outcome.is_ok());
        assert_eq!(completions.len(), 1);
        assert!(!completions[0].status);

        let mut completed_first = OperationBroker::new(4);
        let completed = completed_first.admit(Kind::Read, ()).unwrap();
        assert!(completed_first.complete_with(completed.id, |_, _| Ok::<_, &str>(1)));
        assert!(!completed_first.cancel_with(completed.id, |_, _| Err("cancelled")));
        let completions = completed_first.drain(4, |outcome| outcome.is_ok());
        assert_eq!(completions.len(), 1);
        assert!(completions[0].status);
    }

    #[test]
    fn requested_cancellation_stays_pending_until_operation_completes() {
        let mut broker = OperationBroker::new(4);
        let admission = broker.admit(Kind::Write, "metadata").unwrap();

        assert_eq!(broker.pending_kind(admission.id), Some(Kind::Write));
        assert!(broker.request_cancellation(admission.id));
        assert!(admission.cancellation.is_cancelled());
        assert!(!broker.has_completions());

        assert!(broker.complete_with(admission.id, |_, _| Ok::<_, &'static str>(7)));
        assert!(broker.has_completions());
        assert_eq!(broker.pending_kind(admission.id), None);
    }

    #[test]
    fn completion_notification_is_an_empty_to_nonempty_edge() {
        let mut broker = OperationBroker::new(4);
        let first = broker.admit(Kind::Read, ()).unwrap();
        let second = broker.admit(Kind::Write, ()).unwrap();

        assert!(broker.complete_with(first.id, |_, _| ()));
        assert!(!broker.complete_with(second.id, |_, _| ()));
        assert_eq!(broker.drain(2, |_| ()).len(), 2);
        assert!(!broker.has_completions());

        let third = broker.admit(Kind::Read, ()).unwrap();
        assert!(broker.complete_with(third.id, |_, _| ()));
    }

    #[test]
    fn admission_limit_counts_discarding_tombstones() {
        let mut broker = OperationBroker::new(1);
        let admission = broker.admit(Kind::Read, ()).unwrap();
        broker.free(admission.id);

        assert!(matches!(
            broker.admit(Kind::Write, ()),
            Err(AdmissionError::AtCapacity)
        ));

        broker.complete_with(admission.id, |_, _| ());
        broker.admit(Kind::Write, ()).unwrap();
    }

    #[test]
    fn cancellation_keeps_discarding_tombstone_until_completion() {
        let mut broker: OperationBroker<Kind, (), ()> = OperationBroker::new(1);
        let admission = broker.admit(Kind::Read, ()).unwrap();
        broker.free(admission.id);

        assert!(!broker.cancel_with(admission.id, |_, _| ()));
        assert_eq!(broker.len(), 1);
        assert!(matches!(
            broker.admit(Kind::Write, ()),
            Err(AdmissionError::AtCapacity)
        ));

        assert!(!broker.complete_with(admission.id, |_, _| ()));
        assert_eq!(broker.len(), 0);
        broker.admit(Kind::Write, ()).unwrap();
    }

    #[test]
    fn discard_invalidates_waiters_and_cancels_operations() {
        let mut broker: OperationBroker<Kind, (), ()> = OperationBroker::new(1);
        let admission = broker.admit(Kind::Read, ()).unwrap();
        let generation = broker.wake_generation();

        broker.discard_all();

        assert!(admission.cancellation.is_cancelled());
        assert_ne!(broker.wake_generation(), generation);
        assert_eq!(broker.len(), 0);
    }
}
