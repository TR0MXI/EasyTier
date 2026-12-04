//! Bounded flow bindings retained until idle or their connection closes.

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    sync::{OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};

use atomic_shim::AtomicU64;

use crate::{foundation::shared_collector_map::SharedCollectorMap, packet::FlowKey};

use super::peer_conn::PeerConnId;

struct FlowBinding {
    conn_id: PeerConnId,
    created: Instant,
    last_active_ns: AtomicU64,
}

impl FlowBinding {
    const EXPIRED: u64 = u64::MAX;

    fn new(conn_id: PeerConnId, now: Instant) -> Self {
        Self {
            conn_id,
            created: now,
            last_active_ns: AtomicU64::new(0),
        }
    }

    fn renew(&self, now: Instant) -> bool {
        let now = now.duration_since(self.created).as_nanos() as u64;
        let timeout = FlowBindings::IDLE_TIMEOUT.as_nanos() as u64;
        let mut last = self.last_active_ns.load(Ordering::Relaxed);
        loop {
            if last == Self::EXPIRED {
                return false;
            }
            if now <= last {
                return true;
            }
            // Seal an expired binding before replacing it. A racing renewal either
            // wins this CAS or observes EXPIRED, even if its clock sample is older.
            let next = if now - last >= timeout {
                Self::EXPIRED
            } else {
                now
            };
            match self.last_active_ns.compare_exchange_weak(
                last,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next != Self::EXPIRED,
                Err(current) => last = current,
            }
        }
    }
}

#[derive(Default)]
pub(super) struct FlowBindings {
    hash: RandomState,
    // Only peers sending keyed traffic need a table.
    buckets: OnceLock<Box<SharedCollectorMap<usize, FlowBinding>>>,
}

impl FlowBindings {
    pub const BUCKETS: usize = 4096;
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

    // Colliding flows share the binding until the bucket idles or its connection closes.
    pub fn bucket(&self, key: FlowKey) -> usize {
        self.hash.hash_one(key) as usize % Self::BUCKETS
    }

    pub fn active_conn(&self, bucket: usize) -> Option<PeerConnId> {
        let buckets = self.buckets.get()?.pin();
        let binding = buckets.get(&bucket)?;
        binding.renew(Instant::now()).then_some(binding.conn_id)
    }

    pub fn bind(&self, bucket: usize, conn_id: PeerConnId, now: Instant) {
        self.buckets
            .get_or_init(Box::default)
            .pin()
            .insert(bucket, FlowBinding::new(conn_id, now));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.get().map_or(0, |buckets| buckets.pin().len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn racing_renewal_and_expiry_agree_on_the_binding() {
        let start = Instant::now();
        let deadline = start + FlowBindings::IDLE_TIMEOUT;
        let bindings: Vec<_> = (0..256)
            .map(|_| FlowBinding::new(PeerConnId::new_v4(), start))
            .collect();
        let gate = std::sync::Barrier::new(2);
        let renew = |now| {
            gate.wait();
            bindings
                .iter()
                .map(|binding| binding.renew(now))
                .collect::<Vec<_>>()
        };
        std::thread::scope(|scope| {
            let early = scope.spawn(|| renew(deadline - Duration::from_nanos(1)));
            let late = renew(deadline);
            assert_eq!(early.join().unwrap(), late);
        });
    }

    #[test]
    fn renewal_and_expiry_cannot_resurrect_a_retired_binding() {
        let start = Instant::now();
        let deadline = start + FlowBindings::IDLE_TIMEOUT;
        let binding = FlowBinding::new(PeerConnId::new_v4(), start);
        let active = deadline - Duration::from_nanos(1);

        assert!(binding.renew(active));
        assert!(binding.renew(deadline));
        assert!(binding.renew(active));
        assert!(!binding.renew(deadline + FlowBindings::IDLE_TIMEOUT));
        assert!(!binding.renew(deadline));
    }
}
