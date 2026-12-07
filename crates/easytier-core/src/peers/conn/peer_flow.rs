//! 有界的流与连接绑定，空闲或连接关闭时释放。

use std::{
    hash::BuildHasher,
    sync::{Arc, OnceLock, atomic::Ordering},
    time::Duration,
};

use arc_swap::ArcSwapOption;
use atomic_shim::AtomicU64;
use rapidhash::fast::RandomState as RapidRandomState;

use crate::packet::FlowKey;

use crate::{config::PeerConnId, foundation::time::Instant};

struct FlowBinding {
    conn_id: PeerConnId,
    created: Instant,
    last_active_ns: AtomicU64,
}

impl FlowBinding {
    const EXPIRED: u64 = u64::MAX;
    // 120s 空闲超时下，距上次续约不足 1s 时跳过 CAS，消除 >99.9% 的原子写争用。
    const RENEW_THROTTLE_NS: u64 = 1_000_000_000;

    fn new(conn_id: PeerConnId, now: Instant) -> Self {
        Self {
            conn_id,
            created: now,
            last_active_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn renew(&self, now: Instant) -> bool {
        let now = now.duration_since(self.created).as_nanos() as u64;
        let timeout = FlowBindings::IDLE_TIMEOUT.as_nanos() as u64;
        let mut last = self.last_active_ns.load(Ordering::Relaxed);
        loop {
            if last == Self::EXPIRED {
                return false;
            }
            if now <= last || (now - last < Self::RENEW_THROTTLE_NS) {
                return true;
            }
            // 替换过期绑定前先原子标记其失效。并发续约要么先取得绑定，要么观察到 EXPIRED，即使它使用了较早的时钟样本。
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
    hash: RapidRandomState,
    // 仅在对端发送带流键的流量时才按需分配固定槽位表，热路径 O(1) 数组直寻址无哈希表开销。
    buckets: OnceLock<Box<[ArcSwapOption<FlowBinding>]>>,
}

impl FlowBindings {
    pub const BUCKETS: usize = 4096;
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

    // 哈希冲突的流共用绑定，直至桶空闲过期或连接关闭。
    #[inline]
    pub fn bucket(&self, key: FlowKey) -> usize {
        self.hash.hash_one(key) as usize & (Self::BUCKETS - 1)
    }

    #[inline]
    pub fn active_conn(&self, bucket: usize) -> Option<(PeerConnId, Instant)> {
        let buckets = self.buckets.get()?;
        let guard = buckets[bucket].load();
        let binding = guard.as_deref()?;
        binding
            .renew(Instant::now())
            .then_some((binding.conn_id, binding.created))
    }

    pub fn bind(&self, bucket: usize, conn_id: PeerConnId, now: Instant) {
        let buckets = self.buckets.get_or_init(|| {
            (0..Self::BUCKETS)
                .map(|_| ArcSwapOption::empty())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        });
        buckets[bucket].store(Some(Arc::new(FlowBinding::new(conn_id, now))));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.get().map_or(0, |buckets| {
            buckets.iter().filter(|slot| slot.load().is_some()).count()
        })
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

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_flow_bindings_active_conn() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let bindings = FlowBindings::default();
        let conn_id = PeerConnId::new_v4();
        let now = Instant::now();
        let keys: Vec<FlowKey> = (0..64u16)
            .map(|port| FlowKey {
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 10000 + port),
                dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443),
                protocol: 6,
            })
            .collect();
        for &key in &keys {
            let bucket = bindings.bucket(key);
            bindings.bind(bucket, conn_id, now);
        }

        for sample in 0..10 {
            let start = std::time::Instant::now();
            let mut hits = 0usize;
            for i in 0..100_000usize {
                let bucket = bindings.bucket(keys[i & 63]);
                if bindings.active_conn(bucket).is_some() {
                    hits += 1;
                }
            }
            assert_eq!(std::hint::black_box(hits), 100_000);
            if sample > 0 {
                println!(
                    "flow_bindings_active_conn_ns {}",
                    start.elapsed().as_nanos() / 100_000
                );
            }
        }
    }
}
