use atomic_shim::AtomicU64;
use dashmap::DashMap;
use parking_lot::Mutex as StdMutex;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;

use crate::foundation::time::{self, Instant};

pub(crate) trait ByteLimiter: Send + Sync {
    fn try_consume(&self, bytes: u64) -> bool;

    /// 限速器已扣除的字节数，按 2 的 64 次方取模。
    #[cfg(any(test, feature = "test-utils"))]
    fn metered_bytes(&self) -> u64 {
        0
    }
}

impl ByteLimiter for () {
    fn try_consume(&self, _bytes: u64) -> bool {
        true
    }
}

pub(crate) type ArcByteLimiter = Arc<dyn ByteLimiter>;

const MIN_FILL_RATE: u64 = 8_196;
const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_TAU_NS: u64 = u64::MAX / 2;

/// 基于无锁 GCRA（通用信元速率算法）实现的流量限速器。
pub struct TokenBucket {
    origin: Instant,
    // 理论到达时间（相对 origin 的纳秒偏移）；tat <= offset_ns 表示满桶，tat == offset_ns + tau_ns 表示空桶。
    tat_ns: AtomicU64,
    tau_ns: u64,
    ns_per_token: Option<u64>,
    config: BucketConfig,
    #[cfg(any(test, feature = "test-utils"))]
    metered_bytes: AtomicU64,
    stop_notifier: Notify,
    stopped: AtomicBool,
}

#[derive(Clone, Copy)]
pub struct BucketConfig {
    capacity: u64,
    fill_rate: u64,
}

impl BucketConfig {
    pub fn new(capacity: u64, fill_rate: u64) -> Self {
        Self {
            capacity,
            fill_rate,
        }
    }

    pub fn with_default_capacity(fill_rate: u64) -> Self {
        let fill_rate = fill_rate.max(MIN_FILL_RATE);
        Self::new(fill_rate, fill_rate)
    }
}

impl TokenBucket {
    pub fn new(capacity: u64, bps: u64) -> Arc<Self> {
        Self::new_from_cfg(BucketConfig::new(capacity, bps))
    }

    /// 创建令牌桶。`capacity` 为桶容量（字节），`bps` 为每秒补充的字节数。
    pub fn new_from_cfg(mut config: BucketConfig) -> Arc<Self> {
        config.capacity = config.capacity.max(1);
        config.fill_rate = config.fill_rate.max(1);

        let tau_ns = (config.capacity as u128)
            .saturating_mul(NANOS_PER_SECOND)
            .div_ceil(config.fill_rate as u128)
            .min(MAX_TAU_NS as u128) as u64;
        let ns_per_token = if NANOS_PER_SECOND.is_multiple_of(config.fill_rate as u128) {
            Some((NANOS_PER_SECOND / config.fill_rate as u128) as u64)
        } else {
            None
        };

        Arc::new(Self {
            origin: Instant::now(),
            tat_ns: AtomicU64::new(0),
            tau_ns,
            ns_per_token,
            config,
            #[cfg(any(test, feature = "test-utils"))]
            metered_bytes: AtomicU64::new(0),
            stop_notifier: Notify::new(),
            stopped: AtomicBool::new(false),
        })
    }

    #[inline]
    fn cost_ns(&self, tokens: u64) -> u64 {
        if tokens >= self.config.capacity {
            return self.tau_ns;
        }
        if let Some(ns_per_token) = self.ns_per_token {
            tokens.saturating_mul(ns_per_token).min(self.tau_ns)
        } else {
            (tokens as u128)
                .saturating_mul(NANOS_PER_SECOND)
                .div_ceil(self.config.fill_rate as u128)
                .min(self.tau_ns as u128) as u64
        }
    }

    #[inline]
    fn offset_ns(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.origin)
            .as_nanos()
            .min((u64::MAX - self.tau_ns) as u128) as u64
    }

    /// 尝试扣除令牌；成功返回真，令牌不足返回假。超过桶容量的单包按整桶扣费，桶满时仍可通过。因此连续超大包的有效速率最高可达标称速率乘以包长与桶容量之比。
    #[inline]
    pub fn try_consume(&self, tokens: u64) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return true;
        }
        self.try_consume_at(tokens, Instant::now()).is_ok()
    }

    #[inline]
    fn try_consume_at(&self, tokens: u64, now: Instant) -> Result<(), u64> {
        if self.stopped.load(Ordering::Acquire) {
            return Ok(());
        }
        let tokens = tokens.min(self.config.capacity);
        if tokens == 0 {
            return Ok(());
        }
        let cost = self.cost_ns(tokens);
        let offset_ns = self.offset_ns(now);
        let limit = offset_ns + self.tau_ns;
        let mut tat = self.tat_ns.load(Ordering::Relaxed);
        loop {
            let base = tat.max(offset_ns);
            let new_tat = base.saturating_add(cost);
            if new_tat > limit {
                return Err(new_tat - limit);
            }
            match self.tat_ns.compare_exchange_weak(
                tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    #[cfg(any(test, feature = "test-utils"))]
                    self.metered_bytes.fetch_add(tokens, Ordering::Relaxed);
                    return Ok(());
                }
                Err(current) => tat = current,
            }
        }
    }

    /// 当前桶累计扣费的字节数，按 2 的 64 次方取模。
    #[cfg(any(test, feature = "test-utils"))]
    pub fn metered_bytes(&self) -> u64 {
        self.metered_bytes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn available_tokens_at(&self, now: Instant) -> u64 {
        let offset_ns = self.offset_ns(now);
        let tat = self.tat_ns.load(Ordering::Relaxed);
        let unused_ns = (offset_ns + self.tau_ns).saturating_sub(tat.max(offset_ns));
        let tokens = ((unused_ns as u128).saturating_mul(self.config.fill_rate as u128)
            / NANOS_PER_SECOND) as u64;
        tokens.min(self.config.capacity)
    }

    #[cfg(test)]
    /// 等待令牌可用并扣费。
    pub async fn consume(&self, tokens: u64) {
        let mut remaining = tokens;
        while remaining > 0 {
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            let chunk = remaining.min(self.config.capacity);
            self.consume_chunk(chunk).await;
            remaining -= chunk;
        }
    }

    #[cfg(test)]
    async fn consume_chunk(&self, tokens: u64) {
        loop {
            let stopped = self.stop_notifier.notified();
            if self.stopped.load(Ordering::Acquire) {
                return;
            }

            let sleep_dur = match self.try_consume_at(tokens, Instant::now()) {
                Ok(()) => return,
                Err(wait_ns) => Duration::from_nanos(wait_ns.max(1_000_000)),
            };

            tokio::select! {
                _ = time::sleep(sleep_dur) => {}
                _ = stopped => {}
            }
        }
    }

    async fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_notifier.notify_waiters();
    }
}

impl ByteLimiter for TokenBucket {
    fn try_consume(&self, bytes: u64) -> bool {
        TokenBucket::try_consume(self, bytes)
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn metered_bytes(&self) -> u64 {
        TokenBucket::metered_bytes(self)
    }
}

pub struct TokenBucketManager {
    buckets: Arc<DashMap<String, Arc<TokenBucket>>>,
    retain_task: StdMutex<Option<AbortOnDropHandle<()>>>,
}

impl Default for TokenBucketManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenBucketManager {
    /// 创建按键管理的令牌桶集合。
    pub fn new() -> Self {
        let buckets = Arc::new(DashMap::new());

        let buckets_clone = buckets.clone();
        let retain_task = tokio::spawn(async move {
            loop {
                // 等待下次清理。
                time::sleep(Duration::from_secs(5)).await;
                // 只保留仍在使用的令牌桶。
                let old_len = buckets_clone.len();
                buckets_clone.retain(|_, bucket| Arc::<TokenBucket>::strong_count(bucket) > 1);
                let new_len = buckets_clone.len();
                let dropped = old_len.saturating_sub(new_len);
                if dropped > 0 {
                    buckets_clone.shrink_to_fit();
                    tracing::trace!("Retained buckets: {} ({} dropped)", new_len, dropped);
                }
            }
        });

        Self {
            buckets,
            retain_task: StdMutex::new(Some(AbortOnDropHandle::new(retain_task))),
        }
    }

    /// 取得指定键的令牌桶，首次访问时创建。
    pub fn get_or_create(&self, key: &str, cfg: BucketConfig) -> Arc<TokenBucket> {
        if let Some(bucket) = self.buckets.get(key) {
            return bucket.clone();
        }
        self.buckets
            .entry(key.to_string())
            .or_insert_with(|| TokenBucket::new_from_cfg(cfg))
            .clone()
    }

    pub async fn stop(&self) {
        let retain_task = self.retain_task.lock().take();
        if let Some(retain_task) = retain_task {
            retain_task.abort();
            let _ = retain_task.await;
        }
        let buckets = self
            .buckets
            .iter()
            .map(|entry| entry.value().clone())
            .collect::<Vec<_>>();
        for bucket in buckets {
            bucket.stop().await;
        }
        self.buckets.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, sleep, timeout};

    #[test]
    fn bucket_config_uses_one_second_default_capacity() {
        let config = BucketConfig::with_default_capacity(100_000);

        assert_eq!(config.capacity, 100_000);
        assert_eq!(config.fill_rate, 100_000);
    }

    #[test]
    fn bucket_config_default_capacity_fits_regular_packets() {
        let config = BucketConfig::with_default_capacity(8_196);

        assert_eq!(config.capacity, 8_196);
        assert_eq!(config.fill_rate, 8_196);
    }

    #[test]
    fn bucket_config_preserves_explicit_capacity() {
        let config = BucketConfig::new(200_000, 100_000);

        assert_eq!(config.capacity, 200_000);
        assert_eq!(config.fill_rate, 100_000);
    }

    /// 验证新桶的初始状态。
    #[tokio::test]
    async fn test_initial_state() {
        let bucket = TokenBucket::new(1000, 1000);
        // 使用同一时刻执行两次扣减，避免任务调度期间补入新令牌。
        let now = bucket.origin;

        assert!(bucket.try_consume_at(1000, now).is_ok());
        assert!(bucket.try_consume_at(1, now).is_err());
    }

    /// 验证令牌扣除和余额不足时的行为。
    #[tokio::test]
    async fn test_consumption() {
        let bucket = TokenBucket::new(1500, 1000);

        // 固定各次调用的时间，确保中间不会补充令牌。
        let now = bucket.origin;
        bucket
            .metered_bytes
            .store(u64::MAX - 999, Ordering::Relaxed);

        assert!(bucket.try_consume_at(1000, now).is_ok());
        assert_eq!(bucket.metered_bytes(), 0);

        // 只剩 500 个令牌，不足以接纳第二个包。
        assert!(bucket.try_consume_at(600, now).is_err());
        assert_eq!(bucket.metered_bytes(), 0);

        assert!(bucket.try_consume_at(500, now).is_ok());
        assert_eq!(bucket.metered_bytes(), 500);
    }

    #[tokio::test]
    async fn stop_releases_waiting_consumers() {
        let bucket = TokenBucket::new(1, 1);
        assert!(bucket.try_consume(1));
        let waiting = tokio::spawn({
            let bucket = bucket.clone();
            async move { bucket.consume(1).await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());

        bucket.stop().await;

        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("stopped limiter should release consumers")
            .unwrap();
        assert!(bucket.try_consume(u64::MAX));
    }

    /// 验证按需补充令牌。
    #[tokio::test]
    async fn test_refill() {
        let bucket = TokenBucket::new(1_000_000, 10_000);

        assert!(bucket.try_consume(1_000_000));

        // 令牌会在下次扣减时按经过的时间惰性补充。
        sleep(Duration::from_millis(25)).await;
        let tokens = bucket.available_tokens_at(Instant::now());
        assert!(tokens > 0, "Expected some refilled tokens");
        assert!(
            tokens < bucket.config.capacity,
            "Bucket unexpectedly refilled to capacity: {}",
            tokens
        );
    }

    #[test]
    fn test_refill_preserves_fractional_tokens() {
        let bucket = TokenBucket::new(100, 100);
        let start = bucket.origin;
        assert!(bucket.try_consume_at(100, start).is_ok());

        for step in 1..=10 {
            let _ = bucket.try_consume_at(1, start + Duration::from_millis(step * 15));
        }

        // 150ms 总计生成 15 个整数令牌，中间消耗 10 个后恰好剩 5 个，且无多余零头。
        let end = start + Duration::from_millis(150);
        assert_eq!(bucket.available_tokens_at(end), 5);
        assert!(bucket.try_consume_at(5, end).is_ok());
        assert!(bucket.try_consume_at(1, end).is_err());
    }

    #[test]
    fn test_refill_preserves_submicrosecond_time() {
        let bucket = TokenBucket::new(100, 1_000_000);
        let start = bucket.origin;
        assert!(bucket.try_consume_at(100, start).is_ok());

        for step in 1..=10 {
            let _ = bucket.try_consume_at(1, start + Duration::from_nanos(step * 1_500));
        }

        let end = start + Duration::from_nanos(15_000);
        assert_eq!(bucket.available_tokens_at(end), 5);
        assert!(bucket.try_consume_at(5, end).is_ok());
        assert!(bucket.try_consume_at(1, end).is_err());
    }

    #[test]
    fn test_refill_discards_excess_credit_at_capacity() {
        let bucket = TokenBucket::new(10, 10);
        let start = bucket.origin;
        assert!(bucket.try_consume_at(10, start).is_ok());

        let refill_time = start + Duration::from_secs(2);
        assert_eq!(bucket.available_tokens_at(refill_time), 10);
        assert!(bucket.try_consume_at(10, refill_time).is_ok());
        assert_eq!(bucket.available_tokens_at(refill_time), 0);
        assert!(bucket.try_consume_at(1, refill_time).is_err());
    }

    /// 验证桶容量边界。
    #[tokio::test]
    async fn test_capacity_limit() {
        let bucket = TokenBucket::new(500, 1000);

        // 等待时长超过补充周期。
        sleep(Duration::from_millis(50)).await;

        // 即使经过多个补充周期，令牌数也不能超过容量。
        assert!(bucket.try_consume(500));
        assert!(!bucket.try_consume(1));
    }

    /// 验证高负载下的并发访问。
    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 4)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn test_concurrent_access() {
        let bucket = TokenBucket::new(10_000, 1);
        let mut handles = vec![];

        // 启动 100 个任务并发扣减。
        for _ in 0..100 {
            let bucket = bucket.clone();
            handles.push(tokio::spawn(async move {
                let mut consumed = 0;
                for _ in 0..100 {
                    if bucket.try_consume(10) {
                        consumed += 10;
                    }
                }
                consumed
            }));
        }

        let mut consumed = 0;
        for handle in handles {
            consumed += handle.await.unwrap();
        }

        assert_eq!(consumed, 10_000);
        assert_eq!(bucket.available_tokens_at(Instant::now()), 0);
    }

    /// 验证超过桶容量的单包扣费。
    #[tokio::test]
    async fn test_oversized_packet() {
        // 将补充速率设为每秒一个令牌，避免任务调度时间影响验证。
        let bucket = TokenBucket::new(1500, 1);

        // 超大包按一整桶令牌计费，因此满桶时也允许其通过。
        assert!(bucket.try_consume(1600));
        assert_eq!(bucket.available_tokens_at(Instant::now()), 0);

        // 令牌不足一整桶时仍拒绝超大包。
        let bucket = TokenBucket::new(1500, 1);
        assert!(bucket.try_consume(1000));
        assert!(!bucket.try_consume(1600));
    }

    #[tokio::test]
    async fn test_zero_fill_rate_is_normalized() {
        let bucket = TokenBucket::new(1000, 0);

        assert_eq!(bucket.config.fill_rate, 1);
    }

    #[tokio::test]
    async fn test_consume_oversized_packet_in_chunks() {
        let bucket = TokenBucket::new(10, 1_000_000);
        bucket.metered_bytes.store(u64::MAX - 9, Ordering::Relaxed);

        timeout(Duration::from_millis(100), bucket.consume(25))
            .await
            .expect("oversized consume should be split into capacity-sized chunks");
        assert_eq!(bucket.metered_bytes(), 15);
    }

    /// 验证按经过时长补充令牌的精度。
    #[test]
    fn test_refill_precision() {
        let bucket = TokenBucket::new(10_000, 10_000);
        let start = bucket.origin;
        assert!(bucket.try_consume_at(9_900, start).is_ok());

        let t1 = start + Duration::from_micros(1_234);
        assert_eq!(bucket.available_tokens_at(t1), 112);
        assert!(bucket.try_consume_at(112, t1).is_ok());
        // 剩余 0.34 个令牌，再经过 65.999us 不足 1 个，经过 66us 恰好凑满 1 个。
        assert!(
            bucket
                .try_consume_at(1, t1 + Duration::from_nanos(65_999))
                .is_err()
        );
        assert!(
            bucket
                .try_consume_at(1, t1 + Duration::from_micros(66))
                .is_ok()
        );
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_token_bucket_try_consume() {
        let bucket = TokenBucket::new(100_000_000, 100_000_000);
        for sample in 0..10 {
            let start = std::time::Instant::now();
            let mut passed = 0u64;
            for _ in 0..100_000 {
                if bucket.try_consume(1200) {
                    passed += 1;
                }
            }
            std::hint::black_box(passed);
            if sample > 0 {
                println!(
                    "token_bucket_try_consume_ns {}",
                    start.elapsed().as_nanos() / 100_000
                );
            }
        }
    }
}
