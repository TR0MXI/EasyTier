use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use atomic_shim::AtomicU64;
use crossbeam_utils::CachePadded;

/// 在采样窗口中记录延迟的统计器。
pub struct WindowLatency {
    latency_us_window: Vec<AtomicU32>,
    latency_us_window_index: AtomicU32,
    latency_us_window_size: u32,

    sum: AtomicU32,
    count: AtomicU32,
}

impl std::fmt::Debug for WindowLatency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowLatency")
            .field("count", &self.count)
            .field("window_size", &self.latency_us_window_size)
            .field("window_latency", &self.get_latency_us::<u32>())
            .finish()
    }
}

impl WindowLatency {
    /// 创建可容纳指定样本数的延迟窗口。
    pub fn new(window_size: u32) -> Self {
        Self {
            latency_us_window: (0..window_size).map(|_| AtomicU32::new(0)).collect(),
            latency_us_window_index: AtomicU32::new(0),
            latency_us_window_size: window_size,

            sum: AtomicU32::new(0),
            count: AtomicU32::new(0),
        }
    }

    /// 记录一次延迟样本。
    pub fn record_latency(&self, latency_us: u32) {
        let index = self.latency_us_window_index.fetch_add(1, Relaxed);
        if self.count.load(Relaxed) < self.latency_us_window_size {
            self.count.fetch_add(1, Relaxed);
        }

        let index = index % self.latency_us_window_size;
        let old_lat = self.latency_us_window[index as usize].swap(latency_us, Relaxed);

        if old_lat < latency_us {
            self.sum.fetch_add(latency_us - old_lat, Relaxed);
        } else {
            self.sum.fetch_sub(old_lat - latency_us, Relaxed);
        }
    }

    /// 返回以微秒为单位的窗口延迟。
    pub fn get_latency_us<T: From<u32> + std::ops::Div<Output = T>>(&self) -> T {
        let count = self.count.load(Relaxed);
        let sum = self.sum.load(Relaxed);
        if count == 0 {
            0.into()
        } else {
            (T::from(sum)) / T::from(count)
        }
    }
}

/// 流量活跃时分别采样字节数和包数；读写按缓存行隔离避免收发伪共享。
#[derive(Debug, Default)]
pub struct Throughput {
    tx: CachePadded<DirectionThroughput>,
    rx: CachePadded<DirectionThroughput>,
}

#[derive(Debug, Default)]
struct DirectionThroughput {
    bytes: AtomicU64,
    packets: AtomicU64,
}

impl Clone for Throughput {
    fn clone(&self) -> Self {
        Self {
            tx: CachePadded::new(DirectionThroughput {
                bytes: AtomicU64::new(self.tx_bytes()),
                packets: AtomicU64::new(self.tx_packets()),
            }),
            rx: CachePadded::new(DirectionThroughput {
                bytes: AtomicU64::new(self.rx_bytes()),
                packets: AtomicU64::new(self.rx_packets()),
            }),
        }
    }
}

impl Throughput {
    /// 创建收发计数为零的吞吐量统计器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 已发送字节数。
    pub fn tx_bytes(&self) -> u64 {
        self.tx.bytes.load(Relaxed)
    }

    /// 已接收字节数。
    pub fn rx_bytes(&self) -> u64 {
        self.rx.bytes.load(Relaxed)
    }

    /// 已发送包数。
    pub fn tx_packets(&self) -> u64 {
        self.tx.packets.load(Relaxed)
    }

    /// 已接收包数。
    pub fn rx_packets(&self) -> u64 {
        self.rx.packets.load(Relaxed)
    }

    /// 累计一次发送的字节数与包数。
    pub fn record_tx_bytes(&self, bytes: u64) {
        self.tx.bytes.fetch_add(bytes, Relaxed);
        self.tx.packets.fetch_add(1, Relaxed);
    }

    /// 累计一次接收的字节数与包数。
    pub fn record_rx_bytes(&self, bytes: u64) {
        self.rx.bytes.fetch_add(bytes, Relaxed);
        self.rx.packets.fetch_add(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throughput_counts_concurrent_traffic() {
        let throughput = Throughput::new();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1_000 {
                        throughput.record_tx_bytes(16);
                        throughput.record_rx_bytes(8);
                    }
                });
            }
        });

        let snapshot = throughput.clone();
        throughput.record_tx_bytes(1);
        assert_eq!(
            (snapshot.tx_packets(), snapshot.tx_bytes()),
            (4_000, 64_000)
        );
        assert_eq!(
            (snapshot.rx_packets(), snapshot.rx_bytes()),
            (4_000, 32_000)
        );
    }
}
