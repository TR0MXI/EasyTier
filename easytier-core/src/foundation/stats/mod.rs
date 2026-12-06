mod metrics;
mod rpc;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use atomic_shim::AtomicU64;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio_util::task::AbortOnDropHandle;

use crate::foundation::time::interval;

pub use metrics::{Label, LabelSet, LabelType, MetricName};
pub use rpc::{
    ArcRpcMetrics, RpcMetricLabels, RpcMetricStatus, RpcMetrics, RpcMetricsProvider,
    StatsRpcMetrics,
};

const METRIC_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
const METRIC_RETENTION_EPOCHS: u32 = 3;

#[derive(Debug)]
struct MetricData {
    counter: AtomicU64,
    activity_epoch: Arc<AtomicU32>,
    last_updated_epoch: AtomicU32,
}

impl MetricData {
    fn new(activity_epoch: Arc<AtomicU32>) -> Self {
        let last_updated_epoch = activity_epoch.load(Ordering::Relaxed);
        Self {
            counter: AtomicU64::new(0),
            activity_epoch,
            last_updated_epoch: AtomicU32::new(last_updated_epoch),
        }
    }

    #[inline]
    fn touch(&self) {
        let current_epoch = self.activity_epoch.load(Ordering::Relaxed);
        if self.last_updated_epoch.load(Ordering::Relaxed) != current_epoch {
            self.last_updated_epoch
                .store(current_epoch, Ordering::Relaxed);
        }
    }

    fn last_updated_epoch(&self) -> u32 {
        self.last_updated_epoch.load(Ordering::Relaxed)
    }
}

fn cleanup_metrics(counters: &DashMap<MetricKey, Arc<MetricData>>, current_epoch: u32) {
    counters.retain(|_, metric_data| {
        Arc::strong_count(metric_data) > 1
            || current_epoch.saturating_sub(metric_data.last_updated_epoch())
                <= METRIC_RETENTION_EPOCHS
    });
    counters.shrink_to_fit();
}

/// 用名称和标签唯一标识一条指标序列。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MetricKey {
    name: MetricName,
    labels: LabelSet,
}

impl MetricKey {
    fn new(name: MetricName, labels: LabelSet) -> Self {
        Self { name, labels }
    }
}

impl fmt::Display for MetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label_str = self.labels.to_key();
        if label_str.is_empty() {
            f.write_str(self.name.to_string().as_str())
        } else {
            f.write_str(format!("{}[{}]", self.name, label_str).as_str())
        }
    }
}

/// 共享计数器的句柄，加法溢出时回绕。
#[derive(Clone)]
pub struct CounterHandle {
    metric_data: Arc<MetricData>,
}

impl CounterHandle {
    fn new(metric_data: Arc<MetricData>) -> Self {
        Self { metric_data }
    }

    /// 将指定增量加到计数器上。
    pub fn add(&self, delta: u64) {
        self.metric_data.counter.fetch_add(delta, Ordering::Relaxed);
        self.metric_data.touch();
    }

    /// 将计数器递增一。
    pub fn inc(&self) {
        self.add(1);
    }

    /// 读取当前计数值。
    pub fn get(&self) -> u64 {
        self.metric_data.counter.load(Ordering::Relaxed)
    }

    /// 将计数值清零。
    pub fn reset(&self) {
        self.set(0);
    }

    /// 将计数器设置为给定值。
    pub fn set(&self, value: u64) {
        self.metric_data.counter.store(value, Ordering::Relaxed);
        self.metric_data.touch();
    }
}

/// 某一时刻采样的指标名称、标签和值。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSnapshot {
    /// 采样所属的指标名称。
    pub name: MetricName,
    /// 用于区分指标序列的标签。
    pub labels: LabelSet,
    /// 采集快照时的指标值。
    pub value: u64,
}

impl MetricSnapshot {
    /// 返回可用于导出的指标名称。
    pub fn name_str(&self) -> String {
        self.name.to_string()
    }
}

/// 管理实例的指标及其共享计数器。
pub struct StatsManager {
    counters: Arc<DashMap<MetricKey, Arc<MetricData>>>,
    activity_epoch: Arc<AtomicU32>,
    cleanup_task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl StatsManager {
    /// 创建空的统计管理器。
    pub fn new() -> Self {
        let manager = Self {
            counters: Arc::new(DashMap::new()),
            activity_epoch: Arc::new(AtomicU32::new(0)),
            cleanup_task: Mutex::new(None),
        };
        manager.start_cleanup_task();
        manager
    }

    pub(crate) fn start_cleanup_task(&self) {
        let mut cleanup_task = self.cleanup_task.lock();
        if cleanup_task
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        cleanup_task.take();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let counters = Arc::downgrade(&self.counters);
        let activity_epoch = Arc::clone(&self.activity_epoch);
        *cleanup_task = Some(AbortOnDropHandle::new(runtime.spawn(async move {
            let mut interval = interval(METRIC_CLEANUP_INTERVAL);
            loop {
                interval.tick().await;

                let current_epoch = activity_epoch.fetch_add(1, Ordering::Relaxed) + 1;

                let Some(counters) = counters.upgrade() else {
                    break;
                };

                cleanup_metrics(&counters, current_epoch);
            }
        })));
    }

    pub(crate) async fn stop_cleanup_task(&self) {
        let task = self.cleanup_task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    /// 按名称和标签取得计数器，首次使用时创建。
    pub fn get_counter(&self, name: MetricName, labels: LabelSet) -> CounterHandle {
        let key = MetricKey::new(name, labels);
        if let Some(metric_data) = self.counters.get(&key) {
            return CounterHandle::new(Arc::clone(metric_data.value()));
        }

        let metric_data = self
            .counters
            .entry(key)
            .or_insert_with(|| Arc::new(MetricData::new(Arc::clone(&self.activity_epoch))))
            .clone();

        CounterHandle::new(metric_data)
    }

    /// 采集所有指标的当前值。
    pub fn get_all_metrics(&self) -> Vec<MetricSnapshot> {
        let mut metrics = Vec::with_capacity(self.counters.len());

        for entry in self.counters.iter() {
            let key = entry.key();
            let metric_data = entry.value();

            let value = metric_data.counter.load(Ordering::Relaxed);

            metrics.push(MetricSnapshot {
                name: key.name,
                labels: key.labels.clone(),
                value,
            });
        }

        // 按指标名称和标签切片零分配排序，保证输出稳定。
        metrics.sort_by(|a, b| {
            a.name
                .as_str()
                .cmp(b.name.as_str())
                .then_with(|| a.labels.cmp(&b.labels))
        });

        metrics
    }

    /// 移除所有指标。
    pub fn clear(&self) {
        self.counters.clear();
    }

    /// 按 Prometheus 文本格式导出指标。
    pub fn export_prometheus(&self) -> String {
        use std::fmt::Write as _;

        let metrics = self.get_all_metrics();
        let mut output = String::new();

        let mut current_metric: Option<&'static str> = None;

        for metric in metrics {
            let metric_name_str = metric.name.as_str();
            if current_metric != Some(metric_name_str) {
                if current_metric.is_some() {
                    output.push('\n');
                }
                let _ = writeln!(output, "# TYPE {metric_name_str} counter");
                current_metric = Some(metric_name_str);
            }

            if metric.labels.labels().is_empty() {
                let _ = writeln!(output, "{metric_name_str} {}", metric.value);
            } else {
                output.push_str(metric_name_str);
                output.push('{');
                for (idx, l) in metric.labels.labels().iter().enumerate() {
                    if idx > 0 {
                        output.push(',');
                    }
                    let _ = write!(output, "{}=\"{}\"", l.key, l.value);
                }
                let _ = writeln!(output, "}} {}", metric.value);
            }
        }

        output
    }
}

impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}
