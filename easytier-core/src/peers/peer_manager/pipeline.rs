//! 两个方向的包过滤器共用注册和注销逻辑。读取者持有快照，注销时先停用条目，
//! 再从新快照中移除它，已经取得该条目的读取者可以安全结束。

use arc_swap::ArcSwap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::peers::{NicPacketFilter, PeerPacketFilter, error::Error};

#[derive(Clone)]
pub(super) struct PipelineEntry<T> {
    active: Option<Arc<AtomicBool>>,
    filter: T,
}

impl<T> PipelineEntry<T> {
    pub(super) fn permanent(filter: T) -> Self {
        Self {
            active: None,
            filter,
        }
    }

    pub(super) fn filter_if_active(&self) -> Option<&T> {
        self.active
            .as_ref()
            .is_none_or(|active| active.load(Ordering::Acquire))
            .then_some(&self.filter)
    }
}

type Pipeline<T> = Arc<ArcSwap<Vec<PipelineEntry<T>>>>;
pub(super) type PeerPipelineEntry = PipelineEntry<Arc<dyn PeerPacketFilter + Send + Sync>>;
pub(super) type PeerPacketPipeline = Pipeline<Arc<dyn PeerPacketFilter + Send + Sync>>;
pub(super) type NicPacketPipeline = Pipeline<Arc<dyn NicPacketFilter + Send + Sync>>;

pub(super) fn append<T: Clone>(pipeline: &Pipeline<T>, entry: PipelineEntry<T>) {
    pipeline.rcu(|current| {
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend(
            current
                .iter()
                .filter(|entry| entry.filter_if_active().is_some())
                .cloned(),
        );
        next.push(entry.clone());
        Arc::new(next)
    });
}

pub(super) fn register<T: Clone + Send + Sync + 'static>(
    pipeline: &Pipeline<T>,
    filter: T,
) -> PipelineRegistrationGuard {
    let active = Arc::new(AtomicBool::new(true));
    append(
        pipeline,
        PipelineEntry {
            active: Some(active.clone()),
            filter,
        },
    );
    let weak_pipeline = Arc::downgrade(pipeline);
    let registration = active.clone();
    PipelineRegistrationGuard {
        active,
        unregister: Arc::new(move || {
            if let Some(pipeline) = weak_pipeline.upgrade() {
                pipeline.rcu(|current| {
                    Arc::new(
                        current
                            .iter()
                            .filter(|entry| {
                                entry
                                    .active
                                    .as_ref()
                                    .is_none_or(|active| !Arc::ptr_eq(active, &registration))
                            })
                            .cloned()
                            .collect(),
                    )
                });
            }
        }),
    }
}

pub(super) fn remove_nic_filter(pipeline: &NicPacketPipeline, id: &str) -> Result<(), Error> {
    let snapshot = pipeline.load_full();
    let target = snapshot
        .iter()
        .filter_map(PipelineEntry::filter_if_active)
        .find(|filter| filter.id() == id)
        .ok_or(Error::NotFound)?;
    pipeline.rcu(|current| {
        Arc::new(
            current
                .iter()
                .filter(|entry| !Arc::ptr_eq(&entry.filter, target))
                .cloned()
                .collect(),
        )
    });
    Ok(())
}

#[derive(Clone)]
pub(crate) struct PipelineRegistrationGuard {
    active: Arc<AtomicBool>,
    unregister: Arc<dyn Fn() + Send + Sync>,
}

impl PipelineRegistrationGuard {
    pub fn close(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            (self.unregister)();
        }
    }
}

impl Drop for PipelineRegistrationGuard {
    fn drop(&mut self) {
        self.close();
    }
}
