//! 数据面共享的流注册表及所有权管理。

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use atomic_shim::AtomicU64;
use dashmap::{DashMap, mapref::entry::Entry};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub(crate) enum FlowKind {
    Udp = 1,
    Tcp = 2,
    TcpListen = 3,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FlowKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub kind: FlowKind,
}

impl FlowKey {
    pub(super) fn udp_bind(local_addr: SocketAddr) -> Self {
        Self {
            src: local_addr,
            dst: SocketAddr::from(([0, 0, 0, 0], 0)),
            kind: FlowKind::Udp,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FlowRetain {
    pub removed: usize,
    pub current: usize,
}

pub(crate) struct FlowTable<V> {
    entries: DashMap<FlowKey, RegisteredFlow<V>>,
    count: AtomicUsize,
    next_registration: AtomicU64,
}

struct RegisteredFlow<V> {
    registration: u64,
    value: V,
}

pub(crate) struct FlowLease<V> {
    table: Arc<FlowTable<V>>,
    entry: FlowKey,
    registration: u64,
}

impl<V> FlowLease<V> {
    pub fn register(table: Arc<FlowTable<V>>, entry: FlowKey, value: V) -> Self {
        let (registration, _) = table.insert_registered(entry.clone(), value);
        Self {
            table,
            entry,
            registration,
        }
    }

    pub fn try_register(table: Arc<FlowTable<V>>, entry: FlowKey, value: V) -> Option<Self> {
        let registration = table.try_insert_registered(entry.clone(), value)?;
        Some(Self {
            table,
            entry,
            registration,
        })
    }
}

impl<V> Drop for FlowLease<V> {
    fn drop(&mut self) {
        self.table
            .remove_registration(&self.entry, self.registration);
    }
}

impl<V> Default for FlowTable<V> {
    fn default() -> Self {
        Self {
            entries: DashMap::new(),
            count: AtomicUsize::new(0),
            next_registration: AtomicU64::new(1),
        }
    }
}

impl<V> FlowTable<V> {
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// 判断是否既无可见条目也无正在发布的流。插入在发布前增加计数，移除在条目不可见后减少计数，因此读到零即可跳过所有分片的查找。
    pub fn is_idle(&self) -> bool {
        self.count.load(Ordering::Acquire) == 0
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn registration(&self, entry: &FlowKey) -> Option<u64> {
        self.entries.get(entry).map(|flow| flow.registration)
    }

    pub fn contains_key(&self, entry: &FlowKey) -> bool {
        self.entries.contains_key(entry)
    }

    #[cfg(test)]
    pub fn with_entry<R>(&self, entry: &FlowKey, f: impl FnOnce(&V) -> R) -> Option<R> {
        self.entries.get(entry).map(|value| f(&value.value().value))
    }

    #[cfg(test)]
    pub fn insert(&self, entry: FlowKey, value: V) -> bool {
        self.insert_registered(entry, value).1
    }

    fn insert_registered(&self, entry: FlowKey, value: V) -> (u64, bool) {
        let registration = self.next_registration();
        match self.entries.entry(entry) {
            Entry::Occupied(mut occupied) => {
                occupied.insert(RegisteredFlow {
                    registration,
                    value,
                });
                (registration, true)
            }
            Entry::Vacant(vacant) => {
                // 持有分片锁时先更新计数，避免清理程序观察到尚未计入总数的条目。
                self.count.fetch_add(1, Ordering::AcqRel);
                vacant.insert(RegisteredFlow {
                    registration,
                    value,
                });
                (registration, false)
            }
        }
    }

    #[cfg(test)]
    pub fn try_insert(&self, entry: FlowKey, value: V) -> bool {
        self.try_insert_registered(entry, value).is_some()
    }

    fn try_insert_registered(&self, entry: FlowKey, value: V) -> Option<u64> {
        match self.entries.entry(entry) {
            Entry::Occupied(_) => None,
            Entry::Vacant(vacant) => {
                let registration = self.next_registration();
                self.count.fetch_add(1, Ordering::AcqRel);
                vacant.insert(RegisteredFlow {
                    registration,
                    value,
                });
                Some(registration)
            }
        }
    }

    #[cfg(test)]
    pub fn remove(&self, entry: &FlowKey) -> bool {
        let removed = self.entries.remove(entry).is_some();
        if removed {
            self.decrement_count_by(1);
        }
        removed
    }

    pub fn retain(&self, mut f: impl FnMut(&FlowKey, &mut V) -> bool) -> FlowRetain {
        let mut removed = 0;
        self.entries.retain(|entry, value| {
            let keep = f(entry, &mut value.value);
            if !keep {
                removed += 1;
            }
            keep
        });
        FlowRetain {
            removed,
            current: self.decrement_count_by(removed),
        }
    }

    pub fn clear(&self) -> FlowRetain {
        self.retain(|_, _| false)
    }

    fn next_registration(&self) -> u64 {
        self.next_registration.fetch_add(1, Ordering::Relaxed)
    }

    fn remove_registration(&self, entry: &FlowKey, registration: u64) {
        if self
            .entries
            .remove_if(entry, |_, flow| flow.registration == registration)
            .is_some()
        {
            self.decrement_count_by(1);
        }
    }

    fn decrement_count_by(&self, delta: usize) -> usize {
        if delta == 0 {
            return self.count();
        }
        let previous = self
            .count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(delta)
            })
            .expect("flow count underflow");
        previous - delta
    }
}

#[cfg(test)]
mod tests {
    use super::{FlowKey, FlowKind, FlowLease, FlowTable};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    #[test]
    fn entry_kind_values_preserve_native_table_identity() {
        assert_eq!(FlowKind::Udp as u8, 1);
        assert_eq!(FlowKind::Tcp as u8, 2);
        assert_eq!(FlowKind::TcpListen as u8, 3);
    }

    fn table_entry(port: u16) -> FlowKey {
        FlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2)), port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 22),
            kind: FlowKind::Tcp,
        }
    }

    #[test]
    fn flow_table_tracks_insert_replace_and_remove() {
        let table = FlowTable::default();
        let entry = table_entry(40000);

        assert!(!table.insert(entry.clone(), "first"));
        assert_eq!(table.count(), 1);
        assert!(!table.is_idle());
        assert_eq!(table.with_entry(&entry, |value| *value), Some("first"));

        assert!(table.insert(entry.clone(), "second"));
        assert_eq!(table.count(), 1);
        assert_eq!(table.with_entry(&entry, |value| *value), Some("second"));

        assert!(table.remove(&entry));
        assert_eq!(table.count(), 0);
        assert!(table.is_idle());
        assert!(!table.remove(&entry));
        assert_eq!(table.count(), 0);
    }

    #[test]
    fn flow_table_try_insert_and_retain_keep_count_consistent() {
        let table = FlowTable::default();
        let first = table_entry(40000);
        let second = table_entry(40001);

        assert!(table.try_insert(first.clone(), 1));
        assert!(!table.try_insert(first.clone(), 2));
        assert!(table.try_insert(second.clone(), 3));
        assert_eq!(table.count(), 2);

        let retained = table.retain(|entry, _| entry == &second);
        assert_eq!(retained.removed, 1);
        assert_eq!(retained.current, 1);
        assert!(!table.contains_key(&first));
        assert!(table.contains_key(&second));

        let cleared = table.clear();
        assert_eq!(cleared.removed, 1);
        assert_eq!(cleared.current, 0);
        assert!(table.is_empty());
    }

    #[test]
    fn entry_guard_owns_registration_lifetime() {
        let table = Arc::new(FlowTable::default());
        let entry = table_entry(40000);

        let guard = FlowLease::register(table.clone(), entry.clone(), "first");
        assert!(table.contains_key(&entry));
        assert!(FlowLease::try_register(table.clone(), entry.clone(), "second").is_none());
        assert_eq!(table.with_entry(&entry, |value| *value), Some("first"));

        drop(guard);
        assert!(!table.contains_key(&entry));

        let guard = FlowLease::try_register(table.clone(), entry.clone(), "third").unwrap();
        assert_eq!(table.count(), 1);
        drop(guard);
        assert_eq!(table.count(), 0);
    }

    #[test]
    fn replaced_lease_cannot_remove_new_registration() {
        let table = Arc::new(FlowTable::default());
        let entry = table_entry(40000);
        let old = FlowLease::register(table.clone(), entry.clone(), "old");
        let new = FlowLease::register(table.clone(), entry.clone(), "new");

        drop(old);
        assert_eq!(table.with_entry(&entry, |value| *value), Some("new"));

        drop(new);
        assert!(!table.contains_key(&entry));
    }
}
