use std::{
    fmt,
    hash::{BuildHasher, Hash, RandomState},
    sync::{Arc, LazyLock, Weak},
};

use crossbeam_utils::atomic::AtomicCell;
use papaya::{HashMap, HashMapRef, LocalGuard};
use seize::Collector;

static COLLECTOR: LazyLock<Arc<Collector>> = LazyLock::new(Arc::default);

/// 并发映射，各实例共用同一个内存回收器，键值类型和哈希算法可以不同。
///
/// 使用 [`with_value`](Self::with_value) 短暂借用值。移除或替换旧值后，
/// 回收器会等到读者退出再回收条目。需要立即交还表持有的强引用时可用 [`SharedArcMap`]。
///
/// # 示例
///
/// ```
/// use easytier_utils::collections::SharedMap;
///
/// let map = SharedMap::<u32, String>::default();
/// map.insert(1, String::from("在线"));
/// assert_eq!(map.with_value(&1, |value| value.chars().count()), Some(2));
/// assert!(map.remove(&1));
/// assert!(map.is_empty());
/// ```
pub struct SharedMap<K, V, S = RandomState>(HashMap<K, V, S>);

impl<K: Send + 'static, V: Send + 'static, S: Default> Default for SharedMap<K, V, S> {
    fn default() -> Self {
        Self(
            HashMap::builder()
                .hasher(S::default())
                .shared_collector(Arc::clone(&COLLECTOR))
                .build(),
        )
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> SharedMap<K, V, S> {
    fn pin(&self) -> HashMapRef<'_, K, V, S, LocalGuard<'_>> {
        self.0.pin()
    }

    /// 返回当前条目数。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 判断映射是否为空。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// 键存在时同步调用闭包并返回其结果。闭包执行期间回收器会保留读到的条目。
    pub fn with_value<R>(&self, key: &K, read: impl FnOnce(&V) -> R) -> Option<R> {
        self.pin().get(key).map(read)
    }

    /// 插入键值对，替换同名键已有的值。
    pub fn insert(&self, key: K, value: V) {
        self.pin().insert(key, value);
    }

    /// 移除指定键，返回是否移除了条目。
    pub fn remove(&self, key: &K) -> bool {
        self.pin().remove(key).is_some()
    }
}

// 读者通过弱引用取得自己的 Arc。移除条目的写者可立即取走映射持有的强引用，
// 因此值的析构不依赖共享回收器何时释放条目内存。
struct ArcEntry<V> {
    weak: Weak<V>,
    owner: AtomicCell<Option<Arc<V>>>,
}

/// 共享回收器的并发注册表。替换、移除或销毁注册表时立即释放表持有的强引用。
pub struct SharedArcMap<K: Eq + Hash, V> {
    entries: SharedMap<K, ArcEntry<V>>,
}

impl<K: Eq + Hash + Send + 'static, V: Send + Sync + 'static> Default for SharedArcMap<K, V> {
    fn default() -> Self {
        Self {
            entries: SharedMap::default(),
        }
    }
}

impl<K: Eq + Hash, V> SharedArcMap<K, V> {
    /// 查找当前注册的值，返回的引用可以跨异步等待点持有。
    pub fn get(&self, key: &K) -> Option<Arc<V>> {
        let map = self.entries.pin();
        loop {
            let entry = map.get(key)?;
            if let Some(value) = entry.weak.upgrade() {
                return Some(value);
            }
            // 条目在查表后被移除或替换。重新读取以区分这两种情况。
        }
    }

    /// 注册值并交还被替换的值。
    pub fn insert(&self, key: K, value: Arc<V>) -> Option<Arc<V>> {
        self.entries
            .pin()
            .insert(
                key,
                ArcEntry {
                    weak: Arc::downgrade(&value),
                    owner: AtomicCell::new(Some(value)),
                },
            )
            .and_then(|old| old.owner.take())
    }

    /// 移除键并交还原先注册的值。
    pub fn remove(&self, key: &K) -> Option<Arc<V>> {
        self.entries.pin().remove(key)?.owner.take()
    }

    /// 仅在键仍指向指定对象时移除它。
    pub fn remove_if_same(&self, key: &K, expected: &Arc<V>) {
        if let Ok(Some((_, old))) = self.entries.pin().remove_if(key, |_, current| {
            std::ptr::eq(current.weak.as_ptr(), Arc::as_ptr(expected))
        }) {
            old.owner.take();
        }
    }

    /// 收集键和值以供后续遍历。并发写入时各条目的读取时刻可能不同。
    pub fn snapshot(&self) -> Vec<(K, Arc<V>)>
    where
        K: Clone,
    {
        self.entries
            .pin()
            .iter()
            .filter_map(|(key, entry)| Some((key.clone(), entry.weak.upgrade()?)))
            .collect()
    }

    /// 返回当前注册条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断注册表是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 移除键符合条件的条目。若条目在检查后已被替换，则保留新条目。
    pub fn remove_keys(&self, matches: impl Fn(&K) -> bool) {
        let map = self.entries.pin();
        for (key, entry) in map.iter() {
            if matches(key)
                && let Ok(Some((_, old))) =
                    map.remove_if(key, |_, current| std::ptr::eq(current, entry))
            {
                old.owner.take();
            }
        }
    }

    /// 逐项同步调用闭包，返回首个 `Some` 结果。遍历顺序未指定。
    pub fn find_map<T>(&self, mut f: impl FnMut(&K, &V) -> Option<T>) -> Option<T> {
        self.entries
            .pin()
            .iter()
            .find_map(|(key, entry)| f(key, &*entry.weak.upgrade()?))
    }
}

impl<K: Eq + Hash + Clone + fmt::Debug, V: fmt::Debug> fmt::Debug for SharedArcMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.snapshot()).finish()
    }
}

impl<K: Eq + Hash, V> Drop for SharedArcMap<K, V> {
    fn drop(&mut self) {
        for (_, entry) in self.entries.pin().iter() {
            entry.owner.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papaya::Guard;
    use std::hash::{BuildHasherDefault, DefaultHasher};

    #[test]
    fn different_map_types_share_one_collector() {
        let numbers = SharedMap::<u32, u64>::default();
        let words = SharedMap::<String, bool, BuildHasherDefault<DefaultHasher>>::default();
        assert!(std::ptr::eq(
            numbers.0.guard().collector(),
            words.0.guard().collector(),
        ));

        let pinned = numbers.pin();
        pinned.insert(1, 42);
        words.pin().insert(String::from("hello"), true);
        drop(words);
        assert_eq!(pinned.get(&1), Some(&42));
    }

    #[test]
    fn registry_releases_owners_while_another_map_is_pinned() {
        let other = SharedMap::<u32, ()>::default();
        let _guard = other.pin();
        let registry = SharedArcMap::default();
        let value = Arc::new(1);
        let old = Arc::downgrade(&value);
        registry.insert(1, value);
        let current = Arc::new(2);
        let removed = registry.insert(1, current.clone()).unwrap();
        registry.remove_if_same(&1, &removed);
        assert!(Arc::ptr_eq(&registry.get(&1).unwrap(), &current));
        drop(removed);
        assert!(old.upgrade().is_none());

        registry.remove_if_same(&1, &current);
        assert_eq!(Arc::strong_count(&current), 1);
        registry.insert(1, current.clone());
        drop(registry.remove(&1));
        assert_eq!(Arc::strong_count(&current), 1);
        registry.insert(1, current.clone());
        registry.remove_keys(|_| true);
        assert_eq!(Arc::strong_count(&current), 1);
        registry.insert(1, current.clone());
        drop(registry);
        assert_eq!(Arc::strong_count(&current), 1);
    }
}
