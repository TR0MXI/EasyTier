use std::sync::{Arc, LazyLock};

use papaya::{HashMap, HashMapRef, LocalGuard};
use rapidhash::fast::RandomState;
use seize::Collector;

static COLLECTOR: LazyLock<Arc<Collector>> = LazyLock::new(Arc::default);

/// A papaya map sharing one process-wide collector across key and value types.
pub(crate) struct SharedCollectorMap<K, V, S = RandomState>(HashMap<K, V, S>);

impl<K: Send + 'static, V: Send + 'static, S: Default> Default for SharedCollectorMap<K, V, S> {
    fn default() -> Self {
        Self(
            HashMap::builder()
                .hasher(S::default())
                .shared_collector(Arc::clone(&COLLECTOR))
                .build(),
        )
    }
}

impl<K, V, S> SharedCollectorMap<K, V, S> {
    pub(crate) fn pin(&self) -> HashMapRef<'_, K, V, S, LocalGuard<'_>> {
        self.0.pin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papaya::Guard;

    #[test]
    fn different_map_types_share_one_collector() {
        let numbers = SharedCollectorMap::<u32, u64>::default();
        let words = SharedCollectorMap::<String, bool, std::hash::RandomState>::default();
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
}
