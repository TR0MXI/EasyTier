use std::{
    hash::{BuildHasher, Hash},
    sync::atomic::{AtomicBool, Ordering},
};

use dashmap::DashMap;

/// Samples one proxy index once per cleanup tick. Retain spare capacity across short bursts.
#[derive(Debug, Default)]
pub(super) struct MapCapacity {
    previously_sparse: AtomicBool,
}

impl MapCapacity {
    const MIN_CAPACITY: usize = 1024;

    pub(super) fn shrink_if_sparse<K: Eq + Hash, V, S: BuildHasher + Clone>(
        &self,
        map: &DashMap<K, V, S>,
    ) {
        let capacity = map.capacity();
        let sparse = capacity >= Self::MIN_CAPACITY && map.len() <= capacity / 4;
        if self.previously_sparse.swap(sparse, Ordering::Relaxed) && sparse {
            map.shrink_to_fit();
            self.previously_sparse.store(false, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_tick_resets_the_two_tick_wait() {
        let map = DashMap::with_capacity_and_shard_amount(4096, 4);
        let maintenance = MapCapacity::default();
        let capacity = map.capacity();
        maintenance.shrink_if_sparse(&map);
        assert_eq!(map.capacity(), capacity);

        for key in 0..capacity / 2 {
            map.insert(key, key);
        }
        maintenance.shrink_if_sparse(&map);
        map.retain(|key, _| *key < 16);
        let sparse_capacity = map.capacity();
        assert!(sparse_capacity >= MapCapacity::MIN_CAPACITY);
        maintenance.shrink_if_sparse(&map);
        assert_eq!(map.capacity(), sparse_capacity);
        maintenance.shrink_if_sparse(&map);
        assert!(map.capacity() < sparse_capacity);
        for key in 0..16 {
            assert_eq!(*map.get(&key).unwrap(), key);
        }
    }

    #[test]
    fn small_idle_maps_keep_their_capacity() {
        let map = DashMap::<u32, u32>::with_capacity_and_shard_amount(32, 2);
        let capacity = map.capacity();
        let maintenance = MapCapacity::default();
        for _ in 0..3 {
            maintenance.shrink_if_sparse(&map);
        }
        assert_eq!(map.capacity(), capacity);
    }
}
