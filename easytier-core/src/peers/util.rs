use std::hash::{BuildHasher, Hash};

use dashmap::DashMap;

pub(crate) fn shrink_dashmap<K: Eq + Hash, V, S: BuildHasher + Clone>(
    map: &DashMap<K, V, S>,
    threshold: Option<usize>,
) {
    let threshold = threshold.unwrap_or(16);
    // Concurrent inserts can grow the map between these two observations.
    if map.capacity().saturating_sub(map.len()) > threshold {
        map.shrink_to_fit();
    }
}
