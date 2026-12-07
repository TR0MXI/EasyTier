use std::hash::{BuildHasher, Hash};

use dashmap::DashMap;

pub(crate) fn shrink_dashmap<K: Eq + Hash, V, S: BuildHasher + Clone>(
    map: &DashMap<K, V, S>,
    threshold: Option<usize>,
) {
    let threshold = threshold.unwrap_or(16);
    // 两次读取之间可能有并发插入，使映射增大。
    if map.capacity().saturating_sub(map.len()) > threshold {
        map.shrink_to_fit();
    }
}
