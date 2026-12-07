use std::{hash::Hash, time::Duration, time::Instant};

use dashmap::DashMap;

/// 线程安全的集合，条目的生存时间由每次插入指定。`contains` 在读取时删除过期条目，定期调用 `cleanup` 可回收不再访问的键。
#[derive(Debug, Clone)]
pub struct ExpiringSet<K>
where
    K: Eq + Hash,
{
    entries: DashMap<K, Instant>,
}

impl<K> Default for ExpiringSet<K>
where
    K: Eq + Hash,
{
    fn default() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }
}

impl<K> ExpiringSet<K>
where
    K: Eq + Hash + Clone,
{
    /// 插入元素并记录过期时间。
    pub fn insert(&self, key: K, ttl: Duration) {
        self.entries.insert(key, Instant::now() + ttl);
    }

    /// 判断元素是否仍在有效期内。
    pub fn contains(&self, key: &K) -> bool {
        match self
            .entries
            .remove_if(key, |_, expires_at| *expires_at <= Instant::now())
        {
            // 在分片锁内删除过期记录，避免误删并发写入的同名新记录。
            Some(_) => false,
            // 记录不存在或仍然有效。
            None => self.entries.contains_key(key),
        }
    }

    /// 清除已过期的元素。
    pub fn cleanup(&self) {
        let now = Instant::now();
        self.entries.retain(|_, expires_at| *expires_at > now);
    }

    /// 立即清空所有条目。
    pub fn clear(&self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn expired_entries_are_reported_absent() {
        let set: ExpiringSet<u32> = ExpiringSet::default();
        set.insert(1, Duration::ZERO);
        set.insert(2, Duration::from_secs(3600));
        assert!(!set.contains(&1));
        assert!(set.contains(&2));
        set.cleanup();
        assert!(!set.entries.contains_key(&1));
    }
}
