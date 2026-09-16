//! A TTL cache of POSIX names, shared by the proxy's NSS listener and the
//! gateway's NSS client.
//!
//! Both sides cache the same thing — `(kind, id) -> Option<name>` — for the
//! same reason: a listing of a thousand files asks about a handful of distinct
//! ids, and an id with no entry at all must not cost one lookup per entry. So
//! **misses are cached too**, positively: `Some(None)` means "asked, nothing
//! there", and only an absent key means "not asked yet".
//!
//! The two callers differ in what a miss costs them. In the gateway it is a
//! socket round trip to the proxy, and a failed one is cached on a shorter TTL
//! so a sick proxy is retried soon. In the proxy it is a real `getpwuid_r`,
//! which is why the cache is there at all: workers are per uid and start with
//! nothing cached, so without it every browse session pays for every id again.
//!
//! [`NameCache::insert`] is a suggestion, not a promise: at `capacity` the
//! entry is dropped rather than evicting someone else's. The caller has its
//! answer either way — the only cost is looking it up again.

use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::nss_proto::NameKind;

/// What one [`NameCache::sweep`] pass did.
#[derive(Debug, Clone, Copy)]
pub struct SweepStats {
    pub before:  usize,
    pub after:   usize,
    pub removed: usize,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
struct Entry {
    value:      Option<String>,
    expires_at: Instant,
}

pub struct NameCache {
    entries:  DashMap<(NameKind, u32), Entry>,
    capacity: usize,
}

impl NameCache {
    /// At most `capacity` entries, expired ones included until a sweep drops
    /// them.
    pub fn new(capacity: usize) -> Self {
        Self { entries: DashMap::new(), capacity }
    }

    /// `None` when nothing valid is cached; `Some(None)` when the id is cached
    /// as having no name.
    pub fn get(&self, kind: NameKind, id: u32) -> Option<Option<String>> {
        let now = Instant::now();
        let entry = self.entries.get(&(kind, id))?;
        if entry.expires_at > now { Some(entry.value.clone()) } else { None }
    }

    /// Cache `value` for `ttl`. A full cache keeps what it has.
    pub fn insert(&self, kind: NameKind, id: u32, value: Option<String>, ttl: Duration) {
        let key = (kind, id);
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            return;
        }
        self.entries.insert(key, Entry { value, expires_at: Instant::now() + ttl });
    }

    /// Entries held, expired but unswept ones included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop expired entries; called from a background sweeper on both sides.
    pub fn sweep(&self) -> SweepStats {
        let start = Instant::now();
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at > start);
        let after = self.entries.len();
        SweepStats {
            before,
            after,
            removed: before.saturating_sub(after),
            elapsed: start.elapsed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn a_name_and_a_miss_are_both_cached_and_kept_apart_by_kind() {
        let cache = NameCache::new(10);
        assert_eq!(cache.get(NameKind::User, 1000), None);

        cache.insert(NameKind::User, 1000, Some("alice".into()), TTL);
        cache.insert(NameKind::User, 1001, None, TTL);

        assert_eq!(cache.get(NameKind::User, 1000), Some(Some("alice".into())));
        // Asked, nothing there — not the same as never asked.
        assert_eq!(cache.get(NameKind::User, 1001), Some(None));
        // The same number in the other table is a different question.
        assert_eq!(cache.get(NameKind::Group, 1000), None);
    }

    #[test]
    fn an_expired_entry_is_a_miss_before_it_is_swept() {
        let cache = NameCache::new(10);
        cache.insert(NameKind::Group, 42, Some("staff".into()), Duration::from_millis(0));
        assert_eq!(cache.get(NameKind::Group, 42), None);
        assert_eq!(cache.len(), 1, "still held; the sweeper is what removes it");

        let stats = cache.sweep();
        assert_eq!((stats.before, stats.after, stats.removed), (1, 0, 1));
        assert!(cache.is_empty());
    }

    #[test]
    fn a_full_cache_keeps_what_it_has_and_still_refreshes_it() {
        let cache = NameCache::new(2);
        cache.insert(NameKind::User, 1, Some("one".into()), TTL);
        cache.insert(NameKind::User, 2, Some("two".into()), TTL);
        cache.insert(NameKind::User, 3, Some("three".into()), TTL);

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(NameKind::User, 3), None, "the answer was not cached");
        assert_eq!(cache.get(NameKind::User, 1), Some(Some("one".into())));

        // A key already held is updated even at capacity.
        cache.insert(NameKind::User, 1, Some("renamed".into()), TTL);
        assert_eq!(cache.get(NameKind::User, 1), Some(Some("renamed".into())));
        assert_eq!(cache.len(), 2);
    }
}
