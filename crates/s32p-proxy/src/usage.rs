//! What the proxy counts for `admind`'s `last_used_at`.
//!
//! A directory write per request is untenable, and the proxy holds a read-only
//! directory role by design, so it counts in memory and `admind` polls the
//! counts over the channel ([`s32p_support::channel::CHANNEL_USAGE_PATH`]) and
//! writes them, throttled to at most one write per key per hour.
//!
//! A poll **drains** what it reports, so a restart or a missed poll costs
//! freshness and nothing else. This is usage, not accounting: a key's count is
//! there to answer "is anything still using this key?" before a deletion.

use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use s32p_directory::now_unix;
use s32p_support::channel::{KeyUsage, UsageReport};

/// Keys counted at once. Far above the number of credentials a host serves;
/// past it a request is counted as `dropped` rather than growing the table.
const MAX_KEYS: usize = 50_000;

pub struct UsageCounts {
    keys:    DashMap<String, Count>,
    dropped: AtomicU64,
}

struct Count {
    requests:     u64,
    last_used_at: i64,
}

impl UsageCounts {
    pub fn new() -> Self {
        Self { keys: DashMap::new(), dropped: AtomicU64::new(0) }
    }

    /// One request served for `access_key`.
    pub fn record(&self, access_key: &str) {
        if let Some(mut count) = self.keys.get_mut(access_key) {
            count.requests += 1;
            count.last_used_at = now_unix();
            return;
        }
        if self.keys.len() >= MAX_KEYS {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.keys
            .entry(access_key.to_string())
            .and_modify(|count| {
                count.requests += 1;
                count.last_used_at = now_unix();
            })
            .or_insert(Count { requests: 1, last_used_at: now_unix() });
    }

    /// What was counted since the last call, which this one forgets.
    pub fn drain(&self) -> UsageReport {
        let mut keys = Vec::with_capacity(self.keys.len());
        self.keys.retain(|access_key, count| {
            keys.push(KeyUsage {
                access_key:   access_key.clone(),
                requests:     count.requests,
                last_used_at: count.last_used_at,
            });
            false
        });
        UsageReport { keys, dropped: self.dropped.swap(0, Ordering::Relaxed) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(report: &UsageReport, access_key: &str) -> Option<u64> {
        report.keys.iter().find(|k| k.access_key == access_key).map(|k| k.requests)
    }

    #[test]
    fn requests_are_counted_per_key_and_a_poll_forgets_them() {
        let counts = UsageCounts::new();
        for _ in 0..3 {
            counts.record("AKIA1");
        }
        counts.record("AKIA2");

        let report = counts.drain();
        assert_eq!((usage(&report, "AKIA1"), usage(&report, "AKIA2")), (Some(3), Some(1)));
        assert!(report.keys.iter().all(|k| k.last_used_at >= now_unix() - 5));
        assert_eq!(report.dropped, 0);

        let second = counts.drain();
        assert!(second.keys.is_empty(), "a poll reports what the last one left: {second:?}");

        counts.record("AKIA1");
        assert_eq!(usage(&counts.drain(), "AKIA1"), Some(1));
    }

    #[test]
    fn a_full_table_counts_what_it_cannot_attribute() {
        let counts = UsageCounts::new();
        for i in 0..MAX_KEYS {
            counts.record(&format!("AKIA{i}"));
        }
        counts.record("one-too-many");
        // A key already counted is still counted at the cap.
        counts.record("AKIA0");

        let report = counts.drain();
        assert_eq!((report.keys.len(), report.dropped), (MAX_KEYS, 1));
        assert_eq!(usage(&report, "AKIA0"), Some(2));
        assert_eq!(usage(&report, "one-too-many"), None);
        assert_eq!(counts.drain().dropped, 0, "the dropped count is drained too");
    }
}
