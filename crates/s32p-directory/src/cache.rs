//! TTL cache decorator over the [`Directory`] trait.
//!
//! Wraps any `Arc<dyn Directory>` (or any concrete `Directory` impl)
//! and short-circuits repeated lookups within `cfg.user_ttl` /
//! `cfg.buckets_ttl`. Negative results (`Ok(None)` from
//! [`Directory::user_by_access_key`]) are cached for the shorter
//! `cfg.negative_ttl` so an invalid-access-key flood can't hammer the
//! backend (relevant for the OpenBao backend; YAML lookups are free).
//! Backend errors are never cached — transient failures must propagate
//! so callers see the next attempt's outcome.
//!
//! The cached bucket value is the whole [`Resolved`] — views *and* the
//! entries a name collision shadowed — so a consumer that needs the
//! conflicts (the admin API reporting them to a user) is served by the
//! same fill as the data path, not by a second resolution. Splitting
//! them into two cache maps would reintroduce a backend round trip on a
//! path that currently has none.
//!
//! ACL state is also snapshotted into spawned workers via
//! `S32P_BUCKET_ACL` (see `s32p-proxy::worker_manager::format_bucket_acl`).
//! That snapshot is independent of this cache and stays frozen for a
//! worker's lifetime; this cache only controls how fresh the *next*
//! spawn's snapshot is. ACL changes therefore propagate at
//! `max(buckets_ttl, idle_timeout_secs)` worst-case.
//!
//! Browse roots by uid are cached the same way, when the backend has them:
//! `buckets_ttl` for a person, `negative_ttl` for a uid without a passwd
//! entry. The proxy asks on every browse call, so a withdrawn grant is
//! still honoured for up to `buckets_ttl`, as a withdrawn bucket grant is.
//!
//! # Concurrency notes
//!
//! Cold-cache fan-out is deduplicated by per-key single-flight: when N
//! concurrent callers all miss, the first one acquires the per-key
//! flight lock and goes to the backend; the rest serialize on the same
//! lock and re-check the cache after acquiring it, so only one backend
//! call happens per (key, fetch-cycle).
//!
//! On a backend error, the slot is not poisoned — the next waiter
//! retries its own fetch (serialized via the same flight lock). This
//! keeps the cache-error path from amplifying load on a struggling
//! backend.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::{Mutex, RwLock};

use crate::{BrowseRootDirectory, BrowseRootView, Directory, PublicBucketView, Resolved, UserDoc};

/// Cache parameters. Positive entries (user found, buckets list ready)
/// live for `user_ttl` / `buckets_ttl`; negative `user_by_access_key`
/// results live for the shorter `negative_ttl`. `max_entries` is a
/// soft cap per map — at the cap we prune expired entries on the next
/// insert, and if everything is fresh, evict the entry with the
/// soonest expiry.
#[derive(Clone, Debug)]
pub struct CacheConfig {
    pub user_ttl:     Duration,
    pub buckets_ttl:  Duration,
    pub negative_ttl: Duration,
    pub max_entries:  usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            user_ttl:     Duration::from_secs(30),
            buckets_ttl:  Duration::from_secs(30),
            negative_ttl: Duration::from_secs(5),
            max_entries:  4096,
        }
    }
}

struct Entry<V> {
    value:      V,
    expires_at: Instant,
}

/// Per-key flight lock: tasks racing on the same cold key all hold
/// their own clone of the same `Arc<Mutex<()>>` and serialize through
/// it. Empty unit value is sufficient — the lock itself is the signal.
type FlightSlots = Mutex<HashMap<String, Arc<Mutex<()>>>>;

pub struct CachingDirectory<D: ?Sized> {
    inner:                 Arc<D>,
    /// Bumped by every invalidation. A fill that started before one does not
    /// insert what it fetched: it read the backend before the change that the
    /// invalidation is about, and inserting it would hold the old answer for a
    /// whole TTL — with `admind` having already told the caller their change is
    /// in effect (`visible_within_secs: 0`).
    generation:            AtomicU64,
    cfg:                   CacheConfig,
    users:                 RwLock<HashMap<String, Entry<Option<UserDoc>>>>,
    buckets:               RwLock<HashMap<String, Entry<Resolved>>>,
    users_inflight:        FlightSlots,
    buckets_inflight:      FlightSlots,
    /// Keyed by the uid in decimal.
    browse_roots:          RwLock<HashMap<String, Entry<Option<Vec<BrowseRootView>>>>>,
    browse_roots_inflight: FlightSlots,
    /// Public names (companion §17.4), keyed by the name. Negative results are
    /// cached for `negative_ttl` so anonymous probing of unknown names cannot
    /// hammer the backend.
    public:                RwLock<HashMap<String, Entry<Option<PublicBucketView>>>>,
    public_inflight:       FlightSlots,
}

impl<D: ?Sized> CachingDirectory<D> {
    /// Whether a fill that started at `started_at` may still be inserted: it
    /// may not once an invalidation has happened while it was in flight, since
    /// what it fetched predates the change that invalidation was about.
    fn still_current(&self, started_at: u64, key: &str, map: &'static str) -> bool {
        let current = self.generation.load(Ordering::SeqCst);
        if current == started_at {
            return true;
        }
        tracing::debug!(
            target: "s32p_directory::cache",
            key,
            map,
            "a fill that started before an invalidation is not cached",
        );
        false
    }
}

impl<D: Directory + ?Sized> CachingDirectory<D> {
    pub fn new(inner: Arc<D>, cfg: CacheConfig) -> Self {
        Self {
            inner,
            generation: AtomicU64::new(0),
            cfg,
            users: RwLock::new(HashMap::new()),
            buckets: RwLock::new(HashMap::new()),
            users_inflight: Mutex::new(HashMap::new()),
            buckets_inflight: Mutex::new(HashMap::new()),
            browse_roots: RwLock::new(HashMap::new()),
            browse_roots_inflight: Mutex::new(HashMap::new()),
            public: RwLock::new(HashMap::new()),
            public_inflight: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl<D: Directory + ?Sized> Directory for CachingDirectory<D> {
    async fn user_by_access_key(&self, access_key: &str) -> Result<Option<UserDoc>> {
        if let Some(hit) = read_fresh(&self.users, access_key).await {
            // Hits are the hot path — keep them at trace level so a
            // typical `RUST_LOG=info` deployment doesn't pay for them.
            tracing::trace!(
                target: "s32p_directory::cache",
                access_key,
                map = "users",
                outcome = if hit.is_some() { "positive" } else { "negative" },
                "cache hit",
            );
            return Ok(hit);
        }

        // Single-flight: serialize concurrent cold misses on the same
        // key through a per-key lock. The follower path then re-checks
        // the cache and almost always sees the leader's populated entry.
        let key_lock = acquire_flight_slot(&self.users_inflight, access_key).await;
        let flight = key_lock.lock().await;

        if let Some(hit) = read_fresh(&self.users, access_key).await {
            tracing::trace!(
                target: "s32p_directory::cache",
                access_key,
                map = "users",
                outcome = if hit.is_some() { "positive" } else { "negative" },
                role = "follower",
                "single-flight cache hit",
            );
            drop(flight);
            drop(key_lock);
            release_flight_slot(&self.users_inflight, access_key).await;
            return Ok(hit);
        }

        let started_at = self.generation.load(Ordering::SeqCst);
        let result = self.inner.user_by_access_key(access_key).await;
        if let Ok(value) = &result
            && self.still_current(started_at, access_key, "users")
        {
            let (ttl, outcome) = if value.is_some() {
                (self.cfg.user_ttl, "positive")
            } else {
                (self.cfg.negative_ttl, "negative")
            };
            // Misses are interesting for tuning — debug level so they
            // show up under `RUST_LOG=s32p_directory::cache=debug`.
            tracing::debug!(
                target: "s32p_directory::cache",
                access_key,
                map = "users",
                outcome,
                ttl_secs = ttl.as_secs(),
                "cache miss; populated from backend",
            );
            insert_with_cap(&self.users, access_key, value.clone(), ttl, self.cfg.max_entries)
                .await;
        } else {
            tracing::debug!(
                target: "s32p_directory::cache",
                access_key,
                map = "users",
                "cache miss; backend error, not cached",
            );
        }

        drop(flight);
        drop(key_lock);
        release_flight_slot(&self.users_inflight, access_key).await;
        result
    }

    async fn buckets_for_access_key(&self, access_key: &str) -> Result<Resolved> {
        if let Some(hit) = read_fresh(&self.buckets, access_key).await {
            tracing::trace!(
                target: "s32p_directory::cache",
                access_key,
                map = "buckets",
                entries = hit.views.len(),
                shadowed = hit.shadowed.len(),
                "cache hit",
            );
            return Ok(hit);
        }

        let key_lock = acquire_flight_slot(&self.buckets_inflight, access_key).await;
        let flight = key_lock.lock().await;

        if let Some(hit) = read_fresh(&self.buckets, access_key).await {
            tracing::trace!(
                target: "s32p_directory::cache",
                access_key,
                map = "buckets",
                entries = hit.views.len(),
                shadowed = hit.shadowed.len(),
                role = "follower",
                "single-flight cache hit",
            );
            drop(flight);
            drop(key_lock);
            release_flight_slot(&self.buckets_inflight, access_key).await;
            return Ok(hit);
        }

        let started_at = self.generation.load(Ordering::SeqCst);
        let result = self.inner.buckets_for_access_key(access_key).await;
        if let Ok(value) = &result
            && self.still_current(started_at, access_key, "buckets")
        {
            // No distinct negative TTL: an empty view set is a valid positive
            // answer (e.g. a user with no granted buckets), and an unknown
            // access key already returns an empty `Resolved` in both backends
            // today.
            tracing::debug!(
                target: "s32p_directory::cache",
                access_key,
                map = "buckets",
                entries = value.views.len(),
                shadowed = value.shadowed.len(),
                ttl_secs = self.cfg.buckets_ttl.as_secs(),
                "cache miss; populated from backend",
            );
            insert_with_cap(
                &self.buckets,
                access_key,
                value.clone(),
                self.cfg.buckets_ttl,
                self.cfg.max_entries,
            )
            .await;
        } else {
            tracing::debug!(
                target: "s32p_directory::cache",
                access_key,
                map = "buckets",
                "cache miss; backend error, not cached",
            );
        }

        drop(flight);
        drop(key_lock);
        release_flight_slot(&self.buckets_inflight, access_key).await;
        result
    }

    /// One public name's resolution (companion §17.4), cached exactly like the
    /// other maps: `buckets_ttl` when published, `negative_ttl` when not, one
    /// backend pass per cold name however many callers race, and a fill that
    /// started before an invalidation is answered but not cached.
    async fn public_bucket_by_name(&self, name: &str) -> Result<Option<PublicBucketView>> {
        if let Some(hit) = read_fresh(&self.public, name).await {
            tracing::trace!(
                target: "s32p_directory::cache",
                name,
                map = "public",
                outcome = if hit.is_some() { "positive" } else { "negative" },
                "cache hit",
            );
            return Ok(hit);
        }

        let key_lock = acquire_flight_slot(&self.public_inflight, name).await;
        let flight = key_lock.lock().await;

        if let Some(hit) = read_fresh(&self.public, name).await {
            tracing::trace!(
                target: "s32p_directory::cache",
                name,
                map = "public",
                outcome = if hit.is_some() { "positive" } else { "negative" },
                role = "follower",
                "single-flight cache hit",
            );
            drop(flight);
            drop(key_lock);
            release_flight_slot(&self.public_inflight, name).await;
            return Ok(hit);
        }

        let started_at = self.generation.load(Ordering::SeqCst);
        let result = self.inner.public_bucket_by_name(name).await;
        if let Ok(value) = &result
            && self.still_current(started_at, name, "public")
        {
            let (ttl, outcome) = if value.is_some() {
                (self.cfg.buckets_ttl, "positive")
            } else {
                (self.cfg.negative_ttl, "negative")
            };
            tracing::debug!(
                target: "s32p_directory::cache",
                name,
                map = "public",
                outcome,
                ttl_secs = ttl.as_secs(),
                "cache miss; populated from backend",
            );
            insert_with_cap(&self.public, name, value.clone(), ttl, self.cfg.max_entries).await;
        } else {
            tracing::debug!(
                target: "s32p_directory::cache",
                name,
                map = "public",
                "cache miss; backend error, not cached",
            );
        }

        drop(flight);
        drop(key_lock);
        release_flight_slot(&self.public_inflight, name).await;
        result
    }

    /// Drop both entries for this key, so the next read asks the backend. What
    /// a key's mutation cannot change is left alone: the browse roots are held
    /// per uid and follow grants, not credentials.
    async fn invalidate_access_key(&self, access_key: &str) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let user = self.users.write().await.remove(access_key).is_some();
        let buckets = self.buckets.write().await.remove(access_key).is_some();
        tracing::debug!(
            target: "s32p_directory::cache",
            access_key,
            user,
            buckets,
            "invalidated on request",
        );
        self.inner.invalidate_access_key(access_key).await;
    }

    /// Drop the resolved buckets of every key this cache knows to be `uid`'s,
    /// and the uid's browse roots. The user documents stay: a share changes
    /// what a key sees, not the key.
    ///
    /// The keys are found from the user entries, which is where this cache
    /// learns a key's uid — the proxy reads a key's document before its
    /// buckets, so every key with buckets here has one. Expired entries count
    /// too: they stay in the map until the cap prunes them. What that misses —
    /// a key whose user entry the cap evicted while its buckets stayed — keeps
    /// its answer until `buckets_ttl`, as it did before this call existed.
    async fn invalidate_uid(&self, uid: u32) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let keys: Vec<String> = self
            .users
            .read()
            .await
            .iter()
            .filter(|(_, e)| e.value.as_ref().is_some_and(|doc| doc.uid == uid))
            .map(|(key, _)| key.clone())
            .collect();
        let mut buckets = 0;
        {
            let mut map = self.buckets.write().await;
            for key in &keys {
                buckets += usize::from(map.remove(key).is_some());
            }
        }
        let browse_roots = self.browse_roots.write().await.remove(&uid.to_string()).is_some();
        tracing::debug!(
            target: "s32p_directory::cache",
            uid,
            keys = keys.len(),
            buckets,
            browse_roots,
            "invalidated a person on request",
        );
        self.inner.invalidate_uid(uid).await;
    }

    /// Drop one public name's entry after a publish, rotation or unpublish, so
    /// the next anonymous request asks the backend. The generation bump keeps
    /// a fill that is in flight from caching the pre-change answer.
    async fn invalidate_public_name(&self, name: &str) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let removed = self.public.write().await.remove(name).is_some();
        tracing::debug!(
            target: "s32p_directory::cache",
            name,
            removed,
            "invalidated a public name on request",
        );
        self.inner.invalidate_public_name(name).await;
    }
}

#[async_trait]
impl<D: Directory + BrowseRootDirectory + ?Sized> BrowseRootDirectory for CachingDirectory<D> {
    async fn browse_roots_for_uid(&self, uid: u32) -> Result<Option<Vec<BrowseRootView>>> {
        let key = uid.to_string();
        if let Some(hit) = read_fresh(&self.browse_roots, &key).await {
            tracing::trace!(target: "s32p_directory::cache", uid, map = "browse_roots", "cache hit");
            return Ok(hit);
        }

        let key_lock = acquire_flight_slot(&self.browse_roots_inflight, &key).await;
        let flight = key_lock.lock().await;

        let result = match read_fresh(&self.browse_roots, &key).await {
            Some(hit) => Ok(hit),
            None => {
                let started_at = self.generation.load(Ordering::SeqCst);
                let result = self.inner.browse_roots_for_uid(uid).await;
                match &result {
                    Ok(value) if self.still_current(started_at, &key, "browse_roots") => {
                        let ttl = if value.is_some() {
                            self.cfg.buckets_ttl
                        } else {
                            self.cfg.negative_ttl
                        };
                        tracing::debug!(
                            target: "s32p_directory::cache",
                            uid,
                            map = "browse_roots",
                            ttl_secs = ttl.as_secs(),
                            "cache miss; populated from backend",
                        );
                        insert_with_cap(
                            &self.browse_roots,
                            &key,
                            value.clone(),
                            ttl,
                            self.cfg.max_entries,
                        )
                        .await;
                    }
                    // Fetched before an invalidation: answered, not cached
                    // (`still_current` says so in the log).
                    Ok(_) => {}
                    Err(_) => tracing::debug!(
                        target: "s32p_directory::cache",
                        uid,
                        map = "browse_roots",
                        "cache miss; backend error, not cached",
                    ),
                }
                result
            }
        };

        drop(flight);
        drop(key_lock);
        release_flight_slot(&self.browse_roots_inflight, &key).await;
        result
    }
}

/// Claim or join the per-key flight slot. The returned `Arc<Mutex<()>>`
/// must subsequently be `.lock().await`ed to serialize with any other
/// concurrent caller for the same key.
async fn acquire_flight_slot(slots: &FlightSlots, key: &str) -> Arc<Mutex<()>> {
    let mut map = slots.lock().await;
    Arc::clone(map.entry(key.to_string()).or_insert_with(|| Arc::new(Mutex::new(()))))
}

/// Drop the per-key flight slot if no other task still holds a
/// reference. Strong-count comparison is reliable here because every
/// joiner holds an `Arc` clone from `acquire_flight_slot`, so the slot
/// is only safe to remove when the map's entry is the sole remaining
/// reference. Call this only after dropping the local `Arc` returned by
/// `acquire_flight_slot` and the lock guard.
async fn release_flight_slot(slots: &FlightSlots, key: &str) {
    let mut map = slots.lock().await;
    if let Some(existing) = map.get(key)
        && Arc::strong_count(existing) == 1
    {
        map.remove(key);
    }
}

async fn read_fresh<V: Clone>(map: &RwLock<HashMap<String, Entry<V>>>, key: &str) -> Option<V> {
    let m = map.read().await;
    m.get(key).filter(|e| e.expires_at > Instant::now()).map(|e| e.value.clone())
}

async fn insert_with_cap<V>(
    map: &RwLock<HashMap<String, Entry<V>>>,
    key: &str,
    value: V,
    ttl: Duration,
    cap: usize,
) {
    let mut m = map.write().await;
    if m.len() >= cap {
        let before = m.len();
        let now = Instant::now();
        m.retain(|_, e| e.expires_at > now);
        let pruned = before - m.len();
        // Still at the cap with all-fresh entries: evict the entry
        // with the soonest expiry. Bounded O(n) work, only on
        // pathological insert pressure.
        if m.len() >= cap
            && let Some(victim) = m.iter().min_by_key(|(_, e)| e.expires_at).map(|(k, _)| k.clone())
        {
            tracing::debug!(
                target: "s32p_directory::cache",
                cap,
                pruned_expired = pruned,
                evicted = %victim,
                "cache at capacity; pruned expired and evicted soonest-expiring entry",
            );
            m.remove(&victim);
        } else if pruned > 0 {
            tracing::debug!(
                target: "s32p_directory::cache",
                cap,
                pruned_expired = pruned,
                "cache at capacity; pruned expired entries",
            );
        }
    }
    m.insert(key.to_string(), Entry { value, expires_at: Instant::now() + ttl });
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::anyhow;

    use super::*;
    use crate::{BucketView, ProxyDirectory, types::AccessLevel};

    /// Counts calls and serves canned responses keyed by access key.
    /// `users[key]` is the response shape for that lookup; missing keys
    /// answer `Ok(None)`. `error_once` flips back to `false` after the
    /// first call, so error-not-cached can be exercised cleanly.
    struct MockDirectory {
        users:                HashMap<String, Option<UserDoc>>,
        buckets:              HashMap<String, Vec<BucketView>>,
        user_calls:           AtomicUsize,
        buckets_calls:        AtomicUsize,
        user_error_once_left: AtomicUsize, // emit Err on this many remaining calls
        browse_roots:         HashMap<u32, Option<Vec<BrowseRootView>>>,
        browse_calls:         AtomicUsize,
        public:               std::sync::Mutex<HashMap<String, Option<PublicBucketView>>>,
        public_calls:         AtomicUsize,
    }

    impl MockDirectory {
        fn new() -> Self {
            Self {
                users:                HashMap::new(),
                buckets:              HashMap::new(),
                user_calls:           AtomicUsize::new(0),
                buckets_calls:        AtomicUsize::new(0),
                user_error_once_left: AtomicUsize::new(0),
                browse_roots:         HashMap::new(),
                browse_calls:         AtomicUsize::new(0),
                public:               std::sync::Mutex::new(HashMap::new()),
                public_calls:         AtomicUsize::new(0),
            }
        }

        fn with_public(self, name: &str, view: Option<PublicBucketView>) -> Self {
            self.public.lock().unwrap().insert(name.to_string(), view);
            self
        }

        fn with_browse_roots(mut self, uid: u32, roots: Option<Vec<BrowseRootView>>) -> Self {
            self.browse_roots.insert(uid, roots);
            self
        }

        fn with_user(mut self, k: &str, doc: UserDoc) -> Self {
            self.users.insert(k.to_string(), Some(doc));
            self
        }

        fn with_missing_user(mut self, k: &str) -> Self {
            self.users.insert(k.to_string(), None);
            self
        }

        fn with_buckets(mut self, k: &str, bs: Vec<BucketView>) -> Self {
            self.buckets.insert(k.to_string(), bs);
            self
        }

        fn with_user_errors(self, n: usize) -> Self {
            self.user_error_once_left.store(n, Ordering::SeqCst);
            self
        }
    }

    #[async_trait]
    impl Directory for MockDirectory {
        async fn user_by_access_key(&self, k: &str) -> Result<Option<UserDoc>> {
            self.user_calls.fetch_add(1, Ordering::SeqCst);
            // Burn one error if any left.
            let left = self.user_error_once_left.load(Ordering::SeqCst);
            if left > 0 {
                self.user_error_once_left.store(left - 1, Ordering::SeqCst);
                return Err(anyhow!("simulated backend error"));
            }
            Ok(self.users.get(k).cloned().unwrap_or(None))
        }

        async fn buckets_for_access_key(&self, k: &str) -> Result<Resolved> {
            self.buckets_calls.fetch_add(1, Ordering::SeqCst);
            let views = self.buckets.get(k).cloned().unwrap_or_default();
            Ok(Resolved { views, shadowed: vec![] })
        }

        async fn public_bucket_by_name(&self, name: &str) -> Result<Option<PublicBucketView>> {
            self.public_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.public.lock().unwrap().get(name).cloned().flatten())
        }
    }

    #[async_trait]
    impl BrowseRootDirectory for MockDirectory {
        async fn browse_roots_for_uid(&self, uid: u32) -> Result<Option<Vec<BrowseRootView>>> {
            self.browse_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.browse_roots.get(&uid).cloned().unwrap_or(None))
        }
    }

    fn sample_root(name: &str) -> BrowseRootView {
        BrowseRootView {
            root_id: format!("root-{name}"),
            name:    name.to_string(),
            path:    format!("/srv/{name}"),
            grant:   crate::BrowseGrant::Browse,
            via:     vec![crate::Principal::Uid { uid: 1000 }],
        }
    }

    fn sample_user(access_key: &str) -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key:   access_key.to_string(),
            secret_key:   "secret".to_string(),
            username:     "alice".to_string(),
            uid:          1000,
            gid:          1000,
            kind:         crate::KeyKind::LongTerm,
            created_at:   None,
            rotated_at:   None,
            scope:        None,
            disabled_at:  None,
        }
    }

    fn sample_bucket(name: &str, access: AccessLevel) -> BucketView {
        BucketView {
            bucket_id: format!("bkt-{name}"),
            bucket_name: name.to_string(),
            data_path: format!("/srv/{name}"),
            access,
            owner_uid: None,
            name_source: crate::NameSource::Grant {
                principal: crate::Principal::Uid { uid: 1000 },
            },
            public: None,
            public_listable: None,
            public_assigned: false,
        }
    }

    fn fast_cfg() -> CacheConfig {
        // Short, real-time TTLs keep the suite fast without `pause()`.
        CacheConfig {
            user_ttl:     Duration::from_millis(120),
            buckets_ttl:  Duration::from_millis(120),
            negative_ttl: Duration::from_millis(40),
            max_entries:  4096,
        }
    }

    #[tokio::test]
    async fn hit_within_ttl_avoids_backend_call() {
        let mock = Arc::new(MockDirectory::new().with_user("k1", sample_user("k1")));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        let a = cache.user_by_access_key("k1").await.unwrap();
        let b = cache.user_by_access_key("k1").await.unwrap();
        assert!(a.is_some() && b.is_some());
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 1, "second call must hit cache");
    }

    #[tokio::test]
    async fn miss_after_ttl_refetches() {
        let mock = Arc::new(MockDirectory::new().with_user("k1", sample_user("k1")));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        cache.user_by_access_key("k1").await.unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        cache.user_by_access_key("k1").await.unwrap();
        assert_eq!(
            mock.user_calls.load(Ordering::SeqCst),
            2,
            "post-TTL call must refetch from the backend"
        );
    }

    #[tokio::test]
    async fn invalidating_a_key_drops_both_of_its_entries_and_keeps_the_others() {
        let mock = Arc::new(
            MockDirectory::new()
                .with_user("k1", sample_user("k1"))
                .with_user("k2", sample_user("k2"))
                .with_buckets("k1", vec![sample_bucket("photos", AccessLevel::ReadWrite)]),
        );
        let cache = CachingDirectory::new(
            mock.clone(),
            CacheConfig {
                user_ttl:     Duration::from_secs(60),
                buckets_ttl:  Duration::from_secs(60),
                negative_ttl: Duration::from_secs(60),
                max_entries:  4096,
            },
        );

        for key in ["k1", "k2"] {
            cache.user_by_access_key(key).await.unwrap();
        }
        cache.buckets_for_access_key("k1").await.unwrap();
        assert_eq!(
            (mock.user_calls.load(Ordering::SeqCst), mock.buckets_calls.load(Ordering::SeqCst)),
            (2, 1)
        );

        cache.invalidate_access_key("k1").await;

        // k1 is read again, both maps; k2 still comes from the cache.
        cache.user_by_access_key("k1").await.unwrap();
        cache.buckets_for_access_key("k1").await.unwrap();
        cache.user_by_access_key("k2").await.unwrap();
        assert_eq!(
            (mock.user_calls.load(Ordering::SeqCst), mock.buckets_calls.load(Ordering::SeqCst)),
            (3, 2)
        );
    }

    /// A directory whose bucket resolution waits to be let through, so a fill
    /// can be held in flight while the cache is invalidated.
    struct Gated {
        started: tokio::sync::Semaphore,
        release: tokio::sync::Semaphore,
        calls:   AtomicUsize,
    }

    #[async_trait]
    impl Directory for Gated {
        async fn user_by_access_key(&self, k: &str) -> Result<Option<UserDoc>> {
            Ok(Some(sample_user(k)))
        }

        async fn buckets_for_access_key(&self, _k: &str) -> Result<Resolved> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.add_permits(1);
            let _ = self.release.acquire().await.expect("released");
            Ok(Resolved {
                views:    vec![sample_bucket("photos", AccessLevel::ReadWrite)],
                shadowed: vec![],
            })
        }

        async fn public_bucket_by_name(&self, _name: &str) -> Result<Option<PublicBucketView>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn a_fill_that_started_before_an_invalidation_is_not_cached() {
        // Otherwise the answer fetched before a share lands in the cache after
        // it, and stands for a whole TTL — while `admind` has already told the
        // sharer the recipient sees it now.
        let gated = Arc::new(Gated {
            started: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
            calls:   AtomicUsize::new(0),
        });
        let cache = Arc::new(CachingDirectory::new(
            gated.clone(),
            CacheConfig {
                user_ttl:     Duration::from_secs(60),
                buckets_ttl:  Duration::from_secs(60),
                negative_ttl: Duration::from_secs(60),
                max_entries:  4096,
            },
        ));
        // The uid is known from the key's document, which is how the cache
        // finds a person's keys.
        cache.user_by_access_key("k1").await.unwrap();

        let filling = tokio::spawn({
            let cache = cache.clone();
            async move { cache.buckets_for_access_key("k1").await.unwrap() }
        });
        let _ = gated.started.acquire().await.expect("the fill started");
        cache.invalidate_uid(1000).await;
        gated.release.add_permits(1);
        filling.await.expect("the fill still answers its caller");
        assert_eq!(gated.calls.load(Ordering::SeqCst), 1);

        // The next read asks again rather than being served what was fetched
        // before the invalidation.
        gated.release.add_permits(1);
        cache.buckets_for_access_key("k1").await.unwrap();
        assert_eq!(gated.calls.load(Ordering::SeqCst), 2, "the stale fill was cached");
    }

    #[tokio::test]
    async fn invalidating_a_uid_drops_what_its_keys_see_and_nothing_else() {
        let bob = UserDoc { uid: 2000, ..sample_user("k-bob") };
        let photos = || vec![sample_bucket("photos", AccessLevel::ReadWrite)];
        let mock = Arc::new(
            MockDirectory::new()
                .with_user("k1", sample_user("k1"))
                .with_user("k2", sample_user("k2"))
                .with_user("k-bob", bob)
                .with_buckets("k1", photos())
                .with_buckets("k2", photos())
                .with_buckets("k-bob", photos())
                .with_browse_roots(1000, Some(vec![sample_root("scratch")]))
                .with_browse_roots(2000, Some(vec![sample_root("scratch")])),
        );
        let cache = CachingDirectory::new(
            mock.clone(),
            CacheConfig {
                user_ttl:     Duration::from_secs(60),
                buckets_ttl:  Duration::from_secs(60),
                negative_ttl: Duration::from_secs(60),
                max_entries:  4096,
            },
        );
        let read_all = || async {
            for key in ["k1", "k2", "k-bob"] {
                cache.user_by_access_key(key).await.unwrap();
                cache.buckets_for_access_key(key).await.unwrap();
            }
            for uid in [1000, 2000] {
                cache.browse_roots_for_uid(uid).await.unwrap();
            }
        };
        let calls = || {
            (
                mock.user_calls.load(Ordering::SeqCst),
                mock.buckets_calls.load(Ordering::SeqCst),
                mock.browse_calls.load(Ordering::SeqCst),
            )
        };

        read_all().await;
        assert_eq!(calls(), (3, 3, 2));

        // A share to uid 1000 changed: both of its keys resolve again, and its
        // browse roots; its key documents do not, and nothing of bob's does.
        cache.invalidate_uid(1000).await;
        read_all().await;
        assert_eq!(calls(), (3, 5, 3));
    }

    #[tokio::test]
    async fn negative_result_uses_short_ttl() {
        let mock = Arc::new(MockDirectory::new().with_missing_user("ghost"));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        // First miss → backend (call 1), cached as None for negative_ttl=40ms.
        let r = cache.user_by_access_key("ghost").await.unwrap();
        assert!(r.is_none());
        // Within negative_ttl: cache hit, no extra call.
        let r = cache.user_by_access_key("ghost").await.unwrap();
        assert!(r.is_none());
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 1);

        // After negative_ttl (60ms) but before user_ttl (120ms): must refetch
        // because the negative TTL applies, not the positive one.
        tokio::time::sleep(Duration::from_millis(60)).await;
        cache.user_by_access_key("ghost").await.unwrap();
        assert_eq!(
            mock.user_calls.load(Ordering::SeqCst),
            2,
            "negative_ttl must expire independently of user_ttl"
        );
    }

    fn sample_public(name: &str) -> PublicBucketView {
        PublicBucketView {
            bucket_id:   "b1".into(),
            public_name: name.into(),
            owner_uid:   Some(1000),
            data_path:   "/data/b1".into(),
            listable:    false,
        }
    }

    #[tokio::test]
    async fn a_public_name_is_cached_positive_negative_and_invalidated_by_name() {
        let mock = Arc::new(
            MockDirectory::new()
                .with_public("k3x9v2-data", Some(sample_public("k3x9v2-data")))
                .with_public("gone", None),
        );
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        // Published: one backend call, then cache hits.
        let v = cache.public_bucket_by_name("k3x9v2-data").await.unwrap().unwrap();
        assert_eq!(v.bucket_id, "b1");
        cache.public_bucket_by_name("k3x9v2-data").await.unwrap();
        assert_eq!(mock.public_calls.load(Ordering::SeqCst), 1, "warm path is zero reads");

        // Unknown name: negative-cached for negative_ttl (40ms), then refetched.
        assert!(cache.public_bucket_by_name("gone").await.unwrap().is_none());
        assert!(cache.public_bucket_by_name("gone").await.unwrap().is_none());
        assert_eq!(mock.public_calls.load(Ordering::SeqCst), 2);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(cache.public_bucket_by_name("gone").await.unwrap().is_none());
        assert_eq!(mock.public_calls.load(Ordering::SeqCst), 3, "negative_ttl expired");

        // A publish under an already-cached-negative name: invalidation makes
        // the next read ask the backend, not wait out the TTL.
        mock.public
            .lock()
            .unwrap()
            .insert("gone".to_string(), Some(sample_public("gone")));
        cache.invalidate_public_name("gone").await;
        let v = cache.public_bucket_by_name("gone").await.unwrap().unwrap();
        assert_eq!(v.public_name, "gone");
        assert_eq!(mock.public_calls.load(Ordering::SeqCst), 4);

        // An unpublish under a cached-positive name: same, the other way round.
        mock.public.lock().unwrap().insert("k3x9v2-data".to_string(), None);
        cache.invalidate_public_name("k3x9v2-data").await;
        assert!(cache.public_bucket_by_name("k3x9v2-data").await.unwrap().is_none());
        assert_eq!(mock.public_calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn concurrent_public_misses_fetch_once() {
        let mock = Arc::new(
            MockDirectory::new().with_public("k3x9v2-data", Some(sample_public("k3x9v2-data"))),
        );
        let cache = Arc::new(CachingDirectory::new(mock.clone(), fast_cfg()));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let cache = cache.clone();
            handles.push(tokio::spawn(async move {
                cache.public_bucket_by_name("k3x9v2-data").await.unwrap()
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_some());
        }
        assert_eq!(
            mock.public_calls.load(Ordering::SeqCst),
            1,
            "single-flight collapses concurrent cold misses into one backend pass"
        );
    }

    #[tokio::test]
    async fn error_is_not_cached() {
        // First call returns Err; second call returns the canned Some.
        let mock =
            Arc::new(MockDirectory::new().with_user("k1", sample_user("k1")).with_user_errors(1));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        assert!(cache.user_by_access_key("k1").await.is_err());
        // No sleep — error must not have populated the cache, so the
        // second call goes to the backend immediately and succeeds.
        let r = cache.user_by_access_key("k1").await.unwrap();
        assert!(r.is_some());
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn buckets_cache_is_independent_of_users_cache() {
        let mock = Arc::new(
            MockDirectory::new()
                .with_user("k1", sample_user("k1"))
                .with_buckets("k1", vec![sample_bucket("photos", AccessLevel::ReadWrite)]),
        );
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        // Caching user lookup must not satisfy buckets lookup.
        cache.user_by_access_key("k1").await.unwrap();
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.buckets_calls.load(Ordering::SeqCst), 0);

        cache.buckets_for_access_key("k1").await.unwrap();
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.buckets_calls.load(Ordering::SeqCst), 1);

        // Repeating both hits the respective caches.
        cache.user_by_access_key("k1").await.unwrap();
        cache.buckets_for_access_key("k1").await.unwrap();
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.buckets_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bound_enforcement_keeps_size_capped() {
        let mut mock = MockDirectory::new();
        for i in 0..6 {
            let k = format!("k{i}");
            mock = mock.with_user(&k, sample_user(&k));
        }
        let mock = Arc::new(mock);
        let cfg = CacheConfig {
            user_ttl:     Duration::from_secs(60), // long → no expiry pruning fires
            buckets_ttl:  Duration::from_secs(60),
            negative_ttl: Duration::from_secs(60),
            max_entries:  4,
        };
        let cache = CachingDirectory::new(mock.clone(), cfg);

        for i in 0..6 {
            cache.user_by_access_key(&format!("k{i}")).await.unwrap();
        }
        // After exceeding the cap with all-fresh entries, the soonest-
        // expiry eviction kicks in.
        let len = cache.users.read().await.len();
        assert!(len <= 4, "users map size {len} must be <= cap of 4");
    }

    #[tokio::test]
    async fn browse_roots_are_cached_by_uid_and_a_uid_without_passwd_entry_briefly() {
        let mock = Arc::new(
            MockDirectory::new()
                .with_browse_roots(1000, Some(vec![sample_root("home")]))
                .with_browse_roots(4242, None),
        );
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        assert_eq!(cache.browse_roots_for_uid(1000).await.unwrap().unwrap()[0].name, "home");
        cache.browse_roots_for_uid(1000).await.unwrap();
        assert_eq!(mock.browse_calls.load(Ordering::SeqCst), 1);

        assert!(cache.browse_roots_for_uid(4242).await.unwrap().is_none());
        cache.browse_roots_for_uid(4242).await.unwrap();
        assert_eq!(mock.browse_calls.load(Ordering::SeqCst), 2);

        // Past negative_ttl (40ms), inside buckets_ttl (120ms): only the uid
        // without a passwd entry is asked again.
        tokio::time::sleep(Duration::from_millis(60)).await;
        cache.browse_roots_for_uid(1000).await.unwrap();
        cache.browse_roots_for_uid(4242).await.unwrap();
        assert_eq!(mock.browse_calls.load(Ordering::SeqCst), 3);
        assert!(cache.browse_roots_inflight.lock().await.is_empty());
    }

    #[tokio::test]
    async fn one_cached_object_serves_the_data_path_and_browse_roots() {
        let inner: Arc<dyn ProxyDirectory> =
            Arc::new(MockDirectory::new().with_browse_roots(1000, Some(vec![sample_root("home")])));
        let proxy: Arc<dyn ProxyDirectory> = Arc::new(CachingDirectory::new(inner, fast_cfg()));
        let data: Arc<dyn Directory> = proxy.clone();
        assert!(data.user_by_access_key("nobody").await.unwrap().is_none());
        assert_eq!(proxy.browse_roots_for_uid(1000).await.unwrap().unwrap().len(), 1);
    }

    /// Slow mock whose backend call sleeps, widening the cold-burst race
    /// window so single-flight has something to deduplicate.
    struct SlowMock {
        user:          Option<UserDoc>,
        user_calls:    AtomicUsize,
        buckets:       Vec<BucketView>,
        buckets_calls: AtomicUsize,
        delay:         Duration,
    }

    #[async_trait]
    impl Directory for SlowMock {
        async fn user_by_access_key(&self, _k: &str) -> Result<Option<UserDoc>> {
            self.user_calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            Ok(self.user.clone())
        }

        async fn buckets_for_access_key(&self, _k: &str) -> Result<Resolved> {
            self.buckets_calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            Ok(Resolved { views: self.buckets.clone(), shadowed: vec![] })
        }

        async fn public_bucket_by_name(&self, _name: &str) -> Result<Option<PublicBucketView>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn singleflight_collapses_cold_burst_to_one_backend_call() {
        let mock = Arc::new(SlowMock {
            user:          Some(sample_user("k1")),
            user_calls:    AtomicUsize::new(0),
            buckets:       vec![sample_bucket("photos", AccessLevel::ReadWrite)],
            buckets_calls: AtomicUsize::new(0),
            delay:         Duration::from_millis(40),
        });
        let cache = Arc::new(CachingDirectory::new(mock.clone(), fast_cfg()));

        // 10 concurrent users + 10 concurrent buckets lookups on the
        // same cold key. Without single-flight this fans out to 20
        // backend calls; with it, exactly 2 (one per map).
        let mut handles = Vec::new();
        for _ in 0..10 {
            let c = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                c.user_by_access_key("k1").await.unwrap();
            }));
            let c = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                c.buckets_for_access_key("k1").await.unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        assert_eq!(
            mock.user_calls.load(Ordering::SeqCst),
            1,
            "10 concurrent cold users lookups must collapse to 1 backend call"
        );
        assert_eq!(
            mock.buckets_calls.load(Ordering::SeqCst),
            1,
            "10 concurrent cold buckets lookups must collapse to 1 backend call"
        );
    }

    #[tokio::test]
    async fn singleflight_slot_is_cleaned_up_after_completion() {
        let mock = Arc::new(MockDirectory::new().with_user("k1", sample_user("k1")));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        cache.user_by_access_key("k1").await.unwrap();
        cache.buckets_for_access_key("k1").await.unwrap();

        assert!(
            cache.users_inflight.lock().await.is_empty(),
            "users flight slot must be released after fetch completes"
        );
        assert!(
            cache.buckets_inflight.lock().await.is_empty(),
            "buckets flight slot must be released after fetch completes"
        );
    }

    #[tokio::test]
    async fn singleflight_error_does_not_prevent_subsequent_success() {
        // Leader's fetch errors; the next caller must be able to retry
        // and succeed without being blocked by a poisoned flight slot.
        let mock =
            Arc::new(MockDirectory::new().with_user("k1", sample_user("k1")).with_user_errors(1));
        let cache = CachingDirectory::new(mock.clone(), fast_cfg());

        assert!(cache.user_by_access_key("k1").await.is_err());
        let r = cache.user_by_access_key("k1").await.unwrap();
        assert!(r.is_some());
        assert_eq!(mock.user_calls.load(Ordering::SeqCst), 2);
        assert!(
            cache.users_inflight.lock().await.is_empty(),
            "flight slot must not be left dangling after an errored fetch"
        );
    }

    #[tokio::test]
    async fn yaml_passthrough_smoke() {
        // Builds a real YamlDirectory off a tempfile-backed directory.yaml
        // and confirms it's wrappable by the cache without any boxing /
        // ?Sized mistakes. Catches regressions that wouldn't show up on
        // the inline mock (which is Sized).
        use std::io::Write as _;

        use crate::yaml::YamlDirectory;

        let yaml = r#"
version: 1
users:
  - access_key: "akey"
    secret_key: "skey"
    username: "alice"
    uid: 1000
    gid: 1000
buckets: []
"#;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(yaml.as_bytes()).unwrap();
        let path = tmp.path().to_str().unwrap();
        let yd: Arc<dyn Directory> = Arc::new(YamlDirectory::from_path(path).unwrap());
        let cache = CachingDirectory::new(yd, fast_cfg());

        let u = cache.user_by_access_key("akey").await.unwrap();
        assert!(u.is_some());
        assert_eq!(u.as_ref().unwrap().username, "alice");

        let bs = cache.buckets_for_access_key("akey").await.unwrap();
        assert!(bs.views.is_empty());
        assert!(bs.shadowed.is_empty());
    }
}
