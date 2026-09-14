//! In-memory store of S3 Express directory-bucket sessions.
//!
//! Acts as a per-process `(access_key → secret)` lookup layered in front of
//! the `Directory` trait. The proxy checks here first when validating SigV4
//! on incoming requests; if the access key isn't a session key, it falls
//! through to the long-term-credential path.
//!
//! AWS reference: <https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateSession.html>
//!
//! The credentials themselves — key generation, expiry, the cap — are
//! `s32p_support::ephemeral`, shared with `s32p-admind`'s portal tokens. What
//! is S3 Express's own is here: the session token, the bucket and the mode.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use s32p_support::ephemeral::{EphemeralStore, Issued, Lifetime, Limits};
use tokio::time;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    ReadOnly,
    ReadWrite,
}

impl SessionMode {
    pub fn from_header(value: Option<&str>) -> Self {
        match value.map(|v| v.trim()) {
            Some(v) if v.eq_ignore_ascii_case("ReadOnly") => SessionMode::ReadOnly,
            // AWS default is ReadWrite if the header is absent or any other value.
            _ => SessionMode::ReadWrite,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SessionEntry {
    pub access_key:        String,
    pub secret_key:        String,
    pub session_token:     String,
    /// The long-term access key the session is bound to. Used to route
    /// session-validated requests to the right worker.
    pub real_access_key:   String,
    /// Bucket the session was minted for; cross-bucket use is rejected.
    pub bucket:            String,
    pub mode:              SessionMode,
    /// Wall clock — rendered in the XML response so clients refresh on time.
    /// Expiry itself is decided on the monotonic clock, in the store.
    pub expires_at_system: SystemTime,
}

/// What a session carries besides its credential. The long-term access key is
/// the credential's owner.
#[derive(Clone)]
struct Grant {
    session_token: String,
    bucket:        String,
    mode:          SessionMode,
}

pub struct SessionStore {
    inner:            EphemeralStore<String, Grant>,
    cleanup_interval: Duration,
    cleanup_started:  AtomicBool,
}

impl SessionStore {
    pub fn new(max_active: usize, cleanup_interval: Duration) -> Self {
        Self {
            // No per-key limit: sessions are minted per bucket, and a client
            // working across many buckets holds one for each.
            inner: EphemeralStore::new(Limits { max_active, max_per_owner: None }),
            cleanup_interval,
            cleanup_started: AtomicBool::new(false),
        }
    }

    /// Mint a new session for `real_access_key` against `bucket`.
    /// Returns `None` when the active-session cap would be exceeded.
    pub fn create(
        &self,
        real_access_key: &str,
        bucket: &str,
        mode: SessionMode,
        ttl: Duration,
    ) -> Option<SessionEntry> {
        let grant = Grant {
            session_token: uuid::Uuid::new_v4().to_string(),
            bucket: bucket.to_string(),
            mode,
        };
        let issued = self.inner.issue(real_access_key.to_string(), grant, Lifetime::fixed(ttl));
        issued.ok().map(entry)
    }

    /// Look up a session by its ephemeral access key. Returns `None` for
    /// unknown keys *or* expired entries — expired entries are also evicted
    /// from the map so a later call doesn't have to re-check.
    pub fn lookup(&self, access_key: &str) -> Option<SessionEntry> {
        self.inner.get(access_key).map(entry)
    }

    pub fn invalidate(&self, access_key: &str) {
        self.inner.revoke(access_key);
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.inner.len()
    }

    /// Lazily spawn a background task that periodically removes expired
    /// entries. Safe to call multiple times: the first call wins and the
    /// rest are no-ops. Must be called from inside a tokio runtime — the
    /// proxy invokes this from `request_filter`, where the runtime is
    /// already up.
    ///
    /// Mirrors `WorkerManager::start_sweeper` for shape (same Arc-of-self
    /// pattern, single tokio task, fixed cadence). Lazy start is the same
    /// reason: pingora's `Server::bootstrap()` runs before the runtime
    /// exists.
    pub fn start_cleanup(self: &Arc<Self>) {
        if self
            .cleanup_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let store = Arc::clone(self);
        let interval = self.cleanup_interval;
        tokio::spawn(async move {
            let mut tick = time::interval(interval);
            // First tick fires immediately; skip it so the first sweep
            // happens after one full interval.
            tick.tick().await;
            loop {
                tick.tick().await;
                store.inner.sweep();
            }
        });
    }
}

fn entry(issued: Issued<String, Grant>) -> SessionEntry {
    SessionEntry {
        access_key:        issued.access_key,
        secret_key:        issued.secret_key,
        session_token:     issued.meta.session_token,
        real_access_key:   issued.owner,
        bucket:            issued.meta.bucket,
        mode:              issued.meta.mode,
        expires_at_system: issued.expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_carries_what_it_was_minted_with() {
        let store = SessionStore::new(16, Duration::from_secs(60));
        let before = SystemTime::now();
        let entry = store
            .create("AKIAREAL", "bkt", SessionMode::ReadOnly, Duration::from_secs(60))
            .expect("under cap");
        let found = store.lookup(&entry.access_key).expect("live");
        assert_eq!(
            (found.real_access_key.as_str(), found.bucket.as_str(), found.mode),
            ("AKIAREAL", "bkt", SessionMode::ReadOnly)
        );
        assert_eq!(
            (found.secret_key, found.session_token),
            (entry.secret_key, entry.session_token)
        );
        assert!(found.expires_at_system >= before + Duration::from_secs(60));
    }

    #[test]
    fn lookup_returns_none_after_expiry() {
        let store = SessionStore::new(16, Duration::from_secs(60));
        let entry = store
            .create("AKIAREAL", "bkt", SessionMode::ReadWrite, Duration::from_millis(1))
            .expect("under cap");
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.lookup(&entry.access_key).is_none());
        // expired entry was evicted on lookup
        assert_eq!(store.active_count(), 0);
    }

    #[test]
    fn max_active_cap_enforced() {
        let store = SessionStore::new(1, Duration::from_secs(60));
        assert!(
            store
                .create("AKIAREAL", "bkt", SessionMode::ReadWrite, Duration::from_secs(60))
                .is_some()
        );
        assert!(
            store
                .create("AKIAREAL", "bkt", SessionMode::ReadWrite, Duration::from_secs(60))
                .is_none()
        );
    }

    #[test]
    fn mode_header_defaults_to_readwrite() {
        assert_eq!(SessionMode::from_header(None), SessionMode::ReadWrite);
        assert_eq!(SessionMode::from_header(Some("")), SessionMode::ReadWrite);
        assert_eq!(SessionMode::from_header(Some("ReadWrite")), SessionMode::ReadWrite);
        assert_eq!(SessionMode::from_header(Some("readwrite")), SessionMode::ReadWrite);
        assert_eq!(SessionMode::from_header(Some("ReadOnly")), SessionMode::ReadOnly);
        assert_eq!(SessionMode::from_header(Some("readonly")), SessionMode::ReadOnly);
    }
}
