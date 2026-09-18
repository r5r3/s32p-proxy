//! Ephemeral credentials: an S3-shaped access key and secret that exist only in
//! the memory of the process that issued them.
//!
//! Two processes issue them from this one store — the proxy for S3 Express
//! `CreateSession`, and `s32p-admind` for portal tokens (companion §10.3) — so
//! what makes them safe is written once:
//!
//! - **Nowhere but here.** Nothing is written to the directory, so no other
//!   process can resolve one: a portal token cannot reach the proxy's S3 listener
//!   (companion §8.6 measure 1).
//! - **Expiry is decided at lookup**, on the monotonic clock.
//!   [`EphemeralStore::sweep`] only frees memory; a late sweep never lengthens a
//!   credential's life.
//! - **Revocation is immediate.** Removing the entry is all there is to it.
//!
//! Key material comes from `OsRng`, not the thread RNG: the secret is a
//! credential.
//!
//! # Limits
//!
//! [`Limits::max_active`] bounds the store, and issuing into a full one fails.
//! [`Limits::max_per_owner`] bounds one owner's share, and issuing beyond it
//! **retires that owner's oldest credential** rather than failing. Failing would
//! let a script that logs in in a loop lock its own owner out until the oldest
//! expired; retiring costs the owner the session begun longest ago, and nobody
//! else anything.
//!
//! Issuing is serialised, so both limits are exact. Lookups do not wait for it.

use std::{
    fmt,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant, SystemTime},
};

use dashmap::DashMap;
use rand::{RngCore, rngs::OsRng};

/// AWS's prefix for temporary credentials (`AKIA` is its long-term one), so
/// client logs and cached credentials look familiar.
const ACCESS_KEY_PREFIX: &str = "ASIA";
/// Base32 characters after the prefix. 16 × 5 bits = 80 bits of entropy, and a
/// 20-character key, the shape AWS emits. Every 5 bytes encode to exactly 8
/// characters, so whole 5-byte chunks leave no padding bits.
const ACCESS_KEY_RAND_CHARS: usize = 16;
const ACCESS_KEY_RAND_BYTES: usize = ACCESS_KEY_RAND_CHARS * 5 / 8;
/// 30 bytes → 40 characters of URL-safe base64, the length of an AWS secret.
const SECRET_KEY_RAND_BYTES: usize = 30;

/// How long a credential lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime {
    /// Unused for this long, it expires, and each use starts the count again.
    /// `None` for a credential that lives exactly `absolute`.
    pub idle:     Option<Duration>,
    /// It expires this long after it was issued, however much it is used.
    pub absolute: Duration,
}

impl Lifetime {
    pub fn fixed(ttl: Duration) -> Self {
        Self { idle: None, absolute: ttl }
    }

    pub fn sliding(idle: Duration, absolute: Duration) -> Self {
        Self { idle: Some(idle), absolute }
    }

    /// How long it lives if never used.
    fn unused(self) -> Duration {
        self.idle.map_or(self.absolute, |idle| idle.min(self.absolute))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Credentials in the store at once, across owners.
    pub max_active:    usize,
    /// Credentials one owner holds at once, or `None` for no per-owner limit.
    /// Treated as at least one: an owner's newest credential always stands.
    pub max_per_owner: Option<usize>,
}

/// A credential, as issued or as looked up.
#[derive(Clone)]
pub struct Issued<O, M> {
    pub access_key: String,
    pub secret_key: String,
    /// Whose it is: what [`Limits::max_per_owner`] counts.
    pub owner:      O,
    /// What the issuer attached to it: a session's bucket, a token's username.
    pub meta:       M,
    /// When it expires unless used again. Wall clock, for telling a client;
    /// expiry itself is decided on the monotonic clock.
    pub expires_at: SystemTime,
    /// When it expires however much it is used.
    pub ends_at:    SystemTime,
}

impl<O: fmt::Debug, M: fmt::Debug> fmt::Debug for Issued<O, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("owner", &self.owner)
            .field("meta", &self.meta)
            .field("expires_at", &self.expires_at)
            .field("ends_at", &self.ends_at)
            .finish()
    }
}

/// Issuing into a store already at [`Limits::max_active`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreFull;

impl fmt::Display for StoreFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the ephemeral credential store is full")
    }
}

impl std::error::Error for StoreFull {}

struct Entry<O, M> {
    issued:          Issued<O, M>,
    idle:            Option<Duration>,
    /// Issue order, for retiring an owner's oldest. A counter rather than the
    /// issue instant, which two quick issues can share.
    seq:             u64,
    issued_at:       Instant,
    issued_wall:     SystemTime,
    absolute_expiry: Instant,
    expires:         Instant,
}

impl<O: Clone, M: Clone> Entry<O, M> {
    fn snapshot(&self) -> Issued<O, M> {
        Issued {
            expires_at: self.issued_wall + (self.expires - self.issued_at),
            ..self.issued.clone()
        }
    }
}

pub struct EphemeralStore<O, M> {
    entries: DashMap<String, Entry<O, M>>,
    /// Held while issuing, so that counting and inserting are one step. Holds
    /// the next issue's sequence number.
    issuing: Mutex<u64>,
    limits:  Limits,
}

impl<O: Clone + Eq, M: Clone> EphemeralStore<O, M> {
    pub fn new(limits: Limits) -> Self {
        Self { entries: DashMap::new(), issuing: Mutex::new(0), limits }
    }

    /// A new credential for `owner`. See the module docs for the limits.
    pub fn issue(&self, owner: O, meta: M, lifetime: Lifetime) -> Result<Issued<O, M>, StoreFull> {
        self.issue_at(Instant::now(), SystemTime::now(), owner, meta, lifetime)
    }

    fn issue_at(
        &self,
        now: Instant,
        wall: SystemTime,
        owner: O,
        meta: M,
        lifetime: Lifetime,
    ) -> Result<Issued<O, M>, StoreFull> {
        let mut seq = self.issuing.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(max) = self.limits.max_per_owner {
            // Collected before anything is removed: removing from the map while
            // iterating it would deadlock on the shard lock.
            let mut theirs: Vec<(u64, String)> = self
                .entries
                .iter()
                .filter(|e| e.issued.owner == owner && e.expires > now)
                .map(|e| (e.seq, e.key().clone()))
                .collect();
            theirs.sort_unstable();
            let retire = (theirs.len() + 1).saturating_sub(max.max(1));
            for (_, key) in theirs.iter().take(retire) {
                self.entries.remove(key);
            }
        }
        if self.entries.len() >= self.limits.max_active {
            self.sweep_at(now);
            if self.entries.len() >= self.limits.max_active {
                return Err(StoreFull);
            }
        }

        // 80 random bits make a collision theoretical; checking costs nothing,
        // and only an issuer inserts, which the lock excludes.
        let access_key = loop {
            let key = gen_access_key();
            if !self.entries.contains_key(&key) {
                break key;
            }
        };
        let unused = lifetime.unused();
        let issued = Issued {
            access_key: access_key.clone(),
            secret_key: gen_secret_key(),
            owner,
            meta,
            expires_at: wall + unused,
            ends_at: wall + lifetime.absolute,
        };
        self.entries.insert(
            access_key,
            Entry {
                issued:          issued.clone(),
                idle:            lifetime.idle,
                seq:             *seq,
                issued_at:       now,
                issued_wall:     wall,
                absolute_expiry: now + lifetime.absolute,
                expires:         now + unused,
            },
        );
        *seq += 1;
        Ok(issued)
    }

    /// The credential for `access_key`, if it exists and has not expired.
    ///
    /// **Not a use.** Call [`Self::touch`] once the request has been verified
    /// with the secret; a lookup that counted as use would let anyone who has
    /// seen an access key keep its credential alive.
    pub fn get(&self, access_key: &str) -> Option<Issued<O, M>> {
        self.get_at(Instant::now(), access_key)
    }

    fn get_at(&self, now: Instant, access_key: &str) -> Option<Issued<O, M>> {
        // The guard is dropped before any removal, which would otherwise wait
        // on the shard lock it holds.
        let live = {
            let entry = self.entries.get(access_key)?;
            (entry.expires > now).then(|| entry.snapshot())
        };
        if live.is_none() {
            // Removed here too, so the next lookup need not check again.
            self.entries.remove_if(access_key, |_, e| e.expires <= now);
        }
        live
    }

    /// Count a use: an idle lifetime starts again, never past the absolute one.
    /// Nothing for a fixed lifetime, and nothing for a credential that has
    /// already expired — use does not revive one.
    pub fn touch(&self, access_key: &str) {
        self.touch_at(Instant::now(), access_key)
    }

    fn touch_at(&self, now: Instant, access_key: &str) {
        if let Some(mut entry) = self.entries.get_mut(access_key)
            && entry.expires > now
            && let Some(idle) = entry.idle
        {
            entry.expires = (now + idle).min(entry.absolute_expiry);
        }
    }

    /// Remove a credential. Returns whether there was one to remove.
    pub fn revoke(&self, access_key: &str) -> bool {
        self.entries.remove(access_key).is_some()
    }

    /// Remove every credential of one owner. How many there were.
    ///
    /// For the case where the owner themselves has stopped being someone this
    /// service issues for — `s32p-admind`'s deprovisioning sweep disabling a
    /// person's keys (companion §10.9) — where leaving a live token behind would
    /// keep working for as long as its idle window, against a document that has
    /// just been refused.
    pub fn revoke_owner(&self, owner: &O) -> usize {
        let doomed: Vec<String> = self
            .entries
            .iter()
            .filter(|e| &e.issued.owner == owner)
            .map(|e| e.key().clone())
            .collect();
        doomed.iter().filter(|key| self.entries.remove(*key).is_some()).count()
    }

    /// Free the memory of expired credentials.
    pub fn sweep(&self) {
        self.sweep_at(Instant::now())
    }

    fn sweep_at(&self, now: Instant) {
        self.entries.retain(|_, e| e.expires > now);
    }

    /// Credentials held, expired ones not yet swept included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Whether `access_key` has the shape of every key this module issues
/// ([`gen_access_key`]): `ASIA` and 16 base32 characters.
///
/// A long-term key must never have it. Then a service can tell a temporary key
/// it no longer holds — one from before a restart, say — from a directory key,
/// without asking the directory.
pub fn is_temporary_access_key(access_key: &str) -> bool {
    access_key.strip_prefix(ACCESS_KEY_PREFIX).is_some_and(|rest| {
        rest.len() == ACCESS_KEY_RAND_CHARS
            && rest.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    })
}

/// `ASIA` and 16 characters of RFC 4648 base32 (A–Z, 2–7) of CSPRNG bytes. Each
/// 5-byte chunk packs into 8 characters with no bit overlap and no padding.
fn gen_access_key() -> String {
    const ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut buf = [0u8; ACCESS_KEY_RAND_BYTES];
    OsRng.fill_bytes(&mut buf);

    let mut out = String::with_capacity(ACCESS_KEY_PREFIX.len() + ACCESS_KEY_RAND_CHARS);
    out.push_str(ACCESS_KEY_PREFIX);

    // 5 bytes → 40 bits → 8 base32 chars. Big-endian accumulator; chars come off
    // in the order: bits 39..35, 34..30, ..., 4..0.
    for chunk in buf.chunks_exact(5) {
        let acc = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        for shift in (0..8).rev() {
            out.push(ALPHA[((acc >> (shift * 5)) & 0x1f) as usize] as char);
        }
    }
    out
}

fn gen_secret_key() -> String {
    crate::keygen::random_url_safe(SECRET_KEY_RAND_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn store(max_active: usize, max_per_owner: Option<usize>) -> EphemeralStore<u32, &'static str> {
        EphemeralStore::new(Limits { max_active, max_per_owner })
    }

    /// A clock the test moves: the store's monotonic and wall clocks at issue.
    struct Clock {
        t0: Instant,
        w0: SystemTime,
    }

    impl Clock {
        fn new() -> Self {
            Self { t0: Instant::now(), w0: SystemTime::now() }
        }

        fn issue(
            &self,
            store: &EphemeralStore<u32, &'static str>,
            at: u64,
            owner: u32,
            lifetime: Lifetime,
        ) -> Result<Issued<u32, &'static str>, StoreFull> {
            store.issue_at(self.t0 + secs(at), self.w0 + secs(at), owner, "meta", lifetime)
        }

        fn at(&self, s: u64) -> Instant {
            self.t0 + secs(s)
        }
    }

    #[test]
    fn a_temporary_access_key_is_known_by_its_shape() {
        for _ in 0..100 {
            assert!(is_temporary_access_key(&gen_access_key()));
        }
        let asia = |rest: String| format!("ASIA{rest}");
        for other in [
            format!("AKIA{}", "A".repeat(16)),
            asia("A".repeat(15)),
            asia("A".repeat(17)),
            asia("a".repeat(16)),
            asia("0".repeat(16)),
            "alice".to_string(),
            String::new(),
        ] {
            assert!(!is_temporary_access_key(&other), "{other}");
        }
    }

    #[test]
    fn access_key_shape() {
        let k = gen_access_key();
        assert!(k.starts_with("ASIA"));
        assert_eq!(k.len(), 4 + ACCESS_KEY_RAND_CHARS);
        // Every random-part char must come from the RFC 4648 base32 alphabet.
        // Anything outside it would mean the encoder ran off the end of `ALPHA`
        // — impossible by construction, pinned so a refactor cannot introduce
        // bias silently.
        for c in k[4..].chars() {
            let ok = c.is_ascii_uppercase() || ('2'..='7').contains(&c);
            assert!(ok, "non-base32 char {c:?} in access key {k:?}");
        }
    }

    #[test]
    fn secret_key_shape() {
        assert_eq!(gen_secret_key().len(), 40);
    }

    #[test]
    fn a_fixed_lifetime_ends_on_time_however_much_it_is_used() {
        let (clock, store) = (Clock::new(), store(8, None));
        let key = clock.issue(&store, 0, 1, Lifetime::fixed(secs(60))).unwrap().access_key;

        store.touch_at(clock.at(50), &key);
        let found = store.get_at(clock.at(59), &key).expect("live until its end");
        assert_eq!(found.expires_at, clock.w0 + secs(60), "use does not move a fixed end");
        assert!(store.get_at(clock.at(60), &key).is_none());
        assert!(store.is_empty(), "an expired credential is removed when looked up");
    }

    #[test]
    fn use_restarts_an_idle_lifetime_but_never_past_the_absolute_one() {
        let (clock, store) = (Clock::new(), store(8, None));
        let key = clock.issue(&store, 0, 1, Lifetime::sliding(secs(10), secs(25))).unwrap();
        assert_eq!(key.expires_at, clock.w0 + secs(10));
        let key = key.access_key;

        store.touch_at(clock.at(8), &key);
        let found = store.get_at(clock.at(17), &key).expect("used at 8, so live until 18");
        assert_eq!(found.expires_at, clock.w0 + secs(18));

        store.touch_at(clock.at(17), &key);
        let found = store.get_at(clock.at(24), &key).expect("capped at 25, not 27");
        assert_eq!(found.expires_at, clock.w0 + secs(25));
        assert_eq!(found.ends_at, clock.w0 + secs(25), "the absolute end never moves");
        assert!(store.get_at(clock.at(25), &key).is_none());
    }

    #[test]
    fn a_lookup_is_not_a_use() {
        let (clock, store) = (Clock::new(), store(8, None));
        let key = clock.issue(&store, 0, 1, Lifetime::sliding(secs(10), secs(60))).unwrap();
        let key = key.access_key;

        assert!(store.get_at(clock.at(9), &key).is_some());
        assert!(store.get_at(clock.at(10), &key).is_none(), "looked up at 9, still ends at 10");
    }

    #[test]
    fn use_does_not_revive_an_expired_credential() {
        let (clock, store) = (Clock::new(), store(8, None));
        let key = clock.issue(&store, 0, 1, Lifetime::sliding(secs(10), secs(60))).unwrap();
        let key = key.access_key;

        store.touch_at(clock.at(11), &key);
        assert!(store.get_at(clock.at(12), &key).is_none());
    }

    #[test]
    fn a_full_store_refuses_to_issue() {
        let (clock, store) = (Clock::new(), store(1, None));
        clock.issue(&store, 0, 1, Lifetime::fixed(secs(60))).unwrap();
        assert_eq!(clock.issue(&store, 1, 2, Lifetime::fixed(secs(60))).unwrap_err(), StoreFull);
    }

    #[test]
    fn a_full_store_frees_expired_credentials_before_refusing() {
        let (clock, store) = (Clock::new(), store(1, None));
        clock.issue(&store, 0, 1, Lifetime::fixed(secs(1))).unwrap();
        clock
            .issue(&store, 2, 2, Lifetime::fixed(secs(60)))
            .expect("the first has expired");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn beyond_an_owners_share_their_oldest_is_retired() {
        let (clock, store) = (Clock::new(), store(8, Some(2)));
        let life = Lifetime::fixed(secs(60));
        // Issued at the same instant: the order still decides which is oldest.
        let first = clock.issue(&store, 0, 1, life).unwrap().access_key;
        let second = clock.issue(&store, 0, 1, life).unwrap().access_key;
        let other = clock.issue(&store, 0, 2, life).unwrap().access_key;
        let third = clock.issue(&store, 0, 1, life).unwrap().access_key;

        assert!(store.get_at(clock.at(1), &first).is_none(), "the owner's oldest");
        for kept in [&second, &third, &other] {
            assert!(store.get_at(clock.at(1), kept).is_some(), "{kept}");
        }
    }

    #[test]
    fn a_share_of_zero_still_lets_the_newest_stand() {
        let (clock, store) = (Clock::new(), store(8, Some(0)));
        let life = Lifetime::fixed(secs(60));
        let first = clock.issue(&store, 0, 1, life).unwrap().access_key;
        let second = clock.issue(&store, 0, 1, life).unwrap().access_key;
        assert!(store.get_at(clock.at(1), &first).is_none());
        assert!(store.get_at(clock.at(1), &second).is_some());
    }

    #[test]
    fn a_revoked_credential_is_gone_at_once() {
        let (clock, store) = (Clock::new(), store(8, None));
        let key = clock.issue(&store, 0, 1, Lifetime::fixed(secs(60))).unwrap().access_key;
        assert!(store.revoke(&key));
        assert!(store.get_at(clock.at(0), &key).is_none());
        assert!(!store.revoke(&key), "nothing left to revoke");
    }

    #[test]
    fn a_sweep_frees_only_the_expired() {
        let (clock, store) = (Clock::new(), store(8, None));
        clock.issue(&store, 0, 1, Lifetime::fixed(secs(1))).unwrap();
        let live = clock.issue(&store, 0, 1, Lifetime::fixed(secs(60))).unwrap().access_key;
        store.sweep_at(clock.at(2));
        assert_eq!(store.len(), 1);
        assert!(store.get_at(clock.at(2), &live).is_some());
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        let (clock, store) = (Clock::new(), store(8, None));
        let issued = clock.issue(&store, 0, 1, Lifetime::fixed(secs(60))).unwrap();
        let shown = format!("{issued:?}");
        assert!(!shown.contains(&issued.secret_key) && shown.contains("<redacted>"), "{shown}");
    }
}
