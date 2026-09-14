//! Rate limits on login (companion §8.3, §8.5).
//!
//! Two limits, deliberately different in kind:
//!
//! - **Per source: a ceiling, refused.** A source past
//!   `auth.rate_limit.per_source.per_minute` login requests is answered
//!   `429 too_many_attempts` with `Retry-After`, before its body is even read as
//!   a login. A source is the peer address — an IPv6 address by its /64, which a
//!   single host holds whole — or, for a login relayed under a verified
//!   signature, the signer's uid. By uid rather than by key, so that fresh tokens
//!   are not fresh allowances; and not by address, so that the web UI's host is
//!   not one source for every person logging in through the portal.
//! - **Per username: a delay, never a refusal.** Each failed login for a
//!   username doubles the wait before the next one is tried, from
//!   `per_username.base_delay_ms` up to `max_delay_s`, and a success clears it. A
//!   login that arrives early waits, then is tried. Anyone who knows a username
//!   can slow its owner's logins, and nobody can refuse them: a hard block would
//!   be a remote lockout lever against every guessable username (§8.5).
//!
//! Waiting holds a connection, so at most [`MAX_WAITING`] logins wait at once,
//! and one more is refused as `overloaded` — which is about the service, not
//! about that caller or that username.
//!
//! Usernames are compared case-folded: a directory may accept `Alice` for
//! `alice`, and a failure under one spelling must slow the other.
//!
//! Both tables are bounded by [`MAX_TRACKED`]. An entry that no longer changes
//! anything — a full allowance, failures long past — is forgotten first, then the
//! stalest. Spraying invented usernames or addresses costs memory up to that
//! constant, and after it wears down only the oldest entries.

use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{sync::Semaphore, time::Instant};

use crate::config::RateLimitConfig;

/// Logins waiting out a username's delay at once, across every username.
/// Well below the connection cap, so waiting logins cannot crowd out everything
/// else.
pub const MAX_WAITING: usize = 32;

/// Entries per table.
const MAX_TRACKED: usize = 65_536;

/// A username's failures are forgotten this long after the last one. Longer
/// than any delay can be, so forgetting never shortens a wait in progress.
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

/// Whose allowance a login request comes out of.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SourceKey {
    /// The verified signer of a relayed login.
    Agent(u32),
    /// An IPv4 address, or the /64 of an IPv6 one.
    Address(IpAddr),
    /// No peer address. Only in tests, where there is no socket.
    Unknown,
}

impl SourceKey {
    pub fn peer(address: Option<IpAddr>) -> Self {
        match address {
            Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::Address(IpAddr::V4(v4)),
                None => {
                    let s = v6.segments();
                    Self::Address(IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)))
                }
            },
            Some(v4) => Self::Address(v4),
            None => Self::Unknown,
        }
    }
}

/// Every waiting place is taken.
#[derive(Debug, PartialEq, Eq)]
pub struct TooManyWaiting;

struct Failures {
    count: u32,
    last:  Instant,
}

struct Allowance {
    tokens:  f64,
    updated: Instant,
}

pub struct RateLimits {
    base_delay: Duration,
    max_delay:  Duration,
    per_minute: f64,
    usernames:  Mutex<HashMap<String, Failures>>,
    sources:    Mutex<HashMap<SourceKey, Allowance>>,
    waiting:    Semaphore,
    capacity:   usize,
}

impl RateLimits {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        Self::with_capacity(cfg, MAX_TRACKED)
    }

    fn with_capacity(cfg: &RateLimitConfig, capacity: usize) -> Self {
        Self {
            base_delay: Duration::from_millis(cfg.per_username.base_delay_ms),
            max_delay: Duration::from_secs(cfg.per_username.max_delay_s),
            per_minute: f64::from(cfg.per_source.per_minute),
            usernames: Mutex::new(HashMap::new()),
            sources: Mutex::new(HashMap::new()),
            waiting: Semaphore::new(MAX_WAITING),
            capacity,
        }
    }

    /// Take one request from `source`'s allowance, or say how long until there
    /// is one to take.
    ///
    /// The allowance is `per_minute` requests, refilling continuously, so a
    /// source that has spent it gets one more request every `60 / per_minute`
    /// seconds rather than all of them back at the top of the minute.
    pub fn admit(&self, source: &SourceKey) -> Result<(), Duration> {
        let now = Instant::now();
        let per_second = self.per_minute / 60.0;
        let refilled = |a: &Allowance| {
            (a.tokens + (now - a.updated).as_secs_f64() * per_second).min(self.per_minute)
        };

        let mut sources = lock(&self.sources);
        if !sources.contains_key(source) && sources.len() >= self.capacity {
            // A full allowance is what a forgotten source gets anyway.
            sources.retain(|_, a| refilled(a) < self.per_minute);
            evict_stalest(&mut sources, self.capacity, |a| a.updated);
        }
        let allowance = sources
            .entry(source.clone())
            .or_insert(Allowance { tokens: self.per_minute, updated: now });
        allowance.tokens = refilled(allowance);
        allowance.updated = now;
        if allowance.tokens >= 1.0 {
            allowance.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - allowance.tokens) / per_second))
        }
    }

    /// Wait until a login for `username` may be tried, and say how long that
    /// was. Without a delay to wait out, no waiting place is needed.
    pub async fn wait_turn(&self, username: &str) -> Result<Duration, TooManyWaiting> {
        let now = Instant::now();
        let Some(until) = self.not_before(username, now) else {
            return Ok(Duration::ZERO);
        };
        let _place = self.waiting.try_acquire().map_err(|_| TooManyWaiting)?;
        tokio::time::sleep_until(until).await;
        Ok(until - now)
    }

    /// A login for `username` failed: the next one waits longer.
    pub fn failed(&self, username: &str) {
        let now = Instant::now();
        let key = fold(username);
        let mut usernames = lock(&self.usernames);
        if !usernames.contains_key(&key) && usernames.len() >= self.capacity {
            usernames.retain(|_, f| now < f.last + FORGET_AFTER);
            evict_stalest(&mut usernames, self.capacity, |f| f.last);
        }
        let failures = usernames.entry(key).or_insert(Failures { count: 0, last: now });
        if now >= failures.last + FORGET_AFTER {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
    }

    /// A login for `username` got past its password: no delay any more.
    pub fn succeeded(&self, username: &str) {
        lock(&self.usernames).remove(&fold(username));
    }

    /// The wait after `failures` failures.
    fn delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let factor = 1u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }

    /// When a login for `username` may next be tried, if not now.
    fn not_before(&self, username: &str, now: Instant) -> Option<Instant> {
        let usernames = lock(&self.usernames);
        let failures = usernames.get(&fold(username))?;
        if now >= failures.last + FORGET_AFTER {
            return None;
        }
        Some(failures.last + self.delay(failures.count)).filter(|until| *until > now)
    }
}

fn fold(username: &str) -> String {
    username.to_ascii_lowercase()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remove the stalest entries until there is room for one more.
fn evict_stalest<K: Clone + Eq + Hash, V>(
    map: &mut HashMap<K, V>,
    capacity: usize,
    at: impl Fn(&V) -> Instant,
) {
    while map.len() >= capacity {
        let Some(stalest) = map.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| k.clone()) else {
            return;
        };
        map.remove(&stalest);
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Arc};

    use super::*;
    use crate::config::{SourceLimit, UsernameLimit};

    fn config(per_minute: u32) -> RateLimitConfig {
        RateLimitConfig {
            per_username: UsernameLimit { base_delay_ms: 500, max_delay_s: 30 },
            per_source:   SourceLimit { per_minute },
        }
    }

    fn limits() -> RateLimits {
        RateLimits::new(&config(60))
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn the_delay_doubles_from_the_base_up_to_the_ceiling() {
        let limits = limits();
        let delays: Vec<Duration> = (0..=8).map(|n| limits.delay(n)).collect();
        let expected = [0, 500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000].map(ms);
        assert_eq!(delays, expected);
        assert_eq!(limits.delay(u32::MAX), Duration::from_secs(30), "and never overflows");
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_after_failures_waits_and_is_then_tried() {
        let limits = limits();
        for _ in 0..3 {
            limits.failed("alice");
        }
        let started = Instant::now();
        assert_eq!(limits.wait_turn("alice").await, Ok(ms(2000)));
        assert_eq!(started.elapsed(), ms(2000));
        assert_eq!(limits.wait_turn("bob").await, Ok(Duration::ZERO), "only that username");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_counts_from_the_last_failure() {
        let limits = limits();
        limits.failed("alice");
        tokio::time::advance(ms(400)).await;
        assert_eq!(limits.wait_turn("alice").await, Ok(ms(100)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_clears_the_delay() {
        let limits = limits();
        for _ in 0..5 {
            limits.failed("alice");
        }
        limits.succeeded("alice");
        assert_eq!(limits.wait_turn("alice").await, Ok(Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn spellings_of_one_username_share_its_delay() {
        let limits = limits();
        limits.failed("Alice");
        assert_eq!(limits.wait_turn("ALICE").await, Ok(ms(500)));
        limits.succeeded("alice");
        assert_eq!(limits.wait_turn("Alice").await, Ok(Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_forgotten_after_a_quiet_spell() {
        let limits = limits();
        for _ in 0..5 {
            limits.failed("alice");
        }
        tokio::time::advance(FORGET_AFTER).await;
        assert_eq!(limits.wait_turn("alice").await, Ok(Duration::ZERO));
        limits.failed("alice");
        assert_eq!(limits.wait_turn("alice").await, Ok(ms(500)), "the count starts again");
    }

    #[tokio::test(start_paused = true)]
    async fn at_most_so_many_logins_wait_at_once() {
        let limits = Arc::new(limits());
        limits.failed("alice");
        for _ in 0..MAX_WAITING {
            let limits = Arc::clone(&limits);
            tokio::spawn(async move { limits.wait_turn("alice").await });
        }
        for _ in 0..100_000 {
            if limits.waiting.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(limits.waiting.available_permits(), 0, "the spawned logins must be waiting");

        assert_eq!(limits.wait_turn("alice").await, Err(TooManyWaiting));
        assert_eq!(limits.wait_turn("bob").await, Ok(Duration::ZERO), "no delay needs no place");
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_past_its_ceiling_is_told_how_long_to_wait() {
        let limits = limits();
        let source = SourceKey::Address("10.0.0.7".parse().unwrap());
        for _ in 0..60 {
            assert_eq!(limits.admit(&source), Ok(()));
        }
        assert_eq!(limits.admit(&source), Err(ms(1000)), "one request a second refills");
        let other = SourceKey::Address("10.0.0.8".parse().unwrap());
        assert_eq!(limits.admit(&other), Ok(()), "another source is not affected");

        tokio::time::advance(ms(1000)).await;
        assert_eq!(limits.admit(&source), Ok(()));
        assert!(limits.admit(&source).is_err());
    }

    #[test]
    fn an_ipv6_host_is_one_source_whatever_its_interface_id() {
        let peer = |a: &str| SourceKey::peer(Some(a.parse().unwrap()));
        assert_eq!(peer("2001:db8:1:2::7"), peer("2001:db8:1:2:ffff:0:0:1"));
        assert_ne!(peer("2001:db8:1:2::7"), peer("2001:db8:1:3::7"));
        assert_eq!(peer("::ffff:10.0.0.7"), peer("10.0.0.7"), "a mapped IPv4 address is IPv4");
        assert_ne!(peer("10.0.0.7"), peer("10.0.0.8"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_forgets_what_changes_nothing_then_the_stalest() {
        let limits = RateLimits::with_capacity(&config(60), 2);

        limits.admit(&SourceKey::Agent(1)).unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        limits.admit(&SourceKey::Agent(2)).unwrap();
        limits.admit(&SourceKey::Agent(3)).unwrap();
        let sources: HashSet<SourceKey> = lock(&limits.sources).keys().cloned().collect();
        assert_eq!(sources, HashSet::from([SourceKey::Agent(2), SourceKey::Agent(3)]));

        limits.failed("a");
        tokio::time::advance(ms(1)).await;
        limits.failed("b");
        tokio::time::advance(ms(1)).await;
        limits.failed("c");
        let usernames: HashSet<String> = lock(&limits.usernames).keys().cloned().collect();
        assert_eq!(usernames, HashSet::from(["b".to_string(), "c".to_string()]));
    }
}
