//! Rate limits: on login, on authentication's directory lookups, and on each
//! uid's authenticated requests (companion §8.3, §8.5).
//!
//! Three limits, deliberately different in kind:
//!
//! - **Per source: a ceiling, refused.** A source past
//!   `auth.rate_limit.per_source.per_minute` is answered `429 too_many_attempts`
//!   with `Retry-After`. Its allowance is spent by every login request, before
//!   its body is even read as a login, and by every failed authentication — an
//!   unknown key, a wrong signature, a skewed clock — but never by one that
//!   succeeds: a login node, or the web UI's host, is one address for many honest
//!   callers. Once it is spent, by logins and failures alike, a request whose key
//!   would be looked up in the directory is refused before the lookup; a portal
//!   token, which needs none, is not ([`crate::auth`]). A source is the peer
//!   address — an IPv6 address by its /64, which a single host holds whole — or,
//!   for a login relayed under a verified signature, the signer's uid. By uid
//!   rather than by key, so that fresh tokens are not fresh allowances; and not
//!   by address, so that the web UI's host is not one source for every person
//!   logging in through the portal.
//! - **Per username: a delay, never a refusal.** Each failed login for a
//!   username doubles the wait before the next one is tried, from
//!   `per_username.base_delay_ms` up to `max_delay_s`, and a success clears it. A
//!   login that arrives early waits, then is tried. Anyone who knows a username
//!   can slow its owner's logins, and nobody can refuse them: a hard block would
//!   be a remote lockout lever against every guessable username (§8.5). One
//!   check starts per window: attempts arriving together each wait for a turn of
//!   their own, so guessing in parallel buys no more checks than guessing in
//!   turn.
//! - **Per uid: a rate and a concurrency, refused.** Every authenticated request,
//!   the reads included, comes out of its uid's `per_uid.per_minute` and holds
//!   one of its `per_uid.concurrent` places while it runs, waiting up to
//!   [`PLACE_WAIT`] for one; past either it is `429 too_many_requests` with
//!   `Retry-After`. A refusal and not a delay: only the uid's own credentials
//!   spend it, so it is no lever against anyone else, and a delay would hold
//!   open the very connections a flood is made of. A key change gives its place
//!   back before it waits out a password delay ([`Place`]).
//!
//! Waiting holds a connection, so at most [`MAX_WAITING`] logins wait at once,
//! and at most [`MAX_WAITING_PER_SOURCE`] of them from one address; one more is
//! refused as `overloaded`.
//!
//! Usernames are compared case-folded: a directory may accept `Alice` for
//! `alice`, and a failure under one spelling must slow the other.
//!
//! Every table is bounded by [`MAX_TRACKED`]. An entry that no longer changes
//! anything — a full allowance, failures long past, a uid with nothing in flight
//! — is forgotten first, then the stalest. Spraying invented usernames or
//! addresses costs memory up to that constant, and after it wears down only the
//! oldest entries.

use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use http::{HeaderValue, header::RETRY_AFTER};
use s32p_api::ErrorCode;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use crate::{
    auth::{self, Authenticated},
    config::{RateLimitConfig, UidLimit},
    login::retry_after_secs,
};

/// Logins waiting out a username's delay at once, across every username.
/// Well below the connection cap, so waiting logins cannot crowd out everything
/// else.
pub const MAX_WAITING: usize = 32;

/// Of those, the places one address may hold: an address holding every place
/// would have every slowed login refused. A relaying agent is not held to it; it
/// speaks for everyone behind it.
pub const MAX_WAITING_PER_SOURCE: usize = 4;

/// Entries per table.
const MAX_TRACKED: usize = 65_536;

/// A username's failures are forgotten this long after the last one. Longer
/// than any delay can be, so forgetting never shortens a wait in progress.
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

/// How long a request waits for a place among its uid's requests in flight: as
/// long as authentication waits for a lookup slot. A page's burst of calls fits;
/// a flood turns into quick refusals.
pub const PLACE_WAIT: Duration = Duration::from_secs(2);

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
    base_delay:        Duration,
    max_delay:         Duration,
    per_minute:        f64,
    usernames:         Mutex<HashMap<String, Failures>>,
    sources:           Mutex<HashMap<SourceKey, Allowance>>,
    waiting:           Semaphore,
    /// How many of the waiting places each address holds.
    waiting_by_source: Mutex<HashMap<SourceKey, usize>>,
    capacity:          usize,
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
            waiting_by_source: Mutex::new(HashMap::new()),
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
        take(&mut lock(&self.sources), source, self.per_minute, self.capacity, true)
    }

    /// Whether `source` has a request left in its allowance, without taking it.
    ///
    /// What authentication asks before a directory lookup, spending the
    /// allowance only if the request then fails (companion §8.3).
    pub fn allows(&self, source: &SourceKey) -> Result<(), Duration> {
        take(&mut lock(&self.sources), source, self.per_minute, self.capacity, false)
    }

    /// Wait for the turn of a password check for `username`, and claim it.
    ///
    /// One check starts per window: a turn comes once the delay after the
    /// username's last claimed turn has passed, and claiming it counts as a
    /// failure until [`Turn::succeeded`] says otherwise. Attempts arriving
    /// together each wait for a window of their own, so guessing in parallel
    /// buys no more checks than guessing in turn. Waiting takes a place — at most
    /// [`MAX_WAITING`] across every username, [`MAX_WAITING_PER_SOURCE`] of them
    /// one address's — and without a delay to wait out, none is needed.
    pub async fn wait_turn(
        &self,
        username: &str,
        source: &SourceKey,
    ) -> Result<Turn<'_>, TooManyWaiting> {
        let key = fold(username);
        let started = Instant::now();
        let mut place = None;
        loop {
            let now = Instant::now();
            let Some(until) = self.claim(&key, now) else {
                return Ok(Turn { limits: self, key, waited: now - started, settled: false });
            };
            if place.is_none() {
                place = Some(self.waiting_place(source)?);
            }
            tokio::time::sleep_until(until).await;
        }
    }

    /// Claim `key`'s turn if it has come, as a failure until told otherwise, or
    /// say when it comes.
    fn claim(&self, key: &str, now: Instant) -> Option<Instant> {
        let mut usernames = lock(&self.usernames);
        if let Some(failures) = usernames.get(key)
            && now < failures.last + FORGET_AFTER
        {
            let until = failures.last + self.delay(failures.count);
            if until > now {
                return Some(until);
            }
        }
        if !usernames.contains_key(key) && usernames.len() >= self.capacity {
            usernames.retain(|_, f| now < f.last + FORGET_AFTER);
            evict_stalest(&mut usernames, self.capacity, |f| f.last);
        }
        let failures =
            usernames.entry(key.to_string()).or_insert(Failures { count: 0, last: now });
        if now >= failures.last + FORGET_AFTER {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
        None
    }

    /// A claimed turn whose check reached no verdict: it was no failure.
    fn unclaim(&self, key: &str) {
        let mut usernames = lock(&self.usernames);
        if let Some(failures) = usernames.get_mut(key) {
            failures.count = failures.count.saturating_sub(1);
            if failures.count == 0 {
                usernames.remove(key);
            }
        }
    }

    /// A place to wait for a turn in, if one is free to `source`.
    fn waiting_place(&self, source: &SourceKey) -> Result<WaitingPlace<'_>, TooManyWaiting> {
        let permit = self.waiting.try_acquire().map_err(|_| TooManyWaiting)?;
        // A relaying agent speaks for everyone behind it — every portal login is
        // the web UI's — and limits its own clients at its edge.
        let source = matches!(source, SourceKey::Address(_)).then(|| source.clone());
        if let Some(source) = &source {
            let mut held = lock(&self.waiting_by_source);
            let count = held.entry(source.clone()).or_insert(0);
            if *count >= MAX_WAITING_PER_SOURCE {
                return Err(TooManyWaiting);
            }
            *count += 1;
        }
        Ok(WaitingPlace { limits: self, source, _permit: permit })
    }

    /// How many attempts wait for a turn now.
    #[cfg(test)]
    pub fn waiting_now(&self) -> usize {
        MAX_WAITING - self.waiting.available_permits()
    }

    /// The wait after `failures` failures.
    fn delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let factor = 1u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }
}

/// A claimed turn for a password check ([`RateLimits::wait_turn`]), a failure
/// until it is settled. Dropped unsettled — the check reached no verdict, as
/// when the directory could not answer — it is no failure.
pub struct Turn<'a> {
    limits:     &'a RateLimits,
    key:        String,
    /// How long the attempt waited for it.
    pub waited: Duration,
    settled:    bool,
}

impl Turn<'_> {
    /// The password was wrong: the claim stays a failure.
    pub fn failed(mut self) {
        self.settled = true;
    }

    /// The password was right: no delay any more.
    pub fn succeeded(mut self) {
        self.settled = true;
        lock(&self.limits.usernames).remove(&self.key);
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.limits.unclaim(&self.key);
        }
    }
}

/// A place among the attempts waiting for a turn, and the address holding it.
struct WaitingPlace<'a> {
    limits:  &'a RateLimits,
    source:  Option<SourceKey>,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl Drop for WaitingPlace<'_> {
    fn drop(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let mut held = lock(&self.limits.waiting_by_source);
        if let Some(count) = held.get_mut(source) {
            *count -= 1;
            if *count == 0 {
                held.remove(source);
            }
        }
    }
}

/// A request's place among its uid's requests in flight ([`per_uid`]), which a
/// handler gives back before waiting out a password delay.
///
/// The wait says nothing about how much the uid asks of the service, and a place
/// held through it would let anyone who slows a username down fill its owner's
/// places, and so refuse the owner's other requests (companion §8.3).
#[derive(Clone)]
pub struct Place(Arc<Mutex<Option<OwnedSemaphorePermit>>>);

impl Place {
    pub fn release(&self) {
        lock(&self.0).take();
    }
}

/// Marks a response refused because its source is already throttled, so that the
/// request log writes it at `debug`: a source flooding the service does not flood
/// the log as well (companion §8.3).
#[derive(Clone, Copy, Debug)]
pub struct Throttled;

/// No place among a uid's requests in flight came free in time.
#[derive(Debug, PartialEq, Eq)]
pub struct Busy;

/// The per-uid limits on authenticated requests: a rate, and a number in flight
/// at once.
pub struct UidLimits {
    per_minute: f64,
    concurrent: usize,
    allowances: Mutex<HashMap<u32, Allowance>>,
    /// Each uid's places. A semaphore referenced from nowhere else has nothing in
    /// flight and nothing waiting.
    running:    Mutex<HashMap<u32, Arc<Semaphore>>>,
    capacity:   usize,
}

impl UidLimits {
    pub fn new(cfg: &UidLimit) -> Self {
        Self::with_capacity(cfg, MAX_TRACKED)
    }

    fn with_capacity(cfg: &UidLimit, capacity: usize) -> Self {
        Self {
            per_minute: f64::from(cfg.per_minute),
            concurrent: cfg.concurrent,
            allowances: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// Take one request from `uid`'s allowance, or say how long until there is
    /// one to take.
    pub fn admit(&self, uid: u32) -> Result<(), Duration> {
        take(&mut lock(&self.allowances), &uid, self.per_minute, self.capacity, true)
    }

    /// A place among `uid`'s requests in flight, held until it is dropped, and
    /// waited for up to [`PLACE_WAIT`].
    pub async fn place(&self, uid: u32) -> Result<OwnedSemaphorePermit, Busy> {
        let places = {
            let mut running = lock(&self.running);
            if !running.contains_key(&uid) && running.len() >= self.capacity {
                // The connection cap keeps the uids in flight far below this.
                running.retain(|_, places| Arc::strong_count(places) > 1);
            }
            let places =
                running.entry(uid).or_insert_with(|| Arc::new(Semaphore::new(self.concurrent)));
            Arc::clone(places)
        };
        match tokio::time::timeout(PLACE_WAIT, places.acquire_owned()).await {
            Ok(place) => Ok(place.expect("the semaphore is never closed")),
            Err(_) => Err(Busy),
        }
    }

    /// How many of `uid`'s requests hold a place now.
    #[cfg(test)]
    pub fn in_flight(&self, uid: u32) -> usize {
        lock(&self.running)
            .get(&uid)
            .map_or(0, |places| self.concurrent - places.available_permits())
    }
}

/// The per-uid limits, over every authenticated route and behind authentication,
/// which names the uid: `429 too_many_requests` with `Retry-After` past the rate,
/// or when no place among the uid's requests in flight comes free in time.
pub async fn per_uid(
    State(limits): State<Arc<UidLimits>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(who) = request.extensions().get::<Authenticated>().cloned() else {
        // Authentication always names the caller. Refused rather than served
        // unlimited, should that ever stop being so.
        tracing::error!("the per-uid limits were reached without an authenticated caller");
        return auth::reply(ErrorCode::Internal);
    };
    if let Err(retry) = limits.admit(who.uid) {
        return too_many_requests(&who, retry, "over its per-minute allowance");
    }
    let Ok(permit) = limits.place(who.uid).await else {
        return too_many_requests(&who, Duration::from_secs(1), "no place in flight came free");
    };
    // Held here until the request is answered, unless its handler gives it back
    // first: the handler's copy may be dropped with the request's extensions.
    let place = Place(Arc::new(Mutex::new(Some(permit))));
    request.extensions_mut().insert(place.clone());
    let response = next.run(request).await;
    drop(place);
    response
}

fn too_many_requests(who: &Authenticated, retry: Duration, reason: &str) -> Response {
    tracing::debug!(uid = who.uid, access_key = %who.access_key, reason, "request refused");
    let mut response = auth::reply(ErrorCode::TooManyRequests);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs(retry)));
    response
}

/// One request from `key`'s allowance of `per_minute`, refilling continuously —
/// taken if `spend`, only looked at otherwise — or how long until there is one.
///
/// Refilling continuously means a key that has spent its allowance gets one more
/// request every `60 / per_minute` seconds, not all of them back at the top of
/// the minute.
fn take<K: Clone + Eq + Hash>(
    allowances: &mut HashMap<K, Allowance>,
    key: &K,
    per_minute: f64,
    capacity: usize,
    spend: bool,
) -> Result<(), Duration> {
    let now = Instant::now();
    let per_second = per_minute / 60.0;
    let refilled =
        |a: &Allowance| (a.tokens + (now - a.updated).as_secs_f64() * per_second).min(per_minute);

    if !allowances.contains_key(key) {
        if !spend {
            // A full allowance: nothing to record.
            return Ok(());
        }
        if allowances.len() >= capacity {
            // A full allowance is what a forgotten key gets anyway.
            allowances.retain(|_, a| refilled(a) < per_minute);
            evict_stalest(allowances, capacity, |a| a.updated);
        }
    }
    let allowance = allowances
        .entry(key.clone())
        .or_insert(Allowance { tokens: per_minute, updated: now });
    allowance.tokens = refilled(allowance);
    allowance.updated = now;
    if allowance.tokens < 1.0 {
        return Err(Duration::from_secs_f64((1.0 - allowance.tokens) / per_second));
    }
    if spend {
        allowance.tokens -= 1.0;
    }
    Ok(())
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
    use crate::config::{SourceLimit, UidLimit, UsernameLimit};

    fn config(per_minute: u32) -> RateLimitConfig {
        RateLimitConfig {
            per_username: UsernameLimit { base_delay_ms: 500, max_delay_s: 30 },
            per_source:   SourceLimit { per_minute },
            per_uid:      UidLimit::default(),
        }
    }

    fn uid_limits(per_minute: u32, concurrent: usize) -> UidLimits {
        UidLimits::new(&UidLimit { per_minute, concurrent })
    }

    fn limits() -> RateLimits {
        RateLimits::new(&config(60))
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Where the test attempts come from: an address holding no places.
    const HERE: SourceKey = SourceKey::Unknown;

    /// A wrong password for `username`, once its turn has come.
    async fn failed(limits: &RateLimits, username: &str) {
        limits.wait_turn(username, &HERE).await.expect("a turn").failed();
    }

    /// How long an attempt for `username` waits for its turn, which it then
    /// leaves without a verdict.
    async fn waited(limits: &RateLimits, username: &str) -> Duration {
        limits.wait_turn(username, &HERE).await.expect("a turn").waited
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
            failed(&limits, "alice").await;
        }
        let started = Instant::now();
        assert_eq!(waited(&limits, "alice").await, ms(2000));
        assert_eq!(started.elapsed(), ms(2000));
        assert_eq!(waited(&limits, "bob").await, Duration::ZERO, "only that username");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_counts_from_the_last_failure() {
        let limits = limits();
        failed(&limits, "alice").await;
        tokio::time::advance(ms(400)).await;
        assert_eq!(waited(&limits, "alice").await, ms(100));
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_clears_the_delay() {
        let limits = limits();
        for _ in 0..5 {
            failed(&limits, "alice").await;
        }
        limits.wait_turn("alice", &HERE).await.unwrap().succeeded();
        assert_eq!(waited(&limits, "alice").await, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn spellings_of_one_username_share_its_delay() {
        let limits = limits();
        failed(&limits, "Alice").await;
        let turn = limits.wait_turn("ALICE", &HERE).await.unwrap();
        assert_eq!(turn.waited, ms(500));
        turn.succeeded();
        assert_eq!(waited(&limits, "alice").await, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_forgotten_after_a_quiet_spell() {
        let limits = limits();
        for _ in 0..5 {
            failed(&limits, "alice").await;
        }
        tokio::time::advance(FORGET_AFTER).await;
        assert_eq!(waited(&limits, "alice").await, Duration::ZERO);
        failed(&limits, "alice").await;
        assert_eq!(waited(&limits, "alice").await, ms(500), "the count starts again");
    }

    #[tokio::test(start_paused = true)]
    async fn at_most_so_many_logins_wait_at_once() {
        let limits = Arc::new(limits());
        failed(&limits, "alice").await;
        for _ in 0..MAX_WAITING {
            let limits = Arc::clone(&limits);
            tokio::spawn(async move { limits.wait_turn("alice", &HERE).await.map(|_| ()) });
        }
        for _ in 0..100_000 {
            if limits.waiting.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(limits.waiting.available_permits(), 0, "the spawned logins must be waiting");

        assert!(matches!(limits.wait_turn("alice", &HERE).await, Err(TooManyWaiting)));
        assert_eq!(waited(&limits, "bob").await, Duration::ZERO, "no delay needs no place");
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_at_once_start_one_check_per_window() {
        let limits = Arc::new(limits());
        failed(&limits, "alice").await;
        let started = Instant::now();
        let attempts: Vec<_> = (0..3)
            .map(|_| {
                let limits = Arc::clone(&limits);
                tokio::spawn(async move {
                    let turn = limits.wait_turn("alice", &HERE).await.unwrap();
                    let at = Instant::now();
                    turn.failed();
                    at
                })
            })
            .collect();
        let mut started_at = Vec::new();
        for attempt in attempts {
            started_at.push(attempt.await.unwrap() - started);
        }
        started_at.sort();
        assert_eq!(started_at, [ms(500), ms(1500), ms(3500)], "each after the last one's delay");
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_without_a_verdict_is_no_failure() {
        let limits = limits();
        drop(limits.wait_turn("alice", &HERE).await.unwrap());
        assert_eq!(waited(&limits, "alice").await, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn one_address_holds_at_most_so_many_waiting_places() {
        let limits = Arc::new(limits());
        failed(&limits, "alice").await;
        let here = SourceKey::Address("10.0.0.7".parse().unwrap());
        for _ in 0..MAX_WAITING_PER_SOURCE {
            let (limits, here) = (Arc::clone(&limits), here.clone());
            tokio::spawn(async move { limits.wait_turn("alice", &here).await.map(|_| ()) });
        }
        for _ in 0..100_000 {
            if limits.waiting_now() == MAX_WAITING_PER_SOURCE {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(limits.waiting_now(), MAX_WAITING_PER_SOURCE, "the spawned logins must wait");

        assert!(matches!(limits.wait_turn("alice", &here).await, Err(TooManyWaiting)));
        let elsewhere = SourceKey::Address("10.0.0.8".parse().unwrap());
        assert!(limits.wait_turn("alice", &elsewhere).await.is_ok(), "another address waits");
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

        failed(&limits, "a").await;
        tokio::time::advance(ms(1)).await;
        failed(&limits, "b").await;
        tokio::time::advance(ms(1)).await;
        failed(&limits, "c").await;
        let usernames: HashSet<String> = lock(&limits.usernames).keys().cloned().collect();
        assert_eq!(usernames, HashSet::from(["b".to_string(), "c".to_string()]));
    }

    #[tokio::test(start_paused = true)]
    async fn looking_at_a_sources_allowance_spends_none_of_it() {
        let limits = RateLimits::new(&config(2));
        let source = SourceKey::Address("10.0.0.7".parse().unwrap());
        for _ in 0..10 {
            assert_eq!(limits.allows(&source), Ok(()));
        }
        assert!(lock(&limits.sources).is_empty(), "a full allowance is not even recorded");

        limits.admit(&source).unwrap();
        limits.admit(&source).unwrap();
        assert_eq!(limits.allows(&source), Err(ms(30_000)), "spent, and told when it refills");
        assert_eq!(limits.admit(&source), Err(ms(30_000)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_uid_past_its_rate_is_told_how_long_to_wait() {
        let limits = uid_limits(120, 4);
        for _ in 0..120 {
            assert_eq!(limits.admit(4242), Ok(()));
        }
        assert_eq!(limits.admit(4242), Err(ms(500)));
        assert_eq!(limits.admit(4343), Ok(()), "another uid has an allowance of its own");
    }

    #[tokio::test(start_paused = true)]
    async fn a_uid_waits_for_a_place_and_is_refused_if_none_comes_free() {
        let limits = uid_limits(120, 2);
        let first = limits.place(4242).await.unwrap();
        let _second = limits.place(4242).await.unwrap();
        assert_eq!(limits.in_flight(4242), 2);

        let started = Instant::now();
        assert_eq!(limits.place(4242).await.err(), Some(Busy));
        assert_eq!(started.elapsed(), PLACE_WAIT, "waited for one first");
        assert!(limits.place(4343).await.is_ok(), "another uid has places of its own");

        drop(first);
        assert!(limits.place(4242).await.is_ok(), "a place given back is taken again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_forgets_only_uids_with_nothing_in_flight() {
        let limits = UidLimits::with_capacity(&UidLimit { per_minute: 120, concurrent: 1 }, 2);
        let held = limits.place(1).await.unwrap();
        drop(limits.place(2).await.unwrap());
        let _third = limits.place(3).await.unwrap();

        let uids: HashSet<u32> = lock(&limits.running).keys().copied().collect();
        assert_eq!(uids, HashSet::from([1, 3]));
        assert!(
            tokio::time::timeout(ms(10), limits.place(1)).await.is_err(),
            "uid 1's place is still held, so its semaphore was kept"
        );
        drop(held);
    }
}
