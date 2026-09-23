//! The edge rate limit in front of the login relay (design §4.1, §9).
//!
//! `admind` runs the authoritative limits — it is the one that binds against
//! LDAP, and it sees the CLI's logins as well as the portal's. This is the
//! first line, and it exists so that a browser loop, or a script pointed at the
//! login form, does not become a flood of binds.
//!
//! Two shapes, for two different things:
//!
//! - **Per username: a delay that grows, never a refusal.** A username whose
//!   attempts have failed waits longer each time, up to a ceiling. It is never
//!   blocked, because a block keyed on a username is a lockout anybody could
//!   trigger against anybody by typing their name wrongly enough.
//! - **Per source: a ceiling.** An address that asks for more logins than a
//!   person could is refused with `Retry-After`, which is about the sender and
//!   not about any account.

use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Duration};

use tokio::time::Instant;

use crate::config::EdgeRateLimit;

/// How many usernames and how many addresses are tracked at once.
///
/// When the table is full this limiter stops tracking rather than refusing:
/// it is the first line and not the authoritative one, and letting a request
/// reach `admind` — which has the real limit, keyed the same way — is better
/// than refusing people because an attacker sent many distinct usernames.
const MAX_TRACKED: usize = 50_000;

/// How long a username's failures are remembered once it stops failing.
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

/// The window a source's allowance is counted over.
const SOURCE_WINDOW: Duration = Duration::from_secs(60);

pub struct Edge {
    usernames:       Mutex<HashMap<String, Failures>>,
    sources:         Mutex<HashMap<IpAddr, Window>>,
    base:            Duration,
    max_delay:       Duration,
    per_minute:      u32,
    source_max_wait: Duration,
}

struct Failures {
    count: u32,
    last:  Instant,
}

struct Window {
    count:   u32,
    started: Instant,
}

/// What the source limit says about a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Over the ceiling; wait this long, in seconds.
    Refuse {
        retry_after_secs: u64,
    },
}

impl Edge {
    pub fn new(cfg: &EdgeRateLimit) -> Self {
        Self {
            usernames:       Mutex::new(HashMap::new()),
            sources:         Mutex::new(HashMap::new()),
            base:            Duration::from_millis(cfg.per_username.base_delay_ms),
            max_delay:       Duration::from_secs(cfg.per_username.max_delay_s),
            per_minute:      cfg.per_source.per_minute,
            source_max_wait: Duration::from_secs(cfg.per_source.max_delay_s),
        }
    }

    /// Count one login attempt from `source`, and say whether it may proceed.
    pub fn admit_source(&self, source: IpAddr) -> Verdict {
        let now = Instant::now();
        let mut sources = self.sources.lock().expect("the limiter is never poisoned");
        if sources.len() >= MAX_TRACKED && !sources.contains_key(&source) {
            sources.retain(|_, window| now.duration_since(window.started) < SOURCE_WINDOW);
            if sources.len() >= MAX_TRACKED {
                return Verdict::Allow;
            }
        }
        let window = sources.entry(source).or_insert(Window { count: 0, started: now });
        if now.duration_since(window.started) >= SOURCE_WINDOW {
            *window = Window { count: 0, started: now };
        }
        if window.count >= self.per_minute {
            let left = SOURCE_WINDOW.saturating_sub(now.duration_since(window.started));
            let wait = left.min(self.source_max_wait).max(Duration::from_secs(1));
            return Verdict::Refuse { retry_after_secs: wait.as_secs() };
        }
        window.count += 1;
        Verdict::Allow
    }

    /// How long this username's next attempt waits before it is relayed.
    ///
    /// Zero for a username that has not been failing. Doubling from
    /// `base_delay_ms` for one that has, to `max_delay_s` and no further.
    pub fn delay_for(&self, username: &str) -> Duration {
        let now = Instant::now();
        let usernames = self.usernames.lock().expect("the limiter is never poisoned");
        let Some(failures) = usernames.get(&key(username)) else {
            return Duration::ZERO;
        };
        if now.duration_since(failures.last) >= FORGET_AFTER {
            return Duration::ZERO;
        }
        // `1 << 30` is already far beyond the ceiling; saturating keeps a very
        // patient attacker from wrapping the shift.
        let doubling =
            1u32.checked_shl(failures.count.saturating_sub(1).min(30)).unwrap_or(u32::MAX);
        self.base.saturating_mul(doubling).min(self.max_delay)
    }

    pub fn note_failure(&self, username: &str) {
        let now = Instant::now();
        let mut usernames = self.usernames.lock().expect("the limiter is never poisoned");
        if usernames.len() >= MAX_TRACKED {
            usernames.retain(|_, f| now.duration_since(f.last) < FORGET_AFTER);
            if usernames.len() >= MAX_TRACKED {
                return;
            }
        }
        let failures = usernames.entry(key(username)).or_insert(Failures { count: 0, last: now });
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
    }

    /// A login that succeeded: the next one from this username waits for
    /// nothing.
    pub fn note_success(&self, username: &str) {
        self.usernames
            .lock()
            .expect("the limiter is never poisoned")
            .remove(&key(username));
    }

    /// Forget what has aged out. On a timer, so that the tables of a service
    /// nobody is attacking do not keep yesterday's failures.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.usernames
            .lock()
            .expect("the limiter is never poisoned")
            .retain(|_, f| now.duration_since(f.last) < FORGET_AFTER);
        self.sources
            .lock()
            .expect("the limiter is never poisoned")
            .retain(|_, w| now.duration_since(w.started) < SOURCE_WINDOW);
    }
}

/// Usernames are compared case-insensitively here, because a directory that
/// folds case would otherwise let `Robert` and `robert` each have their own
/// allowance.
fn key(username: &str) -> String {
    username.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::{PerSource, PerUsername};

    fn edge() -> Edge {
        Edge::new(&EdgeRateLimit {
            per_username: PerUsername { base_delay_ms: 250, max_delay_s: 10 },
            per_source:   PerSource { per_minute: 3, max_delay_s: 30 },
        })
    }

    fn source() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))
    }

    #[tokio::test]
    async fn a_username_nobody_has_failed_waits_for_nothing() {
        assert_eq!(edge().delay_for("robert"), Duration::ZERO);
    }

    #[tokio::test]
    async fn each_failure_doubles_the_wait_up_to_the_ceiling() {
        let edge = edge();
        let waits: Vec<u64> = (0..8)
            .map(|_| {
                edge.note_failure("robert");
                edge.delay_for("robert").as_millis() as u64
            })
            .collect();
        assert_eq!(waits, vec![250, 500, 1000, 2000, 4000, 8000, 10_000, 10_000]);
    }

    #[tokio::test]
    async fn the_wait_is_the_same_however_the_username_is_spelled() {
        let edge = edge();
        edge.note_failure("Robert");
        assert_eq!(edge.delay_for(" robert "), Duration::from_millis(250));
    }

    #[tokio::test]
    async fn a_login_that_succeeds_clears_what_the_failures_earned() {
        let edge = edge();
        edge.note_failure("robert");
        edge.note_failure("robert");
        edge.note_success("robert");
        assert_eq!(edge.delay_for("robert"), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_forgotten_once_they_are_old_enough() {
        let edge = edge();
        edge.note_failure("robert");
        tokio::time::advance(FORGET_AFTER + Duration::from_secs(1)).await;
        assert_eq!(edge.delay_for("robert"), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_over_its_ceiling_is_refused_with_a_retry_after() {
        let edge = edge();
        for _ in 0..3 {
            assert_eq!(edge.admit_source(source()), Verdict::Allow);
        }
        let Verdict::Refuse { retry_after_secs } = edge.admit_source(source()) else {
            panic!("the fourth attempt in a minute is over a ceiling of three");
        };
        assert!((1..=30).contains(&retry_after_secs), "retry_after_secs = {retry_after_secs}");

        // The ceiling is per source: somebody else is unaffected.
        assert_eq!(edge.admit_source(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))), Verdict::Allow);

        // …and the window rolls over.
        tokio::time::advance(SOURCE_WINDOW + Duration::from_secs(1)).await;
        assert_eq!(edge.admit_source(source()), Verdict::Allow);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_forgets_what_has_aged_out() {
        let edge = edge();
        edge.note_failure("robert");
        edge.admit_source(source());
        tokio::time::advance(FORGET_AFTER + Duration::from_secs(1)).await;

        edge.sweep();

        assert!(edge.usernames.lock().expect("lock").is_empty());
        assert!(edge.sources.lock().expect("lock").is_empty());
    }
}
