//! The session store: in-process, single instance (design §3.3).
//!
//! What a session holds is the portal token `admind` issued for that person,
//! which is the credential this service signs their requests with. The browser
//! holds nothing but an opaque identifier — the token never leaves this
//! process, and a dump of this store would already imply full compromise of it.
//!
//! Two timeouts, both from §8: idle, refreshed by every request, and absolute,
//! so that a tab left open on a lecture-hall machine expires by itself.
//!
//! And two limits, which are the same pair `admind` puts on portal tokens and
//! the proxy on S3 Express sessions ([`s32p_support::ephemeral::Limits`]):
//! [`Limits::max_sessions`] bounds the store, and [`Limits::max_per_user`]
//! bounds one person's share and **retires their oldest** rather than refusing
//! them. Refusing at the per-person limit would let a script that logs in in a
//! loop lock its own owner out; refusing at the global one — which is what this
//! store did until 2026-09-24, having no per-person limit at all — let it lock
//! out *everybody* (§12 Q12).

use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rand::{RngCore, rngs::OsRng};
use s32p_api::Credentials;
use tokio::time::Instant;

/// What bounds the store, and one person's share of it.
///
/// The pair, and the difference between them, is the whole of §12 Q12: a
/// per-person limit is what keeps one client from reaching the global one, and
/// without it the global one is an availability cliff for everybody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Sessions in the store at once, across everybody. Reaching it takes that
    /// many concurrent successful logins, so it is a sizing bound rather than
    /// something a client can drive the service into. At it, login is refused.
    pub max_sessions: usize,
    /// Sessions one person holds at once. Beyond it their oldest is retired,
    /// **never** their newest — somebody signing in on a third device must not
    /// be told no, and a script looping must not lock its own owner out.
    /// Treated as at least one.
    pub max_per_user: usize,
}

impl Default for Limits {
    fn default() -> Self {
        // `max_per_user` is `admind`'s `auth.portal_tokens.max_per_uid`, so the
        // two stores retire in step rather than one holding entries whose
        // tokens the other has already dropped.
        Self { max_sessions: 10_000, max_per_user: 10 }
    }
}

/// What a signed-in browser is, on this side.
#[derive(Clone)]
pub struct Session {
    /// The identifier that names this entry, so a holder of the session can
    /// end it without having been handed the cookie separately. Duplicated
    /// from the map's key on purpose: the alternative is every caller carrying
    /// the pair, and a caller that carried the wrong pair would end somebody
    /// else's session.
    pub id:       String,
    /// The username as the system spells it, which is what `admind`
    /// authenticated and not necessarily what was typed.
    pub username: String,
    /// The portal token. Never sent to the browser, never logged, never
    /// written down.
    pub token:    Credentials,
    /// The double-submit CSRF token (§8). The browser gets a copy in a
    /// readable cookie and must echo it in a header.
    pub csrf:     String,
}

struct Entry {
    session: Session,
    began:   Instant,
    seen:    Instant,
    /// Login order, for retiring a person's oldest. A counter and not `began`,
    /// which two logins in the same instant can share — the same reason
    /// [`s32p_support::ephemeral`] keeps one.
    seq:     u64,
}

/// A new session, and what the browser is told about it.
pub struct Issued {
    pub id:      String,
    pub csrf:    String,
    /// Sessions of this same person retired to make room, so the caller can
    /// revoke the portal token each one held. Normally empty, and never more
    /// than one, since the limit is enforced on every login.
    pub retired: Vec<Session>,
}

pub struct Sessions {
    entries:  Mutex<HashMap<String, Entry>>,
    idle:     Duration,
    absolute: Duration,
    limits:   Limits,
    /// Handed out under `entries`' lock, so the order is exact.
    seq:      AtomicU64,
}

/// The store is full: every slot is a live session.
#[derive(Debug)]
pub struct Full;

/// Whether a read of a session restarts its idle timer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Counts,
    DoesNot,
}

impl Sessions {
    pub fn new(idle: Duration, absolute: Duration, limits: Limits) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            idle,
            absolute,
            // At least one: a limit of zero would refuse the login it is meant
            // to make room for.
            limits: Limits { max_per_user: limits.max_per_user.max(1), ..limits },
            seq: AtomicU64::new(0),
        }
    }

    /// Start a session, and end `previous` if there was one.
    ///
    /// **The identifier is new, always** (§8): an identifier planted in a
    /// browser before the login — session fixation — must not be the one that
    /// comes out of it. Dropping the old entry is the other half of that: the
    /// planted identifier stops resolving the moment the real one exists.
    ///
    /// **A person past [`Limits::max_per_user`] loses their oldest session, not
    /// this one** (§12 Q12). A browser that keeps its cookie replaces its own
    /// session through `previous` and never reaches the limit; one that
    /// discards cookies — a script, or a client with storage turned off —
    /// accumulates, and this is what bounds it to its own share instead of the
    /// whole store.
    pub fn begin(
        &self,
        previous: Option<&str>,
        username: String,
        token: Credentials,
    ) -> Result<Issued, Full> {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("the session store is never poisoned");
        if let Some(previous) = previous {
            entries.remove(previous);
        }
        let retired = Self::make_room_for(&mut entries, &username, self.limits.max_per_user);
        if entries.len() >= self.limits.max_sessions {
            Self::drop_expired(&mut entries, self.idle, self.absolute, now);
            if entries.len() >= self.limits.max_sessions {
                return Err(Full);
            }
        }
        let id = opaque_token();
        let csrf = opaque_token();
        entries.insert(
            id.clone(),
            Entry {
                session: Session { id: id.clone(), username, token, csrf: csrf.clone() },
                began:   now,
                seen:    now,
                seq:     self.seq.fetch_add(1, Ordering::Relaxed),
            },
        );
        Ok(Issued { id, csrf, retired })
    }

    /// Retire this person's oldest sessions until one more fits, and hand them
    /// back so their tokens can be revoked.
    ///
    /// Expiry is not consulted: an expired entry of theirs is retired here just
    /// as a live one would be, and its token is revoked rather than left to
    /// time out at `admind`. Normally this retires nothing, and at most one.
    fn make_room_for(
        entries: &mut HashMap<String, Entry>,
        username: &str,
        max_per_user: usize,
    ) -> Vec<Session> {
        let mut retired = Vec::new();
        loop {
            let mut theirs: Vec<(&String, u64)> = entries
                .iter()
                .filter(|(_, entry)| entry.session.username == username)
                .map(|(id, entry)| (id, entry.seq))
                .collect();
            if theirs.len() < max_per_user {
                return retired;
            }
            theirs.sort_unstable_by_key(|&(_, seq)| seq);
            let oldest = theirs[0].0.clone();
            match entries.remove(&oldest) {
                Some(entry) => retired.push(entry.session),
                // Unreachable: the key came from this same map under this same
                // lock. Returning rather than looping keeps it bounded anyway.
                None => return retired,
            }
        }
    }

    /// The session `id` names, if it is live — and it is now that much less
    /// idle.
    pub fn touch(&self, id: &str) -> Option<Session> {
        self.get(id, Use::Counts)
    }

    /// The session `id` names, without counting as use.
    ///
    /// For a request that still has to prove it may act: a logout whose CSRF
    /// check is about to fail must not have refreshed the session it failed to
    /// end.
    pub fn peek(&self, id: &str) -> Option<Session> {
        self.get(id, Use::DoesNot)
    }

    fn get(&self, id: &str, counts: Use) -> Option<Session> {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("the session store is never poisoned");
        let entry = entries.get_mut(id)?;
        if expired(entry, self.idle, self.absolute, now) {
            entries.remove(id);
            return None;
        }
        if counts == Use::Counts {
            entry.seen = now;
        }
        Some(entry.session.clone())
    }

    /// End the session `id` names, and hand back what it held, so the caller
    /// can revoke the portal token with it.
    pub fn end(&self, id: &str) -> Option<Session> {
        let mut entries = self.entries.lock().expect("the session store is never poisoned");
        entries.remove(id).map(|entry| entry.session)
    }

    /// Drop what has expired. Called on a timer, so that a store nobody is
    /// using still empties, and its tokens stop being held in memory.
    pub fn sweep(&self) -> usize {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("the session store is never poisoned");
        let before = entries.len();
        Self::drop_expired(&mut entries, self.idle, self.absolute, now);
        before - entries.len()
    }

    pub fn live(&self) -> usize {
        self.entries.lock().expect("the session store is never poisoned").len()
    }

    fn drop_expired(
        entries: &mut HashMap<String, Entry>,
        idle: Duration,
        absolute: Duration,
        now: Instant,
    ) {
        entries.retain(|_, entry| !expired(entry, idle, absolute, now));
    }
}

fn expired(entry: &Entry, idle: Duration, absolute: Duration, now: Instant) -> bool {
    now.duration_since(entry.seen) >= idle || now.duration_since(entry.began) >= absolute
}

/// 256 bits from the operating system's generator, in hex.
///
/// Used for both the session identifier and the CSRF token: both are guessed
/// or they are nothing, and neither carries meaning a reader could use.
pub(crate) fn opaque_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Sessions {
        Sessions::new(
            Duration::from_secs(60 * 60),
            Duration::from_secs(12 * 60 * 60),
            crate::session::Limits::default(),
        )
    }

    /// A store with the limits a test is about, and generous timeouts so that
    /// nothing here turns on expiry.
    fn store_limited(max_sessions: usize, max_per_user: usize) -> Sessions {
        Sessions::new(
            Duration::from_secs(60 * 60),
            Duration::from_secs(12 * 60 * 60),
            Limits { max_sessions, max_per_user },
        )
    }

    fn token() -> Credentials {
        Credentials::new("portal-abc", "s3cret")
    }

    /// A client that discards its cookie: every login presents no `previous`,
    /// so nothing of theirs is replaced and the store has to bound it.
    fn log_in_afresh(sessions: &Sessions, username: &str) -> Issued {
        sessions.begin(None, username.into(), token()).expect("room")
    }

    #[tokio::test]
    async fn logging_in_replaces_the_identifier_the_browser_arrived_with() {
        let sessions = store();
        let planted = sessions.begin(None, "someone".into(), token()).expect("room").id;

        let issued = sessions.begin(Some(&planted), "robert".into(), token()).expect("room");

        assert_ne!(issued.id, planted, "a login must not keep the identifier it was given");
        assert!(sessions.touch(&planted).is_none(), "the planted identifier no longer resolves");
        assert_eq!(sessions.touch(&issued.id).expect("live").username, "robert");
    }

    #[tokio::test]
    async fn every_session_gets_its_own_csrf_token() {
        let sessions = store();
        let one = sessions.begin(None, "a".into(), token()).expect("room");
        let two = sessions.begin(None, "b".into(), token()).expect("room");
        assert_ne!(one.csrf, two.csrf);
        assert_eq!(sessions.touch(&one.id).expect("live").csrf, one.csrf);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_nobody_uses_expires_on_the_idle_timeout() {
        let sessions = Sessions::new(
            Duration::from_secs(60),
            Duration::from_secs(3600),
            crate::session::Limits::default(),
        );
        let id = sessions.begin(None, "robert".into(), token()).expect("room").id;

        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(sessions.touch(&id).is_some(), "still within the idle timeout");

        // …and using it starts the count again.
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(sessions.touch(&id).is_some(), "the last request refreshed it");

        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(sessions.touch(&id).is_none(), "idle for longer than the timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_in_constant_use_still_ends_at_the_absolute_maximum() {
        let sessions = Sessions::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            crate::session::Limits::default(),
        );
        let id = sessions.begin(None, "robert".into(), token()).expect("room").id;

        // Used every 59 seconds, so the idle timeout never fires…
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(59)).await;
            assert!(sessions.touch(&id).is_some(), "the idle timeout has not been reached");
        }
        // …and five minutes after it began it ends anyway.
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(sessions.touch(&id).is_none(), "the tab left open expires anyway");
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweeper_removes_what_has_expired_and_keeps_what_has_not() {
        let sessions = Sessions::new(
            Duration::from_secs(60),
            Duration::from_secs(3600),
            crate::session::Limits::default(),
        );
        let old = sessions.begin(None, "old".into(), token()).expect("room").id;
        tokio::time::advance(Duration::from_secs(61)).await;
        let fresh = sessions.begin(None, "fresh".into(), token()).expect("room").id;

        assert_eq!(sessions.sweep(), 1);
        assert!(sessions.touch(&old).is_none());
        assert!(sessions.touch(&fresh).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn looking_at_a_session_does_not_keep_it_alive() {
        let sessions = Sessions::new(
            Duration::from_secs(60),
            Duration::from_secs(3600),
            crate::session::Limits::default(),
        );
        let id = sessions.begin(None, "robert".into(), token()).expect("room").id;

        // Looked at five times over fifty seconds, which `touch` would have
        // turned into fifty more…
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(10)).await;
            assert!(sessions.peek(&id).is_some(), "still inside the idle timeout");
        }
        // …and sixty seconds after it began, it is over.
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(sessions.peek(&id).is_none(), "peeking is not use");
    }

    #[tokio::test]
    async fn ending_a_session_hands_back_the_token_it_held() {
        let sessions = store();
        let id = sessions.begin(None, "robert".into(), token()).expect("room").id;

        let ended = sessions.end(&id).expect("the session was live");
        assert_eq!(ended.token.access_key(), "portal-abc");
        assert!(sessions.end(&id).is_none(), "ending it twice ends nothing the second time");
        assert_eq!(sessions.live(), 0);
    }

    /// §12 Q12, the whole of it: the store used to have no per-person limit, so
    /// a client discarding cookies filled it and **every** login then failed.
    #[tokio::test]
    async fn a_client_that_discards_cookies_fills_its_own_share_and_no_more() {
        let sessions = store_limited(100, 3);
        for _ in 0..50 {
            log_in_afresh(&sessions, "looping");
        }
        assert_eq!(sessions.live(), 3, "fifty logins, three sessions");

        // And the store still has room for everybody else, which is the point.
        for who in ["alice", "bob", "carol"] {
            assert!(sessions.begin(None, who.into(), token()).is_ok(), "{who} can still sign in");
        }
    }

    /// Their **oldest** goes, never the login being made: somebody signing in
    /// on a third device must not be the one refused.
    #[tokio::test]
    async fn the_oldest_session_goes_and_the_newest_stands() {
        let sessions = store_limited(100, 2);
        let first = log_in_afresh(&sessions, "robert");
        let second = log_in_afresh(&sessions, "robert");
        let third = log_in_afresh(&sessions, "robert");

        assert!(sessions.touch(&first.id).is_none(), "the oldest was retired");
        assert!(sessions.touch(&second.id).is_some());
        assert!(sessions.touch(&third.id).is_some(), "the login just made always stands");
        assert_eq!(sessions.live(), 2);
    }

    /// What was retired is handed back, so the caller can revoke the portal
    /// token it held rather than leave it to time out at `admind`.
    #[tokio::test]
    async fn a_retired_session_is_handed_back_with_its_token() {
        let sessions = store_limited(100, 1);
        let first = sessions
            .begin(None, "robert".into(), Credentials::new("portal-first", "s3cret"))
            .expect("room");
        assert!(first.retired.is_empty(), "nothing to retire on the first login");

        let second = log_in_afresh(&sessions, "robert");
        let [retired] = &second.retired[..] else {
            panic!("exactly the one session it replaced, got {}", second.retired.len())
        };
        assert_eq!(retired.username, "robert");
        assert_eq!(retired.token.access_key(), "portal-first");
    }

    /// One person's limit is theirs alone: it never retires somebody else's.
    #[tokio::test]
    async fn one_persons_limit_never_touches_another_persons_sessions() {
        let sessions = store_limited(100, 1);
        let theirs = log_in_afresh(&sessions, "alice");
        for _ in 0..5 {
            log_in_afresh(&sessions, "robert");
        }
        assert!(sessions.touch(&theirs.id).is_some(), "alice was not signing in");
        assert_eq!(sessions.live(), 2);
    }

    /// A browser that keeps its cookie replaces its own session and never
    /// reaches the limit — so the ordinary case retires nothing.
    #[tokio::test]
    async fn a_browser_that_keeps_its_cookie_never_retires_anything() {
        let sessions = store_limited(100, 2);
        let mut issued = log_in_afresh(&sessions, "robert");
        for _ in 0..10 {
            issued = sessions.begin(Some(&issued.id), "robert".into(), token()).expect("room");
            assert!(issued.retired.is_empty(), "their own session was replaced, not retired");
        }
        assert_eq!(sessions.live(), 1);
    }

    /// The global limit still exists and still refuses — it is now reachable
    /// only by that many *different* people, which is a sizing problem rather
    /// than something one client can cause.
    #[tokio::test]
    async fn the_store_still_fills_when_enough_different_people_sign_in() {
        let sessions = store_limited(3, 10);
        for who in ["alice", "bob", "carol"] {
            assert!(sessions.begin(None, who.into(), token()).is_ok(), "{who}");
        }
        assert!(sessions.begin(None, "dave".into(), token()).is_err(), "the store is full");
        // And the people already in it are unharmed: a full store refuses the
        // new login rather than evicting somebody to make room.
        assert_eq!(sessions.live(), 3);
    }

    /// A limit of zero would refuse the login it exists to make room for.
    #[tokio::test]
    async fn a_per_user_limit_of_zero_is_read_as_one() {
        let sessions = store_limited(10, 0);
        let issued = log_in_afresh(&sessions, "robert");
        assert!(sessions.touch(&issued.id).is_some());
    }
}
