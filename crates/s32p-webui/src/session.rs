//! The session store: in-process, single instance (design §3.3).
//!
//! What a session holds is the portal token `admind` issued for that person,
//! which is the credential this service signs their requests with. The browser
//! holds nothing but an opaque identifier — the token never leaves this
//! process, and a dump of this store would already imply full compromise of it.
//!
//! Two timeouts, both from §8: idle, refreshed by every request, and absolute,
//! so that a tab left open on a lecture-hall machine expires by itself.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::Duration,
};

use rand::{RngCore, rngs::OsRng};
use s32p_api::Credentials;
use tokio::time::Instant;

/// How many sessions this process keeps at once.
///
/// Reaching it takes that many successful logins, so it is not a limit anybody
/// can push the service into from outside — it is the bound that keeps a leak
/// or a very large site from growing the store without end.
const MAX_SESSIONS: usize = 10_000;

/// What a signed-in browser is, on this side.
#[derive(Clone)]
pub struct Session {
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
}

/// A new session, and what the browser is told about it.
pub struct Issued {
    pub id:   String,
    pub csrf: String,
}

pub struct Sessions {
    entries:  Mutex<HashMap<String, Entry>>,
    idle:     Duration,
    absolute: Duration,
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
    pub fn new(idle: Duration, absolute: Duration) -> Self {
        Self { entries: Mutex::new(HashMap::new()), idle, absolute }
    }

    /// Start a session, and end `previous` if there was one.
    ///
    /// **The identifier is new, always** (§8): an identifier planted in a
    /// browser before the login — session fixation — must not be the one that
    /// comes out of it. Dropping the old entry is the other half of that: the
    /// planted identifier stops resolving the moment the real one exists.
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
        if entries.len() >= MAX_SESSIONS {
            Self::drop_expired(&mut entries, self.idle, self.absolute, now);
            if entries.len() >= MAX_SESSIONS {
                return Err(Full);
            }
        }
        let id = opaque_token();
        let csrf = opaque_token();
        entries.insert(
            id.clone(),
            Entry {
                session: Session { username, token, csrf: csrf.clone() },
                began: now,
                seen: now,
            },
        );
        Ok(Issued { id, csrf })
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
        Sessions::new(Duration::from_secs(60 * 60), Duration::from_secs(12 * 60 * 60))
    }

    fn token() -> Credentials {
        Credentials::new("portal-abc", "s3cret")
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
        let sessions = Sessions::new(Duration::from_secs(60), Duration::from_secs(3600));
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
        let sessions = Sessions::new(Duration::from_secs(60), Duration::from_secs(300));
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
        let sessions = Sessions::new(Duration::from_secs(60), Duration::from_secs(3600));
        let old = sessions.begin(None, "old".into(), token()).expect("room").id;
        tokio::time::advance(Duration::from_secs(61)).await;
        let fresh = sessions.begin(None, "fresh".into(), token()).expect("room").id;

        assert_eq!(sessions.sweep(), 1);
        assert!(sessions.touch(&old).is_none());
        assert!(sessions.touch(&fresh).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn looking_at_a_session_does_not_keep_it_alive() {
        let sessions = Sessions::new(Duration::from_secs(60), Duration::from_secs(3600));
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
}
