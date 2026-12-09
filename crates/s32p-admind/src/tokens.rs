//! Portal tokens: the credential login issues (companion §10.3).
//!
//! An S3-shaped access key and secret, signed with exactly as a long-term key
//! is, and held nowhere but in this process's memory
//! ([`s32p_support::ephemeral`]). So the proxy's S3 listener can never resolve
//! one (§8.6 measure 1), logout takes effect at once, and a restart ends every
//! portal session: the web UI prompts again, and `s32p` asks for `login` again.
//!
//! A token belongs to a uid and names the username login found for it in
//! passwd. It lives while it is used — each authenticated request starts
//! `auth.portal_tokens.idle_secs` again — and never longer than
//! `absolute_max_secs` after login, the longest a stolen token can be used. One
//! uid holds at most `max_per_uid`; a login beyond that retires the uid's oldest
//! token instead of being refused, so a script logging in in a loop can neither
//! lock its owner out nor fill the store for anyone else.
//!
//! Login issues them, and logout revokes one (`crate::login`).
//!
//! # Recently confirmed
//!
//! A token the **web UI** relayed the login for may carry a short window in
//! which a password typed again stands in for the next ones (design note
//! 2026-12-09): [`PortalTokens::confirm`] opens it when a password checks out,
//! [`PortalTokens::confirmed`] asks whether it is open. It is fixed — use does
//! not extend it — and it never outlives its token. A token `s32p login` got
//! never has one: the CLI keeps its token in a file, and a window would make
//! that file worth more to whoever can read it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use s32p_support::ephemeral::{EphemeralStore, Issued, Lifetime, Limits, StoreFull};

use crate::config::PortalTokenConfig;

/// How often expired tokens are freed. Not a bound on their lifetime: an expired
/// token is refused at lookup whether or not it has been swept.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Who a token speaks for, besides its uid — the store's owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The passwd name, canonicalised at login (§8.5): the one name `Alice` and
    /// `alice` both become.
    pub username: String,
    /// Whether the web UI relayed the login, signing it with its service
    /// credential: the one kind of token a confirmation window may open on.
    pub relayed:  bool,
}

pub type PortalToken = Issued<u32, Holder>;

pub struct PortalTokens {
    store:     EphemeralStore<u32, Holder>,
    lifetime:  Lifetime,
    idle:      Duration,
    /// `auth.portal_tokens.confirm_window_secs`; zero, no window ever opens.
    window:    Duration,
    /// Until when each token's window is open, by access key. Entries outlive
    /// their token only until the next sweep, and are never read without the
    /// token being looked up too.
    confirmed: Mutex<HashMap<String, Instant>>,
}

impl PortalTokens {
    pub fn new(cfg: &PortalTokenConfig) -> Self {
        let idle = Duration::from_secs(cfg.idle_secs);
        Self {
            store: EphemeralStore::new(Limits {
                max_active:    cfg.max_active,
                max_per_owner: Some(cfg.max_per_uid),
            }),
            lifetime: Lifetime::sliding(idle, Duration::from_secs(cfg.absolute_max_secs)),
            idle,
            window: Duration::from_secs(cfg.confirm_window_secs),
            confirmed: Mutex::new(HashMap::new()),
        }
    }

    /// How many tokens are live. For the one log line that reports the store
    /// full: an operator raising the cap wants to see what it was.
    pub fn live(&self) -> usize {
        self.store.len()
    }

    /// A token for a login nobody relayed — `s32p login`. It never opens a
    /// confirmation window. Login itself calls [`Self::issue_for`].
    #[cfg(test)]
    pub fn issue(&self, uid: u32, username: &str) -> Result<PortalToken, StoreFull> {
        self.issue_for(uid, username, false)
    }

    /// A token for a login; `relayed` when the web UI signed it with its
    /// service credential, which is what lets a confirmation window open on it.
    pub fn issue_for(
        &self,
        uid: u32,
        username: &str,
        relayed: bool,
    ) -> Result<PortalToken, StoreFull> {
        let holder = Holder { username: username.to_string(), relayed };
        self.store.issue(uid, holder, self.lifetime)
    }

    /// The window's length, as configured: what a client is told.
    pub fn window(&self) -> Duration {
        self.window
    }

    /// A password checked out for `access_key`: open its window, from now,
    /// for [`Self::window`]. Nothing for a token the web UI did not relay, or
    /// with the window turned off. When it is open until, on the wall clock.
    pub fn confirm(&self, access_key: &str) -> Option<SystemTime> {
        if self.window.is_zero() || !self.store.get(access_key)?.meta.relayed {
            return None;
        }
        let until = Instant::now() + self.window;
        self.lock_confirmed().insert(access_key.to_string(), until);
        Some(SystemTime::now() + self.window)
    }

    /// Whether `access_key`'s window is open now. Only while its token lives:
    /// logout, a revocation and expiry close it with the token.
    pub fn confirmed(&self, access_key: &str) -> bool {
        self.confirmed_until(access_key).is_some()
    }

    /// Until when `access_key`'s window is open, on the wall clock, if it is.
    pub fn confirmed_until(&self, access_key: &str) -> Option<SystemTime> {
        self.store.get(access_key)?;
        let until = *self.lock_confirmed().get(access_key)?;
        let left = until.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then(|| SystemTime::now() + left)
    }

    /// Close `access_key`'s window now — the person's *lock* button. Whether
    /// one was open.
    pub fn end_confirmation(&self, access_key: &str) -> bool {
        let open = self.confirmed(access_key);
        self.lock_confirmed().remove(access_key);
        open
    }

    fn lock_confirmed(&self) -> std::sync::MutexGuard<'_, HashMap<String, Instant>> {
        // A panic while holding it cannot leave the map half-written: every
        // use is one insert, remove or read.
        self.confirmed.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// How long a token lives unused.
    pub fn idle(&self) -> Duration {
        self.idle
    }

    /// End a token at once. Whether there was one to end.
    pub fn revoke(&self, access_key: &str) -> bool {
        self.lock_confirmed().remove(access_key);
        self.store.revoke(access_key)
    }

    /// End every token of one uid at once. How many there were.
    ///
    /// A portal token carries its own ephemeral secret and names no document, so
    /// disabling a person's keys does not reach it: the sweep calls this (§10.9),
    /// or a token issued before the person left would keep authorising API calls
    /// for the rest of its idle window.
    pub fn revoke_uid(&self, uid: u32) -> usize {
        self.store.revoke_owner(&uid)
    }

    /// The live token for `access_key`. Not a use: see [`Self::touch`].
    pub fn get(&self, access_key: &str) -> Option<PortalToken> {
        self.store.get(access_key)
    }

    /// Count a request as use of its token — only once the request has been
    /// verified, signature and body, or anyone who has read an access key in
    /// the request log could keep its token alive without the secret.
    pub fn touch(&self, access_key: &str) {
        self.store.touch(access_key)
    }
}

/// Free expired tokens every [`SWEEP_INTERVAL`], for as long as the runtime runs.
pub fn spawn_sweeper(tokens: Arc<PortalTokens>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        // The first tick is immediate, and there is nothing to sweep yet.
        tick.tick().await;
        loop {
            tick.tick().await;
            tokens.store.sweep();
            let now = Instant::now();
            tokens.lock_confirmed().retain(|_, until| *until > now);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    #[test]
    fn a_window_opens_only_on_a_relayed_token_and_closes_with_it() {
        let tokens = PortalTokens::new(&PortalTokenConfig::default());
        let cli = tokens.issue(4242, "alice").unwrap();
        assert_eq!(tokens.confirm(&cli.access_key), None, "s32p login never gets one");
        assert!(!tokens.confirmed(&cli.access_key));

        let portal = tokens.issue_for(4242, "alice", true).unwrap();
        assert!(!tokens.confirmed(&portal.access_key), "closed until a password opens it");
        let until = tokens.confirm(&portal.access_key).expect("opened");
        let window = Duration::from_secs(PortalTokenConfig::default().confirm_window_secs);
        assert!(until <= SystemTime::now() + window);
        assert!(tokens.confirmed(&portal.access_key));

        assert!(tokens.end_confirmation(&portal.access_key), "the lock button");
        assert!(!tokens.confirmed(&portal.access_key));

        tokens.confirm(&portal.access_key);
        assert!(tokens.revoke(&portal.access_key));
        assert!(!tokens.confirmed(&portal.access_key), "logout closes it");
        assert_eq!(tokens.confirm(&portal.access_key), None, "and nothing reopens it");
    }

    #[test]
    fn a_window_of_zero_never_opens() {
        let cfg = PortalTokenConfig { confirm_window_secs: 0, ..PortalTokenConfig::default() };
        let tokens = PortalTokens::new(&cfg);
        let portal = tokens.issue_for(4242, "alice", true).unwrap();
        assert_eq!(tokens.confirm(&portal.access_key), None);
        assert!(!tokens.confirmed(&portal.access_key));
    }

    #[test]
    fn a_token_speaks_for_its_uid_and_username() {
        let tokens = PortalTokens::new(&PortalTokenConfig::default());
        let token = tokens.issue(4242, "alice").unwrap();
        let found = tokens.get(&token.access_key).expect("live");
        assert_eq!((found.owner, found.meta.username.as_str()), (4242, "alice"));
        assert_eq!(found.secret_key, token.secret_key);
    }

    #[test]
    fn its_lifetime_comes_from_the_config() {
        let cfg = PortalTokenConfig { idle_secs: 600, ..PortalTokenConfig::default() };
        let before = SystemTime::now();
        let token = PortalTokens::new(&cfg).issue(4242, "alice").unwrap();
        let after = SystemTime::now();
        let idle = Duration::from_secs(600);
        assert!(
            (before + idle..=after + idle).contains(&token.expires_at),
            "unused, a token lives idle_secs"
        );
    }

    #[test]
    fn a_login_beyond_the_uids_share_retires_its_oldest_token() {
        let tokens = PortalTokens::new(&PortalTokenConfig {
            max_per_uid: 2,
            ..PortalTokenConfig::default()
        });
        let first = tokens.issue(4242, "alice").unwrap();
        let second = tokens.issue(4242, "alice").unwrap();
        let other = tokens.issue(4343, "bob").unwrap();
        let third = tokens.issue(4242, "alice").unwrap();

        assert!(tokens.get(&first.access_key).is_none(), "alice's oldest is retired");
        for kept in [&second, &third, &other] {
            assert!(tokens.get(&kept.access_key).is_some(), "{kept:?}");
        }
    }
}
