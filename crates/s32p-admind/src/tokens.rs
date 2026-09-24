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

use std::{sync::Arc, time::Duration};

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
}

pub type PortalToken = Issued<u32, Holder>;

pub struct PortalTokens {
    store:    EphemeralStore<u32, Holder>,
    lifetime: Lifetime,
    idle:     Duration,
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
        }
    }

    /// How many tokens are live. For the one log line that reports the store
    /// full: an operator raising the cap wants to see what it was.
    pub fn live(&self) -> usize {
        self.store.len()
    }

    pub fn issue(&self, uid: u32, username: &str) -> Result<PortalToken, StoreFull> {
        self.store.issue(uid, Holder { username: username.to_string() }, self.lifetime)
    }

    /// How long a token lives unused.
    pub fn idle(&self) -> Duration {
        self.idle
    }

    /// End a token at once. Whether there was one to end.
    pub fn revoke(&self, access_key: &str) -> bool {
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
        }
    });
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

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
