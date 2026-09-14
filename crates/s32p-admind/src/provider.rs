//! The login provider seam: checking a password, and nothing after it
//! (companion §8.5).
//!
//! Whatever authenticates produces one thing, an authenticated Unix user, and
//! nothing downstream depends on how it was obtained (web UI design §4.2). Login
//! (`crate::login`) refuses what no provider may see — an empty password, a
//! username outside the access-key charset, an account that never logs in — and
//! decides what comes after: the passwd account, `required_group`, the token.
//!
//! Implementations: `ldap`, a simple bind against the site's directory
//! (`crate::ldap`); and `static`, a password file for tests and development
//! (`crate::static_users`, behind a cargo feature).

use async_trait::async_trait;

/// Someone who may be logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The canonical username — the system's spelling, not what was typed.
    pub username: String,
    pub uid:      u32,
    /// What `required_group` is checked against. For a directory's user they
    /// come from the operating system, never from LDAP: the proxy evaluates ACLs
    /// against the OS's groups, and a second source of group truth is a
    /// privilege gap waiting to open (web UI design §4.2).
    pub groups:   Vec<String>,
}

/// Whom a provider authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// A username a directory accepted the password for. Login looks it up in
    /// passwd — the canonical name, the uid and the groups all come from the
    /// operating system, as the proxy's do — and a username with no account
    /// there is not someone this service serves.
    Username {
        name: String,
        /// The uid the directory's entry carries, when the provider reads one
        /// (`ldap.verify_uid_attribute`). Login requires it to be the passwd
        /// account's: the entry that accepted the password must belong to that
        /// account, not be another person's entry of the same name.
        uid:  Option<u32>,
    },
    /// Someone complete: only the static provider, whose test users need exist in
    /// no passwd database.
    #[cfg_attr(
        not(any(test, feature = "static-auth")),
        expect(dead_code, reason = "only the static provider names people")
    )]
    Person(Person),
}

#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// For the startup log.
    fn name(&self) -> &'static str;

    /// Check `password` for `username`.
    ///
    /// `Ok(None)` for a wrong password and an unknown user alike, taking the same
    /// steps for both as far as the provider can. `Err` when the provider could
    /// not answer at all — its directory unreachable — which login reports as
    /// `internal`, never as a wrong password: a user told their password is wrong
    /// while the directory is down goes and resets it.
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<Identity>>;
}
