//! The login provider seam: checking a password, and nothing after it
//! (companion §8.5).
//!
//! Whatever authenticates produces one thing, an authenticated Unix user, and
//! nothing downstream depends on how it was obtained (web UI design §4.2). Login
//! (`crate::login`) refuses what no provider may see — an empty password, a
//! username outside the access-key charset, an account that never logs in — and
//! decides what comes after: `required_group`, the token.
//!
//! Implementations: `static`, a password file for tests and development
//! (`crate::static_users`, behind a cargo feature). LDAP is still to come.

use async_trait::async_trait;

/// Someone a provider has authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The canonical username — the system's spelling, not what was typed.
    pub username: String,
    pub uid:      u32,
    /// What `required_group` is checked against. A real directory's provider
    /// takes them from the operating system, never from LDAP: the proxy
    /// evaluates ACLs against the OS's groups, and a second source of group
    /// truth is a privilege gap waiting to open (web UI design §4.2).
    pub groups:   Vec<String>,
}

#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// For the startup log.
    fn name(&self) -> &'static str;

    /// Check `password` for `username`.
    ///
    /// `Ok(None)` for a wrong password and an unknown user alike, taking the same
    /// steps for both. `Err` when the provider could not answer at all — its
    /// directory unreachable — which login reports as `internal`, never as a
    /// wrong password: a user told their password is wrong while the directory is
    /// down goes and resets it.
    async fn authenticate(&self, username: &str, password: &str) -> anyhow::Result<Option<Person>>;
}
