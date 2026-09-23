//! The anonymous directory search behind `GET /v1/recipients` (companion
//! §15 Q8b).
//!
//! **A module of its own, beside [`crate::ldap`] rather than inside it.** The
//! two speak the same protocol to what is often the same server, and that is
//! all they have in common:
//!
//! | | `ldap` | here |
//! | --- | --- | --- |
//! | binds as | the person, with their password | **nobody** |
//! | decides | whether a login is allowed | nothing |
//! | a failure means | the login is refused | there are no suggestions |
//! | swapped out by | §4.3's Keycloak | nothing; it is not an auth provider |
//!
//! Keeping them apart has two consequences worth having. A site can search one
//! directory for names while checking passwords somewhere else — against a
//! file, as the development stack does, or against Keycloak later — and the
//! connection that binds as nobody is never the connection a password goes
//! over.
//!
//! **Nothing here decides anything**, which is what makes an anonymous bind
//! acceptable in a service that otherwise refuses an empty password before it
//! can become one (companion §8.5). The share that follows a suggestion
//! resolves the name through `getpwnam` / `getgrnam` and `sharing.deny_groups`
//! exactly as it resolves a name nobody suggested.

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use ldap3::{
    Ldap as Connection, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchResult,
};

use crate::config::{DirectorySearchConfig, QUERY_PLACEHOLDER, SearchConfig};

/// What a suggestion search may return in one answer.
///
/// **A cap with no cursor, deliberately.** These are suggestions for somebody
/// picking a name, not a listing: with no way to ask for the next page there is
/// no way to walk the directory, and a query that matches too much is answered
/// by typing more rather than by paging. The server-side `sizelimit` carries
/// the same number, so a wide query costs the directory a bounded search too.
pub const MAX_SUGGESTIONS: usize = 20;

/// One name a share could be made to, as a search found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The value of `name_attribute` — what a share would be made to.
    pub name:    String,
    /// `display_attribute`, where the entry has one.
    pub display: Option<String>,
}

pub struct DirectorySearch {
    url:      String,
    starttls: bool,
    timeout:  Duration,
    /// Trusting `directory_search.ca_file` alone; `None` for ldap3's own
    /// configuration, which trusts the system's roots.
    tls:      Option<Arc<rustls::ClientConfig>>,
    users:    Option<SearchConfig>,
    groups:   Option<SearchConfig>,
}

impl DirectorySearch {
    /// Everything that can be checked before the first query: the CA file above
    /// all.
    pub fn new(cfg: &DirectorySearchConfig) -> Result<Self> {
        let tls = cfg
            .ca_file
            .as_deref()
            .map(crate::ldap::client_config)
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            url: cfg.url.clone(),
            starttls: cfg.starttls,
            timeout: Duration::from_secs(cfg.timeout_secs),
            tls,
            users: cfg.users.clone(),
            groups: cfg.groups.clone(),
        })
    }

    /// Names that start with what was typed, each list capped at
    /// [`MAX_SUGGESTIONS`].
    ///
    /// **Never an error.** A directory that is down, slow, or answering
    /// rubbish costs suggestions and no more, so a failure is logged and
    /// becomes an empty list. A share dialog that broke because a directory was
    /// unreachable would be worse than one that stops guessing.
    async fn look(&self, query: &str) -> (Vec<Found>, Vec<Found>) {
        // One connection for both searches: two round trips to set up, for two
        // searches that always happen together.
        let mut ldap = match self.connect_anonymous().await {
            Ok(ldap) => ldap,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "could not search for suggestions");
                return (Vec::new(), Vec::new());
            }
        };
        let users = self.search(&mut ldap, self.users.as_ref(), query).await;
        let groups = self.search(&mut ldap, self.groups.as_ref(), query).await;
        let _ = ldap.unbind().await;
        (users, groups)
    }

    /// A connection that has bound as nobody.
    ///
    /// `simple_bind("", "")` is the anonymous bind, and it is the one place in
    /// this service that is *meant* to be unauthenticated — everywhere else an
    /// empty password is refused before it can become one. It is safe only
    /// because nothing it can read decides anything.
    async fn connect_anonymous(&self) -> Result<Connection> {
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(self.timeout)
            .set_starttls(self.starttls);
        if let Some(tls) = &self.tls {
            settings = settings.set_config(Arc::clone(tls));
        }
        let (connection, mut ldap) = LdapConnAsync::with_settings(settings, &self.url)
            .await
            .with_context(|| format!("connect to {}", self.url))?;
        tokio::spawn(async move {
            if let Err(e) = connection.drive().await {
                tracing::debug!(error = %e, "the LDAP connection ended with an error");
            }
        });
        let result = ldap
            .with_timeout(self.timeout)
            .simple_bind("", "")
            .await
            .with_context(|| format!("bind anonymously to {}", self.url))?;
        if result.rc != 0 {
            bail!("{} refused an anonymous bind: {result}", self.url);
        }
        Ok(ldap)
    }

    async fn search(
        &self,
        ldap: &mut Connection,
        cfg: Option<&SearchConfig>,
        query: &str,
    ) -> Vec<Found> {
        let Some(cfg) = cfg else {
            return Vec::new();
        };
        // Escaped per RFC 4515 before it goes into the operator's filter, in
        // the position their `{q}` marks — the same shape, and the same rule,
        // as `{username}` in a DN template.
        let filter = cfg.filter.replace(QUERY_PLACEHOLDER, &ldap3::ldap_escape(query));
        let mut attributes = vec![cfg.name_attribute.as_str()];
        if let Some(display) = &cfg.display_attribute {
            attributes.push(display.as_str());
        }
        let found = ldap
            .with_timeout(self.timeout)
            .with_search_options(
                ldap3::SearchOptions::new()
                    .sizelimit(i32::try_from(MAX_SUGGESTIONS).unwrap_or(i32::MAX)),
            )
            .search(&cfg.base_dn, Scope::Subtree, &filter, attributes)
            .await;
        // `sizeLimitExceeded` (4) arrives as a result code beside the entries
        // the directory did send, which are the ones worth offering.
        let entries = match found {
            Ok(SearchResult(entries, result)) if result.rc == 0 || result.rc == 4 => entries,
            Ok(SearchResult(_, result)) => {
                tracing::warn!(base_dn = %cfg.base_dn, %result, "the suggestion search failed");
                return Vec::new();
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "the suggestion search failed");
                return Vec::new();
            }
        };
        entries
            .into_iter()
            .filter_map(|entry| found_in(&SearchEntry::construct(entry).attrs, cfg))
            .take(MAX_SUGGESTIONS)
            .collect()
    }
}

#[async_trait]
impl crate::recipients::Suggests for DirectorySearch {
    async fn suggest(&self, query: &str) -> (Vec<Found>, Vec<Found>) {
        // Each step has its own timeout; this bounds the connect, the bind and
        // the two searches together. A directory that hangs must cost the
        // caller a wait, not a worker.
        match tokio::time::timeout(self.timeout.saturating_mul(5), self.look(query)).await {
            Ok(found) => found,
            Err(_) => {
                tracing::warn!(url = %self.url, "the directory did not answer a search in time");
                (Vec::new(), Vec::new())
            }
        }
    }
}

/// One entry as a suggestion, or `None` where it carries no usable name.
///
/// A directory holds names this system cannot make a share to — one with a
/// space in it, or an entry with several values in `name_attribute`. Offering
/// one would be offering a share that is refused on submission, so it is
/// dropped here instead.
fn found_in(attributes: &HashMap<String, Vec<String>>, cfg: &SearchConfig) -> Option<Found> {
    let value = |name: &str| -> Option<&str> {
        let (_, values) = attributes.iter().find(|(key, _)| key.eq_ignore_ascii_case(name))?;
        match values.as_slice() {
            [value] => Some(value.as_str()),
            _ => None,
        }
    };
    let name = value(&cfg.name_attribute)?.to_string();
    let display = cfg.display_attribute.as_deref().and_then(value).map(str::to_string);
    Some(Found { name, display })
}
