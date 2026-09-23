//! `GET /v1/recipients?q=` — names a share could be made to.
//!
//! The one route in this service that answers something **not about the
//! caller**. Every other read is scoped to the uid that signed: their buckets,
//! their browse roots, their keys. This one reads the site's directory, so it
//! carries three limits of its own on top of the ones every route has
//! (`allowed_source_cidrs`, authentication, and the per-uid rate and
//! concurrency of companion §8.3):
//!
//! 1. **A portal token only.** The dialog that needs this is in the portal; a
//!    long-term S3 key has no use for it, and refusing one keeps the surface
//!    exactly as wide as the feature.
//! 2. **[`MIN_QUERY_CHARS`] before anything is searched.** The rate limit
//!    bounds how fast somebody can ask, not how much they learn — a patient
//!    caller walking the alphabet would read out the directory at an entirely
//!    ordinary request rate. Three characters make that walk 17 576 queries
//!    deep instead of 26.
//! 3. **A capped answer with no cursor.** No way to page is no way to walk.
//!
//! And the fourth, which is not code here at all: `ldap.suggest.*.base_dn` and
//! its filter are the operator's, so what is reachable is a decision their
//! directory expresses, not one this service takes.
//!
//! **Nothing here grants anything.** A name this route returns can still be
//! refused by the share that follows — `getpwnam`, `getgrnam` and
//! `sharing.deny_groups` decide that, as they do for a name nobody suggested —
//! and a name it never returned can still be shared with by typing it.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use s32p_api::{
    ErrorCode, MIN_QUERY_CHARS, Recipient, SuggestQuery, SuggestResponse, Suggestion, paths,
};

use crate::{auth, directory_search::Found};

/// What the route needs: somewhere to look, when the site named one.
///
/// `None` is an ordinary state — most sites will never configure
/// `ldap.suggest` — and the route is served anyway, answering an empty list.
/// **The page is not told which**, and that is the point: a portal announcing
/// "suggestions are unavailable here" would apologise for a feature the site
/// never bought, and a route that appeared and disappeared with the
/// configuration would be one more thing a client has to handle.
#[derive(Clone, Default)]
pub struct RecipientsState {
    pub directory: Option<Arc<dyn Suggests>>,
}

/// Where suggestions come from.
///
/// A trait so the route is testable without a directory server, and so a second
/// source — a Keycloak, when §4.3's swap arrives — is an implementation rather
/// than a rewrite.
#[async_trait::async_trait]
pub trait Suggests: Send + Sync {
    /// People and groups whose name starts with `query`, in that order. Never
    /// an error: a directory that cannot answer costs suggestions and nothing
    /// else, so it answers with nothing.
    async fn suggest(&self, query: &str) -> (Vec<Found>, Vec<Found>);
}

pub fn routes(state: RecipientsState) -> Router {
    Router::new()
        .route(paths::RECIPIENTS, get(suggest).fallback(not_found))
        .with_state(state)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

async fn suggest(
    State(state): State<RecipientsState>,
    who: axum::Extension<auth::Authenticated>,
    query: Result<Query<SuggestQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    // A long-term key is authenticated and is not refused as unknown — it
    // simply may not ask this. `invalid_credentials` and not `not_found`: the
    // route exists, and the caller holds the wrong kind of credential for it.
    if !who.portal_token {
        return auth::reply(ErrorCode::InvalidCredentials);
    }
    let Ok(Query(query)) = query else {
        return auth::reply(ErrorCode::MalformedRequest);
    };
    let typed = query.q.trim();
    // Counted in characters, not bytes: `q=äöü` is three.
    if typed.chars().count() < MIN_QUERY_CHARS {
        return auth::reply(ErrorCode::MalformedRequest);
    }

    let (users, groups) = match &state.directory {
        Some(directory) => directory.suggest(typed).await,
        None => (Vec::new(), Vec::new()),
    };
    let suggestions = named(users, Recipient::User)
        .chain(named(groups, Recipient::Group))
        .collect::<Vec<_>>();
    tracing::debug!(uid = who.uid, found = suggestions.len(), "suggested recipients");
    Json(SuggestResponse { suggestions }).into_response()
}

/// Found entries as suggestions, dropping any whose name a share could not be
/// made to.
///
/// A directory holds names this system cannot take — one with a space, one
/// longer than the charset allows. Offering such a name would be offering a
/// share that is refused the moment it is submitted, which is a worse answer
/// than not offering it: `Recipient`'s own parser is the rule the share will be
/// held to, so it is the rule here.
fn named(found: Vec<Found>, kind: fn(String) -> Recipient) -> impl Iterator<Item = Suggestion> {
    found.into_iter().filter_map(move |entry| {
        let to = kind(entry.name);
        to.to_string().parse::<Recipient>().ok()?;
        Some(Suggestion { to, display: entry.display })
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;

    /// A directory that answers one person and one group, whatever is asked.
    struct Anything;

    #[async_trait::async_trait]
    impl Suggests for Anything {
        async fn suggest(&self, _query: &str) -> (Vec<Found>, Vec<Found>) {
            (vec![found("mmueller", None)], vec![found("physics", None)])
        }
    }

    fn caller(portal_token: bool) -> axum::Extension<auth::Authenticated> {
        axum::Extension(auth::Authenticated {
            access_key: "alice-web".into(),
            username: "alice".into(),
            uid: 1000,
            portal_token,
        })
    }

    fn asking(q: &str) -> Result<Query<SuggestQuery>, axum::extract::rejection::QueryRejection> {
        Ok(Query(SuggestQuery { q: q.to_string() }))
    }

    fn configured() -> State<RecipientsState> {
        State(RecipientsState { directory: Some(Arc::new(Anything)) })
    }

    #[tokio::test]
    async fn only_a_portal_token_may_ask() {
        // The dialog that needs this is in the portal. A long-term S3 key has
        // no use for it, and refusing one keeps the surface exactly as wide as
        // the feature — this being the one route that reads the site's
        // directory rather than the caller's own things.
        let refused = suggest(configured(), caller(false), asking("mmu")).await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let served = suggest(configured(), caller(true), asking("mmu")).await;
        assert_eq!(served.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn too_little_typed_is_refused_before_a_directory_is_asked() {
        // `Anything` would answer whatever it was given, so a short query that
        // reached it would come back with suggestions.
        for short in ["", "m", "mm", "  mm  "] {
            let refused = suggest(configured(), caller(true), asking(short)).await;
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{short:?}");
        }
        // Characters, not bytes: three of these are three.
        let served = suggest(configured(), caller(true), asking("müß")).await;
        assert_eq!(served.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_site_with_no_directory_search_answers_an_empty_list() {
        let served = suggest(State(RecipientsState::default()), caller(true), asking("mmu")).await;
        assert_eq!(served.status(), StatusCode::OK, "the route is served either way");
    }

    fn found(name: &str, display: Option<&str>) -> Found {
        Found { name: name.to_string(), display: display.map(str::to_string) }
    }

    #[test]
    fn a_name_no_share_could_be_made_to_is_not_offered() {
        let entries = vec![
            found("mmueller", Some("Maria Müller")),
            // Real, and unusable: `getgrall` on a joined host really does
            // answer names like this, and `Recipient` refuses the space.
            found("domain users", None),
            found("physics", None),
        ];
        let offered: Vec<String> =
            named(entries, Recipient::Group).map(|s| s.to.to_string()).collect();
        assert_eq!(offered, ["group:mmueller", "group:physics"]);
    }

    #[test]
    fn a_display_name_rides_along_and_is_never_what_the_share_is_made_to() {
        let offered: Vec<Suggestion> =
            named(vec![found("mmueller", Some("Maria Müller"))], Recipient::User).collect();
        assert_eq!(offered[0].to, Recipient::User("mmueller".into()));
        assert_eq!(offered[0].display.as_deref(), Some("Maria Müller"));
    }
}
