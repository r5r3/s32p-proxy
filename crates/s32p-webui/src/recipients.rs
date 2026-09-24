//! `GET /api/recipients?q=` — names the share dialog can offer (design §7.2).
//!
//! A relay, and a short one: whether a site suggests anything at all, where it
//! looks and what it will return are `admind`'s, and an empty list is an
//! ordinary answer — from a site that configured no directory search as much as
//! from a query that matched nothing. **The page is not told which**, and that
//! is deliberate: a portal that said "suggestions are unavailable here" would
//! be apologising for a feature the site never bought.
//!
//! Two things are this service's own:
//!
//! - **The query goes on as a typed query**, so `paths::recipients` builds the
//!   query string. SigV4 signs what is written, and a separator written
//!   literally where a value belongs is a signature `admind` will not verify.
//! - **A short query is refused here** rather than signed and sent. It is
//!   `admind`'s rule ([`MIN_QUERY_CHARS`]) and the page keeps it too; this is
//!   the middle of three, and the cheapest place to stop a keystroke that can
//!   only be refused.

use axum::{
    Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use s32p_api::{ErrorCode, MIN_QUERY_CHARS, SuggestQuery};

use crate::api::{self, Intent, WebState, refuse};

pub fn routes() -> Router<WebState> {
    Router::new().route("/api/recipients", get(suggest))
}

async fn suggest(
    State(state): State<WebState>,
    headers: axum::http::HeaderMap,
    query: Result<Query<SuggestQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Query(query)) = query else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if query.q.trim().chars().count() < MIN_QUERY_CHARS {
        return refuse(ErrorCode::MalformedRequest);
    }
    match state.client.suggest(&session.token, &query).await {
        Ok(found) => Json(found).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}
