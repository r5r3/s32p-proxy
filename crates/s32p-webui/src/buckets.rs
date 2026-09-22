//! `/api/buckets` — the buckets this person can see (design §7.1).
//!
//! **Arriving in phase 2 rather than phase 3, for one reason:** scope editing
//! on the profile page confines a key to some of its owner's buckets (§3.6),
//! and `PUT /v1/credentials/{ak}/scope` takes bucket *ids*. A list of ids is
//! not something anybody can choose from, so the page needs the names — which
//! is this call. Phase 3 renders the same answer as a page of its own; this is
//! the relay, and nothing more.

use axum::{
    Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use http::HeaderMap;

use crate::api::{self, Intent, WebState, refuse};

pub fn routes() -> Router<WebState> {
    Router::new().route("/api/buckets", get(list))
}

/// `GET /api/buckets` — every bucket the caller sees, and the conflicts among
/// them, in the one call §7.0 asks for.
async fn list(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    match state.client.buckets(&session.token).await {
        Ok(buckets) => Json(buckets).into_response(),
        Err(e) => api::failed(e),
    }
}
