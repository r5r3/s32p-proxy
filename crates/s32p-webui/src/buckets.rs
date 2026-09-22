//! The buckets this person can see, where they may look for more, and the
//! registration that makes one (design §7.1, §7.3).
//!
//! `GET /api/buckets` arrived in phase 2, before the page that renders it:
//! scope editing confines a key to some of its owner's buckets (§3.6) and
//! `PUT /v1/credentials/{ak}/scope` takes bucket *ids*, which nobody can choose
//! from. Browsing and registering are phase 4, and all three are relays — every
//! rule about what may be listed and what may be registered is `admind`'s and
//! the browse worker's, not this service's.
//!
//! The one thing worth saying here: **the browse query is passed on as a typed
//! query, not as a string.** `paths::browse` builds it from parameters because
//! SigV4 signs what is written, and a separator written literally where a value
//! belongs is a signature the service will not verify.

use axum::{
    Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use http::{HeaderMap, StatusCode};
use s32p_api::{BrowseQuery, ErrorCode, RegisterRequest};

use crate::api::{self, Intent, WebState, refuse};

pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/buckets", get(list).post(register))
        .route("/api/browse", get(browse))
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

/// `GET /api/browse` — the roots this person may look in, and one directory's
/// contents when the query names one.
///
/// The query is this route's whole input and it is typed, so a parameter that
/// is not one of the four is refused here rather than signed and sent.
async fn browse(
    State(state): State<WebState>,
    headers: HeaderMap,
    query: Result<Query<BrowseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Query(query)) = query else {
        return refuse(ErrorCode::MalformedRequest);
    };
    match state.client.browse(&session.token, &query).await {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => api::failed(e),
    }
}

/// `POST /api/buckets {data_path, name, password}` — a directory of this
/// person's own, served over S3 (§7.1).
///
/// The password again, as every act that changes what a credential can reach
/// does (§3.6). **Nothing about the directory is checked here**: whether it
/// exists, whether it is theirs, and whether it is under a root they may
/// register in are the proxy's and `admind`'s answers, and a second opinion
/// from this service would be one that could disagree with them.
async fn register(
    State(state): State<WebState>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    let Ok(Json(register)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if register.password.is_empty() {
        // An empty password is an anonymous bind at the far end. `admind`
        // closes that; this one does not leave the building.
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.register(&session.token, &register).await {
        Ok(made) => {
            tracing::info!(
                user = %session.username,
                bucket = %made.name,
                root = %made.root,
                "registered a bucket"
            );
            (StatusCode::CREATED, Json(made)).into_response()
        }
        Err(e) => api::failed(e),
    }
}
