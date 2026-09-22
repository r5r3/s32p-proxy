//! Sharing a bucket, and naming one somebody shared with you (design §7.2,
//! §7.3).
//!
//! Relays, like everything else here: whose bucket it is, whether a name is
//! free and what a grant means are `admind`'s answers. Two things are this
//! service's own, and both are about **what goes into a signed path**:
//!
//! - **The bucket id and the recipient are parsed before they are used.**
//!   `paths::bucket` and its neighbours substitute the value into the path and
//!   do not escape it. A recipient holding `?` would end the path and leave
//!   `admind` acting on what came before it — withdrawing a different grant —
//!   and one holding `/` would address another route outright. `Recipient`'s
//!   own parser is the charset rule, so parsing *is* the check.
//! - **The password is refused empty here**, as on every other route that
//!   carries one: an empty password is an anonymous bind at the far end, and
//!   this one does not leave the building.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
};
use http::{HeaderMap, StatusCode};
use s32p_api::{
    AliasRequest, ErrorCode, Recipient, ShareCheckQuery, ShareRequest, validate_bucket_id,
};

use crate::api::{self, Intent, WebState, refuse};

pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/buckets/{bucket_id}/shares", get(list).post(share))
        .route("/api/buckets/{bucket_id}/shares/check", get(check))
        .route("/api/buckets/{bucket_id}/shares/{recipient}", delete(revoke))
        .route("/api/aliases/{bucket_id}", put(set_alias).delete(remove_alias))
}

/// A bucket id that may be put into a signed path, or the refusal.
///
/// `not_found`, which is what `admind` answers for a bucket that is not the
/// caller's — so no answer here says whether an id exists.
fn bucket(bucket_id: &str) -> Result<(), ErrorCode> {
    validate_bucket_id(bucket_id).map_err(|_| ErrorCode::NotFound)
}

/// `GET /api/buckets/{id}/shares` — who this bucket is shared with.
async fn list(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    match state.client.shares(&session.token, &bucket_id).await {
        Ok(shares) => Json(shares).into_response(),
        Err(e) => api::failed(e),
    }
}

/// `GET /api/buckets/{id}/shares/check?to=…&name=…` — would the share reach
/// them under that name (§7.2)?
///
/// No password: it changes nothing, and it is what makes the conflict visible
/// *before* somebody types their password rather than after.
async fn check(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ShareCheckQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Read) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    let Ok(Query(query)) = query else {
        return refuse(ErrorCode::MalformedRequest);
    };
    match state.client.check_share(&session.token, &bucket_id, &query).await {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => api::failed(e),
    }
}

/// `POST /api/buckets/{id}/shares {to, access, share_as?, password}` — a
/// bucket's reach widened, which is authorised as a change to a credential is
/// (§3.6, companion §8.6 measure 4).
async fn share(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<ShareRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    let Ok(Json(request)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    if request.password.is_empty() {
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.share(&session.token, &bucket_id, &request).await {
        Ok(made) => {
            tracing::info!(
                user = %session.username,
                bucket = %bucket_id,
                to = %made.share.to,
                "shared a bucket"
            );
            Json(made).into_response()
        }
        Err(e) => api::failed(e),
    }
}

/// `DELETE /api/buckets/{id}/shares/{recipient}` — a grant withdrawn.
///
/// **No password**, and the contract is right about that: sharing widens a
/// bucket's reach and is authorised like a credential change; withdrawing
/// narrows it, and holding somebody's password over the act of taking access
/// away is a reason not to take it away.
async fn revoke(
    State(state): State<WebState>,
    Path((bucket_id, recipient)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    // Parsing is the charset check, and the charset is what keeps a recipient
    // one path segment.
    let Ok(to) = recipient.parse::<Recipient>() else {
        return refuse(ErrorCode::NotFound);
    };
    match state.client.revoke_share(&session.token, &bucket_id, &to).await {
        Ok(gone) => {
            tracing::info!(
                user = %session.username,
                bucket = %bucket_id,
                to = %gone.to,
                "withdrew a share"
            );
            Json(gone).into_response()
        }
        Err(e) => api::failed(e),
    }
}

/// `PUT /api/aliases/{bucket_id} {name}` — this person's own name for a bucket
/// somebody shared with them (§7.3, companion §4.2 rank 1).
///
/// **No password.** It changes what one person sees and reaches nobody else —
/// unlike a share, which widens a bucket's reach.
async fn set_alias(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<AliasRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    let Ok(Json(alias)) = body else {
        return refuse(ErrorCode::MalformedRequest);
    };
    match state.client.set_alias(&session.token, &bucket_id, &alias).await {
        Ok(named) => {
            tracing::info!(user = %session.username, bucket = %bucket_id, "named a bucket");
            (StatusCode::OK, Json(named)).into_response()
        }
        Err(e) => api::failed(e),
    }
}

/// `DELETE /api/aliases/{bucket_id}` — that name dropped; whatever the bucket
/// falls back to is resolved on the next listing.
async fn remove_alias(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match api::session_for(&state, &headers, Intent::Change) {
        Ok(session) => session,
        Err(why) => return refuse(why),
    };
    if let Err(why) = bucket(&bucket_id) {
        return refuse(why);
    }
    match state.client.remove_alias(&session.token, &bucket_id).await {
        Ok(dropped) => Json(dropped).into_response(),
        Err(e) => api::failed(e),
    }
}
