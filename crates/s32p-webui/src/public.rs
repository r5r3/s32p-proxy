//! Publishing a bucket for anonymous read, and undoing it (design §17).
//!
//! Relays, like everything else here: whether a bucket may be published, and
//! under what name, are `admind`'s answers. Two things are this service's own,
//! and both are about **what goes into a signed path**:
//!
//! - **The bucket id is parsed before it is used** (`api::bucket_in_path`), as
//!   in `shares.rs` — a value holding `/` or `?` would otherwise address
//!   another route.
//! - **The password is refused empty here**, as on every other route that
//!   carries one: an empty password is an anonymous bind at the far end. An
//!   absent one is relayed as absent: `admind` lets a recently confirmed
//!   session leave it out (design note 2026-12-09).
//!
//! The publish carries a password — it widens a bucket's reach beyond the
//! cluster — and so does turning anonymous listing on, which hands every
//! holder of the URL the key list. Suffix change, rotation, turning listing
//! off and unpublish only replace or remove, so they are signed with the
//! session alone, like a revoke.

use axum::{
    Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::post,
};
use http::HeaderMap;
use s32p_api::{ErrorCode, PublicUpdateRequest, PublishRequest};

use crate::api::{self, Intent, WebState, bucket_in_path as bucket, refuse};

pub fn routes() -> Router<WebState> {
    Router::new()
        .route("/api/buckets/{bucket_id}/public", post(publish).put(update).delete(unpublish))
        .route("/api/buckets/{bucket_id}/public/rotate", post(rotate))
}

/// `POST /api/buckets/{id}/public {suffix?, password}` — publish the bucket for
/// anonymous read. A change that widens its reach, authorised like a credential
/// change (§8.6 measure 4).
async fn publish(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<PublishRequest>, axum::extract::rejection::JsonRejection>,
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
    if request.password.as_deref() == Some("") {
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.publish(&session.token, &bucket_id, &request).await {
        Ok(made) => {
            tracing::info!(
                user = %session.username,
                bucket = %bucket_id,
                public_name = %made.public_name,
                "published a bucket"
            );
            Json(made).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `PUT /api/buckets/{id}/public {suffix?, listable?, password?}` — change the
/// suffix and/or the listing flag of the public name. The password only for
/// turning listing on; `admind` answers that without one `password_required`.
async fn update(
    State(state): State<WebState>,
    Path(bucket_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<PublicUpdateRequest>, axum::extract::rejection::JsonRejection>,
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
    if request.suffix.is_none() && request.listable.is_none() {
        return refuse(ErrorCode::MalformedRequest);
    }
    if request.password.as_deref() == Some("") {
        return refuse(ErrorCode::InvalidPassword);
    }
    match state.client.update_public(&session.token, &bucket_id, &request).await {
        Ok(changed) => Json(changed).into_response(),
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `POST /api/buckets/{id}/public/rotate` — new random prefix; every URL under
/// the old one stops resolving. No password.
async fn rotate(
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
    match state.client.rotate_public(&session.token, &bucket_id).await {
        Ok(rotated) => {
            tracing::info!(
                user = %session.username,
                bucket = %bucket_id,
                public_name = %rotated.public_name,
                "rotated a bucket's public prefix"
            );
            Json(rotated).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}

/// `DELETE /api/buckets/{id}/public` — unpublish. No password: it only narrows.
async fn unpublish(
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
    match state.client.unpublish(&session.token, &bucket_id).await {
        Ok(gone) => {
            tracing::info!(user = %session.username, bucket = %bucket_id, "unpublished a bucket");
            Json(gone).into_response()
        }
        Err(e) => api::relayed(&state, &session, e),
    }
}
