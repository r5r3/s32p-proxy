//! `PUT` and `DELETE /v1/aliases/{bucket_id}`: a person's own name for a bucket
//! shared with them (companion §4.2 rank 1).
//!
//! An alias is the recipient's side of a share: whatever name the sharer
//! offered, and whatever a collision left, the person can call the bucket what
//! they like. A portal token, no password: an alias renames within the caller's
//! own view and widens nothing (decided for phase 5).
//!
//! # What may be aliased
//!
//! **Only a bucket in the caller's own view** — one they see, or one a name
//! conflict hides from them, which is exactly the bucket an alias is for (§4.3).
//! Anything else, a bucket that exists and one that does not, gets `not_found`:
//! the route is not a way to learn which bucket ids exist. A bucket they own is
//! `own_bucket`: their own name outranks an alias, so it could never apply.
//!
//! **Not a name another of their buckets is seen under.** An alias outranks
//! every share, so one taking a name in use would silently re-point it at a
//! different bucket — what §4.3 promises never happens to a person, and a
//! share is held to (§4.4). It is `bucket_name_taken`; they rename the other
//! first. The same bucket is no conflict with itself.
//!
//! Every change reaches the caller's keys at once when the proxy confirms it,
//! as a share does (phase 5.3b).

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path as UrlPath, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use s32p_api::{AliasRequest, AliasResult, ErrorCode};
use s32p_directory::{NameSource, validate_bucket_name};

use crate::{
    audit::Event,
    auth::Authenticated,
    authorize,
    server::PeerAddr,
    shares::{SharesState, failed, propagation},
};

/// `PUT /v1/aliases/{bucket_id}`.
pub async fn set(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("alias.set", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    let Ok(AliasRequest { name }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not an alias request");
    };
    if validate_bucket_name(&name).is_err() {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    }
    let view = match state.people.buckets_for_uid(who.uid).await {
        Ok(Some(view)) => view,
        // No passwd entry: nobody whose view could hold it.
        Ok(None) => return event.refuse(ErrorCode::NotFound, "the caller has no view"),
        Err(e) => return failed(&event, "resolving the caller's view failed", &e),
    };
    match view.views.iter().find(|v| v.bucket_id == bucket_id) {
        Some(seen) if seen.name_source == NameSource::Owner => {
            return event.refuse(ErrorCode::OwnBucket, "the caller owns the bucket");
        }
        Some(_) => {}
        None if view.shadowed.iter().any(|s| s.bucket_id == bucket_id) => {}
        None => return event.refuse(ErrorCode::NotFound, "not a bucket in the caller's view"),
    }
    if view.views.iter().any(|v| v.bucket_name == name && v.bucket_id != bucket_id) {
        return event.refuse(ErrorCode::BucketNameTaken, "another bucket of theirs has the name");
    }

    if let Err(e) = state.aliases.set(who.uid, &bucket_id, &name).await {
        return failed(&event, "storing the alias failed", &e);
    }
    let visible_within_secs = propagation(&state, Some(who.uid)).await;
    event.succeed(StatusCode::OK);
    tracing::info!(uid = who.uid, bucket_id = %bucket_id, name = %name, "an alias was set");
    Json(AliasResult { bucket_id, name: Some(name), visible_within_secs }).into_response()
}

/// `DELETE /v1/aliases/{bucket_id}`. Only the caller's own document is read, so
/// no check of the view: an alias they do not have is `not_found`, and that says
/// nothing about anybody else's buckets.
pub async fn remove(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let mut event = Event::for_caller("alias.remove", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    match state.aliases.remove(who.uid, &bucket_id).await {
        Ok(true) => {}
        Ok(false) => return event.refuse(ErrorCode::NotFound, "the caller has no such alias"),
        Err(e) => return failed(&event, "removing the alias failed", &e),
    }
    let visible_within_secs = propagation(&state, Some(who.uid)).await;
    event.succeed(StatusCode::OK);
    tracing::info!(uid = who.uid, bucket_id = %bucket_id, "an alias was removed");
    Json(AliasResult { bucket_id, name: None, visible_within_secs }).into_response()
}
