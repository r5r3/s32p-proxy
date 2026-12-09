//! Publishing one's own bucket for anonymous read (companion §17).
//!
//! - `POST /v1/buckets/{id}/public` — publish. A portal token **and the
//!   password**: publishing widens a bucket's reach beyond the cluster, so a
//!   web UI holding its users' tokens must not be able to do it for them
//!   (§8.6 measure 4, the same rule as a share).
//! - `PUT /v1/buckets/{id}/public` — change the owner-chosen suffix and/or the
//!   listing flag. A portal token, and **the password only for turning listing
//!   on**: that hands every holder of the URL the whole key list, which is more
//!   reach. A suffix change and turning listing off need none; turning it on
//!   without one is `password_required`. A name the operators assigned
//!   (`s32p-ctl bucket publish --name`) has no suffix to change:
//!   `public_name_assigned`.
//! - `POST /v1/buckets/{id}/public/rotate` — mint a new random prefix, which
//!   kills every URL under the old one (§17.2). Token only. An assigned name
//!   is replaced by `<random-prefix>-<assigned name>` — the owner's way to
//!   revoke a guessable address without an operator.
//! - `DELETE /v1/buckets/{id}/public` — unpublish. Token only: it only
//!   narrows, like a revoke.
//!
//! # The switch
//!
//! When the proxy's facts say `public_sharing.enabled` is off, every route
//! answers `not_found`, as a route that does not exist (§17.7) — the proxy
//! enforces its own copy regardless, and `admind` does not serve what the
//! proxy will not answer. With no channel, the routes are served: the proxy
//! is the enforcement point either way.
//!
//! # Order
//!
//! As for a share (`crate::shares`): every refusal that does not depend on the
//! password comes before it, so none of them costs a password attempt.
//!
//! # After
//!
//! A change tells the proxy the public name over the channel — the cached
//! resolution is dropped and the bucket's anonymous worker retired at once —
//! and answers `visible_within_secs: 0` only when the proxy confirmed it.
//! A rename or rotation tells it **both** names, so the old one stops
//! resolving too.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path as UrlPath, State},
    response::{IntoResponse, Response},
    routing::post,
};
use http::StatusCode;
use s32p_admin::PublicNameTaken;
use s32p_api::{
    ErrorCode, PUBLIC_PREFIX_LEN, PublicResult, PublicUpdateRequest, PublishRequest, RotateRequest,
    UnpublishedResult, compose_public_name, paths, split_public_name,
};
use s32p_directory::BucketDoc;

use crate::{
    audit::Event,
    auth::{self, Authenticated},
    authorize,
    buckets::{BucketStore, Unpublish},
    login::LoginState,
    proxy_channel::{Facts, InvalidatePublic},
    ratelimit::Place,
    server::PeerAddr,
};

/// Fallback for `visible_within_secs` when there is no channel and the proxy
/// has never said: the same default the share routes' configuration carries.
const DEFAULT_PROPAGATION_SECS: u32 = 120;

#[derive(Clone)]
pub struct PublicState {
    pub buckets:    Arc<dyn BucketStore>,
    /// Login's rules, which a publish is held to, and its password check.
    /// `None` when no login provider is configured: then nothing can authorise
    /// a publish, and the routes answer as routes that do not exist.
    pub login:      Option<LoginState>,
    /// The proxy's channel, told the public name after every change. `None`:
    /// the change reaches the proxy when its cache expires.
    pub invalidate: Option<Arc<dyn InvalidatePublic>>,
    /// What the proxy says about this deployment, including whether public
    /// sharing is on at all there.
    pub facts:      Option<Arc<dyn Facts>>,
}

impl PublicState {
    pub fn new(buckets: Arc<dyn BucketStore>, login: Option<LoginState>) -> Self {
        Self { buckets, login, invalidate: None, facts: None }
    }

    pub fn with_invalidate(mut self, invalidate: Arc<dyn InvalidatePublic>) -> Self {
        self.invalidate = Some(invalidate);
        self
    }

    pub fn with_facts(mut self, facts: Arc<dyn Facts>) -> Self {
        self.facts = Some(facts);
        self
    }
}

/// The routes, for behind authentication.
pub fn routes(state: PublicState) -> Router {
    Router::new()
        .route(
            paths::BUCKET_PUBLIC,
            post(publish).put(update).delete(unpublish).fallback(not_found),
        )
        .route(paths::BUCKET_PUBLIC_ROTATE, post(rotate).fallback(not_found))
        .with_state(state)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

/// The proxy's switch, when the proxy has said: off means these routes do not
/// exist here.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn enabled(state: &PublicState, event: &Event) -> Result<bool, Response> {
    if let Some(facts) = &state.facts
        && let Some(f) = facts.facts().await
        && !f.public_sharing_enabled
    {
        return Err(event.refuse(ErrorCode::NotFound, "public sharing is not enabled on this site"));
    }
    Ok(true)
}

/// The bucket, if `uid` owns it. Not theirs and not there are the same answer.
async fn owned(
    state: &PublicState,
    bucket_id: &str,
    uid: u32,
) -> anyhow::Result<Option<BucketDoc>> {
    Ok(state.buckets.get(bucket_id).await?.filter(|b| b.owner_uid == Some(uid)))
}

/// `POST /v1/buckets/{id}/public`.
async fn publish(
    State(state): State<PublicState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.publish", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    if let Err(refused) = enabled(&state, &event).await {
        return refused;
    }
    let Ok(PublishRequest { suffix, listable, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a publish request");
    };
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    // An absent suffix defaults to the bucket's canonical name; an explicitly
    // empty one means a prefix-only name (§17.2 — the suffix adds no entropy,
    // so a bare random prefix is just as unguessable).
    let suffix = match suffix.as_deref() {
        None => Some(bucket.name.clone()),
        Some("") => None,
        Some(s) => Some(s.to_string()),
    };
    // Listing is the owner's choice, off by default (§17.10 Q8).
    let listable = listable.unwrap_or(false);
    // The prefix is minted here, from the CSPRNG: the public URL is a
    // capability URL because of it (§17.2).
    let prefix = s32p_support::keygen::random_public_prefix(PUBLIC_PREFIX_LEN);
    let Some(name) = compose_public_name(&prefix, suffix.as_deref()) else {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    };

    // The password, or a window one opened a moment ago (design note
    // 2026-12-09).
    if let Err(refused) =
        authorize::step_up(login, &who, password, place.as_deref(), &mut event).await
    {
        return refused;
    }

    match state
        .buckets
        .set_public(&bucket.id, who.uid, &name, listable, &who.username)
        .await
    {
        Ok(outcome) => finish(&state, &mut event, &bucket.id, outcome, None, listable).await,
        Err(e) if e.downcast_ref::<PublicNameTaken>().is_some() => {
            event.refuse(ErrorCode::PublicNameTaken, "the generated public name was taken")
        }
        Err(e) => failed(&event, "storing the publication failed", &e),
    }
}

/// `PUT /v1/buckets/{id}/public` — change the suffix and/or the listing flag,
/// keeping the prefix. At least one field must be set. The password only for
/// turning listing on (see the module docs).
async fn update(
    State(state): State<PublicState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.public_update", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    if let Err(refused) = enabled(&state, &event).await {
        return refused;
    }
    let Ok(PublicUpdateRequest { suffix, listable, password }) = serde_json::from_slice(&body)
    else {
        return event.refuse(ErrorCode::MalformedRequest, "not a public update request");
    };
    if suffix.is_none() && listable.is_none() {
        return event.refuse(ErrorCode::MalformedRequest, "nothing to change");
    }
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    let Some(current) = &bucket.public else {
        return event.refuse(ErrorCode::NotFound, "the bucket is not published");
    };
    // An operator-assigned name has no prefix to keep and no suffix to edit
    // (design note 2026-12-09): the owner may rotate it to a random name,
    // toggle listing or withdraw it, but not reword it.
    if suffix.is_some() && current.assigned_by.is_some() {
        return event.refuse(ErrorCode::PublicNameAssigned, "the operators assigned this name");
    }
    // A suffix change keeps the prefix — the capability — so outstanding URLs
    // keep working; an absent suffix keeps the current name, an empty one
    // strips it down to the bare prefix (§17.2).
    let name = match &suffix {
        Some(suffix) => {
            let Some((prefix, _)) = split_public_name(&current.name) else {
                return failed(
                    &event,
                    "the stored public name is not one this build composed",
                    &anyhow::anyhow!("unsplittable public name"),
                );
            };
            let suffix = if suffix.is_empty() { None } else { Some(suffix.as_str()) };
            match compose_public_name(prefix, suffix) {
                Some(name) => name,
                None => {
                    return event
                        .refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
                }
            }
        }
        None => current.name.clone(),
    };
    let listable = listable.unwrap_or(current.listable);

    // Turning listing on hands every holder of the URL the whole key list:
    // more reach, so the password, as at publish (§8.6 measure 4). Last, once
    // everything that could refuse it anyway has. A suffix change and turning
    // listing off do not look at a password they were sent.
    if listable
        && !current.listable
        && let Err(refused) =
            authorize::step_up(login, &who, password, place.as_deref(), &mut event).await
    {
        return refused;
    }

    match state
        .buckets
        .set_public(&bucket.id, who.uid, &name, listable, &who.username)
        .await
    {
        Ok(outcome) => {
            finish(&state, &mut event, &bucket.id, outcome, Some(&current.name), listable).await
        }
        Err(e) if e.downcast_ref::<PublicNameTaken>().is_some() => {
            event.refuse(ErrorCode::PublicNameTaken, "the public name was taken")
        }
        Err(e) => failed(&event, "storing the update failed", &e),
    }
}

/// `POST /v1/buckets/{id}/public/rotate` — new prefix, same suffix.
async fn rotate(
    State(state): State<PublicState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.public_rotate", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    if let Err(refused) = enabled(&state, &event).await {
        return refused;
    }
    if !body.is_empty() && serde_json::from_slice::<RotateRequest>(&body).is_err() {
        return event.refuse(ErrorCode::MalformedRequest, "not a rotate request");
    }
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    let Some(current) = &bucket.public else {
        return event.refuse(ErrorCode::NotFound, "the bucket is not published");
    };
    // The suffix (if any) and the listing flag survive the rotation — a
    // prefix-only name stays prefix-only; a stored name this build cannot
    // split falls back to the bucket's canonical name rather than failing.
    // An operator-assigned name becomes the suffix of the random name that
    // replaces it, so the address stays readable (design note 2026-12-09):
    // this is how an owner revokes a guessable address without an operator.
    let suffix = if current.assigned_by.is_some() {
        Some(current.name.clone())
    } else {
        split_public_name(&current.name)
            .map(|(_, s)| s.map(str::to_string))
            .unwrap_or_else(|| Some(bucket.name.clone()))
    };
    let listable = current.listable;
    let prefix = s32p_support::keygen::random_public_prefix(PUBLIC_PREFIX_LEN);
    let Some(name) = compose_public_name(&prefix, suffix.as_deref()) else {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    };

    match state
        .buckets
        .set_public(&bucket.id, who.uid, &name, listable, &who.username)
        .await
    {
        Ok(outcome) => {
            finish(&state, &mut event, &bucket.id, outcome, Some(&current.name), listable).await
        }
        Err(e) if e.downcast_ref::<PublicNameTaken>().is_some() => {
            event.refuse(ErrorCode::PublicNameTaken, "the generated public name was taken")
        }
        Err(e) => failed(&event, "storing the rotation failed", &e),
    }
}

/// `DELETE /v1/buckets/{id}/public`.
async fn unpublish(
    State(state): State<PublicState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let mut event = Event::for_caller("bucket.unpublish", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    if let Err(refused) = enabled(&state, &event).await {
        return refused;
    }
    let old_name = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket.public.map(|p| p.name),
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    match state.buckets.unpublish(&bucket_id, who.uid).await {
        Ok(Unpublish::Removed) => {}
        Ok(Unpublish::NotPublic | Unpublish::NotTheirs) => {
            return event.refuse(ErrorCode::NotFound, "no such publication of the caller's");
        }
        Err(e) => return failed(&event, "withdrawing the publication failed", &e),
    }
    let within = propagate(&state, old_name.as_deref(), &bucket_id).await;
    event.succeed(StatusCode::OK);
    tracing::info!(uid = who.uid, bucket_id = %bucket_id, public_name = ?old_name, "a bucket was unpublished");
    Json(UnpublishedResult { bucket_id, visible_within_secs: within }).into_response()
}

/// The write's outcome as a response, telling the proxy the name(s) that
/// changed: the new one always, the old one too on a rename or rotation.
/// `old_name` is the name the bucket was published under before the write, if
/// any — on `Unchanged` it is the name now in effect. `listable` is the flag
/// the write put in effect.
async fn finish(
    state: &PublicState,
    event: &mut Event,
    bucket_id: &str,
    outcome: s32p_admin::PublicWrite,
    old_name: Option<&str>,
    listable: bool,
) -> Response {
    use s32p_admin::PublicWrite::*;
    let (name, status) = match &outcome {
        Published { name } => (name.clone(), StatusCode::CREATED),
        Renamed { name, .. } => (name.clone(), StatusCode::OK),
        Updated { name } => (name.clone(), StatusCode::OK),
        // The name asked for is already in effect.
        Unchanged => match old_name {
            Some(name) => (name.to_string(), StatusCode::OK),
            None => return event.refuse(ErrorCode::NotFound, "no such publication"),
        },
        NotTheirs => {
            return event.refuse(ErrorCode::NotFound, "no longer a bucket of the caller's");
        }
    };
    let within = propagate(state, Some(&name), bucket_id).await;
    if let Some(old) = old_name
        && old != name
    {
        propagate(state, Some(old), bucket_id).await;
    }
    event.succeed(status);
    tracing::info!(
        bucket_id = %bucket_id,
        public_name = %name,
        old_name = ?old_name,
        listable,
        outcome = ?outcome,
        "a bucket's publication changed"
    );
    (
        status,
        Json(PublicResult {
            bucket_id: bucket_id.to_string(),
            public_name: name,
            listable,
            visible_within_secs: within,
        }),
    )
        .into_response()
}

/// Tell the proxy about `name`, and say how long the change takes to reach it:
/// 0 only when the proxy confirmed it, otherwise how long its caches hold.
async fn propagate(state: &PublicState, name: Option<&str>, bucket_id: &str) -> u32 {
    let Some(name) = name else {
        return crate::proxy_channel::propagation_secs(
            state.facts.as_ref(),
            DEFAULT_PROPAGATION_SECS,
        )
        .await;
    };
    let told = match &state.invalidate {
        Some(channel) => channel.invalidate_public_name(name, bucket_id).await,
        None => false,
    };
    if told {
        return 0;
    }
    crate::proxy_channel::propagation_secs(state.facts.as_ref(), DEFAULT_PROPAGATION_SECS).await
}

pub(crate) fn failed(event: &Event, what: &'static str, error: &anyhow::Error) -> Response {
    tracing::warn!(action = event.action, error = %format!("{error:#}"), "{what}");
    event.refuse(ErrorCode::Internal, what)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex, time::SystemTime};

    use axum::body::Body;
    use http::Request;
    use s32p_api::{ApiError, PublicResult, UnpublishedResult};
    use s32p_directory::{AccessLevel, AclEntry, Principal, PublicDoc, now_unix};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::ApiState,
        auth::AuthState,
        buckets::{ShareWrite, Unshare},
        config::{PortalTokenConfig, RateLimitConfig},
        host_pin::ServerNames,
        provider::Person,
        static_users::StaticUsers,
        tokens::PortalTokens,
    };

    const ALICE: u32 = 4242;
    const BOB: u32 = 4343;
    const PASSWORD: &str = "correct horse";
    const KEY: &str = "alice";
    const KEY_SECRET: &str = "alice-secret";

    fn accounts(username: &str) -> anyhow::Result<Option<Person>> {
        let person = |username: &str, uid| Person {
            username: username.to_string(),
            uid,
            groups: vec!["s3-users".to_string()],
        };
        Ok(match username {
            "alice" => Some(person("alice", ALICE)),
            "bob" => Some(person("bob", BOB)),
            "root" => Some(person("root", 0)),
            _ => None,
        })
    }

    /// Buckets in memory, with the ownership check inside the write, as the
    /// real store's is.
    #[derive(Default)]
    struct Memory(Mutex<HashMap<String, BucketDoc>>);

    impl Memory {
        fn doc(&self, id: &str) -> BucketDoc {
            self.0.lock().unwrap()[id].clone()
        }
    }

    #[async_trait::async_trait]
    impl BucketStore for Memory {
        async fn get(&self, bucket_id: &str) -> anyhow::Result<Option<BucketDoc>> {
            Ok(self.0.lock().unwrap().get(bucket_id).cloned())
        }

        async fn create_owned(
            &self,
            _: u32,
            _: &str,
            _: &str,
            _: Vec<AclEntry>,
        ) -> anyhow::Result<Option<String>> {
            unreachable!("public routes register nothing")
        }

        async fn owned_names(&self, _: u32) -> anyhow::Result<Vec<String>> {
            unreachable!("public routes register nothing")
        }

        async fn delete_owned(&self, _: &str, _: u32) -> anyhow::Result<Option<BucketDoc>> {
            unreachable!("public routes register nothing")
        }

        async fn share(
            &self,
            _: &str,
            _: u32,
            _: Principal,
            _: AccessLevel,
            _: Option<String>,
            _: usize,
        ) -> anyhow::Result<ShareWrite> {
            unreachable!("public routes share nothing")
        }

        async fn unshare(&self, _: &str, _: u32, _: &Principal) -> anyhow::Result<Unshare> {
            unreachable!("public routes share nothing")
        }

        async fn group_share_names(&self, _: &str) -> anyhow::Result<Vec<(String, String)>> {
            Ok(Vec::new())
        }

        async fn set_public(
            &self,
            bucket_id: &str,
            owner_uid: u32,
            public_name: &str,
            listable: bool,
            published_by: &str,
        ) -> anyhow::Result<s32p_admin::PublicWrite> {
            let mut docs = self.0.lock().unwrap();
            let Some(bucket) = docs.get_mut(bucket_id).filter(|b| b.owner_uid == Some(owner_uid))
            else {
                return Ok(s32p_admin::PublicWrite::NotTheirs);
            };
            let assigned_by = bucket
                .public
                .as_ref()
                .filter(|cur| cur.name == public_name)
                .and_then(|cur| cur.assigned_by.clone());
            let new = PublicDoc {
                name: public_name.to_string(),
                published_at: now_unix(),
                published_by: published_by.to_string(),
                listable,
                assigned_by,
            };
            let outcome = match &bucket.public {
                Some(cur) if cur.name == new.name && cur.listable == new.listable => {
                    s32p_admin::PublicWrite::Unchanged
                }
                Some(cur) if cur.name == new.name => {
                    s32p_admin::PublicWrite::Updated { name: new.name.clone() }
                }
                Some(cur) => s32p_admin::PublicWrite::Renamed {
                    old:  cur.name.clone(),
                    name: new.name.clone(),
                },
                None => s32p_admin::PublicWrite::Published { name: new.name.clone() },
            };
            bucket.public = Some(new);
            Ok(outcome)
        }

        async fn unpublish(&self, bucket_id: &str, owner_uid: u32) -> anyhow::Result<Unpublish> {
            let mut docs = self.0.lock().unwrap();
            let Some(bucket) = docs.get_mut(bucket_id).filter(|b| b.owner_uid == Some(owner_uid))
            else {
                return Ok(Unpublish::NotTheirs);
            };
            let removed = bucket.public.take().is_some();
            Ok(if removed { Unpublish::Removed } else { Unpublish::NotPublic })
        }
    }

    fn own_bucket(id: &str, name: &str, owner: u32) -> BucketDoc {
        BucketDoc {
            id:         id.into(),
            name:       name.into(),
            data_path:  format!("/data/{id}"),
            acl:        vec![AclEntry {
                principal:  Principal::Uid { uid: owner },
                access:     AccessLevel::ReadWrite,
                share_as:   None,
                created_at: Some(1),
            }],
            owner_uid:  Some(owner),
            created_at: Some(1),
            public:     None,
        }
    }

    /// Records the public names it was told about; answers as a proxy that
    /// confirmed, unless `unreachable`.
    #[derive(Default)]
    struct Told(Mutex<Vec<String>>, std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl InvalidatePublic for Told {
        async fn invalidate_public_name(&self, name: &str, _bucket_id: &str) -> bool {
            self.0.lock().unwrap().push(name.to_string());
            !self.1.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// A proxy that says whether public sharing is on, or has not answered.
    struct Says(Option<bool>);

    #[async_trait::async_trait]
    impl Facts for Says {
        async fn facts(&self) -> Option<s32p_support::channel::ProxyFacts> {
            self.0.map(|enabled| s32p_support::channel::ProxyFacts {
                endpoint:               None,
                region:                 "us-east-1".into(),
                propagation_secs:       120,
                public_sharing_enabled: enabled,
            })
        }
    }

    struct Service {
        router:  axum::Router,
        tokens:  Arc<PortalTokens>,
        buckets: Arc<Memory>,
        told:    Arc<Told>,
    }

    fn service(public_enabled: Option<bool>) -> Service {
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: {KEY}\n    secret_key: {KEY_SECRET}\n    \
             username: alice\n    uid: {ALICE}\n    gid: {ALICE}\nbuckets: []\n"
        );
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(&yaml).unwrap());
        let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
        let auth = AuthState::new(dir.clone(), tokens.clone(), &RateLimitConfig::default());
        let users = format!(
            "users:\n  - username: alice\n    password: {PASSWORD}\n    uid: {ALICE}\n    groups: [s3-users]\n"
        );
        let login = LoginState {
            provider: Arc::new(StaticUsers::from_yaml_str(&users).unwrap()),
            tokens: tokens.clone(),
            limits: auth.limits.clone(),
            auth: auth.clone(),
            required_group: "s3-users".into(),
            never_login: Arc::from(vec!["storage-admin".to_string()]),
            accounts,
        };
        let buckets = Arc::new(Memory::default());
        buckets
            .0
            .lock()
            .unwrap()
            .insert("b-mine".to_string(), own_bucket("b-mine", "runs", ALICE));
        buckets
            .0
            .lock()
            .unwrap()
            .insert("b-mine-2".to_string(), own_bucket("b-mine-2", "logs", ALICE));
        buckets
            .0
            .lock()
            .unwrap()
            .insert("b-theirs".to_string(), own_bucket("b-theirs", "theirs", BOB));
        let told = Arc::new(Told::default());
        let mut state =
            PublicState::new(buckets.clone(), Some(login.clone())).with_invalidate(told.clone());
        if let Some(enabled) = public_enabled {
            state = state.with_facts(Arc::new(Says(Some(enabled))));
        }
        let names = ServerNames::new(&["admind.example".to_string()]).unwrap();
        let router = crate::server::router(
            auth,
            ApiState::new(dir),
            Some(login),
            names,
            crate::server::Features { public: Some(state), ..Default::default() },
        );
        Service { router, tokens, buckets, told }
    }

    fn token(service: &Service) -> (String, String) {
        let token = service.tokens.issue(ALICE, "alice").unwrap();
        (token.access_key, token.secret_key)
    }

    fn long_term() -> (String, String) {
        (KEY.to_string(), KEY_SECRET.to_string())
    }

    fn signed(
        method: &str,
        path: &str,
        body: &str,
        (key, secret): &(String, String),
    ) -> Request<Body> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://admind.example:8081{path}"))
            .body(body.as_bytes().to_vec())
            .unwrap();
        s32p_support::sign_request(&mut request, key, secret, "us-east-1", "s3", SystemTime::now())
            .unwrap();
        let (mut parts, body) = request.into_parts();
        parts.uri = path.parse().unwrap();
        Request::from_parts(parts, Body::from(body))
    }

    async fn answer(service: &Service, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = service.router.clone().oneshot(request).await.expect("infallible");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap().to_vec();
        (status, body)
    }

    fn code(body: &[u8]) -> ErrorCode {
        serde_json::from_slice::<ApiError>(body)
            .unwrap_or_else(|_| panic!("an error body: {}", String::from_utf8_lossy(body)))
            .error
    }

    fn publish_body(suffix: Option<&str>, password: &str) -> String {
        match suffix {
            Some(s) => {
                format!(r#"{{"suffix":"{s}","password":"{password}"}}"#)
            }
            None => format!(r#"{{"password":"{password}"}}"#),
        }
    }

    fn publish_body_listable(listable: bool, password: &str) -> String {
        format!(r#"{{"listable":{listable},"password":"{password}"}}"#)
    }

    async fn publish(
        service: &Service,
        bucket: &str,
        suffix: Option<&str>,
        password: &str,
        creds: &(String, String),
    ) -> (StatusCode, Vec<u8>) {
        answer(
            service,
            signed("POST", &paths::bucket_public(bucket), &publish_body(suffix, password), creds),
        )
        .await
    }

    #[tokio::test]
    async fn a_publish_with_token_and_password_stores_a_prefixed_name_and_tells_the_proxy() {
        let service = service(Some(true));
        let (status, body) = publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(result.visible_within_secs, 0, "the proxy confirmed it");
        let (prefix, suffix) = split_public_name(&result.public_name).expect("our shape");
        assert_eq!(prefix.len(), PUBLIC_PREFIX_LEN);
        assert_eq!(suffix, Some("runs"), "the suffix defaults to the bucket's name");

        let stored = service.buckets.doc("b-mine").public.unwrap();
        assert_eq!(stored.name, result.public_name);
        assert_eq!(stored.published_by, "alice");
        assert_eq!(service.told.0.lock().unwrap().as_slice(), [result.public_name.as_str()]);
    }

    #[tokio::test]
    async fn only_the_owner_with_a_portal_token_and_the_password_publishes() {
        let service = service(Some(true));
        // Somebody else's bucket and one that does not exist: one answer.
        for bucket in ["b-theirs", "b-nothing"] {
            let (status, body) = publish(&service, bucket, None, PASSWORD, &token(&service)).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::NOT_FOUND, ErrorCode::NotFound),
                "{bucket}"
            );
        }
        // A wrong password, and a long-term key: each its own answer, and no write.
        let (status, body) = publish(&service, "b-mine", None, "wrong", &token(&service)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::InvalidPassword));
        let (status, body) = publish(&service, "b-mine", None, PASSWORD, &long_term()).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PortalTokenRequired));
        assert!(service.buckets.doc("b-mine").public.is_none());
        assert!(service.told.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn when_the_proxy_says_the_switch_is_off_the_routes_do_not_exist() {
        let service = service(Some(false));
        let (status, body) = publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
        // And the token-only routes too.
        let (status, body) = answer(
            &service,
            signed("DELETE", &paths::bucket_public("b-mine"), "", &token(&service)),
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
        assert!(service.buckets.doc("b-mine").public.is_none());
    }

    #[tokio::test]
    async fn a_suffix_change_keeps_the_prefix_and_a_rotation_changes_only_it() {
        let service = service(Some(true));
        let (_, body) = publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        let first: PublicResult = serde_json::from_slice(&body).unwrap();
        service.told.0.lock().unwrap().clear();

        // Suffix change: token only, no password.
        let suffix_body = r#"{"suffix":"public-runs"}"#;
        let (status, body) = answer(
            &service,
            signed("PUT", &paths::bucket_public("b-mine"), suffix_body, &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let renamed: PublicResult = serde_json::from_slice(&body).unwrap();
        let (prefix, suffix) = split_public_name(&renamed.public_name).unwrap();
        assert_eq!(suffix, Some("public-runs"));
        assert_eq!(prefix, split_public_name(&first.public_name).unwrap().0, "the prefix survives");
        // Both names were told to the proxy: the new one first, then the old
        // one that must stop resolving.
        assert_eq!(
            service.told.0.lock().unwrap().as_slice(),
            [renamed.public_name.as_str(), first.public_name.as_str()]
        );

        // Rotation: new prefix, same suffix.
        service.told.0.lock().unwrap().clear();
        let (status, body) = answer(
            &service,
            signed("POST", &paths::bucket_public_rotate("b-mine"), "{}", &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let rotated: PublicResult = serde_json::from_slice(&body).unwrap();
        let (new_prefix, suffix) = split_public_name(&rotated.public_name).unwrap();
        assert_eq!(suffix, Some("public-runs"), "the suffix survives a rotation");
        assert_ne!(new_prefix, prefix, "the prefix was rotated");
        assert_eq!(
            service.told.0.lock().unwrap().as_slice(),
            [rotated.public_name.as_str(), renamed.public_name.as_str()],
            "new first, then the old one that must stop resolving"
        );
    }

    #[tokio::test]
    async fn an_assigned_name_cannot_be_reworded_but_can_be_rotated_away() {
        let service = service(Some(true));
        // As `s32p-ctl bucket publish --name` leaves it.
        service.buckets.0.lock().unwrap().get_mut("b-mine").unwrap().public = Some(PublicDoc {
            name:         "climate-data".into(),
            published_at: 1,
            published_by: "root".into(),
            listable:     false,
            assigned_by:  Some("root".into()),
        });

        // No suffix to edit: refused before anything is written or told.
        let (status, body) = answer(
            &service,
            signed("PUT", &paths::bucket_public("b-mine"), r#"{"suffix":"x"}"#, &token(&service)),
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::PublicNameAssigned));
        assert_eq!(service.buckets.doc("b-mine").public.unwrap().name, "climate-data");
        assert!(service.told.0.lock().unwrap().is_empty());

        // The listing switch is the owner's still, and keeps the name assigned.
        let (status, body) = answer(
            &service,
            signed(
                "PUT",
                &paths::bucket_public("b-mine"),
                &format!(r#"{{"listable":true,"password":"{PASSWORD}"}}"#),
                &token(&service),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let public = service.buckets.doc("b-mine").public.unwrap();
        assert!(public.listable);
        assert_eq!(public.assigned_by.as_deref(), Some("root"), "still the operators' name");

        // A rotation replaces it with a random prefix before the old name, and
        // the result is the owner's own name from then on.
        let (status, body) = answer(
            &service,
            signed("POST", &paths::bucket_public_rotate("b-mine"), "{}", &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let rotated: PublicResult = serde_json::from_slice(&body).unwrap();
        let (prefix, suffix) = split_public_name(&rotated.public_name).unwrap();
        assert_eq!(prefix.len(), PUBLIC_PREFIX_LEN);
        assert_eq!(suffix, Some("climate-data"));
        assert!(rotated.listable, "the listing choice survives");
        let public = service.buckets.doc("b-mine").public.unwrap();
        assert_eq!(public.assigned_by, None, "a random name is nobody's assignment");
        assert!(
            service.told.0.lock().unwrap().contains(&"climate-data".to_string()),
            "the proxy is told the assigned name stops resolving"
        );
    }

    #[tokio::test]
    async fn listing_is_the_owners_choice_and_off_by_default() {
        let service = service(Some(true));
        // Default: not listable.
        let (status, body) = publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        assert_eq!(status, StatusCode::CREATED);
        let result: PublicResult = serde_json::from_slice(&body).unwrap();
        assert!(!result.listable);
        assert!(!service.buckets.doc("b-mine").public.unwrap().listable);

        // Chosen at publish: listable, and the answer says so.
        let (status, body) = answer(
            &service,
            signed(
                "POST",
                &paths::bucket_public("b-theirs"),
                &publish_body_listable(true, PASSWORD),
                &token(&service),
            ),
        )
        .await;
        // b-theirs is bob's: not alice's to publish.
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));

        // On a second bucket of alice's, publish with listable on.
        let (status, body) = answer(
            &service,
            signed(
                "POST",
                &paths::bucket_public("b-mine-2"),
                &publish_body_listable(true, PASSWORD),
                &token(&service),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: PublicResult = serde_json::from_slice(&body).unwrap();
        assert!(result.listable);
        assert!(service.buckets.doc("b-mine-2").public.unwrap().listable);
    }

    #[tokio::test]
    async fn listing_on_takes_the_password_keeps_the_name_and_reaches_the_proxy() {
        let service = service(Some(true));
        let (_, body) = publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        let first: PublicResult = serde_json::from_slice(&body).unwrap();
        assert!(!first.listable);
        service.told.0.lock().unwrap().clear();
        let put =
            |body: &str| signed("PUT", &paths::bucket_public("b-mine"), body, &token(&service));

        // Turning listing on is more reach: without the password, or with a
        // wrong one, nothing changes and the proxy is told nothing.
        let (status, body) = answer(&service, put(r#"{"listable":true}"#)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PasswordRequired));
        let (status, body) = answer(&service, put(r#"{"listable":true,"password":"wrong"}"#)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::InvalidPassword));
        assert!(!service.buckets.doc("b-mine").public.unwrap().listable);
        assert!(service.told.0.lock().unwrap().is_empty());

        // With it: on, and the name is unchanged.
        let with_password = format!(r#"{{"listable":true,"password":"{PASSWORD}"}}"#);
        let (status, body) = answer(&service, put(&with_password)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let updated: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(updated.public_name, first.public_name, "only the flag changed");
        assert!(updated.listable);
        assert_eq!(updated.visible_within_secs, 0);
        assert!(service.buckets.doc("b-mine").public.unwrap().listable);
        assert_eq!(
            service.told.0.lock().unwrap().as_slice(),
            [first.public_name.as_str()],
            "the (unchanged) name was still told to the proxy, so its cache re-reads the flag"
        );

        // An empty update is malformed; repeating the flag is a harmless no-op
        // and, being no wider, needs no password.
        let (status, body) = answer(&service, put("{}")).await;
        assert_eq!((status, code(&body)), (StatusCode::BAD_REQUEST, ErrorCode::MalformedRequest));
        let (status, body) = answer(&service, put(r#"{"listable":true}"#)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        // A rotation keeps the flag.
        let (status, body) = answer(
            &service,
            signed("POST", &paths::bucket_public_rotate("b-mine"), "{}", &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let rotated: PublicResult = serde_json::from_slice(&body).unwrap();
        assert!(rotated.listable, "the listing flag survives a rotation");
        assert_ne!(rotated.public_name, first.public_name);

        // Off again narrows: no password.
        let (status, body) = answer(&service, put(r#"{"listable":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert!(!service.buckets.doc("b-mine").public.unwrap().listable);
    }

    #[tokio::test]
    async fn an_empty_suffix_publishes_the_bare_prefix_and_rotation_keeps_it_prefix_only() {
        let service = service(Some(true));
        // An explicit empty suffix publishes the bare random prefix (§17.2).
        let (status, body) = answer(
            &service,
            signed(
                "POST",
                &paths::bucket_public("b-mine"),
                &format!(r#"{{"suffix":"","password":"{PASSWORD}"}}"#),
                &token(&service),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(result.public_name.len(), PUBLIC_PREFIX_LEN, "bare prefix, no dash");
        assert_eq!(
            split_public_name(&result.public_name),
            Some((result.public_name.as_str(), None))
        );

        // Rotation mints a new prefix and keeps the name prefix-only.
        let (status, body) = answer(
            &service,
            signed("POST", &paths::bucket_public_rotate("b-mine"), "{}", &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let rotated: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(rotated.public_name.len(), PUBLIC_PREFIX_LEN);
        assert_ne!(rotated.public_name, result.public_name, "the prefix was rotated");

        // A suffix can be added later to the same prefix…
        let (status, body) = answer(
            &service,
            signed(
                "PUT",
                &paths::bucket_public("b-mine"),
                r#"{"suffix":"data"}"#,
                &token(&service),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let renamed: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(renamed.public_name, format!("{}-data", rotated.public_name));

        // … and stripped again with an empty suffix, same prefix.
        let (status, body) = answer(
            &service,
            signed("PUT", &paths::bucket_public("b-mine"), r#"{"suffix":""}"#, &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let stripped: PublicResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(stripped.public_name, rotated.public_name);
    }

    #[tokio::test]
    async fn suffix_and_rotate_on_an_unpublished_or_foreign_bucket_are_one_answer() {
        let service = service(Some(true));
        for bucket in ["b-mine", "b-theirs", "b-nothing"] {
            let suffix = r#"{"suffix":"x-y"}"#;
            let (status, body) = answer(
                &service,
                signed("PUT", &paths::bucket_public(bucket), suffix, &token(&service)),
            )
            .await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::NOT_FOUND, ErrorCode::NotFound),
                "PUT {bucket}"
            );
            let (status, body) = answer(
                &service,
                signed("POST", &paths::bucket_public_rotate(bucket), "{}", &token(&service)),
            )
            .await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::NOT_FOUND, ErrorCode::NotFound),
                "rotate {bucket}"
            );
        }
        // A long-term key gets portal_token_required even on the token-only routes.
        let (_, body) = answer(
            &service,
            signed("POST", &paths::bucket_public_rotate("b-mine"), "{}", &long_term()),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired);
    }

    #[tokio::test]
    async fn an_unpublish_narrows_with_the_token_alone_and_is_gone_the_second_time() {
        let service = service(Some(true));
        publish(&service, "b-mine", None, PASSWORD, &token(&service)).await;
        let old = service.buckets.doc("b-mine").public.as_ref().unwrap().name.clone();
        service.told.0.lock().unwrap().clear();

        let (status, body) = answer(
            &service,
            signed("DELETE", &paths::bucket_public("b-mine"), "", &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let removed: UnpublishedResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(removed.visible_within_secs, 0);
        assert!(service.buckets.doc("b-mine").public.is_none());
        assert_eq!(service.told.0.lock().unwrap().as_slice(), [old.as_str()]);

        let (status, body) = answer(
            &service,
            signed("DELETE", &paths::bucket_public("b-mine"), "", &token(&service)),
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
    }

    #[tokio::test]
    async fn a_malformed_body_or_an_impossible_name_is_refused_before_anything() {
        let service = service(Some(true));
        // A missing password is not malformed any more: it is `password_required`,
        // unless a window stands in (design note 2026-12-09).
        for body in ["not json", r#"{"suffix":5}"#, r#"{"password":5}"#] {
            let (status, answered) = answer(
                &service,
                signed("POST", &paths::bucket_public("b-mine"), body, &token(&service)),
            )
            .await;
            assert_eq!(
                (status, code(&answered)),
                (StatusCode::BAD_REQUEST, ErrorCode::MalformedRequest),
                "{body}"
            );
        }
        // A suffix that cannot be part of any bucket name.
        let (status, body) =
            publish(&service, "b-mine", Some("UP PER"), PASSWORD, &token(&service)).await;
        assert_eq!((status, code(&body)), (StatusCode::BAD_REQUEST, ErrorCode::InvalidBucketName));
        assert!(service.buckets.doc("b-mine").public.is_none());
    }
}
