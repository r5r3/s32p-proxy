//! Sharing one's own bucket (companion §4.4, phase 5):
//!
//! - `GET /v1/buckets/{id}/shares` — the grants on it, for its owner.
//! - `GET /v1/buckets/{id}/shares/check` — would a share reach its recipient
//!   under a name, and if not, which name would. A portal token, no password,
//!   so a client asks before it asks for one.
//! - `POST /v1/buckets/{id}/shares` — share it. A portal token **and the
//!   password**: a share is how a bucket's reach widens, and a web UI holding
//!   its users' tokens must not be able to widen it for them (§8.6 measure 4,
//!   and the phase-4.2 note on why registering needs the same).
//! - `DELETE /v1/buckets/{id}/shares/{recipient}` — withdraw one grant. A portal
//!   token, no password: it only narrows.
//!
//! # Who may be a recipient
//!
//! A person **who could log in here** — a passwd account, not root and not in
//! `never_login`, in `auth.required_group` — named by username, stored by uid;
//! or **a group that exists**, is not in `sharing.deny_groups` and is not the
//! login group, which every person is in. The sharer need not be a member of
//! it (decided for phase 5). Every other answer is one code,
//! `invalid_recipient`, whichever rule failed. Nobody shares with themselves:
//! their own grant is what they read their bucket through, and a share to it
//! would replace it.
//!
//! # Order
//!
//! As for a registration (`crate::registration`): every refusal that does not
//! depend on the password comes before it — the body, the name, the bucket
//! being the caller's, the recipient, the name being free, the limit — so none
//! of them costs a password attempt or waits out a login delay. The ownership
//! and the limit are decided again inside the write (`BucketStore::share`),
//! which is conditional on the version it read (phase 5.0).
//!
//! # After
//!
//! A share to or from a person reaches the proxy at once: it is told the uid
//! (phase 5.2), drops what each of their keys was resolved to see and retires
//! their workers. A group's members are not known to this service, so a group
//! share takes effect when the proxy's bucket cache expires. Every change
//! answers with `visible_within_secs`: `0` only when the proxy confirmed it,
//! `sharing.group_propagation_secs` otherwise (phase 5.3b).
//!
//! **Not closed:** two shares made at once to one person under one name can
//! both pass the check, and then one of them is shadowed for the recipient
//! (§4.2) — hidden and reported, never re-pointing a name they use.

use std::sync::Arc;

use anyhow::Context;
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path as UrlPath, Query, State, rejection::QueryRejection},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
};
use http::StatusCode;
use s32p_api::{
    ErrorCode, Recipient, RevokedShare, ShareCheckQuery, ShareCheckResponse, ShareEntry,
    ShareRequest, ShareResult, SharesResponse, paths,
};
use s32p_directory::{
    AclEntry, BucketDoc, PersonDirectory, Principal, directory::layout::validate_group_name,
    validate_bucket_name,
};

use crate::{
    audit::Event,
    auth::{self, Authenticated},
    authorize,
    buckets::{AliasStore, BucketStore, ShareWrite, Unshare, shares_on},
    config::SharingConfig,
    login::LoginState,
    proxy_channel::InvalidatePerson,
    ratelimit::Place,
    server::PeerAddr,
    sharing::{self, NameCheck},
};

#[derive(Clone)]
pub struct SharesState {
    pub buckets:    Arc<dyn BucketStore>,
    /// A person's own names for buckets shared with them (`crate::aliases`).
    pub aliases:    Arc<dyn AliasStore>,
    /// A recipient's view, for the name check: uncached, as every read here.
    pub people:     Arc<dyn PersonDirectory>,
    /// Login's rules, which a recipient is held to, and its password check.
    /// `None` when no login provider is configured: then nothing can authorise
    /// a share, and the routes that need it answer as routes that do not exist.
    pub login:      Option<LoginState>,
    /// The proxy's channel, told about a person whose grants changed. `None`:
    /// the change reaches the proxy when its cache expires.
    pub invalidate: Option<Arc<dyn InvalidatePerson>>,
    /// What the proxy says its own caches cost, for the wait a change that
    /// could not be announced has to be described with. `None` where there is
    /// no channel, and then `cfg.group_propagation_secs` is the answer.
    pub facts:      Option<Arc<dyn crate::proxy_channel::Facts>>,
    pub cfg:        SharingConfig,
    /// Whether NSS knows a group. Blocking; a field so a test can stand in.
    pub groups:     fn(&str) -> anyhow::Result<bool>,
    /// A username's uid, for withdrawing a grant from a person by name —
    /// who need not be able to log in any more. Blocking, as above.
    pub uids:       fn(&str) -> anyhow::Result<Option<u32>>,
    /// A uid's username, for listing. Blocking, as above.
    pub usernames:  fn(u32) -> Option<String>,
}

impl SharesState {
    pub fn new(
        buckets: Arc<dyn BucketStore>,
        aliases: Arc<dyn AliasStore>,
        people: Arc<dyn PersonDirectory>,
        login: Option<LoginState>,
        cfg: SharingConfig,
    ) -> Self {
        Self {
            buckets,
            aliases,
            people,
            login,
            invalidate: None,
            facts: None,
            cfg,
            groups: s32p_directory::posix_groups::group_exists,
            uids: |name| Ok(s32p_directory::posix_users::ids_for_username(name)?.map(|ids| ids.uid)),
            usernames: |uid| s32p_directory::posix_users::username_for_uid(uid).ok().flatten(),
        }
    }

    pub fn with_invalidate(mut self, invalidate: Arc<dyn InvalidatePerson>) -> Self {
        self.invalidate = Some(invalidate);
        self
    }

    /// What the proxy says its caches cost, in place of the configured guess.
    pub fn with_facts(mut self, facts: Arc<dyn crate::proxy_channel::Facts>) -> Self {
        self.facts = Some(facts);
        self
    }
}

/// The routes, for behind authentication, the alias routes with them — a local
/// name is the recipient's side of a share, and needs what a share does. Method
/// fallbacks only: the paths are this module's alone, and a router-wide one
/// could not be merged.
pub fn routes(state: SharesState) -> Router {
    Router::new()
        .route(paths::BUCKET_SHARES, get(list).post(share).fallback(not_found))
        .route(paths::BUCKET_SHARES_CHECK, get(check).fallback(not_found))
        .route(paths::BUCKET_SHARE, delete(revoke).fallback(not_found))
        .route(
            paths::ALIAS,
            put(crate::aliases::set).delete(crate::aliases::remove).fallback(not_found),
        )
        .with_state(state)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

/// Whom a share resolves to, once they are known to be someone it may be
/// made to.
struct Target {
    principal: Principal,
    /// The recipient as the answer names them: a person by their canonical
    /// username.
    shown:     Recipient,
    /// The person's uid, to tell the proxy about. `None` for a group.
    uid:       Option<u32>,
}

/// `GET /v1/buckets/{id}/shares`. Any credential of the owner's, as their
/// bucket list is.
async fn list(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
) -> Response {
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return auth::reply(ErrorCode::NotFound),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "reading a bucket's shares failed");
            return auth::reply(ErrorCode::Internal);
        }
    };
    let grants: Vec<AclEntry> = bucket
        .acl
        .into_iter()
        .filter(|e| e.principal != Principal::Uid { uid: who.uid })
        .collect();
    let usernames = state.usernames;
    // NSS off the async workers, all of it in one go.
    let shares = tokio::task::spawn_blocking(move || {
        let mut shares: Vec<ShareEntry> = grants
            .into_iter()
            .map(|e| ShareEntry {
                to:         match e.principal {
                    Principal::Uid { uid } => {
                        usernames(uid).map_or(Recipient::Uid(uid), Recipient::User)
                    }
                    Principal::GroupName { name } => Recipient::Group(name),
                    Principal::AccessKey { access_key } => Recipient::Key(access_key),
                },
                access:     e.access,
                share_as:   e.share_as,
                created_at: e.created_at,
            })
            .collect();
        shares.sort_by_key(|s| s.to.to_string());
        shares
    })
    .await;
    match shares {
        Ok(shares) => Json(SharesResponse { shares }).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "naming a bucket's recipients did not finish");
            auth::reply(ErrorCode::Internal)
        }
    }
}

/// `GET /v1/buckets/{id}/shares/check?to=…&name=…`.
async fn check(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    peer: Option<Extension<PeerAddr>>,
    UrlPath(bucket_id): UrlPath<String>,
    query: Result<Query<ShareCheckQuery>, QueryRejection>,
) -> Response {
    let mut event = Event::for_caller("bucket.share_check", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(Query(query)) = query else {
        return event.refuse(ErrorCode::MalformedRequest, "not a share check");
    };
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    let target = match recipient(&state, login, &query.to, who.uid, &event).await {
        Ok(target) => target,
        Err(refused) => return refused,
    };
    let name = query
        .name
        // The owner is the caller: these routes are the bucket's owner's, and
        // nothing that is not theirs gets this far.
        .unwrap_or_else(|| {
            sharing::default_share_name(&target.principal, &who.username, &bucket.name)
        });
    if validate_bucket_name(&name).is_err() {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    }
    let answer = match name_check(&state, &target, &bucket.id, &name).await {
        Ok(answer) => answer,
        Err(e) => return failed(&event, "checking the recipient's names failed", &e),
    };
    // A probe of someone's namespace, so it is recorded like a change is.
    event.succeed(StatusCode::OK);
    let (available, suggestion) = match answer {
        NameCheck::Free => (true, None),
        NameCheck::Taken { suggestion } => (false, suggestion),
    };
    Json(ShareCheckResponse { name, available, suggestion }).into_response()
}

/// `POST /v1/buckets/{id}/shares`.
async fn share(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.share", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(ShareRequest { to, access, share_as, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a share request");
    };
    if share_as.as_deref().is_some_and(|name| validate_bucket_name(name).is_err()) {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    }
    let bucket = match owned(&state, &bucket_id, who.uid).await {
        Ok(Some(bucket)) => bucket,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };
    let target = match recipient(&state, login, &to, who.uid, &event).await {
        Ok(target) => target,
        Err(refused) => return refused,
    };
    event.target = Some(format!("{} to {}", bucket.id, target.shown));

    // What is stored: a chosen name as chosen; for a group, the prefixed
    // default, which resolution would not produce by itself; for a person,
    // nothing, so the share follows a rename of the bucket.
    let stored = match (&share_as, &target.principal) {
        (Some(name), _) => Some(name.clone()),
        (None, Principal::GroupName { .. }) => {
            Some(sharing::default_share_name(&target.principal, &who.username, &bucket.name))
        }
        (None, _) => None,
    };
    let offered = stored.clone().unwrap_or_else(|| bucket.name.clone());
    match name_check(&state, &target, &bucket.id, &offered).await {
        Ok(NameCheck::Free) => {}
        Ok(NameCheck::Taken { .. }) => {
            return event.refuse(ErrorCode::ShareNameTaken, "the recipient has the name");
        }
        Err(e) => return failed(&event, "checking the recipient's names failed", &e),
    }
    let max = state.cfg.max_shares_per_bucket as usize;
    let replaces = bucket.acl.iter().any(|e| e.principal == target.principal);
    if !replaces && shares_on(&bucket) >= max {
        return event.refuse(ErrorCode::TooManyShares, "the bucket is at max_shares_per_bucket");
    }

    // The password, or a window one opened a moment ago (design note
    // 2026-12-09).
    if let Err(refused) =
        authorize::step_up(login, &who, password, place.as_deref(), &mut event).await
    {
        return refused;
    }

    let written = state
        .buckets
        .share(&bucket.id, who.uid, target.principal.clone(), access, stored, max)
        .await;
    let entry = match written {
        Ok(ShareWrite::Written(entry)) => entry,
        // Handed to somebody else, or removed, since it was read.
        Ok(ShareWrite::NotTheirs) => {
            return event.refuse(ErrorCode::NotFound, "no longer a bucket of the caller's");
        }
        Ok(ShareWrite::TooMany) => {
            return event.refuse(ErrorCode::TooManyShares, "the bucket filled up meanwhile");
        }
        Err(e) => return failed(&event, "storing the share failed", &e),
    };
    let visible_within_secs = propagation(&state, target.uid).await;
    event.succeed(StatusCode::CREATED);
    tracing::info!(
        uid = who.uid,
        bucket_id = %bucket.id,
        to = %target.shown,
        access = ?entry.access,
        share_as = entry.share_as.as_deref(),
        "a bucket was shared"
    );
    let share = ShareEntry {
        to:         target.shown,
        access:     entry.access,
        share_as:   entry.share_as,
        created_at: entry.created_at,
    };
    (StatusCode::CREATED, Json(ShareResult { share, visible_within_secs })).into_response()
}

/// `DELETE /v1/buckets/{id}/shares/{recipient}`.
async fn revoke(
    State(state): State<SharesState>,
    Extension(who): Extension<Authenticated>,
    UrlPath((bucket_id, recipient)): UrlPath<(String, String)>,
    peer: Option<Extension<PeerAddr>>,
) -> Response {
    let mut event = Event::for_caller("bucket.unshare", peer.map(|p| p.0.0), &who);
    event.target = Some(format!("{bucket_id} to {recipient}"));
    if let Err(refused) = authorize::provider(state.login.as_ref(), &who, &event) {
        return refused;
    }
    let Ok(to) = recipient.parse::<Recipient>() else {
        return event.refuse(ErrorCode::MalformedRequest, "not a recipient");
    };
    // By name through passwd, but not held to login's rules: a grant to
    // somebody who can no longer log in is exactly one to be able to withdraw.
    let principal = match &to {
        Recipient::User(name) => {
            let (uids, name) = (state.uids, name.clone());
            match tokio::task::spawn_blocking(move || uids(&name)).await {
                Ok(Ok(Some(uid))) => Principal::Uid { uid },
                Ok(Ok(None)) => return event.refuse(ErrorCode::NotFound, "no such user"),
                Ok(Err(e)) => return failed(&event, "looking up the username failed", &e),
                Err(e) => {
                    return failed(&event, "looking up the username failed", &e.into());
                }
            }
        }
        Recipient::Uid(uid) => Principal::Uid { uid: *uid },
        Recipient::Group(name) => Principal::GroupName { name: name.clone() },
        Recipient::Key(key) => Principal::AccessKey { access_key: key.clone() },
    };
    // Their own grant is how they read their bucket, not a share of it.
    if principal == (Principal::Uid { uid: who.uid }) {
        return event.refuse(ErrorCode::InvalidRecipient, "the caller's own grant");
    }
    match state.buckets.unshare(&bucket_id, who.uid, &principal).await {
        Ok(Unshare::Removed) => {}
        Ok(Unshare::NoSuchGrant | Unshare::NotTheirs) => {
            return event.refuse(ErrorCode::NotFound, "no such grant on a bucket of the caller's");
        }
        Err(e) => return failed(&event, "withdrawing the share failed", &e),
    }
    let person = match principal {
        Principal::Uid { uid } => Some(uid),
        Principal::GroupName { .. } | Principal::AccessKey { .. } => None,
    };
    let visible_within_secs = propagation(&state, person).await;
    event.succeed(StatusCode::OK);
    tracing::info!(uid = who.uid, bucket_id = %bucket_id, to = %to, "a share was withdrawn");
    Json(RevokedShare { to, visible_within_secs }).into_response()
}

/// Tell the proxy about `person`, when there is one, and say how long the
/// change takes to reach it: at once only if the proxy confirmed it (phase
/// 5.2), otherwise how long the proxy says its own caches hold.
///
/// **The proxy's figure, and the configured one only as a fallback**
/// (§12 Q13). `sharing.group_propagation_secs` was the same sum written by
/// hand — its own documentation said to set it to the proxy's
/// `buckets_ttl_secs` plus `reconcile_interval_secs` and
/// `reconcile_grace_secs`, because this service could not read the proxy's
/// configuration. It can now, so the hand-copied number is what answers where
/// there is no channel, or before the proxy has ever replied.
///
/// An access-key grant counts as nobody here: invalidating its key would be
/// possible, but a retired grant is not worth a path of its own.
pub(crate) async fn propagation(state: &SharesState, person: Option<u32>) -> u32 {
    let told = match (person, &state.invalidate) {
        (Some(uid), Some(channel)) => channel.invalidate_uid(uid).await,
        _ => false,
    };
    if told {
        return 0;
    }
    crate::proxy_channel::propagation_secs(state.facts.as_ref(), state.cfg.group_propagation_secs)
        .await
}

/// The bucket, if `uid` owns it. Not theirs and not there are the same answer.
async fn owned(
    state: &SharesState,
    bucket_id: &str,
    uid: u32,
) -> anyhow::Result<Option<BucketDoc>> {
    Ok(state.buckets.get(bucket_id).await?.filter(|b| b.owner_uid == Some(uid)))
}

/// Whom a recipient resolves to, or **why it resolves to nobody** — the reason
/// worded as the audit log words it.
///
/// **The one place that decides.** The suggestion list filters itself with this
/// same call (`crate::recipients`), so a name it offers is a name this route
/// accepts. A list that disagreed with the route would be worse than no list at
/// all: it would offer a name and then refuse it.
async fn resolve(
    state: &SharesState,
    login: &LoginState,
    to: &Recipient,
    caller: u32,
) -> anyhow::Result<Result<Target, &'static str>> {
    match to {
        Recipient::User(name) => match login.could_log_in(name).await.context("the person")? {
            // Their own grant is how they read their bucket, not a share of it.
            Some(person) if person.uid == caller => Ok(Err("the caller themselves")),
            Some(person) => Ok(Ok(Target {
                principal: Principal::Uid { uid: person.uid },
                shown:     Recipient::User(person.username),
                uid:       Some(person.uid),
            })),
            None => Ok(Err("not a person who could log in")),
        },
        Recipient::Group(name) => {
            if validate_group_name(name).is_err() {
                return Ok(Err("not a group name"));
            }
            // The lookup first, and the site's own list after it: deciding the
            // list first answered in a fraction of the time, which read out
            // `sharing.deny_groups` to anyone who could time two requests
            // (5.8). It costs one NSS call for a group that is refused anyway.
            let (groups, lookup) = (state.groups, name.clone());
            let known = tokio::task::spawn_blocking(move || groups(&lookup))
                .await
                .context("the group")??;
            if state.cfg.denies_group(name, Some(&login.required_group)) {
                return Ok(Err("a group the site does not share with"));
            }
            if !known {
                return Ok(Err("no such group"));
            }
            Ok(Ok(Target {
                principal: Principal::GroupName { name: name.clone() },
                shown:     to.clone(),
                uid:       None,
            }))
        }
        // Listed, and withdrawable, but never made.
        Recipient::Uid(_) | Recipient::Key(_) => Ok(Err("not a kind a share is made to")),
    }
}

/// [`resolve`], as the share routes need it: a refusal is a response, and a
/// failed lookup is this service's problem rather than the caller's.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn recipient(
    state: &SharesState,
    login: &LoginState,
    to: &Recipient,
    caller: u32,
    event: &Event,
) -> Result<Target, Response> {
    match resolve(state, login, to, caller).await {
        Ok(Ok(target)) => Ok(target),
        Ok(Err(reason)) => Err(event.refuse(ErrorCode::InvalidRecipient, reason)),
        Err(e) => Err(failed(event, "looking up the recipient failed", &e)),
    }
}

/// Whether a share would be accepted, for the suggestion list — the same
/// question the routes above ask, asked without answering anybody.
///
/// A lookup that fails means **not offered**: a suggestion is a promise that
/// picking it will work, and when in doubt there is no promise to make.
#[async_trait::async_trait]
impl crate::recipients::Shareable for SharesState {
    async fn accepts(&self, to: &Recipient, caller: u32) -> bool {
        let Some(login) = &self.login else {
            return false;
        };
        match resolve(self, login, to, caller).await {
            Ok(Ok(_)) => true,
            Ok(Err(_)) => false,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "could not check a suggested recipient");
                false
            }
        }
    }
}

/// §4.4: the recipient's own view for a person, the group's own grants for a
/// group.
async fn name_check(
    state: &SharesState,
    target: &Target,
    bucket_id: &str,
    name: &str,
) -> anyhow::Result<NameCheck> {
    match (&target.principal, target.uid) {
        (Principal::GroupName { name: group }, _) => {
            let existing = state.buckets.group_share_names(group).await?;
            Ok(sharing::check_group_share(&existing, bucket_id, name))
        }
        (_, Some(uid)) => match state.people.buckets_for_uid(uid).await? {
            Some(view) => Ok(sharing::check_user_share(&view, bucket_id, name)),
            // Checked to exist a moment ago; gone now, and so is every name.
            None => Ok(NameCheck::Free),
        },
        _ => Ok(NameCheck::Free),
    }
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
    use s32p_api::ApiError;
    use s32p_directory::{AccessLevel, BucketView, NameSource, Resolved};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::ApiState,
        auth::AuthState,
        config::{PortalTokenConfig, RateLimitConfig},
        host_pin::ServerNames,
        provider::Person,
        static_users::StaticUsers,
        tokens::PortalTokens,
    };

    const ALICE: u32 = 4242;
    const BOB: u32 = 4343;
    const CAROL: u32 = 4444;
    const GONE: u32 = 9999;
    const PASSWORD: &str = "correct horse";
    const KEY: &str = "alice";
    const KEY_SECRET: &str = "alice-secret";

    /// Who NSS knows: alice and bob may log in; carol is outside the login
    /// group; `storage-admin` is barred by config and root always.
    fn accounts(username: &str) -> anyhow::Result<Option<Person>> {
        let person = |username: &str, uid, groups: &[&str]| Person {
            username: username.to_string(),
            uid,
            groups: groups.iter().map(|g| g.to_string()).collect(),
        };
        Ok(match username {
            "alice" => Some(person("alice", ALICE, &["s3-users"])),
            "bob" | "Bob" => Some(person("bob", BOB, &["s3-users", "physics"])),
            "carol" => Some(person("carol", CAROL, &[])),
            "storage-admin" => Some(person("storage-admin", 5000, &["s3-users"])),
            "root" => Some(person("root", 0, &["s3-users"])),
            _ => None,
        })
    }

    fn groups(name: &str) -> anyhow::Result<bool> {
        Ok(matches!(name, "physics" | "chemistry" | "s3-users" | "users"))
    }

    fn uids(name: &str) -> anyhow::Result<Option<u32>> {
        Ok(match name {
            "bob" => Some(BOB),
            "carol" => Some(CAROL),
            _ => None,
        })
    }

    fn usernames(uid: u32) -> Option<String> {
        match uid {
            BOB => Some("bob".into()),
            CAROL => Some("carol".into()),
            _ => None,
        }
    }

    /// Buckets in memory, with the checks the real store makes inside its
    /// write.
    #[derive(Default)]
    struct Memory(Mutex<HashMap<String, BucketDoc>>);

    impl Memory {
        fn doc(&self, id: &str) -> BucketDoc {
            self.0.lock().unwrap()[id].clone()
        }

        fn grant(&self, id: &str, principal: &Principal) -> Option<AclEntry> {
            self.doc(id).acl.into_iter().find(|e| e.principal == *principal)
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
            unreachable!("sharing registers nothing")
        }

        async fn owned_names(&self, _: u32) -> anyhow::Result<Vec<String>> {
            unreachable!("sharing registers nothing")
        }

        async fn delete_owned(
            &self,
            _: &str,
            _: u32,
        ) -> anyhow::Result<Option<s32p_directory::BucketDoc>> {
            unreachable!("sharing registers nothing")
        }

        async fn share(
            &self,
            bucket_id: &str,
            owner_uid: u32,
            principal: Principal,
            access: AccessLevel,
            share_as: Option<String>,
            max_shares: usize,
        ) -> anyhow::Result<ShareWrite> {
            let mut docs = self.0.lock().unwrap();
            let Some(bucket) = docs.get_mut(bucket_id).filter(|b| b.owner_uid == Some(owner_uid))
            else {
                return Ok(ShareWrite::NotTheirs);
            };
            if !bucket.acl.iter().any(|e| e.principal == principal)
                && shares_on(bucket) >= max_shares
            {
                return Ok(ShareWrite::TooMany);
            }
            s32p_admin::put_grant(bucket, principal.clone(), access, share_as);
            Ok(ShareWrite::Written(
                bucket.acl.iter().find(|e| e.principal == principal).cloned().unwrap(),
            ))
        }

        async fn unshare(
            &self,
            bucket_id: &str,
            owner_uid: u32,
            principal: &Principal,
        ) -> anyhow::Result<Unshare> {
            let mut docs = self.0.lock().unwrap();
            let Some(bucket) = docs.get_mut(bucket_id).filter(|b| b.owner_uid == Some(owner_uid))
            else {
                return Ok(Unshare::NotTheirs);
            };
            let before = bucket.acl.len();
            bucket.acl.retain(|e| e.principal != *principal);
            Ok(if bucket.acl.len() == before { Unshare::NoSuchGrant } else { Unshare::Removed })
        }

        async fn group_share_names(&self, group: &str) -> anyhow::Result<Vec<(String, String)>> {
            let principal = Principal::GroupName { name: group.to_string() };
            Ok(self
                .0
                .lock()
                .unwrap()
                .values()
                .filter_map(|b| {
                    let e = b.acl.iter().find(|e| e.principal == principal)?;
                    Some((b.id.clone(), e.share_as.clone().unwrap_or_else(|| b.name.clone())))
                })
                .collect())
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
            let new = s32p_directory::PublicDoc {
                name: public_name.to_string(),
                published_at: s32p_directory::now_unix(),
                published_by: published_by.to_string(),
                listable,
                assigned_by: None,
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

        async fn unpublish(
            &self,
            bucket_id: &str,
            owner_uid: u32,
        ) -> anyhow::Result<crate::buckets::Unpublish> {
            let mut docs = self.0.lock().unwrap();
            let Some(bucket) = docs.get_mut(bucket_id).filter(|b| b.owner_uid == Some(owner_uid))
            else {
                return Ok(crate::buckets::Unpublish::NotTheirs);
            };
            let removed = bucket.public.take().is_some();
            Ok(if removed {
                crate::buckets::Unpublish::Removed
            } else {
                crate::buckets::Unpublish::NotPublic
            })
        }
    }

    /// Bob already has a bucket of his own called `data`, and `data-2`. Alice
    /// owns `runs`; sees Bob's `results` and an operator's `archive` through
    /// shares; and has one more share, `b-hidden`, hidden because it wanted
    /// `runs`.
    struct People;

    #[async_trait::async_trait]
    impl PersonDirectory for People {
        async fn buckets_for_uid(&self, uid: u32) -> anyhow::Result<Option<Resolved>> {
            let view = |id: &str, name: &str| BucketView {
                bucket_id:       id.into(),
                bucket_name:     name.into(),
                data_path:       format!("/data/{id}"),
                access:          AccessLevel::ReadWrite,
                owner_uid:       Some(uid),
                name_source:     NameSource::Owner,
                public:          None,
                public_listable: None,
                public_assigned: false,
            };
            let shared = |id: &str, name: &str| BucketView {
                name_source: NameSource::Grant { principal: Principal::Uid { uid } },
                owner_uid: None,
                ..view(id, name)
            };
            Ok(Some(match uid {
                BOB => Resolved {
                    views:    vec![view("b-bobs", "data"), view("b-bobs-2", "data-2")],
                    shadowed: vec![],
                },
                ALICE => Resolved {
                    views:    vec![
                        view("b-mine", "runs"),
                        shared("b-from-bob", "results"),
                        shared("b-archive", "archive"),
                    ],
                    shadowed: vec![s32p_directory::Shadowed {
                        bucket_id:   "b-hidden".into(),
                        name:        "runs".into(),
                        shadowed_by: "b-mine".into(),
                        owner_uid:   Some(BOB),
                        name_source: NameSource::Grant { principal: Principal::Uid { uid } },
                    }],
                },
                _ => Resolved::default(),
            }))
        }
    }

    /// Records whom it was told about; answers as a proxy that confirmed it,
    /// unless `unreachable`.
    #[derive(Default)]
    struct Told(Mutex<Vec<u32>>, std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl InvalidatePerson for Told {
        async fn invalidate_uid(&self, uid: u32) -> bool {
            self.0.lock().unwrap().push(uid);
            !self.1.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Told {
        fn seen(&self) -> Vec<u32> {
            self.0.lock().unwrap().clone()
        }
    }

    struct Service {
        router:  Router,
        tokens:  Arc<PortalTokens>,
        buckets: Arc<Memory>,
        aliases: Arc<Aliases>,
        told:    Arc<Told>,
    }

    /// Alias documents in memory, by uid.
    #[derive(Default)]
    struct Aliases(Mutex<HashMap<u32, HashMap<String, String>>>);

    #[async_trait::async_trait]
    impl AliasStore for Aliases {
        async fn set(&self, uid: u32, bucket_id: &str, name: &str) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .entry(uid)
                .or_default()
                .insert(bucket_id.into(), name.into());
            Ok(())
        }

        async fn remove(&self, uid: u32, bucket_id: &str) -> anyhow::Result<bool> {
            Ok(self.0.lock().unwrap().entry(uid).or_default().remove(bucket_id).is_some())
        }
    }

    impl Aliases {
        fn of(&self, uid: u32) -> HashMap<String, String> {
            self.0.lock().unwrap().get(&uid).cloned().unwrap_or_default()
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

    /// A proxy that says what its caches cost, or one that has not answered.
    struct Says(Option<u32>);

    #[async_trait::async_trait]
    impl crate::proxy_channel::Facts for Says {
        async fn facts(&self) -> Option<s32p_support::channel::ProxyFacts> {
            self.0.map(|propagation_secs| s32p_support::channel::ProxyFacts {
                endpoint: None,
                region: "us-east-1".into(),
                propagation_secs,
                public_sharing_enabled: false,
            })
        }
    }

    fn service_with(cfg: SharingConfig) -> Service {
        service_built(cfg, None)
    }

    fn service_with_facts(cfg: SharingConfig, facts: Option<u32>) -> Service {
        service_built(cfg, Some(Arc::new(Says(facts))))
    }

    fn service_built(
        cfg: SharingConfig,
        facts: Option<Arc<dyn crate::proxy_channel::Facts>>,
    ) -> Service {
        let yaml = format!(
            "version: 1\nusers:\n  - access_key: {KEY}\n    secret_key: {KEY_SECRET}\n    \
             username: alice\n    uid: {ALICE}\n    gid: {ALICE}\nbuckets: []\n"
        );
        let dir = Arc::new(s32p_directory::yaml::YamlDirectory::from_str(&yaml).unwrap());
        let tokens = Arc::new(PortalTokens::new(&PortalTokenConfig::default()));
        let auth = AuthState::new(dir.clone(), tokens.clone(), &RateLimitConfig::default());
        let users = format!(
            "users:\n  - username: alice\n    password: {PASSWORD}\n    uid: {ALICE}\n    \
             groups: [s3-users]\n"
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
        for bucket in [
            own_bucket("b-mine", "runs", ALICE),
            own_bucket("b-data", "data", ALICE),
            own_bucket("b-theirs", "theirs", BOB),
        ] {
            buckets.0.lock().unwrap().insert(bucket.id.clone(), bucket);
        }
        let told = Arc::new(Told::default());
        let aliases = Arc::new(Aliases::default());
        let mut state = SharesState::new(
            buckets.clone(),
            aliases.clone(),
            Arc::new(People),
            Some(login.clone()),
            cfg,
        )
        .with_invalidate(told.clone());
        if let Some(facts) = facts {
            state = state.with_facts(facts);
        }
        state.groups = groups;
        state.uids = uids;
        state.usernames = usernames;
        let names = ServerNames::new(&["admind.example".to_string()]).unwrap();
        let router = crate::server::router(
            auth,
            ApiState::new(dir),
            Some(login),
            names,
            crate::server::Features { shares: Some(state), ..Default::default() },
        );
        Service { router, tokens, buckets, aliases, told }
    }

    fn service() -> Service {
        service_with(SharingConfig {
            deny_groups: vec!["users".into()],
            ..SharingConfig::default()
        })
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

    fn share_body(to: &str, share_as: Option<&str>, password: &str) -> String {
        match share_as {
            Some(name) => format!(
                r#"{{"to":"{to}","access":"read_only","share_as":"{name}","password":"{password}"}}"#
            ),
            None => format!(r#"{{"to":"{to}","access":"read_only","password":"{password}"}}"#),
        }
    }

    async fn share_as(
        service: &Service,
        bucket: &str,
        to: &str,
        name: Option<&str>,
        password: &str,
    ) -> (StatusCode, Vec<u8>) {
        let body = share_body(to, name, password);
        answer(service, signed("POST", &paths::bucket_shares(bucket), &body, &token(service))).await
    }

    async fn check(service: &Service, bucket: &str, to: &str, name: Option<&str>) -> Response {
        let to: Recipient = to.parse().unwrap();
        let path = paths::bucket_shares_check(bucket, &to, name);
        service
            .router
            .clone()
            .oneshot(signed("GET", &path, "", &token(service)))
            .await
            .unwrap()
    }

    async fn checked(
        service: &Service,
        bucket: &str,
        to: &str,
        name: Option<&str>,
    ) -> ShareCheckResponse {
        let response = check(service, bucket, to, name).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn a_share_to_a_person_is_stored_by_uid_and_told_to_the_proxy() {
        let service = service();
        let (status, body) = share_as(&service, "b-mine", "user:Bob", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: ShareResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(result.visible_within_secs, 0, "the proxy confirmed it: in effect now");
        let shared = result.share;
        // Named as the system spells them, whatever was typed.
        assert_eq!(shared.to, Recipient::User("bob".into()));
        assert_eq!(shared.access, AccessLevel::ReadOnly);
        // A person's default is no stored name, so the share follows a rename.
        assert_eq!(shared.share_as, None);

        let stored = service.buckets.grant("b-mine", &Principal::Uid { uid: BOB }).unwrap();
        assert_eq!((stored.access, stored.share_as), (AccessLevel::ReadOnly, None));
        assert_eq!(service.told.seen(), [BOB], "the proxy is told about bob, at once");

        // The owner lists it; their own grant is not a share and is not listed.
        let (status, body) =
            answer(&service, signed("GET", &paths::bucket_shares("b-mine"), "", &long_term()))
                .await;
        assert_eq!(status, StatusCode::OK);
        let listed: SharesResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            listed.shares.iter().map(|s| s.to.to_string()).collect::<Vec<_>>(),
            ["user:bob"]
        );
    }

    #[tokio::test]
    async fn a_web_ui_session_that_typed_its_password_a_moment_ago_shares_without_it() {
        // Design note 2026-12-09: the window opens on a token the web UI
        // relayed, when a password checks out, and stands in for the next ones.
        let service = service();
        let issued = service.tokens.issue_for(ALICE, "alice", true).unwrap();
        let portal = (issued.access_key, issued.secret_key);
        let path = paths::bucket_shares("b-mine");
        let bare = |to: &str| format!(r#"{{"to":"{to}","access":"read_only"}}"#);

        // Before any password: required, and nothing written.
        let (status, body) =
            answer(&service, signed("POST", &path, &bare("user:bob"), &portal)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PasswordRequired));
        assert!(service.buckets.grant("b-mine", &Principal::Uid { uid: BOB }).is_none());

        // A share with the password opens the window …
        let body = share_body("user:bob", None, PASSWORD);
        let (status, _) = answer(&service, signed("POST", &path, &body, &portal)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(service.tokens.confirmed(&portal.0));

        // … so changing it again needs none.
        let rw = r#"{"to":"user:bob","access":"read_write"}"#;
        let (status, body) = answer(&service, signed("POST", &path, rw, &portal)).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));

        // Closed — the lock button — it is required again.
        service.tokens.end_confirmation(&portal.0);
        let (status, body) =
            answer(&service, signed("POST", &path, &bare("user:bob"), &portal)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PasswordRequired));
    }

    #[tokio::test]
    async fn a_token_s32p_got_never_shares_without_the_password() {
        let service = service();
        let cli = token(&service);
        let path = paths::bucket_shares("b-mine");
        let body = share_body("user:bob", None, PASSWORD);
        let (status, _) = answer(&service, signed("POST", &path, &body, &cli)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(!service.tokens.confirmed(&cli.0), "no window for the CLI's token");

        let rw = r#"{"to":"user:bob","access":"read_write"}"#;
        let (status, body) = answer(&service, signed("POST", &path, rw, &cli)).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PasswordRequired));
    }

    #[tokio::test]
    async fn a_proxy_that_did_not_confirm_is_not_claimed_to_have_the_change() {
        let service = service_with(SharingConfig {
            max_shares_per_bucket:  100,
            deny_groups:            vec![],
            group_propagation_secs: 45,
        });
        service.told.1.store(true, std::sync::atomic::Ordering::SeqCst);
        let (status, body) = share_as(&service, "b-mine", "user:bob", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED);
        let result: ShareResult = serde_json::from_slice(&body).unwrap();
        // Tried, not confirmed: the configured bound, not "at once".
        assert_eq!(service.told.seen(), [BOB]);
        assert_eq!(result.visible_within_secs, 45);
    }

    #[tokio::test]
    async fn a_re_share_changes_the_grant_and_keeps_its_age() {
        let service = service();
        share_as(&service, "b-mine", "user:bob", None, PASSWORD).await;
        let bob = Principal::Uid { uid: BOB };
        service
            .buckets
            .0
            .lock()
            .unwrap()
            .get_mut("b-mine")
            .unwrap()
            .acl
            .iter_mut()
            .for_each(|e| {
                if e.principal == bob {
                    e.created_at = Some(7);
                }
            });
        let body = share_body("user:bob", Some("alices-runs"), PASSWORD)
            .replace("read_only", "read_write");
        let (status, _) = answer(
            &service,
            signed("POST", &paths::bucket_shares("b-mine"), &body, &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let stored = service.buckets.grant("b-mine", &bob).unwrap();
        assert_eq!(
            (stored.access, stored.share_as.as_deref(), stored.created_at),
            (AccessLevel::ReadWrite, Some("alices-runs"), Some(7))
        );
    }

    #[tokio::test]
    async fn a_group_share_stores_the_prefixed_default_and_tells_nobody() {
        let service = service();
        let (status, body) = share_as(&service, "b-mine", "group:physics", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: ShareResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(result.visible_within_secs, 120, "a group waits for the proxy's cache");
        let stored = service
            .buckets
            .grant("b-mine", &Principal::GroupName { name: "physics".into() })
            .unwrap();
        // Stored, since resolution would not produce it by itself (§4.3), and
        // prefixed with the **owner** rather than the group: the group says how
        // a member comes to see it, which they can already read; the owner says
        // whose it is, which the name would not otherwise carry.
        assert_eq!(stored.share_as.as_deref(), Some("alice-runs"));
        assert!(service.told.seen().is_empty(), "a group's members are not this service's to name");

        // The group's own grants are what a second share to it is checked
        // against: the same name for another bucket is taken.
        let second = checked(&service, "b-data", "group:physics", Some("alice-runs")).await;
        assert!(!second.available);
        let suggested = second.suggestion.expect("a free name is suggested");
        assert!(suggested.starts_with("alice-runs-") && suggested != "alice-runs", "{suggested}");
    }

    #[tokio::test]
    async fn nobody_but_a_person_who_could_log_in_or_an_allowed_group_is_a_recipient() {
        let service = service();
        for to in [
            "user:carol",         // outside the login group
            "user:storage-admin", // never_login
            "user:root",
            "user:nobody-here", // no passwd account
            "user:alice",       // the caller themselves
            "group:users",      // deny_groups
            "group:s3-users",   // the login group, listed or not
            "group:nonesuch",   // not a group NSS knows
            "uid:4343",         // listed and withdrawable, never made
            "key:AKIA1",
        ] {
            // The check answers first, so a client learns before the password.
            let refused = check(&service, "b-mine", to, None).await;
            assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{to}");
            let (status, body) = share_as(&service, "b-mine", to, None, PASSWORD).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::UNPROCESSABLE_ENTITY, ErrorCode::InvalidRecipient),
                "{to}"
            );
        }
        // Not a member of it, and still allowed (decided for phase 5).
        let (status, _) = share_as(&service, "b-mine", "group:chemistry", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn a_taken_name_is_answered_by_the_check_and_refused_before_the_password() {
        let service = service();
        // Bob has `data` and `data-2` of his own.
        let answer_ = checked(&service, "b-data", "user:bob", None).await;
        assert_eq!((answer_.name.as_str(), answer_.available), ("data", false));
        // Free, and not one of bob's — which of the free ones is drawn at random,
        // so that the answer cannot be read as "data-2 is taken as well".
        let suggested = answer_.suggestion.expect("a free name is suggested");
        assert!(!["data", "data-2"].contains(&suggested.as_str()), "{suggested}");
        assert!(suggested.starts_with("data-"), "{suggested}");
        let free = checked(&service, "b-data", "user:bob", Some("alices-data")).await;
        assert!(free.available && free.suggestion.is_none());

        // Refused before the password is looked at: a wrong one gets the same
        // answer, and costs no attempt.
        let (status, body) = share_as(&service, "b-data", "user:bob", None, "wrong").await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::ShareNameTaken));
        assert!(service.buckets.grant("b-data", &Principal::Uid { uid: BOB }).is_none());

        // Under the free name, it lands.
        let (status, _) =
            share_as(&service, "b-data", "user:bob", Some("alices-data"), PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn only_the_owner_with_a_portal_token_and_the_password_shares() {
        let service = service();
        // Somebody else's bucket and one that does not exist: one answer, and
        // for the check too.
        for bucket in ["b-theirs", "b-nothing"] {
            let (status, body) = share_as(&service, bucket, "user:bob", None, PASSWORD).await;
            assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
            assert_eq!(
                check(&service, bucket, "user:bob", None).await.status(),
                StatusCode::NOT_FOUND
            );
            let (status, _) =
                answer(&service, signed("GET", &paths::bucket_shares(bucket), "", &long_term()))
                    .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        let (status, body) = share_as(&service, "b-mine", "user:bob", None, "wrong").await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::InvalidPassword));

        let body = share_body("user:bob", None, PASSWORD);
        let (_, body) =
            answer(&service, signed("POST", &paths::bucket_shares("b-mine"), &body, &long_term()))
                .await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired);
        let path = paths::bucket_shares_check("b-mine", &Recipient::User("bob".into()), None);
        let (_, body) = answer(&service, signed("GET", &path, "", &long_term())).await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired, "a probe needs a token too");

        assert!(service.buckets.grant("b-mine", &Principal::Uid { uid: BOB }).is_none());
        assert!(service.told.seen().is_empty());
    }

    #[tokio::test]
    async fn a_bucket_at_its_limit_takes_no_new_recipient_but_a_changed_one() {
        // One share: the owner's own grant is not one, so a configured 1 means
        // one recipient (5.6).
        let service =
            service_with(SharingConfig { max_shares_per_bucket: 1, ..SharingConfig::default() });
        assert_eq!(
            share_as(&service, "b-mine", "user:bob", None, PASSWORD).await.0,
            StatusCode::CREATED
        );
        let (status, body) = share_as(&service, "b-mine", "group:physics", None, PASSWORD).await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::TooManyShares));
        let (status, _) = share_as(&service, "b-mine", "user:bob", Some("renamed"), PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED, "replacing a grant adds none");
    }

    #[tokio::test]
    async fn a_share_is_withdrawn_by_name_by_uid_or_as_a_group_with_the_token_alone() {
        let service = service();
        share_as(&service, "b-mine", "user:bob", None, PASSWORD).await;
        share_as(&service, "b-mine", "group:physics", None, PASSWORD).await;
        // A grant to somebody passwd no longer knows, as an operator left it.
        service.buckets.0.lock().unwrap().get_mut("b-mine").unwrap().acl.push(AclEntry {
            principal:  Principal::Uid { uid: GONE },
            access:     AccessLevel::ReadOnly,
            share_as:   None,
            created_at: None,
        });
        let (_, body) =
            answer(&service, signed("GET", &paths::bucket_shares("b-mine"), "", &long_term()))
                .await;
        let listed: SharesResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            listed.shares.iter().map(|s| s.to.to_string()).collect::<Vec<_>>(),
            ["group:physics", "uid:9999", "user:bob"]
        );
        service.told.0.lock().unwrap().clear();

        let revoke = |to: &str| {
            let to: Recipient = to.parse().unwrap();
            signed("DELETE", &paths::bucket_share("b-mine", &to), "", &token(&service))
        };
        let (status, body) = answer(&service, revoke("user:bob")).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let revoked: RevokedShare = serde_json::from_slice(&body).unwrap();
        assert_eq!((revoked.to, revoked.visible_within_secs), (Recipient::User("bob".into()), 0));
        assert_eq!(service.told.seen(), [BOB], "a withdrawal ends at once");

        for (to, within) in [("uid:9999", 0), ("group:physics", 120)] {
            let (status, body) = answer(&service, revoke(to)).await;
            assert_eq!(status, StatusCode::OK, "{to}");
            let revoked: RevokedShare = serde_json::from_slice(&body).unwrap();
            assert_eq!(revoked.visible_within_secs, within, "{to}");
        }
        assert_eq!(
            service.buckets.doc("b-mine").acl.len(),
            1,
            "only the owner's own grant is left"
        );

        // Gone already, and a person nobody knows: one answer.
        for to in ["user:bob", "user:nobody-here"] {
            let (status, body) = answer(&service, revoke(to)).await;
            assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound), "{to}");
        }
        // Their own grant is how they read their bucket.
        let (_, body) = answer(&service, revoke("uid:4242")).await;
        assert_eq!(code(&body), ErrorCode::InvalidRecipient);
        assert_eq!(service.buckets.doc("b-mine").acl.len(), 1);

        // Not a recipient at all, and not by a long-term key.
        let (_, body) = answer(
            &service,
            signed("DELETE", "/v1/buckets/b-mine/shares/bob", "", &token(&service)),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::MalformedRequest);
        let to = Recipient::User("bob".into());
        let (_, body) = answer(
            &service,
            signed("DELETE", &paths::bucket_share("b-mine", &to), "", &long_term()),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired);
    }

    #[tokio::test]
    async fn anything_but_a_share_request_is_malformed_and_a_bad_name_is_named() {
        let service = service();
        for body in [
            r#"{"to":"bob","access":"read_only","password":"p"}"#,
            r#"{"to":"user:bob","access":"all","password":"p"}"#,
            // A missing password is `password_required` now, not malformed.
            r#"{"to":"user:bob","access":"read_only","password":5}"#,
            "not json",
        ] {
            let (status, answered) = answer(
                &service,
                signed("POST", &paths::bucket_shares("b-mine"), body, &token(&service)),
            )
            .await;
            assert_eq!(
                (status, code(&answered)),
                (StatusCode::BAD_REQUEST, ErrorCode::MalformedRequest),
                "{body}"
            );
        }
        let (_, body) =
            share_as(&service, "b-mine", "user:bob", Some("Not_A_Bucket"), PASSWORD).await;
        assert_eq!(code(&body), ErrorCode::InvalidBucketName);
        let refused = check(&service, "b-mine", "user:bob", Some("Not_A_Bucket")).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        // A query without a recipient.
        let (_, body) = answer(
            &service,
            signed("GET", "/v1/buckets/b-mine/shares/check?name=x", "", &token(&service)),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::MalformedRequest);
    }

    // The alias routes (`crate::aliases`), over the same fixtures.

    async fn alias(service: &Service, bucket: &str, name: &str) -> (StatusCode, Vec<u8>) {
        let body = format!(r#"{{"name":"{name}"}}"#);
        answer(service, signed("PUT", &paths::alias(bucket), &body, &token(service))).await
    }

    #[tokio::test]
    async fn a_person_names_a_shared_bucket_their_own_way_and_takes_it_back() {
        let service = service();
        let (status, body) = alias(&service, "b-from-bob", "bobs-results").await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let set: s32p_api::AliasResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (set.bucket_id.as_str(), set.name.as_deref(), set.visible_within_secs),
            ("b-from-bob", Some("bobs-results"), 0)
        );
        assert_eq!(service.aliases.of(ALICE)["b-from-bob"], "bobs-results");
        assert_eq!(service.told.seen(), [ALICE], "their own keys see it at once");

        // The bucket a conflict hides is exactly what an alias is for (§4.3).
        assert_eq!(alias(&service, "b-hidden", "bobs-runs").await.0, StatusCode::OK);

        let remove = || signed("DELETE", &paths::alias("b-from-bob"), "", &token(&service));
        let (status, body) = answer(&service, remove()).await;
        assert_eq!(status, StatusCode::OK);
        let removed: s32p_api::AliasResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(removed.name, None);
        assert!(!service.aliases.of(ALICE).contains_key("b-from-bob"));
        let (status, body) = answer(&service, remove()).await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
    }

    #[tokio::test]
    async fn an_alias_is_only_for_a_bucket_in_view_that_is_not_ones_own() {
        let service = service();
        // Bob's own bucket exists, and is not in Alice's view; one that does not
        // exist at all: one answer, so the route tells nobody which ids exist.
        for bucket in ["b-theirs", "b-nothing"] {
            let (status, body) = alias(&service, bucket, "mine-now").await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::NOT_FOUND, ErrorCode::NotFound),
                "{bucket}"
            );
        }
        let (status, body) = alias(&service, "b-mine", "renamed").await;
        assert_eq!((status, code(&body)), (StatusCode::UNPROCESSABLE_ENTITY, ErrorCode::OwnBucket));
        assert!(service.aliases.of(ALICE).is_empty());
        assert!(service.told.seen().is_empty());
    }

    #[tokio::test]
    async fn an_alias_may_not_take_a_name_another_of_ones_buckets_has() {
        let service = service();
        // `archive` is another share's name, `runs` her own bucket's: taking
        // either would re-point it.
        for name in ["archive", "runs"] {
            let (status, body) = alias(&service, "b-from-bob", name).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::CONFLICT, ErrorCode::BucketNameTaken),
                "{name}"
            );
        }
        // Its own current name is no conflict with itself.
        assert_eq!(alias(&service, "b-from-bob", "results").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_alias_needs_a_portal_token_a_bucket_name_and_a_body() {
        let service = service();
        let (_, body) = answer(
            &service,
            signed("PUT", &paths::alias("b-from-bob"), r#"{"name":"x-y"}"#, &long_term()),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired);
        let (_, body) = alias(&service, "b-from-bob", "Not_A_Name").await;
        assert_eq!(code(&body), ErrorCode::InvalidBucketName);
        let (_, body) = answer(
            &service,
            signed("PUT", &paths::alias("b-from-bob"), r#"{"alias":"x"}"#, &token(&service)),
        )
        .await;
        assert_eq!(code(&body), ErrorCode::MalformedRequest);
    }

    /// §12 Q13: the proxy's own figure, not the one an operator copied.
    #[tokio::test]
    async fn the_proxys_figure_beats_the_configured_one() {
        let configured =
            SharingConfig { deny_groups: vec!["users".into()], ..SharingConfig::default() };
        let service = service_with_facts(configured, Some(690));
        let (status, body) = share_as(&service, "b-mine", "group:physics", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: ShareResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            result.visible_within_secs, 690,
            "the configured 120 was the same sum copied by hand; the proxy holds it"
        );
    }

    /// And a proxy that has not answered yet leaves the configured figure in
    /// place, rather than a zero that would promise "now" on its behalf.
    #[tokio::test]
    async fn a_proxy_that_has_said_nothing_falls_back_to_the_configuration() {
        let configured = SharingConfig {
            deny_groups: vec!["users".into()],
            group_propagation_secs: 45,
            ..SharingConfig::default()
        };
        let service = service_with_facts(configured, None);
        let (status, body) = share_as(&service, "b-mine", "group:physics", None, PASSWORD).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let result: ShareResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(result.visible_within_secs, 45);
    }
}
