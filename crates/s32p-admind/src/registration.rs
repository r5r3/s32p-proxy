//! `POST /v1/buckets` and `DELETE /v1/buckets/{bucket_id}`: making a directory
//! a bucket, and taking it back out (companion §7.2, §7.4).
//!
//! # What a registration is
//!
//! A bucket is how a directory becomes readable over S3 at all, and its owner is
//! the party who decides who else sees it. So a registration is authorised like
//! a change to a credential — a **portal token** signs it and the **password**
//! comes with it ([`crate::authorize`]) — and the ownership of the directory is
//! proved by a process running as the person, never by this service
//! (§7.1): `POST /_ctl/stat` through the proxy's channel, which also enforces
//! the `browse_register` grant on its own read of the directory (phase 4.0).
//!
//! **The request names an absolute path**, as a listing gave it, and this
//! service resolves which root the registration is made under: the deepest of
//! the caller's roots that contains the path *and* carries `browse_register`.
//! A client never picks the root — the root that allows registering here need
//! not be the one the directory was browsed through (phase 4.3).
//!
//! # Order
//!
//! Cheapest refusal first, and nothing that could be refused anyway costs a
//! password attempt or waits out a username's login delay: no login provider,
//! a long-term key signing, a malformed body, a name that cannot be a bucket's,
//! a path that is not absolute, a path under no root of the caller's, a path
//! where they may browse but not register, a path the site denies. **Then** the
//! password. Then what only a caller holding it may learn: whether they own the
//! directory, whether the name is already theirs, whether they hold too many
//! buckets — in that order, since a name they already hold is not a quota
//! problem and "you registered that already" is the answer that helps.
//!
//! An unregistration answers **whether the bucket is the caller's before the
//! password** (5.6). It is `not_found` whether the bucket is somebody else's or
//! does not exist, and the caller reads their own bucket ids from
//! `GET /v1/buckets` anyway, so the order discloses nothing — while the other
//! order let anyone holding a portal token spend that person's password
//! allowance on invented bucket ids, and with it their ability to register,
//! share or change a key.
//!
//! [`denied`] is asked twice: once on the path the request named, before the
//! password, and once on the path the proof answered with. The two differ
//! whenever a browse root is reached through a symbolic link, and `deny_paths`
//! is the only rule that subtracts from what the grants allow — so which
//! spelling an operator happened to write must not decide whether it applies.
//!
//! # What reaches the proxy, and when
//!
//! Nothing tells the proxy about a new bucket. A registration is served over S3
//! once the proxy's bucket cache has expired (`auth.cache.buckets_ttl_secs`,
//! 30 s): a registration arriving late costs nothing.
//!
//! An unregistration is a **revocation** — the grants it removes are other
//! people's shares — so it tells the proxy about every person the removed
//! bucket granted, the owner included, over the channel (phase 5.3c): each of
//! their keys resolves again and their workers are retired, and the bucket is
//! gone for them at once. A group's grant is not told — its members are not
//! this service's to know — and ends when the proxy's cache has expired **and**
//! the reconciler has recycled the workers already running with the bucket in
//! their ruleset (`workers.lifecycle.reconcile_interval_secs` 60, then
//! `reconcile_grace_secs` 30): up to about two minutes, which is what
//! `sharing.group_propagation_secs` defaults to.
//!
//! Unregistering removes the directory entry and **never touches the
//! filesystem** (§7.4). It does remove the grants the bucket carried, so the
//! shares other people were given are gone with it and only the owner can make
//! them again — which is why it is held to the same authorisation as
//! registering, not a lighter one.

use std::{path::Path, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path as UrlPath, State},
    response::{IntoResponse, Response},
    routing::{delete, post},
};
use http::StatusCode;
use s32p_api::{
    ErrorCode, PasswordRequest, RegisterRequest, RegisteredBucket, UnregisteredBucket, paths,
};
use s32p_directory::{
    AccessLevel, AclEntry, BrowseGrant, BrowseRootDirectory, BrowseRootView, BucketDoc, Principal,
    validate_bucket_name,
};
use s32p_support::{
    browse_ctl::ErrorCode as CtlErrorCode,
    channel::{StatPurpose, UidStatRequest, UidStatResponse},
};

use crate::{
    audit::Event,
    auth::{self, Authenticated},
    authorize, browse,
    buckets::BucketStore,
    config::{RegistrationConfig, SharingConfig},
    login::LoginState,
    proxy_channel::{InvalidatePerson, Stat},
    ratelimit::Place,
    server::PeerAddr,
};

#[derive(Clone)]
pub struct RegistrationState {
    pub buckets:          Arc<dyn BucketStore>,
    /// Where the caller may register, by uid: the browse roots and their grants
    /// (§9.4). Uncached, like every other read this service makes.
    pub roots:            Arc<dyn BrowseRootDirectory>,
    /// The ownership proof, through the person's own browse worker. `None` when
    /// no channel is configured — and then nothing can be registered, because
    /// only a process running as the person may answer whether they own a
    /// directory (§7.1).
    pub stat:             Option<Arc<dyn Stat>>,
    /// Login's password check. `None` when no login provider is configured:
    /// then there is nothing to authorise a registration with, and the routes
    /// answer as routes that do not exist.
    pub login:            Option<LoginState>,
    pub cfg:              RegistrationConfig,
    /// The proxy's channel, told about everyone an unregistered bucket granted,
    /// so their access ends at once. `None`: it ends when the proxy's cache
    /// expires and its reconciler recycles the workers.
    pub invalidate:       Option<Arc<dyn InvalidatePerson>>,
    /// What an unregistration answers when it could not be made to take effect
    /// at once, where the proxy has not said: `sharing.group_propagation_secs`,
    /// the same bound a group share reports.
    pub propagation_secs: u32,
    /// The proxy's own figure for the same wait, which is preferred over the
    /// configured one (web UI §12 Q13).
    pub facts:            Option<Arc<dyn crate::proxy_channel::Facts>>,
    /// Held from counting the caller's buckets to storing the new one, so the
    /// quota is exact within this process. Two registrations at once are rare;
    /// one waiting for the other costs nothing.
    pub writing:          Arc<tokio::sync::Mutex<()>>,
}

impl RegistrationState {
    pub fn new(
        buckets: Arc<dyn BucketStore>,
        roots: Arc<dyn BrowseRootDirectory>,
        login: Option<LoginState>,
        cfg: RegistrationConfig,
    ) -> Self {
        Self {
            buckets,
            roots,
            stat: None,
            login,
            cfg,
            invalidate: None,
            propagation_secs: SharingConfig::default().group_propagation_secs,
            facts: None,
            writing: Arc::default(),
        }
    }

    /// The bound an unregistration reports when it cannot be made to end at
    /// once: `sharing.group_propagation_secs`.
    pub fn with_propagation_secs(mut self, secs: u32) -> Self {
        self.propagation_secs = secs;
        self
    }

    /// The proxy's figure for that wait, in place of the configured one.
    pub fn with_facts(mut self, facts: Arc<dyn crate::proxy_channel::Facts>) -> Self {
        self.facts = Some(facts);
        self
    }

    /// With the proxy's channel for the people an unregistration withdraws a
    /// bucket from.
    pub fn with_invalidate(mut self, invalidate: Arc<dyn InvalidatePerson>) -> Self {
        self.invalidate = Some(invalidate);
        self
    }

    /// With the proxy's channel, without which a registration cannot be
    /// proved.
    pub fn with_stat(mut self, stat: Arc<dyn Stat>) -> Self {
        self.stat = Some(stat);
        self
    }
}

/// The routes, for behind authentication.
///
/// The method fallback is set on the one method router this module owns alone:
/// `POST` joins the `GET` [`api`](crate::api) already serves on
/// [`paths::BUCKETS`], and a second router-wide fallback on that path could not
/// be merged with it.
pub fn routes(state: RegistrationState) -> Router {
    Router::new()
        .route(paths::BUCKETS, post(register))
        .route(paths::BUCKET, delete(unregister).fallback(not_found))
        .with_state(state)
}

async fn not_found() -> Response {
    auth::reply(ErrorCode::NotFound)
}

/// `POST /v1/buckets`.
async fn register(
    State(state): State<RegistrationState>,
    Extension(who): Extension<Authenticated>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.register", peer.map(|p| p.0.0), &who);
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(RegisterRequest { data_path, name, password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a registration request");
    };
    event.target = Some(name.clone());
    if validate_bucket_name(&name).is_err() {
        return event.refuse(ErrorCode::InvalidBucketName, "the name cannot be a bucket's");
    }

    // Where it may be registered, before the password: none of this depends on
    // holding it, and a person pasting a path they may not use should not spend
    // an attempt on finding out.
    let (root, path) = match where_to_register(&state, &who, &data_path, &event).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };

    let person =
        match authorize::recheck(login, &who, &password, place.as_deref(), &mut event).await {
            Ok(person) => person,
            Err(refused) => return refused,
        };
    drop(password);

    // Only a process running as the person may say whether they own it (§7.1).
    let proof = match ownership_proof(&state, &who, &root, &path, &event).await {
        Ok(proof) => proof,
        Err(refused) => return refused,
    };
    // The site's denial, again, on the spelling that would be stored: the
    // request named the root as the directory holds it and the proof names it as
    // the proxy resolved it, and `deny_paths` is the only rule that subtracts
    // from the grants.
    if let Some(refused) = denied(&state, who.uid, &proof.data_path, &event) {
        return refused;
    }
    if !proof.stat.is_dir {
        return event.refuse(ErrorCode::NotADirectory, "the path is not a directory");
    }
    if state.cfg.require_owner && proof.stat.uid != person.uid {
        tracing::info!(
            uid = person.uid,
            owner = proof.stat.uid,
            data_path = %proof.data_path,
            "refusing a registration of a directory the caller does not own"
        );
        return event.refuse(ErrorCode::NotTheOwner, "another uid owns the directory");
    }

    // The path that was proved, not the one the request named: the proxy
    // resolved the root, so this is the spelling every later check uses (phase
    // 4.1).
    let acl = vec![AclEntry {
        principal:  Principal::Uid { uid: person.uid },
        access:     AccessLevel::ReadWrite,
        // The owner's own grant: nothing is proposed to anyone else, and
        // sharing is a call of its own.
        share_as:   None,
        created_at: None,
    }];

    let _writing = state.writing.lock().await;
    let owned = match state.buckets.owned_names(person.uid).await {
        Ok(owned) => owned,
        Err(e) => return failed(&event, "counting the caller's buckets failed", &e),
    };
    // The name before the quota: a name the person already holds is not a quota
    // problem, and being told to delete something when the real answer is "you
    // registered that already" sends them the wrong way. One read answers both.
    if owned.iter().any(|held| held == &name) {
        return event.refuse(ErrorCode::BucketNameTaken, "the name is already the caller's");
    }
    if owned.len() >= state.cfg.max_buckets_per_user as usize {
        return event.refuse(ErrorCode::TooManyBuckets, "the caller is at max_buckets_per_user");
    }
    match state.buckets.create_owned(person.uid, &name, &proof.data_path, acl).await {
        Ok(Some(bucket_id)) => {
            event.target = Some(bucket_id.clone());
            event.succeed(StatusCode::CREATED);
            tracing::info!(
                uid = person.uid,
                bucket_id = %bucket_id,
                name = %name,
                data_path = %proof.data_path,
                root = %root.name,
                // For diagnostics only, and deliberately not stored (§7.3):
                // `st_dev` is not stable across a remount on NFS, Lustre or
                // GPFS and an inode changes on a restore, so a bucket must
                // never be dropped over them — but the pair is what tells "the
                // directory was replaced" from "the directory was renamed"
                // afterwards, and a log line is the one place it can be kept
                // without becoming a condition.
                dev = proof.stat.dev,
                ino = proof.stat.ino,
                "a directory was registered"
            );
            (
                StatusCode::CREATED,
                Json(RegisteredBucket {
                    bucket_id,
                    name,
                    data_path: proof.data_path,
                    root: root.name,
                }),
            )
                .into_response()
        }
        // The claim in the directory is what a *concurrent* registration of the
        // same name loses on, whichever process made it; the check above only
        // saves the round trip in the ordinary case.
        Ok(None) => event.refuse(ErrorCode::BucketNameTaken, "the name was taken while writing"),
        Err(e) => failed(&event, "storing the bucket failed", &e),
    }
}

/// `DELETE /v1/buckets/{bucket_id}`.
async fn unregister(
    State(state): State<RegistrationState>,
    Extension(who): Extension<Authenticated>,
    UrlPath(bucket_id): UrlPath<String>,
    peer: Option<Extension<PeerAddr>>,
    place: Option<Extension<Place>>,
    body: Bytes,
) -> Response {
    let mut event = Event::for_caller("bucket.unregister", peer.map(|p| p.0.0), &who);
    event.target = Some(bucket_id.clone());
    let login = match authorize::provider(state.login.as_ref(), &who, &event) {
        Ok(login) => login,
        Err(refused) => return refused,
    };
    let Ok(PasswordRequest { password }) = serde_json::from_slice(&body) else {
        return event.refuse(ErrorCode::MalformedRequest, "not a password request");
    };

    // Before the password, as every other refusal a route would make anyway
    // (`authorize`): a bucket that is not theirs, and one that does not exist,
    // are `not_found` alike, so answering it first discloses nothing — the
    // caller reads their own bucket ids from `GET /v1/buckets` in any case.
    // Answering it *after* the password let anyone holding a portal token spend
    // that person's whole password allowance on bucket ids that do not exist,
    // and with it their ability to register, share or change a key.
    let bucket = match state.buckets.get(&bucket_id).await {
        Ok(Some(bucket)) if bucket.owner_uid == Some(who.uid) => bucket,
        Ok(_) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "reading the bucket failed", &e),
    };

    let person =
        match authorize::recheck(login, &who, &password, place.as_deref(), &mut event).await {
            Ok(person) => person,
            Err(refused) => return refused,
        };
    drop(password);
    // Owned again at the removal itself: a bucket handed to somebody else
    // since the read above is theirs now, and answered like any other.
    let removed = match state.buckets.delete_owned(&bucket.id, person.uid).await {
        Ok(Some(removed)) => removed,
        Ok(None) => return event.refuse(ErrorCode::NotFound, "no such bucket of the caller's"),
        Err(e) => return failed(&event, "removing the bucket failed", &e),
    };
    let ends_within_secs = withdraw_from_people(&state, &removed).await;
    event.succeed(StatusCode::OK);
    tracing::info!(
        uid = person.uid,
        bucket_id = %bucket.id,
        name = %bucket.name,
        ends_within_secs,
        "a bucket was unregistered; the filesystem was not touched"
    );
    Json(UnregisteredBucket { bucket_id: bucket.id, name: bucket.name, ends_within_secs })
        .into_response()
}

/// Tell the proxy about every person `removed` granted — the owner's own grant
/// included, since their workers stage the bucket too — so an unregistration
/// ends access at once rather than when the cache expires (phase 5.3c). From
/// the document as it was removed, not as it was read before: a share made in
/// between is on it.
///
/// Answers **how long until nobody is served it any more**: `0` only when the
/// proxy confirmed every person, and the configured bound when a group or a
/// retired access-key grant is on it — whose holders this service cannot name —
/// or when the proxy could not be told. Nothing may promise "now" on behalf of
/// a proxy that did not say so (5.6).
async fn withdraw_from_people(state: &RegistrationState, removed: &BucketDoc) -> u32 {
    let mut uids: Vec<u32> = Vec::new();
    let mut others = false;
    for entry in &removed.acl {
        match entry.principal {
            Principal::Uid { uid } => uids.push(uid),
            Principal::GroupName { .. } | Principal::AccessKey { .. } => others = true,
        }
    }
    uids.sort_unstable();
    uids.dedup();

    let waited =
        || crate::proxy_channel::propagation_secs(state.facts.as_ref(), state.propagation_secs);
    let Some(channel) = &state.invalidate else {
        return waited().await;
    };
    let mut all_told = true;
    for uid in uids {
        all_told &= channel.invalidate_uid(uid).await;
    }
    if all_told && !others { 0 } else { waited().await }
}

/// The root a registration of `data_path` is made under, and the path beneath
/// it — or the refusal.
///
/// Three different answers, deliberately: a path under no root of the caller's
/// is `not_found`, which says nothing about what exists; one under a root they
/// may only browse, or one the site denies, is `not_registerable`, which says
/// the place is real and the answer will not change by retrying.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn where_to_register(
    state: &RegistrationState,
    who: &Authenticated,
    data_path: &str,
    event: &Event,
) -> Result<(BrowseRootView, String), Response> {
    if !data_path.starts_with('/') {
        return Err(event.refuse(ErrorCode::MalformedRequest, "data_path is not absolute"));
    }
    let Ok(asked) = browse::components(data_path) else {
        return Err(event.refuse(ErrorCode::MalformedRequest, "data_path computes where it goes"));
    };
    let roots = match state.roots.browse_roots_for_uid(who.uid).await {
        Ok(Some(roots)) => roots,
        Ok(None) => {
            tracing::info!(
                uid = who.uid,
                "the caller's uid has no passwd entry; refusing as not_entitled"
            );
            return Err(event.refuse(ErrorCode::NotEntitled, "the uid has no passwd entry"));
        }
        Err(e) => {
            return Err(failed(event, "reading the caller's browse roots failed", &e));
        }
    };
    let Some(root) = browse::containing_root(&asked, &roots, BrowseGrant::BrowseRegister) else {
        // Told apart for the caller: a place they can see, or nothing of
        // theirs at all.
        let code = match browse::containing_root(&asked, &roots, BrowseGrant::Browse) {
            Some(_) => ErrorCode::NotRegisterable,
            None => ErrorCode::NotFound,
        };
        return Err(event.refuse(code, "no root of the caller's allows registering there"));
    };
    if let Some(refused) = denied(state, who.uid, data_path, event) {
        return Err(refused);
    }
    let depth = browse::components(&root.path).map(|p| p.len()).unwrap_or(0);
    Ok((root.clone(), asked[depth..].join("/")))
}

/// What the person's own worker says the path is.
#[expect(
    clippy::result_large_err,
    reason = "the refusal is the response itself, built once per refused request"
)]
async fn ownership_proof(
    state: &RegistrationState,
    who: &Authenticated,
    root: &BrowseRootView,
    path: &str,
    event: &Event,
) -> Result<UidStatResponse, Response> {
    let Some(channel) = state.stat.as_ref() else {
        tracing::warn!(
            uid = who.uid,
            "a registration arrived but proxy_channel is not configured; nothing can prove who \
             owns a directory"
        );
        return Err(event.refuse(ErrorCode::BrowseUnavailable, "no proxy channel"));
    };
    let request = UidStatRequest {
        uid:     who.uid,
        root:    root.name.clone(),
        path:    path.to_string(),
        // Which is what makes the proxy require `browse_register` on its own
        // read of the grants (phase 4.0).
        purpose: StatPurpose::Register,
    };
    channel.stat(request).await.map_err(|failure| {
        let code = match failure.code() {
            // `/_ctl/stat` follows no link — a link can be pointed elsewhere
            // after the check (§7.3) — while `/_ctl/list` follows the ones that
            // stay inside a root. So this is a directory the person may well be
            // looking at, and `not_found`, which is the right answer for a
            // listing of a path that leads out of a root, would tell them there
            // is nothing there. The place is real and the answer will not change
            // by retrying, which is what `not_registerable` says.
            Some(CtlErrorCode::Symlink | CtlErrorCode::OutsideRoot) => {
                tracing::info!(
                    uid = who.uid,
                    root = %root.name,
                    path,
                    "refusing a registration of a path the ownership check will not follow"
                );
                ErrorCode::NotRegisterable
            }
            _ => browse::failure_code(&failure),
        };
        if code == ErrorCode::BrowseUnavailable {
            tracing::warn!(
                uid = who.uid,
                root = %root.name,
                "the proxy could not answer an ownership check"
            );
        }
        event.refuse(code, "the ownership check was refused")
    })
}

/// `registration.deny_paths`, on one spelling of a path.
///
/// Asked twice per registration, because a path has two spellings that are both
/// right: the one the request named, built from the root's path as the directory
/// holds it, and the one the ownership proof answered with, built from the path
/// the proxy resolved (phase 4.1). A root reached through a symbolic link is the
/// ordinary case, so these differ in the ordinary case — and since `deny_paths`
/// is the only thing that subtracts from what the browse-root grants allow
/// (§7.2), a site's denial must not depend on which spelling it was written in.
fn denied(state: &RegistrationState, uid: u32, path: &str, event: &Event) -> Option<Response> {
    let denied = state.cfg.denies(Path::new(path))?;
    tracing::info!(
        uid,
        data_path = path,
        denied = %denied.display(),
        "refusing a registration beneath registration.deny_paths"
    );
    Some(event.refuse(ErrorCode::NotRegisterable, "the path is denied by config"))
}

/// An internal failure: logged with its cause, answered without one.
fn failed(event: &Event, what: &'static str, error: &anyhow::Error) -> Response {
    tracing::warn!(action = event.action, error = %format!("{error:#}"), "{what}");
    event.refuse(ErrorCode::Internal, what)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Mutex, atomic::AtomicUsize},
        time::SystemTime,
    };

    use axum::body::Body;
    use http::{Request, StatusCode};
    use s32p_api::{ApiError, RegisteredBucket};
    use s32p_directory::BucketDoc;
    use s32p_support::browse_ctl::{CtlError, ErrorCode as CtlErrorCode, StatResponse};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::ApiState,
        auth::AuthState,
        config::{PortalTokenConfig, RateLimitConfig},
        host_pin::ServerNames,
        proxy_channel::BrowseFailure,
        static_users::StaticUsers,
        tokens::PortalTokens,
    };

    const ALICE: u32 = 4242;
    const BOB: u32 = 4343;
    const PASSWORD: &str = "correct horse";
    const KEY: &str = "alice";
    const KEY_SECRET: &str = "alice-secret";

    /// `home` may be registered in; `nested` sits inside it and may only be
    /// browsed, which is the case a client cannot resolve for itself (phase
    /// 4.3); `shown` has nothing granted above it.
    fn roots() -> Vec<BrowseRootView> {
        vec![
            root("home", "/scratch/users", BrowseGrant::BrowseRegister),
            root("nested", "/scratch/users/alice/shared", BrowseGrant::Browse),
            root("shown", "/data/shown", BrowseGrant::Browse),
        ]
    }

    fn root(name: &str, path: &str, grant: BrowseGrant) -> BrowseRootView {
        BrowseRootView {
            root_id: format!("r-{name}"),
            name: name.to_string(),
            path: path.to_string(),
            grant,
            via: vec![Principal::Uid { uid: 1000 }],
        }
    }

    struct Roots;

    #[async_trait::async_trait]
    impl BrowseRootDirectory for Roots {
        async fn browse_roots_for_uid(
            &self,
            uid: u32,
        ) -> anyhow::Result<Option<Vec<BrowseRootView>>> {
            Ok((uid == ALICE).then(roots))
        }
    }

    /// The buckets, in memory, with the per-owner name claim the real store
    /// enforces.
    #[derive(Default)]
    struct Memory {
        docs: Mutex<HashMap<String, BucketDoc>>,
    }

    impl Memory {
        fn with(buckets: Vec<BucketDoc>) -> Arc<Self> {
            let memory = Self::default();
            for bucket in buckets {
                memory.docs.lock().unwrap().insert(bucket.id.clone(), bucket);
            }
            Arc::new(memory)
        }

        fn owned_by(&self, uid: u32) -> Vec<BucketDoc> {
            let mut owned: Vec<BucketDoc> = self
                .docs
                .lock()
                .unwrap()
                .values()
                .filter(|b| b.owner_uid == Some(uid))
                .cloned()
                .collect();
            owned.sort_by(|a, b| a.name.cmp(&b.name));
            owned
        }
    }

    #[async_trait::async_trait]
    impl BucketStore for Memory {
        async fn get(&self, bucket_id: &str) -> anyhow::Result<Option<BucketDoc>> {
            Ok(self.docs.lock().unwrap().get(bucket_id).cloned())
        }

        async fn create_owned(
            &self,
            owner_uid: u32,
            name: &str,
            data_path: &str,
            acl: Vec<AclEntry>,
        ) -> anyhow::Result<Option<String>> {
            let mut docs = self.docs.lock().unwrap();
            if docs.values().any(|b| b.owner_uid == Some(owner_uid) && b.name == name) {
                return Ok(None);
            }
            let id = format!("b-{}-{name}", docs.len());
            docs.insert(
                id.clone(),
                BucketDoc {
                    id: id.clone(),
                    name: name.to_string(),
                    data_path: data_path.to_string(),
                    acl,
                    owner_uid: Some(owner_uid),
                    created_at: Some(1),
                    public: None,
                },
            );
            Ok(Some(id))
        }

        async fn owned_names(&self, owner_uid: u32) -> anyhow::Result<Vec<String>> {
            Ok(self.owned_by(owner_uid).into_iter().map(|b| b.name).collect())
        }

        async fn share(
            &self,
            _: &str,
            _: u32,
            _: Principal,
            _: AccessLevel,
            _: Option<String>,
            _: usize,
        ) -> anyhow::Result<crate::buckets::ShareWrite> {
            unreachable!("registration does not share")
        }

        async fn unshare(
            &self,
            _: &str,
            _: u32,
            _: &Principal,
        ) -> anyhow::Result<crate::buckets::Unshare> {
            unreachable!("registration does not share")
        }

        async fn group_share_names(&self, _: &str) -> anyhow::Result<Vec<(String, String)>> {
            unreachable!("registration does not share")
        }

        async fn set_public(
            &self,
            _: &str,
            _: u32,
            _: &str,
            _: bool,
            _: &str,
        ) -> anyhow::Result<s32p_admin::PublicWrite> {
            unreachable!("registration does not publish")
        }

        async fn unpublish(&self, _: &str, _: u32) -> anyhow::Result<crate::buckets::Unpublish> {
            unreachable!("registration does not publish")
        }

        async fn delete_owned(
            &self,
            bucket_id: &str,
            owner_uid: u32,
        ) -> anyhow::Result<Option<BucketDoc>> {
            let mut docs = self.docs.lock().unwrap();
            if docs.get(bucket_id).is_some_and(|b| b.owner_uid == Some(owner_uid)) {
                return Ok(docs.remove(bucket_id));
            }
            Ok(None)
        }
    }

    /// The proxy's answer to the ownership check, and what it was asked.
    struct FakeProxy {
        answer: Mutex<Result<UidStatResponse, CtlErrorCode>>,
        asked:  Mutex<Vec<UidStatRequest>>,
        calls:  AtomicUsize,
    }

    impl FakeProxy {
        fn owned_by(uid: u32, data_path: &str) -> Arc<Self> {
            Arc::new(Self {
                answer: Mutex::new(Ok(UidStatResponse {
                    data_path: data_path.to_string(),
                    stat:      StatResponse {
                        dev: 1,
                        ino: 2,
                        uid,
                        gid: uid,
                        owner: None,
                        group: None,
                        mode: 0o750,
                        is_dir: true,
                    },
                })),
                asked:  Mutex::new(Vec::new()),
                calls:  AtomicUsize::new(0),
            })
        }

        fn asked(&self) -> Vec<UidStatRequest> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Stat for FakeProxy {
        async fn stat(&self, request: UidStatRequest) -> Result<UidStatResponse, BrowseFailure> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.asked.lock().unwrap().push(request);
            self.answer
                .lock()
                .unwrap()
                .clone()
                .map_err(|code| BrowseFailure::Refused(CtlError::new(code, "refused")))
        }
    }

    struct Service {
        router: Router,
        tokens: Arc<PortalTokens>,
        told:   Arc<Told>,
    }

    /// Whom the proxy was told about.
    #[derive(Default)]
    struct Told(Mutex<Vec<u32>>);

    #[async_trait::async_trait]
    impl InvalidatePerson for Told {
        async fn invalidate_uid(&self, uid: u32) -> bool {
            self.0.lock().unwrap().push(uid);
            true
        }
    }

    fn service_with(
        buckets: Arc<Memory>,
        proxy: Option<Arc<FakeProxy>>,
        cfg: RegistrationConfig,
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
            provider:       Arc::new(StaticUsers::from_yaml_str(&users).unwrap()),
            tokens:         tokens.clone(),
            limits:         auth.limits.clone(),
            auth:           auth.clone(),
            required_group: "s3-users".into(),
            never_login:    Arc::from(Vec::new()),
            accounts:       crate::login::account_of,
        };
        let told = Arc::new(Told::default());
        let mut state = RegistrationState::new(buckets, Arc::new(Roots), Some(login.clone()), cfg)
            .with_invalidate(told.clone());
        if let Some(proxy) = proxy {
            state = state.with_stat(proxy);
        }
        let names = ServerNames::new(&["admind.example".to_string()]).unwrap();
        let router = crate::server::router(
            auth,
            ApiState::new(dir),
            Some(login),
            names,
            crate::server::Features { registration: Some(state), ..Default::default() },
        );
        Service { router, tokens, told }
    }

    fn token(service: &Service) -> (String, String) {
        let token = service.tokens.issue(ALICE, "alice").unwrap();
        (token.access_key, token.secret_key)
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
        serde_json::from_slice::<ApiError>(body).expect("an error body").error
    }

    fn register_body(data_path: &str, name: &str, password: &str) -> String {
        format!(r#"{{"data_path":"{data_path}","name":"{name}","password":"{password}"}}"#)
    }

    async fn register_as(
        service: &Service,
        credentials: &(String, String),
        data_path: &str,
        name: &str,
        password: &str,
    ) -> (StatusCode, Vec<u8>) {
        let body = register_body(data_path, name, password);
        answer(service, signed("POST", paths::BUCKETS, &body, credentials)).await
    }

    #[tokio::test]
    async fn a_directory_the_caller_owns_becomes_a_bucket_of_theirs() {
        let buckets = Memory::default().into();
        let buckets: Arc<Memory> = buckets;
        // The proxy resolved the root's path: what it answers is what is
        // stored, not what the request named (phase 4.1).
        let proxy = FakeProxy::owned_by(ALICE, "/mnt/lustre/users/alice/shared/runs");
        let service =
            service_with(buckets.clone(), Some(proxy.clone()), RegistrationConfig::default());

        let (status, body) = register_as(
            &service,
            &token(&service),
            "/scratch/users/alice/shared/runs",
            "runs",
            PASSWORD,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let made: RegisteredBucket = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (made.name.as_str(), made.data_path.as_str(), made.root.as_str()),
            ("runs", "/mnt/lustre/users/alice/shared/runs", "home"),
            "the answer names the path that was proved and the root that allowed it"
        );

        // The root asked for is the one that carries `browse_register`, not the
        // deeper one the directory would be browsed through, and the path is
        // relative to it.
        let asked = proxy.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (asked[0].uid, asked[0].root.as_str(), asked[0].path.as_str()),
            (ALICE, "home", "alice/shared/runs")
        );
        assert_eq!(asked[0].purpose, StatPurpose::Register);

        // Stored owned, with the owner's own grant: an owner with no grant on
        // their own bucket would see nothing (companion §5).
        let stored = buckets.owned_by(ALICE);
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].id, made.bucket_id);
        assert_eq!(stored[0].data_path, "/mnt/lustre/users/alice/shared/runs");
        assert_eq!(stored[0].acl.len(), 1);
        assert_eq!(stored[0].acl[0].principal, Principal::Uid { uid: ALICE });
        assert_eq!(stored[0].acl[0].access, AccessLevel::ReadWrite);
    }

    #[tokio::test]
    async fn a_long_term_key_and_a_wrong_password_register_nothing() {
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/runs");
        let service =
            service_with(buckets.clone(), Some(proxy.clone()), RegistrationConfig::default());
        let long_term = (KEY.to_string(), KEY_SECRET.to_string());

        let (status, body) =
            register_as(&service, &long_term, "/scratch/users/alice/runs", "runs", PASSWORD).await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::PortalTokenRequired));

        let (status, body) = register_as(
            &service,
            &token(&service),
            "/scratch/users/alice/runs",
            "runs",
            "not the password",
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::InvalidPassword));

        assert!(buckets.owned_by(ALICE).is_empty());
        assert!(proxy.asked().is_empty(), "nothing was asked of the person's worker");
    }

    #[tokio::test]
    async fn where_a_registration_may_not_go() {
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/runs");
        let cfg = RegistrationConfig {
            deny_paths: vec!["/scratch/users/restricted".into()],
            ..RegistrationConfig::default()
        };
        let service = service_with(buckets.clone(), Some(proxy.clone()), cfg);
        let credentials = token(&service);

        for (path, want) in [
            // Not a path this API resolves.
            ("relative/path", ErrorCode::MalformedRequest),
            ("/scratch/users/../etc", ErrorCode::MalformedRequest),
            // Nothing of the caller's: says nothing about what exists.
            ("/elsewhere/x", ErrorCode::NotFound),
            // Theirs to browse, not to register in — a real place, and the
            // answer will not change by retrying.
            ("/data/shown/x", ErrorCode::NotRegisterable),
            // Inside a root they may register in, and denied by the site.
            ("/scratch/users/restricted/x", ErrorCode::NotRegisterable),
        ] {
            let (_, body) = register_as(&service, &credentials, path, "runs", PASSWORD).await;
            assert_eq!(code(&body), want, "{path}");
        }

        // A name that cannot be a bucket's, refused before the password: the
        // wrong one here would otherwise have been the answer.
        let (status, body) =
            register_as(&service, &credentials, "/scratch/users/alice/x", "X", "wrong").await;
        assert_eq!((status, code(&body)), (StatusCode::BAD_REQUEST, ErrorCode::InvalidBucketName));

        assert!(buckets.owned_by(ALICE).is_empty());
        assert!(proxy.asked().is_empty(), "no worker was asked anything");
    }

    #[tokio::test]
    async fn the_site_denial_holds_on_the_spelling_that_would_be_stored() {
        // The root is reached through a link, which is the ordinary case: the
        // request names `/scratch/users/...` as the listing showed it, and the
        // proof answers `/mnt/lustre/users/...`, which is what gets written. A
        // site that wrote its denial in that second spelling — the one its
        // bucket documents and `s32p-ctl bucket list` show — denies nothing if
        // only the request is checked.
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/mnt/lustre/users/restricted/runs");
        let cfg = RegistrationConfig {
            deny_paths: vec!["/mnt/lustre/users/restricted".into()],
            ..RegistrationConfig::default()
        };
        let service = service_with(buckets.clone(), Some(proxy.clone()), cfg);
        let (status, body) =
            register_as(&service, &token(&service), "/scratch/users/alice/runs", "runs", PASSWORD)
                .await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::FORBIDDEN, ErrorCode::NotRegisterable),
            "a denial must not depend on which spelling of the path it was written in"
        );
        assert_eq!(proxy.asked().len(), 1, "the path was proved, and then denied");
        assert!(buckets.owned_by(ALICE).is_empty());
    }

    #[tokio::test]
    async fn a_path_the_ownership_check_will_not_follow_is_not_nothing() {
        // `/_ctl/list` follows a link that stays inside its root and `/_ctl/stat`
        // follows none, so a person can be looking at a directory that cannot be
        // registered — and `not_found`, the answer a *listing* gets for such a
        // path, would say there is nothing there. It is `not_registerable`: a
        // real place, and retrying will not change it.
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/link");
        let service =
            service_with(buckets.clone(), Some(proxy.clone()), RegistrationConfig::default());
        for refusal in [CtlErrorCode::Symlink, CtlErrorCode::OutsideRoot] {
            *proxy.answer.lock().unwrap() = Err(refusal);
            let (status, body) = register_as(
                &service,
                &token(&service),
                "/scratch/users/alice/link",
                "runs",
                PASSWORD,
            )
            .await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::FORBIDDEN, ErrorCode::NotRegisterable),
                "{refusal:?}"
            );
        }
        assert!(buckets.owned_by(ALICE).is_empty());
    }

    #[tokio::test]
    async fn a_directory_of_somebody_elses_is_refused_unless_the_site_says_otherwise() {
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(BOB, "/scratch/users/bob/shared");
        let service =
            service_with(buckets.clone(), Some(proxy.clone()), RegistrationConfig::default());
        let (status, body) = register_as(
            &service,
            &token(&service),
            "/scratch/users/bob/shared",
            "theirs",
            PASSWORD,
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, ErrorCode::NotTheOwner));
        assert!(buckets.owned_by(ALICE).is_empty());

        // `require_owner: false` transfers the sharing right to everyone with
        // write access, which is why it is a rule and not a default — but a
        // site may turn it off, and then this is accepted.
        let permissive = RegistrationConfig { require_owner: false, ..Default::default() };
        let service = service_with(buckets.clone(), Some(proxy), permissive);
        let (status, _) = register_as(
            &service,
            &token(&service),
            "/scratch/users/bob/shared",
            "theirs",
            PASSWORD,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn a_file_is_not_a_bucket_and_a_refused_check_is_the_requests_answer() {
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/file.txt");
        proxy.answer.lock().unwrap().as_mut().unwrap().stat.is_dir = false;
        let service =
            service_with(buckets.clone(), Some(proxy.clone()), RegistrationConfig::default());
        let (status, body) = register_as(
            &service,
            &token(&service),
            "/scratch/users/alice/file.txt",
            "runs",
            PASSWORD,
        )
        .await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::NotADirectory));

        // And what the proxy refuses is what the caller is told: the grant it
        // checks on its own side included (phase 4.0).
        for (refusal, want) in [
            (CtlErrorCode::NoRegisterGrant, ErrorCode::NotFound),
            (CtlErrorCode::PermissionDenied, ErrorCode::PermissionDenied),
            (CtlErrorCode::Busy, ErrorCode::Overloaded),
        ] {
            *proxy.answer.lock().unwrap() = Err(refusal);
            let (_, body) =
                register_as(&service, &token(&service), "/scratch/users/alice/x", "runs", PASSWORD)
                    .await;
            assert_eq!(code(&body), want, "{refusal:?}");
        }
        assert!(buckets.owned_by(ALICE).is_empty());
    }

    #[tokio::test]
    async fn the_name_and_the_quota_are_answered_once_the_password_has_been() {
        let buckets: Arc<Memory> = Memory::default().into();
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/runs");
        let cfg = RegistrationConfig { max_buckets_per_user: 2, ..Default::default() };
        let service = service_with(buckets.clone(), Some(proxy.clone()), cfg);
        let credentials = token(&service);
        let mine = |n| format!("/scratch/users/alice/{n}");

        for name in ["one", "two"] {
            let (status, body) =
                register_as(&service, &credentials, &mine(name), name, PASSWORD).await;
            assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        }

        // The same name again is the caller's own, which only the store can
        // answer definitely.
        let (status, body) =
            register_as(&service, &credentials, &mine("one"), "one", PASSWORD).await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::BucketNameTaken));

        let (status, body) =
            register_as(&service, &credentials, &mine("three"), "three", PASSWORD).await;
        assert_eq!((status, code(&body)), (StatusCode::CONFLICT, ErrorCode::TooManyBuckets));
        assert_eq!(buckets.owned_by(ALICE).len(), 2);
    }

    #[tokio::test]
    async fn without_the_proxy_nothing_can_be_proved() {
        let buckets: Arc<Memory> = Memory::default().into();
        let service = service_with(buckets.clone(), None, RegistrationConfig::default());
        let (status, body) =
            register_as(&service, &token(&service), "/scratch/users/alice/runs", "runs", PASSWORD)
                .await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::SERVICE_UNAVAILABLE, ErrorCode::BrowseUnavailable)
        );
        assert!(buckets.owned_by(ALICE).is_empty());
    }

    #[tokio::test]
    async fn unregistering_what_is_not_the_callers_costs_no_password_attempt() {
        // A portal token without the password could otherwise spend the whole
        // per-uid password allowance on invented bucket ids, and with it the
        // person's ability to register, share or change a key. The answer is the
        // same `not_found` either way, so deciding it first discloses nothing.
        let buckets = Memory::with(vec![BucketDoc {
            id:         "b-theirs".into(),
            name:       "theirs".into(),
            data_path:  "/scratch/users/bob/runs".into(),
            acl:        vec![],
            owner_uid:  Some(BOB),
            created_at: Some(1),
            public:     None,
        }]);
        let service = service_with(buckets, None, RegistrationConfig::default());
        let wrong = r#"{"password":"not the password"}"#;
        for id in ["b-theirs", "b-nothing"] {
            let (status, body) =
                answer(&service, signed("DELETE", &paths::bucket(id), wrong, &token(&service)))
                    .await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::NOT_FOUND, ErrorCode::NotFound),
                "{id}: answered after the password rather than before it"
            );
        }
    }

    #[tokio::test]
    async fn unregistering_tells_the_proxy_about_everyone_the_bucket_granted() {
        let grant = |principal| AclEntry {
            principal,
            access: AccessLevel::ReadOnly,
            share_as: None,
            created_at: None,
        };
        let shared = BucketDoc {
            id:         "b-shared".into(),
            name:       "shared".into(),
            data_path:  "/scratch/users/alice/shared".into(),
            acl:        vec![
                grant(Principal::Uid { uid: ALICE }),
                grant(Principal::Uid { uid: BOB }),
                grant(Principal::GroupName { name: "physics".into() }),
            ],
            owner_uid:  Some(ALICE),
            created_at: Some(1),
            public:     None,
        };
        let buckets = Memory::with(vec![shared]);
        let service = service_with(buckets.clone(), None, RegistrationConfig::default());
        let password = format!(r#"{{"password":"{PASSWORD}"}}"#);
        let (status, body) = answer(
            &service,
            signed("DELETE", &paths::bucket("b-shared"), &password, &token(&service)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        // A group held a grant, and this service cannot name its members, so
        // the answer is the configured bound rather than "now" (5.6).
        let gone: UnregisteredBucket = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (gone.name.as_str(), gone.ends_within_secs),
            ("shared", SharingConfig::default().group_propagation_secs)
        );
        // Bob's share ends at once, and so does the owner's own view; the group's
        // members are nobody this service could name.
        let mut told = service.told.0.lock().unwrap().clone();
        told.sort_unstable();
        assert_eq!(told, [ALICE, BOB]);
    }

    #[tokio::test]
    async fn unregistering_removes_the_entry_and_only_the_callers_own() {
        let mine = BucketDoc {
            id:         "b-mine".into(),
            name:       "runs".into(),
            data_path:  "/scratch/users/alice/runs".into(),
            acl:        vec![],
            owner_uid:  Some(ALICE),
            created_at: Some(1),
            public:     None,
        };
        let theirs = BucketDoc { id: "b-theirs".into(), owner_uid: Some(BOB), ..mine.clone() };
        let operators = BucketDoc { id: "b-op".into(), owner_uid: None, ..mine.clone() };
        let buckets = Memory::with(vec![mine, theirs, operators]);
        let proxy = FakeProxy::owned_by(ALICE, "/scratch/users/alice/runs");
        let service = service_with(buckets.clone(), Some(proxy), RegistrationConfig::default());
        let credentials = token(&service);
        let password = format!(r#"{{"password":"{PASSWORD}"}}"#);

        // Somebody else's, an operator's, and one that never existed: one
        // answer, so nothing confirms another person's bucket id.
        for id in ["b-theirs", "b-op", "b-nothing"] {
            let (status, body) =
                answer(&service, signed("DELETE", &paths::bucket(id), &password, &credentials))
                    .await;
            assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound), "{id}");
        }
        assert_eq!(buckets.docs.lock().unwrap().len(), 3);

        // A long-term key may not, as it may not register.
        let long_term = (KEY.to_string(), KEY_SECRET.to_string());
        let (_, body) =
            answer(&service, signed("DELETE", &paths::bucket("b-mine"), &password, &long_term))
                .await;
        assert_eq!(code(&body), ErrorCode::PortalTokenRequired);

        // Their own, with the password: gone from the directory, and the
        // filesystem is not this service's to touch.
        let (status, body) =
            answer(&service, signed("DELETE", &paths::bucket("b-mine"), &password, &credentials))
                .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        // Nobody but its owner held a grant, and the proxy confirmed them.
        let gone: UnregisteredBucket = serde_json::from_slice(&body).unwrap();
        assert_eq!((gone.bucket_id.as_str(), gone.ends_within_secs), ("b-mine", 0));
        assert!(buckets.get("b-mine").await.unwrap().is_none());
        assert_eq!(buckets.docs.lock().unwrap().len(), 2);

        // And a method that route does not serve is this API's `not_found`,
        // not axum's empty 405.
        let (status, body) =
            answer(&service, signed("GET", &paths::bucket("b-theirs"), "", &credentials)).await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, ErrorCode::NotFound));
    }
}
