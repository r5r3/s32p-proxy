use std::{
    collections::hash_map::DefaultHasher,
    fmt, fs,
    hash::{Hash, Hasher},
    net::{SocketAddr, TcpListener},
    os::unix::{ffi::OsStrExt, fs as unix_fs},
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use dashmap::DashMap;
use s32p_directory::{
    AccessLevel, BucketView, Directory, KeyKind, NameSource, PublicBucketView, UserDoc,
    posix_users::{IdentityCheck, account_for_uid, verify_identity},
};
use tempfile::TempDir;
use tokio::{
    process::{Child, Command},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time,
};

use crate::{
    config::{PublicWorkersConfig, ServerConfig, WorkersConfig},
    worker_slots::{SlotWorker, WorkerSlots},
};

/// The worker key prefix for a published bucket's anonymous worker
/// (companion §17.5): one worker per bucket, keyed `public:<bucket_id>`.
pub fn public_worker_key(bucket_id: &str) -> String {
    format!("public:{bucket_id}")
}

/// The bucket id a public worker key names, if it is one. The prefix contains
/// `:`, which no valid access key may, so no real key can collide with it.
pub fn public_bucket_id_of(access_key: &str) -> Option<&str> {
    access_key.strip_prefix("public:")
}

/// The spawn failed because the bucket's `data_path` is outside every
/// `allowed_public_data_path_roots` entry. The anonymous answer is the uniform
/// 403, like every other refusal on that path.
#[derive(Debug)]
pub struct PublicRootRefused;

impl fmt::Display for PublicRootRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the published bucket's data_path is outside allowed_public_data_path_roots")
    }
}

impl std::error::Error for PublicRootRefused {}

/// The global `public_workers.max_active` ceiling is reached. Not an
/// authorization answer, so the anonymous path answers 503 `SlowDown` rather
/// than the uniform 403.
#[derive(Debug)]
pub struct PublicCeilingReached {
    pub max_active: usize,
}

impl fmt::Display for PublicCeilingReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "public worker ceiling ({}) reached", self.max_active)
    }
}

impl std::error::Error for PublicCeilingReached {}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct WorkerKey {
    pub access_key: String,
    pub profile:    String,
}

impl WorkerKey {
    pub fn new(access_key: &str, profile: &str) -> Self {
        Self { access_key: access_key.to_string(), profile: profile.to_string() }
    }
}

pub struct WorkerManager {
    cfg:                WorkersConfig,
    server_cfg:         ServerConfig,
    slots:              WorkerSlots<WorkerKey, WorkerHandle>, // keyed by (access_key, worker_profile)
    sweeper_started:    AtomicBool,
    /// `S32P_NSS_PROXY_SOCK` value to inject into every worker's env. Empty
    /// string disables the lookup proxy (workers fall back to direct
    /// `getpwuid_r` — only sensible without Landlock). Set at construction
    /// from the proxy's pre-bound abstract socket name.
    nss_sock_env:       String,
    /// Directory handle (the same cached one the request path uses) so the
    /// reconciler can refetch a worker's user + bucket snapshot and detect
    /// revocations / new grants.
    directory:          Arc<dyn Directory>,
    reconciler_started: AtomicBool,
    /// Effective `allowed_public_data_path_roots` (already defaulted from
    /// `allowed_data_path_roots`), applied to public workers' data paths.
    public_roots:       Vec<String>,
    /// Public-worker caps: the global `max_active` ceiling and idle timeout.
    public_cfg:         PublicWorkersConfig,
    /// One permit per running public worker; the ceiling on them.
    public_slots:       Arc<Semaphore>,
    /// Workers the reconciler has replaced: kept alive to drain their
    /// in-flight requests, then terminated once `terminate_after_unix` passes
    /// (swept on the regular sweep cadence).
    retiring:           Mutex<Vec<RetiringWorker>>,
    /// Per-access-key verdict of the unix identity check (§ `check_identity`),
    /// reused for `cfg.identity_check.ttl_secs` so a busy key does not hit
    /// NSS on every spawn attempt. Both outcomes are cached; lookup *errors*
    /// are not.
    identity_cache:     DashMap<String, IdentityVerdict>,
}

struct RetiringWorker {
    handle:               Arc<WorkerHandle>,
    terminate_after_unix: u64,
}

struct IdentityVerdict {
    /// `Some(reason)` when the spawn must be refused.
    refused:    Option<String>,
    checked_at: std::time::Instant,
}

/// Spawn refused because the directory's unix identity for this access key no
/// longer matches the host's passwd database: the username is gone, or it now
/// maps to a different uid. Returned through `ensure_running`'s `Result` so
/// the request path can answer `AccessDenied` rather than the generic
/// "failed to start worker" 503.
#[derive(Debug, Clone)]
pub struct IdentityRefused {
    pub access_key: String,
    pub username:   String,
    pub reason:     String,
}

impl fmt::Display for IdentityRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unix identity check refused access_key {} (username {}): {}",
            self.access_key, self.username, self.reason
        )
    }
}

impl std::error::Error for IdentityRefused {}

#[derive(Clone, Debug)]
pub enum WorkerEndpoint {
    Tcp(SocketAddr),
    Uds(PathBuf),
}

impl fmt::Display for WorkerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkerEndpoint::Tcp(addr) => write!(f, "{addr}"),
            WorkerEndpoint::Uds(path) => write!(f, "{}", path.display()),
        }
    }
}

pub struct WorkerHandle {
    pub key:           WorkerKey,
    pub username:      String,
    /// The uid it runs as, from the key's document: what a share to that
    /// person retires it by (`retire_uid`).
    pub uid:           u32,
    pub endpoint:      WorkerEndpoint,
    pub posix_root:    PathBuf,
    /// Random per-spawn secret. Echoed back by the proxy's
    /// `upstream_request_filter` as `X-S32P-Validated: <worker_token>` when
    /// forwarding session-validated requests; the worker compares against its
    /// env-loaded `S32P_WORKER_TOKEN` to short-circuit SigV4 re-validation.
    /// Regenerated on every spawn; never persisted.
    pub worker_token:  String,
    /// SipHash of the directory snapshot (user credentials + accessible bucket
    /// set) this worker was spawned from. The reconciler recomputes it from the
    /// current directory and recycles the worker on a mismatch.
    spawn_fingerprint: u64,
    /// Set when this is a published bucket's anonymous worker: the public name
    /// it was staged under, so the reconciler can re-resolve it by name.
    pub public_name:   Option<String>,
    /// The public-workers ceiling permit, held for as long as this worker runs
    /// and released when the handle is dropped (companion §17.5). Never read —
    /// holding it *is* the ceiling.
    #[expect(dead_code, reason = "the permit's Drop is the release; nothing reads it")]
    pub public_permit: Option<OwnedSemaphorePermit>,
    tempdir:           Mutex<Option<TempDir>>,
    last_used_unix:    AtomicU64,
    child:             Mutex<Child>,
}

impl WorkerHandle {
    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs()
    }

    pub fn touch(&self) {
        self.last_used_unix.store(Self::now_unix(), Ordering::Relaxed);
    }

    pub fn last_used_unix(&self) -> u64 {
        self.last_used_unix.load(Ordering::Relaxed)
    }

    pub async fn is_alive(&self) -> bool {
        let mut child = self.child.lock().await;
        match child.try_wait() {
            Ok(Some(_status)) => false,
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub async fn terminate(&self) {
        tracing::debug!(
            "terminating worker process (unix_user={}, access_key={}) ...",
            self.username,
            self.key.access_key
        );

        let mut child = self.child.lock().await;
        let _ = child.kill().await; // SIGKILL on Unix
        let _ = child.wait().await;
        drop(child);

        // Remove temp dir immediately (even if the handle lives longer via Arc)
        let mut td = self.tempdir.lock().await;
        if let Some(dir) = td.take() {
            let _ = dir.close(); // ignore error; best-effort cleanup
        }

        // Best-effort: remove the UDS socket file. The per-instance run dir
        // itself is reused across profiles for the same uid and is cleaned up
        // by WorkerManager::shutdown() after all workers have terminated.
        if let WorkerEndpoint::Uds(sock_path) = &self.endpoint {
            let _ = std::fs::remove_file(sock_path);
        }

        tracing::debug!(
            "worker process terminated and resources cleaned up (unix_user={}, access_key={})",
            self.username,
            self.key.access_key
        );
    }
}

impl SlotWorker for WorkerHandle {
    fn is_alive(&self) -> impl Future<Output = bool> + Send {
        WorkerHandle::is_alive(self)
    }
}

impl WorkerManager {
    pub fn new(
        cfg: WorkersConfig,
        server_cfg: ServerConfig,
        nss_sock_env: String,
        directory: Arc<dyn Directory>,
        public_cfg: PublicWorkersConfig,
    ) -> Arc<Self> {
        let public_roots = cfg.effective_public_data_path_roots();
        let max_active = public_cfg.max_active.max(1);
        Arc::new(Self {
            cfg,
            server_cfg,
            slots: WorkerSlots::new(),
            sweeper_started: AtomicBool::new(false),
            nss_sock_env,
            directory,
            reconciler_started: AtomicBool::new(false),
            public_roots,
            public_slots: Arc::new(Semaphore::new(max_active)),
            public_cfg,
            retiring: Mutex::new(Vec::new()),
            identity_cache: DashMap::new(),
        })
    }

    /// The roots a published bucket's `data_path` must be under.
    pub fn public_roots(&self) -> &[String] {
        &self.public_roots
    }

    /// Whether the unix identity check runs at all. It guards the uid the
    /// launcher switches to, so it is inert unless the proxy is root *and*
    /// configured to pass `--user` — single-uid development and test runs
    /// seed synthetic users with no passwd entry and must not be refused.
    pub fn identity_check_active(&self) -> bool {
        self.cfg.identity_check.enabled
            && self.cfg.launcher.pass_user_flag_if_root
            && unsafe { libc::geteuid() == 0 }
    }

    /// Refuse to spawn a worker as `user` unless `getpwnam(user.username)`
    /// still yields `user.uid`. Closes the gap where a user removed from the
    /// directory service keeps a working key, and where a recycled uid would
    /// hand that key to its new holder. A gid mismatch is logged, not
    /// refused — see `IdentityCheck`.
    ///
    /// Errors: `IdentityRefused` for a definitive mismatch (cached for the
    /// configured TTL); any other error means the lookup itself failed and is
    /// not cached, so recovery is immediate once NSS answers again.
    async fn check_identity(&self, user: &UserDoc) -> Result<()> {
        if !self.identity_check_active() {
            return Ok(());
        }
        let ttl = Duration::from_secs(self.cfg.identity_check.ttl_secs);

        if let Some(v) = self
            .identity_cache
            .get(&user.access_key)
            .filter(|v| v.checked_at.elapsed() < ttl)
        {
            return match &v.refused {
                None => Ok(()),
                Some(reason) => Err(IdentityRefused {
                    access_key: user.access_key.clone(),
                    username:   user.username.clone(),
                    reason:     reason.clone(),
                }
                .into()),
            };
        }

        let (username, uid, gid) = (user.username.clone(), user.uid, user.gid);
        let check = tokio::task::spawn_blocking(move || verify_identity(&username, uid, gid))
            .await
            .context("identity check task panicked")?
            .with_context(|| format!("passwd lookup failed for username {}", user.username))?;

        let refused = match check {
            IdentityCheck::Ok => None,
            IdentityCheck::GidMismatch { expected, actual } => {
                tracing::warn!(
                    access_key = user.access_key.as_str(),
                    username = user.username.as_str(),
                    directory_gid = expected,
                    passwd_gid = actual,
                    "primary gid in directory is stale; spawning anyway — \
                     fix with `s32p-ctl user verify`"
                );
                None
            }
            IdentityCheck::UnknownUser | IdentityCheck::UidMismatch { .. } => {
                tracing::warn!(
                    access_key = user.access_key.as_str(),
                    username = user.username.as_str(),
                    directory_uid = user.uid,
                    outcome = check.label(),
                    detail = %check,
                    "unix identity check failed; refusing to spawn worker"
                );
                Some(check.to_string())
            }
        };

        self.identity_cache.insert(
            user.access_key.clone(),
            IdentityVerdict { refused: refused.clone(), checked_at: std::time::Instant::now() },
        );

        match refused {
            None => Ok(()),
            Some(reason) => Err(IdentityRefused {
                access_key: user.access_key.clone(),
                username: user.username.clone(),
                reason,
            }
            .into()),
        }
    }

    /// Start a background sweeper exactly once (call from within an async context, e.g. first request).
    pub fn start_sweeper(self: &Arc<Self>) {
        if self
            .sweeper_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return; // already started
        }

        let mgr = Arc::clone(self);
        let sweep_interval = Duration::from_secs(mgr.cfg.lifecycle.sweep_interval_secs);

        tokio::spawn(async move {
            loop {
                time::sleep(sweep_interval).await;
                mgr.sweep_once().await;
            }
        });
    }

    /// Start the background directory reconciler exactly once.
    /// Every `reconcile_interval_secs` it refetches each live worker's user +
    /// bucket snapshot and recycles any worker whose snapshot changed (or whose
    /// user was deleted), so credential/ACL revocations and new bucket grants
    /// propagate to running workers without waiting for an idle timeout.
    pub fn start_reconciler(self: &Arc<Self>) {
        let interval_secs = self.cfg.lifecycle.reconcile_interval_secs;
        if interval_secs == 0 {
            return; // disabled
        }
        if self
            .reconciler_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return; // already started
        }

        let mgr = Arc::clone(self);
        let interval = Duration::from_secs(interval_secs);
        tracing::info!(
            reconcile_interval_secs = interval_secs,
            reconcile_grace_secs = mgr.cfg.lifecycle.reconcile_grace_secs,
            "worker directory reconciler started"
        );
        tokio::spawn(async move {
            loop {
                time::sleep(interval).await;
                mgr.reconcile_once().await;
            }
        });
    }

    /// One reconciliation pass: for every running worker, recompute its
    /// directory fingerprint and retire it on a mismatch (or if its user is
    /// gone). Transient directory errors are skipped — a backend blip must
    /// never trigger a self-inflicted recycle storm.
    async fn reconcile_once(self: &Arc<Self>) {
        let roots = &self.cfg.allowed_data_path_roots;
        let grace = self.cfg.lifecycle.reconcile_grace_secs;

        // Drop expired identity verdicts so the map stays bounded by the
        // set of keys seen within one TTL, not by every key ever seen.
        let identity_ttl = Duration::from_secs(self.cfg.identity_check.ttl_secs);
        self.identity_cache.retain(|_, v| v.checked_at.elapsed() < identity_ttl);

        for (key, h) in self.slots.all_running().await {
            // A published bucket's anonymous worker has no access key and no
            // user document: it is re-resolved by its public name instead.
            if let Some(bucket_id) = public_bucket_id_of(&key.access_key) {
                self.reconcile_public(&key, h, bucket_id, grace).await;
                continue;
            }
            // Refetch the user. A definitive `Ok(None)` means the access key
            // was deleted → retire. A backend error is transient → skip.
            let user = match self.directory.user_by_access_key(&key.access_key).await {
                // A key disabled since the worker started is retired the same
                // way a deleted one is (§10.9). The request path refuses it
                // anyway, so this is about the worker still running for it:
                // nothing new may be served through it while it drains.
                // So is one that has become a service credential: the request
                // path refuses those as well.
                Ok(Some(u)) if u.disabled_at.is_some() || !u.kind.is_long_term() => {
                    tracing::warn!(
                        access_key = key.access_key.as_str(),
                        profile = key.profile.as_str(),
                        kind = u.kind.as_str(),
                        disabled = u.disabled_at.is_some(),
                        "access key is disabled or not a person's; retiring worker"
                    );
                    self.retire_worker(&key, h, grace).await;
                    continue;
                }
                Ok(Some(u)) => u,
                Ok(None) => {
                    tracing::info!(
                        access_key = key.access_key.as_str(),
                        profile = key.profile.as_str(),
                        "access key no longer in directory; retiring worker"
                    );
                    self.retire_worker(&key, h, grace).await;
                    continue;
                }
                Err(e) => {
                    tracing::debug!(
                        access_key = key.access_key.as_str(),
                        error = %e,
                        "reconcile: directory user lookup failed; leaving worker in place"
                    );
                    continue;
                }
            };

            // A running worker whose unix identity no longer checks out is
            // retired the same way a deleted key is. A lookup *error* is
            // transient and leaves the worker alone.
            if let Err(e) = self.check_identity(&user).await {
                if e.downcast_ref::<IdentityRefused>().is_some() {
                    tracing::warn!(
                        access_key = key.access_key.as_str(),
                        profile = key.profile.as_str(),
                        error = %e,
                        "unix identity check failed for a running worker; retiring it"
                    );
                    self.retire_worker(&key, h, grace).await;
                } else {
                    tracing::debug!(
                        access_key = key.access_key.as_str(),
                        error = %e,
                        "reconcile: identity lookup failed; leaving worker in place"
                    );
                }
                continue;
            }

            // Only `.views` matters here: the data path stages what the caller
            // can see. `.shadowed` is for the admin API to report, and is
            // deliberately not part of the fingerprint — a bucket losing a name
            // race is not a reason to recycle a worker.
            let buckets = match self.directory.buckets_for_access_key(&key.access_key).await {
                Ok(r) => r.views,
                Err(e) => {
                    tracing::debug!(
                        access_key = key.access_key.as_str(),
                        error = %e,
                        "reconcile: directory bucket lookup failed; leaving worker in place"
                    );
                    continue;
                }
            };

            // Apply the same data_path policy filter the spawn path uses, so
            // the fingerprint reflects exactly what would be baked into a fresh
            // worker.
            let filtered: Vec<BucketView> = buckets
                .into_iter()
                .filter(|b| data_path_under_allowed_root(&b.data_path, roots))
                .collect();

            let current = directory_fingerprint(&user, &filtered);
            if current != h.spawn_fingerprint {
                tracing::info!(
                    access_key = key.access_key.as_str(),
                    profile = key.profile.as_str(),
                    "directory snapshot changed; retiring worker for replacement"
                );
                self.retire_worker(&key, h, grace).await;
            }
        }
    }

    /// Reconcile one published bucket's anonymous worker (companion §17.5):
    /// re-resolve its public name, re-derive the owner's identity from passwd,
    /// and retire the worker when the name is gone, moved, re-pointed, outside
    /// the public roots, or its owner no longer exists — a deactivated owner
    /// means a dark bucket (§17.1). A backend error is transient and leaves
    /// the worker in place.
    async fn reconcile_public(
        self: &Arc<Self>,
        key: &WorkerKey,
        h: Arc<WorkerHandle>,
        bucket_id: &str,
        grace: u64,
    ) {
        let Some(name) = h.public_name.clone() else {
            // A public-keyed worker without a public name is inconsistent; retire.
            tracing::warn!(
                access_key = key.access_key.as_str(),
                "public worker has no public name; retiring it"
            );
            self.retire_worker(key, h, grace).await;
            return;
        };
        let view = match self.directory.public_bucket_by_name(&name).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(
                    access_key = key.access_key.as_str(),
                    error = %e,
                    "reconcile: public name lookup failed; leaving worker in place"
                );
                return;
            }
        };
        let Some(view) = view.filter(|v| v.bucket_id == bucket_id) else {
            tracing::info!(
                access_key = key.access_key.as_str(),
                public_name = name.as_str(),
                "public name no longer resolves to this bucket; retiring worker"
            );
            self.retire_worker(key, h, grace).await;
            return;
        };
        if !data_path_under_allowed_root(&view.data_path, &self.public_roots) {
            tracing::warn!(
                access_key = key.access_key.as_str(),
                data_path = %view.data_path,
                "published bucket left allowed_public_data_path_roots; retiring worker"
            );
            self.retire_worker(key, h, grace).await;
            return;
        }
        // The owner's identity, recomputed as at spawn: a gone owner retires
        // the worker (the bucket goes dark), a lookup error leaves it alone.
        let Some(owner_uid) = view.owner_uid else {
            self.retire_worker(key, h, grace).await;
            return;
        };
        let account = match tokio::task::spawn_blocking(move || account_for_uid(owner_uid)).await {
            Ok(Ok(Some(a))) => a,
            Ok(Ok(None)) => {
                tracing::warn!(
                    access_key = key.access_key.as_str(),
                    uid = owner_uid,
                    "published bucket's owner has no passwd entry; retiring worker"
                );
                self.retire_worker(key, h, grace).await;
                return;
            }
            Ok(Err(e)) => {
                tracing::debug!(
                    access_key = key.access_key.as_str(),
                    error = %e,
                    "reconcile: owner passwd lookup failed; leaving worker in place"
                );
                return;
            }
            Err(e) => {
                tracing::debug!(
                    access_key = key.access_key.as_str(),
                    error = %e,
                    "reconcile: owner passwd lookup task failed; leaving worker in place"
                );
                return;
            }
        };
        let user = UserDoc {
            access_key:   key.access_key.clone(),
            secret_key:   String::new(),
            username:     account.username,
            uid:          account.uid,
            gid:          account.gid,
            kind:         KeyKind::LongTerm,
            created_at:   None,
            rotated_at:   None,
            last_used_at: None,
            scope:        None,
            disabled_at:  None,
        };
        let buckets = vec![BucketView {
            bucket_id:       view.bucket_id.clone(),
            bucket_name:     view.public_name.clone(),
            data_path:       view.data_path.clone(),
            access:          AccessLevel::ReadOnly,
            owner_uid:       view.owner_uid,
            name_source:     NameSource::Public,
            public:          Some(view.public_name.clone()),
            public_listable: Some(view.listable),
            public_assigned: false,
        }];
        let current = directory_fingerprint(&user, &buckets);
        if current != h.spawn_fingerprint {
            tracing::info!(
                access_key = key.access_key.as_str(),
                "published bucket snapshot changed; retiring worker for replacement"
            );
            self.retire_worker(key, h, grace).await;
        }
    }

    /// Retire a worker gracefully: flip its slot to `Stopped` so the next
    /// request spawns a fresh worker (current credentials + Landlock), then
    /// park the old process on the retiring list to drain its in-flight
    /// requests until `grace_secs` elapses, at which point `sweep_once`
    /// terminates it.
    async fn retire_worker(
        self: &Arc<Self>,
        key: &WorkerKey,
        handle: Arc<WorkerHandle>,
        grace_secs: u64,
    ) {
        // Only if this exact handle is still the running one — a concurrent
        // respawn may already have replaced it.
        self.slots.stop_if(key, &handle, |_| true).await;
        let deadline = WorkerHandle::now_unix().saturating_add(grace_secs);
        self.retiring
            .lock()
            .await
            .push(RetiringWorker { handle, terminate_after_unix: deadline });
    }

    /// Retire every worker running for `access_key`, whatever its profile:
    /// each holds the credential `admind` has just changed. Returns how many.
    ///
    /// They drain their in-flight requests for `reconcile_grace_secs` exactly
    /// as a reconciled worker does, and the next request spawns a fresh one
    /// from the new credential.
    pub async fn retire_access_key(self: &Arc<Self>, access_key: &str) -> usize {
        let grace = self.cfg.lifecycle.reconcile_grace_secs;
        let mut retired = 0;
        for (key, handle) in self.slots.all_running().await {
            if key.access_key == access_key {
                self.retire_worker(&key, handle, grace).await;
                retired += 1;
            }
        }
        retired
    }

    /// Retire every worker running as `uid`, whatever its key or profile: a
    /// share to that person was made or withdrawn, and each holds the bucket
    /// set it was spawned with. Returns how many; they drain as above.
    pub async fn retire_uid(self: &Arc<Self>, uid: u32) -> usize {
        let grace = self.cfg.lifecycle.reconcile_grace_secs;
        let mut retired = 0;
        for (key, handle) in self.slots.all_running().await {
            if handle.uid == uid {
                self.retire_worker(&key, handle, grace).await;
                retired += 1;
            }
        }
        retired
    }

    /// Returns Some(handle) if the worker is running and alive; otherwise None.
    ///
    /// Only a `Running` slot is inspected: a start in progress is left to
    /// finish, and `ensure_running` waits for it.
    pub async fn get_running(&self, access_key: &str, profile: &str) -> Option<Arc<WorkerHandle>> {
        let key = WorkerKey::new(access_key, profile);
        let h = self.slots.running(&key).await?;
        if h.is_alive().await {
            return Some(h);
        }

        // Worker confirmed dead — free the slot and kill any lingering descendants.
        if self.slots.stop_if(&key, &h, |_| true).await {
            h.terminate().await;
        }
        None
    }

    /// Ensure a worker exists for (user, profile). One caller starts it and
    /// concurrent callers wait (`WorkerSlots::ensure`); the start finishes even
    /// if this call is dropped.
    pub async fn ensure_running(
        self: &Arc<Self>,
        user: &UserDoc,
        buckets: &[BucketView],
        profile: &str,
    ) -> Result<Arc<WorkerHandle>> {
        let key = WorkerKey::new(user.access_key.as_str(), profile);
        let this = Arc::clone(self);
        let (user, buckets, profile) = (user.clone(), buckets.to_vec(), profile.to_string());
        let h = self
            .slots
            .ensure(
                &key,
                |_| true,
                move |dead| async move {
                    if let Some(dead) = dead {
                        // Its process exited: kill any lingering descendants and
                        // free its staged root and socket.
                        dead.terminate().await;
                    }
                    // The identity check comes first: a refusal must never reach
                    // `spawn_worker`, and it is surfaced through the same `Err`
                    // path so the slot is released.
                    this.check_identity(&user).await?;
                    this.spawn_worker(&user, &buckets, &profile, None).await
                },
            )
            .await?;
        h.touch();
        Ok(h)
    }

    /// Ensure the anonymous worker for one published bucket: keyed
    /// `public:<bucket_id>`, one per bucket, running as the owner, read-only
    /// (companion §17.5). `public` carries the worker's public name and the
    /// ceiling permit, both stored on the handle so the reconciler can
    /// re-resolve by name and the ceiling counts running workers.
    ///
    /// The bucket's `data_path` is checked against the public roots here as
    /// well as in the spawn filter: a refusal must answer the uniform 403 on
    /// the anonymous path, not spawn a worker that stages nothing.
    pub async fn ensure_public_running(
        self: &Arc<Self>,
        view: &PublicBucketView,
        profile: &str,
    ) -> Result<Arc<WorkerHandle>> {
        if !data_path_under_allowed_root(&view.data_path, &self.public_roots) {
            return Err(PublicRootRefused.into());
        }
        let access_key = public_worker_key(&view.bucket_id);
        let key = WorkerKey::new(&access_key, profile);
        if let Some(h) = self.get_running(&access_key, profile).await {
            h.touch();
            return Ok(h);
        }
        // The global ceiling, taken before the slot work: a refused spawn must
        // not occupy a slot. The permit lives on the handle, so it counts
        // running public workers, not spawns.
        let permit = self.public_slots.clone().try_acquire_owned().map_err(|_| {
            anyhow!(PublicCeilingReached { max_active: self.public_cfg.max_active })
        })?;
        // The owner's identity comes from passwd, not the directory: a gone or
        // deactivated owner means a dark bucket (§17.1), so a missing account
        // is the same refusal `check_identity` produces for a stale key.
        let owner_uid = view
            .owner_uid
            .ok_or_else(|| anyhow!("published bucket {} has no owner", view.bucket_id))?;
        let account = tokio::task::spawn_blocking(move || account_for_uid(owner_uid))
            .await
            .context("passwd lookup task failed")?
            .context("passwd lookup failed")?
            .ok_or_else(|| {
                anyhow!(IdentityRefused {
                    access_key: access_key.clone(),
                    username:   String::new(),
                    reason:     format!("owner uid {owner_uid} has no passwd entry"),
                })
            })?;
        let user = UserDoc {
            access_key:   access_key.clone(),
            // Never verified: anonymous requests carry no signature, and the
            // worker is told so via `X-S32P-Validated` instead.
            secret_key:   String::new(),
            username:     account.username,
            uid:          account.uid,
            gid:          account.gid,
            kind:         KeyKind::LongTerm,
            created_at:   None,
            rotated_at:   None,
            last_used_at: None,
            scope:        None,
            disabled_at:  None,
        };
        let buckets = vec![BucketView {
            bucket_id:       view.bucket_id.clone(),
            bucket_name:     view.public_name.clone(),
            data_path:       view.data_path.clone(),
            access:          AccessLevel::ReadOnly,
            owner_uid:       view.owner_uid,
            name_source:     NameSource::Public,
            public:          Some(view.public_name.clone()),
            public_listable: Some(view.listable),
            public_assigned: false,
        }];
        let public_name = view.public_name.clone();
        let this = Arc::clone(self);
        let h = self
            .slots
            .ensure(
                &key,
                |_| true,
                move |dead| {
                    let this = Arc::clone(&this);
                    let user = user.clone();
                    let buckets = buckets.clone();
                    let profile = profile.to_string();
                    let public_name = public_name.clone();
                    async move {
                        if let Some(dead) = dead {
                            dead.terminate().await;
                        }
                        this.check_identity(&user).await?;
                        this.spawn_worker(&user, &buckets, &profile, Some((public_name, permit)))
                            .await
                    }
                },
            )
            .await?;
        h.touch();
        Ok(h)
    }

    /// Retire the anonymous worker of one published bucket, on a publish,
    /// rotation, suffix change or unpublish told over the channel. Returns how
    /// many were retired.
    pub async fn retire_public_bucket(self: &Arc<Self>, bucket_id: &str) -> usize {
        let grace = self.cfg.lifecycle.reconcile_grace_secs;
        let wanted = public_worker_key(bucket_id);
        let mut retired = 0;
        for (key, handle) in self.slots.all_running().await {
            if key.access_key == wanted {
                self.retire_worker(&key, handle, grace).await;
                retired += 1;
            }
        }
        retired
    }

    async fn spawn_worker(
        &self,
        user: &UserDoc,
        buckets: &[BucketView],
        profile_name: &str,
        public: Option<(String, OwnedSemaphorePermit)>,
    ) -> Result<Arc<WorkerHandle>> {
        let profile = self
            .cfg
            .profiles
            .get(profile_name)
            .ok_or_else(|| anyhow!("unknown worker profile '{profile_name}'"))?;

        let euid_is_root = unsafe { libc::geteuid() == 0 };

        // Restrict bucket `data_path` to `workers.allowed_data_path_roots` —
        // or, for a published bucket's anonymous worker, to
        // `allowed_public_data_path_roots` (companion §17.5), which defaults to
        // the former. A bucket whose `data_path` is outside every configured
        // root is dropped from this worker's set entirely — no symlink, not in
        // the Landlock allow-list (`--ro`/`--rw` below), and not in
        // `S32P_BUCKET_ACL` — so a misconfigured or compromised directory
        // entry can never widen the worker's filesystem reach. The caller's
        // other buckets are unaffected. An empty roots list keeps every
        // bucket (no restriction).
        let roots: &[String] = if public_bucket_id_of(&user.access_key).is_some() {
            &self.public_roots
        } else {
            &self.cfg.allowed_data_path_roots
        };
        let filtered_buckets: Vec<BucketView> = buckets
            .iter()
            .filter(|b| {
                let allowed = data_path_under_allowed_root(&b.data_path, roots);
                if !allowed {
                    tracing::warn!(
                        access_key = %user.access_key,
                        bucket = %b.bucket_name,
                        data_path = %b.data_path,
                        "bucket data_path is outside workers.allowed_data_path_roots; \
                         dropping bucket from worker set"
                    );
                }
                allowed
            })
            .cloned()
            .collect();
        let buckets: &[BucketView] = &filtered_buckets;

        // Create fresh staged root with bucket links
        let (tempdir, staged_root) = create_staged_posix_root(
            &self.cfg.posix_root, // treating cfg.posix_root as "runtime_root" base
            user.uid,
            user.gid,
            &user.access_key,
            buckets,
        )?;
        let staged_root_str = staged_root
            .to_str()
            .ok_or_else(|| anyhow!("staged root is not valid UTF-8: {}", staged_root.display()))?;

        let mut cmd = Command::new(&self.cfg.launcher.path);

        if self.cfg.launcher.pass_user_flag_if_root && euid_is_root {
            tracing::debug!(
                uid = user.uid,
                username = user.username.as_str(),
                profile = profile_name,
                "running as root: passing --user to launcher"
            );
            cmd.arg("--user").arg(&user.username);
        } else {
            tracing::debug!(
                uid = user.uid,
                username = user.username.as_str(),
                profile = profile_name,
                "launching without --user (either not root or disabled in config)"
            );
        }

        let endpoint = match profile.upstream.kind {
            crate::config::UpstreamKind::Tcp => {
                let port = pick_free_port().context("failed to pick a free local port")?;
                let bind_addr = format!("127.0.0.1:{port}");
                let addr: SocketAddr =
                    bind_addr.parse().map_err(|e| anyhow!("bad bind addr '{bind_addr}': {e}"))?;

                WorkerEndpoint::Tcp(addr)
            }
            crate::config::UpstreamKind::Uds => {
                let base = profile.upstream.uds_run_dir.as_ref().ok_or_else(|| {
                    anyhow!("workers.upstream.uds_run_dir missing (required for uds)")
                })?;

                // Per-worker random suffix. Two access keys can map to the
                // same uid by design (workers are keyed by (access_key,
                // profile), not uid — see `WorkerKey`) — and a stale worker
                // for the same (uid, profile) might still be torn down — so
                // the socket path needs more than uid+profile to stay unique.
                let worker_id = gen_instance_id();
                let sock_path = uds_socket_path(base, user.uid, user.gid, &worker_id, profile_name)
                    .with_context(|| {
                        format!(
                            "failed to build uds socket path for uid={} profile={profile_name}",
                            user.uid
                        )
                    })?;

                // Per-worker dir is fresh, so there should be no prior socket;
                // the remove is belt-and-suspenders for the (very unlikely)
                // case of suffix collision after a crash that didn't clean up.
                let _ = std::fs::remove_file(&sock_path);

                WorkerEndpoint::Uds(sock_path)
            }
        };

        if self.cfg.launcher.landlock {
            cmd.arg("--rw").arg(&staged_root);
            // Per-bucket landlock: read_only buckets get `--ro` so the kernel
            // blocks writes even if a future bug let one slip past the
            // gateway's S3-XML check (see `handle()` in s32p-gateway/main.rs).
            // read_write buckets get `--rw` as before. This mirrors the
            // ACL snapshot the proxy already ships in `S32P_BUCKET_ACL`.
            let mut ro_count = 0usize;
            let mut rw_count = 0usize;
            let mut owned_count = 0usize;
            for b in buckets {
                let flag = match b.access {
                    AccessLevel::ReadOnly => {
                        ro_count += 1;
                        "--ro"
                    }
                    AccessLevel::ReadWrite => {
                        rw_count += 1;
                        "--rw"
                    }
                };
                cmd.arg(flag).arg(&b.data_path);
                // §7.3: the ownership a registration proved once, rechecked
                // here every time a worker starts — by the launcher, on the
                // descriptor it builds the rule from, and as the person, since
                // this proxy must not stat a user's paths (invariant 1). A
                // registered directory swapped for a link to somebody else's
                // then loses its rule instead of being re-exported to everyone
                // the bucket is shared with.
                //
                // Only a bucket that has an owner: `owner_uid: None` is
                // operator-created, and nothing about it was ever proved this
                // way (§7.3).
                if let Some(owner_uid) = b.owner_uid {
                    owned_count += 1;
                    cmd.arg("--owner").arg(format!("{owner_uid}:{}", b.data_path));
                }
            }
            // UDS workers need to bind(2) a new socket in the per-uid run dir.
            if let WorkerEndpoint::Uds(sock_path) = &endpoint {
                if let Some(parent) = sock_path.parent() {
                    cmd.arg("--rw").arg(parent);
                }
            }
            cmd.arg("--resolve-libs");
            // `--allow-nss` is intentionally NOT passed: the worker resolves
            // uid → username over the proxy's abstract nss socket (see
            // `nss_listener` and the gateway's `nss_client`) instead of
            // reading `/etc/passwd` itself. Removing the allow rule means a
            // tenant symlink `<bucket>/leak -> /etc/passwd` no longer
            // returns its content.
            if self.cfg.launcher.landlock_strict {
                cmd.arg("--landlock-strict");
            }
            tracing::debug!(
                buckets_ro = ro_count,
                buckets_rw = rw_count,
                buckets_owner_checked = owned_count,
                landlock_strict = self.cfg.launcher.landlock_strict,
                "landlock enabled: --rw staged_root + per-bucket --ro/--rw data_paths (+ --owner for                  an owned bucket, + uds parent), --resolve-libs"
            );
        }

        let virtual_hosted_suffixes_str = if self.server_cfg.virtual_hosted_suffixes.is_empty() {
            String::new()
        } else {
            self.server_cfg.virtual_hosted_suffixes.join(",")
        };

        // Fresh per-spawn secret. Auto-injected as `S32P_WORKER_TOKEN` env
        // below (not exposed as a template placeholder — the operator
        // shouldn't have to know about it). The proxy echoes it in the
        // `X-S32P-Validated` header when forwarding session-validated
        // requests; see `session.rs` and the gateway's `require_sigv4`
        // short-circuit. Generated from OsRng since this gates SigV4
        // short-circuit.
        let worker_token = gen_worker_token();

        let vars = TemplateVars {
            username:                &user.username,
            uid:                     user.uid,
            gid:                     user.gid,
            access_key:              &user.access_key,
            secret_key:              &user.secret_key,
            posix_root:              &staged_root_str,
            endpoint:                &endpoint,
            region:                  &self.server_cfg.region,
            virtual_hosted_suffixes: &virtual_hosted_suffixes_str,
            log_level:               &self.server_cfg.log_level.as_deref().unwrap_or("info"),
            log_format:              &self.server_cfg.log_format.as_deref().unwrap_or("text"),
        };

        let rendered_args = render_args(&profile.args, &vars)
            .with_context(|| format!("failed to render args for profile '{profile_name}'"))?;
        let rendered_env = render_env(&profile.env, &vars)
            .with_context(|| format!("failed to render env for profile '{profile_name}'"))?;

        // launcher -- <exec> <args...>
        cmd.arg("--")
            .arg(&profile.exec)
            .args(rendered_args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            // If the proxy ever drops the WorkerHandle without going through
            // terminate() (panic, shutdown, slot eviction race, ...), make
            // sure the OS process dies with it instead of being orphaned.
            .kill_on_drop(true);

        for (k, v) in rendered_env {
            cmd.env(k, v);
        }

        // The worker runs under landlock and can't read /etc/localtime, so
        // pass our local UTC offset (seconds east of UTC) explicitly. The
        // gateway uses it to format log timestamps in the same zone as the
        // proxy.
        cmd.env(
            "S32P_LOG_UTC_OFFSET_SECS",
            s32p_support::utils::local_utc_offset().whole_seconds().to_string(),
        );

        // Snapshot per-bucket access levels for ACL enforcement inside the
        // worker. The worker rejects writes against `read_only` buckets;
        // the staged posix_root already filters out buckets the caller has
        // no grant on, so this only needs to distinguish ro vs rw. Format
        // is `name:ro|rw` joined by `,` — S3 bucket names cannot contain
        // either separator (charset is `[a-z0-9.-]`), so no escaping is
        // needed. This is a snapshot at spawn; ACL changes apply only when
        // the worker is restarted (consistent with the staged-symlink set).
        cmd.env("S32P_BUCKET_ACL", format_bucket_acl(buckets));

        // Per-spawn token used by the session short-circuit. Auto-injected
        // (not a YAML placeholder) because (a) it has no operator-tunable
        // shape and (b) leaving it out of the YAML keeps the trust material
        // off operator-facing config files. `cmd.env` overrides any
        // earlier `S32P_WORKER_TOKEN` from the rendered_env loop, so an
        // operator's stray value (e.g. accidentally added) can't take
        // precedence over the proxy's generated one.
        cmd.env("S32P_WORKER_TOKEN", &worker_token);

        // Abstract NSS lookup socket (e.g. `@s32p-nss-12345`). The gateway's
        // `NssClient` connects here for uid → username resolution since the
        // worker has no `/etc/passwd` in its Landlock allow list.
        cmd.env("S32P_NSS_PROXY_SOCK", &self.nss_sock_env);

        // log command and env for debuuging
        tracing::debug!(command = ?cmd, "spawning worker");

        let child = cmd.spawn().context("failed to spawn launcher/worker")?;

        let (public_name, public_permit) = match public {
            Some((name, permit)) => (Some(name), Some(permit)),
            None => (None, None),
        };
        let handle = Arc::new(WorkerHandle {
            key: WorkerKey::new(user.access_key.as_str(), profile_name),
            username: user.username.clone(),
            uid: user.uid,
            endpoint: endpoint.clone(),
            posix_root: staged_root.clone(),
            worker_token,
            // `buckets` here is the post-policy-filter set actually baked into
            // the worker; the reconciler recomputes from the same filter so the
            // two fingerprints are comparable.
            spawn_fingerprint: directory_fingerprint(user, buckets),
            public_name,
            public_permit,
            tempdir: Mutex::new(Some(tempdir)),
            last_used_unix: AtomicU64::new(WorkerHandle::now_unix()),
            child: Mutex::new(child),
        });

        wait_until_ready(&endpoint, Duration::from_secs(20)).await?;
        Ok(handle)
    }

    async fn sweep_once(self: &Arc<Self>) {
        let now = WorkerHandle::now_unix();
        let idle_secs = self.cfg.lifecycle.idle_timeout_secs;
        let public_idle_secs = self.public_cfg.idle_timeout_secs;

        // Terminate retired workers whose drain window has elapsed.
        // They no longer receive new requests (their slot was flipped to
        // Stopped at retirement); this just reaps them after the grace period.
        {
            let mut retiring = self.retiring.lock().await;
            let mut still_draining = Vec::with_capacity(retiring.len());
            for r in retiring.drain(..) {
                if now >= r.terminate_after_unix || !r.handle.is_alive().await {
                    r.handle.terminate().await;
                } else {
                    still_draining.push(r);
                }
            }
            *retiring = still_draining;
        }

        for (key, h) in self.slots.all_running().await {
            // Remove dead workers
            if !h.is_alive().await {
                // Defensive terminate: kills any re-exec'd descendant the
                // wait(2) machinery may have lost track of. No-op if the
                // process is already gone.
                if self.slots.stop_if(&key, &h, |_| true).await {
                    h.terminate().await;
                }
                continue;
            }

            // Idle timeout, checked again under the slot's lock. A published
            // bucket's worker uses the public idle timeout (companion §17.5).
            let idle_secs = if public_bucket_id_of(&key.access_key).is_some() {
                public_idle_secs
            } else {
                idle_secs
            };
            let idle = |h: &WorkerHandle| now.saturating_sub(h.last_used_unix()) >= idle_secs;
            if idle(&h) && self.slots.stop_if(&key, &h, idle).await {
                tracing::info!(
                    access_key = h.key.access_key.as_str(),
                    profile = h.key.profile.as_str(),
                    "idle timeout reached; terminating worker"
                );
                h.terminate().await;
            }
        }
    }

    /// Terminate every running worker and remove all slots.
    ///
    /// Wired into Pingora's graceful-shutdown broadcast (SIGTERM/SIGQUIT) by
    /// `WorkerShutdownService` in `main.rs`. SIGINT (fast shutdown) skips the
    /// broadcast — that path relies on `kill_on_drop(true)` on the spawn
    /// `Command` to clean up during runtime teardown.
    pub async fn shutdown(self: &Arc<Self>) {
        // Reap any workers still draining on the retiring list.
        for r in self.retiring.lock().await.drain(..) {
            r.handle.terminate().await;
        }

        let mut uds_run_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

        for (_, h) in self.slots.stop_all().await {
            if let WorkerEndpoint::Uds(sock_path) = &h.endpoint {
                if let Some(parent) = sock_path.parent() {
                    uds_run_dirs.insert(parent.to_path_buf());
                }
            }
            h.terminate().await;
        }

        // After all workers are terminated and their socket files removed by
        // terminate(), try to rmdir each per-instance run dir. Best-effort:
        // ENOTEMPTY (someone else left a file in there) just leaves it alone.
        for dir in uds_run_dirs {
            if let Err(e) = std::fs::remove_dir(&dir) {
                tracing::debug!(
                    dir = %dir.display(),
                    error = %e,
                    "could not remove per-instance uds run dir (will be left in place)"
                );
            }
        }
    }
}

/* ---------------- templating ---------------- */

struct TemplateVars<'a> {
    username:                &'a str,
    uid:                     u32,
    gid:                     u32,
    access_key:              &'a str,
    secret_key:              &'a str,
    posix_root:              &'a str,
    endpoint:                &'a WorkerEndpoint,
    region:                  &'a str,
    virtual_hosted_suffixes: &'a str,
    log_level:               &'a str,
    log_format:              &'a str,
}

fn render_args(args: &[String], vars: &TemplateVars<'_>) -> Result<Vec<String>> {
    args.iter().map(|a| render_template(a, vars)).collect()
}

fn render_env(
    env: &std::collections::BTreeMap<String, String>,
    vars: &TemplateVars<'_>,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(env.len());
    for (k, v) in env {
        out.push((k.clone(), render_template(v, vars)?));
    }
    Ok(out)
}

/// Strict, safe placeholder replacement.
/// Supports tokens like: {{username}}, {{uid}}, {{gid}}, {{access_key}}, {{secret_key}},
/// {{posix_root}}, {{bind_addr}}, {{bind_uds}}, {{region}}, {{log_level}}, {{log_format}}.
/// Unknown tokens cause an error.
fn render_template(input: &str, vars: &TemplateVars<'_>) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while let Some(start) = input[i..].find("{{") {
        let start = i + start;
        out.push_str(&input[i..start]);

        let after = start + 2;
        let Some(end_rel) = input[after..].find("}}") else {
            return Err(anyhow!("unterminated template token in '{input}'"));
        };
        let end = after + end_rel;
        let name = input[after..end].trim();

        let value = match name {
            "username" => vars.username.to_string(),
            "uid" => vars.uid.to_string(),
            "gid" => vars.gid.to_string(),
            "access_key" => vars.access_key.to_string(),
            "secret_key" => vars.secret_key.to_string(),
            "posix_root" => vars.posix_root.to_string(),
            "bind_addr" => vars.endpoint.to_string(),
            "bind_uds" => vars.endpoint.to_string(),
            "region" => vars.region.to_string(),
            "virtual_hosted_suffixes" => vars.virtual_hosted_suffixes.to_string(),
            "log_level" => vars.log_level.to_string(),
            "log_format" => vars.log_format.to_string(),
            other => return Err(anyhow!("unknown template token '{{{{{other}}}}}' in '{input}'")),
        };

        out.push_str(&value);
        i = end + 2;
    }

    out.push_str(&input[i..]);
    Ok(out)
}

/* ---------------- utils ---------------- */

fn pick_free_port() -> Result<u16> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

/// Fresh per-spawn token (32 bytes → 43-char URL-safe base64 no-pad).
/// Used by the session short-circuit between proxy and worker.
pub(crate) fn gen_worker_token() -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub(crate) async fn wait_until_ready(endpoint: &WorkerEndpoint, timeout: Duration) -> Result<()> {
    let start = time::Instant::now();
    loop {
        let ok = match endpoint {
            WorkerEndpoint::Tcp(addr) => tokio::net::TcpStream::connect(addr).await.is_ok(),
            WorkerEndpoint::Uds(path) => tokio::net::UnixStream::connect(path).await.is_ok(),
        };

        if ok {
            return Ok(());
        }

        if start.elapsed() >= timeout {
            return Err(anyhow!("worker did not become ready within {timeout:?}"));
        }
        time::sleep(Duration::from_millis(50)).await;
    }
}

/// Render the bucket-ACL snapshot for a freshly-spawned worker.
///
/// Format: `name:rw|ro` joined by `,`. The empty string is returned when
/// the worker has no buckets — the gateway parses an empty value as "no
/// entries" and applies its default-rw rule (which, with no buckets to
/// see, also produces no enforcement).
///
/// S3 bucket names are restricted by spec to `[a-z0-9.-]` (3-63 chars),
/// so neither `,` nor `:` can collide with a name and no escaping is
/// needed. The gateway re-validates each name and drops anything that
/// doesn't match the S3 charset.
fn format_bucket_acl(buckets: &[BucketView]) -> String {
    buckets
        .iter()
        .map(|b| {
            let lvl = match b.access {
                AccessLevel::ReadOnly => "ro",
                AccessLevel::ReadWrite => "rw",
            };
            format!("{}:{lvl}", b.bucket_name)
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// SipHash fingerprint of everything baked into a worker at spawn: the user's
/// credential + identity, and the accessible bucket set (id, data_path, access
/// level). The reconciler recomputes this from the current directory and
/// recycles the worker on a mismatch. A 64-bit digest is ample for
/// change detection — a collision only delays a recycle to the next change, it
/// is not an authorization decision. Bucket order is normalized (sort by
/// bucket_id) so an unrelated reordering from the backend doesn't churn
/// workers.
fn directory_fingerprint(user: &UserDoc, buckets: &[BucketView]) -> u64 {
    let mut h = DefaultHasher::new();
    user.access_key.hash(&mut h);
    user.secret_key.hash(&mut h);
    user.uid.hash(&mut h);
    user.gid.hash(&mut h);
    user.username.hash(&mut h);

    let mut sorted: Vec<&BucketView> = buckets.iter().collect();
    sorted.sort_by(|a, b| a.bucket_id.cmp(&b.bucket_id));
    sorted.len().hash(&mut h);
    for b in sorted {
        b.bucket_id.hash(&mut h);
        // The name is the staging symlink; a rename, or a collision resolving
        // differently (resolve.rs), must recycle the worker too.
        b.bucket_name.hash(&mut h);
        b.data_path.hash(&mut h);
        (b.access as u8).hash(&mut h);
    }
    h.finish()
}

/// Path-safety backstop run when a bucket name is interpolated into the
/// worker's staging path (`<temp>/<bucket_name>` symlink). The S3-spec name
/// rule is enforced upstream at creation (`s32p_directory::validate_bucket_name`),
/// but the name's source — a hand-editable directory backend — is a separate
/// trust boundary, so this independent check guards the privileged symlink
/// step regardless. It is intentionally a focused "safe as a path component"
/// check, not a full S3 validator.
pub(crate) fn validate_bucket_link_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("bucket name must not be empty"));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(anyhow!("bucket name contains invalid characters: {name:?}"));
    }
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(anyhow!("bucket name contains control or whitespace characters: {name:?}"));
    }
    if name == "." || name == ".." {
        return Err(anyhow!("bucket name is not allowed: {name:?}"));
    }
    Ok(())
}

pub(crate) fn lchown_if_root(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let euid_is_root = unsafe { libc::geteuid() == 0 };
    if !euid_is_root {
        return Ok(());
    }
    use std::ffi::CString;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains NUL: {}", path.display()))?;
    let rc = unsafe { libc::lchown(c.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(anyhow!("lchown failed for {}: errno={}", path.display(), rc));
    }
    Ok(())
}

pub(crate) fn chown_if_root(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let euid_is_root = unsafe { libc::geteuid() == 0 };
    if !euid_is_root {
        return Ok(());
    }
    use std::ffi::CString;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains NUL: {}", path.display()))?;
    let rc = unsafe { libc::chown(c.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(anyhow!("chown failed for {}: errno={}", path.display(), rc));
    }
    Ok(())
}

/// Whether `data_path` is contained within one of `allowed_roots`.
/// Matching is component-boundary aware via `Path::starts_with`,
/// so `/srv/s3` admits `/srv/s3` and `/srv/s3/foo` but rejects `/srv/s3-evil`.
///
/// - An **empty** `allowed_roots` means "no restriction" → always `true`.
/// - A non-absolute `data_path`, or one containing a `..` component, is never
///   allowed: that closes the textual-prefix escape `/srv/s3/../../etc`, which
///   `starts_with` alone would accept.
/// - Roots that are themselves non-absolute or contain `..` are ignored
///   (config validation already rejects non-absolute roots at startup).
pub(crate) fn data_path_under_allowed_root(data_path: &str, allowed_roots: &[String]) -> bool {
    if allowed_roots.is_empty() {
        return true;
    }
    let p = Path::new(data_path);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    allowed_roots.iter().any(|root| {
        let r = Path::new(root);
        r.is_absolute()
            && !r.components().any(|c| matches!(c, Component::ParentDir))
            && p.starts_with(r)
    })
}

/// Create a fresh temp dir under cfg.posix_root (used as "runtime root"),
/// chown it to the target user if running as root, and add symlinks:
///   <temp>/<bucket_name> -> <bucket.data_path>
fn create_staged_posix_root(
    runtime_root: &str,
    user_uid: u32,
    user_gid: u32,
    access_key: &str,
    buckets: &[BucketView],
) -> Result<(TempDir, PathBuf)> {
    // Ensure base exists
    fs::create_dir_all(runtime_root)
        .with_context(|| format!("failed to create runtime_root {runtime_root}"))?;

    // Fresh temp dir
    let td = tempfile::Builder::new()
        .prefix(&format!("s32p-{}-", access_key))
        .tempdir_in(runtime_root)
        .with_context(|| format!("failed to create tempdir in {runtime_root}"))?;

    let root = td.path().to_path_buf();

    // IMPORTANT: tempfile creates 0700 owned by current user.
    // If proxy runs as root but worker runs as user, the worker won't be able to traverse unless we chown.
    chown_if_root(&root, user_uid, user_gid)?;

    // Create symlinks
    let mut seen = std::collections::HashSet::new();
    for b in buckets {
        validate_bucket_link_name(&b.bucket_name)?;

        if !seen.insert(&b.bucket_name) {
            return Err(anyhow!("duplicate bucket name in staging set: {}", b.bucket_name));
        }

        let target = Path::new(&b.data_path);
        if !target.is_absolute() {
            return Err(anyhow!(
                "bucket {} data_path must be absolute (got {})",
                b.bucket_name,
                b.data_path
            ));
        }

        let link_final = root.join(&b.bucket_name);
        let link_tmp = root.join(format!(".{}.tmp", b.bucket_name));

        // best effort cleanup if exists
        let _ = fs::remove_file(&link_tmp);
        let _ = fs::remove_file(&link_final);

        unix_fs::symlink(target, &link_tmp).with_context(|| {
            format!("failed to symlink {} -> {}", link_tmp.display(), target.display())
        })?;

        // If you care about link ownership (usually not required), lchown it when root.
        // Directory ownership is the important part.
        let _ = lchown_if_root(&link_tmp, user_uid, user_gid);

        fs::rename(&link_tmp, &link_final).with_context(|| {
            format!("failed to rename {} -> {}", link_tmp.display(), link_final.display())
        })?;
    }

    Ok((td, root))
}

fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    let perm = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perm)?;
    Ok(())
}

/// Create /run/s32p/<uid>-<worker_id>/ and return the socket path <profile>.sock.
/// The directory must be writable by the worker user because the worker creates/binds the socket file.
/// When the proxy is root, we chown the per-uid dir to (uid, gid) so the worker (which restricted-exec
/// switches into) can bind. When the proxy is not root, the dir is created as the proxy's own uid
/// (which is also the worker's uid in that mode), so chown is a no-op.
///
/// `<worker_id>` is a per-worker random string. It serves two purposes:
///   - Disambiguates concurrent proxy processes on the same host that share a worker uid.
///   - Disambiguates workers that share `(uid, profile)` within a single proxy — which
///     happens when two access keys map to the same uid (a documented design point).
pub(crate) fn uds_socket_path(
    base: &str,
    uid: u32,
    gid: u32,
    worker_id: &str,
    profile: &str,
) -> Result<PathBuf> {
    let dir = Path::new(base).join(format!("{uid}-{worker_id}"));
    ensure_dir(&dir, 0o700)?;
    chown_if_root(&dir, uid, gid)?;
    Ok(dir.join(format!("{profile}.sock")))
}

/// 8-char lowercase-hex random suffix from `getrandom(2)`, with a deterministic
/// fallback (PID XOR boot-time nanos) if the syscall is unavailable. Used as
/// the per-worker disambiguator in UDS socket paths — 32 bits is enough that
/// concurrently-spawned workers within one proxy collide with negligible
/// probability (~10⁻⁶ at 100 workers via birthday bound).
pub(crate) fn gen_instance_id() -> String {
    let mut buf = [0u8; 4];
    let rc = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if rc == buf.len() as isize {
        return hex_lower(&buf);
    }

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mixed = pid ^ nanos;
    hex_lower(&mixed.to_le_bytes())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bv(name: &str, access: AccessLevel) -> BucketView {
        BucketView {
            bucket_id: format!("bkt-{name}"),
            bucket_name: name.to_string(),
            data_path: format!("/srv/{name}"),
            access,
            // The staging path does not read either field; they exist for the
            // admin API, which is served from the same resolution (§6.2).
            owner_uid: None,
            name_source: s32p_directory::NameSource::Grant {
                principal: s32p_directory::Principal::Uid { uid: 1000 },
            },
            public: None,
            public_listable: None,
            public_assigned: false,
        }
    }

    #[test]
    fn a_public_worker_key_round_trips_and_can_never_be_a_real_access_key() {
        let key = public_worker_key("b-123");
        assert_eq!(key, "public:b-123");
        assert_eq!(public_bucket_id_of(&key), Some("b-123"));
        // `:` is outside the access-key charset, so no real credential can
        // collide with a public worker key — and the directory answers such a
        // key as unknown, which is what retires nothing by accident.
        assert!(s32p_directory::validate_access_key(&key).is_err());
        assert_eq!(public_bucket_id_of("AKIAIOSFODNN7EXAMPLE"), None);
        assert_eq!(public_bucket_id_of("public:"), Some(""));
    }

    #[test]
    fn a_public_buckets_fingerprint_covers_name_path_owner_and_access() {
        // The reconciler re-derives this from the public name; a rotation, a
        // suffix change, a re-point or an owner change must all change it.
        let user = UserDoc {
            access_key:   public_worker_key("b1"),
            secret_key:   String::new(),
            username:     "alice".into(),
            uid:          1000,
            gid:          1000,
            kind:         KeyKind::LongTerm,
            created_at:   None,
            rotated_at:   None,
            last_used_at: None,
            scope:        None,
            disabled_at:  None,
        };
        let view = |name: &str, path: &str, owner: Option<u32>, access: AccessLevel| BucketView {
            bucket_id: "b1".into(),
            bucket_name: name.into(),
            data_path: path.into(),
            access,
            owner_uid: owner,
            name_source: NameSource::Public,
            public: Some(name.to_string()),
            public_listable: Some(false),
            public_assigned: false,
        };
        let base = directory_fingerprint(
            &user,
            &[view("k3x9v2-data", "/srv/data", Some(1000), AccessLevel::ReadOnly)],
        );
        assert_eq!(
            base,
            directory_fingerprint(
                &user,
                &[view("k3x9v2-data", "/srv/data", Some(1000), AccessLevel::ReadOnly)]
            ),
            "deterministic"
        );
        assert_ne!(
            base,
            directory_fingerprint(
                &user,
                &[view("k3x9v2-data", "/srv/data", Some(1000), AccessLevel::ReadWrite)]
            ),
            "an access-level change recycles"
        );
        assert_ne!(
            base,
            directory_fingerprint(
                &user,
                &[view("zz9y8w-data", "/srv/data", Some(1000), AccessLevel::ReadOnly)]
            ),
            "a prefix rotation recycles"
        );
        assert_ne!(
            base,
            directory_fingerprint(
                &user,
                &[view("k3x9v2-data", "/srv/other", Some(1000), AccessLevel::ReadOnly)]
            ),
            "a re-pointed data_path recycles"
        );
        // An owner change recycles through the synthetic user's uid, which is
        // what `reconcile_public` re-derives from passwd (the view's owner_uid
        // is not hashed — the user's is).
        let other_owner = UserDoc { uid: 1001, gid: 1001, ..user.clone() };
        assert_ne!(
            base,
            directory_fingerprint(
                &other_owner,
                &[view("k3x9v2-data", "/srv/data", Some(1001), AccessLevel::ReadOnly)]
            ),
            "an owner change recycles"
        );
    }

    #[test]
    fn format_bucket_acl_empty_for_no_buckets() {
        assert_eq!(format_bucket_acl(&[]), "");
    }

    #[test]
    fn format_bucket_acl_renders_ro_and_rw() {
        let buckets = vec![
            bv("alpha", AccessLevel::ReadWrite),
            bv("bravo", AccessLevel::ReadOnly),
            bv("charlie", AccessLevel::ReadWrite),
        ];
        assert_eq!(format_bucket_acl(&buckets), "alpha:rw,bravo:ro,charlie:rw");
    }

    fn user(secret: &str) -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key:   "AKIATEST".to_string(),
            secret_key:   secret.to_string(),
            username:     "alice".to_string(),
            uid:          1000,
            gid:          1000,
            kind:         s32p_directory::KeyKind::LongTerm,
            created_at:   None,
            rotated_at:   None,
            scope:        None,
            disabled_at:  None,
        }
    }

    #[test]
    fn fingerprint_stable_and_order_independent() {
        let u = user("s3cret");
        let a = vec![bv("alpha", AccessLevel::ReadWrite), bv("bravo", AccessLevel::ReadOnly)];
        let b = vec![bv("bravo", AccessLevel::ReadOnly), bv("alpha", AccessLevel::ReadWrite)];
        // Same inputs → same fingerprint; bucket order must not matter.
        assert_eq!(directory_fingerprint(&u, &a), directory_fingerprint(&u, &a));
        assert_eq!(directory_fingerprint(&u, &a), directory_fingerprint(&u, &b));
    }

    #[test]
    fn fingerprint_changes_on_secret_rotation() {
        let buckets = vec![bv("alpha", AccessLevel::ReadWrite)];
        assert_ne!(
            directory_fingerprint(&user("old"), &buckets),
            directory_fingerprint(&user("new"), &buckets),
        );
    }

    #[test]
    fn fingerprint_changes_on_bucket_set_and_access_level() {
        let u = user("s3cret");
        let base = vec![bv("alpha", AccessLevel::ReadOnly)];
        let added = vec![bv("alpha", AccessLevel::ReadOnly), bv("bravo", AccessLevel::ReadOnly)];
        let promoted = vec![bv("alpha", AccessLevel::ReadWrite)];
        assert_ne!(directory_fingerprint(&u, &base), directory_fingerprint(&u, &added)); // grant added
        assert_ne!(directory_fingerprint(&u, &base), directory_fingerprint(&u, &promoted)); // ro→rw
    }

    #[test]
    fn empty_allowed_roots_means_no_restriction() {
        assert!(data_path_under_allowed_root("/etc", &[]));
        assert!(data_path_under_allowed_root("/anywhere/at/all", &[]));
    }

    #[test]
    fn allows_paths_under_a_root() {
        let roots = vec!["/srv/s3".to_string(), "/data/buckets".to_string()];
        assert!(data_path_under_allowed_root("/srv/s3", &roots)); // root itself
        assert!(data_path_under_allowed_root("/srv/s3/alice", &roots));
        assert!(data_path_under_allowed_root("/data/buckets/x/y", &roots));
    }

    #[test]
    fn rejects_paths_outside_roots() {
        let roots = vec!["/srv/s3".to_string()];
        assert!(!data_path_under_allowed_root("/etc", &roots));
        assert!(!data_path_under_allowed_root("/srv", &roots)); // parent of root
    }

    #[test]
    fn rejects_sibling_prefix_collision() {
        // Component-boundary match: "/srv/s3-evil" must not pass under "/srv/s3".
        let roots = vec!["/srv/s3".to_string()];
        assert!(!data_path_under_allowed_root("/srv/s3-evil", &roots));
        assert!(!data_path_under_allowed_root("/srv/s3evil/x", &roots));
    }

    #[test]
    fn rejects_parent_dir_traversal_and_relative() {
        let roots = vec!["/srv/s3".to_string()];
        // Textual prefix that escapes via `..` is rejected.
        assert!(!data_path_under_allowed_root("/srv/s3/../../etc", &roots));
        // Non-absolute is never allowed when a restriction is set.
        assert!(!data_path_under_allowed_root("srv/s3/x", &roots));
    }
}
