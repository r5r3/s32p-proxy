//! Browse workers: one per uid, a gateway in browse-only mode.
//!
//! The `admind` channel asks for a listing or a stat *as a uid*. This module
//! answers it: it reads the browse roots the uid holds a grant on, refuses a
//! root outside them or one whose grant is narrower than the call needs
//! ([`required_grant`]), and has that uid's worker do the reading, as the uid.
//!
//! `admind` checks the same grant first, from an uncached read. Both checks
//! stand: `admind` navigates, this side is the one that may act as the person
//! (companion §8.4), and a check on only one of them would be a decision no
//! process is left to enforce.
//!
//! A worker is staged from [`BrowseRootView`]s only: each root a link in its
//! staged directory and a `--list` Landlock rule, never `--ro` or `--rw`. It is
//! started with `S32P_BROWSE_ONLY=1` and an environment built from nothing, so
//! it serves no S3, holds no credential and cannot open a file for reading.
//!
//! It is given the proxy's NSS lookup socket, as a data worker is: with no
//! `/etc/passwd` or `/etc/group` of its own it could otherwise report a uid and
//! a gid but no name for either, and that is what a person browsing needs to
//! see. The socket is abstract, so no Landlock rule is involved.
//!
//! Every call reads the uid's roots (through the directory cache), and a worker
//! staged from a different set is replaced before it is asked anything. So a
//! withdrawn grant stops a listing at once, with no reconciler. At most
//! `max_active` workers run; one more is refused rather than made room for, and
//! a worker unused for `idle_timeout_secs` is stopped.

use std::{
    collections::{HashSet, hash_map::DefaultHasher},
    ffi::OsString,
    fs,
    hash::{Hash, Hasher},
    os::unix::fs::{self as unix_fs, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use s32p_directory::{BrowseGrant, BrowseRootDirectory, BrowseRootView, posix_users};
use s32p_support::{
    browse_ctl::{self, CtlError, ErrorCode, ListRequest, StatRequest},
    channel::{StatPurpose, UidStatResponse},
};
use serde::Serialize;
use tempfile::TempDir;
use tokio::{
    net::UnixStream,
    process::{Child, Command},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time,
};

use crate::{
    config::{LauncherConfig, ServerConfig, WorkersConfig},
    worker_manager::{
        WorkerEndpoint, data_path_under_allowed_root, gen_instance_id, gen_worker_token,
        uds_socket_path, validate_bucket_link_name, wait_until_ready,
    },
    worker_slots::{SlotWorker, StartPanicked, WorkerSlots},
};

/// A worker's answer holds at most `MAX_PAGE` entries, far below this.
const ANSWER_MAX_BYTES: usize = 16 * 1024 * 1024;

/// One call to a worker, a large directory on a slow filesystem included, and
/// the time a worker may take to start before it is asked anything.
///
/// Both live in [`s32p_support::channel`] because `admind` waits on their sum:
/// raising either of them here without raising `proxy_channel::BROWSE_TIMEOUT`
/// there would make `admind` give up on calls this proxy still answers.
const CALL_TIMEOUT: Duration = s32p_support::channel::BROWSE_WORKER_CALL;
const START_TIMEOUT: Duration = s32p_support::channel::BROWSE_WORKER_START;

/// A call's outcome: the worker's status and JSON body, passed on as they are,
/// or the proxy's refusal.
pub type Answer = std::result::Result<(StatusCode, Bytes), CtlError>;

pub struct BrowseWorkers {
    exec:                String,
    uds_run_dir:         String,
    idle_timeout_secs:   u64,
    sweep_interval_secs: u64,
    max_entries:         usize,
    launcher:            LauncherConfig,
    posix_root:          String,
    allowed_roots:       Vec<String>,
    log_level:           String,
    log_format:          String,
    /// `S32P_NSS_PROXY_SOCK`: the proxy's abstract NSS lookup socket, which
    /// turns the uids and gids of a listing into names.
    nss_sock_env:        String,
    directory:           Arc<dyn BrowseRootDirectory>,
    /// At most one worker per uid.
    slots:               WorkerSlots<u32, BrowseWorker>,
    /// `max_active` permits, one held by each worker for its life.
    permits:             Arc<Semaphore>,
    sweeper_started:     AtomicBool,
}

struct BrowseWorker {
    uid:            u32,
    socket:         PathBuf,
    token:          String,
    /// Of the roots it was staged from: [`roots_fingerprint`].
    fingerprint:    u64,
    last_used_unix: AtomicU64,
    child:          Mutex<Child>,
    tempdir:        Mutex<Option<TempDir>>,
    _permit:        OwnedSemaphorePermit,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl BrowseWorker {
    fn touch(&self) {
        self.last_used_unix.store(now_unix(), Ordering::Relaxed);
    }

    async fn is_alive(&self) -> bool {
        matches!(self.child.lock().await.try_wait(), Ok(None))
    }

    async fn terminate(&self) {
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        drop(child);
        if let Some(dir) = self.tempdir.lock().await.take() {
            let _ = dir.close();
        }
        let _ = fs::remove_file(&self.socket);
        // The socket's directory is this worker's alone (`uds_socket_path`).
        if let Some(parent) = self.socket.parent() {
            let _ = fs::remove_dir(parent);
        }
        tracing::info!(uid = self.uid, "browse worker stopped");
    }
}

impl SlotWorker for BrowseWorker {
    fn is_alive(&self) -> impl Future<Output = bool> + Send {
        BrowseWorker::is_alive(self)
    }
}

impl From<StartPanicked> for CtlError {
    fn from(_: StartPanicked) -> Self {
        CtlError::new(ErrorCode::Unavailable, "the browse worker could not be started")
    }
}

impl BrowseWorkers {
    /// `None` when `workers.browse` is not configured.
    pub fn new(
        workers: &WorkersConfig,
        server: &ServerConfig,
        nss_sock_env: String,
        directory: Arc<dyn BrowseRootDirectory>,
    ) -> Option<Arc<Self>> {
        let browse = workers.browse.as_ref()?;
        Some(Arc::new(Self {
            exec: browse.exec.clone(),
            uds_run_dir: browse.uds_run_dir.clone().unwrap_or_default(),
            idle_timeout_secs: browse.idle_timeout_secs,
            sweep_interval_secs: workers.lifecycle.sweep_interval_secs.max(1),
            max_entries: browse.max_entries,
            launcher: workers.launcher.clone(),
            posix_root: workers.posix_root.clone(),
            allowed_roots: workers.allowed_data_path_roots.clone(),
            log_level: server.log_level.clone().unwrap_or_else(|| "info".to_string()),
            log_format: server.log_format.clone().unwrap_or_else(|| "text".to_string()),
            nss_sock_env,
            directory,
            slots: WorkerSlots::new(),
            permits: Arc::new(Semaphore::new(browse.max_active)),
            sweeper_started: AtomicBool::new(false),
        }))
    }

    /// `/_ctl/list` as `uid`. Any grant on the root allows it: both kinds
    /// include browsing.
    pub async fn list(self: &Arc<Self>, uid: u32, req: ListRequest) -> Answer {
        let (roots, _) = self.roots_for(uid, &req.root, BrowseGrant::Browse).await?;
        self.ask(uid, &roots, browse_ctl::LIST_PATH, &req).await
    }

    /// `/_ctl/stat` as `uid`, for the reason `purpose` gives — which decides the
    /// grant the root must carry ([`required_grant`]).
    ///
    /// The answer is the worker's, plus the absolute path it was taken on
    /// ([`UidStatResponse`]). Only this side can name that path: the worker is
    /// staged with a link per root and sees the root by its name, and the
    /// person's own process must not be the one that says where a registration
    /// points.
    pub async fn stat(
        self: &Arc<Self>,
        uid: u32,
        purpose: StatPurpose,
        req: StatRequest,
    ) -> Answer {
        let (roots, held) = self.roots_for(uid, &req.root, required_grant(purpose)).await?;
        let (status, body) = self.ask(uid, &roots, browse_ctl::STAT_PATH, &req).await?;
        if !status.is_success() {
            return Ok((status, body));
        }
        named(&held, &req.path, &body).map(|body| (status, body))
    }

    /// The uid's usable roots and the one `root` names, with its grant checked
    /// against what the call needs. Everything a call refuses before a worker
    /// is involved at all.
    async fn roots_for(
        self: &Arc<Self>,
        uid: u32,
        root: &str,
        required: BrowseGrant,
    ) -> std::result::Result<(Vec<BrowseRootView>, BrowseRootView), CtlError> {
        if uid == 0 {
            return Err(CtlError::new(ErrorCode::Forbidden, "browsing as uid 0 is refused"));
        }
        let roots = match self.directory.browse_roots_for_uid(uid).await {
            Ok(Some(roots)) => usable_roots(uid, roots, &self.allowed_roots),
            Ok(None) => {
                return Err(CtlError::new(
                    ErrorCode::UnknownUser,
                    format!("uid {uid} has no passwd entry"),
                ));
            }
            Err(e) => {
                tracing::warn!(uid, error = %format!("{e:#}"), "browse: directory lookup failed");
                return Err(CtlError::new(
                    ErrorCode::Unavailable,
                    "the directory could not be read",
                ));
            }
        };
        match roots.iter().find(|r| r.name == root) {
            None => {
                return Err(CtlError::new(
                    ErrorCode::NoSuchRoot,
                    format!("no browse root {root:?}"),
                ));
            }
            // The grant is checked here as well as in `admind`, on this proxy's
            // own read of the directory (companion §8.4): `admind` navigates,
            // and this is the side that may act as the person. A narrower grant
            // here than there means this proxy's cached roots are behind — up to
            // the cache's TTL for a *widened* grant, since nothing pushes a
            // grant change the way a credential change is pushed.
            Some(held) if held.grant < required => {
                tracing::info!(
                    uid,
                    root,
                    held = held.grant.as_str(),
                    required = required.as_str(),
                    "browse: the root's grant is narrower than the call needs"
                );
                return Err(CtlError::new(
                    ErrorCode::NoRegisterGrant,
                    format!(
                        "browse root {root:?} is granted {} to uid {uid}, not {}",
                        held.grant.as_str(),
                        required.as_str()
                    ),
                ));
            }
            Some(_) => {}
        }
        // Cloned rather than borrowed: `roots` is moved into the staging of a
        // worker below, and the caller needs the root it named afterwards.
        let held = roots.iter().find(|r| r.name == root).expect("just matched").clone();
        Ok((roots, held))
    }

    /// Have the uid's worker answer one call, starting or replacing it first.
    async fn ask<T: Serialize>(
        self: &Arc<Self>,
        uid: u32,
        roots: &[BrowseRootView],
        path: &str,
        body: &T,
    ) -> Answer {
        let worker = self.ensure_running(uid, roots).await?;
        worker.touch();
        let answer = call_worker(&worker, path, body).await;
        worker.touch();
        answer
    }

    /// The uid's worker, staged from `roots`: the running one, or a new one
    /// when none runs, it exited, or it was staged from other roots.
    async fn ensure_running(
        self: &Arc<Self>,
        uid: u32,
        roots: &[BrowseRootView],
    ) -> std::result::Result<Arc<BrowseWorker>, CtlError> {
        let fingerprint = roots_fingerprint(roots);
        let (this, roots) = (Arc::clone(self), roots.to_vec());
        self.slots
            .ensure(
                &uid,
                |w| w.fingerprint == fingerprint,
                move |replaced| async move {
                    if let Some(old) = replaced {
                        tracing::info!(
                            uid,
                            "browse worker exited or its roots changed; replacing it"
                        );
                        old.terminate().await;
                    }
                    this.start(uid, &roots, fingerprint).await
                },
            )
            .await
    }

    async fn start(
        &self,
        uid: u32,
        roots: &[BrowseRootView],
        fingerprint: u64,
    ) -> std::result::Result<Arc<BrowseWorker>, CtlError> {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            tracing::warn!(uid, "every browse worker is in use; refusing another");
            return Err(CtlError::new(
                ErrorCode::Busy,
                "every browse worker is in use; try again shortly",
            ));
        };
        self.spawn(uid, roots, fingerprint, permit).await.map_err(|e| {
            tracing::error!(uid, error = %format!("{e:#}"), "failed to start a browse worker");
            CtlError::new(ErrorCode::Unavailable, "the browse worker could not be started")
        })
    }

    async fn spawn(
        &self,
        uid: u32,
        roots: &[BrowseRootView],
        fingerprint: u64,
        permit: OwnedSemaphorePermit,
    ) -> Result<Arc<BrowseWorker>> {
        let account = tokio::task::spawn_blocking(move || posix_users::account_for_uid(uid))
            .await
            .context("passwd lookup task failed")??
            .ok_or_else(|| anyhow!("uid {uid} has no passwd entry"))?;
        let (tempdir, staged) = stage(&self.posix_root, uid, roots)?;
        let socket =
            uds_socket_path(&self.uds_run_dir, uid, account.gid, &gen_instance_id(), "browse")?;
        let token = gen_worker_token();
        let switch_user = self.launcher.pass_user_flag_if_root && unsafe { libc::geteuid() == 0 };

        let mut cmd = Command::new(&self.launcher.path);
        cmd.args(launcher_args(&self.launcher, switch_user.then_some(uid), roots, &socket))
            .arg("--")
            .arg(&self.exec)
            .env_clear()
            .envs(self.worker_env(&staged, &socket, &token))
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let child = cmd.spawn().context("failed to spawn the launcher")?;

        let worker = Arc::new(BrowseWorker {
            uid,
            socket: socket.clone(),
            token,
            fingerprint,
            last_used_unix: AtomicU64::new(now_unix()),
            child: Mutex::new(child),
            tempdir: Mutex::new(Some(tempdir)),
            _permit: permit,
        });
        if let Err(e) = wait_until_ready(&WorkerEndpoint::Uds(socket.clone()), START_TIMEOUT).await
        {
            worker.terminate().await;
            return Err(e);
        }
        tracing::info!(uid, roots = roots.len(), socket = %socket.display(), "browse worker started");
        Ok(worker)
    }

    /// A worker's whole environment. Built from nothing, so no credential of the
    /// proxy's reaches it.
    fn worker_env(&self, staged: &Path, socket: &Path, token: &str) -> Vec<(&'static str, String)> {
        vec![
            ("S32P_BROWSE_ONLY", "1".to_string()),
            ("S32P_BIND_UDS", socket.display().to_string()),
            ("S32P_POSIX_ROOT", staged.display().to_string()),
            ("S32P_WORKER_TOKEN", token.to_string()),
            // The worker takes control calls from this uid alone.
            ("S32P_CONTROL_PEER_UID", unsafe { libc::geteuid() }.to_string()),
            ("S32P_BROWSE_MAX_ENTRIES", self.max_entries.to_string()),
            // Names for the uids and gids a listing reports; the proxy answers
            // and caches them for every worker.
            ("S32P_NSS_PROXY_SOCK", self.nss_sock_env.clone()),
            ("S32P_LOG_LEVEL", self.log_level.clone()),
            ("S32P_LOG_FORMAT", self.log_format.clone()),
            // No /etc/localtime under Landlock.
            (
                "S32P_LOG_UTC_OFFSET_SECS",
                s32p_support::utils::local_utc_offset().whole_seconds().to_string(),
            ),
        ]
    }

    /// Start the idle sweeper, once. Must be called inside the tokio runtime.
    pub fn start_sweeper(self: &Arc<Self>) {
        if self.sweeper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = time::interval(Duration::from_secs(this.sweep_interval_secs));
            tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                this.sweep_once().await;
            }
        });
    }

    async fn sweep_once(&self) {
        let now = now_unix();
        let idle = |w: &BrowseWorker| {
            now.saturating_sub(w.last_used_unix.load(Ordering::Relaxed)) >= self.idle_timeout_secs
        };
        for (uid, w) in self.slots.all_running().await {
            let dead = !w.is_alive().await;
            if (dead || idle(&w)) && self.slots.stop_if(&uid, &w, |w| dead || idle(w)).await {
                if !dead {
                    tracing::info!(uid, "browse worker idle; stopping it");
                }
                w.terminate().await;
            }
        }
    }

    /// Stop every worker.
    pub async fn shutdown(&self) {
        for (_, w) in self.slots.stop_all().await {
            w.terminate().await;
        }
    }
}

/// The roots a worker may be staged with. Each must name a link safely, be a
/// directory, which a `--list` rule needs, and lie under
/// `allowed_data_path_roots` both as written and once its links are resolved,
/// since Landlock applies the rule where the path leads. The resolved path is
/// kept. Others are logged and left out.
fn usable_roots(uid: u32, roots: Vec<BrowseRootView>, allowed: &[String]) -> Vec<BrowseRootView> {
    let mut usable = Vec::with_capacity(roots.len());
    for mut root in roots {
        let refused = if validate_bucket_link_name(&root.name).is_err() {
            Some("its name cannot name a link")
        } else if !data_path_under_allowed_root(&root.path, allowed) {
            Some("it is outside workers.allowed_data_path_roots")
        } else {
            match fs::canonicalize(&root.path) {
                Err(_) => Some("its path does not exist"),
                Ok(real) if !real.is_dir() => Some("its path is not a directory"),
                Ok(real) => match real.to_str() {
                    Some(real) if data_path_under_allowed_root(real, allowed) => {
                        root.path = real.to_string();
                        None
                    }
                    Some(_) => Some("its path leads outside workers.allowed_data_path_roots"),
                    None => Some("its resolved path is not UTF-8"),
                },
            }
        };
        match refused {
            None => usable.push(root),
            Some(why) => tracing::warn!(
                uid,
                root = %root.name,
                path = %root.path,
                why,
                "browse root left out of the worker"
            ),
        }
    }
    usable
}

/// The worker's stat answer, with the absolute path it was taken on.
///
/// Parsing and re-emitting it is the one place the proxy is not a pass-through
/// for a browse call. It buys the property `data_path` documents: the path a
/// registration stores is composed here, from the root's resolved path and a
/// relative path the worker has just resolved without following a link.
fn named(root: &BrowseRootView, rel: &str, body: &Bytes) -> std::result::Result<Bytes, CtlError> {
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(root = %root.name, rel, error = %e, "browse: {what}");
        CtlError::new(ErrorCode::Internal, "the browse worker's stat answer could not be passed on")
    };
    let stat: browse_ctl::StatResponse = serde_json::from_slice(body)
        .map_err(|e| unreadable("a stat answer could not be read", &e))?;
    let Some(data_path) = data_path(&root.path, rel) else {
        // The worker refuses `.` and `..` itself, so this is unreachable. If it
        // ever is reached, a path this proxy cannot name is not one a
        // registration may be given.
        tracing::warn!(root = %root.name, rel, "browse: a stat'ed path this proxy will not name");
        return Err(CtlError::new(ErrorCode::Internal, "the path could not be named"));
    };
    serde_json::to_vec(&UidStatResponse { data_path, stat })
        .map(Bytes::from)
        .map_err(|e| unreadable("a stat answer could not be written", &e))
}

/// `rel` beneath `root_path`, absolute — or `None` when `rel` holds a component
/// this proxy will not put in a path it hands out.
fn data_path(root_path: &str, rel: &str) -> Option<String> {
    let mut out = root_path.trim_end_matches('/').to_string();
    for part in rel.split('/') {
        match part {
            "" => continue,
            "." | ".." => return None,
            name => {
                out.push('/');
                out.push_str(name);
            }
        }
    }
    Some(out)
}

/// The grant a stat's purpose requires on the root.
///
/// A plain stat needs nothing a listing does not: `/_ctl/list` already reports
/// `uid`, `gid` and `mode` for every entry it returns. A registration stat is
/// the ownership proof §7.2 accepts, and registering is the separate right of
/// §9.3 — so it needs the root to carry `browse_register`.
fn required_grant(purpose: StatPurpose) -> BrowseGrant {
    match purpose {
        StatPurpose::Show => BrowseGrant::Browse,
        StatPurpose::Register => BrowseGrant::BrowseRegister,
    }
}

/// What a worker was staged from: each root's id, name and resolved path, in
/// any order. The grant does not change what is staged.
fn roots_fingerprint(roots: &[BrowseRootView]) -> u64 {
    let mut staged: Vec<(&str, &str, &str)> = roots
        .iter()
        .map(|r| (r.root_id.as_str(), r.name.as_str(), r.path.as_str()))
        .collect();
    staged.sort_unstable();
    let mut h = DefaultHasher::new();
    staged.hash(&mut h);
    h.finish()
}

/// The launcher's arguments before `--`. With Landlock each root gets a `--list`
/// rule, never `--ro` or `--rw`, and only the socket's directory is writable.
fn launcher_args(
    launcher: &LauncherConfig,
    switch_to: Option<u32>,
    roots: &[BrowseRootView],
    socket: &Path,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    if let Some(uid) = switch_to {
        args.extend(["--user".into(), uid.to_string().into()]);
    }
    if launcher.landlock {
        for root in roots {
            args.extend(["--list".into(), OsString::from(&root.path)]);
        }
        if let Some(dir) = socket.parent() {
            args.extend(["--rw".into(), dir.as_os_str().to_owned()]);
        }
        args.push("--resolve-libs".into());
        if launcher.landlock_strict {
            args.push("--landlock-strict".into());
        }
    }
    args
}

/// A fresh directory under `posix_root` holding one link per root:
/// `<name> -> <path>`.
///
/// It stays the proxy's, mode `0711`: the worker only passes through it and
/// follows a link by name, and the uid must not be able to point a link
/// elsewhere, since the worker resolves the link on every call.
fn stage(posix_root: &str, uid: u32, roots: &[BrowseRootView]) -> Result<(TempDir, PathBuf)> {
    fs::create_dir_all(posix_root).with_context(|| format!("failed to create {posix_root}"))?;
    let dir = tempfile::Builder::new()
        .prefix(&format!("s32p-browse-{uid}-"))
        .tempdir_in(posix_root)
        .with_context(|| format!("failed to create a staging directory in {posix_root}"))?;
    let staged = dir.path().to_path_buf();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o711))
        .with_context(|| format!("failed to set the mode of {}", staged.display()))?;

    let mut names = HashSet::new();
    for root in roots {
        validate_bucket_link_name(&root.name)?;
        if !names.insert(root.name.as_str()) {
            return Err(anyhow!("two browse roots named {:?}", root.name));
        }
        let link = staged.join(&root.name);
        unix_fs::symlink(&root.path, &link)
            .with_context(|| format!("failed to link {} -> {}", link.display(), root.path))?;
    }
    Ok((dir, staged))
}

/// One control call over the worker's socket, with its token.
async fn call_worker<T: Serialize>(worker: &BrowseWorker, path: &str, body: &T) -> Answer {
    let body = serde_json::to_vec(body).map_err(|e| {
        CtlError::new(ErrorCode::Internal, format!("request not serializable: {e}"))
    })?;
    let exchange = async {
        let stream = UnixStream::connect(&worker.socket).await.context("connecting")?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .context("handshake")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::post(path)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-s32p-validated", worker.token.as_str())
            .body(Full::new(Bytes::from(body)))
            .context("building the request")?;
        let resp = sender.send_request(req).await.context("sending the request")?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), ANSWER_MAX_BYTES)
            .collect()
            .await
            .map_err(|e| anyhow!("reading the answer: {e}"))?
            .to_bytes();
        anyhow::Ok((status, body))
    };
    let failed = |why: String| {
        tracing::warn!(uid = worker.uid, path, why, "browse worker call failed");
        CtlError::new(ErrorCode::Unavailable, "the browse worker did not answer")
    };
    match time::timeout(CALL_TIMEOUT, exchange).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(e)) => Err(failed(format!("{e:#}"))),
        Err(_) => Err(failed(format!("no answer within {CALL_TIMEOUT:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use s32p_directory::BrowseGrant;

    use super::*;

    fn root(name: &str, path: &str) -> BrowseRootView {
        BrowseRootView {
            root_id: format!("root-{name}"),
            name:    name.to_string(),
            path:    path.to_string(),
            grant:   BrowseGrant::Browse,
            via:     vec![s32p_directory::Principal::Uid { uid: 1000 }],
        }
    }

    fn launcher(landlock: bool) -> LauncherConfig {
        LauncherConfig {
            path: "/usr/bin/restricted-exec".to_string(),
            pass_user_flag_if_root: true,
            landlock,
            landlock_strict: true,
        }
    }

    fn strings(args: &[OsString]) -> Vec<&str> {
        args.iter().map(|a| a.to_str().unwrap()).collect()
    }

    /// A temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("s32p-browse-workers-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(fs::canonicalize(dir).unwrap())
        }

        fn path(&self, rel: &str) -> String {
            self.0.join(rel).to_str().unwrap().to_string()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_root_gets_a_list_rule_and_only_the_socket_directory_is_writable() {
        let roots = [root("home", "/srv/home"), root("proj", "/srv/proj")];
        let socket = Path::new("/run/s32p/1000-abcd/browse.sock");

        let args = launcher_args(&launcher(true), Some(1000), &roots, socket);
        assert_eq!(
            strings(&args),
            [
                "--user",
                "1000",
                "--list",
                "/srv/home",
                "--list",
                "/srv/proj",
                "--rw",
                "/run/s32p/1000-abcd",
                "--resolve-libs",
                "--landlock-strict",
            ]
        );
        assert!(!strings(&args).contains(&"--ro"));

        let args = launcher_args(&launcher(false), None, &roots, socket);
        assert!(args.is_empty(), "{args:?}");
    }

    #[test]
    fn only_resolved_directories_under_the_allowed_roots_are_staged() {
        let s = Scratch::new("usable");
        fs::create_dir_all(s.0.join("allowed/home")).unwrap();
        fs::create_dir_all(s.0.join("elsewhere")).unwrap();
        fs::write(s.0.join("allowed/file"), "").unwrap();
        unix_fs::symlink(s.0.join("elsewhere"), s.0.join("allowed/escape")).unwrap();
        unix_fs::symlink(s.0.join("allowed/home"), s.0.join("allowed/alias")).unwrap();
        let allowed = [s.path("allowed")];

        let kept = usable_roots(
            1000,
            vec![
                root("home", &s.path("allowed/home")),
                root("alias", &s.path("allowed/alias")),
                root("file", &s.path("allowed/file")),
                root("missing", &s.path("allowed/missing")),
                root("escape", &s.path("allowed/escape")),
                root("outside", &s.path("elsewhere")),
                root("a/b", &s.path("allowed/home")),
            ],
            &allowed,
        );
        let kept: Vec<(&str, &str)> =
            kept.iter().map(|r| (r.name.as_str(), r.path.as_str())).collect();
        let home = s.path("allowed/home");
        assert_eq!(kept, [("home", home.as_str()), ("alias", home.as_str())]);
    }

    #[test]
    fn the_fingerprint_ignores_order_and_the_grant_but_not_a_path_or_a_name() {
        let a = root("home", "/srv/home");
        let b = root("proj", "/srv/proj");
        let fp = roots_fingerprint(&[a.clone(), b.clone()]);
        assert_eq!(fp, roots_fingerprint(&[b.clone(), a.clone()]));
        assert_eq!(
            fp,
            roots_fingerprint(&[
                BrowseRootView { grant: BrowseGrant::BrowseRegister, ..a.clone() },
                b.clone(),
            ])
        );
        assert_ne!(fp, roots_fingerprint(&[root("home", "/srv/other"), b.clone()]));
        assert_ne!(fp, roots_fingerprint(&[root("house", "/srv/home"), b]));
        assert_ne!(fp, roots_fingerprint(&[a]));
    }

    #[test]
    fn a_staged_directory_links_each_root_by_name_and_stays_the_proxys() {
        use std::os::unix::fs::MetadataExt;

        let s = Scratch::new("stage");
        fs::create_dir_all(s.0.join("home")).unwrap();
        let (dir, staged) =
            stage(&s.path("posix"), 1000, &[root("home", &s.path("home"))]).unwrap();
        assert_eq!(fs::read_link(staged.join("home")).unwrap(), s.0.join("home"));
        let (meta, link) =
            (fs::metadata(&staged).unwrap(), fs::symlink_metadata(staged.join("home")).unwrap());
        assert_eq!(meta.mode() & 0o7777, 0o711);
        let euid = unsafe { libc::geteuid() };
        assert_eq!((meta.uid(), link.uid()), (euid, euid));
        assert!(
            stage(
                &s.path("posix"),
                1000,
                &[root("home", &s.path("home")), root("home", &s.path("home"))]
            )
            .is_err()
        );
        drop(dir);
        assert!(!staged.exists());
    }

    struct Roots(HashMap<u32, Option<Vec<BrowseRootView>>>);

    #[async_trait::async_trait]
    impl BrowseRootDirectory for Roots {
        async fn browse_roots_for_uid(&self, uid: u32) -> Result<Option<Vec<BrowseRootView>>> {
            Ok(self.0.get(&uid).cloned().unwrap_or(None))
        }
    }

    fn workers(roots: Roots, max_active: usize) -> Arc<BrowseWorkers> {
        let workers: WorkersConfig = serde_yaml::from_str(&format!(
            r#"
posix_root: /tmp/s32p-browse-workers-unused
launcher:
  path: /nonexistent/restricted-exec
  pass_user_flag_if_root: false
lifecycle:
  idle_timeout_secs: 600
  sweep_interval_secs: 10
profiles: {{}}
browse:
  exec: /nonexistent/s32p-gateway
  uds_run_dir: /tmp/s32p-browse-workers-unused
  max_active: {max_active}
"#
        ))
        .unwrap();
        let server: ServerConfig = serde_yaml::from_str(
            "listen: 127.0.0.1:9000\npublic_scheme: http\nregion: us-east-1\n",
        )
        .unwrap();
        BrowseWorkers::new(&workers, &server, "@s32p-nss-test".to_string(), Arc::new(roots))
            .unwrap()
    }

    fn code(answer: Answer) -> ErrorCode {
        answer.unwrap_err().code
    }

    /// The same root, granted wider.
    fn registerable(root: BrowseRootView) -> BrowseRootView {
        BrowseRootView { grant: BrowseGrant::BrowseRegister, ..root }
    }

    #[tokio::test]
    async fn uid_0_an_unknown_uid_and_an_ungranted_root_are_refused_before_any_worker() {
        let s = Scratch::new("refusals");
        let roots =
            Roots(HashMap::from([(1000, Some(vec![root("home", &s.path(""))])), (2000, None)]));
        let w = workers(roots, 10);
        let list = |root: &str| ListRequest {
            root:  root.to_string(),
            path:  String::new(),
            after: None,
            limit: None,
        };

        assert_eq!(code(w.list(0, list("home")).await), ErrorCode::Forbidden);
        assert_eq!(code(w.list(2000, list("home")).await), ErrorCode::UnknownUser);
        assert_eq!(code(w.list(1000, list("proj")).await), ErrorCode::NoSuchRoot);
        let stat = StatRequest { root: "proj".to_string(), path: String::new() };
        assert_eq!(code(w.stat(1000, StatPurpose::Show, stat).await), ErrorCode::NoSuchRoot);
        assert!(w.slots.is_empty(), "no worker was asked for");
    }

    #[tokio::test]
    async fn a_registration_stat_needs_the_register_grant_and_a_listing_does_not() {
        let s = Scratch::new("grants");
        let w = workers(
            Roots(HashMap::from([(
                1000,
                Some(vec![root("shown", &s.path("")), registerable(root("mine", &s.path("")))]),
            )])),
            10,
        );
        let stat = |root: &str| StatRequest { root: root.to_string(), path: String::new() };
        let list = |root: &str| ListRequest {
            root:  root.to_string(),
            path:  String::new(),
            after: None,
            limit: None,
        };

        // A root granted `browse` may be listed and stat'ed, and not registered
        // in — the refusal says which of the two it is.
        assert_eq!(
            code(w.stat(1000, StatPurpose::Register, stat("shown")).await),
            ErrorCode::NoRegisterGrant
        );
        assert!(w.slots.is_empty(), "refused before a worker was asked for");

        // Everything else gets as far as the worker, which cannot start here
        // (the configured exec does not exist). What matters is that the grant
        // no longer refuses it.
        for answer in [
            w.stat(1000, StatPurpose::Show, stat("shown")).await,
            w.list(1000, list("shown")).await,
            w.stat(1000, StatPurpose::Register, stat("mine")).await,
            w.stat(1000, StatPurpose::Show, stat("mine")).await,
        ] {
            assert_eq!(code(answer), ErrorCode::Unavailable);
        }

        // A root that is not the caller's at all is still answered as such,
        // whatever the purpose: "not yours" is not "not registerable".
        assert_eq!(
            code(w.stat(1000, StatPurpose::Register, stat("theirs")).await),
            ErrorCode::NoSuchRoot
        );
    }

    #[test]
    fn a_stat_answer_is_named_by_the_roots_resolved_path() {
        // What `usable_roots` leaves behind: the root's path, resolved.
        let root = registerable(root("scratch", "/mnt/lustre/scratch/"));
        let body = Bytes::from(
            r#"{"dev":1,"ino":2,"uid":1000,"gid":1000,"owner":"alice","mode":493,"is_dir":true}"#,
        );

        let answer: UidStatResponse =
            serde_json::from_slice(&named(&root, "alice/runs", &body).unwrap()).unwrap();
        assert_eq!(answer.data_path, "/mnt/lustre/scratch/alice/runs");
        // The worker's own fields are passed on untouched.
        assert_eq!((answer.stat.ino, answer.stat.uid, answer.stat.is_dir), (2, 1000, true));
        assert_eq!(answer.stat.owner.as_deref(), Some("alice"));

        // The root itself, and the spellings a client may send.
        for (rel, want) in [
            ("", "/mnt/lustre/scratch"),
            ("/", "/mnt/lustre/scratch"),
            ("a//b/", "/mnt/lustre/scratch/a/b"),
        ] {
            let answer: UidStatResponse =
                serde_json::from_slice(&named(&root, rel, &body).unwrap()).unwrap();
            assert_eq!(answer.data_path, want, "{rel:?}");
        }

        // A path that computes where it goes is not one to hand out, even
        // though the worker refuses it first.
        assert_eq!(data_path("/mnt/data", "a/../b"), None);
        assert_eq!(data_path("/mnt/data", "."), None);
        // And an answer that is not a stat is this proxy's problem, not a
        // caller's.
        assert_eq!(
            named(&root, "a", &Bytes::from_static(b"{}")).unwrap_err().code,
            ErrorCode::Internal
        );
    }

    #[tokio::test]
    async fn another_worker_is_refused_at_the_cap_and_the_slot_is_not_left_starting() {
        let s = Scratch::new("cap");
        let w = workers(Roots(HashMap::from([(1000, Some(vec![root("home", &s.path(""))]))])), 1);
        let _held = Arc::clone(&w.permits).try_acquire_owned().unwrap();
        let list = || ListRequest {
            root:  "home".to_string(),
            path:  String::new(),
            after: None,
            limit: None,
        };

        assert_eq!(code(w.list(1000, list()).await), ErrorCode::Busy);
        // Refused again, not left waiting on a start that never finishes.
        assert_eq!(code(w.list(1000, list()).await), ErrorCode::Busy);
    }

    #[test]
    fn a_workers_environment_holds_no_credential_and_names_the_proxy_uid() {
        let w = workers(Roots(HashMap::new()), 1);
        let env: HashMap<&str, String> = w
            .worker_env(Path::new("/staged"), Path::new("/run/s32p/1-a/browse.sock"), "tok")
            .into_iter()
            .collect();
        assert_eq!(env["S32P_BROWSE_ONLY"], "1");
        assert_eq!(env["S32P_CONTROL_PEER_UID"], unsafe { libc::geteuid() }.to_string());
        assert_eq!(env["S32P_BIND_UDS"], "/run/s32p/1-a/browse.sock");
        assert_eq!(env["S32P_POSIX_ROOT"], "/staged");
        assert_eq!(env["S32P_BROWSE_MAX_ENTRIES"], "200000");
        // Without it the worker reports ids with no names: it has neither
        // /etc/passwd nor /etc/group of its own.
        assert_eq!(env["S32P_NSS_PROXY_SOCK"], "@s32p-nss-test");
        assert!(env.keys().all(|k| k.starts_with("S32P_")), "{env:?}");
    }
}
