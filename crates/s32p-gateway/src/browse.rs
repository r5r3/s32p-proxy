//! The browse worker: a gateway started with `S32P_BROWSE_ONLY=1`.
//!
//! A worker in this mode has no S3 surface. It answers the two control calls of
//! [`s32p_support::browse_ctl`] and every other request with `AccessDenied`, and
//! accepts a control call only from the proxy that started it: over the Unix
//! socket, from the proxy's uid (`SO_PEERCRED`), carrying the worker token.
//!
//! Each call names a browse root, an entry of the staged root the proxy made for
//! this worker, and a path beneath it. The worker opens every path relative to a
//! descriptor on the root with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`,
//! so the kernel refuses whatever would leave the root or pass a link, even when
//! the tree changed since the worker looked.
//!
//! - `/_ctl/stat` follows no link: it is the check before a registration, and a
//!   link can be pointed elsewhere after the check.
//! - `/_ctl/list` follows links that stay inside the root, relative or absolute.
//!   It resolves the path first, reading each link it meets, and then opens the
//!   result, which has no link left in it. A listed link shows its target only
//!   when the target resolves inside the root the same way; one leading outside,
//!   to nothing or round a loop shows as a link and nothing more. An absolute
//!   link is inside when its target lies beneath the root's canonical path as
//!   written; one reaching the root through another mount path is not.

use std::{
    collections::VecDeque,
    convert::Infallible,
    ffi::{CStr, CString, OsString},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::Context;
use http::{HeaderMap, Method, Request, StatusCode};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use s32p_support::browse_ctl::{
    self, CtlError, Entry, ErrorCode, ListRequest, ListResponse, MAX_PAGE, Meta, StatRequest,
    StatResponse,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::UnixListener;

use crate::{
    BodyCapErr, Cfg, MAX_REQUEST_HEADERS, PeerAddr, Resp, collect_body_capped,
    nss_client::NssClient,
};

/// Settings of a worker started with `S32P_BROWSE_ONLY=1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowseCfg {
    /// The uid a control call's socket peer must have: the proxy's
    /// (`S32P_CONTROL_PEER_UID`).
    pub peer_uid:    u32,
    /// A directory holding more entries is refused rather than listed
    /// (`S32P_BROWSE_MAX_ENTRIES`).
    pub max_entries: usize,
}

pub(crate) const DEFAULT_MAX_ENTRIES: usize = 200_000;

/// A control body is a root's name, a path and a cursor.
const CTL_BODY_MAX_BYTES: usize = 64 * 1024;

/// Links followed while resolving one path, as the kernel's `MAXSYMLINKS`.
const MAX_LINKS: usize = 40;

/// Whether `S32P_BROWSE_ONLY` asks for a browse worker. A value other than 1 or
/// 0 is an error, not a data worker.
pub(crate) fn browse_only_requested(var: impl Fn(&str) -> Option<String>) -> anyhow::Result<bool> {
    match var("S32P_BROWSE_ONLY").as_deref().map(str::trim) {
        None | Some("" | "0" | "false" | "no") => Ok(false),
        Some("1" | "true" | "yes") => Ok(true),
        Some(other) => anyhow::bail!("S32P_BROWSE_ONLY must be 1 or 0, got {other:?}"),
    }
}

/// The browse settings from the environment, `None` for a data worker.
///
/// A browse worker must listen on a Unix socket, know the proxy's uid and hold
/// a token, so a missing one refuses to start instead of serving the control
/// API unguarded.
pub(crate) fn browse_cfg_from(
    var: impl Fn(&str) -> Option<String>,
    bind_uds: Option<&Path>,
    worker_token: &str,
) -> anyhow::Result<Option<BrowseCfg>> {
    if !browse_only_requested(&var)? {
        return Ok(None);
    }
    if bind_uds.is_none() {
        anyhow::bail!(
            "S32P_BROWSE_ONLY needs S32P_BIND_UDS: the control API is served on a Unix socket only"
        );
    }
    if worker_token.is_empty() {
        anyhow::bail!("S32P_BROWSE_ONLY needs S32P_WORKER_TOKEN: every control call carries it");
    }
    let peer_uid = var("S32P_CONTROL_PEER_UID")
        .ok_or_else(|| {
            anyhow::anyhow!("S32P_BROWSE_ONLY needs S32P_CONTROL_PEER_UID, the proxy's uid")
        })?
        .trim()
        .parse::<u32>()
        .map_err(|e| anyhow::anyhow!("S32P_CONTROL_PEER_UID is not a uid: {e}"))?;
    let max_entries = match var("S32P_BROWSE_MAX_ENTRIES") {
        None => DEFAULT_MAX_ENTRIES,
        Some(v) => v.trim().parse::<usize>().ok().filter(|n| *n > 0).ok_or_else(|| {
            anyhow::anyhow!("S32P_BROWSE_MAX_ENTRIES must be a positive number, got {v:?}")
        })?,
    };
    Ok(Some(BrowseCfg { peer_uid, max_entries }))
}

/// Serve the control API on `S32P_BIND_UDS` for the life of the process.
///
/// A browse worker lists and stats one call at a time for one person, so none of
/// the S3 worker's machinery is built: no buffer pool, which the S3 defaults
/// warm to hundreds of MiB, no io_uring, no caches.
pub(crate) async fn serve(cfg: Arc<Cfg>, browse: BrowseCfg) -> anyhow::Result<()> {
    let socket = cfg.bind_uds.clone().context("S32P_BROWSE_ONLY needs S32P_BIND_UDS")?;
    let _ = std::fs::remove_file(&socket);
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create UDS dir {}", parent.display()))?;
    }
    let listener =
        UnixListener::bind(&socket).with_context(|| format!("bind uds {}", socket.display()))?;
    tracing::info!(socket = %socket.display(), "browse worker listening");

    // Names for the uids and gids a listing reports. Under Landlock this
    // worker has no `/etc/passwd`, so the answer comes from the proxy's NSS
    // socket; standalone (dev, tests) it falls back to a local lookup.
    let names = Arc::new(NssClient::from_env(std::env::var("S32P_NSS_PROXY_SOCK").ok().as_deref()));
    tracing::info!(
        backend = if names.is_direct() { "direct" } else { "proxy-socket" },
        ttl_secs = names.ttl().as_secs(),
        "browse worker name lookups"
    );
    crate::nss_client::spawn_sweeper(Arc::clone(&names));

    let browse = Arc::new(browse);
    loop {
        let (stream, _) = listener.accept().await?;
        let peer = PeerAddr::Unix(stream.peer_cred().ok().map(|c| c.uid()));
        let (cfg, browse, names) = (Arc::clone(&cfg), Arc::clone(&browse), Arc::clone(&names));
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let (cfg, browse, peer, names) =
                    (Arc::clone(&cfg), Arc::clone(&browse), peer.clone(), Arc::clone(&names));
                async move { Ok::<_, Infallible>(handle(req, &cfg, &browse, &names, Some(&peer)).await) }
            });
            if let Err(e) = http1::Builder::new()
                .max_headers(MAX_REQUEST_HEADERS)
                .serve_connection(TokioIo::new(stream), svc)
                .await
            {
                tracing::debug!(error = %e, "browse worker: connection error");
            }
        });
    }
}

/// Answer one request to a browse worker.
pub(crate) async fn handle(
    req: Request<Incoming>,
    cfg: &Cfg,
    browse: &BrowseCfg,
    names: &NssClient,
    peer: Option<&PeerAddr>,
) -> Resp {
    let path = req.uri().path().to_string();
    if path != browse_ctl::LIST_PATH && path != browse_ctl::STAT_PATH {
        tracing::debug!(method = %req.method(), path = %path, "browse worker: no S3 surface");
        return s32p_support::s3resp::access_denied(
            "a browse worker serves no S3 requests",
            Some(&path),
        );
    }
    if let Err(reason) = caller_accepted(peer, req.headers(), &cfg.worker_token, browse.peer_uid) {
        tracing::warn!(peer = ?peer, reason, path = %path, "browse worker: control call refused");
        return error(CtlError::new(
            ErrorCode::Forbidden,
            "control calls are accepted from the proxy only",
        ));
    }
    if req.method() != Method::POST {
        return error(CtlError::new(ErrorCode::MethodNotAllowed, "control calls take POST"));
    }

    let started = Instant::now();
    let staged = cfg.posix_root.clone();
    let resp = if path == browse_ctl::LIST_PATH {
        let hidden = cfg.mpu_dir_name.clone();
        let max_entries = browse.max_entries;
        let answer = off_thread(body::<ListRequest>(req).await, move |r| {
            list(&staged, &hidden, max_entries, &r)
        })
        .await;
        match answer {
            Ok(mut answer) => {
                name_entries(names, &mut answer.entries).await;
                json(StatusCode::OK, &answer)
            }
            Err(e) => error(e),
        }
    } else {
        match off_thread(body::<StatRequest>(req).await, move |r| stat(&staged, &r)).await {
            Ok(mut answer) => {
                (answer.owner, answer.group) = name_pair(names, answer.uid, answer.gid).await;
                json(StatusCode::OK, &answer)
            }
            Err(e) => error(e),
        }
    };
    tracing::debug!(
        path = %path,
        status = resp.status().as_u16(),
        elapsed_us = started.elapsed().as_micros() as u64,
        "browse control call"
    );
    resp
}

/// Whether a control call comes from the proxy that started this worker. The
/// socket's directory belongs to the user the worker runs as, so without the
/// uid check any process of that user could call.
fn caller_accepted(
    peer: Option<&PeerAddr>,
    headers: &HeaderMap,
    worker_token: &str,
    peer_uid: u32,
) -> Result<(), &'static str> {
    match peer {
        Some(PeerAddr::Unix(Some(uid))) if *uid == peer_uid => {}
        Some(PeerAddr::Unix(Some(_))) => return Err("socket peer is not the proxy's uid"),
        Some(PeerAddr::Unix(None)) => return Err("socket peer's credentials unavailable"),
        Some(PeerAddr::Tcp(_)) | None => return Err("not a Unix socket peer"),
    }
    let provided = headers.get("x-s32p-validated").map(|v| v.as_bytes()).unwrap_or_default();
    if worker_token.is_empty() || provided != worker_token.as_bytes() {
        return Err("worker token missing or wrong");
    }
    Ok(())
}

async fn body<Q: DeserializeOwned>(req: Request<Incoming>) -> Result<Q, CtlError> {
    let (parts, body) = req.into_parts();
    let bytes = collect_body_capped(&parts.headers, body, CTL_BODY_MAX_BYTES).await.map_err(
        |e| match e {
            BodyCapErr::TooLarge { .. } => {
                CtlError::new(ErrorCode::BadRequest, "request body too large")
            }
            BodyCapErr::Read(e) => {
                CtlError::new(ErrorCode::BadRequest, format!("reading the request body: {e}"))
            }
        },
    )?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CtlError::new(ErrorCode::BadRequest, format!("malformed request: {e}")))
}

/// Run `work` on the parsed request off the async threads. The caller finishes
/// the answer — names are resolved over a socket, which the blocking half
/// cannot await.
async fn off_thread<Q, A, F>(request: Result<Q, CtlError>, work: F) -> Result<A, CtlError>
where
    Q: Send + 'static,
    A: Send + 'static,
    F: FnOnce(Q) -> Result<A, CtlError> + Send + 'static,
{
    let request = request?;
    match tokio::task::spawn_blocking(move || work(request)).await {
        Ok(answer) => answer,
        Err(e) => Err(CtlError::new(ErrorCode::Internal, format!("worker task failed: {e}"))),
    }
}

/// The user and group names of one pair of ids, either absent when nothing
/// resolves them.
async fn name_pair(names: &NssClient, uid: u32, gid: u32) -> (Option<String>, Option<String>) {
    (names.lookup(uid).await, names.lookup_group(gid).await)
}

/// Name the owner and group of every entry that carries metadata.
///
/// One `await` per entry, not per distinct id: the client's cache is the
/// deduplication, so a page whose thousand entries belong to one person costs
/// one lookup. A page whose entries each belong to somebody else costs a query
/// each, which is why the proxy caches on its side as well.
async fn name_entries(names: &NssClient, entries: &mut [Entry]) {
    for entry in entries.iter_mut() {
        if let Some(meta) = entry.meta.as_mut() {
            (meta.owner, meta.group) = name_pair(names, meta.uid, meta.gid).await;
        }
    }
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Resp {
    match serde_json::to_vec(value) {
        Ok(body) => s32p_support::s3resp::response_bytes(
            status,
            "application/json",
            body,
            std::iter::empty(),
        ),
        Err(e) => {
            tracing::error!(error = %e, "browse worker: answer not serializable");
            s32p_support::s3resp::response_bytes(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                b"answer not serializable".to_vec(),
                std::iter::empty(),
            )
        }
    }
}

fn error(e: CtlError) -> Resp {
    json(e.code.status(), &e)
}

// ---- the filesystem ----

fn bad_request(message: impl Into<String>) -> CtlError {
    CtlError::new(ErrorCode::BadRequest, message)
}

/// A single name: not empty, `.` or `..`, and without `/` or NUL.
fn is_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// The components of a request's `path`. Empty components, as from a leading,
/// trailing or doubled `/`, are skipped.
fn components(path: &str) -> Result<Vec<OsString>, CtlError> {
    path.split('/')
        .filter(|c| !c.is_empty())
        .map(|c| {
            if is_component(c) {
                Ok(OsString::from(c))
            } else {
                Err(bad_request(format!("path {path:?} has a component that is not a name")))
            }
        })
        .collect()
}

/// Why a path could not be resolved inside its root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unresolved {
    NotFound,
    NotADirectory,
    OutsideRoot,
    Symlink,
    PermissionDenied,
    Other(i32),
}

impl Unresolved {
    fn from_io(e: &io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::ENOENT) => Self::NotFound,
            Some(libc::ENOTDIR) => Self::NotADirectory,
            Some(libc::EXDEV) => Self::OutsideRoot,
            Some(libc::ELOOP) => Self::Symlink,
            Some(libc::EACCES | libc::EPERM) => Self::PermissionDenied,
            Some(n) => Self::Other(n),
            None => Self::Other(0),
        }
    }

    fn into_ctl(self, path: &str) -> CtlError {
        match self {
            Self::NotFound => CtlError::new(ErrorCode::NotFound, format!("nothing at {path:?}")),
            Self::NotADirectory => CtlError::new(
                ErrorCode::NotADirectory,
                format!("{path:?} is not a directory, or passes something that is not one"),
            ),
            Self::OutsideRoot => {
                CtlError::new(ErrorCode::OutsideRoot, format!("{path:?} leads outside the root"))
            }
            Self::Symlink => {
                CtlError::new(ErrorCode::Symlink, format!("{path:?} passes a symbolic link"))
            }
            Self::PermissionDenied => {
                CtlError::new(ErrorCode::PermissionDenied, format!("permission denied on {path:?}"))
            }
            Self::Other(n) => CtlError::new(
                ErrorCode::Internal,
                format!("{path:?}: {}", io::Error::from_raw_os_error(n)),
            ),
        }
    }
}

/// A browse root opened for one call.
struct Root {
    fd:   OwnedFd,
    /// Its canonical path, which an absolute link inside the root starts with.
    real: PathBuf,
}

impl Root {
    /// The root named `name` in the staged directory. The staged entry is the
    /// proxy's own link, so it is followed.
    fn open(staged: &Path, name: &str) -> Result<Self, CtlError> {
        if !is_component(name) {
            return Err(bad_request(format!("root {name:?} is not a name")));
        }
        let no_such_root =
            || CtlError::new(ErrorCode::NoSuchRoot, format!("no browse root {name:?}"));
        let real = std::fs::canonicalize(staged.join(name)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => no_such_root(),
            _ => Unresolved::from_io(&e).into_ctl(""),
        })?;
        let c = c_path(&real).map_err(|_| no_such_root())?;
        let fd =
            unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR) => no_such_root(),
                _ => Unresolved::from_io(&e).into_ctl(""),
            });
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(fd) }, real })
    }

    /// `components` beneath the root with every link on the way resolved, each
    /// staying inside the root: a path relative to the root with no link in it.
    fn resolve(
        &self,
        components: impl IntoIterator<Item = OsString>,
    ) -> Result<PathBuf, Unresolved> {
        let mut pending: VecDeque<OsString> = components.into_iter().collect();
        let mut resolved = PathBuf::new();
        let mut links = 0;
        while let Some(c) = pending.pop_front() {
            if c.is_empty() || c == "." {
                continue;
            }
            if c == ".." {
                if !resolved.pop() {
                    return Err(Unresolved::OutsideRoot);
                }
                continue;
            }
            let candidate = resolved.join(&c);
            let st = lstat_at(self.fd.as_fd(), &candidate).map_err(|e| Unresolved::from_io(&e))?;
            if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
                resolved = candidate;
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Unresolved::Symlink);
            }
            let target =
                readlink_at(self.fd.as_fd(), &candidate).map_err(|e| Unresolved::from_io(&e))?;
            let rest = if target.is_absolute() {
                resolved = PathBuf::new();
                target
                    .strip_prefix(&self.real)
                    .map_err(|_| Unresolved::OutsideRoot)?
                    .to_path_buf()
            } else {
                target
            };
            for part in rest.components().rev() {
                match part {
                    Component::Normal(s) => pending.push_front(s.to_os_string()),
                    Component::ParentDir => pending.push_front(OsString::from("..")),
                    Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                }
            }
        }
        Ok(resolved)
    }
}

fn c_path(p: &Path) -> io::Result<CString> {
    let bytes = if p.as_os_str().is_empty() { b".".as_slice() } else { p.as_os_str().as_bytes() };
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn lstat_at(dir: BorrowedFd, rel: &Path) -> io::Result<libc::stat64> {
    let c = c_path(rel)?;
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    let rc =
        unsafe { libc::fstatat64(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 { Ok(st) } else { Err(io::Error::last_os_error()) }
}

fn fstat(fd: BorrowedFd) -> io::Result<libc::stat64> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat64(fd.as_raw_fd(), &mut st) };
    if rc == 0 { Ok(st) } else { Err(io::Error::last_os_error()) }
}

fn readlink_at(dir: BorrowedFd, rel: &Path) -> io::Result<PathBuf> {
    let c = c_path(rel)?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    let n = unsafe {
        libc::readlinkat(dir.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == buf.len() {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    buf.truncate(n);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

/// `openat2(dir, rel, flags, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`: the kernel
/// refuses a `rel` that leaves `dir` or passes a symbolic link, the last
/// component included.
fn open_beneath(dir: BorrowedFd, rel: &Path, flags: libc::c_int) -> io::Result<OwnedFd> {
    let c = c_path(rel)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    }
}

enum ReadNames {
    TooLarge,
    Io(io::Error),
}

/// The UTF-8 names in `dir`, stopping with `TooLarge` at the entry past `max`
/// rather than reading on.
fn read_names(dir: BorrowedFd, max: usize) -> Result<Vec<String>, ReadNames> {
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }

    // `fdopendir` takes the descriptor over, and `dir` is still needed.
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(ReadNames::Io(io::Error::last_os_error()));
    }
    let raw = unsafe { libc::fdopendir(dup) };
    if raw.is_null() {
        let e = io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(ReadNames::Io(e));
    }
    let stream = Stream(raw);

    let mut names = Vec::new();
    let mut seen = 0usize;
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir64(stream.0) };
        if ent.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error().unwrap_or(0) != 0 {
                return Err(ReadNames::Io(e));
            }
            return Ok(names);
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        seen += 1;
        if seen > max {
            return Err(ReadNames::TooLarge);
        }
        if let Ok(name) = std::str::from_utf8(name) {
            names.push(name.to_owned());
        }
    }
}

/// Everything one `stat` says about an entry. The names of its uid and gid are
/// filled in afterwards by [`name_entries`], which can await the proxy.
fn meta(st: &libc::stat64) -> Meta {
    Meta {
        is_dir: st.st_mode & libc::S_IFMT == libc::S_IFDIR,
        uid:    st.st_uid,
        gid:    st.st_gid,
        owner:  None,
        group:  None,
        mode:   st.st_mode & 0o7777,
        size:   st.st_size as u64,
        mtime:  st.st_mtime,
    }
}

/// One directory level beneath a root, without the upload directory and without
/// names starting with a dot. Display only: a hidden directory named in full is
/// still listed and stat'ed, as `ls` does.
fn list(
    staged: &Path,
    hidden: &str,
    max_entries: usize,
    req: &ListRequest,
) -> Result<ListResponse, CtlError> {
    let limit = match req.limit {
        Some(0) => return Err(bad_request("limit must be at least 1")),
        Some(n) => n.min(MAX_PAGE),
        None => MAX_PAGE,
    };
    let root = Root::open(staged, &req.root)?;
    let dir_rel = root.resolve(components(&req.path)?).map_err(|u| u.into_ctl(&req.path))?;
    let dir = open_beneath(root.fd.as_fd(), &dir_rel, libc::O_RDONLY | libc::O_DIRECTORY)
        .map_err(|e| Unresolved::from_io(&e).into_ctl(&req.path))?;
    let mut names = read_names(dir.as_fd(), max_entries).map_err(|e| match e {
        ReadNames::TooLarge => CtlError::new(
            ErrorCode::TooLarge,
            format!("{:?} holds more than {max_entries} entries", req.path),
        ),
        ReadNames::Io(e) => Unresolved::from_io(&e).into_ctl(&req.path),
    })?;
    // Before paging, so a page is full and `next` is right: in a home directory
    // the dotfiles sort first and would fill the first page.
    names.retain(|n| n != hidden && !n.starts_with('.'));
    names.sort_unstable();

    let start = match &req.after {
        Some(after) => names.partition_point(|n| n.as_str() <= after.as_str()),
        None => 0,
    };
    let end = names.len().min(start + limit);
    let entries = names[start..end]
        .iter()
        .filter_map(|name| entry(&root, dir.as_fd(), &dir_rel, name))
        .collect();
    let next = (end < names.len()).then(|| names[end - 1].clone());
    Ok(ListResponse { entries, next })
}

/// `name` in the listed directory, `None` when it vanished since it was read.
fn entry(root: &Root, dir: BorrowedFd, dir_rel: &Path, name: &str) -> Option<Entry> {
    let st = match lstat_at(dir, Path::new(name)) {
        Ok(st) => st,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return None,
        Err(_) => return Some(Entry { name: name.to_owned(), symlink: false, meta: None }),
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
        return Some(Entry { name: name.to_owned(), symlink: false, meta: Some(meta(&st)) });
    }
    let link = dir_rel.iter().map(|c| c.to_os_string()).chain([OsString::from(name)]);
    let target = root
        .resolve(link)
        .ok()
        .and_then(|rel| open_beneath(root.fd.as_fd(), &rel, libc::O_PATH).ok())
        .and_then(|fd| fstat(fd.as_fd()).ok());
    Some(Entry { name: name.to_owned(), symlink: true, meta: target.as_ref().map(meta) })
}

/// The identity of a path beneath a root, following no link.
fn stat(staged: &Path, req: &StatRequest) -> Result<StatResponse, CtlError> {
    let root = Root::open(staged, &req.root)?;
    let rel: PathBuf = components(&req.path)?.into_iter().collect();
    let fd = open_beneath(root.fd.as_fd(), &rel, libc::O_PATH)
        .map_err(|e| Unresolved::from_io(&e).into_ctl(&req.path))?;
    let st = fstat(fd.as_fd()).map_err(|e| Unresolved::from_io(&e).into_ctl(&req.path))?;
    Ok(StatResponse {
        dev:    st.st_dev,
        ino:    st.st_ino,
        uid:    st.st_uid,
        gid:    st.st_gid,
        owner:  None,
        group:  None,
        mode:   st.st_mode & 0o7777,
        is_dir: st.st_mode & libc::S_IFMT == libc::S_IFDIR,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, symlink},
        time::Duration,
    };

    use super::*;

    const MPU: &str = ".s32p-mpu";

    /// `staged/data` links to the root `data/`; `outside/` sits beside it.
    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let base =
                std::env::temp_dir().join(format!("s32p-browse-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("data/a/sub")).unwrap();
            fs::create_dir_all(base.join("data").join(MPU)).unwrap();
            fs::create_dir_all(base.join("outside")).unwrap();
            fs::create_dir_all(base.join("staged")).unwrap();
            fs::write(base.join("data/a/file.txt"), "12345").unwrap();
            fs::write(base.join("data/.hidden"), "").unwrap();
            fs::write(base.join("outside/secret"), "secret").unwrap();
            let base = fs::canonicalize(base).unwrap();
            symlink(base.join("data"), base.join("staged/data")).unwrap();
            Self(base)
        }

        fn root(&self) -> PathBuf {
            self.0.join("data")
        }

        fn staged(&self) -> PathBuf {
            self.0.join("staged")
        }

        fn link(&self, name: &str, target: impl AsRef<Path>) {
            symlink(target, self.root().join(name)).unwrap();
        }

        fn list(&self, path: &str) -> Result<ListResponse, CtlError> {
            self.list_page(path, None, None, 1000)
        }

        fn list_page(
            &self,
            path: &str,
            after: Option<&str>,
            limit: Option<usize>,
            max_entries: usize,
        ) -> Result<ListResponse, CtlError> {
            let req = ListRequest {
                root: "data".into(),
                path: path.into(),
                after: after.map(str::to_string),
                limit,
            };
            list(&self.staged(), MPU, max_entries, &req)
        }

        fn stat(&self, path: &str) -> Result<StatResponse, CtlError> {
            stat(&self.staged(), &StatRequest { root: "data".into(), path: path.into() })
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn names(r: &ListResponse) -> Vec<&str> {
        r.entries.iter().map(|e| e.name.as_str()).collect()
    }

    fn code<T: std::fmt::Debug>(r: Result<T, CtlError>) -> ErrorCode {
        r.unwrap_err().code
    }

    fn entry<'a>(r: &'a ListResponse, name: &str) -> &'a Entry {
        r.entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("no {name} in {r:?}"))
    }

    #[test]
    fn a_level_lists_sorted_with_owner_and_mode_and_hides_dotfiles_and_the_upload_directory() {
        let t = Tree::new("level");
        let r = t.list("").unwrap();
        assert_eq!(names(&r), ["a"]);
        assert_eq!(r.next, None);

        let a = entry(&r, "a");
        let md = fs::metadata(t.root().join("a")).unwrap();
        assert!(!a.symlink);
        let meta = a.meta.as_ref().unwrap();
        assert!(meta.is_dir);
        assert_eq!((meta.uid, meta.gid, meta.mode), (md.uid(), md.gid(), md.mode() & 0o7777));
        assert_eq!(meta.mtime, md.mtime());

        let listed = t.list("a").unwrap();
        let file = entry(&listed, "file.txt").meta.as_ref().unwrap();
        assert!(!file.is_dir);
        assert_eq!(file.size, 5);
    }

    #[test]
    fn hidden_names_take_no_room_in_a_page_and_a_hidden_directory_can_still_be_named() {
        let t = Tree::new("dotfiles");
        for name in ["b", ".config/app", "uploads"] {
            fs::create_dir_all(t.root().join(name)).unwrap();
        }
        let page = |after: Option<&str>| {
            list(
                &t.0.join("staged"),
                "uploads",
                100,
                &ListRequest {
                    root:  "data".into(),
                    path:  String::new(),
                    after: after.map(str::to_string),
                    limit: Some(1),
                },
            )
            .unwrap()
        };
        let first = page(None);
        assert_eq!((names(&first), first.next.as_deref()), (vec!["a"], Some("a")));
        let last = page(Some("a"));
        assert_eq!(
            (names(&last), last.next.as_deref()),
            (vec!["b"], None),
            "`uploads` is hidden too"
        );

        assert_eq!(names(&t.list(".config").unwrap()), ["app"]);
    }

    /// The blocking half reports numbers; the async half names them. Direct
    /// here, over the proxy's socket in a worker — the plumbing is the same.
    #[tokio::test]
    async fn owners_and_groups_are_named_after_the_listing_is_read() {
        use s32p_support::nss_lookup::{lookup_groupname_blocking, lookup_username_blocking};

        let t = Tree::new("names");
        let mut r = t.list("").unwrap();
        assert!(
            r.entries.iter().all(|e| e.meta.as_ref().is_none_or(|m| m.owner.is_none())),
            "nothing is named until the names are resolved"
        );

        let names = NssClient::direct_for_test(Duration::from_secs(60));
        name_entries(&names, &mut r.entries).await;

        for e in &r.entries {
            let m = e.meta.as_ref().expect("a plain entry carries metadata");
            assert_eq!(m.owner, lookup_username_blocking(m.uid), "{}", e.name);
            assert_eq!(m.group, lookup_groupname_blocking(m.gid), "{}", e.name);
        }
        assert!(r.entries.iter().any(|e| e.meta.as_ref().unwrap().owner.is_some()));

        // A stat is named the same way, one pair at a time.
        let st = t.stat("a").unwrap();
        assert_eq!((st.owner.clone(), st.group.clone()), (None, None));
        let named = name_pair(&names, st.uid, st.gid).await;
        assert_eq!(named, (lookup_username_blocking(st.uid), lookup_groupname_blocking(st.gid)));
    }

    #[test]
    fn links_inside_the_root_show_their_target_and_others_show_nothing() {
        let t = Tree::new("links");
        t.link("rel-dir", "a");
        t.link("rel-file", "a/file.txt");
        t.link("abs-dir", t.root().join("a"));
        t.link("rel-out", "../outside");
        t.link("abs-out", t.0.join("outside/secret"));
        t.link("up-out", "a/../../outside");
        t.link("broken", "nope");
        t.link("loop-a", "loop-b");
        t.link("loop-b", "loop-a");
        let r = t.list("").unwrap();

        assert!(entry(&r, "rel-dir").meta.as_ref().unwrap().is_dir);
        assert!(entry(&r, "abs-dir").meta.as_ref().unwrap().is_dir);
        assert_eq!(entry(&r, "rel-file").meta.as_ref().unwrap().size, 5);
        for name in ["rel-dir", "rel-file", "abs-dir"] {
            assert!(entry(&r, name).symlink, "{name}");
        }
        for name in ["rel-out", "abs-out", "up-out", "broken", "loop-a", "loop-b"] {
            let e = entry(&r, name);
            assert!(e.symlink && e.meta.is_none(), "{name}: {e:?}");
        }
    }

    #[test]
    fn a_path_through_a_link_inside_the_root_is_listed_and_one_leaving_it_is_refused() {
        let t = Tree::new("paths");
        t.link("rel-dir", "a");
        t.link("abs-dir", t.root().join("a"));
        t.link("rel-out", "../outside");
        t.link("abs-out", t.0.join("outside"));
        t.link("broken", "nope");
        t.link("loop", "loop");

        assert_eq!(names(&t.list("rel-dir").unwrap()), ["file.txt", "sub"]);
        assert_eq!(names(&t.list("/abs-dir/sub/").unwrap()), Vec::<&str>::new());
        assert_eq!(code(t.list("rel-out")), ErrorCode::OutsideRoot);
        assert_eq!(code(t.list("abs-out")), ErrorCode::OutsideRoot);
        assert_eq!(code(t.list("broken")), ErrorCode::NotFound);
        assert_eq!(code(t.list("loop")), ErrorCode::Symlink);
        assert_eq!(code(t.list("missing")), ErrorCode::NotFound);
        assert_eq!(code(t.list("a/file.txt")), ErrorCode::NotADirectory);
        assert_eq!(code(t.list("a/file.txt/x")), ErrorCode::NotADirectory);
        assert_eq!(code(t.list("../outside")), ErrorCode::BadRequest);
        assert_eq!(code(t.list("a/./sub")), ErrorCode::BadRequest);
    }

    #[test]
    fn pages_follow_the_cursor_to_the_end() {
        let t = Tree::new("pages");
        fs::create_dir(t.root().join("many")).unwrap();
        for i in 0..5 {
            fs::write(t.root().join(format!("many/f{i}")), "").unwrap();
        }
        let page = |after, limit| t.list_page("many", after, limit, 1000).unwrap();

        let p1 = page(None, Some(2));
        assert_eq!((names(&p1), p1.next.as_deref()), (vec!["f0", "f1"], Some("f1")));
        let p2 = page(p1.next.as_deref(), Some(2));
        assert_eq!((names(&p2), p2.next.as_deref()), (vec!["f2", "f3"], Some("f3")));
        let p3 = page(p2.next.as_deref(), Some(2));
        assert_eq!((names(&p3), p3.next.as_deref()), (vec!["f4"], None));
        assert_eq!(names(&page(Some("f9"), None)), Vec::<&str>::new());
        assert_eq!(names(&page(None, Some(MAX_PAGE * 10))).len(), 5);
        assert_eq!(code(t.list_page("many", None, Some(0), 1000)), ErrorCode::BadRequest);
    }

    #[test]
    fn a_directory_above_max_entries_is_refused() {
        let t = Tree::new("max");
        fs::create_dir(t.root().join("many")).unwrap();
        for i in 0..5 {
            fs::write(t.root().join(format!("many/f{i}")), "").unwrap();
        }
        assert_eq!(code(t.list_page("many", None, None, 4)), ErrorCode::TooLarge);
        assert_eq!(names(&t.list_page("many", None, None, 5).unwrap()).len(), 5);
    }

    #[test]
    fn stat_reports_identity_and_follows_no_link() {
        let t = Tree::new("stat");
        t.link("rel-dir", "a");
        t.link("rel-file", "a/file.txt");

        let root = t.stat("").unwrap();
        let md = fs::metadata(t.root()).unwrap();
        assert!(root.is_dir);
        assert_eq!((root.dev, root.ino, root.uid), (md.dev(), md.ino(), md.uid()));

        let file = t.stat("a/file.txt").unwrap();
        let md = fs::metadata(t.root().join("a/file.txt")).unwrap();
        assert!(!file.is_dir);
        assert_eq!((file.ino, file.gid, file.mode), (md.ino(), md.gid(), md.mode() & 0o7777));

        assert_eq!(code(t.stat("rel-dir")), ErrorCode::Symlink);
        assert_eq!(code(t.stat("rel-file")), ErrorCode::Symlink);
        assert_eq!(code(t.stat("rel-dir/file.txt")), ErrorCode::Symlink);
        assert_eq!(code(t.stat("missing")), ErrorCode::NotFound);
        assert_eq!(code(t.stat("..")), ErrorCode::BadRequest);
    }

    #[test]
    fn an_unknown_or_malformed_root_is_refused() {
        let t = Tree::new("roots");
        let with_root = |root: &str| {
            list(
                &t.staged(),
                MPU,
                1000,
                &ListRequest { root: root.into(), path: "".into(), after: None, limit: None },
            )
        };
        assert_eq!(code(with_root("nope")), ErrorCode::NoSuchRoot);
        for root in ["", ".", "..", "data/a"] {
            assert_eq!(code(with_root(root)), ErrorCode::BadRequest, "{root:?}");
        }
    }

    #[test]
    fn a_control_call_needs_the_proxy_uid_over_the_socket_and_the_token() {
        let mut token = HeaderMap::new();
        token.insert("x-s32p-validated", "tok".parse().unwrap());
        let mut wrong = HeaderMap::new();
        wrong.insert("x-s32p-validated", "tok2".parse().unwrap());
        let unix = |uid| PeerAddr::Unix(uid);
        let tcp = PeerAddr::Tcp("127.0.0.1:1".parse().unwrap());

        assert_eq!(caller_accepted(Some(&unix(Some(7))), &token, "tok", 7), Ok(()));
        assert!(caller_accepted(Some(&unix(Some(8))), &token, "tok", 7).is_err());
        assert!(caller_accepted(Some(&unix(None)), &token, "tok", 7).is_err());
        assert!(caller_accepted(Some(&tcp), &token, "tok", 7).is_err());
        assert!(caller_accepted(None, &token, "tok", 7).is_err());
        assert!(caller_accepted(Some(&unix(Some(7))), &wrong, "tok", 7).is_err());
        assert!(caller_accepted(Some(&unix(Some(7))), &HeaderMap::new(), "tok", 7).is_err());
        assert!(caller_accepted(Some(&unix(Some(7))), &HeaderMap::new(), "", 7).is_err());
    }

    #[test]
    fn browse_settings_refuse_to_start_without_socket_uid_or_token() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        let uds = Some(Path::new("/run/w.sock"));
        let full: &[(&str, &str)] = &[("S32P_BROWSE_ONLY", "1"), ("S32P_CONTROL_PEER_UID", "0")];

        assert_eq!(browse_cfg_from(env(&[]), None, "").unwrap(), None);
        assert_eq!(browse_cfg_from(env(&[("S32P_BROWSE_ONLY", "0")]), None, "").unwrap(), None);
        assert_eq!(
            browse_cfg_from(env(full), uds, "tok").unwrap(),
            Some(BrowseCfg { peer_uid: 0, max_entries: DEFAULT_MAX_ENTRIES })
        );
        assert!(browse_cfg_from(env(full), None, "tok").is_err());
        assert!(browse_cfg_from(env(full), uds, "").is_err());
        assert!(browse_cfg_from(env(&[("S32P_BROWSE_ONLY", "1")]), uds, "tok").is_err());
        assert!(browse_cfg_from(env(&[("S32P_BROWSE_ONLY", "on")]), uds, "tok").is_err());
        assert!(
            browse_cfg_from(
                env(&[
                    ("S32P_BROWSE_ONLY", "1"),
                    ("S32P_CONTROL_PEER_UID", "0"),
                    ("S32P_BROWSE_MAX_ENTRIES", "0")
                ]),
                uds,
                "tok"
            )
            .is_err()
        );
    }
}
