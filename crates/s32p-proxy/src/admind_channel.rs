//! The proxy's channel for `s32p-admind`: HTTP over a Unix socket.
//!
//! Four calls ([`s32p_support::channel`]), nothing of which reaches the S3
//! listener:
//!
//! - *Browsing.* `admind` has verified a person's portal token and resolved
//!   their uid, and asks here for what only a process running as that person
//!   may learn, one level of a directory or the identity of a path. The proxy
//!   answers through the uid's browse worker ([`crate::browse_workers`]). The
//!   request carries a uid, never a credential.
//! - *Invalidation.* After `admind` has written a key, the proxy drops what it
//!   holds for it — the cached documents, and a worker still running with the
//!   old credential — instead of serving it until the cache's TTL runs out.
//!   After a share to a person, the same by uid: what each of their keys was
//!   resolved to see, and every worker running as them.
//! - *Usage.* `admind` polls what the proxy counted per key ([`crate::usage`])
//!   and writes it as `last_used_at`.
//! - *Facts.* The three things about this deployment that only the proxy
//!   holds — where clients reach it, what they sign for, and how long a change
//!   it is not told about takes to arrive. Composed once at startup, because
//!   all three come from the configuration this process was started with.
//!
//! The socket's mode, `0660` with `admind`'s group, is the whole access check:
//! whoever can connect may ask as any uid. That grants nothing a directory
//! writer could not already take by writing a user document with a known
//! secret.

use std::{
    convert::Infallible,
    ffi::CString,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use s32p_directory::Directory;
use s32p_support::{
    browse_ctl::{CtlError, ErrorCode},
    channel::{
        self, InvalidateRequest, InvalidateResponse, InvalidateTarget, ProxyFacts, UidListRequest,
        UidStatRequest,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::UnixListener;

use crate::{
    browse_workers::BrowseWorkers, config::AdmindChannelConfig, usage::UsageCounts,
    worker_manager::WorkerManager,
};

/// A request is a uid, a root's name, a path and a cursor.
const REQUEST_MAX_BYTES: usize = 64 * 1024;

/// Bind the socket, mode `0660`, given `cfg.group` when one is set.
///
/// Called before the server starts, so a socket that cannot be made stops the
/// proxy rather than leaving `admind` without one. The socket is bound inside a
/// private `0700` directory beside its path, given its group and mode there, and
/// only then renamed into place, so nobody can connect to it before it has
/// both. (Not by narrowing the umask: that is process-wide.)
pub fn bind(cfg: &AdmindChannelConfig) -> Result<std::os::unix::net::UnixListener> {
    let path = Path::new(&cfg.socket);
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)
            .with_context(|| format!("failed to remove the old socket {}", path.display()))?,
        Ok(_) => bail!("{} exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("failed to inspect {}", path.display())),
    }
    let parent = path.parent().context("admind_channel.socket has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create {}", parent.display()))?;

    let private = tempfile::Builder::new()
        .prefix(".admind-channel-")
        .tempdir_in(parent)
        .with_context(|| format!("failed to create a private directory in {}", parent.display()))?;
    let staged = private.path().join("s");
    let listener = std::os::unix::net::UnixListener::bind(&staged)
        .with_context(|| format!("failed to bind {}", staged.display()))?;
    listener
        .set_nonblocking(true)
        .context("failed to make the admind channel non-blocking")?;

    if let Some(group) = &cfg.group {
        let gid = gid_for_group(group)?
            .ok_or_else(|| anyhow!("admind_channel.group {group:?} does not exist"))?;
        let c = CString::new(staged.as_os_str().as_bytes()).context("socket path holds NUL")?;
        // uid_t -1: leave the owner as it is.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to give {} the group {group:?}", path.display()));
        }
    }
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("failed to set the mode of {}", path.display()))?;
    std::fs::rename(&staged, path)
        .with_context(|| format!("failed to move the socket to {}", path.display()))?;
    drop(private);

    tracing::info!(
        socket = %path.display(),
        group = cfg.group.as_deref().unwrap_or("<the proxy's own>"),
        "admind channel bound, mode 0660"
    );
    Ok(listener)
}

/// `getgrnam_r`: `None` when there is no such group.
fn gid_for_group(name: &str) -> Result<Option<u32>> {
    let c_name = CString::new(name).context("group name holds NUL")?;
    let mut buf = vec![0u8; 4096];
    loop {
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                c_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc))
                .with_context(|| format!("getgrnam_r failed for {name:?}"));
        }
        return Ok((!result.is_null()).then_some(grp.gr_gid));
    }
}

/// What the channel answers from: the browse workers when they are configured,
/// the directory whose cache an invalidation drops, the workers that hold the
/// credentials, and the usage counts `admind` drains.
pub struct Channel {
    pub browse:    Option<Arc<BrowseWorkers>>,
    pub directory: Arc<dyn Directory>,
    pub workers:   Arc<WorkerManager>,
    pub usage:     Arc<UsageCounts>,
    /// Fixed for this process: every field comes from the configuration it was
    /// started with, so there is nothing to recompute per call.
    pub facts:     ProxyFacts,
}

/// Serves the channel once the server runs, and stops the browse workers when it
/// shuts down gracefully.
pub struct AdmindChannelService {
    listener: Mutex<Option<std::os::unix::net::UnixListener>>,
    socket:   PathBuf,
    channel:  Arc<Channel>,
}

impl AdmindChannelService {
    pub fn new(
        listener: std::os::unix::net::UnixListener,
        socket: PathBuf,
        channel: Channel,
    ) -> Self {
        Self { listener: Mutex::new(Some(listener)), socket, channel: Arc::new(channel) }
    }
}

#[async_trait]
impl BackgroundService for AdmindChannelService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(std_listener) = self.listener.lock().unwrap().take() else { return };
        let listener = match UnixListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "admind channel could not start");
                return;
            }
        };
        if let Some(browse) = &self.channel.browse {
            browse.start_sweeper();
        }

        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let channel = Arc::clone(&self.channel);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                let channel = Arc::clone(&channel);
                                async move { Ok::<_, Infallible>(handle(req, &channel).await) }
                            });
                            if let Err(e) = http1::Builder::new()
                                .max_headers(64)
                                .serve_connection(TokioIo::new(stream), svc)
                                .await
                            {
                                tracing::debug!(error = %e, "admind channel connection error");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "admind channel accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
                _ = shutdown.changed() => break,
            }
        }

        if let Some(browse) = &self.channel.browse {
            browse.shutdown().await;
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn handle(req: Request<Incoming>, channel: &Channel) -> Response<Full<Bytes>> {
    let endpoint = req.uri().path().to_owned();
    let known = [
        channel::CHANNEL_LIST_PATH,
        channel::CHANNEL_STAT_PATH,
        channel::CHANNEL_INVALIDATE_PATH,
        channel::CHANNEL_USAGE_PATH,
        channel::CHANNEL_FACTS_PATH,
    ];
    if !known.contains(&endpoint.as_str()) {
        return refused(CtlError::new(ErrorCode::NotFound, format!("no endpoint {endpoint:?}")));
    }
    if req.method() != Method::POST {
        return refused(CtlError::new(ErrorCode::MethodNotAllowed, "the channel takes POST"));
    }

    if endpoint == channel::CHANNEL_FACTS_PATH {
        return answer(StatusCode::OK, &channel.facts);
    }
    if endpoint == channel::CHANNEL_USAGE_PATH {
        let report = channel.usage.drain();
        tracing::debug!(
            keys = report.keys.len(),
            dropped = report.dropped,
            "admind polled the usage counts"
        );
        return answer(StatusCode::OK, &report);
    }
    if endpoint == channel::CHANNEL_INVALIDATE_PATH {
        return match body::<InvalidateRequest>(req).await {
            Ok(request) => invalidate(channel, request).await,
            Err(e) => refused(e),
        };
    }
    browse_call(channel, &endpoint, req).await
}

/// Drop what the proxy holds for one key — its cached documents, and any worker
/// still running with the credential `admind` has just changed — or for one
/// person, whose grants a share has just changed: what each of their keys was
/// resolved to see, and every worker running as them.
async fn invalidate(channel: &Channel, request: InvalidateRequest) -> Response<Full<Bytes>> {
    let target = match request.target() {
        Ok(target) => target,
        Err(why) => return refused(CtlError::new(ErrorCode::BadRequest, why)),
    };
    let started = Instant::now();
    let workers_retired = match target {
        InvalidateTarget::AccessKey(access_key) => {
            channel.directory.invalidate_access_key(access_key).await;
            let retired = channel.workers.retire_access_key(access_key).await;
            tracing::info!(
                access_key,
                workers_retired = retired,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "admind invalidated a key"
            );
            retired
        }
        InvalidateTarget::Uid(uid) => {
            channel.directory.invalidate_uid(uid).await;
            let retired = channel.workers.retire_uid(uid).await;
            tracing::info!(
                uid,
                workers_retired = retired,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "admind invalidated a person's grants"
            );
            retired
        }
        InvalidateTarget::PublicName { name, bucket_id } => {
            channel.directory.invalidate_public_name(name).await;
            let retired = channel.workers.retire_public_bucket(bucket_id).await;
            tracing::info!(
                public_name = name,
                bucket_id,
                workers_retired = retired,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "admind invalidated a public name"
            );
            retired
        }
    };
    answer(StatusCode::OK, &InvalidateResponse { workers_retired })
}

/// One level of a directory, or the identity of a path, as the uid.
async fn browse_call(
    channel: &Channel,
    endpoint: &str,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let Some(browse) = &channel.browse else {
        return refused(CtlError::new(
            ErrorCode::Unavailable,
            "browsing is not configured on this proxy (workers.browse)",
        ));
    };

    let started = Instant::now();
    let (uid, root, answered) = if endpoint == channel::CHANNEL_LIST_PATH {
        let (uid, req) = match body::<UidListRequest>(req).await {
            Ok(r) => r.into_parts(),
            Err(e) => return refused(e),
        };
        let root = req.root.clone();
        (uid, root, browse.list(uid, req).await)
    } else {
        let (uid, purpose, req) = match body::<UidStatRequest>(req).await {
            Ok(r) => r.into_parts(),
            Err(e) => return refused(e),
        };
        let root = req.root.clone();
        (uid, root, browse.stat(uid, purpose, req).await)
    };

    let resp = match answered {
        Ok((status, body)) => json(status, body),
        Err(e) => refused(e),
    };
    tracing::info!(
        uid,
        root = %root,
        endpoint = %endpoint,
        status = resp.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "admind channel call"
    );
    resp
}

async fn body<Q: DeserializeOwned>(req: Request<Incoming>) -> std::result::Result<Q, CtlError> {
    let bytes = Limited::new(req.into_body(), REQUEST_MAX_BYTES)
        .collect()
        .await
        .map_err(|e| CtlError::new(ErrorCode::BadRequest, format!("reading the request: {e}")))?
        .to_bytes();
    serde_json::from_slice(&bytes)
        .map_err(|e| CtlError::new(ErrorCode::BadRequest, format!("malformed request: {e}")))
}

fn answer<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(body) => json(status, Bytes::from(body)),
        Err(e) => {
            tracing::error!(error = %e, "admind channel: answer not serializable");
            json(StatusCode::INTERNAL_SERVER_ERROR, Bytes::new())
        }
    }
}

fn json(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    resp
}

fn refused(e: CtlError) -> Response<Full<Bytes>> {
    json(e.code.status(), Bytes::from(serde_json::to_vec(&e).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use s32p_directory::{Resolved, UserDoc};

    use super::*;

    /// A directory that holds nothing and records what it was asked to forget.
    #[derive(Default)]
    struct Invalidated(std::sync::Mutex<Vec<String>>);

    #[async_trait]
    impl Directory for Invalidated {
        async fn user_by_access_key(&self, _access_key: &str) -> Result<Option<UserDoc>> {
            Ok(None)
        }

        async fn buckets_for_access_key(&self, _access_key: &str) -> Result<Resolved> {
            Ok(Resolved { views: vec![], shadowed: vec![] })
        }

        async fn public_bucket_by_name(
            &self,
            _name: &str,
        ) -> Result<Option<s32p_directory::PublicBucketView>> {
            Ok(None)
        }

        async fn invalidate_access_key(&self, access_key: &str) {
            self.0.lock().unwrap().push(access_key.to_string());
        }

        async fn invalidate_uid(&self, uid: u32) {
            self.0.lock().unwrap().push(format!("uid:{uid}"));
        }

        async fn invalidate_public_name(&self, name: &str) {
            self.0.lock().unwrap().push(format!("public:{name}"));
        }
    }

    fn channel_for(directory: Arc<dyn Directory>) -> Channel {
        let workers: crate::config::WorkersConfig = serde_yaml::from_str(
            "posix_root: /tmp/s32p-channel-unused\nlauncher:\n  path: /nonexistent/restricted-exec\n  pass_user_flag_if_root: false\nlifecycle:\n  idle_timeout_secs: 600\n  sweep_interval_secs: 10\nprofiles: {}\n",
        )
        .unwrap();
        let server: crate::config::ServerConfig = serde_yaml::from_str(
            "listen: 127.0.0.1:9000\npublic_scheme: http\nregion: us-east-1\n",
        )
        .unwrap();
        Channel {
            browse: None,
            workers: WorkerManager::new(
                workers,
                server,
                String::new(),
                Arc::clone(&directory),
                Default::default(),
            ),
            directory,
            usage: Arc::new(UsageCounts::new()),
            facts: ProxyFacts {
                endpoint:               None,
                region:                 "us-east-1".into(),
                propagation_secs:       120,
                public_sharing_enabled: false,
            },
        }
    }

    async fn answered<T: DeserializeOwned>(resp: Response<Full<Bytes>>) -> (StatusCode, T) {
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).expect("a JSON answer"))
    }

    #[tokio::test]
    async fn invalidating_a_key_drops_it_from_the_cache_and_reports_what_it_stopped() {
        let directory = Arc::new(Invalidated::default());
        let channel = channel_for(directory.clone());

        let request = InvalidateRequest::for_access_key("AKIA1");
        let (status, answer): (_, InvalidateResponse) =
            answered(invalidate(&channel, request).await).await;
        assert_eq!((status, answer.workers_retired), (StatusCode::OK, 0));
        assert_eq!(directory.0.lock().unwrap().as_slice(), ["AKIA1"]);

        let empty = InvalidateRequest::for_access_key("");
        let (status, error): (_, CtlError) = answered(invalidate(&channel, empty).await).await;
        assert_eq!((status, error.code), (StatusCode::BAD_REQUEST, ErrorCode::BadRequest));
        assert_eq!(directory.0.lock().unwrap().len(), 1, "an empty key drops nothing");
    }

    #[tokio::test]
    async fn invalidating_a_public_name_drops_its_cache_entry_and_names_the_bucket() {
        let directory = Arc::new(Invalidated::default());
        let channel = channel_for(directory.clone());

        let (status, answer): (_, InvalidateResponse) = answered(
            invalidate(&channel, InvalidateRequest::for_public_name("k3x9v2-data", "b1")).await,
        )
        .await;
        assert_eq!((status, answer.workers_retired), (StatusCode::OK, 0));
        assert_eq!(directory.0.lock().unwrap().as_slice(), ["public:k3x9v2-data"]);
    }

    #[tokio::test]
    async fn invalidating_a_person_reaches_the_directory_by_uid_and_nothing_else() {
        let directory = Arc::new(Invalidated::default());
        let channel = channel_for(directory.clone());

        let (status, answer): (_, InvalidateResponse) =
            answered(invalidate(&channel, InvalidateRequest::for_uid(1000)).await).await;
        assert_eq!((status, answer.workers_retired), (StatusCode::OK, 0));
        assert_eq!(directory.0.lock().unwrap().as_slice(), ["uid:1000"]);

        // Both, or neither: refused before anything is dropped.
        for bad in [
            InvalidateRequest {
                access_key:       Some("AKIA1".into()),
                uid:              Some(1000),
                public_name:      None,
                public_bucket_id: None,
            },
            InvalidateRequest {
                access_key:       None,
                uid:              None,
                public_name:      None,
                public_bucket_id: None,
            },
            // A public name without its bucket id, and the other way round.
            InvalidateRequest {
                access_key:       None,
                uid:              None,
                public_name:      Some("k3x9v2-data".into()),
                public_bucket_id: None,
            },
            InvalidateRequest {
                access_key:       None,
                uid:              None,
                public_name:      None,
                public_bucket_id: Some("b1".into()),
            },
        ] {
            let (status, error): (_, CtlError) = answered(invalidate(&channel, bad).await).await;
            assert_eq!((status, error.code), (StatusCode::BAD_REQUEST, ErrorCode::BadRequest));
        }
        assert_eq!(directory.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_usage_counts_are_drained_by_the_poll() {
        let channel = channel_for(Arc::new(Invalidated::default()));
        channel.usage.record("AKIA1");
        channel.usage.record("AKIA1");

        let first = channel.usage.drain();
        assert_eq!(first.keys.len(), 1);
        assert_eq!((first.keys[0].access_key.as_str(), first.keys[0].requests), ("AKIA1", 2));
        assert!(channel.usage.drain().keys.is_empty());
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("s32p-admind-channel-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cfg(socket: &Path, group: Option<&str>) -> AdmindChannelConfig {
        AdmindChannelConfig {
            socket: socket.to_str().unwrap().to_string(),
            group:  group.map(str::to_string),
        }
    }

    #[test]
    fn the_socket_is_bound_group_only_and_an_old_one_replaced() {
        let dir = scratch("bind");
        let socket = dir.join("run/admind.sock");

        let first = bind(&cfg(&socket, None)).unwrap();
        let meta = std::fs::metadata(&socket).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o777, 0o660);
        // Moved into place still listening, and the private directory is gone.
        std::os::unix::net::UnixStream::connect(&socket).unwrap();
        let entries: Vec<_> = std::fs::read_dir(dir.join("run"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, ["admind.sock"]);
        drop(first);

        // The socket file outlives its listener, and the next start replaces it.
        let own_gid = unsafe { libc::getegid() };
        let own_group = {
            let grp = unsafe { libc::getgrgid(own_gid) };
            assert!(!grp.is_null());
            unsafe { std::ffi::CStr::from_ptr((*grp).gr_name) }
                .to_str()
                .unwrap()
                .to_string()
        };
        let _second = bind(&cfg(&socket, Some(&own_group))).unwrap();
        assert_eq!(std::fs::metadata(&socket).unwrap().gid(), own_gid);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_in_the_way_or_an_unknown_group_stops_the_bind() {
        let dir = scratch("refuse");
        let file = dir.join("admind.sock");
        std::fs::write(&file, "not a socket").unwrap();
        assert!(bind(&cfg(&file, None)).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not a socket");

        let socket = dir.join("other.sock");
        let err = bind(&cfg(&socket, Some("s32p-no-such-group-x"))).unwrap_err();
        assert!(format!("{err:#}").contains("does not exist"), "{err:#}");
        // Nothing half-made is left: no socket, no private directory.
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, ["admind.sock"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_group_is_found_by_name() {
        assert_eq!(gid_for_group("root").unwrap(), Some(0));
        assert_eq!(gid_for_group("s32p-no-such-group-x").unwrap(), None);
    }
}
