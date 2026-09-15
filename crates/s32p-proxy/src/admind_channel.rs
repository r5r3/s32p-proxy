//! The proxy's channel for `s32p-admind`: HTTP over a Unix socket.
//!
//! `admind` has verified a person's portal token and resolved their uid. It asks
//! here for what only a process running as that person may learn, one level of
//! a directory or the identity of a path, and the proxy answers through the
//! uid's browse worker ([`crate::browse_workers`]). A request carries a uid,
//! never a credential, and nothing on this socket reaches the S3 listener.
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
use s32p_support::browse_ctl::{self, CtlError, ErrorCode, UidListRequest, UidStatRequest};
use serde::de::DeserializeOwned;
use tokio::net::UnixListener;

use crate::{browse_workers::BrowseWorkers, config::AdmindChannelConfig};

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

/// Serves the channel once the server runs, and stops the browse workers when it
/// shuts down gracefully.
pub struct AdmindChannelService {
    listener: Mutex<Option<std::os::unix::net::UnixListener>>,
    socket:   PathBuf,
    browse:   Option<Arc<BrowseWorkers>>,
}

impl AdmindChannelService {
    pub fn new(
        listener: std::os::unix::net::UnixListener,
        socket: PathBuf,
        browse: Option<Arc<BrowseWorkers>>,
    ) -> Self {
        Self { listener: Mutex::new(Some(listener)), socket, browse }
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
        if let Some(browse) = &self.browse {
            browse.start_sweeper();
        }

        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let browse = self.browse.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                let browse = browse.clone();
                                async move { Ok::<_, Infallible>(handle(req, browse.as_ref()).await) }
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

        if let Some(browse) = &self.browse {
            browse.shutdown().await;
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn handle(
    req: Request<Incoming>,
    browse: Option<&Arc<BrowseWorkers>>,
) -> Response<Full<Bytes>> {
    let endpoint = req.uri().path().to_owned();
    if endpoint != browse_ctl::CHANNEL_LIST_PATH && endpoint != browse_ctl::CHANNEL_STAT_PATH {
        return refused(CtlError::new(ErrorCode::NotFound, format!("no endpoint {endpoint:?}")));
    }
    if req.method() != Method::POST {
        return refused(CtlError::new(
            ErrorCode::MethodNotAllowed,
            "the browse endpoints take POST",
        ));
    }
    let Some(browse) = browse else {
        return refused(CtlError::new(
            ErrorCode::Unavailable,
            "browsing is not configured on this proxy (workers.browse)",
        ));
    };

    let started = Instant::now();
    let (uid, root, answer) = if endpoint == browse_ctl::CHANNEL_LIST_PATH {
        let (uid, req) = match body::<UidListRequest>(req).await {
            Ok(r) => r.into_parts(),
            Err(e) => return refused(e),
        };
        let root = req.root.clone();
        (uid, root, browse.list(uid, req).await)
    } else {
        let (uid, req) = match body::<UidStatRequest>(req).await {
            Ok(r) => r.into_parts(),
            Err(e) => return refused(e),
        };
        let root = req.root.clone();
        (uid, root, browse.stat(uid, req).await)
    };

    let resp = match answer {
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

    use super::*;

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
