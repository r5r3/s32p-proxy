//! Wire types of a browse worker's control API.
//!
//! A gateway started with `S32P_BROWSE_ONLY=1` serves no S3 at all. The proxy
//! asks it, over the worker's Unix socket, about the directories beneath the
//! browse roots staged for it: [`LIST_PATH`] returns one directory level,
//! [`STAT_PATH`] the identity of one path. Requests and answers are JSON; a
//! refused call answers with [`ErrorCode::status`] and a [`CtlError`] body.
//!
//! Every request names its directory by `root`, the name of a browse root in
//! the worker's staged set, and `path`, `/`-separated components beneath it,
//! empty for the root itself. A component may not be `.` or `..`.
//!
//! `s32p-admind` reaches the same two calls through the proxy's channel, a
//! Unix socket of the proxy's own: [`CHANNEL_LIST_PATH`] and
//! [`CHANNEL_STAT_PATH`] take the request with the `uid` to act as, and answer
//! as the worker does, or with the proxy's refusal in a [`CtlError`].

use http::StatusCode;
use serde::{Deserialize, Serialize};

/// `POST` with a [`ListRequest`], answered by a [`ListResponse`].
pub const LIST_PATH: &str = "/_ctl/list";

/// `POST` with a [`StatRequest`], answered by a [`StatResponse`].
pub const STAT_PATH: &str = "/_ctl/stat";

/// The proxy's channel: `POST` with a [`UidListRequest`], answered as
/// [`LIST_PATH`] is.
pub const CHANNEL_LIST_PATH: &str = "/v1/browse/list";

/// The proxy's channel: `POST` with a [`UidStatRequest`], answered as
/// [`STAT_PATH`] is.
pub const CHANNEL_STAT_PATH: &str = "/v1/browse/stat";

/// The most entries one page holds, and the page size when a request names none.
pub const MAX_PAGE: usize = 1000;

/// One directory level, in byte order of the names, a page at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {
    pub root:  String,
    #[serde(default)]
    pub path:  String,
    /// The previous page's [`ListResponse::next`]: the page starts after this name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// At most this many entries, at least 1; more than [`MAX_PAGE`] is taken
    /// as [`MAX_PAGE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResponse {
    pub entries: Vec<Entry>,
    /// Present when entries follow this page: pass it back as `after`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next:    Option<String>,
}

/// One name in a listed directory. A name that is not UTF-8 is left out: it
/// could be neither shown nor sent back as part of a `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name:    String,
    /// The entry is a symbolic link, and its `meta` is its target's, shown only
    /// when the target resolves inside the same root.
    pub symlink: bool,
    /// `None` when nothing may be said: a link leading outside the root, to
    /// nothing or round a loop, or an entry that could not be examined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta:    Option<Meta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub is_dir: bool,
    pub uid:    u32,
    pub gid:    u32,
    /// Permission bits, `st_mode & 0o7777`.
    pub mode:   u32,
    pub size:   u64,
    /// Seconds since the epoch.
    pub mtime:  i64,
}

/// The identity of one path, following no symbolic link anywhere on it: the
/// check before a registration, since a link can be pointed elsewhere after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatRequest {
    pub root: String,
    #[serde(default)]
    pub path: String,
}

/// A [`ListRequest`] on the proxy's channel, made as the person with `uid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UidListRequest {
    pub uid:   u32,
    pub root:  String,
    #[serde(default)]
    pub path:  String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl UidListRequest {
    pub fn into_parts(self) -> (u32, ListRequest) {
        let Self { uid, root, path, after, limit } = self;
        (uid, ListRequest { root, path, after, limit })
    }
}

/// A [`StatRequest`] on the proxy's channel, made as the person with `uid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UidStatRequest {
    pub uid:  u32,
    pub root: String,
    #[serde(default)]
    pub path: String,
}

impl UidStatRequest {
    pub fn into_parts(self) -> (u32, StatRequest) {
        let Self { uid, root, path } = self;
        (uid, StatRequest { root, path })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatResponse {
    pub dev:    u64,
    pub ino:    u64,
    pub uid:    u32,
    pub gid:    u32,
    /// Permission bits, `st_mode & 0o7777`.
    pub mode:   u32,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The body, the root's name or a component of the path is malformed.
    BadRequest,
    /// The caller is not the proxy that started the worker, or the proxy
    /// refuses to act as the uid (0).
    Forbidden,
    /// The control paths take `POST` only.
    MethodNotAllowed,
    /// `root` names no browse root the person holds a grant on.
    NoSuchRoot,
    /// Nothing exists at `path`, or on the channel, no such endpoint.
    NotFound,
    /// `path` is not a directory, or passes something that is not one.
    NotADirectory,
    /// `path` passes a symbolic link where none may be: anywhere for a stat;
    /// for a listing, links looping or changed while the worker opened it.
    Symlink,
    /// `path` leads outside the root through a symbolic link.
    OutsideRoot,
    /// The worker's user may not open or examine `path`.
    PermissionDenied,
    /// The directory holds more entries than the worker lists
    /// (`browse.max_entries`).
    TooLarge,
    /// The uid has no passwd entry on the proxy's host.
    UnknownUser,
    /// Every browse worker the proxy may run is in use
    /// (`workers.browse.max_active`); one frees up when it idles out.
    Busy,
    /// Browsing is not configured, the directory could not be read, or the
    /// browse worker could not be started or did not answer.
    Unavailable,
    /// Anything else; the message says what.
    Internal,
}

impl ErrorCode {
    pub fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Forbidden | Self::PermissionDenied => StatusCode::FORBIDDEN,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::NoSuchRoot | Self::NotFound | Self::UnknownUser => StatusCode::NOT_FOUND,
            Self::Busy | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotADirectory | Self::Symlink | Self::OutsideRoot => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlError {
    pub code:    ErrorCode,
    pub message: String,
}

impl CtlError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_request_needs_only_a_root_and_refuses_unknown_fields() {
        let r: ListRequest = serde_json::from_str(r#"{"root":"home"}"#).unwrap();
        assert_eq!(
            r,
            ListRequest { root: "home".into(), path: "".into(), after: None, limit: None }
        );
        assert!(
            serde_json::from_str::<ListRequest>(r#"{"root":"home","recursive":true}"#).is_err()
        );
        assert!(serde_json::from_str::<StatRequest>(r#"{"root":"home","follow":true}"#).is_err());
    }

    #[test]
    fn a_channel_request_carries_the_uid_beside_the_workers_request() {
        let r: UidListRequest =
            serde_json::from_str(r#"{"uid":1000,"root":"home","path":"a","limit":5}"#).unwrap();
        assert_eq!(
            r.into_parts(),
            (
                1000,
                ListRequest {
                    root:  "home".into(),
                    path:  "a".into(),
                    after: None,
                    limit: Some(5),
                }
            )
        );
        let s: UidStatRequest = serde_json::from_str(r#"{"uid":7,"root":"home"}"#).unwrap();
        assert_eq!(s.into_parts(), (7, StatRequest { root: "home".into(), path: "".into() }));
        assert!(serde_json::from_str::<UidListRequest>(r#"{"root":"home"}"#).is_err());
        assert!(serde_json::from_str::<UidStatRequest>(r#"{"uid":7,"root":"h","as":0}"#).is_err());
        assert_eq!(ErrorCode::Busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_string(&ErrorCode::UnknownUser).unwrap(), r#""unknown_user""#);
    }

    #[test]
    fn an_unreachable_link_carries_no_meta_on_the_wire() {
        let e = Entry { name: "out".into(), symlink: true, meta: None };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"name":"out","symlink":true}"#);
    }

    #[test]
    fn error_codes_are_snake_case_with_their_status() {
        let e = CtlError::new(ErrorCode::NoSuchRoot, "no browse root \"x\"");
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"code":"no_such_root","message":"no browse root \"x\""}"#
        );
        assert_eq!(ErrorCode::NoSuchRoot.status(), StatusCode::NOT_FOUND);
        assert_eq!(ErrorCode::OutsideRoot.status(), StatusCode::CONFLICT);
        assert_eq!(ErrorCode::Forbidden.status(), StatusCode::FORBIDDEN);
    }
}
