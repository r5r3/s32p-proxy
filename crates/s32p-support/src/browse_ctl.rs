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
//! An entry's `uid` and `gid` carry the user and group *names* beside them when
//! they resolve. The worker has neither `/etc/passwd` nor `/etc/group` under
//! Landlock, so it asks the proxy over the NSS lookup socket
//! ([`crate::nss_proto`]), where one cache serves every worker.
//!
//! `s32p-admind` reaches the same two calls through the proxy's channel, which
//! wraps each in the `uid` to act as: [`crate::channel`].

use http::StatusCode;
use serde::{Deserialize, Serialize};

/// `POST` with a [`ListRequest`], answered by a [`ListResponse`].
pub const LIST_PATH: &str = "/_ctl/list";

/// `POST` with a [`StatRequest`], answered by a [`StatResponse`].
pub const STAT_PATH: &str = "/_ctl/stat";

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub is_dir: bool,
    pub uid:    u32,
    pub gid:    u32,
    /// The owner's user name, `None` when the uid resolves to no passwd entry
    /// or nothing could be asked. The uid is the identity; the name is for
    /// display, so a departed account's directory still lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner:  Option<String>,
    /// The group's name, `None` on the same terms as [`Meta::owner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group:  Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatResponse {
    pub dev:    u64,
    pub ino:    u64,
    pub uid:    u32,
    pub gid:    u32,
    /// The owner's user name, on the same terms as [`Meta::owner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner:  Option<String>,
    /// The group's name, on the same terms as [`Meta::owner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group:  Option<String>,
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
    /// The person may browse `root` but not register there: the root's grant is
    /// `browse`, and the call asked for what `browse_register` allows
    /// (companion §9.3).
    ///
    /// Produced by the proxy, never by a worker — a worker is staged from paths
    /// and knows nothing about grants. Distinct from [`Self::NoSuchRoot`] so
    /// that a proxy log tells "there is no such root of yours" from "that root
    /// is not one you may register in", which is the disagreement worth
    /// noticing: `admind` checks the same grant first, from an uncached read.
    NoRegisterGrant,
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
            Self::Forbidden | Self::PermissionDenied | Self::NoRegisterGrant => {
                StatusCode::FORBIDDEN
            }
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
    fn an_unreachable_link_carries_no_meta_on_the_wire() {
        let e = Entry { name: "out".into(), symlink: true, meta: None };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"name":"out","symlink":true}"#);
    }

    #[test]
    fn a_name_that_did_not_resolve_is_left_off_the_wire_and_reads_back_as_none() {
        let m = Meta {
            is_dir: true,
            uid:    1000,
            gid:    1000,
            owner:  Some("alice".into()),
            group:  None,
            mode:   0o755,
            size:   4096,
            mtime:  1,
        };
        let wire = serde_json::to_string(&m).unwrap();
        assert_eq!(
            wire,
            r#"{"is_dir":true,"uid":1000,"gid":1000,"owner":"alice","mode":493,"size":4096,"mtime":1}"#
        );
        assert_eq!(serde_json::from_str::<Meta>(&wire).unwrap(), m);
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
