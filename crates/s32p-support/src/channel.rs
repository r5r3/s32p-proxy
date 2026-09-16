//! Wire types of the proxy↔`admind` channel.
//!
//! `admind` reaches the proxy over a Unix socket of the proxy's own, `0660`
//! with `admind`'s group. Every call is a `POST` carrying JSON; a refused one
//! answers with [`ErrorCode::status`] and a [`CtlError`] body.
//!
//! - [`CHANNEL_LIST_PATH`] and [`CHANNEL_STAT_PATH`] carry a
//!   [`crate::browse_ctl`] request together with the `uid` to act as, and
//!   answer as that uid's browse worker does.
//! - [`CHANNEL_INVALIDATE_PATH`] drops what the proxy holds for one access
//!   key, so a key `admind` has just created, rotated, deleted or rescoped
//!   takes effect at once instead of after the cache's TTL.
//! - [`CHANNEL_USAGE_PATH`] hands over what the proxy counted since the last
//!   call, for `admind` to write as `last_used_at`. It **drains** what it
//!   reports — hence a `POST`, and hence at most one poller.

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use crate::browse_ctl::{CtlError, ErrorCode};
use crate::browse_ctl::{ListRequest, StatRequest};

/// How long the proxy may spend starting a uid's browse worker before it asks
/// it anything.
///
/// Here rather than in the proxy because `admind` has to know it: the two
/// constants below are what a browse call may cost, and a caller whose own
/// deadline is shorter abandons calls the proxy is still going to answer.
pub const BROWSE_WORKER_START: Duration = Duration::from_secs(20);

/// How long one call to a running browse worker may take — a large directory on
/// a slow filesystem included.
pub const BROWSE_WORKER_CALL: Duration = Duration::from_secs(60);

/// What one browse call may cost the proxy in the worst case: starting the
/// worker, and then the call.
///
/// `admind`'s own deadline for a browse call is derived from this and is
/// strictly longer, so a cold worker on a loaded host does not lose the first
/// call (`s32p-admind`'s `proxy_channel::BROWSE_TIMEOUT`).
pub const BROWSE_WORKER_WORST_CASE: Duration =
    Duration::from_secs(BROWSE_WORKER_START.as_secs() + BROWSE_WORKER_CALL.as_secs());

/// `POST` with a [`UidListRequest`], answered as [`crate::browse_ctl::LIST_PATH`] is.
pub const CHANNEL_LIST_PATH: &str = "/v1/browse/list";

/// `POST` with a [`UidStatRequest`], answered as [`crate::browse_ctl::STAT_PATH`] is.
pub const CHANNEL_STAT_PATH: &str = "/v1/browse/stat";

/// `POST` with an [`InvalidateRequest`], answered by an [`InvalidateResponse`].
pub const CHANNEL_INVALIDATE_PATH: &str = "/v1/invalidate";

/// `POST` with no body, answered by a [`UsageReport`].
pub const CHANNEL_USAGE_PATH: &str = "/v1/usage";

/// A [`ListRequest`] on the channel, made as the person with `uid`.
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

/// A [`StatRequest`] on the channel, made as the person with `uid`.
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

/// The key `admind` has just written, or deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidateRequest {
    pub access_key: String,
}

/// What the call cost: the cached documents are gone either way, and a worker
/// still running with the old credential was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidateResponse {
    pub workers_retired: usize,
}

/// What one key was used for since the last [`CHANNEL_USAGE_PATH`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyUsage {
    pub access_key:   String,
    /// Requests served for it, at least one.
    pub requests:     u64,
    /// When the last of them was served, unix seconds.
    pub last_used_at: i64,
}

/// Usage since the last call, in no particular order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageReport {
    pub keys:    Vec<KeyUsage>,
    /// Requests the proxy could not attribute because its table was full.
    /// Usage is not accounting: it counts them here rather than growing.
    #[serde(default)]
    pub dropped: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(ErrorCode::Busy.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_string(&ErrorCode::UnknownUser).unwrap(), r#""unknown_user""#);
    }

    #[test]
    fn invalidation_names_one_key_and_usage_reports_what_was_counted() {
        let r: InvalidateRequest = serde_json::from_str(r#"{"access_key":"AKIA1"}"#).unwrap();
        assert_eq!(r.access_key, "AKIA1");
        assert!(serde_json::from_str::<InvalidateRequest>(r#"{"uid":7}"#).is_err());

        let report = UsageReport {
            keys:    vec![KeyUsage {
                access_key:   "AKIA1".into(),
                requests:     3,
                last_used_at: 1_700_000_000,
            }],
            dropped: 0,
        };
        let wire = serde_json::to_string(&report).unwrap();
        assert_eq!(
            wire,
            r#"{"keys":[{"access_key":"AKIA1","requests":3,"last_used_at":1700000000}],"dropped":0}"#
        );
        assert_eq!(serde_json::from_str::<UsageReport>(&wire).unwrap(), report);
        // An older proxy reporting no `dropped` still parses.
        assert_eq!(serde_json::from_str::<UsageReport>(r#"{"keys":[]}"#).unwrap().dropped, 0);
    }
}
