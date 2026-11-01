//! Wire types of the proxy↔`admind` channel.
//!
//! `admind` reaches the proxy over a Unix socket of the proxy's own, `0660`
//! with `admind`'s group. Every call is a `POST` carrying JSON; a refused one
//! answers with [`ErrorCode::status`] and a [`CtlError`] body.
//!
//! - [`CHANNEL_LIST_PATH`] and [`CHANNEL_STAT_PATH`] carry a
//!   [`crate::browse_ctl`] request together with the `uid` to act as, and
//!   answer as that uid's browse worker does. A stat also says **why** it is
//!   asked ([`StatPurpose`]), because the two purposes need different grants on
//!   the root.
//! - [`CHANNEL_INVALIDATE_PATH`] drops what the proxy holds for one access
//!   key, so a key `admind` has just created, rotated, deleted or rescoped
//!   takes effect at once instead of after the cache's TTL.
//! - [`CHANNEL_USAGE_PATH`] hands over what the proxy counted since the last
//!   call, for `admind` to write as `last_used_at`. It **drains** what it
//!   reports — hence a `POST`, and hence at most one poller.
//! - [`CHANNEL_FACTS_PATH`] answers the three deployment facts the proxy holds
//!   and nothing else in the system does ([`ProxyFacts`]). Static for the
//!   proxy's lifetime, so `admind` caches the answer rather than asking again
//!   per request.

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use crate::browse_ctl::{CtlError, ErrorCode};
use crate::browse_ctl::{ListRequest, StatRequest, StatResponse};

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

/// `POST` with no body, answered by [`ProxyFacts`].
pub const CHANNEL_FACTS_PATH: &str = "/v1/facts";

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

/// Why a path is being stat'ed, which decides the grant the proxy requires on
/// the root (companion §9.3).
///
/// On the wire so that the requirement is stated rather than inferred from the
/// endpoint: one call answers both purposes, and a proxy must not have to guess
/// which one it is serving.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatPurpose {
    /// Show what a path is. Any grant on the root is enough: a listing already
    /// reports the same fields for every entry it returns, so this adds only
    /// `dev` and `ino` to what browsing gives.
    #[default]
    Show,
    /// The ownership proof in front of a registration (companion §7.2), which
    /// needs `browse_register` on the root.
    Register,
}

impl StatPurpose {
    /// Whether this is the default, so it is left off the wire.
    pub fn is_show(&self) -> bool {
        matches!(self, Self::Show)
    }
}

/// A [`StatRequest`] on the channel, made as the person with `uid`.
///
/// `purpose` is absent on the wire unless it is [`StatPurpose::Register`], so a
/// request from an older `admind` reads as a plain stat. The other direction
/// **fails closed** and by construction: `deny_unknown_fields` makes a proxy
/// that predates the field refuse a registration stat as `bad_request` rather
/// than answer it without checking the grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UidStatRequest {
    pub uid:     u32,
    pub root:    String,
    #[serde(default)]
    pub path:    String,
    #[serde(default, skip_serializing_if = "StatPurpose::is_show")]
    pub purpose: StatPurpose,
}

impl UidStatRequest {
    pub fn into_parts(self) -> (u32, StatPurpose, StatRequest) {
        let Self { uid, root, path, purpose } = self;
        (uid, purpose, StatRequest { root, path })
    }
}

/// A [`StatResponse`] on the channel, with the absolute path it was taken on.
///
/// The path is the **proxy's** to compose, not the worker's: it is what a
/// registration stores (companion §7.2), and a worker runs as the person, so a
/// path it claimed would be a path the person chose. The proxy has both halves
/// — the root's path as it resolved it when staging the worker, and the
/// request's own path beneath it.
///
/// Answered by the channel only. A worker's own socket answers a bare
/// [`StatResponse`]: it is staged with paths and does not know what they are
/// called outside its root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidStatResponse {
    /// The absolute path that was stat'ed.
    ///
    /// **No component of it is a symbolic link**: the root's part is the
    /// resolved path the worker was staged with, and the rest was resolved
    /// under `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`. So the path a
    /// registration stores is the directory whose ownership was just proven,
    /// and the Landlock rule a data worker builds from it later is built on
    /// that same directory (§7.3) rather than on wherever a link then pointed.
    ///
    /// It may be spelled differently from the `data_path` a listing shows,
    /// which is composed from the root's path as the *directory* holds it —
    /// that one is for the person to recognise, this one is for storing.
    pub data_path: String,
    #[serde(flatten)]
    pub stat:      StatResponse,
}

/// What `admind` has just changed: one key it wrote or deleted, or the grants
/// of one person — a share made to them or withdrawn from them, which changes
/// what every key of theirs sees. Exactly one of the two.
///
/// Two optional fields rather than an enum, so that the form every earlier
/// `admind` sends, `{"access_key": …}`, is still this type's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key:       Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid:              Option<u32>,
    /// A public name whose cached resolution is stale (companion §17.4), sent
    /// with the `public_bucket_id` of the worker(s) to retire. Sent by a
    /// publish, rotation, suffix change or unpublish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_name:      Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_bucket_id: Option<String>,
}

/// What an [`InvalidateRequest`] names, once it is known to name one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidateTarget<'a> {
    AccessKey(&'a str),
    Uid(u32),
    PublicName { name: &'a str, bucket_id: &'a str },
}

impl InvalidateRequest {
    pub fn for_access_key(access_key: &str) -> Self {
        Self {
            access_key:       Some(access_key.to_string()),
            uid:              None,
            public_name:      None,
            public_bucket_id: None,
        }
    }

    pub fn for_uid(uid: u32) -> Self {
        Self {
            access_key:       None,
            uid:              Some(uid),
            public_name:      None,
            public_bucket_id: None,
        }
    }

    pub fn for_public_name(name: &str, bucket_id: &str) -> Self {
        Self {
            access_key:       None,
            uid:              None,
            public_name:      Some(name.to_string()),
            public_bucket_id: Some(bucket_id.to_string()),
        }
    }

    /// The one thing this names, or why it names none. An empty key names
    /// nothing: invalidating it would do nothing, and silently.
    pub fn target(&self) -> Result<InvalidateTarget<'_>, &'static str> {
        match (self.access_key.as_deref(), self.uid, self.public_name.as_deref()) {
            (Some(""), None, None) => Err("access_key must not be empty"),
            (Some(key), None, None) => Ok(InvalidateTarget::AccessKey(key)),
            (None, Some(uid), None) => Ok(InvalidateTarget::Uid(uid)),
            (None, None, Some(name)) => match self.public_bucket_id.as_deref() {
                _ if name.is_empty() => Err("public_name must not be empty"),
                Some("") | None => Err("a public name needs its bucket id"),
                Some(bucket_id) => Ok(InvalidateTarget::PublicName { name, bucket_id }),
            },
            _ => Err("name one of access_key, uid, public_name"),
        }
    }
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
        // A stat from an `admind` that predates `purpose` is a plain one.
        let s: UidStatRequest = serde_json::from_str(r#"{"uid":7,"root":"home"}"#).unwrap();
        assert_eq!(
            s.into_parts(),
            (7, StatPurpose::Show, StatRequest { root: "home".into(), path: "".into() })
        );
        assert!(serde_json::from_str::<UidListRequest>(r#"{"root":"home"}"#).is_err());
        assert!(serde_json::from_str::<UidStatRequest>(r#"{"uid":7,"root":"h","as":0}"#).is_err());
        assert_eq!(ErrorCode::Busy.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(serde_json::to_string(&ErrorCode::UnknownUser).unwrap(), r#""unknown_user""#);
    }

    #[test]
    fn a_stat_says_why_it_is_asked_and_says_nothing_when_it_is_a_plain_one() {
        let plain = UidStatRequest {
            uid:     7,
            root:    "home".into(),
            path:    "a".into(),
            purpose: StatPurpose::Show,
        };
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"uid":7,"root":"home","path":"a"}"#,
            "the default is left off, so an older proxy sees the request it knows"
        );

        let register = UidStatRequest { purpose: StatPurpose::Register, ..plain };
        let wire = serde_json::to_string(&register).unwrap();
        assert_eq!(wire, r#"{"uid":7,"root":"home","path":"a","purpose":"register"}"#);
        assert_eq!(serde_json::from_str::<UidStatRequest>(&wire).unwrap(), register);
        assert_eq!(register.into_parts().1, StatPurpose::Register);

        // And a purpose this build does not know is refused, not taken for the
        // default: the grant to require would be a guess.
        assert!(
            serde_json::from_str::<UidStatRequest>(r#"{"uid":7,"root":"h","purpose":"share"}"#)
                .is_err()
        );
    }

    #[test]
    fn a_stat_answer_carries_the_path_it_was_taken_on_beside_the_workers_fields() {
        let answer = UidStatResponse {
            data_path: "/mnt/lustre/scratch/alice/runs".into(),
            stat:      StatResponse {
                dev:    42,
                ino:    7,
                uid:    1000,
                gid:    2000,
                owner:  Some("alice".into()),
                group:  None,
                mode:   0o750,
                is_dir: true,
            },
        };
        let wire = serde_json::to_string(&answer).unwrap();
        // Flat, so a reader of the answer sees one object and not two.
        assert_eq!(
            wire,
            r#"{"data_path":"/mnt/lustre/scratch/alice/runs","dev":42,"ino":7,"uid":1000,"gid":2000,"owner":"alice","mode":488,"is_dir":true}"#
        );
        assert_eq!(serde_json::from_str::<UidStatResponse>(&wire).unwrap(), answer);
    }

    #[test]
    fn invalidation_names_one_key_and_usage_reports_what_was_counted() {
        // The form every earlier `admind` sends is still understood, and is
        // still what a key's invalidation is written as.
        let r: InvalidateRequest = serde_json::from_str(r#"{"access_key":"AKIA1"}"#).unwrap();
        assert_eq!(r.target(), Ok(InvalidateTarget::AccessKey("AKIA1")));
        assert_eq!(
            serde_json::to_string(&InvalidateRequest::for_access_key("AKIA1")).unwrap(),
            r#"{"access_key":"AKIA1"}"#
        );

        let r: InvalidateRequest = serde_json::from_str(r#"{"uid":7}"#).unwrap();
        assert_eq!(r.target(), Ok(InvalidateTarget::Uid(7)));
        assert_eq!(serde_json::to_string(&InvalidateRequest::for_uid(7)).unwrap(), r#"{"uid":7}"#);

        for nothing in [r#"{}"#, r#"{"access_key":"AKIA1","uid":7}"#, r#"{"access_key":""}"#] {
            let r: InvalidateRequest = serde_json::from_str(nothing).unwrap();
            assert!(r.target().is_err(), "{nothing}");
        }
        assert!(serde_json::from_str::<InvalidateRequest>(r#"{"group":"physics"}"#).is_err());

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

/// What the proxy knows about the deployment that nothing else does.
///
/// All three end up in front of a person: two in the client configuration the
/// "secret issued" view pastes, and one in the sentence that says when a
/// registration or a share will be visible. They change when the proxy
/// restarts and not otherwise, which is what lets `admind` hold the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFacts {
    /// How S3 clients reach this proxy, if an operator has said.
    ///
    /// **`server.listen` is not this and must never be sent as if it were.**
    /// That is a bind address — commonly `0.0.0.0:9000` — and behind TLS
    /// termination, a load balancer or a DNS alias the public URL matches
    /// nothing the proxy holds. So this is `server.public_endpoint`, written
    /// by the operator or left out; left out, the portal says it does not know
    /// rather than printing an address that looks ready and fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint:               Option<String>,
    /// `server.region` — what a client signs for.
    pub region:                 String,
    /// How long a change the proxy is not told about takes to reach it: the
    /// directory cache's TTL for buckets plus the reconciler's interval and its
    /// grace. `admind` configures the same figure as a fallback for where there
    /// is no channel, and prefers this one.
    pub propagation_secs:       u32,
    /// Whether this proxy serves published buckets anonymously at all
    /// (`public_sharing.enabled`, companion §17.7). The proxy enforces its own
    /// copy; `admind` reads this one so it can refuse to serve the publish
    /// routes when the switch is off. Documents from before the field read as
    /// `false`.
    #[serde(default)]
    pub public_sharing_enabled: bool,
}
