//! Sharing a bucket: `GET`/`POST /v1/buckets/{id}/shares`,
//! `GET /v1/buckets/{id}/shares/check` and
//! `DELETE /v1/buckets/{id}/shares/{recipient}` (companion §4.4, phase 5).
//!
//! Every one of them is its owner's: a bucket that is not the caller's, and one
//! that does not exist, are `not_found` alike.

use std::{fmt, str::FromStr};

use s32p_directory::{
    AccessLevel,
    directory::layout::{validate_access_key, validate_group_name},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Whom a share is for, as a request and a response spell it:
/// `user:<username>`, `group:<group>`, and — only as a listing reports a grant
/// someone else wrote — `uid:<n>` for a person with no passwd entry and
/// `key:<access key>` for a retired access-key grant (companion §15 Q9).
///
/// A share is *made* to a user or a group only. The other two may be revoked,
/// so an owner can clear what an operator or a departure left behind.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Recipient {
    User(String),
    Group(String),
    Uid(u32),
    Key(String),
}

impl Recipient {
    /// Whether a share may be made to it — a person by name, or a group.
    pub fn can_be_shared_with(&self) -> bool {
        matches!(self, Self::User(_) | Self::Group(_))
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(name) => write!(f, "user:{name}"),
            Self::Group(name) => write!(f, "group:{name}"),
            Self::Uid(uid) => write!(f, "uid:{uid}"),
            Self::Key(key) => write!(f, "key:{key}"),
        }
    }
}

/// Why a string is not a [`Recipient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotARecipient;

impl fmt::Display for NotARecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected user:<name>, group:<name>, uid:<n> or key:<access key>")
    }
}

impl std::error::Error for NotARecipient {}

impl FromStr for Recipient {
    type Err = NotARecipient;

    /// The kind, a colon, and a value held to the charset its kind allows —
    /// a username or an access key to [`validate_access_key`], a group to
    /// [`validate_group_name`], a uid to the digits of a `u32`.
    ///
    /// **The charset is what keeps a recipient one path segment**, and it is
    /// checked here, in the contract, rather than left to the service: a
    /// recipient goes into a URL path (`DELETE …/shares/{recipient}`) and a
    /// query (`…/shares/check?to=…`), both of them signed. A value holding `?`
    /// would end the path and leave the service acting on the part before it —
    /// withdrawing somebody else's grant — and one holding `/` or `..` would
    /// address another route or break the signature outright. None of those
    /// characters can be in a username, a group or a key, so refusing them
    /// costs nothing real.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (kind, value) = s.split_once(':').ok_or(NotARecipient)?;
        let named = |ok: bool, r| if ok { Ok(r) } else { Err(NotARecipient) };
        match kind {
            "user" => named(validate_access_key(value).is_ok(), Self::User(value.to_string())),
            "group" => named(validate_group_name(value).is_ok(), Self::Group(value.to_string())),
            "uid" => value.parse().map(Self::Uid).map_err(|_| NotARecipient),
            "key" => named(validate_access_key(value).is_ok(), Self::Key(value.to_string())),
            _ => Err(NotARecipient),
        }
    }
}

impl Serialize for Recipient {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Recipient {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One grant on a bucket, as its owner sees it. The owner's own grant is not
/// listed: it is not a share, and withdrawing it would lock them out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEntry {
    pub to:         Recipient,
    pub access:     AccessLevel,
    /// The name the recipient is offered, when one was chosen; otherwise they
    /// are offered the bucket's own name. A recipient's alias or a name they
    /// already use may still keep it from them (companion §4.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_as:   Option<String>,
    /// When the grant was made, unix seconds. Kept across a re-share: the age is
    /// what decides a contested name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

/// `GET /v1/buckets/{id}/shares`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharesResponse {
    pub shares: Vec<ShareEntry>,
}

/// `POST /v1/buckets/{id}/shares`, signed with a portal token.
///
/// Add-or-replace for that recipient: sharing again changes the access or the
/// name and keeps the grant's age. `share_as` absent means the bucket's own name
/// for a person and `<group>-<name>` for a group (companion §4.3) — the same
/// default [`ShareCheckResponse::name`] reports.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRequest {
    pub to:       Recipient,
    pub access:   AccessLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_as: Option<String>,
    /// Sharing is how a bucket's reach widens, so it is authorised as a change
    /// to a credential is (companion §8.6 measure 4). Absent, a password the
    /// web UI's session confirmed a moment ago stands in (design note
    /// 2026-12-09); with neither, the answer is
    /// [`crate::ErrorCode::PasswordRequired`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl fmt::Debug for ShareRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareRequest")
            .field("to", &self.to)
            .field("access", &self.access)
            .field("share_as", &self.share_as)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// `GET /v1/buckets/{id}/shares/check`: would a share to `to` reach them under
/// `name`? `name` absent asks about the default [`ShareRequest`] would use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareCheckQuery {
    pub to:   Recipient,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The answer to a [`ShareCheckQuery`] (companion §4.4): availability and at
/// most one suggestion — never the recipient's names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCheckResponse {
    /// The name that was checked: the one asked about, or the default.
    pub name:       String,
    /// Whether the recipient has no other bucket under it. Not a reservation:
    /// the share checks again when it is made.
    pub available:  bool,
    /// A name that is free, when `name` is not and one could be made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

/// `POST /v1/buckets/{id}/shares`: the grant as it now stands, and when the
/// recipient will see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareResult {
    pub share:               ShareEntry,
    /// Seconds until the recipient's requests see the share: `0` when the
    /// proxy confirmed it had dropped what it held for them, which it does for
    /// a person; the site's `sharing.group_propagation_secs` for a group, whose
    /// members this service does not know, and for a person when the proxy
    /// could not be told (companion §6.3). An upper bound, not a schedule.
    pub visible_within_secs: u32,
}

/// `DELETE /v1/buckets/{id}/shares/{recipient}`: the grant that was withdrawn,
/// and when it stops being served — as [`ShareResult::visible_within_secs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedShare {
    pub to:                  Recipient,
    pub visible_within_secs: u32,
}

/// `PUT /v1/aliases/{bucket_id}`: the caller's own name for a bucket shared
/// with them (companion §4.2 rank 1). It outranks every name a share offers,
/// and yields only to the caller's own buckets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasRequest {
    pub name: String,
}

/// The answer to `PUT` and `DELETE /v1/aliases/{bucket_id}`: the bucket, the
/// name it is now seen under by the caller — the alias, or after a `DELETE`
/// whatever name it falls back to is resolved on the next listing, so `None` —
/// and when their keys see it, as [`ShareResult::visible_within_secs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasResult {
    pub bucket_id:           String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name:                Option<String>,
    pub visible_within_secs: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recipient_is_one_spelling_on_the_wire() {
        for (wire, parsed) in [
            ("user:alice", Recipient::User("alice".into())),
            ("group:physics", Recipient::Group("physics".into())),
            ("uid:4242", Recipient::Uid(4242)),
            ("key:AKIA1", Recipient::Key("AKIA1".into())),
        ] {
            assert_eq!(wire.parse::<Recipient>(), Ok(parsed.clone()), "{wire}");
            assert_eq!(parsed.to_string(), wire);
            assert_eq!(serde_json::to_string(&parsed).unwrap(), format!("\"{wire}\""));
        }
        assert!(Recipient::User("a".into()).can_be_shared_with());
        assert!(Recipient::Group("g".into()).can_be_shared_with());
        assert!(!Recipient::Uid(1).can_be_shared_with());
        assert!(!Recipient::Key("k".into()).can_be_shared_with());
    }

    #[test]
    fn anything_else_is_not_a_recipient() {
        for bad in [
            "alice",
            "user:",
            "user:a/b",
            "uid:alice",
            "team:x",
            ":alice",
            "",
            // A value that would not stay in its path segment or its query
            // parameter: the `?` case withdrew another person's grant.
            "user:bob?evil",
            "user:../../credentials",
            "user:a b",
            "user:a%2Fb",
            "user:a#b",
            "user:a&b=c",
            "group:lab x",
            "group:a/b",
            "key:AKIA?x",
        ] {
            assert!(bad.parse::<Recipient>().is_err(), "{bad:?}");
        }
        // The spellings a real site uses are still recipients.
        for good in ["user:robert.redl", "user:first_last", "group:domain-users", "key:ALICEKEY"] {
            assert!(good.parse::<Recipient>().is_ok(), "{good}");
        }
        assert!(serde_json::from_str::<Recipient>(r#""someone""#).is_err());
    }

    #[test]
    fn a_share_request_never_prints_its_password() {
        let r = ShareRequest {
            to:       Recipient::User("bob".into()),
            access:   AccessLevel::ReadOnly,
            share_as: None,
            password: Some("hunter2".into()),
        };
        assert!(!format!("{r:?}").contains("hunter2"));
        // And a field it does not know is refused, not ignored.
        assert!(
            serde_json::from_str::<ShareRequest>(
                r#"{"to":"user:bob","access":"read_only","password":"p","scope":"all"}"#
            )
            .is_err()
        );
    }
}
