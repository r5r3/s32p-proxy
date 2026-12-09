//! `/v1/credentials`: a person's long-term keys (companion §10.6).
//!
//! Listing is a read any of the caller's credentials may sign, and never carries
//! a secret. Creating and rotating a key carry the password again, and so does
//! widening a key's scope; every change must be signed with a portal token
//! (§8.6 measure 4). Deleting a key only takes reach away, and needs no
//! password. The responses to
//! creating and rotating are the only ones on this API that carry a long-term
//! key's secret, and they carry it once.

use std::fmt;

use s32p_directory::UserDoc;
use serde::{Deserialize, Serialize};

/// One of the caller's keys, as the profile page and `s32p keys` show it. Never
/// its secret: the type has no field for one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    pub access_key:              String,
    /// When the key was created, in seconds since the Unix epoch. Absent for a
    /// key created before the date was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_epoch_secs:   Option<i64>,
    /// When its secret last changed. Absent if it has not since it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at_epoch_secs:   Option<i64>,
    /// When a request last used it. Absent while nothing has, and up to an hour
    /// behind: the proxy counts usage and `admind` writes it at most hourly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_epoch_secs: Option<i64>,
    /// The ids of the buckets this key is confined to (companion §10.1). Absent,
    /// every bucket its person can see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope:                   Option<Vec<String>>,
    /// When this key was disabled, in seconds since the Unix epoch. Absent
    /// while it works, which is every key normally.
    ///
    /// The deprovisioning sweep disables a leaving person's keys for the
    /// length of their grace period, and an operator can disable one by hand
    /// (`s32p-ctl user disable`); the proxy refuses a disabled key on the S3
    /// path. Without this on the wire the only sign of that is a
    /// `SignatureDoesNotMatch` from whatever client hits it first, which is
    /// why the profile page has a status column at all (design §3.5) — and why
    /// `UserDoc::disabled_at` said, before this field existed, that this is
    /// where it surfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at_epoch_secs:  Option<i64>,
}

impl From<&UserDoc> for KeyView {
    fn from(key: &UserDoc) -> Self {
        Self {
            access_key:              key.access_key.clone(),
            created_at_epoch_secs:   key.created_at,
            rotated_at_epoch_secs:   key.rotated_at,
            last_used_at_epoch_secs: key.last_used_at,
            scope:                   key.scope.clone(),
            disabled_at_epoch_secs:  key.disabled_at,
        }
    }
}

/// `GET /v1/credentials/self`: the caller's keys, sorted by access key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysResponse {
    pub keys:     Vec<KeyView>,
    /// How many keys the caller may hold (`max_keys_per_user`), so a client can
    /// say so before a creation is refused.
    pub max_keys: u32,
}

/// `POST /v1/credentials`: a new key, named after the caller (companion §10.1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyRequest {
    /// Absent, the key is named like the username; present, `<username>-<suffix>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix:   Option<String>,
    pub password: String,
}

impl fmt::Debug for CreateKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateKeyRequest")
            .field("suffix", &self.suffix)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// `POST /v1/credentials/{access_key}/rotate`: the password, and nothing else.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRequest {
    pub password: String,
}

impl fmt::Debug for PasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordRequest").field("password", &"<redacted>").finish()
    }
}

/// `PUT /v1/credentials/{access_key}/scope`: the ids of the buckets one of the
/// caller's keys may see, or `null` for every bucket its person can see
/// (companion §10.1). The field must be there, `null` or not: a body that
/// forgot it must not unscope a key.
///
/// **The password only when the change widens the key** — `null` for a key
/// that has a scope, or a bucket its scope does not name yet — because a
/// wider scope is more reach for a credential that may already be out of the
/// person's hands (§8.6 measure 4). Without one, such a change is answered
/// [`crate::ErrorCode::PasswordRequired`]; a narrowing needs none, and a
/// password sent with it is not checked.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRequest {
    #[serde(deserialize_with = "present")]
    pub bucket_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password:   Option<String>,
}

impl fmt::Debug for ScopeRequest {
    /// Never the password, in a log line or a panic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeRequest")
            .field("bucket_ids", &self.bucket_ids)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// An `Option` that must be present: with `deserialize_with` and no `default`,
/// serde refuses a missing field rather than reading it as `None`.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Option::deserialize(d)
}

/// A key with its secret: the answer to creating one (`201`) and to rotating
/// one (`200`), sent with `Cache-Control: no-store`. The secret is shown this
/// once; nothing on the API returns it again (companion §8.6 measure 3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedKey {
    pub access_key:            String,
    pub secret_key:            String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_epoch_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at_epoch_secs: Option<i64>,
}

impl From<&UserDoc> for IssuedKey {
    fn from(key: &UserDoc) -> Self {
        Self {
            access_key:            key.access_key.clone(),
            secret_key:            key.secret_key.clone(),
            created_at_epoch_secs: key.created_at,
            rotated_at_epoch_secs: key.rotated_at,
        }
    }
}

impl fmt::Debug for IssuedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedKey")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("created_at_epoch_secs", &self.created_at_epoch_secs)
            .field("rotated_at_epoch_secs", &self.rotated_at_epoch_secs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use s32p_directory::KeyKind;

    use super::*;

    fn key() -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key:   "alice-ci".into(),
            secret_key:   "the-secret".into(),
            username:     "alice".into(),
            uid:          4242,
            gid:          4242,
            kind:         KeyKind::LongTerm,
            created_at:   Some(1_700_000_000),
            rotated_at:   None,
            scope:        None,
            disabled_at:  None,
        }
    }

    #[test]
    fn a_scope_request_must_say_what_the_scope_is() {
        let scoped: ScopeRequest = serde_json::from_str(r#"{"bucket_ids":["b-1"]}"#).unwrap();
        assert_eq!(scoped.bucket_ids, Some(vec!["b-1".to_string()]));
        let unscoped: ScopeRequest = serde_json::from_str(r#"{"bucket_ids":null}"#).unwrap();
        assert_eq!(unscoped.bucket_ids, None);

        for refused in [r#"{}"#, r#"{"bucketids":["b-1"]}"#, r#"{"bucket_ids":[],"x":1}"#] {
            assert!(serde_json::from_str::<ScopeRequest>(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_listed_key_shows_its_scope() {
        let scoped = UserDoc { scope: Some(vec!["b-1".into()]), ..key() };
        let json = serde_json::to_value(KeyView::from(&scoped)).unwrap();
        assert_eq!(json["scope"], serde_json::json!(["b-1"]));
    }

    #[test]
    fn a_disabled_key_says_so_and_a_working_one_says_nothing() {
        // The stamp is the status: a client that has it can tell a key the
        // sweep disabled from one that works, which is the whole point of
        // carrying it.
        let disabled = UserDoc { disabled_at: Some(1_700_009_999), ..key() };
        let json = serde_json::to_value(KeyView::from(&disabled)).unwrap();
        assert_eq!(json["disabled_at_epoch_secs"], 1_700_009_999_i64);

        let json = serde_json::to_value(KeyView::from(&key())).unwrap();
        assert!(json.get("disabled_at_epoch_secs").is_none(), "a working key carries no stamp");
    }

    #[test]
    fn a_listed_key_carries_no_secret() {
        let json = serde_json::to_value(KeyView::from(&key())).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"access_key": "alice-ci", "created_at_epoch_secs": 1_700_000_000})
        );
    }

    #[test]
    fn requests_take_their_fields_and_nothing_else() {
        let create: CreateKeyRequest = serde_json::from_str(r#"{"password":"pw"}"#).unwrap();
        assert_eq!((create.suffix, create.password.as_str()), (None, "pw"));
        let create: CreateKeyRequest =
            serde_json::from_str(r#"{"suffix":"ci","password":"pw"}"#).unwrap();
        assert_eq!(create.suffix.as_deref(), Some("ci"));

        for extra in [
            r#"{"password":"pw","uid":0}"#,
            r#"{"suffix":"ci","password":"pw","access_key":"bob"}"#,
        ] {
            assert!(serde_json::from_str::<CreateKeyRequest>(extra).is_err(), "{extra}");
        }
        assert!(serde_json::from_str::<PasswordRequest>(r#"{"password":"pw","x":1}"#).is_err());
        assert!(serde_json::from_str::<PasswordRequest>(r#"{}"#).is_err());
    }

    #[test]
    fn no_debug_form_shows_a_password_or_a_secret() {
        let create = CreateKeyRequest { suffix: Some("ci".into()), password: "hunter2".into() };
        let password = PasswordRequest { password: "hunter2".into() };
        let issued = IssuedKey::from(&key());
        for shown in [format!("{create:?}"), format!("{password:?}"), format!("{issued:?}")] {
            assert!(!shown.contains("hunter2") && !shown.contains("the-secret"), "{shown}");
        }
        assert_eq!(issued.secret_key, "the-secret", "the response itself carries it");
    }
}
