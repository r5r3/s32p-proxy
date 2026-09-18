//! The routes, as constants, so the router and the client cannot spell one
//! differently.
//!
//! Full paths rather than a prefix plus a suffix: composing them at two call
//! sites is one more way for the two halves to disagree, and there is nothing to
//! gain from it.

/// `GET` — every bucket this caller can see, **and** the conflicts among them.
///
/// Both in one response because the *My buckets* page shows both and the portal
/// budget is one call per page (web UI design §7.0).
///
/// `POST`, signed with a portal token, with the password — registers a directory
/// the caller owns as a bucket (companion §7.2).
pub const BUCKETS: &str = "/v1/buckets";

/// `DELETE`, signed with a portal token, with the password — unregisters one of
/// the caller's own buckets. A route pattern, which [`bucket`] fills in.
///
/// It removes the directory entry and **never touches the filesystem**
/// (companion §7.4). `POST` on [`BUCKETS`] is the other half.
pub const BUCKET: &str = "/v1/buckets/{bucket_id}";

/// `GET` — the bucket's shares, for its owner. `POST`, signed with a portal
/// token, with the password — share it with a person or a group (companion
/// §4.4). A route pattern, which [`bucket_shares`] fills in.
pub const BUCKET_SHARES: &str = "/v1/buckets/{bucket_id}/shares";

/// `GET`, signed with a portal token — whether a share would reach its
/// recipient under a name, before the password is asked for. A route pattern,
/// which [`bucket_shares_check`] fills in.
///
/// Shares a position with [`BUCKET_SHARE`]'s recipient; the two cannot meet,
/// since a recipient always holds a colon.
pub const BUCKET_SHARES_CHECK: &str = "/v1/buckets/{bucket_id}/shares/check";

/// `DELETE`, signed with a portal token — withdraw one grant. A route pattern,
/// which [`bucket_share`] fills in; the recipient is a [`crate::Recipient`].
pub const BUCKET_SHARE: &str = "/v1/buckets/{bucket_id}/shares/{recipient}";

/// `PUT`, signed with a portal token — the caller's own name for a bucket they
/// see through a share (companion §4.2 rank 1); `DELETE` — drop it. A route
/// pattern, which [`alias`] fills in.
pub const ALIAS: &str = "/v1/aliases/{bucket_id}";

/// `GET` — the conflicts alone, for the CLI and for monitoring.
///
/// A projection of the same resolution [`BUCKETS`] returns, not a second view of
/// it: one `Resolved` produces both (companion §6.2 requirement 2).
pub const CONFLICTS: &str = "/v1/conflicts";

/// `GET` — the browse roots the caller holds a grant on, and one directory
/// beneath one of them (companion §9, §15 Q5).
///
/// The query decides which directory, and the roots come back either way, so a
/// browse page costs one call: [`crate::BrowseQuery`].
pub const BROWSE: &str = "/v1/browse";

/// `POST` — a username and password, for a portal token (companion §8.5). The
/// one route on which a signature is optional.
pub const LOGIN: &str = "/v1/auth/login";

/// `POST`, signed with a portal token — ends that token.
pub const LOGOUT: &str = "/v1/auth/logout";

/// `GET` — the caller's long-term keys, never a secret (companion §10.6).
pub const CREDENTIALS_SELF: &str = "/v1/credentials/self";

/// `POST`, signed with a portal token, with the password — a new long-term key.
pub const CREDENTIALS: &str = "/v1/credentials";

/// `DELETE`, signed with a portal token, with the password — one of the caller's
/// keys. A route pattern, which [`credential`] fills in.
///
/// A key named `self` would share its path with [`CREDENTIALS_SELF`]. The two
/// differ by method, and a person whose username is `self` is not one to plan
/// for.
pub const CREDENTIAL: &str = "/v1/credentials/{access_key}";

/// `POST`, signed with a portal token, with the password — a new secret for one
/// of the caller's keys. A route pattern, which [`credential_rotate`] fills in.
pub const CREDENTIAL_ROTATE: &str = "/v1/credentials/{access_key}/rotate";

/// `PUT`, signed with a portal token — the buckets one of the caller's keys may
/// see (companion §10.1). A route pattern, which [`credential_scope`] fills in.
pub const CREDENTIAL_SCOPE: &str = "/v1/credentials/{access_key}/scope";

/// Every route above, for tests and for a service that wants to log its surface.
pub const ALL: &[&str] = &[
    BUCKETS,
    BUCKET,
    BUCKET_SHARES,
    BUCKET_SHARES_CHECK,
    BUCKET_SHARE,
    ALIAS,
    CONFLICTS,
    BROWSE,
    LOGIN,
    LOGOUT,
    CREDENTIALS_SELF,
    CREDENTIALS,
    CREDENTIAL,
    CREDENTIAL_ROTATE,
    CREDENTIAL_SCOPE,
];

const ACCESS_KEY: &str = "{access_key}";

/// [`BUCKET`] for one bucket. Ids are path-safe: a uuid, or an operator's own
/// id, which the directory validates.
pub fn bucket(bucket_id: &str) -> String {
    BUCKET.replace("{bucket_id}", bucket_id)
}

/// [`ALIAS`] for one bucket.
pub fn alias(bucket_id: &str) -> String {
    ALIAS.replace("{bucket_id}", bucket_id)
}

/// [`BUCKET_SHARES`] for one bucket.
pub fn bucket_shares(bucket_id: &str) -> String {
    BUCKET_SHARES.replace("{bucket_id}", bucket_id)
}

/// [`BUCKET_SHARES_CHECK`] for one bucket, with its query: `to` and, when one
/// is asked about, `name`.
pub fn bucket_shares_check(bucket_id: &str, to: &crate::Recipient, name: Option<&str>) -> String {
    let mut path = format!(
        "{}?to={}",
        BUCKET_SHARES_CHECK.replace("{bucket_id}", bucket_id),
        query_value(&to.to_string())
    );
    if let Some(name) = name {
        path.push_str("&name=");
        path.push_str(&query_value(name));
    }
    path
}

/// [`BUCKET_SHARE`] for one grant. A recipient is one path segment by its
/// construction; a colon may stand in a segment as it is.
pub fn bucket_share(bucket_id: &str, to: &crate::Recipient) -> String {
    BUCKET_SHARE
        .replace("{bucket_id}", bucket_id)
        .replace("{recipient}", &to.to_string())
}

/// Percent-encode everything but RFC 3986's unreserved characters, as SigV4
/// encodes a query value: whatever the client sends is what both sides
/// canonicalise, with nothing left to either's discretion.
fn query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// [`CREDENTIAL`] for one key. Access keys are path-safe by their charset.
pub fn credential(access_key: &str) -> String {
    CREDENTIAL.replace(ACCESS_KEY, access_key)
}

/// [`CREDENTIAL_ROTATE`] for one key.
pub fn credential_rotate(access_key: &str) -> String {
    CREDENTIAL_ROTATE.replace(ACCESS_KEY, access_key)
}

/// [`CREDENTIAL_SCOPE`] for one key.
pub fn credential_scope(access_key: &str) -> String {
    CREDENTIAL_SCOPE.replace(ACCESS_KEY, access_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_is_versioned_and_absolute() {
        for p in ALL {
            assert!(p.starts_with("/v1/"), "{p} is not under the versioned prefix");
            assert!(!p.ends_with('/'), "{p} has a trailing slash");
        }
    }

    #[test]
    fn a_key_route_is_filled_in_with_the_key() {
        assert_eq!(credential("alice-ci"), "/v1/credentials/alice-ci");
        assert_eq!(credential_rotate("robert.redl"), "/v1/credentials/robert.redl/rotate");
    }

    #[test]
    fn a_share_route_is_filled_in_with_the_bucket_and_the_recipient() {
        let bob = crate::Recipient::User("bob".into());
        assert_eq!(bucket_shares("b-1"), "/v1/buckets/b-1/shares");
        assert_eq!(bucket_share("b-1", &bob), "/v1/buckets/b-1/shares/user:bob");
        assert_eq!(
            bucket_shares_check("b-1", &bob, Some("data")),
            "/v1/buckets/b-1/shares/check?to=user%3Abob&name=data"
        );
        assert_eq!(
            bucket_shares_check("b-1", &crate::Recipient::Group("lab_x".into()), None),
            "/v1/buckets/b-1/shares/check?to=group%3Alab_x"
        );
    }

    #[test]
    fn routes_are_distinct() {
        let mut seen: Vec<&str> = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two routes share a path");
    }
}
