//! The routes, as constants, so the router and the client cannot spell one
//! differently.
//!
//! Full paths rather than a prefix plus a suffix: composing them at two call
//! sites is one more way for the two halves to disagree, and there is nothing to
//! gain from it.

/// `GET` — what this deployment looks like from an S3 client's side: the
/// endpoint, the region and how long a change takes to arrive
/// ([`crate::S3Facts`]).
///
/// Answered to any authenticated caller, not portal tokens alone: nothing here
/// is personal, and somebody holding an S3 key already knows the endpoint —
/// they are using it.
pub const S3: &str = "/v1/s3";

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

/// `POST`, signed with a portal token **and the password** — publish one of the
/// caller's own buckets for anonymous read (companion §17.6); `PUT`, token
/// only — change the owner-chosen suffix; `DELETE`, token only — unpublish. A
/// route pattern, which [`bucket_public`] fills in.
pub const BUCKET_PUBLIC: &str = "/v1/buckets/{bucket_id}/public";

/// `POST`, signed with a portal token — rotate the random prefix of a published
/// bucket, which kills every URL minted under the old one (§17.2). A route
/// pattern, which [`bucket_public_rotate`] fills in.
pub const BUCKET_PUBLIC_ROTATE: &str = "/v1/buckets/{bucket_id}/public/rotate";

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

/// `GET`, signed with a portal token — whether a password typed a moment ago
/// still stands in for the next one, and until when; `DELETE` ends that at
/// once ([`crate::Confirmation`], design note 2026-12-09).
pub const CONFIRMATION: &str = "/v1/auth/confirmation";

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

/// `GET`, signed with a **portal token only** — names a share could be made
/// to, for the dialog that asks for one (companion §15 Q8b). The query is
/// `q`, and [`recipients`] builds it.
pub const RECIPIENTS: &str = "/v1/recipients";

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
    CONFIRMATION,
    CREDENTIALS_SELF,
    CREDENTIALS,
    CREDENTIAL,
    CREDENTIAL_ROTATE,
    CREDENTIAL_SCOPE,
    RECIPIENTS,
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

/// [`RECIPIENTS`] with what was typed.
///
/// Built here rather than concatenated by a caller because SigV4 signs the
/// query string: a separator written literally where a value belongs is a
/// signature the service will not verify.
pub fn recipients(query: &crate::SuggestQuery) -> String {
    format!("{RECIPIENTS}?q={}", query_value(&query.q))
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

/// [`BUCKET_PUBLIC`] for one bucket.
pub fn bucket_public(bucket_id: &str) -> String {
    BUCKET_PUBLIC.replace("{bucket_id}", bucket_id)
}

/// [`BUCKET_PUBLIC_ROTATE`] for one bucket.
pub fn bucket_public_rotate(bucket_id: &str) -> String {
    BUCKET_PUBLIC_ROTATE.replace("{bucket_id}", bucket_id)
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

/// [`BROWSE`] with a query, built from parameters.
///
/// Percent-encoded as building a URL from parameters produces — a path's `/` on
/// the wire as `%2F`. Spelled here rather than in each client, because SigV4
/// canonicalises what it is given: a client that writes the separators out
/// literally signs a different string than the service verifies, and is refused
/// as a bad signature (see the `browse` module's docs).
pub fn browse(query: &crate::BrowseQuery) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(root) = &query.root {
        parts.push(format!("root={}", query_value(root)));
    }
    if let Some(path) = &query.path {
        parts.push(format!("path={}", query_value(path)));
    }
    if let Some(after) = &query.after {
        parts.push(format!("after={}", query_value(after)));
    }
    if let Some(limit) = query.limit {
        parts.push(format!("limit={limit}"));
    }
    if parts.is_empty() { BROWSE.to_string() } else { format!("{BROWSE}?{}", parts.join("&")) }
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
    fn a_browse_query_is_built_from_parameters_and_encoded() {
        use crate::BrowseQuery;

        assert_eq!(browse(&BrowseQuery::default()), "/v1/browse");
        assert_eq!(
            browse(&BrowseQuery {
                root: Some("scratch".into()),
                path: Some("alice/runs".into()),
                ..BrowseQuery::default()
            }),
            // The separator inside `path` is a value, not a separator of the
            // query: SigV4 signs what is written here.
            "/v1/browse?root=scratch&path=alice%2Fruns"
        );
        assert_eq!(
            browse(&BrowseQuery {
                path: Some("/scratch/users/alice".into()),
                limit: Some(200),
                ..BrowseQuery::default()
            }),
            "/v1/browse?path=%2Fscratch%2Fusers%2Falice&limit=200"
        );
    }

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
