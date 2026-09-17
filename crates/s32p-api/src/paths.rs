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
    fn routes_are_distinct() {
        let mut seen: Vec<&str> = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two routes share a path");
    }
}
