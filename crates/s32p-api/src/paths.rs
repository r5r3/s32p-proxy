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
pub const BUCKETS: &str = "/v1/buckets";

/// `GET` — the conflicts alone, for the CLI and for monitoring.
///
/// A projection of the same resolution [`BUCKETS`] returns, not a second view of
/// it: one `Resolved` produces both (companion §6.2 requirement 2).
pub const CONFLICTS: &str = "/v1/conflicts";

/// `POST` — a username and password, for a portal token (companion §8.5). The
/// one route on which a signature is optional.
pub const LOGIN: &str = "/v1/auth/login";

/// `POST`, signed with a portal token — ends that token.
pub const LOGOUT: &str = "/v1/auth/logout";

/// Every route above, for tests and for a service that wants to log its surface.
pub const ALL: &[&str] = &[BUCKETS, CONFLICTS, LOGIN, LOGOUT];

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
    fn routes_are_distinct() {
        let mut seen: Vec<&str> = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two routes share a path");
    }
}
