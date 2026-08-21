//! Name resolution for one caller's visible bucket set.
//!
//! Both directory backends (YAML, OpenBao) gather the same raw material — the
//! bucket documents the caller's access key and groups are granted on — and
//! then have to answer the same question: *which bucket does each name refer
//! to for this caller?* This module is that answer, shared so the two backends
//! cannot drift.
//!
//! # Why collisions are dropped, not fatal
//!
//! Two visible buckets with the same name used to abort the whole lookup with
//! an `Err`, which the proxy maps to HTTP 500 — on **every** request for that
//! access key, `ListBuckets` included, until an operator intervened. That is
//! fail-closed at the wrong granularity: one grant, from anyone allowed to set
//! an ACL, locks a user out of all of their buckets.
//!
//! Now exactly one bucket keeps each name and the rest are **shadowed**:
//! excluded from the view, logged at `warn`, and returned to the caller so a
//! future admin surface can report them. The user loses one bucket instead of
//! all of them, and nothing else about their access changes.
//!
//! # Which bucket wins
//!
//! The **incumbent**: the candidate whose *grant* is oldest, then whose
//! *bucket* is oldest, then the smaller `bucket_id`. Age comes from
//! `created_at`; a missing value sorts as older than any dated one, because a
//! document without the field provably predates it. The ordering is total and
//! independent of `HashSet` iteration, so the same directory state always
//! yields the same view — a name a user's scripts already rely on cannot be
//! silently re-pointed by a newer grant.

use std::collections::HashMap;

use crate::directory::types::{AccessLevel, AclEntry, BucketDoc, BucketView, Principal};

/// One bucket the caller is granted on, before names are bound.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub bucket:           BucketDoc,
    pub access:           AccessLevel,
    /// `created_at` of the oldest grant that matched the caller.
    pub grant_created_at: Option<i64>,
}

/// A bucket excluded from the view because another claimed its name first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shadowed {
    pub bucket_id:   String,
    pub name:        String,
    /// The bucket that kept the name.
    pub shadowed_by: String,
}

#[derive(Clone, Debug, Default)]
pub struct Resolved {
    /// Sorted by name. Names are unique.
    pub views:    Vec<BucketView>,
    /// Sorted by `(name, bucket_id)`.
    pub shadowed: Vec<Shadowed>,
}

/// Evaluate a bucket's ACL for the caller. Returns the maximum access level
/// over all matching entries and the `created_at` of the oldest matching
/// entry, or `None` if nothing matches.
pub fn effective_grant(
    bucket: &BucketDoc,
    access_key: &str,
    group_names: &std::collections::HashSet<String>,
) -> Option<(AccessLevel, Option<i64>)> {
    let mut best: Option<(AccessLevel, Option<i64>)> = None;

    for e in &bucket.acl {
        if !grant_matches(e, access_key, group_names) {
            continue;
        }
        best = Some(match best {
            None => (e.access, e.created_at),
            Some((cur_access, cur_at)) => {
                (std::cmp::max(cur_access, e.access), older(cur_at, e.created_at))
            }
        });
    }

    best
}

fn grant_matches(
    e: &AclEntry,
    access_key: &str,
    group_names: &std::collections::HashSet<String>,
) -> bool {
    match &e.principal {
        Principal::AccessKey { access_key: ak } => ak == access_key,
        Principal::GroupName { name } => group_names.contains(name),
    }
}

/// `None` is older than any `Some`.
fn older(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(x), Some(y)) => Some(x.min(y)),
    }
}

/// Sort key under which the incumbent comes first. `None` maps below every
/// real timestamp.
fn age_key(t: Option<i64>) -> i64 {
    t.unwrap_or(i64::MIN)
}

/// Bind names for one caller. See the module docs for the rules.
pub fn resolve_visible(access_key: &str, mut candidates: Vec<Candidate>) -> Resolved {
    candidates.sort_by(|a, b| {
        age_key(a.grant_created_at)
            .cmp(&age_key(b.grant_created_at))
            .then_with(|| age_key(a.bucket.created_at).cmp(&age_key(b.bucket.created_at)))
            .then_with(|| a.bucket.id.cmp(&b.bucket.id))
    });

    let mut owner_of_name: HashMap<String, String> = HashMap::new();
    let mut views = Vec::with_capacity(candidates.len());
    let mut shadowed = Vec::new();

    for c in candidates {
        match owner_of_name.get(&c.bucket.name) {
            Some(winner) => {
                tracing::warn!(
                    access_key,
                    bucket_name = c.bucket.name.as_str(),
                    shadowed_bucket_id = c.bucket.id.as_str(),
                    kept_bucket_id = winner.as_str(),
                    "bucket name collision: hiding the newer grant, keeping the incumbent"
                );
                shadowed.push(Shadowed {
                    bucket_id:   c.bucket.id,
                    name:        c.bucket.name,
                    shadowed_by: winner.clone(),
                });
            }
            None => {
                owner_of_name.insert(c.bucket.name.clone(), c.bucket.id.clone());
                views.push(BucketView {
                    bucket_id:   c.bucket.id,
                    bucket_name: c.bucket.name,
                    data_path:   c.bucket.data_path,
                    access:      c.access,
                });
            }
        }
    }

    views.sort_by(|a, b| a.bucket_name.cmp(&b.bucket_name));
    shadowed.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.bucket_id.cmp(&b.bucket_id)));
    Resolved { views, shadowed }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn ak(s: &str) -> Principal {
        Principal::AccessKey { access_key: s.to_string() }
    }
    fn grp(s: &str) -> Principal {
        Principal::GroupName { name: s.to_string() }
    }
    fn entry(p: Principal, access: AccessLevel, at: Option<i64>) -> AclEntry {
        AclEntry { principal: p, access, created_at: at }
    }
    fn bucket(id: &str, name: &str, created_at: Option<i64>, acl: Vec<AclEntry>) -> BucketDoc {
        BucketDoc {
            id: id.to_string(),
            name: name.to_string(),
            data_path: format!("/data/{id}"),
            acl,
            created_at,
        }
    }
    fn cand(b: BucketDoc, grant_at: Option<i64>) -> Candidate {
        Candidate {
            bucket:           b,
            access:           AccessLevel::ReadOnly,
            grant_created_at: grant_at,
        }
    }
    fn ids(r: &Resolved) -> Vec<&str> {
        r.views.iter().map(|v| v.bucket_id.as_str()).collect()
    }

    #[test]
    fn no_collision_passes_everything_through_sorted_by_name() {
        let r = resolve_visible(
            "alice",
            vec![
                cand(bucket("b2", "zeta", None, vec![]), None),
                cand(bucket("b1", "alpha", None, vec![]), None),
            ],
        );
        assert_eq!(ids(&r), vec!["b1", "b2"]);
        assert!(r.shadowed.is_empty());
    }

    #[test]
    fn collision_is_not_an_error_and_drops_exactly_one() {
        let r = resolve_visible(
            "alice",
            vec![
                cand(bucket("b1", "data", Some(100), vec![]), Some(100)),
                cand(bucket("b2", "data", Some(200), vec![]), Some(200)),
                cand(bucket("b3", "other", Some(300), vec![]), Some(300)),
            ],
        );
        assert_eq!(ids(&r), vec!["b1", "b3"]);
        assert_eq!(
            r.shadowed,
            vec![Shadowed {
                bucket_id:   "b2".into(),
                name:        "data".into(),
                shadowed_by: "b1".into(),
            }]
        );
    }

    #[test]
    fn older_grant_wins_regardless_of_input_order() {
        let newer = || cand(bucket("b-new", "data", Some(10), vec![]), Some(900));
        let older = || cand(bucket("b-old", "data", Some(500), vec![]), Some(100));
        // Bucket b-new is the older *bucket*, but b-old holds the older *grant*.
        // The grant decides.
        for order in [vec![newer(), older()], vec![older(), newer()]] {
            let r = resolve_visible("alice", order);
            assert_eq!(ids(&r), vec!["b-old"]);
        }
    }

    #[test]
    fn undated_legacy_entries_are_the_incumbents() {
        let r = resolve_visible(
            "alice",
            vec![
                cand(bucket("dated", "data", Some(1), vec![]), Some(1)),
                cand(bucket("legacy", "data", None, vec![]), None),
            ],
        );
        assert_eq!(ids(&r), vec!["legacy"]);
    }

    #[test]
    fn full_tie_breaks_on_bucket_id() {
        let r = resolve_visible(
            "alice",
            vec![
                cand(bucket("zz", "data", Some(5), vec![]), Some(5)),
                cand(bucket("aa", "data", Some(5), vec![]), Some(5)),
            ],
        );
        assert_eq!(ids(&r), vec!["aa"]);
        assert_eq!(r.shadowed[0].bucket_id, "zz");
    }

    #[test]
    fn effective_grant_takes_max_access_and_oldest_timestamp() {
        let groups: HashSet<String> = ["physics".to_string()].into_iter().collect();
        let b = bucket(
            "b",
            "data",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, Some(300)),
                entry(grp("physics"), AccessLevel::ReadWrite, Some(100)),
                entry(grp("chemistry"), AccessLevel::ReadWrite, Some(1)), // not a member
                entry(ak("bob"), AccessLevel::ReadWrite, None),           // not the caller
            ],
        );
        assert_eq!(
            effective_grant(&b, "alice", &groups),
            Some((AccessLevel::ReadWrite, Some(100)))
        );
        assert_eq!(effective_grant(&b, "carol", &HashSet::new()), None);
    }

    #[test]
    fn effective_grant_undated_entry_makes_the_grant_undated() {
        let b = bucket(
            "b",
            "data",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, Some(300)),
                entry(grp("g"), AccessLevel::ReadOnly, None),
            ],
        );
        let groups: HashSet<String> = ["g".to_string()].into_iter().collect();
        assert_eq!(effective_grant(&b, "alice", &groups), Some((AccessLevel::ReadOnly, None)));
    }
}
