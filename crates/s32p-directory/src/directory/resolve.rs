//! Name resolution for one caller's visible bucket set.
//!
//! Both directory backends (YAML, OpenBao) gather the same raw material — the
//! bucket documents the caller's access key, uid and groups are granted on, or
//! for a person's view (`PersonDirectory`) the uid and groups alone — and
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
//! # Where a name comes from
//!
//! Every visible bucket yields exactly **one** candidate name, from the
//! highest-priority source that applies to it ([`NameRank`]):
//!
//! | Rank | Source | Name | Why here |
//! | --- | --- | --- | --- |
//! | 0 | the caller owns it | `bucket.name` | your own namespace is inviolable |
//! | 1 | the caller aliased it | `aliases[bucket_id]` | a deliberate act by the recipient outranks anything pushed at them |
//! | 2 | direct grant (`Uid` or `AccessKey`) | `share_as`, else `bucket.name` | named for this recipient specifically |
//! | 3 | group grant | `share_as`, else `bucket.name` | membership changes outside the directory's control, so least stable |
//!
//! Ownership and aliases affect *naming only*. Visibility comes from the ACL
//! alone, so a bucket the caller owns but holds no grant on is not visible —
//! rank 0 cannot conjure access, only rename what access already reached.
//!
//! One caller can match several entries of one bucket's ACL — a `Uid` grant and
//! an `AccessKey` grant for the key in use, say. Which of them supplies the name
//! is `name_source_key`: best rank, then an entry that proposes a name over one
//! that does not, then the older grant. That is a question *within* one bucket,
//! and not the same question as which bucket keeps a contested name below; the
//! two use `created_at` for different purposes and neither constrains the other.
//!
//! # Which bucket wins
//!
//! Once every bucket has offered its one name, candidates are bound **in rank
//! order**, so nothing another user shares can take a name the caller owns or
//! has deliberately chosen. Within one rank the **incumbent** wins: the
//! candidate whose *grant* is oldest, then whose *bucket* is oldest, then the
//! smaller `bucket_id`. Age comes from
//! `created_at`; a missing value sorts as older than any dated one, because a
//! document without the field provably predates it. The ordering is total and
//! independent of `HashSet` iteration, so the same directory state always
//! yields the same view — a name a user's scripts already rely on cannot be
//! silently re-pointed by a newer grant.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::directory::types::{AccessLevel, AclEntry, BucketDoc, BucketView, Principal};

/// Priority of the source a candidate's name comes from. Lower binds first;
/// see the module docs for the table and the reasoning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NameRank {
    /// The caller owns the bucket: `bucket.name`, and nothing outranks it.
    Owner = 0,
    /// The caller has chosen a local name for it.
    Alias = 1,
    /// Granted to this caller specifically, by uid or access key.
    DirectGrant = 2,
    /// Granted to a group the caller belongs to.
    GroupGrant = 3,
}

/// Where a name came from, in the form a person can be shown.
///
/// [`NameRank`] is an ordering key; this is the same fact as something to
/// *explain*. The admin API has to render "`data` from group `physics` cannot
/// appear because you already have a bucket called `data`" (web UI design §7.3),
/// and the rule that no user-visible sentence is composed server-side means the
/// pieces of that sentence have to reach the client as fields.
///
/// The principal in [`Self::Grant`] is always one of the **caller's own**
/// identities — their uid, one of their access keys, or a group they belong to —
/// because it is the ACL entry that matched *them*. It discloses nothing about
/// whoever granted it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NameSource {
    /// The caller owns the bucket, so it appears under `bucket.name`.
    Owner,
    /// The caller chose this name for themselves.
    Alias,
    /// An ACL entry supplied it — with `share_as` if it carried one, otherwise
    /// the bucket's own name.
    Grant { principal: Principal },
    /// The bucket is published for anonymous read and this is its public name
    /// (companion §17). Never produced by `resolve` — it resolves per caller,
    /// and an anonymous caller has none; only the public worker's staged view
    /// carries it.
    Public,
}

/// Who is asking: one access key, or a person. Everything here is already in
/// hand when a backend resolves a caller — `uid` from their `UserDoc` or the
/// passwd database, `aliases` from their [`AliasDoc`] — so assembling it costs
/// no extra backend read.
///
/// [`AliasDoc`]: crate::directory::types::AliasDoc
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    /// The key in use, for the key's view. `None` for the person's view, in
    /// which no access-key grant matches (companion §15 Q9).
    pub access_key: Option<&'a str>,
    pub uid:        u32,
    /// `bucket_id` -> local name. Empty is the common case.
    pub aliases:    &'a BTreeMap<String, String>,
}

/// What a bucket's ACL grants one caller: the access it confers, how old the
/// grant is, and — because the two are decided by the same walk over the ACL —
/// which name it offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Maximum access level over every matching entry.
    pub access:     AccessLevel,
    /// `created_at` of the oldest matching entry; `None` counts as oldest.
    pub created_at: Option<i64>,
    /// [`NameRank::DirectGrant`] if any uid or access-key entry matched,
    /// otherwise [`NameRank::GroupGrant`]. Never `Owner` or `Alias` — those
    /// are properties of the caller, not of the ACL, and are applied by
    /// [`resolve_visible`].
    pub rank:       NameRank,
    /// `share_as` of the entry that set `rank`, if it carried one.
    pub share_as:   Option<String>,
    /// The principal of that same entry — the caller's own identity that the ACL
    /// matched. Carried so a name can be explained without re-walking the ACL.
    pub principal:  Principal,
}

/// One bucket the caller is granted on, before names are bound.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub bucket: BucketDoc,
    pub grant:  Grant,
}

/// A bucket excluded from the view because another claimed its name first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shadowed {
    pub bucket_id:   String,
    pub name:        String,
    /// The bucket that kept the name. Look it up in the same [`Resolved`] to say
    /// what the caller already has under that name — one response, a local join,
    /// never a second request (web UI design §7.0).
    pub shadowed_by: String,
    /// Who owns the hidden bucket, if anyone.
    pub owner_uid:   Option<u32>,
    /// Where its name would have come from — what the caller is told it is
    /// "from".
    pub name_source: NameSource,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Sorted by name. Names are unique.
    pub views:    Vec<BucketView>,
    /// Sorted by `(name, bucket_id)`.
    pub shadowed: Vec<Shadowed>,
}

impl Resolved {
    /// What one key sees of this: only the buckets its `scope` names, when it
    /// has one (companion §10.1). Applied after resolution, so every name stays
    /// the one the person's buckets were given — a scope narrows a key and
    /// never renames anything — and an id that names nothing here matches
    /// nothing, so a scope cannot widen a key.
    ///
    /// Each backend applies it in `buckets_for_access_key`, which is what the
    /// proxy stages from: the narrowed set is all a scoped key's worker is
    /// Landlock-confined to.
    pub fn scoped(mut self, scope: Option<&[String]>) -> Self {
        let Some(scope) = scope else {
            return self;
        };
        let ids: HashSet<&str> = scope.iter().map(String::as_str).collect();
        self.views.retain(|v| ids.contains(v.bucket_id.as_str()));
        self.shadowed.retain(|s| ids.contains(s.bucket_id.as_str()));
        self
    }
}

/// Evaluate a bucket's ACL for one caller: maximum access over all matching
/// entries, `created_at` of the oldest matching entry, and the name the ACL
/// offers. `None` if nothing matches.
///
/// Access and age are aggregated over *every* matching entry, because that is
/// what they mean — the caller really does hold the union of their grants, and
/// the oldest grant really is when they became the incumbent. The name is not
/// aggregated: it comes from the single best-ranked matching entry, since a
/// bucket can only appear under one name.
///
/// `access_key` is the key in use, or `None` for a person's view — in which an
/// access-key entry matches nothing and so contributes neither access, age nor
/// name (companion §15 Q9).
pub fn effective_grant(
    bucket: &BucketDoc,
    access_key: Option<&str>,
    uid: u32,
    group_names: &HashSet<String>,
) -> Option<Grant> {
    let mut out: Option<Grant> = None;

    for e in &bucket.acl {
        let Some(rank) = grant_rank(e, access_key, uid, group_names) else { continue };
        out = Some(match out {
            None => Grant {
                access: e.access,
                created_at: e.created_at,
                rank,
                share_as: e.share_as.clone(),
                principal: e.principal.clone(),
            },
            Some(cur) => {
                let (rank, share_as, principal) =
                    if name_source_key(rank, e.share_as.as_deref(), e.created_at)
                        < name_source_key(cur.rank, cur.share_as.as_deref(), cur.created_at)
                    {
                        (rank, e.share_as.clone(), e.principal.clone())
                    } else {
                        (cur.rank, cur.share_as, cur.principal)
                    };
                Grant {
                    access: std::cmp::max(cur.access, e.access),
                    created_at: older(cur.created_at, e.created_at),
                    rank,
                    share_as,
                    principal,
                }
            }
        });
    }

    out
}

/// Which rank an ACL entry grants this caller, or `None` if it does not match.
fn grant_rank(
    e: &AclEntry,
    access_key: Option<&str>,
    uid: u32,
    group_names: &HashSet<String>,
) -> Option<NameRank> {
    match &e.principal {
        Principal::Uid { uid: u } if *u == uid => Some(NameRank::DirectGrant),
        Principal::AccessKey { access_key: ak } if Some(ak.as_str()) == access_key => {
            Some(NameRank::DirectGrant)
        }
        Principal::GroupName { name } if group_names.contains(name) => Some(NameRank::GroupGrant),
        _ => None,
    }
}

/// Total order picking which of a caller's matching ACL entries supplies the
/// name: best rank, then an entry that **proposes** a name over one that does
/// not, then the older grant, then the name itself.
///
/// The second component is not incumbency and does not touch it. An entry with
/// no `share_as` expresses no opinion about the name, so letting it outrank one
/// that does made `share --share-as` silently inert whenever the recipient also
/// held an access-key grant on the same bucket — which is not a legacy state:
/// an `ak:` grant written first, or both grants written by one `acl-set` (equal
/// timestamps, and `None` sorted before `Some`), produced it on a new bucket.
/// Worse, because an access-key entry only matches the key actually in use, the
/// same share resolved to two different names depending on which of their keys
/// the recipient authenticated with.
///
/// Between two entries that *both* propose a name, the older one still wins:
/// two deliberate names are a genuine contest, and incumbency is the rule for
/// those. The last component only matters when both are same-ranked and
/// same-dated, and exists so the answer does not depend on ACL order.
fn name_source_key(
    rank: NameRank,
    share_as: Option<&str>,
    created_at: Option<i64>,
) -> (NameRank, bool, i64, Option<&str>) {
    // `false` orders first, so `is_none()` puts the entry that names the bucket
    // ahead of the one that does not.
    (rank, share_as.is_none(), age_key(created_at), share_as)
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

/// The name this caller sees a bucket under, and where it came from. See the
/// module docs for the table.
fn name_for(caller: &Caller<'_>, c: &Candidate) -> (NameRank, String, NameSource) {
    if c.bucket.owner_uid == Some(caller.uid) {
        return (NameRank::Owner, c.bucket.name.clone(), NameSource::Owner);
    }
    if let Some(alias) = caller.aliases.get(&c.bucket.id) {
        return (NameRank::Alias, alias.clone(), NameSource::Alias);
    }
    let name = c.grant.share_as.clone().unwrap_or_else(|| c.bucket.name.clone());
    (c.grant.rank, name, NameSource::Grant { principal: c.grant.principal.clone() })
}

/// Bind names for one caller. See the module docs for the rules.
pub fn resolve_visible(caller: &Caller<'_>, candidates: Vec<Candidate>) -> Resolved {
    let mut named: Vec<(NameRank, String, NameSource, Candidate)> = candidates
        .into_iter()
        .map(|c| {
            let (rank, name, source) = name_for(caller, &c);
            (rank, name, source, c)
        })
        .collect();

    // Rank first: nothing another user shares can take a name this caller owns
    // or chose. Then the phase-0 incumbency order, within the rank.
    named.sort_by(|(ra, na, _, a), (rb, nb, _, b)| {
        ra.cmp(rb)
            .then_with(|| age_key(a.grant.created_at).cmp(&age_key(b.grant.created_at)))
            .then_with(|| age_key(a.bucket.created_at).cmp(&age_key(b.bucket.created_at)))
            .then_with(|| a.bucket.id.cmp(&b.bucket.id))
            .then_with(|| na.cmp(nb))
    });

    let mut holder_of_name: HashMap<String, String> = HashMap::new();
    let mut views = Vec::with_capacity(named.len());
    let mut shadowed = Vec::new();

    for (rank, name, name_source, c) in named {
        match holder_of_name.get(&name) {
            Some(winner) => {
                tracing::warn!(
                    access_key = caller.access_key.unwrap_or("-"),
                    uid = caller.uid,
                    bucket_name = name.as_str(),
                    name_rank = ?rank,
                    shadowed_bucket_id = c.bucket.id.as_str(),
                    kept_bucket_id = winner.as_str(),
                    "bucket name collision: hiding the lower-priority claim, keeping the incumbent"
                );
                shadowed.push(Shadowed {
                    bucket_id: c.bucket.id,
                    name,
                    shadowed_by: winner.clone(),
                    owner_uid: c.bucket.owner_uid,
                    name_source,
                });
            }
            None => {
                holder_of_name.insert(name.clone(), c.bucket.id.clone());
                views.push(BucketView {
                    bucket_id: c.bucket.id,
                    bucket_name: name,
                    data_path: c.bucket.data_path,
                    access: c.grant.access,
                    owner_uid: c.bucket.owner_uid,
                    name_source,
                    public: c.bucket.public.as_ref().map(|p| p.name.clone()),
                    public_listable: c.bucket.public.as_ref().map(|p| p.listable),
                    public_assigned: c
                        .bucket
                        .public
                        .as_ref()
                        .is_some_and(|p| p.assigned_by.is_some()),
                });
            }
        }
    }

    views.sort_by(|a, b| a.bucket_name.cmp(&b.bucket_name));
    shadowed.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.bucket_id.cmp(&b.bucket_id)));
    Resolved { views, shadowed }
}

/// Resolve one caller against bucket documents held in memory: every bucket
/// their grants reach, named as [`resolve_visible`] names them.
///
/// The backends reach the same answer through their indices, which only narrow
/// which documents are read — [`effective_grant`] is what decides. This is for
/// tools that hold the whole directory and need what a caller would see before
/// and after a change they are about to make.
pub fn resolve_in_memory(
    caller: &Caller<'_>,
    buckets: &[BucketDoc],
    group_names: &HashSet<String>,
) -> Resolved {
    let candidates = buckets
        .iter()
        .filter_map(|bucket| {
            let grant = effective_grant(bucket, caller.access_key, caller.uid, group_names)?;
            Some(Candidate { bucket: bucket.clone(), grant })
        })
        .collect();
    resolve_visible(caller, candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_narrows_what_is_seen_and_renames_nothing() {
        let view = |id: &str, name: &str| BucketView {
            bucket_id:       id.into(),
            bucket_name:     name.into(),
            data_path:       format!("/{id}"),
            access:          crate::directory::types::AccessLevel::ReadOnly,
            owner_uid:       None,
            name_source:     NameSource::Owner,
            public:          None,
            public_listable: None,
            public_assigned: false,
        };
        let hidden = |id: &str| Shadowed {
            bucket_id:   id.into(),
            name:        "data".into(),
            shadowed_by: "b-1".into(),
            owner_uid:   None,
            name_source: NameSource::Owner,
        };
        let all = Resolved {
            views:    vec![view("b-1", "data"), view("b-2", "logs")],
            shadowed: vec![hidden("b-3")],
        };
        assert_eq!(all.clone().scoped(None), all);

        let scope = ["b-2".to_string(), "b-3".to_string(), "b-gone".to_string()];
        let scoped = all.clone().scoped(Some(&scope[..]));
        assert_eq!(scoped.views, [view("b-2", "logs")]);
        // Still hidden: `data` is `b-1`'s for the person, whichever key asks.
        assert_eq!(scoped.shadowed, [hidden("b-3")]);

        assert_eq!(all.scoped(Some(&[][..])), Resolved::default(), "an empty scope sees nothing");
    }

    fn ak(s: &str) -> Principal {
        Principal::AccessKey { access_key: s.to_string() }
    }
    fn uid(u: u32) -> Principal {
        Principal::Uid { uid: u }
    }
    fn grp(s: &str) -> Principal {
        Principal::GroupName { name: s.to_string() }
    }
    fn entry(p: Principal, access: AccessLevel, at: Option<i64>) -> AclEntry {
        AclEntry { principal: p, access, share_as: None, created_at: at }
    }
    fn shared(p: Principal, at: Option<i64>, share_as: &str) -> AclEntry {
        AclEntry {
            principal:  p,
            access:     AccessLevel::ReadOnly,
            share_as:   Some(share_as.to_string()),
            created_at: at,
        }
    }
    fn bucket(id: &str, name: &str, created_at: Option<i64>, acl: Vec<AclEntry>) -> BucketDoc {
        BucketDoc {
            id: id.to_string(),
            name: name.to_string(),
            data_path: format!("/data/{id}"),
            acl,
            owner_uid: None,
            created_at,
            public: None,
        }
    }
    fn owned(
        id: &str,
        name: &str,
        owner: u32,
        created_at: Option<i64>,
        acl: Vec<AclEntry>,
    ) -> BucketDoc {
        BucketDoc { owner_uid: Some(owner), ..bucket(id, name, created_at, acl) }
    }

    /// The identity an ACL entry of this rank would have matched, so a test
    /// candidate's provenance is consistent with its rank without every test
    /// having to say so.
    fn principal_for(rank: NameRank) -> Principal {
        match rank {
            NameRank::GroupGrant => grp("team"),
            _ => uid(1000),
        }
    }

    /// A candidate whose grant is a direct one, dated `grant_at`.
    fn cand(b: BucketDoc, grant_at: Option<i64>) -> Candidate {
        Candidate {
            bucket: b,
            grant:  Grant {
                access:     AccessLevel::ReadOnly,
                created_at: grant_at,
                rank:       NameRank::DirectGrant,
                share_as:   None,
                principal:  principal_for(NameRank::DirectGrant),
            },
        }
    }
    fn cand_ranked(b: BucketDoc, grant_at: Option<i64>, rank: NameRank) -> Candidate {
        Candidate {
            grant:  Grant {
                rank,
                principal: principal_for(rank),
                ..cand(b.clone(), grant_at).grant
            },
            bucket: b,
        }
    }
    fn cand_named(
        b: BucketDoc,
        grant_at: Option<i64>,
        rank: NameRank,
        share_as: &str,
    ) -> Candidate {
        let mut c = cand_ranked(b, grant_at, rank);
        c.grant.share_as = Some(share_as.to_string());
        c
    }

    const NO_ALIASES: &BTreeMap<String, String> = &BTreeMap::new();

    fn caller(uid: u32) -> Caller<'static> {
        Caller { access_key: Some("alice"), uid, aliases: NO_ALIASES }
    }
    fn groups(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }
    fn ids(r: &Resolved) -> Vec<&str> {
        r.views.iter().map(|v| v.bucket_id.as_str()).collect()
    }
    fn names(r: &Resolved) -> Vec<&str> {
        r.views.iter().map(|v| v.bucket_name.as_str()).collect()
    }

    /* ------------------------- phase-0 behaviour ------------------------- */

    #[test]
    fn no_collision_passes_everything_through_sorted_by_name() {
        let r = resolve_visible(
            &caller(1000),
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
            &caller(1000),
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
                owner_uid:   None,
                name_source: NameSource::Grant { principal: uid(1000) },
            }]
        );
    }

    #[test]
    fn older_grant_wins_regardless_of_input_order() {
        let newer = || cand(bucket("b-new", "data", Some(10), vec![]), Some(900));
        let older = || cand(bucket("b-old", "data", Some(500), vec![]), Some(100));
        for order in [vec![newer(), older()], vec![older(), newer()]] {
            let r = resolve_visible(&caller(1000), order);
            assert_eq!(ids(&r), vec!["b-old"]);
        }
    }

    #[test]
    fn undated_legacy_entries_are_the_incumbents() {
        let r = resolve_visible(
            &caller(1000),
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
            &caller(1000),
            vec![
                cand(bucket("zz", "data", Some(5), vec![]), Some(5)),
                cand(bucket("aa", "data", Some(5), vec![]), Some(5)),
            ],
        );
        assert_eq!(ids(&r), vec!["aa"]);
        assert_eq!(r.shadowed[0].bucket_id, "zz");
    }

    /* ---------------------------- §4.2 ranks ---------------------------- */

    #[test]
    fn owner_keeps_the_name_against_an_older_group_share() {
        // The share is older by every phase-0 tie-break, and still loses:
        // rank is the primary key.
        let mine = cand_ranked(
            owned("mine", "data", 1000, Some(999), vec![]),
            Some(999),
            NameRank::DirectGrant,
        );
        let theirs =
            cand_ranked(bucket("theirs", "data", Some(1), vec![]), Some(1), NameRank::GroupGrant);
        for order in [vec![mine.clone(), theirs.clone()], vec![theirs, mine]] {
            let r = resolve_visible(&caller(1000), order);
            assert_eq!(ids(&r), vec!["mine"], "the owner must keep their own name");
            assert_eq!(r.shadowed[0].bucket_id, "theirs");
        }
    }

    #[test]
    fn owner_keeps_the_name_against_an_older_direct_share_of_it() {
        // The gap the group-share test above leaves open: rank 0 against rank 3
        // is three steps, so a bug that ranked ownership as a plain *direct*
        // grant would still win there and nothing would notice. Here the rival
        // is direct, older, and proposes the very name — `share_as` even wins
        // the first tie-break after rank — so only rank 0 decides it, which is
        // §4.2's whole promise: nothing another user pushes at this caller
        // takes a name they own.
        let mine = cand_ranked(
            owned("mine", "data", 1000, Some(999), vec![]),
            Some(999),
            NameRank::DirectGrant,
        );
        let theirs = cand_named(
            bucket("theirs", "their-own-name", Some(1), vec![]),
            Some(1),
            NameRank::DirectGrant,
            "data",
        );
        for order in [vec![mine.clone(), theirs.clone()], vec![theirs, mine]] {
            let r = resolve_visible(&caller(1000), order);
            assert_eq!(names(&r), vec!["data"]);
            assert_eq!(ids(&r), vec!["mine"], "an owner's own name is not a share's to take");
            assert_eq!(r.shadowed[0].bucket_id, "theirs");
        }
    }

    #[test]
    fn a_direct_share_outranks_a_group_share() {
        let direct = cand_named(
            bucket("d", "orig-d", Some(500), vec![]),
            Some(500),
            NameRank::DirectGrant,
            "data",
        );
        let group = cand_named(
            bucket("g", "orig-g", Some(1), vec![]),
            Some(1),
            NameRank::GroupGrant,
            "data",
        );
        let r = resolve_visible(&caller(1000), vec![group, direct]);
        assert_eq!(ids(&r), vec!["d"]);
        assert_eq!(names(&r), vec!["data"]);
        assert_eq!(r.shadowed[0].bucket_id, "g");
    }

    #[test]
    fn an_alias_outranks_every_share_and_renames_the_bucket() {
        let aliases: BTreeMap<String, String> =
            [("b-far".to_string(), "data".to_string())].into_iter().collect();
        let c = Caller { access_key: Some("alice"), uid: 1000, aliases: &aliases };

        // b-far is aliased to "data"; b-near is *shared as* "data" and older.
        let far = cand_ranked(
            bucket("b-far", "someone-elses-name", Some(900), vec![]),
            Some(900),
            NameRank::GroupGrant,
        );
        let near = cand_named(
            bucket("b-near", "orig", Some(1), vec![]),
            Some(1),
            NameRank::DirectGrant,
            "data",
        );
        let r = resolve_visible(&c, vec![near, far]);
        assert_eq!(ids(&r), vec!["b-far"]);
        assert_eq!(names(&r), vec!["data"]);
        assert_eq!(r.shadowed[0].bucket_id, "b-near");
    }

    #[test]
    fn an_alias_on_an_owned_bucket_is_inert() {
        // Rank 0 beats rank 1, so the owner still sees their canonical name.
        let aliases: BTreeMap<String, String> =
            [("mine".to_string(), "nickname".to_string())].into_iter().collect();
        let c = Caller { access_key: Some("alice"), uid: 1000, aliases: &aliases };
        let r =
            resolve_visible(&c, vec![cand(owned("mine", "canonical", 1000, None, vec![]), None)]);
        assert_eq!(names(&r), vec!["canonical"]);
    }

    #[test]
    fn share_as_names_the_bucket_and_falls_back_to_the_canonical_name() {
        let renamed = cand_named(
            bucket("r", "owners-name", None, vec![]),
            None,
            NameRank::DirectGrant,
            "my-name-for-it",
        );
        let plain = cand(bucket("p", "plain", None, vec![]), None);
        let r = resolve_visible(&caller(1000), vec![renamed, plain]);
        assert_eq!(names(&r), vec!["my-name-for-it", "plain"]);
    }

    #[test]
    fn ownership_of_a_different_uid_confers_no_rank() {
        let r = resolve_visible(
            &caller(1000),
            vec![
                cand_ranked(
                    owned("bobs", "data", 2000, Some(1), vec![]),
                    Some(1),
                    NameRank::GroupGrant,
                ),
                cand_ranked(
                    owned("mine", "data", 1000, Some(999), vec![]),
                    Some(999),
                    NameRank::DirectGrant,
                ),
            ],
        );
        assert_eq!(ids(&r), vec!["mine"]);
    }

    /* -------------------------- effective_grant -------------------------- */

    #[test]
    fn effective_grant_takes_max_access_and_oldest_timestamp() {
        let b = bucket(
            "b",
            "data",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, Some(300)),
                entry(grp("physics"), AccessLevel::ReadWrite, Some(100)),
                entry(grp("chemistry"), AccessLevel::ReadWrite, Some(1)), // not a member
                entry(ak("bob"), AccessLevel::ReadWrite, None),           // not the caller
                entry(uid(2000), AccessLevel::ReadWrite, None),           // not the caller
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &groups(&["physics"])).unwrap();
        assert_eq!(g.access, AccessLevel::ReadWrite);
        assert_eq!(g.created_at, Some(100));
        // A direct access-key grant matched, so the name source is rank 2 even
        // though the group grant is older and carries the access level.
        assert_eq!(g.rank, NameRank::DirectGrant);
        assert_eq!(effective_grant(&b, Some("carol"), 3000, &HashSet::new()), None);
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
        let g = effective_grant(&b, Some("alice"), 1000, &groups(&["g"])).unwrap();
        assert_eq!((g.access, g.created_at), (AccessLevel::ReadOnly, None));
    }

    #[test]
    fn a_uid_principal_matches_the_caller_by_uid() {
        let b = bucket("b", "data", None, vec![shared(uid(1000), Some(5), "shared-name")]);
        let g = effective_grant(&b, Some("alice-ci"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.rank, NameRank::DirectGrant);
        assert_eq!(g.share_as.as_deref(), Some("shared-name"));
        // The same grant is invisible to a different uid, whatever the key is
        // called.
        assert_eq!(effective_grant(&b, Some("alice-ci"), 1001, &HashSet::new()), None);
    }

    #[test]
    fn a_uid_grant_survives_the_key_it_was_not_addressed_to() {
        // One user, two keys: both resolve the same grant, because it names the
        // uid and not a key.
        let b = bucket("b", "data", None, vec![entry(uid(1000), AccessLevel::ReadWrite, None)]);
        for key in ["alice", "alice-ci"] {
            assert!(effective_grant(&b, Some(key), 1000, &HashSet::new()).is_some());
        }
    }

    #[test]
    fn direct_grant_supplies_the_name_over_an_older_group_grant() {
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                shared(grp("physics"), Some(1), "group-name"),
                shared(uid(1000), Some(900), "direct-name"),
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &groups(&["physics"])).unwrap();
        assert_eq!(g.rank, NameRank::DirectGrant);
        assert_eq!(g.share_as.as_deref(), Some("direct-name"));
        assert_eq!(g.created_at, Some(1), "age still aggregates over every match");
    }

    #[test]
    fn same_ranked_grants_pick_a_name_independently_of_acl_order() {
        // A legacy access-key grant beside its uid replacement: same rank, same
        // date, different proposed names. The answer must not depend on order.
        let a = shared(ak("alice"), Some(7), "aaa");
        let z = shared(uid(1000), Some(7), "zzz");
        let g1 = effective_grant(
            &bucket("b", "c", None, vec![a.clone(), z.clone()]),
            Some("alice"),
            1000,
            &HashSet::new(),
        )
        .unwrap();
        let g2 = effective_grant(
            &bucket("b", "c", None, vec![z, a]),
            Some("alice"),
            1000,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(g1.share_as, g2.share_as);
        assert_eq!(g1.share_as.as_deref(), Some("aaa"));
    }

    #[test]
    fn a_grant_that_names_the_bucket_beats_one_that_does_not() {
        // The recipient holds an access-key grant that proposes no name and a
        // newer uid grant that does. The entry with an opinion supplies it:
        // before, the silent older entry won and `--share-as` did nothing.
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadWrite, Some(100)),
                shared(uid(1000), Some(200), "nice-name"),
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.share_as.as_deref(), Some("nice-name"));
        // Both grants still count towards access, which is a separate question.
        assert_eq!(g.access, AccessLevel::ReadWrite);
    }

    #[test]
    fn grants_written_in_one_call_still_prefer_the_named_one() {
        // Identical timestamps, as a single `acl-set` produces. `None` used to
        // sort before `Some` here, so the unnamed entry won this too.
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, Some(7)),
                shared(uid(1000), Some(7), "nice-name"),
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.share_as.as_deref(), Some("nice-name"));
    }

    #[test]
    fn an_undated_unnamed_grant_does_not_suppress_a_name() {
        // The legacy shape: an access-key entry from before `created_at`
        // existed, which sorts as older than anything.
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, None),
                shared(uid(1000), Some(5), "n-m"),
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.share_as.as_deref(), Some("n-m"));
    }

    #[test]
    fn the_name_is_the_same_whichever_key_the_caller_used() {
        // An access-key entry only matches the key in use, so when it could
        // suppress the share name the bucket appeared under two different names
        // for one person depending on which of their keys they signed with.
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                entry(ak("alice-key"), AccessLevel::ReadOnly, Some(100)),
                shared(uid(1000), Some(200), "nice-name"),
            ],
        );
        let with_that_key = effective_grant(&b, Some("alice-key"), 1000, &HashSet::new()).unwrap();
        let with_another = effective_grant(&b, Some("other-key"), 1000, &HashSet::new()).unwrap();
        assert_eq!(with_that_key.share_as, with_another.share_as);
        assert_eq!(with_that_key.share_as.as_deref(), Some("nice-name"));
    }

    #[test]
    fn naming_by_the_newer_entry_does_not_re_date_the_grant() {
        // The incumbency guarantee. The name now comes from the *newer* entry,
        // but `created_at` still comes from the oldest matching one — so which
        // bucket keeps a contested name is decided exactly as before.
        let b = bucket(
            "b",
            "canonical",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadOnly, Some(100)),
                shared(uid(1000), Some(900), "nice-name"),
            ],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.share_as.as_deref(), Some("nice-name"));
        assert_eq!(g.created_at, Some(100), "incumbency must still date from the oldest grant");

        // And that is what the contest uses: a rival whose only grant is newer
        // than 100 loses the name, as it did before this changed.
        let rival = bucket(
            "r",
            "nice-name",
            None,
            vec![entry(uid(1000), AccessLevel::ReadOnly, Some(500))],
        );
        let rg = effective_grant(&rival, Some("alice"), 1000, &HashSet::new()).unwrap();
        let r = resolve_visible(
            &caller(1000),
            vec![Candidate { bucket: rival, grant: rg }, Candidate { bucket: b, grant: g }],
        );
        assert_eq!(ids(&r), vec!["b"]);
        assert_eq!(names(&r), vec!["nice-name"]);
        assert_eq!(r.shadowed.len(), 1);
        assert_eq!(r.shadowed[0].bucket_id, "r");
    }

    #[test]
    fn older_same_ranked_grant_supplies_the_name() {
        let b = bucket(
            "b",
            "c",
            None,
            vec![shared(ak("alice"), Some(900), "newer"), shared(uid(1000), Some(5), "older")],
        );
        let g = effective_grant(&b, Some("alice"), 1000, &HashSet::new()).unwrap();
        assert_eq!(g.share_as.as_deref(), Some("older"));
    }

    /* ------------------------ the person's view ------------------------ */

    #[test]
    fn without_an_access_key_no_access_key_entry_matches() {
        // The person's view (companion §15 Q9): an access-key grant belongs to
        // one key, so it takes no part.
        let only_key =
            bucket("k", "data", None, vec![entry(ak("alice"), AccessLevel::ReadWrite, None)]);
        assert_eq!(effective_grant(&only_key, None, 1000, &HashSet::new()), None);
        assert!(effective_grant(&only_key, Some("alice"), 1000, &HashSet::new()).is_some());

        // Beside a uid grant it contributes nothing either: not the access
        // level, not the age.
        let both = bucket(
            "b",
            "data",
            None,
            vec![
                entry(ak("alice"), AccessLevel::ReadWrite, Some(1)),
                entry(uid(1000), AccessLevel::ReadOnly, Some(500)),
            ],
        );
        let g = effective_grant(&both, None, 1000, &HashSet::new()).unwrap();
        assert_eq!((g.access, g.created_at), (AccessLevel::ReadOnly, Some(500)));
    }
}
