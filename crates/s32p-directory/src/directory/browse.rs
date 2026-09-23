//! Browse roots (companion §9): what may be written, and which roots a person
//! sees.
//!
//! Pure. The backends fetch the documents and the caller's groups, and this
//! decides. Kept apart from `resolve`, which settles bucket names and never sees
//! a root.

use std::{
    collections::{BTreeMap, HashMap, HashSet, btree_map::Entry},
    sync::LazyLock,
};

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::directory::{
    layout::{principal_key, validate_bucket_name, validate_principal},
    types::{BrowseAclEntry, BrowseGrant, BrowseRootDoc, BrowseRootView, Principal},
};

/// A root id becomes a KV path segment, so it is held to the access-key charset.
static ROOT_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$").expect("valid root id regex")
});

/// The roots one index names: `index/browse_group/<name>` or
/// `index/browse_uid/<uid>`. It may name a root that no longer grants its
/// principal, never miss one that does: readers check the grant on the document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseIndexDoc {
    #[serde(default)]
    pub root_ids: Vec<String>,
}

/// Which root holds a name, at `index/browse_name/<name>`. Written with
/// check-and-set, so two roots cannot both take one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseNameClaimDoc {
    pub root_id: String,
}

pub fn validate_browse_root_id(root_id: &str) -> Result<()> {
    if !ROOT_ID_RE.is_match(root_id) {
        bail!("invalid browse root id {root_id:?}: must match {}", ROOT_ID_RE.as_str());
    }
    Ok(())
}

/// An absolute path in plain form: not `/` itself, and no empty, `.` or `..`
/// segment, which also rules out a trailing slash. Plain, so the one string that
/// is compared with the proxy's `allowed_data_path_roots`, and that a
/// registration's path is checked to lie beneath, names one directory.
pub fn validate_browse_path(path: &str) -> Result<()> {
    let plain = path.len() > 1
        && path.starts_with('/')
        && !path.contains('\0')
        && path[1..].split('/').all(|segment| !matches!(segment, "" | "." | ".."));
    if !plain {
        bail!(
            "invalid browse root path {path:?}: must be an absolute path other than /, without \
             empty, . or .. segments or a trailing slash"
        );
    }
    Ok(())
}

/// Every grant names a group or a uid, each valid as a grant's principal.
pub fn validate_browse_acl(acl: &[BrowseAclEntry]) -> Result<()> {
    for e in acl {
        if let Principal::AccessKey { access_key } = &e.principal {
            bail!(
                "a browse root cannot be granted to access key {access_key:?}: browsing is asked \
                 for by uid, with no key involved; grant a group or a uid"
            );
        }
        validate_principal(&e.principal)?;
    }
    Ok(())
}

/// What every write of a root holds it to, and every load of a YAML directory.
pub fn validate_browse_root(root: &BrowseRootDoc) -> Result<()> {
    validate_browse_root_id(&root.id)?;
    let which = || format!("browse root {} ({})", root.id, root.name);
    validate_bucket_name(&root.name).with_context(which)?;
    validate_browse_path(&root.path).with_context(which)?;
    validate_browse_acl(&root.acl).with_context(which)
}

/// One entry per principal, with the widest grant and the oldest stamp (`None`
/// counts as oldest), sorted for stable storage.
pub fn normalize_browse_acl(acl: Vec<BrowseAclEntry>) -> Vec<BrowseAclEntry> {
    let mut by_principal: BTreeMap<String, BrowseAclEntry> = BTreeMap::new();
    for e in acl {
        match by_principal.entry(principal_key(&e.principal)) {
            Entry::Vacant(slot) => {
                slot.insert(e);
            }
            Entry::Occupied(mut held) => {
                let held = held.get_mut();
                held.grant = held.grant.max(e.grant);
                held.created_at = match (held.created_at, e.created_at) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    _ => None,
                };
            }
        }
    }
    by_principal.into_values().collect()
}

/// Carry each principal's stamp from a stored ACL onto one written over it, so
/// re-stating a grant does not re-date it. New principals keep the stamp given.
pub fn inherit_browse_acl_created_at(
    stored: &[BrowseAclEntry],
    acl: Vec<BrowseAclEntry>,
) -> Vec<BrowseAclEntry> {
    let stamps: HashMap<String, Option<i64>> =
        stored.iter().map(|e| (principal_key(&e.principal), e.created_at)).collect();
    acl.into_iter()
        .map(|mut e| {
            if let Some(stamp) = stamps.get(&principal_key(&e.principal)) {
                e.created_at = *stamp;
            }
            e
        })
        .collect()
}

/// `acl` with `principal`'s grant set to `grant` — narrowed as well as widened —
/// and every other grant left alone. A grant it already held keeps its stamp; a
/// new one is stamped `now`.
pub fn with_browse_grant(
    acl: &[BrowseAclEntry],
    principal: Principal,
    grant: BrowseGrant,
    now: i64,
) -> Vec<BrowseAclEntry> {
    let key = principal_key(&principal);
    let created_at = acl
        .iter()
        .find(|e| principal_key(&e.principal) == key)
        .map_or(Some(now), |e| e.created_at);
    let mut out: Vec<BrowseAclEntry> =
        acl.iter().filter(|e| principal_key(&e.principal) != key).cloned().collect();
    out.push(BrowseAclEntry { principal, grant, created_at });
    normalize_browse_acl(out)
}

/// `acl` without `principal`'s grant, or `None` if it held none.
pub fn without_browse_grant(
    acl: &[BrowseAclEntry],
    principal: &Principal,
) -> Option<Vec<BrowseAclEntry>> {
    let key = principal_key(principal);
    let out: Vec<BrowseAclEntry> =
        acl.iter().filter(|e| principal_key(&e.principal) != key).cloned().collect();
    (out.len() != acl.len()).then_some(out)
}

/// The widest grant `root` gives the person with `uid` in `group_names`, or
/// `None` if no grant reaches them.
pub fn effective_browse_grant(
    root: &BrowseRootDoc,
    uid: u32,
    group_names: &HashSet<String>,
) -> Option<BrowseGrant> {
    browse_grant_via(root, uid, group_names).map(|(grant, _)| grant)
}

/// The widest grant, and **which of the person's own identities carried it** —
/// the entries at that width, in the document's order.
///
/// The second half is what a page needs to say why a root is there at all. It
/// is a list rather than one principal because a root really can reach somebody
/// several ways, and because the choice between them is not this crate's: a
/// grant to the login group means *everyone*, and which group that is belongs
/// to `s32p-admind`'s configuration (`auth.required_group`), not to a
/// directory. So the facts come out here and the sentence is chosen there.
///
/// Every principal returned is one of the **caller's own** identities, exactly
/// as [`NameSource::Grant`] is: it is the entry that matched *them*, and it
/// discloses nothing about who else holds the root.
///
/// [`NameSource::Grant`]: crate::directory::resolve::NameSource::Grant
pub fn browse_grant_via(
    root: &BrowseRootDoc,
    uid: u32,
    group_names: &HashSet<String>,
) -> Option<(BrowseGrant, Vec<Principal>)> {
    let reaching: Vec<&BrowseAclEntry> = root
        .acl
        .iter()
        .filter(|e| match &e.principal {
            Principal::Uid { uid: granted } => *granted == uid,
            Principal::GroupName { name } => group_names.contains(name),
            // Refused on every write and load (`validate_browse_acl`); one that
            // got past them reaches nobody.
            Principal::AccessKey { .. } => false,
        })
        .collect();
    let widest = reaching.iter().map(|e| e.grant).max()?;
    let via = reaching
        .iter()
        .filter(|e| e.grant == widest)
        .map(|e| e.principal.clone())
        .collect();
    Some((widest, via))
}

/// The roots a person holds a grant on, sorted by name.
///
/// `s32p-ctl` never writes two roots of one name, but a hand-edited YAML
/// directory can hold them. The smaller id is shown and the other logged, rather
/// than failing every root the person has.
pub fn browse_roots_visible(
    roots: impl IntoIterator<Item = BrowseRootDoc>,
    uid: u32,
    group_names: &HashSet<String>,
) -> Vec<BrowseRootView> {
    let mut roots: Vec<BrowseRootDoc> = roots.into_iter().collect();
    roots.sort_by(|a, b| a.id.cmp(&b.id));
    roots.dedup_by(|a, b| a.id == b.id);

    let mut by_name: BTreeMap<String, BrowseRootView> = BTreeMap::new();
    for root in roots {
        let Some((grant, via)) = browse_grant_via(&root, uid, group_names) else {
            continue;
        };
        match by_name.entry(root.name.clone()) {
            Entry::Occupied(shown) => tracing::warn!(
                name = root.name.as_str(),
                shown = shown.get().root_id.as_str(),
                hidden = root.id.as_str(),
                "two browse roots share a name; the one with the smaller id is shown"
            ),
            Entry::Vacant(slot) => {
                slot.insert(BrowseRootView {
                    root_id: root.id,
                    name: root.name,
                    path: root.path,
                    grant,
                    via,
                });
            }
        }
    }
    by_name.into_values().collect()
}

/// Refuse a set of roots in which a name is used twice. For a bulk write, before
/// its first write: the per-root claim would refuse from the middle of it.
pub fn check_browse_names_unique<'a>(
    roots: impl IntoIterator<Item = &'a BrowseRootDoc>,
) -> Result<()> {
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for root in roots {
        by_name.entry(root.name.as_str()).or_default().push(root.id.as_str());
    }
    let duplicates: Vec<String> = by_name
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(name, mut ids)| {
            ids.sort_unstable();
            format!("{name:?}: {}", ids.join(", "))
        })
        .collect();
    if !duplicates.is_empty() {
        bail!("browse root names used by more than one root: {}", duplicates.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(name: &str) -> Principal {
        Principal::GroupName { name: name.into() }
    }

    fn uid(uid: u32) -> Principal {
        Principal::Uid { uid }
    }

    fn entry(principal: Principal, grant: BrowseGrant, created_at: Option<i64>) -> BrowseAclEntry {
        BrowseAclEntry { principal, grant, created_at }
    }

    fn root(id: &str, name: &str, acl: Vec<BrowseAclEntry>) -> BrowseRootDoc {
        BrowseRootDoc {
            id: id.into(),
            name: name.into(),
            path: format!("/roots/{id}"),
            acl,
            created_at: None,
        }
    }

    fn groups(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_person_holds_the_widest_of_the_grants_that_reach_them() {
        let r = root(
            "r",
            "scratch",
            vec![
                entry(group("physics"), BrowseGrant::Browse, None),
                entry(uid(1000), BrowseGrant::BrowseRegister, None),
                entry(group("chemistry"), BrowseGrant::BrowseRegister, None),
            ],
        );
        let none = groups(&[]);
        assert_eq!(effective_browse_grant(&r, 1000, &none), Some(BrowseGrant::BrowseRegister));
        let physics = groups(&["physics"]);
        assert_eq!(effective_browse_grant(&r, 2000, &physics), Some(BrowseGrant::Browse));
        let both = groups(&["physics", "chemistry"]);
        assert_eq!(effective_browse_grant(&r, 2000, &both), Some(BrowseGrant::BrowseRegister));
        assert_eq!(effective_browse_grant(&r, 2000, &groups(&["biology"])), None);
    }

    #[test]
    fn the_grant_says_which_of_the_persons_own_identities_carried_it() {
        let r = root(
            "r",
            "scratch",
            vec![
                entry(group("s3-users"), BrowseGrant::Browse, None),
                entry(group("physics"), BrowseGrant::BrowseRegister, None),
                entry(uid(1000), BrowseGrant::BrowseRegister, None),
            ],
        );

        // Only the entries at the winning width, and only the ones that are
        // this person's: the page explains the grant it actually has.
        let (grant, via) = browse_grant_via(&r, 1000, &groups(&["s3-users", "physics"]))
            .expect("three grants reach them");
        assert_eq!(grant, BrowseGrant::BrowseRegister);
        assert_eq!(via, [group("physics"), uid(1000)], "in the document's order");

        // Somebody the login group alone reaches holds the narrower grant, and
        // the reason is that one entry.
        let (grant, via) =
            browse_grant_via(&r, 2000, &groups(&["s3-users"])).expect("everyone holds this root");
        assert_eq!((grant, via), (BrowseGrant::Browse, vec![group("s3-users")]));

        assert_eq!(browse_grant_via(&r, 2000, &groups(&["biology"])), None);
    }

    #[test]
    fn an_access_key_grant_written_past_the_checks_reaches_nobody() {
        let key = Principal::AccessKey { access_key: "alice".into() };
        let r = root("r", "scratch", vec![entry(key, BrowseGrant::BrowseRegister, None)]);
        assert_eq!(effective_browse_grant(&r, 1000, &groups(&["alice"])), None);
    }

    #[test]
    fn a_person_is_shown_their_roots_by_name_and_a_shared_name_once() {
        let mine = |id: &str, name: &str| {
            root(id, name, vec![entry(uid(1000), BrowseGrant::Browse, None)])
        };
        let theirs = root("r-4", "theirs", vec![entry(uid(2000), BrowseGrant::Browse, None)]);
        let shown = browse_roots_visible(
            vec![mine("r-2", "scratch"), mine("r-1", "scratch"), mine("r-3", "home"), theirs],
            1000,
            &groups(&[]),
        );
        let named: Vec<(&str, &str)> =
            shown.iter().map(|v| (v.name.as_str(), v.root_id.as_str())).collect();
        assert_eq!(named, [("home", "r-3"), ("scratch", "r-1")]);
        assert_eq!((shown[0].path.as_str(), shown[0].grant), ("/roots/r-3", BrowseGrant::Browse));
    }

    #[test]
    fn a_root_is_a_plain_absolute_path_a_name_and_group_or_uid_grants() {
        let ok =
            root("scratch", "scratch", vec![entry(group("physics"), BrowseGrant::Browse, None)]);
        assert!(validate_browse_root(&ok).is_ok());

        for path in [
            "scratch",
            "/",
            "",
            "/scratch/",
            "/scratch//x",
            "/scratch/./x",
            "/scratch/../etc",
            "/a\0b",
        ] {
            let refused = validate_browse_root(&BrowseRootDoc { path: path.into(), ..ok.clone() });
            let shown = format!("{:#}", refused.unwrap_err());
            assert!(shown.contains("invalid browse root path"), "{path:?}: {shown}");
        }
        for id in ["", "a/b", ".hidden", "x?version=1"] {
            let refused = validate_browse_root(&BrowseRootDoc { id: id.into(), ..ok.clone() });
            assert!(refused.is_err(), "{id:?}");
        }
        assert!(
            validate_browse_root(&BrowseRootDoc { name: "Scratch".into(), ..ok.clone() }).is_err()
        );

        let key = Principal::AccessKey { access_key: "alice".into() };
        let keyed =
            BrowseRootDoc { acl: vec![entry(key, BrowseGrant::Browse, None)], ..ok.clone() };
        let shown = format!("{:#}", validate_browse_root(&keyed).unwrap_err());
        assert!(shown.contains("browse root scratch") && shown.contains("access key"), "{shown}");
        let wildcard =
            BrowseRootDoc { acl: vec![entry(group("*"), BrowseGrant::Browse, None)], ..ok };
        assert!(validate_browse_root(&wildcard).is_err());
    }

    #[test]
    fn a_grant_replaces_the_principals_own_and_keeps_its_date() {
        let acl = vec![
            entry(group("physics"), BrowseGrant::Browse, Some(5)),
            entry(uid(1000), BrowseGrant::Browse, Some(7)),
        ];
        let widened = with_browse_grant(&acl, group("physics"), BrowseGrant::BrowseRegister, 900);
        assert_eq!(
            widened,
            [
                entry(group("physics"), BrowseGrant::BrowseRegister, Some(5)),
                entry(uid(1000), BrowseGrant::Browse, Some(7)),
            ]
        );
        let narrowed = with_browse_grant(&widened, group("physics"), BrowseGrant::Browse, 901);
        assert_eq!(narrowed[0].grant, BrowseGrant::Browse, "a grant is set, not only widened");
        let added = with_browse_grant(&acl, uid(2000), BrowseGrant::Browse, 900);
        assert_eq!(added.last(), Some(&entry(uid(2000), BrowseGrant::Browse, Some(900))));

        assert_eq!(
            without_browse_grant(&acl, &uid(1000)),
            Some(vec![entry(group("physics"), BrowseGrant::Browse, Some(5))])
        );
        assert_eq!(without_browse_grant(&acl, &uid(2000)), None);
    }

    #[test]
    fn duplicate_principals_merge_into_the_widest_grant_and_the_oldest_date() {
        let merged = normalize_browse_acl(vec![
            entry(uid(1000), BrowseGrant::Browse, Some(5)),
            entry(group("physics"), BrowseGrant::Browse, None),
            entry(uid(1000), BrowseGrant::BrowseRegister, Some(9)),
            entry(group("physics"), BrowseGrant::Browse, Some(3)),
        ]);
        assert_eq!(
            merged,
            [
                entry(group("physics"), BrowseGrant::Browse, None),
                entry(uid(1000), BrowseGrant::BrowseRegister, Some(5)),
            ]
        );
    }

    #[test]
    fn a_rewrite_keeps_each_standing_grants_date() {
        let stored = [entry(group("physics"), BrowseGrant::Browse, Some(5))];
        let written = inherit_browse_acl_created_at(
            &stored,
            vec![
                entry(group("physics"), BrowseGrant::BrowseRegister, Some(900)),
                entry(uid(1000), BrowseGrant::Browse, Some(900)),
            ],
        );
        let stamps: Vec<Option<i64>> = written.iter().map(|e| e.created_at).collect();
        assert_eq!(stamps, [Some(5), Some(900)]);
    }

    #[test]
    fn a_name_used_by_two_roots_is_refused_for_a_bulk_write() {
        let twice = [
            root("r-2", "scratch", vec![]),
            root("r-1", "scratch", vec![]),
            root("r-3", "home", vec![]),
        ];
        let refused = check_browse_names_unique(&twice).unwrap_err().to_string();
        assert!(refused.contains(r#""scratch": r-1, r-2"#), "{refused}");
        let once = [root("r-1", "scratch", vec![]), root("r-2", "home", vec![])];
        assert!(check_browse_names_unique(&once).is_ok());
    }
}
