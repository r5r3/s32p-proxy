//! `s32p keys`: what is decided here rather than by the service.
//!
//! A key name or suffix that cannot name a key is refused before anyone types a
//! password for it. And a scope is given as the names `s32p buckets` shows,
//! which the API does not take: it takes bucket ids, so the names are mapped
//! here, against the buckets the same login sees.

use anyhow::{Result, anyhow, bail};
use s32p_api::BucketsResponse;
use s32p_directory::validate_access_key;

/// The name a creation gives its key: the username, or `<username>-<suffix>`, as
/// `admind` names it (companion §10.1). An error for a suffix that cannot name a
/// key.
pub fn new_key_name(username: &str, suffix: Option<&str>) -> Result<String> {
    let name = match suffix {
        None => username.to_string(),
        Some("") => bail!("the suffix is empty; leave it out to name the key like your username"),
        Some(suffix) => format!("{username}-{suffix}"),
    };
    validate_access_key(&name).map_err(|_| {
        anyhow!("that suffix cannot name a key: use letters, digits, '.', '_' and '-'")
    })?;
    Ok(name)
}

/// A key named on the command line, if it could be one.
pub fn key_name(access_key: &str) -> Result<&str> {
    validate_access_key(access_key)
        .map_err(|_| anyhow!("{access_key:?} cannot be a key's name; `s32p keys` lists yours"))?;
    Ok(access_key)
}

/// The ids of the buckets a scope names, sorted and each once.
///
/// Each of `names` is a bucket's name as `s32p buckets` shows it, or the id of a
/// bucket a name conflict hides, which has no name of its own to be given by. A
/// shown bucket's id is not taken for its name: one word meaning either would
/// let a bucket named like another's id scope the wrong one.
pub fn bucket_ids(names: &[String], seen: &BucketsResponse) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    let mut unknown = Vec::new();
    for name in names {
        if let Some(shown) = seen.buckets.iter().find(|b| &b.name == name) {
            ids.push(shown.bucket_id.clone());
        } else if let Some(hidden) = seen.conflicts.iter().find(|c| &c.bucket_id == name) {
            ids.push(hidden.bucket_id.clone());
        } else {
            unknown.push(format!("{name:?}"));
        }
    }
    if !unknown.is_empty() {
        bail!(
            "you have no bucket named {}: `s32p buckets` lists yours, and a bucket a name \
             conflict hides is given by its BUCKET ID",
            unknown.join(", ")
        );
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use s32p_api::{AccessLevel, BucketEntry, ConflictEntry, NameSource};

    use super::*;

    fn seen() -> BucketsResponse {
        let shown = |id: &str, name: &str| BucketEntry {
            bucket_id:   id.into(),
            name:        name.into(),
            access:      AccessLevel::ReadWrite,
            owned:       true,
            owner:       None,
            data_path:   None,
            name_source: NameSource::Owner,
        };
        BucketsResponse {
            // `b-2` is also a bucket's name, to tell a name from an id.
            buckets:   vec![shown("b-1", "data"), shown("b-2", "team"), shown("b-3", "b-2")],
            conflicts: vec![ConflictEntry {
                bucket_id:   "b-4".into(),
                name:        "data".into(),
                kept_by:     "b-1".into(),
                owner:       None,
                name_source: NameSource::Owner,
            }],
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_scope_names_buckets_as_shown_and_a_hidden_one_by_its_id() {
        let ids = bucket_ids(&names(&["team", "data", "b-4", "data"]), &seen()).unwrap();
        assert_eq!(ids, ["b-1", "b-2", "b-4"], "the name `data` is the bucket shown under it");
        assert_eq!(bucket_ids(&names(&["b-2"]), &seen()).unwrap(), ["b-3"], "a name, not an id");
    }

    #[test]
    fn a_scope_naming_what_is_not_seen_names_every_such_argument() {
        let refused = bucket_ids(&names(&["data", "b-1", "nope"]), &seen()).unwrap_err();
        let shown = refused.to_string();
        assert!(shown.starts_with(r#"you have no bucket named "b-1", "nope":"#), "{shown}");
    }

    #[test]
    fn a_key_is_named_like_the_username_or_with_a_suffix() {
        assert_eq!(new_key_name("alice", None).unwrap(), "alice");
        assert_eq!(new_key_name("alice", Some("ci")).unwrap(), "alice-ci");
        for refused in [Some(""), Some("c i"), Some("ci/../x")] {
            assert!(new_key_name("alice", refused).is_err(), "{refused:?}");
        }
        assert!(key_name("alice-ci").is_ok());
        assert!(key_name("../buckets").is_err(), "a name that would change the path");
    }
}
