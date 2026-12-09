//! `s32p register|unregister|share|unshare|shares|alias`: what is decided here
//! rather than by the service.
//!
//! The API takes bucket ids; a person types the names `s32p buckets` shows. So
//! a name is mapped here, against the buckets the same login sees — and a
//! command that cannot apply to the bucket named is refused before anyone types
//! a password for it: a share of a bucket that is not yours, an alias on one
//! that is.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use s32p_api::{BucketsResponse, Recipient};
use s32p_directory::validate_bucket_name;

/// One of the caller's own buckets, by the name `s32p buckets` shows or by its
/// id: `(bucket_id, name)`. The name first, as for a scope — a bucket named like
/// another's id is the one meant.
pub fn owned<'a>(bucket: &str, seen: &'a BucketsResponse) -> Result<(&'a str, &'a str)> {
    let mine = || seen.buckets.iter().filter(|b| b.owned);
    mine()
        .find(|b| b.name == bucket)
        .or_else(|| mine().find(|b| b.bucket_id == bucket))
        .map(|b| (b.bucket_id.as_str(), b.name.as_str()))
        .ok_or_else(|| {
            let shared = seen.buckets.iter().any(|b| !b.owned && b.name == bucket);
            if shared {
                anyhow!(
                    "{bucket:?} is shared with you, not yours: only its owner registers, shares \
                     or unregisters it"
                )
            } else {
                anyhow!("you own no bucket named {bucket:?}; `s32p buckets` lists yours")
            }
        })
}

/// A bucket shared with the caller, for an alias: by the name it is shown
/// under, or — one a name conflict hides has none — by its id. Your own bucket
/// is refused here: your name for it always wins, so an alias could never apply.
pub fn shared_with_me<'a>(bucket: &str, seen: &'a BucketsResponse) -> Result<&'a str> {
    if let Some(shown) = seen.buckets.iter().find(|b| b.name == bucket) {
        if shown.owned {
            bail!(
                "{bucket:?} is your own bucket, and your name for it always wins; an alias is for \
                 a bucket shared with you"
            );
        }
        return Ok(&shown.bucket_id);
    }
    if let Some(hidden) = seen.conflicts.iter().find(|c| c.bucket_id == bucket) {
        return Ok(&hidden.bucket_id);
    }
    bail!(
        "you see no bucket named {bucket:?}: `s32p buckets` lists yours, and a bucket a name \
         conflict hides is given by its BUCKET ID"
    )
}

/// Whom a share is for: `user:<name>`, `group:<name>`, or a bare username. For
/// a withdrawal, also `uid:<n>` and `key:<access key>`, as `s32p shares` lists
/// grants somebody else wrote.
pub fn recipient(to: &str) -> Result<Recipient> {
    // A bare name is spelled out and parsed, never built directly: the parse is
    // what holds the value to a charset that stays inside one path segment.
    let spelled = if to.contains(':') { to.to_string() } else { format!("user:{to}") };
    spelled.parse().map_err(|_| {
        anyhow!("{to:?} is not a recipient: give user:<name> or group:<name>, or just a username")
    })
}

/// A recipient a share can be made to: a person or a group.
pub fn share_recipient(to: &str) -> Result<Recipient> {
    let to = recipient(to)?;
    if !to.can_be_shared_with() {
        bail!("a share is made to user:<name> or group:<name>; {to} may only be withdrawn");
    }
    Ok(to)
}

/// A name for a bucket, or a share, or an alias, if it could be one.
pub fn bucket_name(name: &str) -> Result<&str> {
    validate_bucket_name(name).map_err(|_| {
        anyhow!(
            "{name:?} is not a usable bucket name: 3–63 characters of a–z, 0–9, dots and dashes, \
             starting and ending with a letter or digit"
        )
    })?;
    Ok(name)
}

/// The directory a registration names: absolute, as a listing gives it, with
/// the spelling kept — not resolved through symbolic links, since the service
/// matches it against the browse roots as they are spelled.
///
/// A `..` is refused rather than resolved: through a link it goes elsewhere than
/// its spelling says, and the service addresses a path, it does not compute one.
pub fn directory(path: &Path) -> Result<PathBuf> {
    let absolute =
        std::path::absolute(path).with_context(|| format!("make {} absolute", path.display()))?;
    if absolute.components().any(|c| c == std::path::Component::ParentDir) {
        bail!("give the directory without `..` in it: {}", path.display());
    }
    Ok(absolute)
}

/// Whether the caller already has a bucket named `name` of their own: refused
/// before the password, as the service would refuse it after.
pub fn name_free(name: &str, seen: &BucketsResponse) -> Result<()> {
    if seen.buckets.iter().any(|b| b.owned && b.name == name) {
        bail!("you already have a bucket named {name:?}; choose another name");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use s32p_api::{AccessLevel, BucketEntry, ConflictEntry, NameSource};

    use super::*;

    fn seen() -> BucketsResponse {
        let entry = |id: &str, name: &str, owned: bool| BucketEntry {
            bucket_id: id.into(),
            name: name.into(),
            access: AccessLevel::ReadWrite,
            owned,
            owner: None,
            data_path: None,
            public: None,
            public_listable: None,
            public_assigned: false,
            name_source: NameSource::Owner,
        };
        BucketsResponse {
            buckets:   vec![
                entry("b-1", "data", true),
                entry("b-2", "from-bob", false),
                // A bucket named like another's id.
                entry("b-3", "b-1", true),
            ],
            conflicts: vec![ConflictEntry {
                bucket_id:   "b-4".into(),
                name:        "data".into(),
                kept_by:     "b-1".into(),
                owner:       None,
                name_source: NameSource::Owner,
            }],
        }
    }

    #[test]
    fn an_own_bucket_is_named_as_shown_or_by_its_id() {
        assert_eq!(owned("data", &seen()).unwrap(), ("b-1", "data"));
        assert_eq!(owned("b-1", &seen()).unwrap(), ("b-3", "b-1"), "a name, before an id");
        assert_eq!(owned("b-3", &seen()).unwrap(), ("b-3", "b-1"));
        let shared = owned("from-bob", &seen()).unwrap_err().to_string();
        assert!(shared.contains("shared with you, not yours"), "{shared}");
        let none = owned("nope", &seen()).unwrap_err().to_string();
        assert!(none.starts_with(r#"you own no bucket named "nope""#), "{none}");
    }

    #[test]
    fn an_alias_is_for_a_bucket_shared_with_you_shown_or_hidden() {
        assert_eq!(shared_with_me("from-bob", &seen()).unwrap(), "b-2");
        assert_eq!(shared_with_me("b-4", &seen()).unwrap(), "b-4", "a hidden one by its id");
        let own = shared_with_me("data", &seen()).unwrap_err().to_string();
        assert!(own.contains("your own bucket"), "{own}");
        assert!(shared_with_me("b-2", &seen()).is_err(), "a shown bucket by its name only");
    }

    #[test]
    fn a_recipient_is_a_username_or_spelled_with_its_kind() {
        assert_eq!(recipient("bob").unwrap(), Recipient::User("bob".into()));
        assert_eq!(recipient("group:physics").unwrap(), Recipient::Group("physics".into()));
        assert_eq!(recipient("uid:4242").unwrap(), Recipient::Uid(4242));
        assert!(recipient("team:x").is_err());
        // A bare name is held to the same charset as a spelled-out one: these
        // would otherwise leave their path segment.
        for bad in ["bob?evil", "../../credentials", "a b", "a/b"] {
            assert!(recipient(bad).is_err(), "{bad:?}");
        }
        assert!(share_recipient("uid:4242").is_err(), "withdrawable, never shared with");
        assert!(share_recipient("group:physics").is_ok());
    }

    #[test]
    fn a_registration_keeps_the_path_as_spelled_and_a_name_it_can_use() {
        let relative = directory(Path::new("runs/2026")).unwrap();
        assert!(relative.is_absolute() && relative.ends_with("runs/2026"));
        assert_eq!(directory(Path::new("/scratch/./b")).unwrap(), Path::new("/scratch/b"));
        assert!(directory(Path::new("/scratch/a/../b")).is_err(), "not resolved, refused");
        assert!(bucket_name("runs-2026").is_ok());
        assert!(bucket_name("Runs_2026").is_err());
        assert!(name_free("data", &seen()).is_err());
        assert!(name_free("from-bob", &seen()).is_ok(), "only your own names are yours");
    }
}
