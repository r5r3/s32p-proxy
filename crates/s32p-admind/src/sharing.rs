//! The share-time name check (companion §4.4): whether a share would reach its
//! recipient under the name it proposes, and if not, a name that would.
//!
//! Pure functions over what the caller has already read, so the rules can be
//! tested without a directory. The share routes (phase 5.3) read the inputs —
//! the recipient's unscoped view for a person, the group's own grants for a
//! group — and turn the answer into a response.
//!
//! **What "taken" means.** A share's name is refused if the recipient already
//! has *another* bucket bound to it, whatever that bucket's rank. The weaker
//! rule — refuse only what would shadow the new share — is wrong in the other
//! direction: a direct share (rank 2) outranks a group share (rank 3), so it
//! would be accepted and then take the name away from the group bucket the
//! recipient was already using under it. §4.3's promise is that nothing a
//! person is already using changes under them; a share must not break it
//! either. The same bucket is never a conflict with itself: re-sharing it under
//! a new name is the owner renaming their own share.
//!
//! **What the answer says.** Free or taken, and at most one suggestion — never
//! the recipient's names. That is the one bit per attempt §4.4 accepts, and the
//! per-uid rate limit bounds the attempts.

#![cfg_attr(not(test), expect(dead_code, reason = "the share routes arrive in phase 5.3"))]

use std::collections::HashSet;

use s32p_directory::{Principal, Resolved, validate_bucket_name};

/// The longest suffix a suggestion counts to. A name that is taken ninety-eight
/// times over is not one to suggest variations of.
const MAX_SUFFIX: u32 = 99;

/// The answer to "may this share use this name".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameCheck {
    Free,
    /// Another bucket of the recipient's has it. `suggestion` is a name that is
    /// free, when one could be made.
    Taken {
        suggestion: Option<String>,
    },
}

/// A share to one person: `recipient` is their view, **unscoped** — every key
/// of theirs, since a share reaches all of them (§4.4) — as `buckets_for_uid`
/// resolves it.
pub fn check_user_share(recipient: &Resolved, bucket_id: &str, name: &str) -> NameCheck {
    let taken: HashSet<&str> = recipient
        .views
        .iter()
        .filter(|v| v.bucket_id != bucket_id)
        .map(|v| v.bucket_name.as_str())
        .collect();
    answer(&taken, name)
}

/// A share to a group: `existing` is the group's own grants as
/// `(bucket_id, name)` (`OpenBaoAdmin::group_share_names`). Never its members'
/// views — that is the fan-out and the leak §4.4 rejects.
pub fn check_group_share(existing: &[(String, String)], bucket_id: &str, name: &str) -> NameCheck {
    let taken: HashSet<&str> = existing
        .iter()
        .filter(|(id, _)| id != bucket_id)
        .map(|(_, name)| name.as_str())
        .collect();
    answer(&taken, name)
}

/// The name a share proposes when its sharer names none.
///
/// For a person, the bucket's own name. For a group, `<group>-<name>` (§4.3):
/// two groups sharing `data` to one member is the collision a check cannot
/// see, since it never looks at members, and prefixing makes it rare. A group
/// name may hold characters a bucket name may not, so it is lowercased and
/// anything else becomes `-`; if the result is still no valid bucket name —
/// too long, say — the bucket's own name it is, and the check decides.
pub fn default_share_name(principal: &Principal, bucket_name: &str) -> String {
    let Principal::GroupName { name: group } = principal else {
        return bucket_name.to_string();
    };
    let group: String = group
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
        .collect();
    let prefixed = format!("{group}-{bucket_name}");
    match validate_bucket_name(&prefixed) {
        Ok(()) => prefixed,
        Err(_) => bucket_name.to_string(),
    }
}

fn answer(taken: &HashSet<&str>, name: &str) -> NameCheck {
    if !taken.contains(name) {
        return NameCheck::Free;
    }
    NameCheck::Taken { suggestion: suggest(taken, name) }
}

/// `name-2`, `name-3`, … — the first that is free and a valid bucket name. The
/// stem is shortened to leave room for the suffix, and never ends in a
/// character a bucket name may not end in.
fn suggest(taken: &HashSet<&str>, name: &str) -> Option<String> {
    (2..=MAX_SUFFIX).find_map(|n| {
        let suffix = format!("-{n}");
        let room = 63usize.saturating_sub(suffix.len());
        let stem: String = name.chars().take(room).collect();
        let candidate = format!("{}{suffix}", stem.trim_end_matches(['-', '.']));
        (validate_bucket_name(&candidate).is_ok() && !taken.contains(candidate.as_str()))
            .then_some(candidate)
    })
}

#[cfg(test)]
mod tests {
    use s32p_directory::{AccessLevel, BucketView, NameSource};

    use super::*;

    fn view(bucket_id: &str, name: &str) -> BucketView {
        BucketView {
            bucket_id:   bucket_id.into(),
            bucket_name: name.into(),
            data_path:   format!("/data/{bucket_id}"),
            access:      AccessLevel::ReadOnly,
            owner_uid:   None,
            name_source: NameSource::Owner,
        }
    }

    fn seeing(views: &[(&str, &str)]) -> Resolved {
        Resolved {
            views:    views.iter().map(|(id, name)| view(id, name)).collect(),
            shadowed: Vec::new(),
        }
    }

    #[test]
    fn a_name_the_recipient_does_not_use_is_free() {
        let alice = seeing(&[("b-own", "results")]);
        assert_eq!(check_user_share(&alice, "b-new", "data"), NameCheck::Free);
    }

    #[test]
    fn a_name_bound_to_another_bucket_is_taken_whatever_its_rank() {
        // A group share binds "data" at rank 3. A direct share would outrank it
        // and take the name — re-pointing what alice already uses — so it is
        // refused, not accepted and resolved.
        let mut alice = seeing(&[("b-group", "data")]);
        alice.views[0].name_source =
            NameSource::Grant { principal: Principal::GroupName { name: "physics".into() } };
        assert_eq!(
            check_user_share(&alice, "b-new", "data"),
            NameCheck::Taken { suggestion: Some("data-2".into()) }
        );
    }

    #[test]
    fn the_bucket_itself_is_no_conflict() {
        // Re-sharing under the name the recipient already sees it by, or
        // renaming the share: the owner acting on their own grant.
        let alice = seeing(&[("b-shared", "data")]);
        assert_eq!(check_user_share(&alice, "b-shared", "data"), NameCheck::Free);
    }

    #[test]
    fn the_suggestion_skips_names_that_are_taken_too() {
        let alice = seeing(&[("b-1", "data"), ("b-2", "data-2"), ("b-3", "data-3")]);
        assert_eq!(
            check_user_share(&alice, "b-new", "data"),
            NameCheck::Taken { suggestion: Some("data-4".into()) }
        );
    }

    #[test]
    fn a_suggestion_for_a_long_name_is_still_a_bucket_name() {
        // 63 characters, the most a bucket name may have, and a dash where the
        // stem is cut: the suffix must replace, not extend, and the stem must
        // not end in a dash before its own.
        let long = format!("{}-{}", "a".repeat(60), "bc");
        assert_eq!(long.len(), 63);
        let alice = seeing(&[("b-1", &long)]);
        let NameCheck::Taken { suggestion: Some(s) } = check_user_share(&alice, "b-new", &long)
        else {
            panic!("a suggestion is expected");
        };
        assert!(validate_bucket_name(&s).is_ok(), "{s}");
        assert_eq!(s, format!("{}-2", "a".repeat(60)));
    }

    #[test]
    fn a_name_taken_past_every_suffix_gets_no_suggestion() {
        let mut names = vec!["data".to_string()];
        names.extend((2..=MAX_SUFFIX).map(|n| format!("data-{n}")));
        let views: Vec<(String, String)> =
            names.iter().enumerate().map(|(i, n)| (format!("b-{i}"), n.clone())).collect();
        let refs: Vec<(&str, &str)> =
            views.iter().map(|(id, n)| (id.as_str(), n.as_str())).collect();
        assert_eq!(
            check_user_share(&seeing(&refs), "b-new", "data"),
            NameCheck::Taken { suggestion: None }
        );
    }

    #[test]
    fn a_group_share_is_checked_against_the_groups_own_grants() {
        let physics =
            vec![("b-a".to_string(), "physics-data".to_string()), ("b-b".into(), "runs".into())];
        assert_eq!(check_group_share(&physics, "b-new", "results"), NameCheck::Free);
        assert_eq!(
            check_group_share(&physics, "b-new", "runs"),
            NameCheck::Taken { suggestion: Some("runs-2".into()) }
        );
        // Re-sharing one of them to the group is no conflict with itself.
        assert_eq!(check_group_share(&physics, "b-b", "runs"), NameCheck::Free);
    }

    #[test]
    fn the_default_name_prefixes_a_group_and_leaves_a_person_alone() {
        let alice = Principal::Uid { uid: 1000 };
        assert_eq!(default_share_name(&alice, "data"), "data");

        let group = |name: &str| Principal::GroupName { name: name.into() };
        assert_eq!(default_share_name(&group("physics"), "data"), "physics-data");
        // Characters a group may have and a bucket name may not.
        assert_eq!(default_share_name(&group("Lab_Admins"), "data"), "lab-admins-data");
        // Too long once prefixed: the bucket's own name, and the check decides.
        let long = "g".repeat(60);
        assert_eq!(default_share_name(&group(&long), "data"), "data");
    }
}
