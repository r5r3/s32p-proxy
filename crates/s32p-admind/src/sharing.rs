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
//!
//! Which is why the suggestion is **drawn at random from the free names**, not
//! the lowest free one. `data-3` as the first free suffix says that `data-2` is
//! taken as well, and walking the suffixes reads out a page of the recipient's
//! namespace from one request — far past the one bit. Drawn at random it says
//! only that the name it names is free, which is what an attempt was already
//! allowed to learn.

use std::collections::HashSet;

use rand::Rng;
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
/// For a person, the bucket's own name. For a group, **`<owner>-<name>`**
/// (§4.3).
///
/// The prefix exists for the collision a check cannot see: two groups each
/// sharing a `data` to one member, which the group check never notices because
/// it never looks at members. The owner disambiguates that as completely as
/// the group does — a bucket name is unique in its owner's namespace, so two
/// buckets that could collide never have the same owner — and it says the more
/// useful thing. **How** somebody comes to see a bucket is already on the page
/// (`name_source`); **whose** it is, is what the name would not otherwise
/// carry.
///
/// A username may hold characters a bucket name may not, so it is lowercased
/// and anything else becomes `-`; if the result is still no valid bucket name
/// — too long, say, or an owner with no name at all — the bucket's own name it
/// is, and the check decides.
pub fn default_share_name(principal: &Principal, owner: &str, bucket_name: &str) -> String {
    if !matches!(principal, Principal::GroupName { .. }) {
        return bucket_name.to_string();
    }
    let owner: String = owner
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
        .collect();
    let prefixed = format!("{owner}-{bucket_name}");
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

/// One of `name-2` … `name-99` that is free and a valid bucket name, **drawn at
/// random** rather than the lowest — see the module docs. The stem is shortened
/// to leave room for the suffix, and never ends in a character a bucket name may
/// not end in. `None` when none of them is free.
fn suggest(taken: &HashSet<&str>, name: &str) -> Option<String> {
    let free: Vec<String> = (2..=MAX_SUFFIX)
        .filter_map(|n| {
            let suffix = format!("-{n}");
            let room = 63usize.saturating_sub(suffix.len());
            let stem: String = name.chars().take(room).collect();
            let candidate = format!("{}{suffix}", stem.trim_end_matches(['-', '.']));
            (validate_bucket_name(&candidate).is_ok() && !taken.contains(candidate.as_str()))
                .then_some(candidate)
        })
        .collect();
    free.get(rand::thread_rng().gen_range(0..free.len().max(1))).cloned()
}

#[cfg(test)]
mod tests {
    use s32p_directory::{AccessLevel, BucketView, NameSource};

    use super::*;

    fn view(bucket_id: &str, name: &str) -> BucketView {
        BucketView {
            bucket_id:       bucket_id.into(),
            bucket_name:     name.into(),
            data_path:       format!("/data/{bucket_id}"),
            access:          AccessLevel::ReadOnly,
            owner_uid:       None,
            name_source:     NameSource::Owner,
            public:          None,
            public_listable: None,
            public_assigned: false,
        }
    }

    /// A suggestion is usable and does not name something the recipient has —
    /// but *which* of the free names it is, is deliberately not asserted: it is
    /// drawn at random so that it cannot be read as "everything below me is
    /// taken".
    fn free_suggestion(answer: &NameCheck, taken: &[&str], stem: &str) -> String {
        let NameCheck::Taken { suggestion: Some(name) } = answer else {
            panic!("a suggestion is expected: {answer:?}");
        };
        assert!(validate_bucket_name(name).is_ok(), "{name}");
        assert!(!taken.contains(&name.as_str()), "{name} is one the recipient has");
        assert!(name.starts_with(stem), "{name} is not a variation of {stem}");
        name.clone()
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
        free_suggestion(&check_user_share(&alice, "b-new", "data"), &["data"], "data-");
    }

    #[test]
    fn the_bucket_itself_is_no_conflict() {
        // Re-sharing under the name the recipient already sees it by, or
        // renaming the share: the owner acting on their own grant.
        let alice = seeing(&[("b-shared", "data")]);
        assert_eq!(check_user_share(&alice, "b-shared", "data"), NameCheck::Free);
    }

    #[test]
    fn a_suggestion_is_free_and_says_nothing_about_the_names_that_are_not() {
        // The recipient holds `data`, `data-2` and `data-3`. The old answer was
        // always `data-4`, which told the caller the two in between were taken —
        // and walking the suffixes read out a page of somebody's namespace from
        // one request. Now it is one of the free ones, drawn at random.
        let taken = ["data", "data-2", "data-3"];
        let alice = seeing(&[("b-1", "data"), ("b-2", "data-2"), ("b-3", "data-3")]);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            seen.insert(free_suggestion(
                &check_user_share(&alice, "b-new", "data"),
                &taken,
                "data-",
            ));
        }
        assert!(
            seen.len() > 1,
            "a suggestion drawn at random must not always be the same name: {seen:?}"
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
        let s = free_suggestion(&check_user_share(&alice, "b-new", &long), &[&long], "a");
        assert!(s.len() <= 63 && s.starts_with(&"a".repeat(60)), "{s}");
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
        free_suggestion(&check_group_share(&physics, "b-new", "runs"), &["runs"], "runs-");
        // Re-sharing one of them to the group is no conflict with itself.
        assert_eq!(check_group_share(&physics, "b-b", "runs"), NameCheck::Free);
    }

    #[test]
    fn a_group_share_is_offered_under_its_owners_name_and_a_direct_one_is_not() {
        // A direct share is one the two of them agreed to; it keeps the
        // bucket's own name, and follows a rename of it.
        let alice = Principal::Uid { uid: 1000 };
        assert_eq!(default_share_name(&alice, "bob", "data"), "data");

        let group = |name: &str| Principal::GroupName { name: name.into() };
        assert_eq!(default_share_name(&group("physics"), "bob", "data"), "bob-data");
        // The group's name does not enter into it: two groups sharing a `data`
        // to one member are two different buckets, and two buckets that could
        // collide never have the same owner.
        assert_eq!(default_share_name(&group("chemistry"), "bob", "data"), "bob-data");
        assert_eq!(default_share_name(&group("chemistry"), "carol", "data"), "carol-data");

        // Characters a username may have and a bucket name may not.
        let cased = default_share_name(&group("physics"), "Bob.Smith", "data");
        assert_eq!(cased, "bob.smith-data");
        assert_eq!(default_share_name(&group("physics"), "a_b", "data"), "a-b-data");

        // Too long once prefixed, and an owner with no name at all: the
        // bucket's own name, and the check decides.
        assert_eq!(default_share_name(&group("physics"), &"o".repeat(60), "data"), "data");
        assert_eq!(default_share_name(&group("physics"), "", "data"), "data");
    }
}
