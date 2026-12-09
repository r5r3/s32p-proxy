//! Publishing one's own bucket for anonymous read (companion §17).
//!
//! The public name is `<random-prefix>-<suffix>`: a CSPRNG prefix minted at
//! publish time (the capability — guessing it is infeasible, and rotating it
//! revokes every URL minted under the old one), and an owner-chosen suffix that
//! defaults to the bucket's canonical name. Both are composed here, in the
//! contract, so the service, the CLI and the web UI backend cannot disagree
//! about the shape.

use s32p_directory::validate_bucket_name;
use serde::{Deserialize, Serialize};

/// Length of the random prefix, in characters of `[a-z0-9]`. 12 characters of
/// a 36-symbol alphabet is about 62 bits — enough that a name cannot be
/// guessed, which is what makes the public URL a capability URL (§17.2).
///
/// Fixed, not stored: [`split_public_name`] recovers the suffix by cutting at
/// this length plus the dash, so a name written by this build always splits
/// back into its two halves.
pub const PUBLIC_PREFIX_LEN: usize = s32p_directory::PUBLIC_PREFIX_LEN;

/// `POST /v1/buckets/{id}/public`: publish one of the caller's own buckets.
///
/// Carries the **password**, like every change that widens a bucket's reach
/// beyond the cluster (§8.6 measure 4): a portal token alone must not be able
/// to publish. Absent, a password the web UI's session confirmed a moment ago
/// stands in (design note 2026-12-09); with neither, the answer is
/// [`crate::ErrorCode::PasswordRequired`]. `suffix` is the owner-chosen tail
/// of the public name, defaulting to the bucket's canonical name. `listable`
/// asks that anonymous callers may list the bucket's keys (§17.10 Q8); it
/// defaults to `false`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix:   Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for PublishRequest {
    /// Never the password, in a log line or a panic.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishRequest")
            .field("suffix", &self.suffix)
            .field("listable", &self.listable)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `PUT /v1/buckets/{id}/public`: change the settings of a published bucket.
/// At least one of `suffix` and `listable` must be set. The prefix — the
/// capability — is never touched here, so outstanding URLs keep working unless
/// the suffix changes.
///
/// Signed with a portal token. **The password only when the change widens**:
/// turning anonymous listing *on* hands every holder of the URL the whole key
/// list, so it carries `password` like a publish does (§8.6 measure 4);
/// without one the answer is [`crate::ErrorCode::PasswordRequired`]. A suffix
/// change and turning listing off need none, and a password sent with them is
/// not checked.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix:   Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for PublicUpdateRequest {
    /// Never the password, in a log line or a panic.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicUpdateRequest")
            .field("suffix", &self.suffix)
            .field("listable", &self.listable)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `POST /v1/buckets/{id}/public/rotate`: mint a new random prefix, keeping the
/// suffix. Every URL under the old prefix stops resolving — this is the
/// revocation for a leaked URL (§17.2). Token only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateRequest {}

/// What a publish, settings change or rotation answered: the public name now
/// in effect, the listing flag in effect, and how long until the proxy serves
/// it (0 when the proxy confirmed the change at once).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicResult {
    pub bucket_id:           String,
    pub public_name:         String,
    pub listable:            bool,
    pub visible_within_secs: u32,
}

/// What an unpublish answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpublishedResult {
    pub bucket_id:           String,
    pub visible_within_secs: u32,
}

/// Compose the public name from a random `prefix` and an optional owner-chosen
/// `suffix`: `<prefix>-<suffix>`, or just `<prefix>` when `suffix` is `None` or
/// empty (Decided 2026-11-01, §17.2: prefix-only names for applications that
/// want a purely random address — the suffix adds no entropy, so this loses
/// nothing but the readable hint). Returns `None` if the result cannot be a
/// bucket name — over 63 characters, or ending in a character a bucket name
/// may not end in. A suffix that does not fit is shortened from the end, never
/// below the point where the name would stop being valid; the caller decides
/// what to tell the user about the shortening.
pub fn compose_public_name(prefix: &str, suffix: Option<&str>) -> Option<String> {
    if prefix.len() != PUBLIC_PREFIX_LEN
        || !prefix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let suffix = suffix.unwrap_or("").trim_end_matches(['-', '.']);
    let name = if suffix.is_empty() {
        prefix.to_string()
    } else {
        let room = 63usize.saturating_sub(PUBLIC_PREFIX_LEN + 1);
        let suffix: String = suffix.chars().take(room).collect();
        format!("{prefix}-{suffix}")
    };
    validate_bucket_name(&name).ok().map(|_| name)
}

/// Split a public name written by this build into its `(prefix, suffix)`.
///
/// The prefix is the first [`PUBLIC_PREFIX_LEN`] characters; a name of exactly
/// that length is prefix-only (`suffix` is `None`), otherwise the next
/// character must be the dash and the rest is the suffix. Anything else is not
/// a name this build composed, and the caller treats it as opaque.
pub fn split_public_name(name: &str) -> Option<(&str, Option<&str>)> {
    let (prefix, rest) = name.split_at_checked(PUBLIC_PREFIX_LEN)?;
    if prefix.len() != PUBLIC_PREFIX_LEN {
        return None;
    }
    if rest.is_empty() {
        return Some((prefix, None));
    }
    let suffix = rest.strip_prefix('-')?;
    Some((prefix, if suffix.is_empty() { None } else { Some(suffix) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_composed_name_round_trips_through_split() {
        let name = compose_public_name("k3x9v2abc012", Some("my-data")).unwrap();
        assert_eq!(name, "k3x9v2abc012-my-data");
        assert_eq!(split_public_name(&name), Some(("k3x9v2abc012", Some("my-data"))));
    }

    #[test]
    fn no_suffix_composes_to_the_bare_prefix_and_splits_back_to_none() {
        for suffix in [None, Some("")] {
            let name = compose_public_name("k3x9v2abc012", suffix).unwrap();
            assert_eq!(name, "k3x9v2abc012", "prefix-only, no dash");
            assert!(validate_bucket_name(&name).is_ok());
            assert_eq!(split_public_name(&name), Some(("k3x9v2abc012", None)));
        }
    }

    #[test]
    fn a_long_suffix_is_shortened_to_a_valid_name_not_rejected() {
        let long = "d".repeat(80);
        let name = compose_public_name("k3x9v2abc012", Some(&long)).unwrap();
        assert_eq!(name.len(), 63);
        assert!(validate_bucket_name(&name).is_ok());
        assert!(name.starts_with("k3x9v2abc012-"));
    }

    #[test]
    fn an_unsplittable_name_is_opaque() {
        assert_eq!(split_public_name("short"), None);
        // Twelve characters, dash, then nothing: prefix-only, as composed.
        assert_eq!(split_public_name("k3x9v2abc012-"), Some(("k3x9v2abc012", None)));
        // Thirteen characters without the dash: not our shape.
        assert_eq!(split_public_name("k3x9v2abc01xy"), None);
        // A bad prefix length composes to nothing.
        assert!(compose_public_name("short", Some("data")).is_none());
        assert!(compose_public_name("K3X9V2ABC012", Some("data")).is_none(), "uppercase prefix");
        assert!(compose_public_name("K3X9V2ABC012", None).is_none());
    }

    #[test]
    fn a_suffix_that_ends_the_name_invalid_is_trimmed() {
        let name = compose_public_name("k3x9v2abc012", Some("data-")).unwrap();
        assert!(name.ends_with(|c: char| c.is_ascii_alphanumeric()), "{name}");
        assert!(validate_bucket_name(&name).is_ok());
    }
}
