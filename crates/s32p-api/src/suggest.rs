//! `GET /v1/recipients?q=` — names a share could be made to (companion §15 Q8b,
//! web UI design §12 Q3).
//!
//! # Why this route exists at all
//!
//! A share goes to a person or a group, and until now the only way to name one
//! was to know it already. That is not a gap in the dialog, it is a gap in the
//! operating system: NSS answers *"is alice in physics"* but cannot enumerate,
//! and a host joined to a directory service commonly runs `sssd` with
//! `enumerate = false`, where asking for the list of groups returns nothing at
//! all while the person is in three dozen of them. So the names have to come
//! from the directory itself, and `s32p-admind` asks it anonymously.
//!
//! # Three properties worth stating, because they are what keep it small
//!
//! **A suggestion is never authority.** What comes back is offered to somebody
//! to pick. The share that follows resolves the name through `getpwnam` /
//! `getgrnam` and `sharing.deny_groups` exactly as it resolves a name nobody
//! suggested — so a name this route returns can still be refused, and a name it
//! never returned can still be shared with. Nothing here grants anything.
//!
//! **It is the one route that answers something not about the caller.** Every
//! other read is scoped to the uid that signed: their buckets, their roots,
//! their keys. This one answers site-wide directory content, so it carries
//! limits of its own on top of the service's: a portal token only (an S3 key
//! has no use for it), [`MIN_QUERY_CHARS`] before anything is searched, and a
//! capped answer with **no cursor** — suggestions, not a listing, and no way to
//! page is no way to walk the directory.
//!
//! **The operator draws the line, not this code.** `ldap.suggest.users.base_dn`
//! and its filter decide what is reachable at all; entries outside the subtree
//! are never suggested, whatever anyone types. A site that wants groups but not
//! people configures groups alone, and one that wants neither leaves it out —
//! then this route answers an empty list and the dialog is the plain field it
//! is today.

use serde::{Deserialize, Serialize};

use crate::Recipient;

/// How much has to be typed before anything is searched.
///
/// The control that actually bounds enumeration. The per-uid rate limit bounds
/// how *fast* somebody can ask (companion §8.3), not how much they learn: a
/// patient caller walking `q=a`, `q=b`, … would read out the directory at a
/// perfectly ordinary request rate. Three characters make that walk 17 576
/// queries deep instead of 26, and cost nobody anything — nobody picks a
/// colleague from a list after typing one letter.
pub const MIN_QUERY_CHARS: usize = 3;

/// What was typed. `q` alone: there is nothing else to ask.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestQuery {
    pub q: String,
}

/// One name somebody could share with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    /// `user:<name>` or `group:<name>` — exactly what a share request carries,
    /// so picking one is copying a value rather than assembling it.
    pub to:      Recipient,
    /// Something to tell two similar names apart — a person's full name, a
    /// group's description. **Never** what the share is made to: `to` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// People first, then groups, each already capped by the service.
///
/// No cursor and no total: see the module note. A query that matches too much
/// is answered by typing more.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestResponse {
    pub suggestions: Vec<Suggestion>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suggestion_carries_the_value_a_share_is_made_with() {
        let answer = SuggestResponse {
            suggestions: vec![
                Suggestion {
                    to:      Recipient::User("mmueller".into()),
                    display: Some("Maria Müller".into()),
                },
                // No display attribute configured, or the entry has none: left
                // off the wire rather than sent as an empty string, which a
                // page would render as a blank line beside the name.
                Suggestion { to: Recipient::Group("physics".into()), display: None },
            ],
        };
        let expected = concat!(
            r#"{"suggestions":[{"to":"user:mmueller","display":"Maria Müller"},"#,
            r#"{"to":"group:physics"}]}"#
        );
        assert_eq!(serde_json::to_string(&answer).unwrap(), expected);
    }

    #[test]
    fn what_comes_back_parses_as_the_recipient_a_share_takes() {
        let read: SuggestResponse =
            serde_json::from_str(r#"{"suggestions":[{"to":"group:physics"}]}"#).unwrap();
        assert_eq!(read.suggestions[0].to, Recipient::Group("physics".into()));
        assert!(read.suggestions[0].to.can_be_shared_with());
    }
}
