//! `GET /v1/browse`.
//!
//! One route with two answers in one type. A browse page shows where the person
//! may look *and* what is in the directory they are looking at, so both come
//! back together: [`BrowseResponse::roots`] is always there, and
//! [`BrowseResponse::listing`] is there when a directory was asked for (web UI
//! design §7.0, one call per page).
//!
//! **Only roots the caller holds a grant on** (companion §15 Q5). A root meant
//! for everybody is granted to the login group, so there is no `everyone`
//! principal and nothing to filter out here.
//!
//! The query names the directory in one of three ways:
//!
//! | Query | Answer |
//! | --- | --- |
//! | *nothing* | the roots alone — the picker |
//! | `root=<name>`, optional `path=<relative>` | that directory, listed |
//! | `path=<absolute>` | the root containing it, listed from there — *jump to path* |
//!
//! The absolute form is resolved by the service, not by each client: the
//! prefix matching is the same in the SPA and in a CLI, and a path under no
//! granted root has to be refused before a worker is asked anything.
//!
//! For the same reason a listing says whether the directory it shows may be
//! **registered**, and under which root
//! ([`BrowseListing::register_root`]) — which is not always the root the
//! listing came through.
//!
//! Paging is the worker's: `after` is the previous page's
//! [`BrowseListing::next`], `limit` its size.
//!
//! **The query's values are percent-encoded**, as building a URL from
//! parameters produces — a path's `/` on the wire as `%2F`. SigV4 canonicalises
//! what it is given, so a client that writes the query out by hand with literal
//! separators signs a different string than the service verifies, and is
//! refused as a bad signature. Every client here builds the URL from
//! parameters; this is the reason to keep doing that.

use s32p_directory::BrowseGrant;
use serde::{Deserialize, Serialize};

/// The query of `GET /v1/browse`. Every field optional; the combinations are the
/// table in the module docs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowseQuery {
    /// A root's name, as [`BrowseRoot::name`] gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root:  Option<String>,
    /// Beneath `root` when one is named, `/`-separated; an absolute path when
    /// none is. No `.` or `..` component either way — a path is addressed, not
    /// computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path:  Option<String>,
    /// The previous page's [`BrowseListing::next`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Entries per page, at least 1; the worker's own maximum applies above it,
    /// so a larger number is not refused. `0` is `malformed_request`: a page of
    /// nothing would page for ever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One browse root the caller holds a grant on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseRoot {
    /// What a request names it by.
    pub name:  String,
    /// Where it starts on the filesystem. Shown, and what *jump to path* is
    /// matched against; a person who holds a grant on the root may see its
    /// path.
    pub path:  String,
    /// `browse` lists; `browse_register` also registers a bucket on a directory
    /// the person owns (companion §9.3). It is what decides whether a *register*
    /// action is offered at all, so it is stated per root rather than left to be
    /// inferred.
    pub grant: BrowseGrant,
    /// Why this person has it at all (web UI design §12 Q3).
    pub via:   BrowseVia,
}

/// Why a browse root is one of yours — the answer a page gives when somebody
/// asks what a root is doing in their list.
///
/// A *reason*, not a principal, and that is the point of the type. Underneath,
/// a root open to everybody is granted to the login group (`auth.required_group`
/// — the group without which nobody can log in at all), so the raw ACL entry
/// would have a page saying "you see this through the group `s3-users`" about a
/// root that is simply there for everyone. Only `s32p-admind` knows which group
/// that is, so the translation happens there and the wire carries the sentence's
/// subject rather than the mechanism.
///
/// A person reached several ways gets the widest true answer: `Everyone` over a
/// group, a group over `You`. The narrower grants are still there; they explain
/// nothing the broader one does not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowseVia {
    /// Granted to the login group: everyone who can sign in has it.
    Everyone,
    /// Granted to one of the caller's groups, named here so a page can say
    /// which.
    Group { name: String },
    /// Granted to the caller by uid — theirs and nobody else's.
    You,
}

/// What one `stat` says about a listed entry.
///
/// Every field is what the filesystem reports, so the UI can decide locally
/// whether a directory is registerable — "not yours" is `uid`, and there is no
/// second call per row (web UI design §7.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseEntryMeta {
    pub is_dir: bool,
    pub uid:    u32,
    pub gid:    u32,
    /// The owner's user name, absent when the uid resolves to no passwd entry.
    /// The uid is the identity; this is for display, so a departed account's
    /// directory still lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner:  Option<String>,
    /// The group's name, absent on the same terms as `owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group:  Option<String>,
    /// Permission bits, `st_mode & 0o7777`.
    pub mode:   u32,
    pub size:   u64,
    /// Seconds since the epoch.
    pub mtime:  i64,
}

/// One name in a listed directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseEntry {
    pub name:    String,
    /// The entry is a symbolic link, and `meta` is its target's.
    pub symlink: bool,
    /// Absent when nothing may be said: a link leading outside the root, to
    /// nothing, or round a loop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta:    Option<BrowseEntryMeta>,
}

/// One directory level, as the worker read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseListing {
    /// The root this directory is in — the name, whichever way the request
    /// named it, so a client that jumped to an absolute path learns which root
    /// it landed in.
    pub root:          String,
    /// Beneath the root, `/`-separated; empty for the root itself.
    pub path:          String,
    /// The absolute path of the listed directory: the root's path and `path`
    /// joined. A registration names this path, and composing it from two
    /// fields is one more place for a client to get it wrong.
    pub data_path:     String,
    /// The root a registration of this directory would be made under, absent
    /// when the caller may not register here.
    ///
    /// **Not always [`Self::root`].** A listing comes through the *deepest*
    /// root that contains it, which is the right answer for navigating; being
    /// allowed to register is a different question, because grants across roots
    /// add up. A root with only `browse` nested inside one with
    /// `browse_register` does not take that right away — `deny_paths` is what
    /// subtracts (companion §7.2, §9.3) — so a directory listed through the
    /// nested root is still registerable, under the wider one above it.
    ///
    /// Answered here so that a client offers the action by reading one field
    /// rather than repeating the service's prefix matching, which is the same
    /// reason the absolute form of the query is resolved server-side. The name
    /// rather than a flag, so the UI can say which grant allows it and a
    /// registration is traceable to that root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register_root: Option<String>,
    pub entries:       Vec<BrowseEntry>,
    /// Present when entries follow this page: pass it back as
    /// [`BrowseQuery::after`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next:          Option<String>,
}

/// `GET /v1/browse`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowseResponse {
    /// Every root the caller holds a grant on, by name. Always answered, a
    /// listing included: it is the page's picker and its breadcrumb, and
    /// reading it costs no call to the proxy.
    pub roots:   Vec<BrowseRoot>,
    /// The directory the query named, absent when it named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing: Option<BrowseListing>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_roots_alone_carry_no_listing_on_the_wire() {
        let answer = BrowseResponse {
            roots:   vec![BrowseRoot {
                name:  "scratch".into(),
                path:  "/scratch/users".into(),
                grant: BrowseGrant::BrowseRegister,
                via:   BrowseVia::Everyone,
            }],
            listing: None,
        };
        assert_eq!(
            serde_json::to_string(&answer).unwrap(),
            r#"{"roots":[{"name":"scratch","path":"/scratch/users","grant":"browse_register",               "via":{"kind":"everyone"}}]}"#
                .replace(char::is_whitespace, "")
        );
    }

    #[test]
    fn a_reason_is_a_tagged_object_so_a_group_can_be_named() {
        let named = serde_json::to_string(&BrowseVia::Group { name: "physics".into() }).unwrap();
        assert_eq!(named, r#"{"kind":"group","name":"physics"}"#);
        assert_eq!(serde_json::to_string(&BrowseVia::You).unwrap(), r#"{"kind":"you"}"#);
        // A client reads them back as what they are, so a page can branch on
        // the tag rather than on a string.
        assert_eq!(
            serde_json::from_str::<BrowseVia>(&named).unwrap(),
            BrowseVia::Group { name: "physics".into() }
        );
    }

    #[test]
    fn an_unreachable_link_and_an_unnamed_owner_are_left_off_the_wire() {
        let listing = BrowseListing {
            root:          "scratch".into(),
            path:          "alice".into(),
            data_path:     "/scratch/users/alice".into(),
            // Nothing the caller may register in: left off the wire, as a
            // missing owner and an absent cursor are.
            register_root: None,
            entries:       vec![
                BrowseEntry { name: "out".into(), symlink: true, meta: None },
                BrowseEntry {
                    name:    "runs".into(),
                    symlink: false,
                    meta:    Some(BrowseEntryMeta {
                        is_dir: true,
                        uid:    1000,
                        gid:    1000,
                        owner:  None,
                        group:  Some("physics".into()),
                        mode:   0o750,
                        size:   4096,
                        mtime:  17,
                    }),
                },
            ],
            next:          None,
        };
        let wire = serde_json::to_string(&listing).unwrap();
        assert!(wire.contains(r#"{"name":"out","symlink":true}"#), "{wire}");
        assert!(!wire.contains("owner"), "{wire}");
        assert!(!wire.contains("next"), "{wire}");
        assert!(!wire.contains("register_root"), "{wire}");
        assert_eq!(serde_json::from_str::<BrowseListing>(&wire).unwrap(), listing);
    }

    /// The wire form is a query string, which the service decodes with axum —
    /// the request that carries it is covered there. What is checked here is the
    /// serde contract every decoder follows: each field optional, and a
    /// parameter this API does not know refused rather than ignored.
    #[test]
    fn a_query_needs_nothing_and_refuses_a_parameter_it_does_not_know() {
        assert_eq!(serde_json::from_str::<BrowseQuery>("{}").unwrap(), BrowseQuery::default());
        assert_eq!(
            serde_json::from_str::<BrowseQuery>(r#"{"root":"scratch","limit":10}"#).unwrap(),
            BrowseQuery {
                root:  Some("scratch".into()),
                path:  None,
                after: None,
                limit: Some(10),
            }
        );
        assert!(serde_json::from_str::<BrowseQuery>(r#"{"recursive":true}"#).is_err());
    }
}
