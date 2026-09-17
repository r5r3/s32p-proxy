//! `GET /v1/browse`: what the query names, and what a refusal means.
//!
//! The decisions here are pure, so they are tested without a proxy, a socket or
//! a filesystem — the handler in [`crate::api`] does the calling.
//!
//! Three things happen before the proxy is asked anything:
//!
//! 1. **The roots are read**, by uid, and only roots the person holds a grant on
//!    come back (companion §15 Q5). They are the answer's `roots` whatever else
//!    the query asked for.
//! 2. **The query is resolved to one directory** — a named root and a relative
//!    path, or an absolute path matched against the roots ([`target_for`]).
//! 3. **A path that names no granted root is refused here**, so a pasted path
//!    from somewhere else never reaches a worker. So is a `limit` the worker
//!    would refuse, which would otherwise come back as this service's own
//!    `internal`.
//!
//! The proxy checks the grant again on its side, independently (companion §8.4).
//! Nothing here is the authority; it is navigation.

use s32p_api::{BrowseEntry, BrowseEntryMeta, BrowseListing, BrowseQuery, BrowseRoot, ErrorCode};
use s32p_directory::BrowseRootView;
use s32p_support::browse_ctl::{ErrorCode as CtlErrorCode, ListResponse};

use crate::proxy_channel::BrowseFailure;

/// What the query asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Target<'a> {
    /// Nothing was named: the roots alone.
    Roots,
    /// One directory, in a root the caller holds a grant on.
    Listing { root: &'a BrowseRootView, path: String },
}

/// Which directory `query` names among `roots`, or the code that refuses it.
///
/// `roots` is the caller's own list, so a name or a path outside it is
/// [`ErrorCode::NotFound`] — the same code a root that does not exist gets, for
/// the reason the contract gives: "no such thing, or not yours" is one answer.
pub fn target_for<'a>(
    query: &BrowseQuery,
    roots: &'a [BrowseRootView],
) -> Result<Target<'a>, ErrorCode> {
    // The one field a caller supplies that goes to the worker verbatim, so the
    // one it can make a *channel* request malformed with. The worker refuses
    // `limit: 0`, and that refusal reaches a caller as `internal` — the channel's
    // `bad_request` means "this service built a bad request", which for every
    // other field it does. Checked here instead, before anything is built. A
    // limit above the worker's maximum is not refused: it documents itself as
    // answering at most `browse_ctl::MAX_PAGE`.
    if query.limit == Some(0) {
        return Err(ErrorCode::MalformedRequest);
    }
    let path = query.path.as_deref().unwrap_or("").trim_end_matches('/');
    match (query.root.as_deref(), path) {
        (None, "") => Ok(Target::Roots),
        (Some(name), rel) => {
            // A root named and an absolute path is two ways of saying where,
            // and they can disagree; the client picks one.
            if rel.starts_with('/') {
                return Err(ErrorCode::MalformedRequest);
            }
            let rel = components(rel)?.join("/");
            let root = roots.iter().find(|r| r.name == name).ok_or(ErrorCode::NotFound)?;
            Ok(Target::Listing { root, path: rel })
        }
        (None, absolute) => {
            if !absolute.starts_with('/') {
                // Relative to nothing: a root has to be named for it to mean
                // anything.
                return Err(ErrorCode::MalformedRequest);
            }
            let asked = components(absolute)?;
            let root = containing_root(&asked, roots).ok_or(ErrorCode::NotFound)?;
            let depth = components(&root.path)?.len();
            Ok(Target::Listing { root, path: asked[depth..].join("/") })
        }
    }
}

/// The components of a `/`-separated path, empty ones dropped.
///
/// `.` and `..` are refused rather than resolved: a browse path addresses a
/// directory, and a client that computes one with `..` is either confused or
/// trying to leave a root — which the worker would refuse anyway, but not
/// before the prefix matching above had already been done on a path that means
/// something else.
fn components(path: &str) -> Result<Vec<&str>, ErrorCode> {
    let mut out = Vec::new();
    for part in path.split('/') {
        match part {
            "" => continue,
            "." | ".." => return Err(ErrorCode::MalformedRequest),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// The granted root that contains `asked`, by components so that
/// `/scratch/users2` is not inside `/scratch/users`.
///
/// The deepest match wins, since roots may nest. Two roots on the same
/// directory are decided by the wider grant and then by name, so the answer
/// does not depend on the order they were read in — and a person who may
/// register somewhere reaches it by pasting its path.
fn containing_root<'a>(asked: &[&str], roots: &'a [BrowseRootView]) -> Option<&'a BrowseRootView> {
    let mut best: Option<(usize, &BrowseRootView)> = None;
    for root in roots {
        let Ok(root_parts) = components(&root.path) else { continue };
        if root_parts.len() > asked.len() || asked[..root_parts.len()] != root_parts[..] {
            continue;
        }
        let deeper = match best {
            None => true,
            Some((depth, kept)) => {
                (root_parts.len(), root.grant, kept.name.as_str())
                    > (depth, kept.grant, root.name.as_str())
            }
        };
        if deeper {
            best = Some((root_parts.len(), root));
        }
    }
    best.map(|(_, root)| root)
}

/// The roots as the answer carries them, in the order the directory gave (by
/// name).
pub fn roots_view(roots: &[BrowseRootView]) -> Vec<BrowseRoot> {
    roots
        .iter()
        .map(|r| BrowseRoot { name: r.name.clone(), path: r.path.clone(), grant: r.grant })
        .collect()
}

/// The worker's answer as the API carries it, with the absolute path of the
/// directory that was listed.
pub fn listing_view(root: &BrowseRootView, path: &str, answer: ListResponse) -> BrowseListing {
    BrowseListing {
        root:      root.name.clone(),
        path:      path.to_string(),
        data_path: data_path(&root.path, path),
        entries:   answer
            .entries
            .into_iter()
            .map(|e| BrowseEntry {
                name:    e.name,
                symlink: e.symlink,
                meta:    e.meta.map(|m| BrowseEntryMeta {
                    is_dir: m.is_dir,
                    uid:    m.uid,
                    gid:    m.gid,
                    owner:  m.owner,
                    group:  m.group,
                    mode:   m.mode,
                    size:   m.size,
                    mtime:  m.mtime,
                }),
            })
            .collect(),
        next:      answer.next,
    }
}

/// A root's path and a path beneath it, joined — the `data_path` a registration
/// will name.
fn data_path(root_path: &str, path: &str) -> String {
    let root_path = root_path.trim_end_matches('/');
    if path.is_empty() { root_path.to_string() } else { format!("{root_path}/{path}") }
}

/// A browse failure as one of this API's codes.
///
/// The channel's set is the worker's and is wider than what a client can act on
/// (companion §8.2's error contract is closed). What survives the mapping is
/// the difference between "no such path, or not yours", "that is a file",
/// "too large to list", "your own uid may not read it", "everything is in use"
/// and "browsing is not working".
pub fn failure_code(failure: &BrowseFailure) -> ErrorCode {
    match failure.code() {
        // `forbidden` is the proxy refusing to act as this uid (0), and
        // `unknown_user` a uid with no passwd entry: both say the caller is not
        // somebody browsing can be done for, which is what `not_entitled` is.
        Some(CtlErrorCode::Forbidden | CtlErrorCode::UnknownUser) => ErrorCode::NotEntitled,
        Some(CtlErrorCode::NoSuchRoot | CtlErrorCode::NotFound) => ErrorCode::NotFound,
        // Reached only when the proxy's view of the caller's grants is behind
        // this one's — a listing needs no more than `browse`, and phase 4's
        // registration answers its own code before the channel is asked. "No
        // root of that name you may do this in" is the same answer as no root.
        Some(CtlErrorCode::NoRegisterGrant) => ErrorCode::NotFound,
        // A path that leads out of the root, or passes a link the worker will
        // not follow, is not a path this API shows — the same answer as one
        // that is not there.
        Some(CtlErrorCode::OutsideRoot | CtlErrorCode::Symlink) => ErrorCode::NotFound,
        Some(CtlErrorCode::NotADirectory) => ErrorCode::NotADirectory,
        Some(CtlErrorCode::TooLarge) => ErrorCode::DirectoryTooLarge,
        Some(CtlErrorCode::PermissionDenied) => ErrorCode::PermissionDenied,
        // Every browse worker is in use; one frees up when it idles out.
        Some(CtlErrorCode::Busy) => ErrorCode::Overloaded,
        Some(CtlErrorCode::Unavailable) => ErrorCode::BrowseUnavailable,
        // A request this service built, refused as malformed, is this service's
        // bug and not the caller's; so is a method the channel does not serve.
        Some(
            CtlErrorCode::BadRequest | CtlErrorCode::MethodNotAllowed | CtlErrorCode::Internal,
        ) => ErrorCode::Internal,
        // Nothing came back at all.
        None => ErrorCode::BrowseUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use s32p_directory::BrowseGrant;
    use s32p_support::browse_ctl::{CtlError, Entry, Meta};

    use super::*;

    fn root(name: &str, path: &str, grant: BrowseGrant) -> BrowseRootView {
        BrowseRootView {
            root_id: format!("r-{name}"),
            name: name.to_string(),
            path: path.to_string(),
            grant,
        }
    }

    fn roots() -> Vec<BrowseRootView> {
        vec![
            root("home", "/scratch/users", BrowseGrant::BrowseRegister),
            root("nested", "/scratch/users/alice/shared", BrowseGrant::Browse),
            root("proj", "/data/proj", BrowseGrant::Browse),
        ]
    }

    fn query(root: Option<&str>, path: Option<&str>) -> BrowseQuery {
        BrowseQuery {
            root:  root.map(str::to_string),
            path:  path.map(str::to_string),
            after: None,
            limit: None,
        }
    }

    fn listing<'a>(t: Target<'a>) -> (&'a str, String) {
        match t {
            Target::Listing { root, path } => (root.name.as_str(), path),
            Target::Roots => panic!("expected a listing"),
        }
    }

    #[test]
    fn nothing_named_asks_for_the_roots() {
        let roots = roots();
        assert_eq!(target_for(&query(None, None), &roots).unwrap(), Target::Roots);
        // An empty path is the same as none, and so is a bare slash of a root.
        assert_eq!(target_for(&query(None, Some("")), &roots).unwrap(), Target::Roots);
    }

    #[test]
    fn a_named_root_takes_a_path_beneath_it() {
        let roots = roots();
        let t = target_for(&query(Some("home"), Some("alice/runs")), &roots).unwrap();
        assert_eq!(listing(t), ("home", "alice/runs".to_string()));

        // The root itself, however it is spelled.
        for path in [None, Some(""), Some("/"), Some("alice/..")] {
            let asked = target_for(&query(Some("home"), path), &roots);
            match path {
                Some("alice/..") => assert_eq!(asked, Err(ErrorCode::MalformedRequest)),
                _ => assert_eq!(listing(asked.unwrap()), ("home", String::new())),
            }
        }
    }

    #[test]
    fn a_root_the_caller_holds_no_grant_on_is_not_found() {
        // `roots` is what the directory gave for *this* uid, so a name that is
        // not in it is either not a root or not theirs; the two are one answer.
        assert_eq!(target_for(&query(Some("secret"), None), &roots()), Err(ErrorCode::NotFound));
    }

    #[test]
    fn an_absolute_path_lands_in_the_root_that_contains_it() {
        let roots = roots();
        let t = target_for(&query(None, Some("/scratch/users/bob/data")), &roots).unwrap();
        assert_eq!(listing(t), ("home", "bob/data".to_string()));

        // A trailing slash is not a component.
        let t = target_for(&query(None, Some("/data/proj/x/")), &roots).unwrap();
        assert_eq!(listing(t), ("proj", "x".to_string()));

        // A root's own path lists the root.
        let t = target_for(&query(None, Some("/data/proj")), &roots).unwrap();
        assert_eq!(listing(t), ("proj", String::new()));
    }

    #[test]
    fn the_deepest_root_wins_and_a_sibling_directory_is_not_inside_one() {
        let roots = roots();
        // Both `home` and `nested` contain it; the deeper one is where it is.
        let t = target_for(&query(None, Some("/scratch/users/alice/shared/x")), &roots).unwrap();
        assert_eq!(listing(t), ("nested", "x".to_string()));

        // Component-wise, so this is not inside `/scratch/users`.
        assert_eq!(
            target_for(&query(None, Some("/scratch/users2/eve")), &roots),
            Err(ErrorCode::NotFound)
        );
        assert_eq!(target_for(&query(None, Some("/etc")), &roots), Err(ErrorCode::NotFound));
    }

    #[test]
    fn two_roots_on_one_directory_are_decided_by_the_grant_then_the_name() {
        let wide = root("b-wide", "/data/shared", BrowseGrant::BrowseRegister);
        let narrow = root("a-narrow", "/data/shared", BrowseGrant::Browse);

        for order in [vec![narrow.clone(), wide.clone()], vec![wide.clone(), narrow.clone()]] {
            let t = target_for(&query(None, Some("/data/shared/x")), &order).unwrap();
            assert_eq!(listing(t), ("b-wide", "x".to_string()), "the wider grant, either order");
        }

        let a = root("a", "/data/shared", BrowseGrant::Browse);
        let b = root("b", "/data/shared", BrowseGrant::Browse);
        for order in [vec![a.clone(), b.clone()], vec![b, a]] {
            let t = target_for(&query(None, Some("/data/shared")), &order).unwrap();
            assert_eq!(listing(t), ("a", String::new()), "then the name, either order");
        }
    }

    #[test]
    fn a_path_that_computes_where_it_goes_is_malformed() {
        let roots = roots();
        for path in
            ["/scratch/users/../../etc", "/scratch/users/./alice", "/scratch/users/alice/..", ".."]
        {
            assert_eq!(
                target_for(&query(None, Some(path)), &roots),
                Err(ErrorCode::MalformedRequest),
                "{path}"
            );
        }
        // Relative to nothing, and both ways of saying where at once.
        assert_eq!(
            target_for(&query(None, Some("alice/runs")), &roots),
            Err(ErrorCode::MalformedRequest)
        );
        assert_eq!(
            target_for(&query(Some("home"), Some("/scratch/users/alice")), &roots),
            Err(ErrorCode::MalformedRequest)
        );
    }

    #[test]
    fn a_page_of_nothing_is_refused_here_rather_than_by_the_worker() {
        let roots = roots();
        let mut q = query(Some("home"), Some("alice"));
        q.limit = Some(0);
        // Not `internal`, which is what the worker's own refusal maps to.
        assert_eq!(target_for(&q, &roots), Err(ErrorCode::MalformedRequest));
        // Refused whatever else the query asks for, the picker included, so the
        // answer does not depend on which form was used.
        let mut picker = query(None, None);
        picker.limit = Some(0);
        assert_eq!(target_for(&picker, &roots), Err(ErrorCode::MalformedRequest));

        // A limit the worker will cap is not this service's to refuse.
        q.limit = Some(usize::MAX);
        assert_eq!(listing(target_for(&q, &roots).unwrap()), ("home", "alice".to_string()));
    }

    #[test]
    fn the_listing_carries_the_absolute_path_a_registration_will_name() {
        let root = root("home", "/scratch/users/", BrowseGrant::BrowseRegister);
        let answer = ListResponse {
            entries: vec![
                Entry { name: "out".into(), symlink: true, meta: None },
                Entry {
                    name:    "runs".into(),
                    symlink: false,
                    meta:    Some(Meta {
                        is_dir: true,
                        uid:    1000,
                        gid:    2000,
                        owner:  Some("alice".into()),
                        group:  None,
                        mode:   0o750,
                        size:   4096,
                        mtime:  17,
                    }),
                },
            ],
            next:    Some("runs".into()),
        };

        let view = listing_view(&root, "alice", answer);
        assert_eq!(view.root, "home");
        assert_eq!(view.path, "alice");
        // The root's trailing slash does not double up.
        assert_eq!(view.data_path, "/scratch/users/alice");
        assert_eq!(view.next.as_deref(), Some("runs"));
        assert_eq!(view.entries[0], BrowseEntry { name: "out".into(), symlink: true, meta: None });
        let meta = view.entries[1].meta.as_ref().unwrap();
        assert_eq!(
            (meta.uid, meta.gid, meta.owner.as_deref(), meta.group.as_deref()),
            (1000, 2000, Some("alice"), None)
        );

        // The root itself: no trailing component, no trailing slash.
        assert_eq!(
            listing_view(&root, "", ListResponse { entries: vec![], next: None }).data_path,
            "/scratch/users"
        );
    }

    #[test]
    fn every_channel_code_maps_to_one_the_client_can_act_on() {
        let refused = |code| BrowseFailure::Refused(CtlError::new(code, "why"));
        let cases = [
            (CtlErrorCode::NoSuchRoot, ErrorCode::NotFound),
            (CtlErrorCode::NoRegisterGrant, ErrorCode::NotFound),
            (CtlErrorCode::NotFound, ErrorCode::NotFound),
            (CtlErrorCode::OutsideRoot, ErrorCode::NotFound),
            (CtlErrorCode::Symlink, ErrorCode::NotFound),
            (CtlErrorCode::NotADirectory, ErrorCode::NotADirectory),
            (CtlErrorCode::TooLarge, ErrorCode::DirectoryTooLarge),
            (CtlErrorCode::PermissionDenied, ErrorCode::PermissionDenied),
            (CtlErrorCode::Busy, ErrorCode::Overloaded),
            (CtlErrorCode::Unavailable, ErrorCode::BrowseUnavailable),
            (CtlErrorCode::Forbidden, ErrorCode::NotEntitled),
            (CtlErrorCode::UnknownUser, ErrorCode::NotEntitled),
            (CtlErrorCode::BadRequest, ErrorCode::Internal),
            (CtlErrorCode::MethodNotAllowed, ErrorCode::Internal),
            (CtlErrorCode::Internal, ErrorCode::Internal),
        ];
        for (channel_code, want) in cases {
            assert_eq!(failure_code(&refused(channel_code)), want, "{channel_code:?}");
        }
        assert_eq!(
            failure_code(&BrowseFailure::Unreachable(anyhow::anyhow!("no socket"))),
            ErrorCode::BrowseUnavailable
        );
    }
}
