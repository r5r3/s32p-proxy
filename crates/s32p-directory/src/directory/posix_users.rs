use std::{
    ffi::{CStr, CString},
    ptr,
};

use anyhow::{Result, anyhow};
use libc::{c_char, uid_t};

/// The numeric identity of a passwd entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixIds {
    pub uid: u32,
    pub gid: u32,
}

/// A passwd entry, as far as this crate needs one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixAccount {
    /// The canonical `pw_name`.
    pub username: String,
    pub uid:      u32,
    /// The primary gid, which `getgrouplist` needs beside the name.
    pub gid:      u32,
}

/// Resolve a Unix user name from a uid via `getpwuid_r`.
///
/// Returns `Ok(None)` if no passwd entry exists for the uid (common case after
/// `getpwuid_r` returns 0 with a NULL result pointer).
pub fn username_for_uid(uid: u32) -> Result<Option<String>> {
    Ok(account_for_uid(uid)?.map(|a| a.username))
}

/// The passwd entry for a uid via `getpwuid_r`: its canonical name and primary
/// gid.
///
/// `Ok(None)` if there is no entry, `Err` if the lookup itself failed (NSS
/// unavailable). Callers must keep the two apart: the first means the person
/// does not exist here, the second is transient.
pub fn account_for_uid(uid: u32) -> Result<Option<PosixAccount>> {
    let mut buf_size: usize = 4096;

    loop {
        unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = ptr::null_mut();
            let mut buf = vec![0u8; buf_size];

            let rc = libc::getpwuid_r(
                uid as uid_t,
                &mut pwd,
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut result,
            );

            if rc == 0 {
                if result.is_null() || pwd.pw_name.is_null() {
                    return Ok(None);
                }
                let username = CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned();
                return Ok(Some(PosixAccount {
                    username,
                    uid: pwd.pw_uid as u32,
                    gid: pwd.pw_gid as u32,
                }));
            }

            if rc == libc::ERANGE && buf_size < (1 << 20) {
                buf_size *= 2;
                continue;
            }

            return Err(anyhow!("getpwuid_r failed for uid {uid}: errno={rc}"));
        }
    }
}

/// Resolve the uid/gid of a Unix user name via `getpwnam_r` — the inverse of
/// [`username_for_uid`], used when an operator names a POSIX user and the
/// numeric ids should be derived from the host's passwd database rather than
/// typed in by hand.
///
/// Returns `Ok(None)` if no passwd entry exists for the name (`getpwnam_r`
/// returns 0 with a NULL result pointer).
pub fn ids_for_username(username: &str) -> Result<Option<PosixIds>> {
    Ok(account_for_username(username)?.map(|a| PosixIds { uid: a.uid, gid: a.gid }))
}

/// The passwd entry a user name finds via `getpwnam_r`: its `pw_name`, uid and
/// primary gid. The entry of that name — not the first entry of its uid, which
/// is another name when two names share a uid.
///
/// `Ok(None)` if there is no entry, `Err` if the lookup itself failed.
pub fn account_for_username(username: &str) -> Result<Option<PosixAccount>> {
    let c_name = CString::new(username)
        .map_err(|_| anyhow!("invalid user name {username:?}: contains an interior NUL byte"))?;
    let mut buf_size: usize = 4096;

    loop {
        unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = ptr::null_mut();
            let mut buf = vec![0u8; buf_size];

            let rc = libc::getpwnam_r(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut result,
            );

            if rc == 0 {
                if result.is_null() || pwd.pw_name.is_null() {
                    return Ok(None);
                }
                let name = CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned();
                return Ok(Some(PosixAccount {
                    username: name,
                    uid:      pwd.pw_uid as u32,
                    gid:      pwd.pw_gid as u32,
                }));
            }

            if rc == libc::ERANGE && buf_size < (1 << 20) {
                buf_size *= 2;
                continue;
            }

            return Err(anyhow!("getpwnam_r failed for user {username}: errno={rc}"));
        }
    }
}

/// Outcome of comparing a directory document's `(username, uid, gid)` against
/// the host's passwd database.
///
/// The directory stores the uid a worker will run as, and nothing re-derives
/// it later — so a user removed from the directory service keeps a working
/// credential, and if the site recycles their uid that credential now runs as
/// the *new* holder. [`UnknownUser`] and [`UidMismatch`] are therefore
/// **refusals**: the worker must not start. [`GidMismatch`] is a **warning**:
/// a primary group changing is routine administration, the launcher takes the
/// real gid from passwd anyway, and refusing would lock the user out for a
/// bookkeeping lag — but it is still reported, because the stale gid feeds
/// `getgrouplist` and can keep an old group's grants matching.
///
/// [`UnknownUser`]: IdentityCheck::UnknownUser
/// [`UidMismatch`]: IdentityCheck::UidMismatch
/// [`GidMismatch`]: IdentityCheck::GidMismatch
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityCheck {
    Ok,
    /// `getpwnam` knows no such user.
    UnknownUser,
    UidMismatch {
        expected: u32,
        actual:   u32,
    },
    GidMismatch {
        expected: u32,
        actual:   u32,
    },
}

impl IdentityCheck {
    /// True for the outcomes that must stop a worker from being spawned.
    pub fn is_refusal(&self) -> bool {
        matches!(self, IdentityCheck::UnknownUser | IdentityCheck::UidMismatch { .. })
    }

    /// Short stable label for logs, metrics and `s32p-ctl --json`.
    pub fn label(&self) -> &'static str {
        match self {
            IdentityCheck::Ok => "ok",
            IdentityCheck::UnknownUser => "unknown_user",
            IdentityCheck::UidMismatch { .. } => "uid_mismatch",
            IdentityCheck::GidMismatch { .. } => "gid_mismatch",
        }
    }
}

impl std::fmt::Display for IdentityCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityCheck::Ok => write!(f, "ok"),
            IdentityCheck::UnknownUser => write!(f, "no passwd entry for this username"),
            IdentityCheck::UidMismatch { expected, actual } => {
                write!(f, "directory uid {expected} but passwd says {actual}")
            }
            IdentityCheck::GidMismatch { expected, actual } => {
                write!(f, "directory gid {expected} but passwd says {actual}")
            }
        }
    }
}

/// Pure comparison, separated from the lookup so it can be tested without a
/// passwd fixture. `resolved` is what [`ids_for_username`] returned for the
/// document's username.
pub fn check_identity(doc_uid: u32, doc_gid: u32, resolved: Option<PosixIds>) -> IdentityCheck {
    match resolved {
        None => IdentityCheck::UnknownUser,
        Some(ids) if ids.uid != doc_uid => {
            IdentityCheck::UidMismatch { expected: doc_uid, actual: ids.uid }
        }
        Some(ids) if ids.gid != doc_gid => {
            IdentityCheck::GidMismatch { expected: doc_gid, actual: ids.gid }
        }
        Some(_) => IdentityCheck::Ok,
    }
}

/// Resolve `username` via `getpwnam_r` and compare against the document's
/// ids. `Err` means the lookup itself failed (NSS unavailable), which is
/// distinct from "the user does not exist" — callers should treat it as
/// transient and not cache it.
pub fn verify_identity(username: &str, uid: u32, gid: u32) -> Result<IdentityCheck> {
    Ok(check_identity(uid, gid, ids_for_username(username)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(uid: u32, gid: u32) -> Option<PosixIds> {
        Some(PosixIds { uid, gid })
    }

    #[test]
    fn check_identity_classifies_every_outcome() {
        assert_eq!(check_identity(1000, 1000, ids(1000, 1000)), IdentityCheck::Ok);
        assert_eq!(check_identity(1000, 1000, None), IdentityCheck::UnknownUser);
        assert_eq!(
            check_identity(1000, 1000, ids(2000, 1000)),
            IdentityCheck::UidMismatch { expected: 1000, actual: 2000 }
        );
        assert_eq!(
            check_identity(1000, 1000, ids(1000, 3000)),
            IdentityCheck::GidMismatch { expected: 1000, actual: 3000 }
        );
        // uid wins over gid when both differ: it is the one that refuses.
        assert!(check_identity(1000, 1000, ids(2000, 3000)).is_refusal());
    }

    #[test]
    fn only_unknown_user_and_uid_mismatch_refuse() {
        assert!(!IdentityCheck::Ok.is_refusal());
        assert!(IdentityCheck::UnknownUser.is_refusal());
        assert!(IdentityCheck::UidMismatch { expected: 1, actual: 2 }.is_refusal());
        assert!(!IdentityCheck::GidMismatch { expected: 1, actual: 2 }.is_refusal());
    }

    #[test]
    fn verify_identity_accepts_the_test_runner_and_refuses_a_ghost() {
        let uid = unsafe { libc::getuid() } as u32;
        let gid = unsafe { libc::getgid() } as u32;
        let Some(name) = username_for_uid(uid).expect("getpwuid_r") else {
            return; // nss-less host, nothing to check against
        };
        assert_eq!(verify_identity(&name, uid, gid).unwrap(), IdentityCheck::Ok);
        assert_eq!(
            verify_identity(&name, uid.wrapping_add(1), gid).unwrap(),
            IdentityCheck::UidMismatch { expected: uid.wrapping_add(1), actual: uid }
        );
        assert_eq!(
            verify_identity("s32p-definitely-no-such-user", uid, gid).unwrap(),
            IdentityCheck::UnknownUser
        );
    }

    /// The two lookups must agree: the name `getpwuid_r` reports for the
    /// current uid has to resolve back to that same uid via `getpwnam_r`.
    /// Uses the test process's own identity, so it needs no fixture account.
    #[test]
    fn name_and_id_lookups_round_trip() {
        let uid = unsafe { libc::getuid() } as u32;
        let Some(name) = username_for_uid(uid).expect("getpwuid_r") else {
            // No passwd entry for the test runner (container / nss-less build
            // host) — nothing to round-trip against.
            return;
        };

        let ids = ids_for_username(&name).expect("getpwnam_r").expect("name resolves back");
        assert_eq!(ids.uid, uid);
    }

    #[test]
    fn unknown_user_is_none_not_error() {
        let ids = ids_for_username("s32p-definitely-no-such-user").expect("getpwnam_r");
        assert_eq!(ids, None);
    }

    #[test]
    fn interior_nul_is_rejected() {
        assert!(ids_for_username("alice\0bob").is_err());
    }
}
