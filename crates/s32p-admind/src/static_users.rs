//! The `static` login provider: users, passwords and groups from a file.
//!
//! For the integration suite and the web UI's development loop, which need to
//! log in without a directory server (web UI design §5.4). **Compiled only with
//! the `static-auth` cargo feature**, which is off by default, so a release
//! binary cannot accept passwords from a file however it is configured
//! (companion §8.5); `admind` warns at startup when it is in use.
//!
//! It supplies uid and groups itself instead of asking passwd, so a test can log
//! in as a user no passwd database has.
//!
//! ```yaml
//! users:
//!   - username: alice
//!     password: correct-horse
//!     uid: 4242
//!     groups: [s3-users]
//! ```
//!
//! Passwords are in the clear: this is test material, and hashes would only make
//! fixtures harder to write. The file must be private to the service all the
//! same (`s32p_support::secret_file`).

use std::{collections::HashMap, path::Path};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::provider::{AuthProvider, Identity, Person};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsersFile {
    users: Vec<UserEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserEntry {
    username: String,
    password: String,
    uid:      u32,
    #[serde(default)]
    groups:   Vec<String>,
}

pub struct StaticUsers {
    /// Username → the password's SHA-256, and who it authenticates.
    users: HashMap<String, ([u8; 32], Person)>,
}

impl StaticUsers {
    /// Read the file, refusing one that anybody but its owner can read.
    pub fn load(path: &Path) -> Result<Self> {
        let what = || format!("auth.static_users ({})", path.display());
        s32p_support::secret_file::stat_or_reject(path).with_context(what)?;
        let text = std::fs::read_to_string(path).with_context(what)?;
        Self::from_yaml_str(&text).with_context(what)
    }

    pub fn from_yaml_str(text: &str) -> Result<Self> {
        let file: UsersFile = serde_yaml::from_str(text).context("parse the static users file")?;
        let mut users = HashMap::new();
        for entry in file.users {
            if entry.password.trim().is_empty() {
                bail!("user {:?} has an empty password", entry.username);
            }
            let digest = digest(&entry.password);
            let person = Person {
                username: entry.username.clone(),
                uid:      entry.uid,
                groups:   entry.groups,
            };
            if users.insert(entry.username.clone(), (digest, person)).is_some() {
                bail!("user {:?} is listed twice", entry.username);
            }
        }
        Ok(Self { users })
    }
}

/// Compared against for an unknown username, so that it takes the same steps as
/// a wrong password. No password hashes to it.
const DECOY_DIGEST: [u8; 32] = [0; 32];

fn digest(password: &str) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(&Sha256::digest(password.as_bytes()));
    out
}

#[async_trait]
impl AuthProvider for StaticUsers {
    fn name(&self) -> &'static str {
        "static"
    }

    /// Exact, case-sensitive usernames: the file's spelling is the canonical one.
    /// Digests compared in constant time, so the comparison's timing says nothing
    /// about how much of a password was right.
    async fn authenticate(&self, username: &str, password: &str) -> Result<Option<Identity>> {
        let (expected, person) = match self.users.get(username) {
            Some((digest, person)) => (digest, Some(person)),
            None => (&DECOY_DIGEST, None),
        };
        let matches = constant_time_eq::constant_time_eq(&digest(password), expected);
        Ok(person.filter(|_| matches).cloned().map(Identity::Person))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const FILE: &str = "users:\n  - username: alice\n    password: right\n    uid: 4242\n    \
                        groups: [s3-users]\n  - username: bob\n    password: also-right\n    \
                        uid: 4343\n";

    async fn check(users: &StaticUsers, username: &str, password: &str) -> Option<Person> {
        let identity = users
            .authenticate(username, password)
            .await
            .expect("a static provider always answers");
        identity.map(|identity| match identity {
            Identity::Person(person) => person,
            Identity::Username { name, .. } => {
                panic!("the static provider names people, not {name}")
            }
        })
    }

    #[tokio::test]
    async fn the_right_password_authenticates_the_listed_person() {
        let users = StaticUsers::from_yaml_str(FILE).unwrap();
        let alice = check(&users, "alice", "right").await.expect("authenticated");
        assert_eq!(
            alice,
            Person { username: "alice".into(), uid: 4242, groups: vec!["s3-users".into()] }
        );
        let bob = check(&users, "bob", "also-right").await.expect("authenticated");
        assert!(bob.groups.is_empty(), "groups default to none");
    }

    #[tokio::test]
    async fn a_wrong_password_an_unknown_user_and_another_spelling_do_not() {
        let users = StaticUsers::from_yaml_str(FILE).unwrap();
        for (username, password) in [
            ("alice", "wrong"),
            ("alice", "also-right"),
            ("carol", "right"),
            ("Alice", "right"),
            ("alice", "right "),
        ] {
            assert_eq!(check(&users, username, password).await, None, "{username:?} {password:?}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_meant_is_refused() {
        for (broken, says) in [
            (FILE.replace("password: right", "password: \"  \""), "empty password"),
            (FILE.replace("username: bob", "username: alice"), "listed twice"),
            (FILE.replace("uid: 4343", "uid: 4343\n    gid: 4343"), "unknown field"),
            (FILE.replace("    uid: 4343\n", ""), "uid"),
        ] {
            let err = StaticUsers::from_yaml_str(&broken)
                .err()
                .unwrap_or_else(|| panic!("must refuse {says}"));
            assert!(format!("{err:#}").contains(says), "{says}: {err:#}");
        }
    }

    #[test]
    fn a_file_others_can_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.yaml");
        std::fs::write(&path, FILE).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = StaticUsers::load(&path).err().expect("a 0644 password file must be refused");
        assert!(format!("{err:#}").contains("auth.static_users"), "{err:#}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        StaticUsers::load(&path).expect("0600 is private");
    }
}
