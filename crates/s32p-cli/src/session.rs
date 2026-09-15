//! The portal token `s32p login` keeps, in `~/.s32p/token.json`.
//!
//! A credential, kept the way `~/.ssh` keeps keys: the directory `0700`, the file
//! `0600`, both the user's own and neither a symlink. A file anybody else could
//! read is refused rather than used — whoever read it could act as the user
//! until it expired. It is written to a temporary file and renamed into place, so
//! there is never a half-written token.
//!
//! The file names the admin URL that issued the token, and the token is sent to
//! no other: a different service would be handed a working credential. The URLs
//! compare as the client spells them (`s32p_api::admin_base_url`), so another
//! spelling of the same service is that service.
//!
//! [`prepare`] checks that a token can be kept before `login` reads the password:
//! a token the service issues and this machine cannot keep would cost a password
//! attempt, and stay active on the service until it went unused.
//!
//! A token lives in `admind`'s memory, so it can end before its stated expiry —
//! at a logout elsewhere, or when the service restarts. `s32p` learns that from a
//! `401`, removes the file, and asks for `login` again (companion §10.3).

use std::{
    fmt, fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use s32p_api::{Credentials, LoginResponse, admin_base_url};
use serde::{Deserialize, Serialize};

const DIR: &str = ".s32p";
const FILE: &str = "token.json";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredToken {
    /// The service that issued it, as `s32p` was told to reach it.
    pub admin_url:             String,
    pub username:              String,
    pub access_key:            String,
    pub secret_key:            String,
    /// When it ends however much it is used, in seconds since the Unix epoch.
    pub expires_at_epoch_secs: u64,
}

impl fmt::Debug for StoredToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredToken")
            .field("admin_url", &self.admin_url)
            .field("username", &self.username)
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .finish()
    }
}

impl StoredToken {
    pub fn new(admin_url: &str, login: &LoginResponse) -> Self {
        Self {
            admin_url:             admin_url.to_string(),
            username:              login.username.clone(),
            access_key:            login.access_key.clone(),
            secret_key:            login.secret_key.clone(),
            expires_at_epoch_secs: login.expires_at_epoch_secs,
        }
    }

    pub fn credentials(&self) -> Credentials {
        Credentials::new(self.access_key.clone(), self.secret_key.clone())
    }

    /// Whether the service at `admin_url`, spelled as [`admin_base_url`] spells
    /// it, issued this token. A file kept in another spelling compares the same.
    pub fn issued_by(&self, admin_url: &str) -> bool {
        admin_base_url(&self.admin_url).is_ok_and(|kept| kept == admin_url)
    }

    /// Past its absolute end. A token not yet past it may still have ended on the
    /// service; only a call can tell.
    pub fn expired(&self, now: SystemTime) -> bool {
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        now >= self.expires_at_epoch_secs
    }
}

/// `$HOME/.s32p/token.json`.
pub fn default_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home {
        Some(home) if home.is_absolute() => Ok(home.join(DIR).join(FILE)),
        _ => bail!("HOME is not set to an absolute path: s32p keeps its login under it"),
    }
}

/// The token at `path`, or `None` when there is none.
pub fn load(path: &Path) -> Result<Option<StoredToken>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspect {}", path.display())),
    };
    check_private(path, &metadata, Kind::File)?;
    let text = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let token = serde_json::from_slice(&text).with_context(|| {
        format!("{} is not a login token; run `s32p login` to replace it", path.display())
    })?;
    Ok(Some(token))
}

/// Whether a token can be kept at `path`: its directory private to the user,
/// created if absent, and no directory in the file's place. What is refused here
/// is refused before a password is read for a token.
pub fn prepare(path: &Path) -> Result<()> {
    let dir = path.parent().context("the token file has no directory")?;
    match fs::symlink_metadata(dir) {
        Ok(metadata) => check_private(dir, &metadata, Kind::Dir)?,
        Err(e) if e.kind() == ErrorKind::NotFound => fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("create {}", dir.display()))?,
        Err(e) => return Err(e).with_context(|| format!("inspect {}", dir.display())),
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            bail!("{} is a directory; a login token is kept in a regular file", path.display())
        }
        // Replaced by the rename in `save`, a symlink included.
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspect {}", path.display())),
    }
}

/// Keep `token` at `path`, replacing whatever was there.
pub fn save(path: &Path, token: &StoredToken) -> Result<()> {
    prepare(path)?;
    let dir = path.parent().context("the token file has no directory")?;

    let temporary = dir.join(format!(".{FILE}.{}", std::process::id()));
    // Left by an earlier run that died with the same pid, if anything.
    let _ = fs::remove_file(&temporary);
    let written = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(&serde_json::to_vec_pretty(token)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// Remove the token at `path`. Nothing there is not an error.
pub fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
}

/// The user's own, private, and what it claims to be — not a symlink.
fn check_private(path: &Path, metadata: &fs::Metadata, kind: Kind) -> Result<()> {
    let (is_kind, what) = match kind {
        Kind::File => (metadata.is_file(), "a regular file"),
        Kind::Dir => (metadata.is_dir(), "a directory"),
    };
    if !is_kind {
        bail!("{} is not {what}; a login token is kept in nothing else", path.display());
    }
    let me = unsafe { libc::geteuid() };
    if metadata.uid() != me {
        bail!("{} belongs to uid {}, not to you (uid {me})", path.display(), metadata.uid());
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "{} is open to other users (mode {mode:03o}); a login token must be private to \
             you. Remove it and run `s32p login` again",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, time::Duration};

    use super::*;

    fn token() -> StoredToken {
        StoredToken {
            admin_url:             "https://admind.example:8081".into(),
            username:              "alice".into(),
            access_key:            "ASIAEXAMPLE".into(),
            secret_key:            "token-secret".into(),
            expires_at_epoch_secs: 2_000_000_000,
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn a_saved_token_is_private_and_loads_back() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        save(&path, &token()).unwrap();

        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(load(&path).unwrap(), Some(token()));
    }

    #[test]
    fn saving_again_replaces_it_and_leaves_nothing_behind() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        save(&path, &token()).unwrap();
        let newer = StoredToken { access_key: "ASIANEWER".into(), ..token() };
        save(&path, &newer).unwrap();

        assert_eq!(load(&path).unwrap(), Some(newer));
        let entries: Vec<_> = fs::read_dir(path.parent().unwrap()).unwrap().collect();
        assert_eq!(entries.len(), 1, "no temporary file is left");
    }

    #[test]
    fn no_file_is_no_token_and_removing_nothing_is_fine() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        assert_eq!(load(&path).unwrap(), None);
        remove(&path).unwrap();
    }

    #[test]
    fn a_token_others_can_read_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        save(&path, &token()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        let refused = format!("{:#}", load(&path).unwrap_err());
        assert!(
            refused.contains("open to other users") && refused.contains("s32p login"),
            "{refused}"
        );
    }

    #[test]
    fn a_directory_others_can_enter_is_refused_for_saving() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(DIR);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let refused = format!("{:#}", save(&dir.join(FILE), &token()).unwrap_err());
        assert!(refused.contains("open to other users"), "{refused}");
    }

    #[test]
    fn preparing_makes_a_private_directory_and_refuses_one_others_can_enter() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        prepare(&path).unwrap();
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert!(!path.exists(), "nothing is kept yet");

        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
        let refused = format!("{:#}", prepare(&path).unwrap_err());
        assert!(refused.contains("open to other users"), "{refused}");
    }

    #[test]
    fn a_directory_in_the_token_files_place_is_refused_before_a_token_is_kept() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();

        let refused = format!("{:#}", prepare(&path).unwrap_err());
        assert!(refused.contains("is a directory"), "{refused}");
    }

    #[test]
    fn a_token_is_its_services_however_the_url_was_spelled() {
        let kept = StoredToken { admin_url: "https://ADMIND.example:8081/".into(), ..token() };
        assert!(kept.issued_by("https://admind.example:8081"));
        assert!(!kept.issued_by("https://admind.example"), "another port is another service");
        let default = StoredToken { admin_url: "https://admind.example:443".into(), ..token() };
        assert!(default.issued_by("https://admind.example"));
        let unreadable = StoredToken { admin_url: "not a url".into(), ..token() };
        assert!(!unreadable.issued_by("not a url"), "a URL that is none names no service");
    }

    #[test]
    fn a_symlink_is_not_followed() {
        let home = tempfile::tempdir().unwrap();
        let real = home.path().join("elsewhere.json");
        save(&home.path().join(DIR).join(FILE), &token()).unwrap();
        fs::copy(home.path().join(DIR).join(FILE), &real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        let link = home.path().join(DIR).join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let refused = format!("{:#}", load(&link).unwrap_err());
        assert!(refused.contains("not a regular file"), "{refused}");
    }

    #[test]
    fn a_file_that_is_not_a_token_says_how_to_replace_it() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(DIR).join(FILE);
        save(&path, &token()).unwrap();
        fs::write(&path, b"{\"access_key\": 1}").unwrap();

        let refused = format!("{:#}", load(&path).unwrap_err());
        assert!(refused.contains("s32p login"), "{refused}");
    }

    #[test]
    fn a_token_is_expired_from_its_end_on() {
        let end = UNIX_EPOCH + Duration::from_secs(token().expires_at_epoch_secs);
        assert!(!token().expired(end - Duration::from_secs(1)));
        assert!(token().expired(end));
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        let shown = format!("{:?}", token());
        assert!(!shown.contains("token-secret") && shown.contains("ASIAEXAMPLE"), "{shown}");
    }
}
