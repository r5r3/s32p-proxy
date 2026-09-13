//! Where `s32p` finds the admin API: the site file, then flags.
//!
//! The file is the operator's, written once per site and readable by every user.
//! It holds an address and a CA, nothing secret. A flag overrides it, so a test
//! or a second site needs no file of its own (companion §13, phase 2).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use s32p_api::Trust;
use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/s32p/client.yaml";

/// The site file.
///
/// **Unknown keys are refused.** A misspelt `ca_file` would otherwise fall back
/// to the system's roots without a word, and nobody would learn that the site CA
/// they configured is not the one in use.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFile {
    /// `https://host[:port]` of `s32p-admind`.
    pub admin_url: Option<String>,
    /// PEM file of the CA that signed the service's certificate, as an absolute
    /// path. Absent: the system's roots are trusted.
    pub ca_file:   Option<PathBuf>,
}

/// What a call needs, the file and the flags combined.
#[derive(Debug)]
pub struct Settings {
    pub admin_url: String,
    pub trust:     Trust,
}

/// Read the site file at `path`. The default file may be absent — the flags then
/// carry everything — but a file the user `named` must exist.
pub fn load(path: &Path, named: bool) -> Result<ClientFile> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !named => {
            return Ok(ClientFile::default());
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    parse(&text).with_context(|| format!("parse {}", path.display()))
}

fn parse(text: &str) -> Result<ClientFile> {
    if text.trim().is_empty() {
        return Ok(ClientFile::default());
    }
    let file: ClientFile = serde_yaml::from_str(text)?;
    if let Some(ca) = &file.ca_file
        && !ca.is_absolute()
    {
        bail!(
            "ca_file {} must be an absolute path: users run s32p from any directory",
            ca.display()
        );
    }
    Ok(file)
}

/// The file read from `path` combined with the flags. A flag wins.
pub fn resolve(
    file: ClientFile,
    path: &Path,
    admin_url: Option<String>,
    ca_file: Option<PathBuf>,
) -> Result<Settings> {
    let Some(admin_url) = admin_url.or(file.admin_url) else {
        bail!("no admin URL: set admin_url in {}, or pass --admin-url", path.display());
    };
    let trust = match ca_file.or(file.ca_file) {
        Some(ca) => Trust::OnlyCa(
            std::fs::read(&ca).with_context(|| format!("read the CA file {}", ca.display()))?,
        ),
        None => Trust::SystemRoots,
    };
    Ok(Settings { admin_url, trust })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "/etc/s32p/client.yaml";

    #[test]
    fn the_site_file_names_the_url_and_the_ca() {
        let file =
            parse("admin_url: https://admind.example:8443\nca_file: /etc/s32p/ca.pem\n").unwrap();
        assert_eq!(
            file,
            ClientFile {
                admin_url: Some("https://admind.example:8443".into()),
                ca_file:   Some("/etc/s32p/ca.pem".into()),
            }
        );
        assert_eq!(parse("").unwrap(), ClientFile::default(), "an empty file sets nothing");
    }

    #[test]
    fn a_misspelt_or_relative_ca_file_is_refused() {
        assert!(parse("ca-file: /etc/s32p/ca.pem\n").is_err(), "unknown key");
        assert!(parse("ca_file: ca.pem\n").is_err(), "relative path");
    }

    #[test]
    fn a_flag_wins_over_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (from_file, from_flag) = (dir.path().join("file.pem"), dir.path().join("flag.pem"));
        std::fs::write(&from_file, b"FILE").unwrap();
        std::fs::write(&from_flag, b"FLAG").unwrap();
        let file = ClientFile {
            admin_url: Some("https://from-file.example".into()),
            ca_file:   Some(from_file),
        };

        let settings = resolve(
            file,
            Path::new(SITE),
            Some("https://from-flag.example".into()),
            Some(from_flag),
        )
        .unwrap();
        assert_eq!(settings.admin_url, "https://from-flag.example");
        assert!(matches!(settings.trust, Trust::OnlyCa(ref pem) if pem == b"FLAG"));
    }

    #[test]
    fn without_a_ca_file_the_system_roots_are_trusted() {
        let file = ClientFile { admin_url: Some("https://admind.example".into()), ca_file: None };
        let settings = resolve(file, Path::new(SITE), None, None).unwrap();
        assert!(matches!(settings.trust, Trust::SystemRoots));
    }

    #[test]
    fn without_a_url_anywhere_the_error_says_where_to_put_one() {
        let refused = resolve(ClientFile::default(), Path::new(SITE), None, None).unwrap_err();
        let shown = refused.to_string();
        assert!(shown.contains(SITE) && shown.contains("--admin-url"), "{shown}");
    }

    #[test]
    fn a_ca_file_that_cannot_be_read_is_an_error_not_the_system_roots() {
        let file = ClientFile { admin_url: Some("https://admind.example".into()), ca_file: None };
        let missing = Some(PathBuf::from("/nonexistent/s32p-ca.pem"));
        assert!(resolve(file, Path::new(SITE), None, missing).is_err());
    }

    #[test]
    fn the_default_file_may_be_missing_but_a_named_one_may_not() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("client.yaml");
        assert_eq!(load(&absent, false).unwrap(), ClientFile::default());
        assert!(load(&absent, true).is_err());
    }
}
