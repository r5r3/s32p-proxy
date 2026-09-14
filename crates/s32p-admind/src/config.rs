//! `/etc/s32p/admind.yaml`.
//!
//! **Unknown keys are refused** (`deny_unknown_fields`), which differs from the
//! proxy's config deliberately rather than by oversight. This file will carry
//! `auth.required_group`, `registration.deny_paths` and `sharing.deny_groups` —
//! settings whose whole purpose is to say no. A version that silently ignored a
//! key it does not understand yet would let an operator configure a restriction,
//! see no error, and get no restriction. So the struct grows one phase at a time
//! and a config written for a later version fails to start, loudly.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmindConfig {
    /// Address of the TLS listener, e.g. `0.0.0.0:8081`. A separate socket from
    /// the proxy's S3 listener, never a path prefix on it: path-based separation
    /// turns one classifier bug into admin access, and a distinct socket is what
    /// makes the firewall rule expressible (companion §8.1).
    pub bind: SocketAddr,

    /// Required. There is no plaintext listener and no flag to ask for one.
    pub tls: TlsConfig,

    /// Defence in depth, and **not authentication**. Once the CLI runs on login
    /// nodes, "reachable from a login node" means "reachable by every user on
    /// the cluster", so per-user authentication is mandatory whatever this says
    /// (companion §8.1). Empty or absent means no filter, with a warning at
    /// startup.
    #[serde(default)]
    pub allowed_source_cidrs: Vec<IpNet>,

    /// The directory backend. `admind` holds the **write** role; the proxy keeps
    /// the read-only one, and neither holds both (companion §10.8).
    pub openbao: OpenBaoConfig,

    /// Logging in, and the credentials it issues (companion §8.5, §10.3). Only
    /// the portal token limits so far; `required_group`, `never_login` and the
    /// rate limits arrive with login itself.
    #[serde(default)]
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key:  PathBuf,
}

/// Mirrors the proxy's `auth.openbao` section field for field, so an operator
/// configuring both writes the same keys twice rather than two dialects. (§11's
/// sketch abbreviates this to `approle` + `secret_id_file`; the real shape is the
/// one the proxy already uses.)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenBaoConfig {
    /// Base URL, e.g. `https://openbao.example.org:8200`.
    pub address: String,

    #[serde(default = "default_approle_mount")]
    pub approle_mount: String,

    pub role_id_file:   PathBuf,
    pub secret_id_file: PathBuf,

    /// KV v2 mount name, e.g. `secret`.
    pub kv_mount: String,
    /// Prefix under that mount, e.g. `s32p`.
    pub prefix:   String,
}

fn default_approle_mount() -> String {
    "approle".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub portal_tokens: PortalTokenConfig,
}

/// The ceiling on `auth.portal_tokens.absolute_max_secs`: longer than any
/// session a person keeps open, and small enough that no clock arithmetic on it
/// can overflow.
const MAX_PORTAL_TOKEN_SECS: u64 = 30 * 24 * 3600;

/// How long a portal token lives and how many there may be (companion §10.3).
/// Every key is optional; an absent one takes the value §11 documents.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PortalTokenConfig {
    /// Unused this long, a token expires. Each authenticated request with it
    /// starts the count again.
    pub idle_secs:         u64,
    /// A token expires this long after login however much it is used: the
    /// longest a stolen token can be used.
    pub absolute_max_secs: u64,
    /// Tokens one uid holds at once. A login beyond it retires that uid's oldest
    /// token rather than being refused.
    pub max_per_uid:       usize,
    /// Tokens across every user. At the cap, login is refused.
    pub max_active:        usize,
}

impl Default for PortalTokenConfig {
    fn default() -> Self {
        Self {
            idle_secs:         3600,
            absolute_max_secs: 43_200,
            max_per_uid:       10,
            max_active:        10_000,
        }
    }
}

impl AdmindConfig {
    pub fn from_yaml_str(s: &str) -> Result<Self> {
        let cfg: AdmindConfig = serde_yaml::from_str(s).context("parse admind config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read admind config {}", path.display()))?;
        Self::from_yaml_str(&text)
    }

    /// Checks that need no filesystem access, so they can be unit-tested and so
    /// a malformed config is refused before anything is opened.
    fn validate(&self) -> Result<()> {
        if self.openbao.address.trim().is_empty() {
            bail!("openbao.address must not be empty");
        }
        if self.openbao.approle_mount.trim().is_empty() {
            bail!("openbao.approle_mount must not be empty");
        }
        if self.openbao.kv_mount.trim().is_empty() {
            bail!("openbao.kv_mount must not be empty");
        }
        if self.openbao.prefix.trim().is_empty() {
            bail!("openbao.prefix must not be empty");
        }

        let tokens = &self.auth.portal_tokens;
        for (name, value) in [
            ("idle_secs", tokens.idle_secs),
            ("absolute_max_secs", tokens.absolute_max_secs),
            ("max_per_uid", tokens.max_per_uid as u64),
            ("max_active", tokens.max_active as u64),
        ] {
            if value == 0 {
                bail!("auth.portal_tokens.{name} must be at least 1");
            }
        }
        if tokens.absolute_max_secs > MAX_PORTAL_TOKEN_SECS {
            bail!(
                "auth.portal_tokens.absolute_max_secs must not exceed {MAX_PORTAL_TOKEN_SECS} (30 days)"
            );
        }
        if tokens.idle_secs > tokens.absolute_max_secs {
            bail!(
                "auth.portal_tokens.idle_secs ({}) must not exceed absolute_max_secs ({})",
                tokens.idle_secs,
                tokens.absolute_max_secs
            );
        }
        if tokens.max_per_uid > tokens.max_active {
            bail!(
                "auth.portal_tokens.max_per_uid ({}) must not exceed max_active ({})",
                tokens.max_per_uid,
                tokens.max_active
            );
        }
        Ok(())
    }

    /// Everything that has to be true of the filesystem before the listener
    /// opens. Startup is the right place: an unreadable secret id discovered on
    /// the first request is an outage with no obvious cause.
    ///
    /// The two AppRole files are held to the same mode rule as every other
    /// secret the project reads (`s32p_support::secret_file`). The TLS key is
    /// checked where it is loaded, in `tls`.
    pub fn check_secret_files(&self) -> Result<()> {
        for (what, path) in [
            ("openbao.role_id_file", &self.openbao.role_id_file),
            ("openbao.secret_id_file", &self.openbao.secret_id_file),
        ] {
            s32p_support::secret_file::stat_or_reject(path)
                .with_context(|| format!("{what} ({})", path.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
bind: "127.0.0.1:8081"
tls:
  cert: /etc/s32p/admind.crt
  key: /etc/s32p/admind.key
openbao:
  address: https://openbao.example.org:8200
  role_id_file: /etc/s32p/admind.role-id
  secret_id_file: /etc/s32p/admind.secret-id
  kv_mount: secret
  prefix: s32p
"#;

    #[test]
    fn a_minimal_config_loads_with_the_documented_defaults() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(cfg.bind, "127.0.0.1:8081".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.openbao.approle_mount, "approle");
        assert!(cfg.allowed_source_cidrs.is_empty());
    }

    #[test]
    fn tls_is_not_optional() {
        let without = MINIMAL
            .replace("tls:\n  cert: /etc/s32p/admind.crt\n  key: /etc/s32p/admind.key\n", "");
        let err = AdmindConfig::from_yaml_str(&without).expect_err("tls is required");
        assert!(format!("{err:#}").contains("tls"), "the error should name the section: {err:#}");
    }

    #[test]
    fn source_cidrs_parse_as_networks() {
        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}allowed_source_cidrs:\n  - 10.0.0.0/24\n  - 2001:db8::/32\n"
        ))
        .expect("parse");
        assert_eq!(cfg.allowed_source_cidrs.len(), 2);
        assert!(
            cfg.allowed_source_cidrs[0].contains(&"10.0.0.7".parse::<std::net::IpAddr>().unwrap())
        );
        assert!(
            !cfg.allowed_source_cidrs[0].contains(&"10.0.1.7".parse::<std::net::IpAddr>().unwrap())
        );
    }

    #[test]
    fn a_bad_cidr_is_refused_at_parse_time() {
        let err = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}allowed_source_cidrs:\n  - 10.0.0.0/33\n"
        ))
        .expect_err("an impossible prefix length must be refused");
        assert!(format!("{err:#}").contains("allowed_source_cidrs"), "{err:#}");
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        // The reason this config denies unknown fields: a key whose purpose is
        // to restrict something must not be silently dropped. A plausible typo
        // and a setting from a later version both land here.
        for extra in [
            "requred_group: s3-users\n",
            "auth:\n  required_group: s3-users\n",
            "sharing:\n  deny_groups: [users]\n",
            "auth:\n  portal_tokens:\n    idle_sec: 60\n",
        ] {
            let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{extra}"))
                .expect_err(&format!("must refuse {extra:?}"));
            assert!(
                format!("{err:#}").contains("unknown field"),
                "the error should say the key is unknown: {err:#}"
            );
        }
    }

    #[test]
    fn an_empty_openbao_setting_is_refused() {
        for (key, blank) in [
            ("address: https://openbao.example.org:8200", "address: \"\""),
            ("kv_mount: secret", "kv_mount: \"  \""),
            ("prefix: s32p", "prefix: \"\""),
        ] {
            let err = AdmindConfig::from_yaml_str(&MINIMAL.replace(key, blank))
                .expect_err(&format!("must refuse a blank {key}"));
            assert!(format!("{err:#}").contains("must not be empty"), "{err:#}");
        }
    }

    #[test]
    fn portal_tokens_default_to_the_documented_limits() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(
            cfg.auth.portal_tokens,
            PortalTokenConfig {
                idle_secs:         3600,
                absolute_max_secs: 43_200,
                max_per_uid:       10,
                max_active:        10_000,
            }
        );
    }

    #[test]
    fn a_portal_token_limit_that_is_set_is_read_and_the_rest_default() {
        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}auth:\n  portal_tokens:\n    idle_secs: 600\n    max_per_uid: 3\n"
        ))
        .expect("parse");
        assert_eq!(
            cfg.auth.portal_tokens,
            PortalTokenConfig { idle_secs: 600, max_per_uid: 3, ..PortalTokenConfig::default() }
        );
    }

    #[test]
    fn a_portal_token_limit_that_cannot_work_is_refused() {
        for (limits, named) in [
            ("idle_secs: 0", "idle_secs must be at least 1"),
            ("absolute_max_secs: 0", "absolute_max_secs must be at least 1"),
            ("max_per_uid: 0", "max_per_uid must be at least 1"),
            ("max_active: 0", "max_active must be at least 1"),
            ("absolute_max_secs: 99999999999", "absolute_max_secs must not exceed"),
            ("idle_secs: 7200\n    absolute_max_secs: 3600", "idle_secs (7200) must not exceed"),
            ("max_per_uid: 20\n    max_active: 10", "max_per_uid (20) must not exceed"),
        ] {
            let err = AdmindConfig::from_yaml_str(&format!(
                "{MINIMAL}auth:\n  portal_tokens:\n    {limits}\n"
            ))
            .expect_err(&format!("must refuse {limits:?}"));
            assert!(format!("{err:#}").contains(named), "{limits:?}: {err:#}");
        }
    }

    #[test]
    fn a_world_readable_approle_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let role_id = dir.path().join("role-id");
        let secret_id = dir.path().join("secret-id");
        std::fs::write(&role_id, "r").unwrap();
        std::fs::write(&secret_id, "s").unwrap();
        std::fs::set_permissions(&role_id, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&secret_id, std::fs::Permissions::from_mode(0o644)).unwrap();

        let yaml = MINIMAL
            .replace("/etc/s32p/admind.role-id", role_id.to_str().unwrap())
            .replace("/etc/s32p/admind.secret-id", secret_id.to_str().unwrap());
        let cfg = AdmindConfig::from_yaml_str(&yaml).expect("parse");

        let err = cfg.check_secret_files().expect_err("0644 secret id must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("secret_id_file"), "the error should name the setting: {msg}");
    }
}
