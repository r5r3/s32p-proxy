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
use s32p_directory::directory::layout::validate_group_name;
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

    /// Logging in, its rate limits, and the credentials it issues (companion
    /// §8.3, §8.5, §10.3).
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

    #[serde(default)]
    pub rate_limit: RateLimitConfig,

    /// The group a user must be in to log in, checked once the password is
    /// (companion §8.5): login is gated, not only key creation. Required whenever
    /// a login provider is configured.
    #[serde(default)]
    pub required_group: Option<String>,

    /// Accounts that never log in, however they authenticate — operator and
    /// storage-admin accounts, kept off a password endpoint entirely (§8.5).
    /// Compared case-insensitively; `root` is refused whether or not it is listed.
    #[serde(default)]
    pub never_login: Vec<String>,

    /// The `static` login provider's users file (`crate::static_users`). The key
    /// exists only in a build with the `static-auth` feature; any other build
    /// does not know it, and refuses the config.
    #[cfg(feature = "static-auth")]
    #[serde(default)]
    pub static_users: Option<PathBuf>,
}

impl AuthConfig {
    /// Whether a login provider is configured, and so whether login is served.
    pub fn login_enabled(&self) -> bool {
        #[cfg(feature = "static-auth")]
        {
            self.static_users.is_some()
        }
        #[cfg(not(feature = "static-auth"))]
        {
            false
        }
    }
}

/// The ceiling on `auth.rate_limit.per_username.max_delay_s`. A delayed login
/// holds its connection for the delay, and a client's timeout has to outlast it.
const MAX_LOGIN_DELAY_SECS: u64 = 60;

/// The ceiling on `auth.rate_limit.per_source.per_minute`: a hundred a second,
/// past which the limit protects nothing.
const MAX_LOGINS_PER_MINUTE: u32 = 6000;

/// Login's rate limits (companion §8.3, §8.5; `crate::ratelimit`). Every key is
/// optional; an absent one takes the value §11 documents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub per_username: UsernameLimit,
    pub per_source:   SourceLimit,
}

/// A delay that doubles with each failed login for a username — never a
/// refusal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UsernameLimit {
    /// The wait after one failure.
    pub base_delay_ms: u64,
    /// The longest wait, however many failures.
    pub max_delay_s:   u64,
}

impl Default for UsernameLimit {
    fn default() -> Self {
        Self { base_delay_ms: 500, max_delay_s: 30 }
    }
}

/// A ceiling on login requests from one source, past which they are refused
/// with `too_many_attempts`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SourceLimit {
    pub per_minute: u32,
}

impl Default for SourceLimit {
    fn default() -> Self {
        Self { per_minute: 60 }
    }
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

        let per_username = &self.auth.rate_limit.per_username;
        if per_username.base_delay_ms == 0 {
            bail!("auth.rate_limit.per_username.base_delay_ms must be at least 1");
        }
        if !(1..=MAX_LOGIN_DELAY_SECS).contains(&per_username.max_delay_s) {
            bail!(
                "auth.rate_limit.per_username.max_delay_s must be between 1 and \
                 {MAX_LOGIN_DELAY_SECS}"
            );
        }
        if per_username.base_delay_ms > per_username.max_delay_s * 1000 {
            bail!("auth.rate_limit.per_username.base_delay_ms must not exceed max_delay_s");
        }
        let per_minute = self.auth.rate_limit.per_source.per_minute;
        if !(1..=MAX_LOGINS_PER_MINUTE).contains(&per_minute) {
            bail!(
                "auth.rate_limit.per_source.per_minute must be between 1 and \
                 {MAX_LOGINS_PER_MINUTE}"
            );
        }

        if let Some(group) = &self.auth.required_group {
            validate_group_name(group).context("auth.required_group")?;
        }
        if self.auth.login_enabled() && self.auth.required_group.is_none() {
            bail!(
                "auth.required_group must be set when a login provider is configured: login is \
                 gated, never open to every account the provider knows"
            );
        }
        if self.auth.never_login.iter().any(|name| name.trim().is_empty()) {
            bail!("auth.never_login must not contain an empty name");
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
            "credentials:\n  max_keys_per_user: 5\n",
            "auth:\n  rate_limit:\n    per_source: { per_hour: 60 }\n",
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
    fn rate_limits_default_to_the_documented_values_and_are_read() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(
            cfg.auth.rate_limit,
            RateLimitConfig {
                per_username: UsernameLimit { base_delay_ms: 500, max_delay_s: 30 },
                per_source:   SourceLimit { per_minute: 60 },
            }
        );

        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}auth:\n  rate_limit:\n    per_username: {{ max_delay_s: 10 }}\n"
        ))
        .expect("parse");
        assert_eq!(
            cfg.auth.rate_limit.per_username,
            UsernameLimit { base_delay_ms: 500, max_delay_s: 10 }
        );
        assert_eq!(cfg.auth.rate_limit.per_source.per_minute, 60);
    }

    #[test]
    fn a_rate_limit_that_cannot_work_is_refused() {
        for (limit, named) in [
            ("per_username: { base_delay_ms: 0 }", "base_delay_ms must be at least 1"),
            ("per_username: { max_delay_s: 0 }", "max_delay_s must be between 1 and 60"),
            ("per_username: { max_delay_s: 61 }", "max_delay_s must be between 1 and 60"),
            (
                "per_username: { base_delay_ms: 5000, max_delay_s: 4 }",
                "base_delay_ms must not exceed max_delay_s",
            ),
            ("per_source: { per_minute: 0 }", "per_minute must be between 1 and 6000"),
            ("per_source: { per_minute: 6001 }", "per_minute must be between 1 and 6000"),
        ] {
            let err = AdmindConfig::from_yaml_str(&format!(
                "{MINIMAL}auth:\n  rate_limit:\n    {limit}\n"
            ))
            .expect_err(&format!("must refuse {limit:?}"));
            assert!(format!("{err:#}").contains(named), "{limit:?}: {err:#}");
        }
    }

    #[test]
    fn login_policy_is_read_and_a_bad_group_name_refused() {
        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}auth:\n  required_group: s3-users\n  never_login: [storage-admin, s32p]\n"
        ))
        .expect("parse");
        assert_eq!(cfg.auth.required_group.as_deref(), Some("s3-users"));
        assert_eq!(cfg.auth.never_login, ["storage-admin", "s32p"]);
        assert!(!cfg.auth.login_enabled(), "no provider, no login");

        for (auth, named) in [
            ("required_group: \"s3 users\"", "auth.required_group"),
            ("never_login: [root, \" \"]", "auth.never_login"),
        ] {
            let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}auth:\n  {auth}\n"))
                .expect_err(&format!("must refuse {auth:?}"));
            assert!(format!("{err:#}").contains(named), "{auth:?}: {err:#}");
        }
    }

    #[cfg(not(feature = "static-auth"))]
    #[test]
    fn a_build_without_the_static_provider_refuses_its_setting() {
        let err = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}auth:\n  required_group: s3-users\n  static_users: /etc/s32p/users.yaml\n"
        ))
        .expect_err("a release build must not accept a password file");
        assert!(format!("{err:#}").contains("unknown field"), "{err:#}");
    }

    #[cfg(feature = "static-auth")]
    #[test]
    fn a_login_provider_needs_a_required_group() {
        let without = format!("{MINIMAL}auth:\n  static_users: /etc/s32p/users.yaml\n");
        let err = AdmindConfig::from_yaml_str(&without).expect_err("login must be gated");
        assert!(format!("{err:#}").contains("auth.required_group must be set"), "{err:#}");

        let with = format!("{without}  required_group: s3-users\n");
        let cfg = AdmindConfig::from_yaml_str(&with).expect("parse");
        assert!(cfg.auth.login_enabled());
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
