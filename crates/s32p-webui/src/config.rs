//! The service's configuration (web UI design §9).
//!
//! Two rules it exists to keep, both from §9:
//!
//! - **Credentials come from files**, never from this body and never from the
//!   environment, so they carry their own ownership and mode and appear in no
//!   process listing and no config dump.
//! - **There is no option to skip certificate verification**, and none to serve
//!   without TLS. Every password in the product crosses one of these two links,
//!   and a flag that turns verification off is a flag that ends up set.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server:    Server,
    #[serde(default)]
    pub session:   Session,
    #[serde(default)]
    pub login:     Login,
    #[serde(default)]
    pub theme:     ThemeConfig,
    pub admin_api: AdminApi,
}

/// Where the site's own look lives (§6.2). Unset serves the built-in default;
/// what the directory does not provide falls back to it, file by file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeConfig {
    #[serde(default)]
    pub dir:          Option<PathBuf>,
    /// What this deployment is called, in place of the theme's `product_name`:
    /// one theme package serves several deployments, each with its own name.
    #[serde(default)]
    pub product_name: Option<ProductName>,
}

/// A name per language. One left out takes the other's.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductName {
    #[serde(default)]
    pub de: Option<String>,
    #[serde(default)]
    pub en: Option<String>,
}

impl ProductName {
    /// The name in `locale`, or in the other language where that has none.
    pub fn in_locale(&self, locale: &str) -> Option<&str> {
        let (own, other) = if locale == "de" { (&self.de, &self.en) } else { (&self.en, &self.de) };
        own.as_deref().or(other.as_deref())
    }

    fn check(&self) -> Result<()> {
        let given = [&self.de, &self.en];
        if given.iter().all(|name| name.is_none()) {
            bail!("theme.product_name names nothing: give `de`, `en` or both, or leave it out");
        }
        if given.into_iter().flatten().any(|name| name.trim().is_empty()) {
            bail!("theme.product_name must not be empty in any language");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub bind: SocketAddr,
    pub tls:  Tls,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key:  PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    /// Unused this long, a session ends. Every request starts the count again.
    #[serde(default = "default_idle_mins")]
    pub idle_timeout_mins:  u64,
    /// However much it is used, a session ends this long after it began — so a
    /// tab forgotten on a lecture-hall machine does not stay open for ever.
    #[serde(default = "default_absolute_hours")]
    pub absolute_max_hours: u64,
    /// Sessions this process holds at once, across everybody. At it, **nobody**
    /// can sign in until one times out, so it is a sizing figure: a site of
    /// 5 000 people who each keep two sessions needs 10 000.
    ///
    /// It is not something a client can drive the service into — reaching it
    /// takes that many concurrent successful logins, and `max_per_user` below
    /// bounds any one person's share.
    #[serde(default = "default_max_sessions")]
    pub max_sessions:       usize,
    /// Sessions one person holds at once. Beyond it their **oldest** is
    /// retired and its portal token revoked, rather than the new login being
    /// refused (§12 Q12).
    ///
    /// The default is `admind`'s `auth.portal_tokens.max_per_uid`, so the two
    /// stores retire together instead of this one keeping entries whose tokens
    /// `admind` has already dropped.
    #[serde(default = "default_max_per_user")]
    pub max_per_user:       usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    #[serde(default)]
    pub edge_rate_limit: EdgeRateLimit,
    /// Peers whose `X-Forwarded-For` is believed (§8). Empty by default: a
    /// header is believed only where an operator has said a proxy sits.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
}

/// The edge limit in front of the relay (§9).
///
/// `admind` runs the authoritative one; this is the first line, and it exists
/// so that a flood of logins does not become a flood of LDAP binds. **It
/// throttles, and never hard-blocks a username** — a refusal keyed on a
/// username is a lockout lever anybody could pull against anybody.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRateLimit {
    #[serde(default)]
    pub per_username: PerUsername,
    #[serde(default)]
    pub per_source:   PerSource,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerUsername {
    #[serde(default = "default_base_delay_ms")]
    pub base_delay_ms: u64,
    #[serde(default = "default_username_max_delay_s")]
    pub max_delay_s:   u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerSource {
    #[serde(default = "default_per_minute")]
    pub per_minute:  u32,
    #[serde(default = "default_source_max_delay_s")]
    pub max_delay_s: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminApi {
    /// `https://host[:port]`, and nothing after the authority.
    pub url:             String,
    /// The CA that issued `admind`'s certificate. Not optional in practice
    /// (§9): on a cluster that certificate comes from the site CA, and without
    /// this the client would fall back to the system roots and fail on the one
    /// link that carries every user's password.
    pub ca_file:         PathBuf,
    /// The service credential (§3.1). **Optional**, and both files or
    /// neither: on this API the signature of a login relay is descriptive, not
    /// authorising — `s32p login` sends the same request unsigned (§4.1). A
    /// deployment that has no credential yet still serves the login; what it
    /// loses is the audit trail's distinction between a portal login and a
    /// command-line one, which is said out loud at startup.
    #[serde(default)]
    pub access_key_file: Option<PathBuf>,
    #[serde(default)]
    pub secret_key_file: Option<PathBuf>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            idle_timeout_mins:  default_idle_mins(),
            absolute_max_hours: default_absolute_hours(),
            max_sessions:       default_max_sessions(),
            max_per_user:       default_max_per_user(),
        }
    }
}

impl Default for PerUsername {
    fn default() -> Self {
        Self {
            base_delay_ms: default_base_delay_ms(),
            max_delay_s:   default_username_max_delay_s(),
        }
    }
}

impl Default for PerSource {
    fn default() -> Self {
        Self { per_minute: default_per_minute(), max_delay_s: default_source_max_delay_s() }
    }
}

const fn default_idle_mins() -> u64 {
    60
}
const fn default_absolute_hours() -> u64 {
    12
}
const fn default_max_sessions() -> usize {
    10_000
}
const fn default_max_per_user() -> usize {
    10
}
const fn default_base_delay_ms() -> u64 {
    250
}
const fn default_username_max_delay_s() -> u64 {
    10
}
const fn default_per_minute() -> u32 {
    30
}
const fn default_source_max_delay_s() -> u64 {
    30
}

impl Config {
    /// Read and check the configuration at `path`.
    ///
    /// Everything that can be wrong with it is reported here, at startup, and
    /// not on the first login: a service that starts and then cannot serve is
    /// a service nobody notices is broken until somebody tries to use it.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read the configuration {}", path.display()))?;
        let config: Self = serde_yaml::from_str(&text)
            .with_context(|| format!("parse the configuration {}", path.display()))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<()> {
        if let Some(name) = &self.theme.product_name {
            name.check()?;
        }
        if self.session.idle_timeout_mins == 0 || self.session.absolute_max_hours == 0 {
            bail!("session.idle_timeout_mins and session.absolute_max_hours must not be zero");
        }
        // A zero of either kind refuses every login, which is a service that
        // starts and does nothing — worth saying at startup rather than to the
        // first person who tries to sign in.
        if self.session.max_sessions == 0 {
            bail!("session.max_sessions must not be zero: nobody could sign in");
        }
        if self.session.max_per_user == 0 {
            bail!("session.max_per_user must not be zero: nobody could sign in");
        }
        // Not an error a running service could show: a per-person limit above
        // the global one is simply the global one, and an operator who wrote it
        // meant something by it. `admind` refuses the same pair for the same
        // reason (`auth.portal_tokens`).
        if self.session.max_per_user > self.session.max_sessions {
            bail!(
                "session.max_per_user ({}) must not exceed session.max_sessions ({})",
                self.session.max_per_user,
                self.session.max_sessions
            );
        }
        // Checked, not plain, arithmetic: a number of minutes near `u64::MAX`
        // parses as YAML perfectly well, and would otherwise panic in a debug
        // build and wrap in a release one — where the wrapped value can pass
        // the comparison below and become a timeout nobody configured.
        let idle = seconds(self.session.idle_timeout_mins, 60, "session.idle_timeout_mins")?;
        let absolute =
            seconds(self.session.absolute_max_hours, 3600, "session.absolute_max_hours")?;
        if idle > absolute {
            bail!(
                "session.idle_timeout_mins ({}) is longer than session.absolute_max_hours ({}), \
                 so the idle timeout could never end a session",
                self.session.idle_timeout_mins,
                self.session.absolute_max_hours
            );
        }
        if self.login.edge_rate_limit.per_source.per_minute == 0 {
            bail!("login.edge_rate_limit.per_source.per_minute must not be zero");
        }
        // The same spelling rule the client applies, checked before anything
        // binds to a port: an admin URL that is not one is a configuration
        // error, not a login failure.
        s32p_api::admin_base_url(&self.admin_api.url)?;
        Ok(())
    }

    /// The two timeouts as durations. Saturating, because `check` has already
    /// refused every value that could not be multiplied out.
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.session.idle_timeout_mins.saturating_mul(60))
    }

    pub fn absolute_max(&self) -> Duration {
        Duration::from_secs(self.session.absolute_max_hours.saturating_mul(3600))
    }

    pub fn session_limits(&self) -> crate::session::Limits {
        crate::session::Limits {
            max_sessions: self.session.max_sessions,
            max_per_user: self.session.max_per_user,
        }
    }
}

/// `value` units of `per` seconds each, or why that is not a length of time.
fn seconds(value: u64, per: u64, what: &str) -> Result<u64> {
    value
        .checked_mul(per)
        .ok_or_else(|| anyhow!("{what} ({value}) is not a length of time"))
}

impl AdminApi {
    /// The service credential, from its two files (§9, §3.1).
    ///
    /// The secret is held to the project's secret-file rule first: owned by
    /// this process's user, mode 0600 or stricter. The access key is an
    /// identifier and not a secret, so it is only read.
    pub fn credentials(&self) -> Result<Option<s32p_api::Credentials>> {
        let (access_key_file, secret_key_file) =
            match (&self.access_key_file, &self.secret_key_file) {
                (Some(access), Some(secret)) => (access, secret),
                (None, None) => return Ok(None),
                _ => bail!(
                    "admin_api.access_key_file and admin_api.secret_key_file go together: \
                     configure both, or neither"
                ),
            };
        s32p_support::secret_file::stat_or_reject(secret_key_file).with_context(|| {
            format!("admin_api.secret_key_file ({})", secret_key_file.display())
        })?;
        let access_key = read_trimmed(access_key_file, "admin_api.access_key_file")?;
        let secret_key = read_trimmed(secret_key_file, "admin_api.secret_key_file")?;
        if access_key.is_empty() || secret_key.is_empty() {
            bail!("the service credential files must not be empty");
        }
        Ok(Some(s32p_api::Credentials::new(access_key, secret_key)))
    }

    /// The trust anchor for `admind`'s certificate.
    pub fn trust(&self) -> Result<s32p_api::Trust> {
        let pem = std::fs::read(&self.ca_file)
            .with_context(|| format!("read admin_api.ca_file {}", self.ca_file.display()))?;
        Ok(s32p_api::Trust::OnlyCa(pem))
    }
}

/// Read a file whose content is one line, without its trailing newline.
///
/// The error never carries the content: one of these files is a secret.
fn read_trimmed(path: &Path, what: &str) -> Result<String> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read {what} ({})", path.display()))?;
    Ok(text.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<Config> {
        let config: Config = serde_yaml::from_str(yaml)?;
        config.check()?;
        Ok(config)
    }

    const MINIMAL: &str = r#"
server:
  bind: "127.0.0.1:8088"
  tls: { cert: /etc/s32p-webui/tls.crt, key: /etc/s32p-webui/tls.key }
admin_api:
  url: "https://admin.example.org:8081"
  ca_file: /etc/pki/site-ca.pem
"#;

    #[test]
    fn a_product_name_is_per_language_and_never_empty() {
        let with = |name: &str| parse(&format!("{MINIMAL}theme:\n  product_name: {name}\n"));
        let name = |text: &str| with(text).expect(text).theme.product_name.expect("a name");

        let both = name("{de: Objektspeicher, en: Object Store}");
        assert_eq!(both.in_locale("de"), Some("Objektspeicher"));
        assert_eq!(both.in_locale("en"), Some("Object Store"));
        assert_eq!(name("{de: Objektspeicher}").in_locale("en"), Some("Objektspeicher"));

        for refused in ["{}", "{de: ' '}", "{fr: Stockage}", "Object Store"] {
            assert!(with(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let config = parse(MINIMAL).expect("a minimal configuration is enough");
        assert!(config.theme.dir.is_none(), "unset means the built-in theme");
        assert!(config.theme.product_name.is_none());
        assert_eq!(config.session.idle_timeout_mins, 60);
        assert_eq!(config.session.absolute_max_hours, 12);
        assert_eq!(config.login.edge_rate_limit.per_username.base_delay_ms, 250);
        assert_eq!(config.login.edge_rate_limit.per_source.per_minute, 30);
        assert!(config.login.trusted_proxies.is_empty(), "no proxy is believed by default");
    }

    #[test]
    fn a_misspelled_field_is_refused_rather_than_ignored() {
        let yaml =
            MINIMAL.replace("admin_api:", "session:\n  idle_timeout_minutes: 30\nadmin_api:");
        let why = parse(&yaml).expect_err("`idle_timeout_minutes` is not a field");
        assert!(format!("{why:#}").contains("idle_timeout_minutes"), "{why:#}");
    }

    #[test]
    fn an_idle_timeout_longer_than_the_absolute_maximum_is_refused() {
        let yaml = MINIMAL.replace(
            "admin_api:",
            "session:\n  idle_timeout_mins: 1440\n  absolute_max_hours: 12\nadmin_api:",
        );
        let why = parse(&yaml).expect_err("an idle timeout that can never fire is a mistake");
        assert!(format!("{why:#}").contains("absolute_max_hours"), "{why:#}");
    }

    #[test]
    fn the_two_service_credential_files_go_together() {
        let config = parse(MINIMAL).expect("a minimal configuration is enough");
        assert!(
            config.admin_api.credentials().expect("neither file is configured").is_none(),
            "no credential configured means the relay goes unsigned, not that startup fails"
        );

        let half = MINIMAL
            .replace("  ca_file:", "  access_key_file: /etc/s32p-webui/service.key\n  ca_file:");
        let config = parse(&half).expect("it parses");
        let why = config.admin_api.credentials().expect_err("half a credential is a mistake");
        assert!(format!("{why:#}").contains("secret_key_file"), "{why:#}");
    }

    #[test]
    fn a_timeout_too_large_to_be_one_is_refused_rather_than_wrapped() {
        let yaml = MINIMAL.replace(
            "admin_api:",
            "session:\n  idle_timeout_mins: 1\n  absolute_max_hours: 18446744073709551615\n\
             admin_api:",
        );
        let why = parse(&yaml).expect_err("that many hours is not a number of seconds");
        assert!(format!("{why:#}").contains("absolute_max_hours"), "{why:#}");
    }

    /// `s3:` was a section here until 2026-09-24 (§12 Q13). Its three facts
    /// were the proxy's, copied by hand where they could drift; they arrive
    /// over `GET /api/s3` now, and a configuration that still names them is
    /// refused rather than silently ignored — `deny_unknown_fields` does that,
    /// and this is the test that says it is deliberate.
    #[test]
    fn the_s3_section_is_gone_and_a_configuration_that_keeps_it_is_refused() {
        let why = parse(
            &MINIMAL
                .replace("admin_api:", "s3:\n  endpoint: \"https://s3.example.org\"\nadmin_api:"),
        )
        .expect_err("an operator who kept the old section must be told, not ignored");
        assert!(format!("{why:#}").contains("s3"), "{why:#}");
    }

    /// §12 Q12: the pair has to be a pair, and neither half may be zero.
    #[test]
    fn the_session_limits_are_checked_before_anything_binds_to_a_port() {
        let with =
            |lines: &str| parse(&MINIMAL.replace("admin_api:", &format!("{lines}admin_api:")));

        let defaults = with("").expect("a minimal configuration is enough");
        assert_eq!(defaults.session.max_sessions, 10_000);
        assert_eq!(
            defaults.session.max_per_user, 10,
            "admind's auth.portal_tokens.max_per_uid, so the two stores retire together"
        );

        for (lines, named) in [
            ("session:\n  max_sessions: 0\n", "session.max_sessions"),
            ("session:\n  max_per_user: 0\n", "session.max_per_user"),
            ("session:\n  max_sessions: 5\n  max_per_user: 6\n", "session.max_per_user"),
        ] {
            let why = with(lines).expect_err("a service that could sign nobody in");
            assert!(format!("{why:#}").contains(named), "{lines}: {why:#}");
        }

        let ok = with("session:\n  max_sessions: 40000\n  max_per_user: 4\n").expect("a big site");
        assert_eq!((ok.session.max_sessions, ok.session.max_per_user), (40_000, 4));
    }

    #[test]
    fn an_admin_url_that_is_not_https_is_refused_at_startup() {
        let why = parse(&MINIMAL.replace("https://admin", "http://admin"))
            .expect_err("the link that carries passwords is not plaintext");
        assert!(format!("{why:#}").contains("https"), "{why:#}");
    }
}
