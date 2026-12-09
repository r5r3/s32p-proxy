//! `/etc/s32p/admind.yaml`.
//!
//! **Unknown keys are refused** (`deny_unknown_fields`), which differs from the
//! proxy's config deliberately rather than by oversight. This file will carry
//! `auth.required_group`, `registration.deny_paths` and `sharing.deny_groups` —
//! settings whose whole purpose is to say no. A version that silently ignored a
//! key it does not understand yet would let an operator configure a restriction,
//! see no error, and get no restriction. So the struct grows one phase at a time
//! and a config written for a later version fails to start, loudly.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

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

    /// The names clients reach this service by, `host` or `host:port`; a request
    /// addressed to any other is refused (`crate::host_pin`, companion §8.1).
    /// Required: it is what keeps a request signed for the proxy from being
    /// replayed here.
    pub server_names: Vec<String>,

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

    /// The LDAP login provider (companion §8.5; `crate::ldap`). Absent: logins
    /// are not checked against a directory.
    #[serde(default)]
    pub ldap: Option<LdapConfig>,

    /// Where the portal's share dialog looks for names to offer
    /// (companion §15 Q8b; `crate::directory_search`). Absent: no suggestions,
    /// and the dialog is a plain field.
    ///
    /// **Its own block, and deliberately not part of [`LdapConfig`].** Searching
    /// a directory for names and binding as a person to check their password
    /// are different jobs: one is the authentication authority and the other is
    /// a convenience, they may be different servers, and the login provider is
    /// meant to be swappable (§4.3's Keycloak). Nested under `ldap`,
    /// suggestions would have been possible only where logins are checked
    /// against LDAP — and would have vanished silently on that swap.
    #[serde(default)]
    pub directory_search: Option<DirectorySearchConfig>,

    /// Logging in, its rate limits, and the credentials it issues (companion
    /// §8.3, §8.5, §10.3).
    #[serde(default)]
    pub auth: AuthConfig,

    /// People's long-term keys (companion §10.1, §10.6).
    #[serde(default)]
    pub credentials: CredentialsConfig,

    /// The proxy's channel (companion §8.4; `crate::proxy_channel`). Absent: a
    /// credential change reaches the proxy only when its cache expires, no
    /// `last_used_at` is written, and neither browsing nor registration is
    /// served. All of it is announced at startup.
    #[serde(default)]
    pub proxy_channel: Option<ProxyChannelConfig>,

    /// Registering a directory as a bucket (companion §7.2;
    /// `crate::registration`).
    #[serde(default)]
    pub registration: RegistrationConfig,

    /// Sharing a bucket with other people (companion §4.4; phase 5).
    #[serde(default)]
    pub sharing: SharingConfig,
}

/// The ceiling on `registration.max_buckets_per_user`: high enough for any
/// person's own use, low enough that a runaway script cannot fill the
/// directory.
const MAX_BUCKETS_PER_USER: u32 = 1000;

/// What a registration must satisfy beyond the browse-root grants, which are the
/// directory's and say *where* a person may register at all (§9.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RegistrationConfig {
    /// Refuse a directory whose owner is not the caller (companion §7.2).
    ///
    /// **A rule, not a conservative default.** Registering a directory makes
    /// the caller the party who decides who *else* sees it. A group-writable
    /// project directory that any member could register is one any member could
    /// then share outward — to a user outside the group, or to a second group —
    /// without its owner ever being asked. Turning this off is not "being
    /// permissive": it transfers the sharing right to everyone with write
    /// access. The group-managed case is served by group-owned buckets with a
    /// designated administrator (§15 Q2), not by this key.
    pub require_owner: bool,

    /// Paths beneath which nothing may be registered, whatever grant a browse
    /// root carries. The grants say where registration is *possible*; this
    /// subtracts from them, and it is the only thing that does (§4.3 of the
    /// phase notes: a narrower nested root is not a denial).
    pub deny_paths: Vec<PathBuf>,

    /// How many buckets one person may own. Counted from the names they hold in
    /// their own namespace.
    pub max_buckets_per_user: u32,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        Self {
            require_owner:        true,
            deny_paths:           Vec::new(),
            max_buckets_per_user: 50,
        }
    }
}

impl RegistrationConfig {
    /// Whether `path` is beneath a `deny_paths` entry, component-wise so that
    /// `/data/restricted2` is not beneath `/data/restricted`.
    pub fn denies(&self, path: &Path) -> Option<&Path> {
        self.deny_paths
            .iter()
            .find(|denied| path.starts_with(denied))
            .map(PathBuf::as_path)
    }

    fn check(&self) -> Result<()> {
        if self.max_buckets_per_user == 0 {
            bail!("registration.max_buckets_per_user must be at least 1");
        }
        if self.max_buckets_per_user > MAX_BUCKETS_PER_USER {
            bail!(
                "registration.max_buckets_per_user {} is above the ceiling of \
                 {MAX_BUCKETS_PER_USER}",
                self.max_buckets_per_user
            );
        }
        for path in &self.deny_paths {
            if !path.is_absolute() {
                bail!("registration.deny_paths {} is not absolute", path.display());
            }
        }
        Ok(())
    }
}

/// The ceiling on `sharing.max_shares_per_bucket`. A bucket shared with more
/// people than this one-by-one wants a group grant instead.
const MAX_SHARES_PER_BUCKET: u32 = 10_000;

/// What a share must satisfy (companion §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SharingConfig {
    /// How many grants one bucket may carry, every principal kind counted.
    pub max_shares_per_bucket: u32,

    /// Groups no bucket may be shared with — the site-wide ones.
    ///
    /// **The only bound on a group share** (decided for phase 5). A share to a
    /// group makes the bucket visible to every member, and a site has groups
    /// that contain everybody. A size limit was considered and dropped:
    /// `getgrnam` leaves out the members whose primary group it is, so exactly
    /// the site-wide groups are undercounted, and a correct count needs passwd
    /// enumeration, which sssd commonly disables. So this list has to name every
    /// such group, including ones created later.
    ///
    /// `auth.required_group` is refused whether or not it is listed: every
    /// person who can log in is in it (§15 Q5), which makes it the one
    /// everybody-group this service always knows about. Compared
    /// case-insensitively, since an NSS backend may be.
    pub deny_groups: Vec<String>,

    /// How long a change the proxy is not told about takes to reach it: what a
    /// group share or withdrawal answers with, and a person's when the proxy
    /// could not be told (companion §6.3). Set it to the proxy's
    /// `auth.cache.buckets_ttl_secs` plus `workers.lifecycle.
    /// reconcile_interval_secs` and `reconcile_grace_secs` — this service cannot
    /// read the proxy's config. The default is the proxy's defaults, 30 + 60 +
    /// 30.
    pub group_propagation_secs: u32,
}

/// The ceiling on `sharing.group_propagation_secs`: a day. A cache held longer
/// than that is not one a person should be told to wait out.
const MAX_PROPAGATION_SECS: u32 = 86_400;

impl Default for SharingConfig {
    fn default() -> Self {
        Self {
            max_shares_per_bucket:  100,
            deny_groups:            Vec::new(),
            group_propagation_secs: 120,
        }
    }
}

impl SharingConfig {
    /// Whether a share to `group` is refused: listed, or the login group.
    pub fn denies_group(&self, group: &str, required_group: Option<&str>) -> bool {
        self.deny_groups
            .iter()
            .map(String::as_str)
            .chain(required_group)
            .any(|denied| denied.eq_ignore_ascii_case(group))
    }

    fn check(&self) -> Result<()> {
        if !(1..=MAX_SHARES_PER_BUCKET).contains(&self.max_shares_per_bucket) {
            bail!("sharing.max_shares_per_bucket must be between 1 and {MAX_SHARES_PER_BUCKET}");
        }
        if self.group_propagation_secs > MAX_PROPAGATION_SECS {
            bail!("sharing.group_propagation_secs must be at most {MAX_PROPAGATION_SECS}");
        }
        for group in &self.deny_groups {
            // A name no grant could carry would deny nothing, silently.
            validate_group_name(group)
                .with_context(|| format!("sharing.deny_groups entry {group:?}"))?;
        }
        Ok(())
    }
}

/// Where the proxy listens for `admind`, and how often its usage counts are
/// drained.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyChannelConfig {
    /// The proxy's `admind_channel.socket`. `admind` must be able to connect to
    /// it: it is `0660` with the group that config names.
    pub socket: PathBuf,

    /// How often the counts are drained. They feed `last_used_at`, which is
    /// written at most hourly, so this governs how much a proxy restart loses,
    /// not how fresh the field is.
    #[serde(default = "default_usage_poll_interval_secs")]
    pub usage_poll_interval_secs: u64,
}

fn default_usage_poll_interval_secs() -> u64 {
    300
}

/// The ceiling on `credentials.max_keys_per_user`.
const MAX_KEYS_PER_USER: u32 = 100;

/// People's long-term keys. Every key is optional; an absent one takes the value
/// §11 documents.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CredentialsConfig {
    /// Long-term keys one person may hold. A service's credential under the
    /// same uid is not counted.
    pub max_keys_per_user: u32,

    /// The deprovisioning sweep (companion §10.9 control 3). **Absent means it
    /// does not run**, which is the default.
    ///
    /// Opt-in because disabling credentials is site policy and because a
    /// deployment that does not switch uid — a development host, this project's
    /// own test suite — seeds users with no passwd entry at all, and a sweep
    /// would disable every one of them. The proxy draws the same line for the
    /// spawn-time check (`workers.identity_check` is inert unless the proxy
    /// really changes uid).
    #[serde(default)]
    pub deprovision: Option<DeprovisionConfig>,
}

impl Default for CredentialsConfig {
    fn default() -> Self {
        Self { max_keys_per_user: 5, deprovision: None }
    }
}

/// How a departed user's keys are retired (companion §10.9 control 3).
///
/// Two passes are needed before anything is disabled, and a pass that would
/// disable more than [`max_disabled_per_pass`](Self::max_disabled_per_pass)
/// documents disables none: an unreachable LDAP that answers "no such user"
/// rather than "try again" makes *every* username unresolvable, and a sweep
/// that believed it would take the whole site's access with it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DeprovisionConfig {
    /// How often a pass runs. The first runs one interval after startup, never
    /// at startup: a resolver that is not up yet must not look like a site
    /// whose users have all left.
    pub sweep_interval_secs: u64,

    /// How long a disabled document is kept before it is deleted. `null` keeps
    /// it indefinitely — disable only, which a site that wants an operator to
    /// do every deletion should set.
    ///
    /// Only a document whose username still does not resolve is ever deleted. A
    /// key an operator disabled by hand, or one held for a recycled uid, stays:
    /// a uid mismatch is never auto-deleted, because the document is the
    /// evidence of what happened.
    pub grace_days: Option<u32>,

    /// The most documents one pass may disable. Over it, the pass disables and
    /// deletes nothing and logs at error — the operator's cue that this is a
    /// directory-service problem, not a hundred people leaving at once.
    pub max_disabled_per_pass: u32,
}

impl Default for DeprovisionConfig {
    fn default() -> Self {
        Self {
            sweep_interval_secs:   3600,
            grace_days:            Some(30),
            max_disabled_per_pass: 10,
        }
    }
}

impl DeprovisionConfig {
    /// How long a disabled key is kept, as a duration, or `None` for "kept".
    pub fn grace(&self) -> Option<std::time::Duration> {
        self.grace_days
            .map(|days| std::time::Duration::from_secs(u64::from(days) * 86_400))
    }

    fn check(&self) -> Result<()> {
        if self.sweep_interval_secs < 60 {
            bail!(
                "credentials.deprovision.sweep_interval_secs {} is below the floor of 60",
                self.sweep_interval_secs
            );
        }
        if self.max_disabled_per_pass == 0 {
            bail!(
                "credentials.deprovision.max_disabled_per_pass must be at least 1; remove the                  deprovision block to switch the sweep off"
            );
        }
        Ok(())
    }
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

/// What stands for the username in `ldap.user_dn_templates`.
pub const USERNAME_PLACEHOLDER: &str = "{username}";

/// The ceiling on `ldap.timeout_secs`. A login waits for the directory while
/// holding its connection, and a client's timeout has to outlast every step.
const MAX_LDAP_TIMEOUT_SECS: u64 = 30;

fn default_ldap_timeout() -> u64 {
    5
}

/// The site's directory, for checking passwords (companion §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    /// `ldaps://host[:port]`, or `ldap://host[:port]` with `starttls: true`.
    /// Plain LDAP is refused: the bind carries the password.
    pub url: String,

    /// StartTLS, on an `ldap://` URL.
    #[serde(default)]
    pub starttls: bool,

    /// The DNs a user binds as, `{username}` standing for the escaped username:
    /// `uid={username},ou=people,dc=example,dc=org`. Several for users under more
    /// than one branch, tried in order until one binds.
    pub user_dn_templates: Vec<String>,

    /// PEM file of the CA that signed the directory's certificate, as an absolute
    /// path. Absent: the system's roots.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,

    /// A filter the user's own entry must match once bound, such as
    /// `(!(nsAccountLock=TRUE))`: for a directory that accepts a disabled
    /// account's password. Checked by a search of that entry, as the user.
    #[serde(default)]
    pub account_filter: Option<String>,

    /// The attribute of the user's own entry that holds its uid, read right after
    /// the bind and required to equal the uid of the passwd account the login is
    /// for: the entry that accepted the password must be that account's, not
    /// another person's entry of the same name under another template.
    /// `uidNumber` unless set; `null` switches the check off, which only a single
    /// template may.
    #[serde(default = "default_uid_attribute")]
    pub verify_uid_attribute: Option<String>,

    /// How long connecting, and each operation, may take.
    #[serde(default = "default_ldap_timeout")]
    pub timeout_secs: u64,
}

/// Where the portal's share dialog looks for names to offer.
///
/// **Suggestions, never authority.** What comes back is offered for somebody to
/// pick; the share itself still resolves the typed name through `getpwnam` /
/// `getgrnam` and `sharing.deny_groups`, exactly as a name nobody suggested. A
/// directory that answers nothing costs suggestions and nothing else.
///
/// **Searched anonymously**, on a connection of its own: `admind` holds no
/// directory credential (companion §8.5) and this is not a reason to give it
/// one. A directory that does not allow anonymous search simply answers
/// nothing, and the operator leaves this block out.
///
/// The two halves are independent, so a site can offer groups and not people —
/// and neither has anything to do with which provider checks passwords.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectorySearchConfig {
    /// `ldaps://host[:port]`, or `ldap://host[:port]` with `starttls: true`.
    /// TLS is required here as it is for a login bind: the query carries a
    /// colleague's name and the answer carries more of them.
    pub url: String,

    /// StartTLS, on an `ldap://` URL.
    #[serde(default)]
    pub starttls: bool,

    /// PEM file of the CA that signed the directory's certificate, as an
    /// absolute path. Absent: the system's roots.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,

    /// How long connecting, and each operation, may take.
    #[serde(default = "default_ldap_timeout")]
    pub timeout_secs: u64,

    #[serde(default)]
    pub users: Option<SearchConfig>,

    #[serde(default)]
    pub groups: Option<SearchConfig>,
}

/// One anonymous search: where to look, what to match, what to read back.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchConfig {
    /// The subtree to search. **This is where a site draws the line**: entries
    /// outside it are never suggested, whatever anyone types.
    pub base_dn: String,

    /// The filter, with `{q}` standing for what was typed, escaped per
    /// RFC 4515. It is the operator's, because only they know their schema:
    /// `(&(objectClass=posixGroup)(cn=*{q}*))`, or
    /// `(&(objectClass=posixAccount)(|(uid=*{q}*)(cn=*{q}*)))` to match a
    /// person by login name or by the name people call them.
    ///
    /// **Wildcards on both sides, not just the end.** People look for the part
    /// of a name they remember — `meteo` finds `dev-meteorology` either way,
    /// but `hopper` finds `grace.hopper` only if the match may start in the
    /// middle. A leading wildcard cannot use an index, so it costs the
    /// directory a wider search; [`MAX_SUGGESTIONS`] and the server-side
    /// `sizelimit` are what bound that.
    ///
    /// [`MAX_SUGGESTIONS`]: crate::directory_search::MAX_SUGGESTIONS
    pub filter: String,

    /// The attribute holding the name a share is made to — `uid` for a person,
    /// `cn` for a group. An entry whose value is not a name this system accepts
    /// is dropped rather than offered.
    pub name_attribute: String,

    /// An attribute to show beside the name, where one helps tell two people
    /// apart: `cn`, say, or `displayName`. Never what the share is made to.
    #[serde(default)]
    pub display_attribute: Option<String>,
}

fn default_uid_attribute() -> Option<String> {
    Some("uidNumber".to_string())
}

pub const QUERY_PLACEHOLDER: &str = "{q}";

impl DirectorySearchConfig {
    fn validate(&self) -> Result<()> {
        validate_ldap_url(&self.url, self.starttls, "directory_search")?;
        if let Some(ca) = &self.ca_file
            && !ca.is_absolute()
        {
            bail!("directory_search.ca_file {} must be an absolute path", ca.display());
        }
        if !(1..=MAX_LDAP_TIMEOUT_SECS).contains(&self.timeout_secs) {
            bail!("directory_search.timeout_secs must be between 1 and {MAX_LDAP_TIMEOUT_SECS}");
        }
        if self.users.is_none() && self.groups.is_none() {
            bail!(
                "directory_search is configured with neither users nor groups: leave it out, or \
                 name at least one"
            );
        }
        if let Some(users) = &self.users {
            users.validate("directory_search.users")?;
        }
        if let Some(groups) = &self.groups {
            groups.validate("directory_search.groups")?;
        }
        Ok(())
    }
}

impl SearchConfig {
    fn validate(&self, what: &str) -> Result<()> {
        if self.base_dn.trim().is_empty() {
            bail!("{what}.base_dn must name the subtree to search");
        }
        if !(self.filter.starts_with('(') && self.filter.ends_with(')')) {
            bail!("{what}.filter {:?} must be a filter in parentheses", self.filter);
        }
        // Exactly once, and no other placeholder: the same rule
        // `user_dn_templates` is held to, and for the same reason — a filter
        // that does not carry what was typed would match the whole subtree.
        if self.filter.matches(QUERY_PLACEHOLDER).count() < 1 {
            bail!(
                "{what}.filter {:?} must contain {QUERY_PLACEHOLDER}, or it would match                  everything under base_dn whatever was typed",
                self.filter
            );
        }
        if self.filter.replace(QUERY_PLACEHOLDER, "").contains(['{', '}']) {
            bail!(
                "{what}.filter {:?} has a placeholder other than {QUERY_PLACEHOLDER}",
                self.filter
            );
        }
        attribute_name(&self.name_attribute, &format!("{what}.name_attribute"))?;
        if let Some(display) = &self.display_attribute {
            attribute_name(display, &format!("{what}.display_attribute"))?;
        }
        Ok(())
    }
}

fn attribute_name(value: &str, what: &str) -> Result<()> {
    if !value.starts_with(|c: char| c.is_ascii_alphabetic())
        || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        bail!("{what} {value:?} is not an attribute name");
    }
    Ok(())
}

/// The URL rule both LDAP blocks are held to: TLS one way or the other, and a
/// host and nothing more.
fn validate_ldap_url(url: &str, starttls: bool, what: &str) -> Result<()> {
    let Some((scheme, rest)) = url.split_once("://") else {
        bail!("{what}.url {url:?} is not a URL");
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        bail!("{what}.url {url:?} must be scheme://host[:port] and nothing more");
    }
    match (scheme, starttls) {
        ("ldaps", false) | ("ldap", true) => Ok(()),
        ("ldaps", true) => bail!(
            "{what}.starttls is for ldap:// URLs; an ldaps:// connection is TLS from the start"
        ),
        ("ldap", false) => bail!(
            "{what}.url is plain ldap://, and what goes over it is a password or a colleague's \
             name: use ldaps://, or set {what}.starttls"
        ),
        _ => bail!("{what}.url {url:?} must use ldaps:// or ldap://"),
    }
}

impl LdapConfig {
    fn validate(&self) -> Result<()> {
        validate_ldap_url(&self.url, self.starttls, "ldap")?;

        if self.user_dn_templates.is_empty() {
            bail!("ldap.user_dn_templates must name at least one DN");
        }
        for template in &self.user_dn_templates {
            if template.matches(USERNAME_PLACEHOLDER).count() != 1 {
                bail!(
                    "ldap.user_dn_templates entry {template:?} must contain \
                     {USERNAME_PLACEHOLDER} exactly once"
                );
            }
            if template.replace(USERNAME_PLACEHOLDER, "").contains(['{', '}']) {
                bail!(
                    "ldap.user_dn_templates entry {template:?} has a placeholder other than \
                     {USERNAME_PLACEHOLDER}"
                );
            }
        }

        match &self.verify_uid_attribute {
            None if self.user_dn_templates.len() > 1 => bail!(
                "ldap.verify_uid_attribute may be off only with a single ldap.user_dn_templates \
                 entry: with several, the entry that accepted a password must be shown to belong \
                 to the passwd account the login is for"
            ),
            Some(attribute)
                if !attribute.starts_with(|c: char| c.is_ascii_alphabetic())
                    || !attribute.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') =>
            {
                bail!("ldap.verify_uid_attribute {attribute:?} is not an attribute name")
            }
            _ => {}
        }

        if let Some(filter) = &self.account_filter
            && !(filter.starts_with('(') && filter.ends_with(')'))
        {
            bail!("ldap.account_filter {filter:?} must be a filter in parentheses");
        }
        if let Some(ca) = &self.ca_file
            && !ca.is_absolute()
        {
            bail!("ldap.ca_file {} must be an absolute path", ca.display());
        }
        if !(1..=MAX_LDAP_TIMEOUT_SECS).contains(&self.timeout_secs) {
            bail!("ldap.timeout_secs must be between 1 and {MAX_LDAP_TIMEOUT_SECS}");
        }

        Ok(())
    }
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
    /// Whether the static login provider is configured.
    pub fn static_users_set(&self) -> bool {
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

/// The ceiling on `auth.rate_limit.per_uid.per_minute`, for the same reason.
const MAX_REQUESTS_PER_MINUTE: u32 = 6000;

/// The ceiling on `auth.rate_limit.per_uid.concurrent`: well under the
/// connection cap, which one uid must not be able to take for itself.
const MAX_CONCURRENT_PER_UID: usize = 64;

/// The rate limits on login, authentication and each uid's requests (companion
/// §8.3, §8.5; `crate::ratelimit`). Every key is
/// optional; an absent one takes the value §11 documents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub per_username: UsernameLimit,
    pub per_source:   SourceLimit,
    pub per_uid:      UidLimit,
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

/// A ceiling on one uid's authenticated requests, the reads included, past which
/// they are refused with `too_many_requests`: a rate, and a number at once.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UidLimit {
    pub per_minute: u32,
    /// Requests of one uid in flight at once; one more waits briefly for a place.
    pub concurrent: usize,
}

impl Default for UidLimit {
    fn default() -> Self {
        Self { per_minute: 120, concurrent: 4 }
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
    pub idle_secs:           u64,
    /// A token expires this long after login however much it is used: the
    /// longest a stolen token can be used.
    pub absolute_max_secs:   u64,
    /// Tokens one uid holds at once. A login beyond it retires that uid's oldest
    /// token rather than being refused.
    pub max_per_uid:         usize,
    /// Tokens across every user. At the cap, login is refused.
    pub max_active:          usize,
    /// How long a password typed in the web UI stands in for the next ones
    /// (design note 2026-12-09, "recently confirmed"): within this many seconds
    /// of a correct password, a share, a publish, turning listing on or
    /// widening a key's scope needs none. A fixed window — use does not extend
    /// it. Only for logins the web UI relayed; `s32p` always asks, and creating
    /// or rotating a key always asks. `0` turns it off.
    pub confirm_window_secs: u64,
}

impl Default for PortalTokenConfig {
    fn default() -> Self {
        Self {
            idle_secs:           3600,
            absolute_max_secs:   43_200,
            max_per_uid:         10,
            max_active:          10_000,
            confirm_window_secs: DEFAULT_CONFIRM_WINDOW_SECS,
        }
    }
}

/// `auth.portal_tokens.confirm_window_secs` unless set: ten minutes.
pub const DEFAULT_CONFIRM_WINDOW_SECS: u64 = 600;

/// The ceiling on `auth.portal_tokens.confirm_window_secs`: an hour. Longer and
/// the window stops being "a moment ago" and becomes "this session".
pub const MAX_CONFIRM_WINDOW_SECS: u64 = 3600;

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

    /// Whether a login provider is configured, and so whether login is served.
    pub fn login_enabled(&self) -> bool {
        self.ldap.is_some() || self.auth.static_users_set()
    }

    /// Checks that need no filesystem access, so they can be unit-tested and so
    /// a malformed config is refused before anything is opened.
    fn validate(&self) -> Result<()> {
        crate::host_pin::ServerNames::new(&self.server_names)?;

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
        if let Some(channel) = &self.proxy_channel {
            if !channel.socket.is_absolute() {
                bail!("proxy_channel.socket must be an absolute path (got {:?})", channel.socket);
            }
            if channel.usage_poll_interval_secs == 0 {
                bail!("proxy_channel.usage_poll_interval_secs must be at least 1");
            }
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
        if tokens.confirm_window_secs > MAX_CONFIRM_WINDOW_SECS {
            bail!(
                "auth.portal_tokens.confirm_window_secs must not exceed {MAX_CONFIRM_WINDOW_SECS} \
                 (an hour); 0 turns it off"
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
        let per_uid = &self.auth.rate_limit.per_uid;
        if !(1..=MAX_REQUESTS_PER_MINUTE).contains(&per_uid.per_minute) {
            bail!(
                "auth.rate_limit.per_uid.per_minute must be between 1 and \
                 {MAX_REQUESTS_PER_MINUTE}"
            );
        }
        if !(1..=MAX_CONCURRENT_PER_UID).contains(&per_uid.concurrent) {
            bail!(
                "auth.rate_limit.per_uid.concurrent must be between 1 and {MAX_CONCURRENT_PER_UID}"
            );
        }

        if let Some(group) = &self.auth.required_group {
            validate_group_name(group).context("auth.required_group")?;
        }
        if self.login_enabled() && self.auth.required_group.is_none() {
            bail!(
                "auth.required_group must be set when a login provider is configured: login is \
                 gated, never open to every account the provider knows"
            );
        }
        if self.auth.never_login.iter().any(|name| name.trim().is_empty()) {
            bail!("auth.never_login must not contain an empty name");
        }
        if !(1..=MAX_KEYS_PER_USER).contains(&self.credentials.max_keys_per_user) {
            bail!("credentials.max_keys_per_user must be between 1 and {MAX_KEYS_PER_USER}");
        }
        if let Some(deprovision) = &self.credentials.deprovision {
            deprovision.check()?;
        }
        self.registration.check()?;
        self.sharing.check()?;

        if let Some(ldap) = &self.ldap {
            ldap.validate()?;
            if self.auth.static_users_set() {
                bail!("configure one login provider, ldap or auth.static_users, not both");
            }
        }
        // Not tied to the login provider: a site may search one directory for
        // names while checking passwords somewhere else entirely, or — as the
        // development stack does — while checking them against a file.
        if let Some(search) = &self.directory_search {
            search.validate()?;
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
server_names: [admind.example.org]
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
    fn server_names_are_required_and_checked() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(cfg.server_names, ["admind.example.org"]);

        let line = "server_names: [admind.example.org]\n";
        for (replacement, named) in [
            ("", "missing field `server_names`"),
            ("server_names: []\n", "at least one"),
            ("server_names: [\"https://admind.example.org\"]\n", "server_names entry"),
        ] {
            let yaml = MINIMAL.replace(line, replacement);
            assert_ne!(yaml, MINIMAL, "the fixture must carry {line:?}");
            let err = AdmindConfig::from_yaml_str(&yaml).expect_err(replacement);
            assert!(format!("{err:#}").contains(named), "{replacement:?}: {err:#}");
        }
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
            // `credentials.deprovision` is real now (§10.9); a *key inside
            // it* that is not stands in for the same mistake.
            "credentials:\n  deprovision:\n    grace_hours: 30\n",
            "auth:\n  rate_limit:\n    per_source: { per_hour: 60 }\n",
            // Dropped from the design (§4.4): a site that sets it believes it
            // bounds group shares, so it must not start.
            "sharing:\n  max_group_size: 500\n",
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
    fn sharing_defaults_and_the_group_it_always_denies() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(cfg.sharing, SharingConfig::default());
        assert!(cfg.sharing.deny_groups.is_empty());

        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}sharing:\n  max_shares_per_bucket: 20\n  deny_groups: [users, domain-users]\n"
        ))
        .expect("parse");
        let sharing = &cfg.sharing;
        assert_eq!(sharing.max_shares_per_bucket, 20);
        assert_eq!(sharing.group_propagation_secs, 120, "the proxy's defaults, 30 + 60 + 30");
        assert!(sharing.denies_group("users", None));
        // An NSS backend may compare case-insensitively; refusing more is the
        // safe side of that difference.
        assert!(sharing.denies_group("Domain-Users", None));
        assert!(!sharing.denies_group("physics", None));
        // The login group contains every person who can log in, listed or not.
        assert!(sharing.denies_group("s3-users", Some("s3-users")));
        assert!(!sharing.denies_group("physics", Some("s3-users")));
    }

    #[test]
    fn a_sharing_setting_that_would_bound_nothing_is_refused() {
        for (extra, named) in [
            ("sharing:\n  max_shares_per_bucket: 0\n", "max_shares_per_bucket"),
            ("sharing:\n  max_shares_per_bucket: 10001\n", "max_shares_per_bucket"),
            // Not a group name any grant could carry, so it would deny nothing.
            ("sharing:\n  deny_groups: [\"all users\"]\n", "deny_groups"),
            ("sharing:\n  group_propagation_secs: 86401\n", "group_propagation_secs"),
        ] {
            let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{extra}"))
                .expect_err(&format!("must refuse {extra:?}"));
            assert!(format!("{err:#}").contains(named), "{extra:?}: {err:#}");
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
                idle_secs:           3600,
                absolute_max_secs:   43_200,
                max_per_uid:         10,
                max_active:          10_000,
                confirm_window_secs: DEFAULT_CONFIRM_WINDOW_SECS,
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
            ("confirm_window_secs: 3601", "confirm_window_secs must not exceed"),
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
                per_uid:      UidLimit { per_minute: 120, concurrent: 4 },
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

        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}auth:\n  rate_limit:\n    per_uid: {{ concurrent: 8 }}\n"
        ))
        .expect("parse");
        assert_eq!(cfg.auth.rate_limit.per_uid, UidLimit { per_minute: 120, concurrent: 8 });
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
            ("per_uid: { per_minute: 0 }", "per_uid.per_minute must be between 1 and 6000"),
            ("per_uid: { concurrent: 0 }", "per_uid.concurrent must be between 1 and 64"),
            ("per_uid: { concurrent: 65 }", "per_uid.concurrent must be between 1 and 64"),
        ] {
            let err = AdmindConfig::from_yaml_str(&format!(
                "{MINIMAL}auth:\n  rate_limit:\n    {limit}\n"
            ))
            .expect_err(&format!("must refuse {limit:?}"));
            assert!(format!("{err:#}").contains(named), "{limit:?}: {err:#}");
        }
    }

    #[test]
    fn the_key_limit_defaults_to_five_and_a_useless_one_is_refused() {
        let cfg = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert_eq!(cfg.credentials.max_keys_per_user, 5);
        let cfg = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}credentials:\n  max_keys_per_user: 2\n"
        ))
        .expect("parse");
        assert_eq!(cfg.credentials.max_keys_per_user, 2);

        for limit in ["0", "101"] {
            let err = AdmindConfig::from_yaml_str(&format!(
                "{MINIMAL}credentials:\n  max_keys_per_user: {limit}\n"
            ))
            .expect_err(limit);
            assert!(format!("{err:#}").contains("max_keys_per_user must be between"), "{err:#}");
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
        assert!(!cfg.login_enabled(), "no provider, no login");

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
        assert!(cfg.login_enabled());
    }

    #[cfg(feature = "static-auth")]
    #[test]
    fn two_login_providers_are_refused() {
        let yaml = format!(
            "{MINIMAL}{LDAP}auth:\n  required_group: s3-users\n  static_users: /etc/s32p/users.yaml\n"
        );
        let err = AdmindConfig::from_yaml_str(&yaml).expect_err("one provider");
        assert!(format!("{err:#}").contains("not both"), "{err:#}");
    }

    const LDAP: &str = "ldap:\n  url: ldaps://ldap.example.org\n  user_dn_templates:\n    - \
                        \"uid={username},ou=people,dc=example,dc=org\"\n";

    #[test]
    fn an_ldap_provider_is_read_and_needs_a_required_group() {
        let without = format!("{MINIMAL}{LDAP}");
        let err = AdmindConfig::from_yaml_str(&without).expect_err("login must be gated");
        assert!(format!("{err:#}").contains("auth.required_group must be set"), "{err:#}");

        let with = format!("{without}auth:\n  required_group: s3-users\n");
        let cfg = AdmindConfig::from_yaml_str(&with).expect("parse");
        assert!(cfg.login_enabled());
        let ldap = cfg.ldap.expect("an ldap section");
        assert_eq!(ldap.user_dn_templates, ["uid={username},ou=people,dc=example,dc=org"]);
        assert_eq!((ldap.starttls, ldap.timeout_secs), (false, 5));
        assert_eq!((ldap.ca_file, ldap.account_filter), (None, None));
        assert_eq!(ldap.verify_uid_attribute.as_deref(), Some("uidNumber"), "checked by default");

        let starttls = LDAP.replace(
            "url: ldaps://ldap.example.org",
            "url: ldap://ldap.example.org:389\n  starttls: true",
        );
        AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}{starttls}auth:\n  required_group: s3-users\n"
        ))
        .expect("StartTLS on ldap:// is TLS too");
    }

    /// The `directory_search` block, as an operator would write it. A top-level
    /// block: nothing about it is tied to the login provider.
    const SEARCH: &str = "directory_search:\n  url: ldaps://ldap.example.org\n  users:\n    base_dn: ou=people,dc=example,dc=org\n    filter: \"(&(objectClass=posixAccount)(|(uid=*{q}*)(cn=*{q}*)))\"\n    name_attribute: uid\n    display_attribute: cn\n  groups:\n    base_dn: ou=groups,dc=example,dc=org\n    filter: \"(&(objectClass=posixGroup)(cn=*{q}*))\"\n    name_attribute: cn\n";

    #[test]
    fn names_are_searched_for_wherever_passwords_are_checked() {
        // No login provider at all, and the search still stands: suggesting a
        // colleague's name and deciding whether somebody may log in are
        // different jobs, and §4.3 means to swap the second one out.
        let cfg = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{SEARCH}")).expect("parse");
        assert!(cfg.ldap.is_none(), "no login provider");
        let search = cfg.directory_search.expect("a directory_search section");
        assert_eq!(search.url, "ldaps://ldap.example.org");
        assert_eq!(search.timeout_secs, 5);
        let users = search.users.expect("users");
        assert_eq!(users.base_dn, "ou=people,dc=example,dc=org");
        assert_eq!(users.name_attribute, "uid");
        assert_eq!(users.display_attribute.as_deref(), Some("cn"));
        // The two halves are independent: a site may offer groups and not
        // people, and the one configured says nothing about the other.
        let groups = search.groups.expect("groups");
        assert_eq!(groups.name_attribute, "cn");
        assert_eq!(groups.display_attribute, None);

        // And nothing is suggested unless a site asks for it.
        let bare = AdmindConfig::from_yaml_str(MINIMAL).expect("parse");
        assert!(bare.directory_search.is_none());
    }

    #[test]
    fn a_suggestion_search_that_would_read_out_the_directory_is_refused() {
        let filter = "filter: \"(&(objectClass=posixGroup)(cn=*{q}*))\"";
        for (from, to, named) in [
            // The one that matters: a filter with no placeholder matches the
            // whole subtree whatever anyone types.
            (filter, "filter: \"(objectClass=posixGroup)\"", "must contain {q}"),
            (filter, "filter: \"objectClass=posixGroup\"", "in parentheses"),
            (filter, "filter: \"(cn={name}*)\"", "must contain {q}"),
            // With `{q}` present, a second placeholder is the one worth
            // naming: it would be searched for literally.
            (filter, "filter: \"(&(cn=*{q}*)(ou={dept}))\"", "placeholder other than"),
            ("base_dn: ou=groups,dc=example,dc=org", "base_dn: \"\"", "base_dn"),
            ("name_attribute: cn\n", "name_attribute: 1cn\n", "not an attribute name"),
            ("display_attribute: cn", "display_attribute: \"c n\"", "not an attribute name"),
            // TLS, as for a login bind: the query carries a colleague's name.
            ("url: ldaps://ldap.example.org", "url: ldap://ldap.example.org", "plain ldap://"),
            ("url: ldaps://ldap.example.org", "url: ldaps://ldap.example.org/dc=x", "nothing more"),
            ("url: ldaps://ldap.example.org", "url: ldaps://a\n  ca_file: ca.pem", "absolute path"),
            ("url: ldaps://ldap.example.org", "url: ldaps://a\n  timeout_secs: 0", "timeout_secs"),
        ] {
            let block = SEARCH.replace(from, to);
            assert_ne!(block, SEARCH, "{from:?} must be in the fixture");
            let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{block}"))
                .expect_err(&format!("must refuse {to:?}"));
            assert!(format!("{err:#}").contains(named), "{to:?}: {err:#}");
        }

        // Configured and asking for nothing: a typo worth naming rather than a
        // section that quietly does nothing.
        let empty = "directory_search:\n  url: ldaps://ldap.example.org\n";
        let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{empty}"))
            .expect_err("must refuse a search for neither");
        assert!(format!("{err:#}").contains("neither users nor groups"), "{err:#}");
    }

    #[test]
    fn an_ldap_setting_that_cannot_be_meant_is_refused() {
        let url = "url: ldaps://ldap.example.org";
        let template = "\"uid={username},ou=people,dc=example,dc=org\"";
        for (from, to, named) in [
            (url, "url: ldap://ldap.example.org", "plain ldap://"),
            (
                url,
                "url: ldaps://ldap.example.org\n  starttls: true",
                "ldap.starttls is for ldap://",
            ),
            (url, "url: https://ldap.example.org", "must use ldaps:// or ldap://"),
            (url, "url: ldaps://ldap.example.org/dc=example", "nothing more"),
            (url, "url: ldaps://admin@ldap.example.org", "nothing more"),
            (template, "\"uid=fixed,ou=people\"", "exactly once"),
            (template, "\"uid={username},cn={username}\"", "exactly once"),
            (template, "\"uid={username},cn={uid}\"", "placeholder other than"),
            (
                url,
                "url: ldaps://ldap.example.org\n  account_filter: nsAccountLock=TRUE",
                "in parentheses",
            ),
            (url, "url: ldaps://ldap.example.org\n  ca_file: ca.pem", "absolute path"),
            (url, "url: ldaps://ldap.example.org\n  timeout_secs: 0", "timeout_secs"),
            (url, "url: ldaps://ldap.example.org\n  timeout_secs: 31", "timeout_secs"),
            (url, "url: ldaps://ldap.example.org\n  bind_dn: cn=admin", "unknown field"),
            (
                url,
                "url: ldaps://ldap.example.org\n  verify_uid_attribute: 1uid",
                "not an attribute name",
            ),
        ] {
            let ldap = LDAP.replace(from, to);
            assert_ne!(ldap, LDAP, "{from:?} must be in the fixture");
            let yaml = format!("{MINIMAL}{ldap}auth:\n  required_group: s3-users\n");
            let err = AdmindConfig::from_yaml_str(&yaml).expect_err(&format!("must refuse {to:?}"));
            assert!(format!("{err:#}").contains(named), "{to:?}: {err:#}");
        }

        let gated = "auth:\n  required_group: s3-users\n";
        let one_off = format!("{MINIMAL}{LDAP}  verify_uid_attribute: null\n{gated}");
        let cfg = AdmindConfig::from_yaml_str(&one_off).expect("a single template may do without");
        assert_eq!(cfg.ldap.expect("an ldap section").verify_uid_attribute, None);
        let two_off = LDAP.replace(
            &format!("\n    - {template}"),
            &format!(
                "\n    - {template}\n    - \"uid={{username}},ou=staff,dc=example,dc=org\"\n  \
                 verify_uid_attribute: null"
            ),
        );
        let err = AdmindConfig::from_yaml_str(&format!("{MINIMAL}{two_off}{gated}"))
            .expect_err("several templates may not");
        assert!(format!("{err:#}").contains("may be off only with a single"), "{err:#}");

        let none = LDAP.replace(&format!("\n    - {template}"), " []");
        let err = AdmindConfig::from_yaml_str(&format!(
            "{MINIMAL}{none}auth:\n  required_group: s3-users\n"
        ))
        .expect_err("no template");
        assert!(format!("{err:#}").contains("at least one DN"), "{err:#}");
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

    /// The YAML in the README's own section, parsed.
    ///
    /// Documentation that cannot rot silently: this service's configuration
    /// lived only in these doc comments until 2026-09-24, and an example an
    /// operator copies has to be one that loads. A block that stops parsing
    /// fails here rather than at somebody's deployment.
    fn readme_yaml_blocks() -> Vec<String> {
        let readme = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../README.md")
            .canonicalize()
            .expect("the README is beside the workspace");
        let text = std::fs::read_to_string(readme).expect("read the README");
        let section = text
            .split_once("## Admin service configuration")
            .expect("the README documents this service")
            .1;
        // Only this section's blocks: the next top-level heading ends it.
        let section = section.split("\n## ").next().expect("a section");

        let mut blocks = Vec::new();
        let mut rest = section;
        while let Some((_, after)) = rest.split_once("```yaml\n") {
            let (block, remainder) = after.split_once("```").expect("a closed fence");
            blocks.push(block.to_string());
            rest = remainder;
        }
        blocks
    }

    #[test]
    fn every_example_in_the_readme_is_a_configuration_this_service_accepts() {
        let blocks = readme_yaml_blocks();
        assert_eq!(blocks.len(), 2, "a minimal example and a full one");
        for (index, block) in blocks.iter().enumerate() {
            AdmindConfig::from_yaml_str(block)
                .unwrap_or_else(|e| panic!("README block {index} does not load: {e:#}"));
        }
    }

    /// And the full one exercises the optional blocks, or it is only the
    /// minimal one with more words.
    #[test]
    fn the_readmes_full_example_configures_what_it_claims_to() {
        let blocks = readme_yaml_blocks();
        let full = AdmindConfig::from_yaml_str(&blocks[1]).expect("the full example loads");

        assert!(full.ldap.is_some(), "the login bind");
        assert!(full.directory_search.is_some(), "the recipient search");
        assert!(full.proxy_channel.is_some(), "the proxy's channel");
        assert!(full.auth.required_group.is_some(), "without it, login is not served");
        assert!(full.login_enabled(), "the example must be one where people can log in");
        assert!(!full.allowed_source_cidrs.is_empty());
        assert!(!full.registration.deny_paths.is_empty());
        assert!(!full.sharing.deny_groups.is_empty());

        // The pair the portal has to match (web UI §12 Q12).
        assert_eq!(full.auth.portal_tokens.max_per_uid, 10);
    }
}
