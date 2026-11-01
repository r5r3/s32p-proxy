use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, anyhow};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub version:        u32,
    pub server:         ServerConfig,
    pub auth:           AuthConfig,
    pub workers:        WorkersConfig,
    pub routing:        RoutingConfig,
    #[serde(default)]
    pub session:        SessionConfig,
    /// The socket `s32p-admind` asks the proxy over. Absent: no channel.
    #[serde(default)]
    pub admind_channel: Option<AdmindChannelConfig>,
    /// Anonymous read-only publication of buckets (companion §17). **Off by
    /// default**: with it off the proxy answers every unauthenticated request
    /// with the same 403 it gives an unknown key, and `admind` does not serve
    /// the publish routes at all. The proxy enforces its own copy — it never
    /// relies on `admind` having refused.
    #[serde(default)]
    pub public_sharing: PublicSharingConfig,
    /// Caps for the public workers (one per published bucket). Absent: the
    /// defaults of [`PublicWorkersConfig`].
    #[serde(default)]
    pub public_workers: Option<PublicWorkersConfig>,
}

/// The global switch for anonymous publication (companion §17.7).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicSharingConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Limits for the public workers: one per published bucket, so the global
/// ceiling bounds how many buckets can be served anonymously at once, and the
/// idle timeout bounds how long an unpopular one lingers (companion §17.5).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicWorkersConfig {
    #[serde(default = "default_public_max_active")]
    pub max_active:        usize,
    #[serde(default = "default_public_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

impl Default for PublicWorkersConfig {
    fn default() -> Self {
        Self {
            max_active:        default_public_max_active(),
            idle_timeout_secs: default_public_idle_timeout_secs(),
        }
    }
}

fn default_public_max_active() -> usize {
    8
}

fn default_public_idle_timeout_secs() -> u64 {
    300
}

/// The Unix socket `s32p-admind` asks the proxy over: listings and stats as a
/// uid, answered by that uid's browse worker. Its file mode is the whole access
/// check.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmindChannelConfig {
    /// Absolute path of the socket, created at startup with mode `0660`.
    pub socket: String,
    /// The group the socket is given. It must hold `admind`'s account and
    /// nothing else: a member may list and stat as any uid. Unset keeps the
    /// proxy's own group.
    #[serde(default)]
    pub group:  Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SessionConfig {
    /// Lifetime of a CreateSession credential in seconds. AWS uses 300 (5 min).
    #[serde(default = "default_session_ttl_secs")]
    pub ttl_secs:              u64,
    /// How often the proxy sweeps expired session entries from memory.
    #[serde(default = "default_session_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
    /// Hard cap on simultaneously-active sessions; further `CreateSession`
    /// calls fail with `ServiceUnavailable` once exceeded.
    #[serde(default = "default_session_max_active")]
    pub max_active:            usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl_secs:              default_session_ttl_secs(),
            cleanup_interval_secs: default_session_cleanup_interval_secs(),
            max_active:            default_session_max_active(),
        }
    }
}

fn default_session_ttl_secs() -> u64 {
    300
}
fn default_session_cleanup_interval_secs() -> u64 {
    60
}
fn default_session_max_active() -> usize {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// e.g. "0.0.0.0:9000"
    pub listen:                     String,
    /// "http" in dev, "https" behind TLS termination
    pub public_scheme:              String,
    /// Path to TLS certificate (full chain)
    pub tls_cert_path:              Option<String>,
    /// Path to TLS private key (in PEM format)
    pub tls_key_path:               Option<String>,
    /// Bucket region returned by GetBucketLocation (e.g. "eu-central-1"). Use "us-east-1" for the classic default.
    pub region:                     String,
    /// How S3 clients actually reach this proxy, e.g. "https://s3.example.com".
    ///
    /// **Used for nothing but telling people.** It is reported over the
    /// `admind` channel so the self-service portal can paste a working
    /// `rclone` or `aws-cli` configuration, and it is the one deployment fact
    /// in that snippet the proxy cannot work out for itself: `listen` above is
    /// a *bind* address, and behind TLS termination, a load balancer or a DNS
    /// alias the public URL matches neither it nor
    /// `virtual_hosted_suffixes`. Left unset, the portal says it does not know
    /// and tells people to ask an operator — which is better than an address
    /// that looks ready and fails.
    #[serde(default)]
    pub public_endpoint:            Option<String>,
    /// e.g. "info", "debug", or "s32p_proxy=debug"
    pub log_level:                  Option<String>,
    /// Log format: "text" (default, human-readable) or "json" (one JSON
    /// object per line, suitable for ingestion by Wazuh/Elastic/etc.).
    /// Forwarded to workers via the `{{log_format}}` template placeholder.
    pub log_format:                 Option<String>,
    /// Pingora's grace period on SIGTERM, in seconds. The proxy stops
    /// accepting new connections, broadcasts shutdown, then sleeps this
    /// long (uninterruptible) to let in-flight requests drain. Defaults
    /// to 10s; set higher if you have slow large-object PUTs.
    /// Pingora's own default is 300s, which is too long for `systemctl
    /// stop` (TimeoutStopSec=30s in the shipped unit).
    #[serde(default = "default_shutdown_grace_period_secs")]
    pub shutdown_grace_period_secs: u64,
    /// Host suffixes for virtual-hosted-style bucket detection.
    /// If a request's Host header ends with one of these suffixes and has exactly one additional component,
    /// it will be treated as virtual-hosted-style (bucket in host, key in path).
    /// Example: ["s3.example.com", "s3.internal.example.com"]
    #[serde(default)]
    pub virtual_hosted_suffixes:    Vec<String>,
    /// Per-source-IP concurrency cap + keep-alive idle override. The
    /// keep-alive setting overrides Pingora's default (`Infinite`) — leaving
    /// it unset would let an attacker hold an FD forever after a single
    /// completed request.
    #[serde(default)]
    pub connection_limits:          ConnectionLimitsConfig,
}

/// Per-IP concurrency and keep-alive tuning for the public listener.
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectionLimitsConfig {
    /// Maximum concurrent in-flight requests from a single source IP.
    /// 429 SlowDown is returned when exceeded. Default 256 — typical S3
    /// clients peak at 10–30 concurrent; 256 accommodates a single power
    /// user, several clients behind one NAT, or an HPC burst client.
    #[serde(default = "default_max_concurrent_requests_per_ip")]
    pub max_concurrent_requests_per_ip: u64,
    /// Keep-alive idle timeout in seconds — connection closes if the next
    /// request doesn't arrive within this window. Pingora ships with
    /// `KeepaliveStatus::Infinite` by default
    /// (`pingora-core/.../protocols/http/v1/server.rs:647`), which lets an
    /// attacker camp on an FD forever after one completed request. 60s
    /// matches HAProxy/ALB; nginx ships 75s. Long-running uploads and
    /// downloads are unaffected — the idle clock only runs between
    /// requests, not during active body transfer.
    #[serde(default = "default_keepalive_idle_secs")]
    pub keepalive_idle_secs:            u64,
    /// When true (default), source IPs in `127.0.0.0/8` or `::1` skip the
    /// per-IP cap. Needed so operator health checks (`curl localhost…`)
    /// and the integration test harness don't false-trip the limit.
    /// An attacker who can reach the proxy from loopback has already
    /// breached the host, so the bypass is not a security loss.
    #[serde(default = "default_trusted_loopback_bypass")]
    pub trusted_loopback_bypass:        bool,
}

impl Default for ConnectionLimitsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_requests_per_ip: default_max_concurrent_requests_per_ip(),
            keepalive_idle_secs:            default_keepalive_idle_secs(),
            trusted_loopback_bypass:        default_trusted_loopback_bypass(),
        }
    }
}

fn default_max_concurrent_requests_per_ip() -> u64 {
    256
}
fn default_keepalive_idle_secs() -> u64 {
    60
}
fn default_trusted_loopback_bypass() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    /// Which directory backend to use.
    #[serde(default)]
    pub backend: AuthBackend,

    /// YAML backend options
    pub yaml: Option<YamlAuthConfig>,

    /// OpenBao backend options (AppRole + KV v2 + indices)
    pub openbao: Option<OpenBaoAuthConfig>,

    /// Optional TTL cache in front of the directory backend. The
    /// `enabled` field is `Option<bool>` so the proxy can apply a
    /// backend-aware default in `main.rs`: cache is on by default for
    /// the OpenBao backend (every request would otherwise hit Vault),
    /// off by default for the YAML backend (lookups are already free
    /// in-memory).
    #[serde(default)]
    pub cache: CacheToggle,
}

/// User-facing cache controls. See `s32p_directory::CacheConfig` for the
/// runtime type the proxy constructs from these values.
#[derive(Debug, Clone, Deserialize)]
pub struct CacheToggle {
    /// `None` → use the per-backend default. `Some(true)` / `Some(false)`
    /// override it.
    pub enabled:           Option<bool>,
    #[serde(default = "default_user_ttl_secs")]
    pub user_ttl_secs:     u64,
    #[serde(default = "default_buckets_ttl_secs")]
    pub buckets_ttl_secs:  u64,
    #[serde(default = "default_negative_ttl_secs")]
    pub negative_ttl_secs: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries:       usize,
}

// Hand-written so omitting the whole `auth.cache:` section yields the
// same values as omitting individual fields. `derive(Default)` here
// would zero everything (u64::default = 0, usize::default = 0), and
// `#[serde(default = "...")]` only fires when fields are missing
// inside a *present* struct — not when the parent's `serde(default)`
// triggers Default::default() for the whole struct.
impl Default for CacheToggle {
    fn default() -> Self {
        Self {
            enabled:           None,
            user_ttl_secs:     default_user_ttl_secs(),
            buckets_ttl_secs:  default_buckets_ttl_secs(),
            negative_ttl_secs: default_negative_ttl_secs(),
            max_entries:       default_max_entries(),
        }
    }
}

fn default_user_ttl_secs() -> u64 {
    30
}
fn default_buckets_ttl_secs() -> u64 {
    30
}
fn default_negative_ttl_secs() -> u64 {
    5
}
fn default_max_entries() -> usize {
    4096
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthBackend {
    Yaml,
    OpenBao,
}

impl Default for AuthBackend {
    fn default() -> Self {
        AuthBackend::Yaml
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct YamlAuthConfig {
    /// Path to the YAML directory file.
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenBaoAuthConfig {
    /// Base URL of OpenBao, e.g. "http://127.0.0.1:8200"
    pub address: String,

    /// Auth mount for AppRole, usually "approle"
    #[serde(default = "default_approle_mount")]
    pub approle_mount: String,

    /// Files containing role_id/secret_id (recommended over inline secrets in YAML)
    pub role_id_file:   String,
    pub secret_id_file: String,

    /// KV v2 mount name, e.g. "secret"
    pub kv_mount: String,

    /// Prefix under that mount, e.g. "s32p"
    pub prefix: String,
}

fn default_approle_mount() -> String {
    "approle".to_string()
}

fn default_shutdown_grace_period_secs() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamConfig {
    /// "tcp" or "uds"
    pub kind: UpstreamKind,

    /// Base directory for per-uid UDS run dirs. Used when kind=uds.
    /// Sockets are created under: <uds_run_dir>/<uid>-<instance_id>/<profile>.sock
    /// where <instance_id> is a per-proxy-process random suffix so that multiple
    /// proxy instances on the same host (sharing a worker uid) don't collide.
    /// If unset, defaults to `/run/s32p` when the proxy runs as root
    /// (euid == 0), otherwise `$XDG_RUNTIME_DIR/s32p`.
    pub uds_run_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamKind {
    Tcp,
    Uds,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self { kind: UpstreamKind::Tcp, uds_run_dir: None }
    }
}

/// Resolve the default base directory for UDS run dirs based on the
/// proxy's effective uid:
/// - euid == 0 (e.g. systemd service): `/run/s32p`
/// - euid != 0: `$XDG_RUNTIME_DIR/s32p`
fn default_uds_run_dir() -> Result<String> {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        Ok("/run/s32p".to_string())
    } else {
        let xdg = std::env::var("XDG_RUNTIME_DIR").map_err(|_| {
            anyhow!(
                "XDG_RUNTIME_DIR is not set; either set it, run as root, or set \
                 workers.profiles.<name>.upstream.uds_run_dir explicitly"
            )
        })?;
        let xdg = xdg.trim_end_matches('/');
        if xdg.is_empty() {
            return Err(anyhow!(
                "XDG_RUNTIME_DIR is empty; either set it to a valid path, run as root, \
                 or set workers.profiles.<name>.upstream.uds_run_dir explicitly"
            ));
        }
        Ok(format!("{xdg}/s32p"))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct WorkersConfig {
    /// Shared POSIX root directory passed to the worker template ({{posix_root}})
    pub posix_root: String,

    /// Allowed-root prefixes for bucket `data_path` values.
    /// Each bucket's `data_path` — which is symlinked into the staged
    /// `posix_root` *and* passed to the launcher as a Landlock `--ro`/`--rw`
    /// allowed path — must live under one of these roots. Matching is
    /// component-boundary aware (`/srv/s3` admits `/srv/s3/foo` but not
    /// `/srv/s3-evil`). A bucket whose `data_path` is outside every root is
    /// dropped from the worker's set (logged at warn). An **empty list means
    /// no restriction** (preserves prior behavior for existing configs).
    #[serde(default)]
    pub allowed_data_path_roots: Vec<String>,

    /// The roots a *published* bucket's `data_path` must live under,
    /// **applied to public workers in place of** `allowed_data_path_roots`
    /// (companion §17.5, §17.7). **Absent: the same list as
    /// `allowed_data_path_roots`** — publication narrows nothing unless the
    /// operator says so; set wider than `allowed_data_path_roots` and a
    /// published bucket may live outside the ordinary roots. An empty list
    /// means no restriction, exactly as for `allowed_data_path_roots`.
    #[serde(default)]
    pub allowed_public_data_path_roots: Option<Vec<String>>,

    pub launcher:  LauncherConfig,
    pub lifecycle: LifecycleConfig,

    /// Re-check a user's unix identity against the host's passwd database
    /// before spawning a worker as them. See [`IdentityCheckConfig`].
    #[serde(default)]
    pub identity_check: IdentityCheckConfig,

    /// Named worker templates
    pub profiles: BTreeMap<String, WorkerProfile>,

    /// Browse workers, one per uid. Absent: nothing can be browsed.
    #[serde(default)]
    pub browse: Option<BrowseWorkersConfig>,
}

impl WorkersConfig {
    /// The roots a *published* bucket's `data_path` must be under:
    /// `allowed_public_data_path_roots` when set, otherwise
    /// `allowed_data_path_roots` (companion §17.7 — publication narrows
    /// nothing unless the operator says so).
    pub fn effective_public_data_path_roots(&self) -> Vec<String> {
        self.allowed_public_data_path_roots
            .clone()
            .unwrap_or_else(|| self.allowed_data_path_roots.clone())
    }
}

/// The directory stores the uid a worker runs as, and nothing else re-derives
/// it. So a user removed from LDAP keeps a working S3 credential, and once the
/// site recycles their uid that credential runs as the *new* holder. This
/// check closes that: before a spawn, `getpwnam(doc.username)` must still
/// yield `doc.uid`, or the request is refused with `AccessDenied`.
///
/// It is only meaningful when the proxy actually switches uid — running as
/// root with `launcher.pass_user_flag_if_root` — and is automatically inert
/// otherwise (development and single-uid test runs use synthetic users that
/// have no passwd entry). `enabled: false` turns it off even when switching
/// uid; the proxy logs that loudly at startup.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct IdentityCheckConfig {
    #[serde(default = "default_true")]
    pub enabled:  bool,
    /// How long a verdict (either way) is reused before `getpwnam` is asked
    /// again. Bounds NSS traffic on a busy key; also bounds how long a
    /// repaired account stays refused.
    #[serde(default = "default_identity_check_ttl_secs")]
    pub ttl_secs: u64,
}

impl Default for IdentityCheckConfig {
    fn default() -> Self {
        Self { enabled: true, ttl_secs: default_identity_check_ttl_secs() }
    }
}

fn default_identity_check_ttl_secs() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
pub struct LauncherConfig {
    pub path:                   String,
    pub pass_user_flag_if_root: bool,
    #[serde(default = "default_true")]
    pub landlock:               bool,
    /// Pass `--landlock-strict` to the launcher: fail-closed when the kernel
    /// reports `PartiallyEnforced`. Defaults on; deployments on kernels with
    /// incomplete Landlock ABI support may need to disable this explicitly.
    #[serde(default = "default_true")]
    pub landlock_strict:        bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LifecycleConfig {
    pub idle_timeout_secs:       u64,
    pub sweep_interval_secs:     u64,
    /// How often the reconciler re-checks each live worker's directory
    /// snapshot (user credentials + accessible bucket set) and recycles any
    /// whose snapshot changed (revocation propagation and new-bucket
    /// awareness). Bounds the worst-case staleness window. For the
    /// OpenBao backend this is also bounded below by the directory cache TTL.
    #[serde(default = "default_reconcile_interval_secs")]
    pub reconcile_interval_secs: u64,
    /// Drain window for a worker the reconciler decides to replace. The slot
    /// flips to "stopped" immediately so new requests spawn a fresh worker
    /// (current credentials + Landlock), while the retired process keeps
    /// serving its in-flight requests for this long before being terminated.
    #[serde(default = "default_reconcile_grace_secs")]
    pub reconcile_grace_secs:    u64,
}

fn default_reconcile_interval_secs() -> u64 {
    60
}

fn default_reconcile_grace_secs() -> u64 {
    30
}

/// Browse workers: a gateway in browse-only mode per uid, under
/// `restricted-exec --list`, reached over a Unix socket.
///
/// Not a profile: no routing entry can name one, and the proxy sets their
/// environment, Landlock rules and socket itself, so none of it is left to
/// configure wrongly. A worker is staged from browse roots only and serves no S3.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowseWorkersConfig {
    /// The `s32p-gateway` binary.
    pub exec:              String,
    /// Base directory for the workers' socket directories. Defaults as a uds
    /// profile's `upstream.uds_run_dir` does.
    #[serde(default)]
    pub uds_run_dir:       Option<String>,
    /// A worker unused this long is stopped. Browsing is bursty, so shorter
    /// than a data worker's.
    #[serde(default = "default_browse_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Browse workers running at once. A uid needing one more is refused until
    /// one idles out; data workers are never affected.
    #[serde(default = "default_browse_max_active")]
    pub max_active:        usize,
    /// A directory holding more entries is refused rather than listed.
    #[serde(default = "default_browse_max_entries")]
    pub max_entries:       usize,
}

fn default_browse_idle_timeout_secs() -> u64 {
    120
}

fn default_browse_max_active() -> usize {
    200
}

fn default_browse_max_entries() -> usize {
    200_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct WorkerProfile {
    /// Worker executable, e.g. "/usr/local/bin/versitygw"
    pub exec: String,

    /// Args are a list (no shell). Placeholders are left as-is for your templater later.
    pub args: Vec<String>,

    #[serde(default)]
    pub upstream: UpstreamConfig,

    /// Environment variables for the worker process.
    /// Values may include placeholders like "{{access_key}}".
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RoutingConfig {
    /// Maps classifier classes (e.g. "multipart", "versioning", "other")
    /// to an action.
    pub class_map: BTreeMap<String, RouteAction>,
    // Reserved for later:
    // #[serde(default)]
    // pub rules: Vec<RouteRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RouteAction {
    /// Proxy to a worker profile (and thus spawn/route to that kind of worker).
    Proxy { worker_profile: String },

    /// Return S3 NotImplemented (but only after SigV4 validation, per your logic).
    NotImplemented { message: String },

    /// Handle locally as S3 Express CreateSession. Mints ephemeral
    /// credentials in the proxy's session store and returns the
    /// `<CreateSessionResult>` XML body.
    CreateSession,

    /// Reply locally with the closest AWS-shaped response per the
    /// specific `S3Op` (e.g. 200 + empty `<VersioningConfiguration/>`
    /// for `GetBucketVersioning`, 404 + `ObjectLockConfigurationNotFoundError`
    /// for `GetBucketObjectLockConfiguration`, 400 + `InvalidRequest` for
    /// Put-Retention / Put-LegalHold). Ops within the routed class that
    /// have no AWS feature-disabled equivalent fall back to 501
    /// NotImplemented with a generic message. See
    /// `responses::respond_aws_compat` for the per-op dispatch table.
    AwsCompat,
}

impl Config {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        Self::from_str(&text).with_context(|| format!("config parse failed for {}", path.display()))
    }

    pub fn from_str(yaml: &str) -> Result<Self> {
        let mut cfg: Config = serde_yaml::from_str(yaml).context("failed to parse YAML")?;
        cfg.normalize_defaults()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Fill in runtime-derived defaults for fields the user may omit.
    fn normalize_defaults(&mut self) -> Result<()> {
        for (name, profile) in self.workers.profiles.iter_mut() {
            if !matches!(profile.upstream.kind, UpstreamKind::Uds) {
                continue;
            }
            let already_set = profile
                .upstream
                .uds_run_dir
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if already_set {
                continue;
            }
            profile.upstream.uds_run_dir = Some(default_uds_run_dir().with_context(|| {
                format!(
                    "workers.profiles.{name}.upstream.uds_run_dir is unset and no default \
                     could be derived"
                )
            })?);
        }
        if let Some(browse) = self.workers.browse.as_mut()
            && browse.uds_run_dir.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            browse.uds_run_dir =
                Some(default_uds_run_dir().context(
                    "workers.browse.uds_run_dir is unset and no default could be derived",
                )?);
        }
        Ok(())
    }

    /// Resolve placeholders in the launcher path.
    /// Currently supports: {{install_bin_dir}}
    pub fn resolve_placeholders(&mut self, install_bin_dir: &str) -> Result<()> {
        // Resolve {{install_bin_dir}} in launcher path
        if self.workers.launcher.path.contains("{{install_bin_dir}}") {
            self.workers.launcher.path =
                self.workers.launcher.path.replace("{{install_bin_dir}}", install_bin_dir);
        }

        // Resolve {{install_bin_dir}} in worker profiles
        for profile in self.workers.profiles.values_mut() {
            if profile.exec.contains("{{install_bin_dir}}") {
                profile.exec = profile.exec.replace("{{install_bin_dir}}", install_bin_dir);
            }
        }
        if let Some(browse) = self.workers.browse.as_mut() {
            browse.exec = browse.exec.replace("{{install_bin_dir}}", install_bin_dir);
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(anyhow!("unsupported config version {} (expected 1)", self.version));
        }

        if self.server.listen.trim().is_empty() {
            return Err(anyhow!("server.listen must not be empty"));
        }

        // Checked here rather than where it is pasted: a client configuration
        // is not the place to discover that somebody wrote a host name with no
        // scheme. Set at all means set to something a client can use.
        if let Some(endpoint) = &self.server.public_endpoint {
            let endpoint = endpoint.trim();
            if endpoint.is_empty() {
                return Err(anyhow!("server.public_endpoint must not be empty when it is set"));
            }
            if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
                return Err(anyhow!(
                    "server.public_endpoint must start with http:// or https:// (got '{endpoint}')"
                ));
            }
            if endpoint.ends_with('/') {
                return Err(anyhow!(
                    "server.public_endpoint must not end with a slash (got '{endpoint}')"
                ));
            }
        }

        match self.server.public_scheme.as_str() {
            "http" | "https" => {}
            other => {
                return Err(anyhow!(
                    "server.public_scheme must be 'http' or 'https' (got '{other}')"
                ));
            }
        }

        if self.server.public_scheme == "https" {
            if self.server.tls_cert_path.is_none() || self.server.tls_key_path.is_none() {
                return Err(anyhow!(
                    "TLS certificate and key paths are required when public_scheme is 'https'"
                ));
            }
            // Verify files exist and are readable
            if let (Some(cert_path), Some(key_path)) =
                (&self.server.tls_cert_path, &self.server.tls_key_path)
            {
                if !Path::new(cert_path).exists() || !Path::new(key_path).exists() {
                    return Err(anyhow!("TLS certificate or key file does not exist"));
                }
            }
        }

        if self.server.region.trim().is_empty() {
            return Err(anyhow!("server.region must not be empty"));
        }

        match self.auth.backend {
            AuthBackend::Yaml => {
                let y = self.auth.yaml.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("auth.backend is 'yaml' but auth.yaml is missing")
                })?;
                if y.path.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.yaml.path must not be empty"));
                }
            }
            AuthBackend::OpenBao => {
                let o = self.auth.openbao.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "auth.backend is 'open_bao'/'openbao' but auth.openbao is missing"
                    )
                })?;

                if o.address.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.address must not be empty"));
                }
                if o.approle_mount.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.approle_mount must not be empty"));
                }
                if o.role_id_file.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.role_id_file must not be empty"));
                }
                if o.secret_id_file.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.secret_id_file must not be empty"));
                }
                if o.kv_mount.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.kv_mount must not be empty"));
                }
                if o.prefix.trim().is_empty() {
                    return Err(anyhow::anyhow!("auth.openbao.prefix must not be empty"));
                }
            }
        }

        if self.workers.posix_root.trim().is_empty() {
            return Err(anyhow!("workers.posix_root must not be empty"));
        }

        for root in &self.workers.allowed_data_path_roots {
            if !std::path::Path::new(root).is_absolute() {
                return Err(anyhow!(
                    "workers.allowed_data_path_roots entry must be an absolute path (got {root:?})"
                ));
            }
        }

        if let Some(public_roots) = &self.workers.allowed_public_data_path_roots {
            for root in public_roots {
                if !std::path::Path::new(root).is_absolute() {
                    return Err(anyhow!(
                        "workers.allowed_public_data_path_roots entry must be an absolute path (got {root:?})"
                    ));
                }
            }
        }

        if self.workers.launcher.path.trim().is_empty() {
            return Err(anyhow!("workers.launcher.path must not be empty"));
        }

        if self.workers.profiles.is_empty() {
            return Err(anyhow!("workers.profiles must contain at least one profile"));
        }

        for (_name, profile) in &self.workers.profiles {
            match profile.upstream.kind {
                UpstreamKind::Tcp => {}
                UpstreamKind::Uds => {
                    let dir = profile.upstream.uds_run_dir.as_deref().unwrap_or("").trim();
                    if dir.is_empty() {
                        return Err(anyhow!(
                            "workers.profile.upstream.uds_run_dir is empty after default \
                             resolution (this should not happen — please report)"
                        ));
                    }
                }
            }
        }

        if let Some(browse) = &self.workers.browse {
            if browse.exec.trim().is_empty() {
                return Err(anyhow!("workers.browse.exec must not be empty"));
            }
            if browse.max_active == 0 {
                return Err(anyhow!("workers.browse.max_active must be at least 1"));
            }
            if browse.max_entries == 0 {
                return Err(anyhow!("workers.browse.max_entries must be at least 1"));
            }
            if browse.uds_run_dir.as_deref().unwrap_or("").trim().is_empty() {
                return Err(anyhow!(
                    "workers.browse.uds_run_dir is empty after default resolution"
                ));
            }
        }

        if let Some(channel) = &self.admind_channel {
            if !Path::new(&channel.socket).is_absolute() {
                return Err(anyhow!(
                    "admind_channel.socket must be an absolute path (got {:?})",
                    channel.socket
                ));
            }
            if channel.group.as_deref().is_some_and(|g| g.trim().is_empty()) {
                return Err(anyhow!("admind_channel.group must not be empty when set"));
            }
        }

        // Validate routing targets exist
        for (class, action) in &self.routing.class_map {
            match action {
                RouteAction::Proxy { worker_profile } => {
                    if !self.workers.profiles.contains_key(worker_profile) {
                        return Err(anyhow!(
                            "routing.class_map.{class}: references unknown worker_profile '{worker_profile}'"
                        ));
                    }
                }
                RouteAction::NotImplemented { message } => {
                    if message.trim().is_empty() {
                        return Err(anyhow!(
                            "routing.class_map.{class}: not_implemented message must not be empty"
                        ));
                    }
                }
                RouteAction::CreateSession => {
                    // The classifier emits `session` only for `GET /{bucket}?session`.
                    // Operators can disable the feature by mapping it to `not_implemented`,
                    // but routing it to a worker would be a misconfig: the session store
                    // lives in the proxy, the worker can't mint credentials.
                    if class != "session" {
                        return Err(anyhow!(
                            "routing.class_map.{class}: action 'create_session' is only \
                             valid for the 'session' class (got '{class}')"
                        ));
                    }
                }
                RouteAction::AwsCompat => {
                    // No-op: the per-op AWS-shape dispatch lives in
                    // `responses::respond_aws_compat`, and any op without an
                    // explicit AWS feature-disabled response falls back to
                    // a 501 NotImplemented. Allowed on any class — operators
                    // can choose this for `versioning` / `object_lock` (the
                    // intended use) without us second-guessing them on
                    // other classes.
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: omitting the entire `auth.cache:` section must yield
    /// the same TTL/cap values as omitting individual fields. A bare
    /// `derive(Default)` on `CacheToggle` zeroes everything and the
    /// per-backend default-on (OpenBao) would silently build a cache
    /// with TTL=0 — useless. The hand-written `Default` keeps the
    /// two paths consistent.
    #[test]
    fn cache_toggle_default_matches_field_serde_defaults() {
        let from_default = CacheToggle::default();
        let from_empty_struct: CacheToggle =
            serde_yaml::from_str("{}").expect("empty struct must deserialize via field defaults");
        assert_eq!(from_default.enabled, from_empty_struct.enabled);
        assert_eq!(from_default.user_ttl_secs, from_empty_struct.user_ttl_secs);
        assert_eq!(from_default.buckets_ttl_secs, from_empty_struct.buckets_ttl_secs);
        assert_eq!(from_default.negative_ttl_secs, from_empty_struct.negative_ttl_secs);
        assert_eq!(from_default.max_entries, from_empty_struct.max_entries);
        // And the values must be the documented defaults, not zero.
        assert_eq!(from_default.user_ttl_secs, 30);
        assert_eq!(from_default.max_entries, 4096);
    }

    /// `workers.identity_check` omitted entirely must equal the field-wise
    /// serde defaults, and the default must be *on* — an all-false `Default`
    /// would silently disable a security check.
    #[test]
    fn identity_check_default_is_enabled_and_matches_serde_defaults() {
        let from_default = IdentityCheckConfig::default();
        let from_empty: IdentityCheckConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(from_default, from_empty);
        assert!(from_default.enabled);
        assert_eq!(from_default.ttl_secs, 30);
        let off: IdentityCheckConfig = serde_yaml::from_str("enabled: false").unwrap();
        assert!(!off.enabled);
        assert_eq!(off.ttl_secs, 30);
    }

    /// Sibling regression: when `auth:` carries no `cache:` key at all,
    /// the AuthConfig field's `#[serde(default)]` triggers
    /// `<CacheToggle as Default>::default()` — must yield the documented
    /// non-zero values, not a useless all-zero cache.
    #[test]
    fn auth_config_without_cache_section_uses_documented_defaults() {
        let yaml = r#"
backend: openbao
"#;
        let auth: AuthConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(auth.cache.enabled, None); // backend-aware default applies in main.rs
        assert_eq!(auth.cache.user_ttl_secs, 30);
        assert_eq!(auth.cache.buckets_ttl_secs, 30);
        assert_eq!(auth.cache.negative_ttl_secs, 5);
        assert_eq!(auth.cache.max_entries, 4096);
    }

    /// A complete config with `workers_extra` inside `workers:` (indented two
    /// spaces) and `top_extra` at the top level.
    fn config_with(workers_extra: &str, top_extra: &str) -> Result<Config> {
        Config::from_str(&format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:9000"
  public_scheme: "http"
  region: "us-east-1"
auth:
  backend: yaml
  yaml:
    path: /etc/s32p/directory.yaml
workers:
  posix_root: /tmp/s3
  launcher:
    path: /usr/bin/restricted-exec
    pass_user_flag_if_root: true
  lifecycle:
    idle_timeout_secs: 600
    sweep_interval_secs: 10
  profiles:
    gateway:
      exec: /usr/bin/s32p-gateway
      args: []
{workers_extra}
routing:
  class_map:
    other:
      action: proxy
      worker_profile: gateway
{top_extra}
"#
        ))
    }

    const BROWSE: &str = "  browse:\n    exec: /usr/bin/s32p-gateway\n    uds_run_dir: /run/s32p\n";

    #[test]
    fn browse_workers_and_the_channel_are_absent_unless_configured() {
        let cfg = config_with("", "").unwrap();
        assert!(cfg.workers.browse.is_none());
        assert!(cfg.admind_channel.is_none());
    }

    #[test]
    fn browse_workers_take_defaults_and_refuse_fields_they_do_not_have() {
        let cfg = config_with(
            BROWSE,
            "admind_channel:\n  socket: /run/s32p/admind.sock\n  group: s32p-admind\n",
        )
        .unwrap();
        let b = cfg.workers.browse.unwrap();
        assert_eq!((b.idle_timeout_secs, b.max_active, b.max_entries), (120, 200, 200_000));
        assert_eq!(cfg.admind_channel.unwrap().group.as_deref(), Some("s32p-admind"));

        // A browse worker's environment is the proxy's to set, not a profile's.
        assert!(config_with(&format!("{BROWSE}    env: {{}}\n"), "").is_err());
        assert!(
            config_with("", "admind_channel:\n  socket: /run/a.sock\n  mode: \"0666\"\n").is_err()
        );
    }

    #[test]
    fn browse_and_channel_settings_are_validated() {
        assert!(config_with(&format!("{BROWSE}    max_active: 0\n"), "").is_err());
        assert!(config_with(&format!("{BROWSE}    max_entries: 0\n"), "").is_err());
        assert!(config_with(&format!("{BROWSE}    exec: \"\"\n"), "").is_err());
        assert!(config_with("", "admind_channel:\n  socket: run/admind.sock\n").is_err());
        assert!(
            config_with("", "admind_channel:\n  socket: /run/a.sock\n  group: \"\"\n").is_err()
        );
    }

    #[test]
    fn public_sharing_is_off_unless_enabled_and_roots_default_to_the_data_roots() {
        // An existing config gains nothing: no `public_sharing`, no
        // `allowed_public_data_path_roots`, no `public_workers` — off, and the
        // public roots are the data roots.
        let cfg = config_with("", "").unwrap();
        assert!(!cfg.public_sharing.enabled, "off by default");
        assert_eq!(
            cfg.workers.effective_public_data_path_roots(),
            cfg.workers.allowed_data_path_roots
        );
        assert!(cfg.public_workers.is_none());

        let cfg = config_with(
            "",
            "public_sharing:\n  enabled: true\npublic_workers:\n  max_active: 4\n  idle_timeout_secs: 60\n",
        )
        .unwrap();
        assert!(cfg.public_sharing.enabled);
        let public = cfg.public_workers.unwrap();
        assert_eq!((public.max_active, public.idle_timeout_secs), (4, 60));

        // A narrower public list is honoured, and validated like the data one.
        let with_roots = config_with(
            "  allowed_data_path_roots: [/srv/s3]\n  allowed_public_data_path_roots: [/srv/public]\n",
            "",
        )
        .unwrap();
        assert_eq!(
            with_roots.workers.effective_public_data_path_roots(),
            vec!["/srv/public".to_string()]
        );
        // Absent, the public roots are the data roots.
        let data_only = config_with("  allowed_data_path_roots: [/srv/s3]\n", "").unwrap();
        assert_eq!(
            data_only.workers.effective_public_data_path_roots(),
            vec!["/srv/s3".to_string()]
        );
        // A relative public root is refused, as a relative data root is.
        assert!(config_with("  allowed_public_data_path_roots: [srv/public]\n", "").is_err());
    }
}
