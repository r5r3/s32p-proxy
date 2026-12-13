use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow};
use clap::{Args, Parser, Subcommand, ValueEnum};
use s32p_admin::{
    ADMIN_ROLE, ADMIND_ROLE, AppRoleCredentials, HOST_METADATA_KEY, OpenBaoAdmin, PROXY_ROLE,
    RoleCidrs, SecretIdBinding, SecretIdInfo, SetupPlan, SetupRoles, StaleKeyReason, StaleReason,
    yaml::{
        DirectoryFileV1, load_directory_yaml_file, parse_directory_yaml_str,
        render_directory_yaml_string, save_directory_yaml_file,
    },
};
use s32p_directory::{
    directory::{
        browse::{
            check_browse_names_unique, inherit_browse_acl_created_at, normalize_browse_acl,
            validate_browse_root, with_browse_grant, without_browse_grant,
        },
        layout::{
            KeyGrantChange, convert_access_key_grants, normalize_acl, validate_new_access_key,
        },
        posix_groups::groups_for_user,
        posix_users::{account_for_uid, ids_for_username},
        resolve::{Caller, Resolved, resolve_in_memory},
    },
    types::{
        AccessLevel, AclEntry, AliasDoc, BrowseAclEntry, BrowseGrant, BrowseRootDoc, BucketDoc,
        KeyKind, Principal, UserDoc,
    },
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(ValueEnum, Debug, Clone, Copy)]
enum Backend {
    Openbao,
    Yaml,
}

#[derive(Parser, Debug)]
#[command(name = "s32p-ctl", version)]
struct Cli {
    /// Read auth/backend defaults from an s32p-proxy YAML config.
    /// Explicit flags still override; missing values fall back to built-in defaults.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Backend to use: openbao or yaml. Default: openbao (or auth.backend from --config).
    #[arg(long, value_enum)]
    backend: Option<Backend>,

    /// YAML directory file path (required for --backend yaml).
    #[arg(long)]
    yaml_path: Option<PathBuf>,

    /// OpenBao/Vault connection settings (used for --backend openbao).
    #[command(flatten)]
    openbao: OpenBaoConnArgs,

    #[command(subcommand)]
    cmd: Cmd,

    /// The AppRole file names the --config file gives, for `setup` to write.
    #[arg(skip)]
    config_files: ConfigFiles,
}

/// The AppRole files an s32p-proxy config names: the proxy's own pair and the
/// admin pair s32p-ctl logs in with.
#[derive(Debug, Default, Clone)]
struct ConfigFiles {
    proxy_role_id:   Option<PathBuf>,
    proxy_secret_id: Option<PathBuf>,
    admin_role_id:   Option<PathBuf>,
    admin_secret_id: Option<PathBuf>,
}

/* ------------------- subset of s32p-proxy YAML, for --config ------------------- */
//
// Mirrors the auth-relevant fields of s32p-proxy/src/config.rs. Unknown fields
// are ignored by serde, so the proxy's full config can be passed directly.

#[derive(Debug, Deserialize)]
struct ProxyYamlSubset {
    auth: ProxyAuth,
}

#[derive(Debug, Deserialize)]
struct ProxyAuth {
    #[serde(default)]
    backend: Option<ProxyBackend>,
    yaml:    Option<ProxyYamlBackend>,
    openbao: Option<ProxyOpenBao>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ProxyBackend {
    Yaml,
    OpenBao,
}

#[derive(Debug, Deserialize)]
struct ProxyYamlBackend {
    path: String,
}

#[derive(Debug, Deserialize)]
struct ProxyOpenBao {
    address:              Option<String>,
    approle_mount:        Option<String>,
    /// proxy's read-only AppRole credentials
    role_id_file:         Option<String>,
    secret_id_file:       Option<String>,
    /// admin AppRole credentials — preferred by s32p-ctl when present
    admin_role_id_file:   Option<String>,
    admin_secret_id_file: Option<String>,
    kv_mount:             Option<String>,
    prefix:               Option<String>,
}

fn apply_config_defaults(cli: &mut Cli) -> Result<()> {
    let Some(path) = cli.config.as_deref() else {
        return Ok(());
    };

    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read config file: {}", path.display()))?;
    let cfg: ProxyYamlSubset = serde_yaml::from_str(&text)
        .with_context(|| format!("parse config file: {}", path.display()))?;

    if cli.backend.is_none() {
        cli.backend = cfg.auth.backend.as_ref().map(|b| match b {
            ProxyBackend::Yaml => Backend::Yaml,
            ProxyBackend::OpenBao => Backend::Openbao,
        });
    }

    if cli.yaml_path.is_none() {
        if let Some(y) = &cfg.auth.yaml {
            cli.yaml_path = Some(PathBuf::from(&y.path));
        }
    }

    if let Some(o) = &cfg.auth.openbao {
        cli.config_files = ConfigFiles {
            proxy_role_id:   o.role_id_file.as_ref().map(PathBuf::from),
            proxy_secret_id: o.secret_id_file.as_ref().map(PathBuf::from),
            admin_role_id:   o.admin_role_id_file.as_ref().map(PathBuf::from),
            admin_secret_id: o.admin_secret_id_file.as_ref().map(PathBuf::from),
        };
        if cli.openbao.address.is_none() {
            cli.openbao.address = o.address.clone();
        }
        if cli.openbao.kv_mount.is_none() {
            cli.openbao.kv_mount = o.kv_mount.clone();
        }
        if cli.openbao.prefix.is_none() {
            cli.openbao.prefix = o.prefix.clone();
        }
        if cli.openbao.auth.approle_mount.is_none() {
            cli.openbao.auth.approle_mount = o.approle_mount.clone();
        }
        // Prefer admin_*_file over the proxy's read-only role/secret files.
        let role_id_file = o.admin_role_id_file.as_ref().or(o.role_id_file.as_ref());
        let secret_id_file = o.admin_secret_id_file.as_ref().or(o.secret_id_file.as_ref());
        if cli.openbao.auth.role_id.is_none() && cli.openbao.auth.role_id_file.is_none() {
            cli.openbao.auth.role_id_file = role_id_file.map(PathBuf::from);
        }
        if cli.openbao.auth.secret_id.is_none() && cli.openbao.auth.secret_id_file.is_none() {
            cli.openbao.auth.secret_id_file = secret_id_file.map(PathBuf::from);
        }
    }

    Ok(())
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Initialize backend structures.
    ///
    /// - openbao: enable approle + create policies + create roles s32p-proxy (read),
    ///   s32p-admin (write, for s32p-ctl) and s32p-admind (write), optionally bound
    ///   to source addresses, and issue one new secret id for each
    /// - yaml: create an empty directory.yaml skeleton
    Setup(Box<SetupArgs>),

    #[command(subcommand)]
    /// List and revoke the AppRoles' secret ids (OpenBao only).
    ///
    /// Every `setup` issues new secret ids and leaves the old ones valid; these
    /// commands find and remove them. They need a token with rights on the
    /// AppRole mount (--token or VAULT_TOKEN): no AppRole can manage itself.
    SecretId(SecretIdCmd),

    #[command(subcommand)]
    /// Manage users (add, remove, list) with the selected backend.
    User(UserCmd),

    #[command(subcommand)]
    /// Manage buckets (add, remove, list, set-acl) with the selected backend.
    Bucket(BucketCmd),

    #[command(subcommand)]
    /// Manage browse roots: the directories people may browse from, and register
    /// buckets beneath (add, remove, list, grant, revoke).
    ///
    /// Stored apart from buckets, and never an S3 bucket.
    BrowseRoot(BrowseRootCmd),

    /// Import a directory.yaml into the backend.
    ImportYaml(ImportYamlArgs),

    /// Import users from a VersityGW IAM JSON file (`accessAccounts`).
    ///
    /// `username` is resolved at runtime via `getpwuid_r(userID)`.
    /// VG `role` is discarded; VG IAM has no bucket concept, so buckets/ACLs
    /// in the directory are not touched. Always merges (no `--replace`).
    ImportVersityIam(ImportVersityIamArgs),

    #[command(subcommand)]
    /// Manage one user's local bucket names.
    Alias(AliasCmd),

    /// Check that the name index and the bucket documents agree.
    ///
    /// Reports three kinds of disagreement: buckets with no claim on their own
    /// name, claims with no bucket behind them, and two buckets contending for
    /// one name in the same namespace. The first two are what an interrupted
    /// write leaves behind — a claim is made before the document it describes
    /// and released after it — and `--write` repairs both. The third cannot be
    /// repaired without picking a winner, so it is only ever reported.
    ///
    /// Reports by default, exits 2 when anything it did not repair remains, and
    /// is safe to run against a live directory.
    ReindexNames(ReindexNamesArgs),

    /// Check that every uid's key index names exactly that uid's keys.
    ///
    /// The index (`index/uid/<uid>`) is what a person's keys are listed from and
    /// counted from against `max_keys_per_user`. A key's entry is added before
    /// its document is written and removed after it is deleted, so an
    /// interruption leaves an entry with no key behind it; a directory written
    /// before the index has keys with no entry. `--write` repairs both.
    ///
    /// Reports by default, exits 2 when anything it did not repair remains, and
    /// is safe to run against a live directory. OpenBao only.
    ReindexKeys(ReindexKeysArgs),

    /// Convert grants that name an access key into grants that name the key's
    /// owner, by uid.
    ///
    /// A grant to an access key reaches that one key; a grant to a uid reaches
    /// every key of the person, which is how the admin API and the web UI count
    /// a person's buckets. Access, share name and grant age are kept, so the key
    /// that held a grant sees its buckets under the same names. Converting
    /// widens a grant to the person's other keys, though, and there a converted
    /// grant can take a name another bucket holds (it keeps its age), or a merge
    /// can rename a bucket. The report names the keys each grant now reaches,
    /// and every name that changes, per key and for the admin API's view.
    ///
    /// A grant to a key no user holds is removed: it reaches nobody now, and
    /// would reach whoever is next given a key by that name.
    ///
    /// Reports by default and exits 2 while any access-key grant remains;
    /// `--write` converts.
    ConvertKeyGrants(ConvertKeyGrantsArgs),

    /// Export backend state to a directory.yaml.
    ExportYaml(ExportYamlArgs),
}

#[derive(Subcommand, Debug)]
enum AliasCmd {
    /// Give one user a local name for one bucket.
    Set(AliasSetArgs),
    /// Drop one user's local name for one bucket.
    Rm(AliasRmArgs),
    /// List one user's local names.
    Ls(AliasLsArgs),
}

#[derive(Args, Debug)]
struct AliasSetArgs {
    #[command(flatten)]
    owner:     OwnerRef,
    #[arg(long)]
    bucket_id: String,
    #[arg(long)]
    name:      String,
}

#[derive(Args, Debug)]
struct AliasRmArgs {
    #[command(flatten)]
    owner:     OwnerRef,
    #[arg(long)]
    bucket_id: String,
}

#[derive(Args, Debug)]
struct AliasLsArgs {
    #[command(flatten)]
    owner: OwnerRef,
}

#[derive(Args, Debug)]
struct ReindexNamesArgs {
    /// Repair the index instead of only reporting: write the missing claims and
    /// remove the ones no bucket backs.
    ///
    /// Exits 2 either way while anything is outstanding: what a report run
    /// found, and what a repair run left behind — a duplicate name, which only
    /// its owner can settle, or a claim too young to judge.
    #[arg(long)]
    write: bool,

    /// How old a claim with no bucket behind it must be before `--write`
    /// removes it, in seconds.
    ///
    /// A registration that has claimed its name but not yet written its
    /// document looks exactly like an abandoned claim, so removing a fresh one
    /// could hand its name to somebody else. An hour is far longer than the two
    /// writes take and far shorter than anyone waits to reuse a name.
    #[arg(long, default_value_t = 3600)]
    min_age_secs: i64,
}

#[derive(Args, Debug)]
struct ReindexKeysArgs {
    /// Repair the index instead of only reporting: add the missing entries and
    /// remove the ones no key backs.
    ///
    /// Exits 2 either way while anything is outstanding: what a report run
    /// found, and what a repair run left behind — an entry it could not tell
    /// from a key being created.
    #[arg(long)]
    write: bool,

    /// How long ago an index must have been written before `--write` removes an
    /// entry from it, in seconds.
    ///
    /// A key being created has its entry before its document, so a fresh entry
    /// with nothing behind it may be a creation in flight, and removing it would
    /// hide that key from its owner's listing and count.
    #[arg(long, default_value_t = 3600)]
    min_age_secs: i64,
}

#[derive(Args, Debug)]
struct ConvertKeyGrantsArgs {
    /// Convert instead of only reporting.
    #[arg(long)]
    write: bool,
}

/* ------------------- OpenBao connection args (validated only if backend=openbao) ------------------- */

#[derive(Args, Debug, Clone, Default)]
struct OpenBaoConnArgs {
    /// OpenBao/Vault address, e.g. http://127.0.0.1:8200
    #[arg(long, env = "VAULT_ADDR")]
    address: Option<String>,

    /// KV v2 mount name. Default: "secret" (or auth.openbao.kv_mount from --config).
    #[arg(long)]
    kv_mount: Option<String>,

    /// Prefix within the KV store. Default: "s32p" (or auth.openbao.prefix from --config).
    #[arg(long)]
    prefix: Option<String>,

    #[command(flatten)]
    auth: OpenBaoAuthArgs,
}

#[derive(Args, Debug, Clone, Default)]
struct OpenBaoAuthArgs {
    /// root/admin token for bootstrap (VAULT_TOKEN).
    #[arg(long, env = "VAULT_TOKEN")]
    token: Option<String>,

    /// AppRole auth mount. Default: "approle" (or auth.openbao.approle_mount from --config).
    #[arg(long)]
    approle_mount: Option<String>,

    /// Role ID string (alternative to --role-id-file)
    #[arg(long)]
    role_id: Option<String>,

    /// Secret ID string (alternative to --secret-id-file)
    #[arg(long)]
    secret_id: Option<String>,

    /// Role ID file (recommended)
    #[arg(long)]
    role_id_file: Option<PathBuf>,

    /// Secret ID file (recommended)
    #[arg(long)]
    secret_id_file: Option<PathBuf>,
}

impl OpenBaoAuthArgs {
    fn read_trimmed(path: &Path) -> Result<String> {
        let s =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Ok(s.trim().to_string())
    }
}

async fn openbao_admin(conn: &OpenBaoConnArgs) -> Result<OpenBaoAdmin> {
    let address = conn
        .address
        .as_ref()
        .ok_or_else(|| anyhow!("missing OpenBao address: provide --address or VAULT_ADDR"))?
        .trim()
        .to_string();

    let kv_mount = conn.kv_mount.clone().unwrap_or_else(|| "secret".to_string());
    let prefix = conn.prefix.clone().unwrap_or_else(|| "s32p".to_string());
    let approle_mount = conn.auth.approle_mount.clone().unwrap_or_else(|| "approle".to_string());

    // Token auth takes precedence
    if let Some(t) = &conn.auth.token {
        return OpenBaoAdmin::new_token(address, t.clone(), kv_mount, prefix);
    }

    // Otherwise AppRole auth
    let role_id = match (&conn.auth.role_id, &conn.auth.role_id_file) {
        (Some(v), _) => v.trim().to_string(),
        (None, Some(p)) => OpenBaoAuthArgs::read_trimmed(p)?,
        _ => return Err(anyhow!("missing auth: provide --token or --role-id/--role-id-file")),
    };

    let secret_id = match (&conn.auth.secret_id, &conn.auth.secret_id_file) {
        (Some(v), _) => v.trim().to_string(),
        (None, Some(p)) => OpenBaoAuthArgs::read_trimmed(p)?,
        _ => return Err(anyhow!("missing auth: provide --token or --secret-id/--secret-id-file")),
    };

    OpenBaoAdmin::new_approle(address, approle_mount, role_id, secret_id, kv_mount, prefix)
}

/* ------------------- setup ------------------- */

#[derive(Args, Debug)]
struct SetupArgs {
    /// The roles to set up; repeat for several. Default: all three. A role left
    /// out keeps its policy, binding and secret ids, and gets no new secret id.
    #[arg(long, value_enum)]
    role: Vec<RoleArg>,

    /// s32p-admind's config, e.g. /etc/s32p/admind.yaml: its
    /// `openbao.role_id_file` and `secret_id_file` are where the s32p-admind
    /// IDs are written (unless --admind-*-file says otherwise). Its OpenBao
    /// address, KV mount, prefix and AppRole mount must match this setup's.
    ///
    /// The proxy's and s32p-ctl's files come from --config the same way:
    /// `auth.openbao.role_id_file` / `secret_id_file` and `admin_role_id_file`
    /// / `admin_secret_id_file`.
    #[arg(long)]
    admind_config: Option<PathBuf>,

    /// For OpenBao: write proxy role_id to file
    #[arg(long)]
    proxy_role_id_file:   Option<PathBuf>,
    /// For OpenBao: write proxy secret_id to file
    #[arg(long)]
    proxy_secret_id_file: Option<PathBuf>,

    /// For OpenBao: write admin role_id to file
    #[arg(long)]
    admin_role_id_file:   Option<PathBuf>,
    /// For OpenBao: write admin secret_id to file
    #[arg(long)]
    admin_secret_id_file: Option<PathBuf>,

    /// For OpenBao: write admind role_id to file
    #[arg(long)]
    admind_role_id_file:   Option<PathBuf>,
    /// For OpenBao: write admind secret_id to file
    #[arg(long)]
    admind_secret_id_file: Option<PathBuf>,

    /// Bind every role to these source addresses: a login is accepted from them
    /// only, and its token used from them only (`secret_id_bound_cidrs` and
    /// `token_bound_cidrs`). An address or a CIDR; repeat the option or separate
    /// with commas. OpenBao checks a role's binding on every login, so it covers
    /// secret ids issued earlier too. Not given: a role's binding stays as it is.
    #[arg(long, value_delimiter = ',')]
    cidr: Vec<String>,

    /// As --cidr, for s32p-proxy only; takes precedence over --cidr.
    #[arg(long, value_delimiter = ',')]
    proxy_cidr: Vec<String>,

    /// As --cidr, for s32p-admin only; takes precedence over --cidr.
    #[arg(long, value_delimiter = ',')]
    admin_cidr: Vec<String>,

    /// As --cidr, for s32p-admind only; takes precedence over --cidr.
    #[arg(long, value_delimiter = ',')]
    admind_cidr: Vec<String>,

    /// Bind the secret ids this run issues, not only their roles: a login with
    /// one, and the token it returns, are accepted from these addresses only.
    /// Give the address of the host the files are for, so that its secret ids
    /// are useless anywhere else, even on another host the role admits.
    /// OpenBao requires them to lie within each role's binding.
    #[arg(long, value_delimiter = ',')]
    secret_cidr: Vec<String>,

    /// The host the new secret ids are for, recorded with each of them (as
    /// `s32p_host`) so that `secret-id prune --this-host` on that host touches
    /// its own and no other host's. Default: this machine's name. Pass it when
    /// running setup for another host.
    #[arg(long)]
    host: Option<String>,
}

impl SetupArgs {
    /// The roles named with --role, or all three.
    fn roles(&self) -> SetupRoles {
        if self.role.is_empty() {
            return SetupRoles::ALL;
        }
        SetupRoles {
            proxy:  self.role.contains(&RoleArg::Proxy),
            admin:  self.role.contains(&RoleArg::Admin),
            admind: self.role.contains(&RoleArg::Admind),
        }
    }

    /// The binding for each role set up: its own option, else --cidr, else
    /// none. A role's own option for a role not being set up is an error.
    fn role_cidrs(&self, roles: SetupRoles) -> Result<RoleCidrs> {
        let pick = |wanted: bool, own: &[String], flag: &str| -> Result<Option<Vec<String>>> {
            if !wanted {
                if !own.is_empty() {
                    return Err(anyhow!("--{flag} given, but --role leaves that role out"));
                }
                return Ok(None);
            }
            let list = if own.is_empty() { &self.cidr[..] } else { own };
            if list.is_empty() {
                return Ok(None);
            }
            list.iter().map(|c| validate_cidr(c)).collect::<Result<Vec<_>>>().map(Some)
        };
        Ok(RoleCidrs {
            proxy:  pick(roles.proxy, &self.proxy_cidr, "proxy-cidr")?,
            admin:  pick(roles.admin, &self.admin_cidr, "admin-cidr")?,
            admind: pick(roles.admind, &self.admind_cidr, "admind-cidr")?,
        })
    }

    /// Where each role's IDs are written: the option, else the config file,
    /// else nowhere. An option for a role not being set up is an error; a
    /// config file's name for one is not, since a config names them all.
    fn role_files(
        &self,
        roles: SetupRoles,
        config: &ConfigFiles,
        admind: Option<&AdmindOpenBaoFiles>,
    ) -> Result<RoleFiles> {
        let pick = |wanted: bool,
                    own: &Option<PathBuf>,
                    flag: &str,
                    from_config: Option<&PathBuf>|
         -> Result<Option<PathBuf>> {
            if !wanted {
                if own.is_some() {
                    return Err(anyhow!("--{flag} given, but --role leaves that role out"));
                }
                return Ok(None);
            }
            Ok(own.clone().or_else(|| from_config.cloned()))
        };
        Ok(RoleFiles {
            proxy:  (
                pick(
                    roles.proxy,
                    &self.proxy_role_id_file,
                    "proxy-role-id-file",
                    config.proxy_role_id.as_ref(),
                )?,
                pick(
                    roles.proxy,
                    &self.proxy_secret_id_file,
                    "proxy-secret-id-file",
                    config.proxy_secret_id.as_ref(),
                )?,
            ),
            admin:  (
                pick(
                    roles.admin,
                    &self.admin_role_id_file,
                    "admin-role-id-file",
                    config.admin_role_id.as_ref(),
                )?,
                pick(
                    roles.admin,
                    &self.admin_secret_id_file,
                    "admin-secret-id-file",
                    config.admin_secret_id.as_ref(),
                )?,
            ),
            admind: (
                pick(
                    roles.admind,
                    &self.admind_role_id_file,
                    "admind-role-id-file",
                    admind.map(|a| &a.role_id_file),
                )?,
                pick(
                    roles.admind,
                    &self.admind_secret_id_file,
                    "admind-secret-id-file",
                    admind.map(|a| &a.secret_id_file),
                )?,
            ),
        })
    }
}

/// Per role: where its role id and its secret id are written, if anywhere.
#[derive(Debug, Default, PartialEq, Eq)]
struct RoleFiles {
    proxy:  (Option<PathBuf>, Option<PathBuf>),
    admin:  (Option<PathBuf>, Option<PathBuf>),
    admind: (Option<PathBuf>, Option<PathBuf>),
}

/// The part of s32p-admind's config `setup` reads. Unknown fields are ignored,
/// so the whole admind.yaml can be passed.
#[derive(Debug, Deserialize)]
struct AdmindYamlSubset {
    openbao: AdmindOpenBaoFiles,
}

#[derive(Debug, Deserialize)]
struct AdmindOpenBaoFiles {
    address:        String,
    #[serde(default)]
    approle_mount:  Option<String>,
    role_id_file:   PathBuf,
    secret_id_file: PathBuf,
    kv_mount:       String,
    prefix:         String,
}

/// Read admind.yaml, and refuse one that points at another directory than
/// this setup writes the policy for: admind would log in and be denied
/// everything.
fn read_admind_config(
    path: &Path,
    address: &str,
    approle_mount: &str,
    kv_mount: &str,
    prefix: &str,
) -> Result<AdmindOpenBaoFiles> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read admind config: {}", path.display()))?;
    let cfg: AdmindYamlSubset = serde_yaml::from_str(&text)
        .with_context(|| format!("parse admind config: {}", path.display()))?;
    let o = cfg.openbao;
    let norm = |s: &str| s.trim().trim_end_matches('/').to_string();
    let checks = [
        ("address", norm(&o.address), norm(address)),
        (
            "approle_mount",
            norm(o.approle_mount.as_deref().unwrap_or("approle")),
            norm(approle_mount),
        ),
        ("kv_mount", norm(&o.kv_mount), norm(kv_mount)),
        ("prefix", norm(&o.prefix), norm(prefix)),
    ];
    for (field, theirs, ours) in checks {
        if theirs != ours {
            return Err(anyhow!(
                "{}: openbao.{field} is {theirs:?}, but this setup uses {ours:?}",
                path.display()
            ));
        }
    }
    Ok(o)
}

/// An address or a CIDR, refused here rather than by OpenBao halfway through
/// setup. A bare address becomes a /32 (or /128): OpenBao takes only CIDR
/// notation for `secret_id_bound_cidrs`.
fn validate_cidr(value: &str) -> Result<String> {
    let v = value.trim();
    if let Ok(net) = v.parse::<ipnet::IpNet>() {
        return Ok(net.to_string());
    }
    if let Ok(addr) = v.parse::<std::net::IpAddr>() {
        return Ok(ipnet::IpNet::from(addr).to_string());
    }
    Err(anyhow!("{value:?} is neither an IP address nor a CIDR"))
}

/// This machine's name, as the kernel has it.
fn local_hostname() -> Result<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .context("cannot tell this machine's name; pass --host")?;
    let name = name.trim();
    if name.is_empty() {
        return Err(anyhow!("this machine has no name; pass --host"));
    }
    Ok(name.to_string())
}

impl SetupArgs {
    /// The host tag and address binding for the secret ids this run issues.
    fn secret_id_binding(&self) -> Result<SecretIdBinding> {
        let host = match &self.host {
            Some(h) if h.trim().is_empty() => return Err(anyhow!("--host must not be empty")),
            Some(h) => h.trim().to_string(),
            None => local_hostname()?,
        };
        let cidrs =
            self.secret_cidr.iter().map(|c| validate_cidr(c)).collect::<Result<Vec<_>>>()?;
        Ok(SecretIdBinding { host: Some(host), cidrs })
    }
}

/* ------------------- secret ids ------------------- */

/// The AppRoles setup creates.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum RoleArg {
    Proxy,
    Admin,
    Admind,
}

impl RoleArg {
    const ALL: [RoleArg; 3] = [RoleArg::Proxy, RoleArg::Admin, RoleArg::Admind];

    fn role_name(self) -> &'static str {
        match self {
            RoleArg::Proxy => PROXY_ROLE,
            RoleArg::Admin => ADMIN_ROLE,
            RoleArg::Admind => ADMIND_ROLE,
        }
    }
}

#[derive(Subcommand, Debug)]
enum SecretIdCmd {
    /// List a role's secret ids, oldest first: accessor, when issued, expiry,
    /// uses left and the addresses bound to the secret id itself. The secret
    /// ids themselves are never shown.
    Ls(SecretIdLsArgs),
    /// Revoke secret ids by accessor.
    Rm(SecretIdRmArgs),
    /// Revoke every secret id of a role but the ones still in use.
    ///
    /// Reports by default and exits 2 while it would revoke something;
    /// `--write` revokes.
    Prune(SecretIdPruneArgs),
}

/// Which host's secret ids a command considers, by the `s32p_host` setup
/// records with each.
#[derive(Args, Debug)]
struct HostFilter {
    /// Only the secret ids `setup` issued for this host.
    #[arg(long, conflicts_with = "this_host")]
    host: Option<String>,

    /// Only the secret ids `setup` issued for this machine (its name, as setup
    /// records it by default).
    #[arg(long)]
    this_host: bool,
}

impl HostFilter {
    fn host(&self) -> Result<Option<String>> {
        match (&self.host, self.this_host) {
            (Some(h), _) => Ok(Some(h.trim().to_string())),
            (None, true) => local_hostname().map(Some),
            (None, false) => Ok(None),
        }
    }
}

fn secret_id_host(info: &SecretIdInfo) -> Option<&str> {
    info.metadata.get(HOST_METADATA_KEY).map(String::as_str)
}

#[derive(Args, Debug)]
struct SecretIdLsArgs {
    #[command(flatten)]
    hosts: HostFilter,

    /// The role to list; repeat for several. Default: all three.
    #[arg(long, value_enum)]
    role: Vec<RoleArg>,

    /// A secret id file in use, e.g. /etc/s32p/proxy_secret_id; the secret id
    /// it holds is marked. Repeatable.
    #[arg(long)]
    in_use: Vec<PathBuf>,
}

#[derive(Args, Debug)]
struct SecretIdRmArgs {
    #[arg(long, value_enum)]
    role: RoleArg,

    /// Accessors of the secret ids to revoke, as `secret-id ls` shows them.
    #[arg(required = true)]
    accessor: Vec<String>,
}

#[derive(Args, Debug)]
struct SecretIdPruneArgs {
    #[arg(long, value_enum)]
    role: RoleArg,

    /// Where several hosts share a role, consider only one host's secret ids
    /// (--this-host, or --host NAME): the others' and untagged ones are left
    /// alone. Without it, every secret id of the role is a candidate, so
    /// pruning on one host revokes the other hosts' secret ids.
    #[command(flatten)]
    hosts: HostFilter,

    /// A secret id file in use (e.g. /etc/s32p/proxy_secret_id): the secret id
    /// it holds is kept. Repeatable. A file whose secret id the role does not
    /// have is an error, never "keep nothing".
    #[arg(long)]
    in_use: Vec<PathBuf>,

    /// Also keep this many of the newest secret ids.
    #[arg(long, default_value_t = 0)]
    keep_newest: usize,

    /// Revoke instead of only reporting.
    #[arg(long)]
    write: bool,
}

/// The token-authenticated client the secret-id commands need: an AppRole
/// cannot list or revoke its own secret ids.
async fn openbao_token_admin(conn: &OpenBaoConnArgs) -> Result<(OpenBaoAdmin, String)> {
    if conn.auth.token.is_none() {
        return Err(anyhow!(
            "secret-id needs a token with rights on the AppRole mount (--token or \
             VAULT_TOKEN); an AppRole cannot manage its own secret ids"
        ));
    }
    let mount = conn.auth.approle_mount.clone().unwrap_or_else(|| "approle".to_string());
    Ok((openbao_admin(conn).await?, mount))
}

/// The secret id each `--in-use` file holds, matched to its accessor. A file
/// the role has no secret id for is an error: it names the wrong role, or a
/// secret id already revoked — either way nothing should be pruned against it.
async fn in_use_accessors(
    admin: &OpenBaoAdmin,
    mount: &str,
    role: &str,
    files: &[PathBuf],
    strict: bool,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    for file in files {
        let secret = OpenBaoAuthArgs::read_trimmed(file)?;
        match admin.find_secret_id(mount, role, &secret).await? {
            Some(info) => {
                out.insert(info.accessor, file.clone());
            }
            None if strict => {
                return Err(anyhow!(
                    "{} holds no secret id of role {role} (wrong role, or already revoked)",
                    file.display()
                ));
            }
            None => {}
        }
    }
    Ok(out)
}

fn fmt_unix(t: Option<i64>) -> String {
    t.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| "-".to_string())
}

fn secret_id_line(role: &str, info: &SecretIdInfo, in_use: Option<&PathBuf>) -> String {
    let expires = match info.expires_at {
        None => "never".to_string(),
        t => fmt_unix(t),
    };
    let uses = match info.num_uses {
        0 => "unlimited".to_string(),
        n => n.to_string(),
    };
    let cidrs = if info.cidr_list.is_empty() { "-".to_string() } else { info.cidr_list.join(",") };
    let mark = in_use.map(|f| format!("\tin use: {}", f.display())).unwrap_or_default();
    format!(
        "{role}\t{}\thost {}\tissued {}\texpires {expires}\tuses {uses}\tcidrs {cidrs}{mark}",
        info.accessor,
        secret_id_host(info).unwrap_or("-"),
        fmt_unix(info.created_at)
    )
}

fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
    }
    std::fs::write(path, contents).with_context(|| format!("write {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perm)
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }

    Ok(())
}

fn require_yaml_path(yaml_path: &Option<PathBuf>) -> Result<PathBuf> {
    yaml_path
        .clone()
        .ok_or_else(|| anyhow!("--yaml-path is required when --backend yaml"))
}

fn load_yaml_or_default(path: &Path) -> Result<DirectoryFileV1> {
    if path.exists() {
        load_directory_yaml_file(path.to_str().unwrap())
    } else {
        Ok(DirectoryFileV1 {
            version:      1,
            users:        vec![],
            buckets:      vec![],
            browse_roots: vec![],
            aliases:      Default::default(),
        })
    }
}

/* ------------------- user commands ------------------- */

#[derive(Subcommand, Debug)]
enum UserCmd {
    Add(UserAddArgs),
    Rm(UserRmArgs),
    Ls,
    /// Change a user's username, uid and/or gid in place. Access key and
    /// secret are kept, so the user's clients keep working.
    ///
    /// `--username` alone re-derives uid and gid from the new name's passwd
    /// entry (like `user add`); explicit `--uid` / `--gid` override. The
    /// result is checked against passwd: a username that does not resolve,
    /// or resolves to a different uid, is refused unless `--force` — that
    /// shape is what a recycled account looks like, and the proxy would
    /// refuse to spawn for it anyway (`workers.identity_check`).
    Edit(UserEditArgs),
    /// Check every user's `(username, uid, gid)` against this host's passwd
    /// database and report entries that no longer match.
    ///
    /// Read-only. Exit status 0 when every entry resolves, 2 when any entry
    /// is unknown or has a uid/gid mismatch, 1 on a runtime error — so it can
    /// run from cron or a monitoring check. The proxy refuses to spawn
    /// workers for `unknown_user` and `uid_mismatch` entries
    /// (`workers.identity_check`); `gid_mismatch` is spawned with a warning.
    Verify(UserVerifyArgs),
    /// Refuse a key without deleting it: the proxy and `s32p-admind` both turn
    /// it away, while the document — its scope, its dates — stays to look at.
    ///
    /// The same stamp the deprovisioning sweep sets
    /// (`credentials.deprovision`, companion §10.9). Deleting is `user rm`;
    /// this is the reversible half.
    Disable(UserKeyRef),
    /// Clear the disabled stamp, whoever set it.
    ///
    /// Nothing else clears it: an ordinary write — `user add` over an existing
    /// key, `user edit`, a rotation from the portal — carries it forward
    /// deliberately, so a key that was refused cannot be re-enabled by
    /// accident.
    Enable(UserKeyRef),
}

/// One key, by name.
#[derive(Args, Debug)]
struct UserKeyRef {
    #[arg(long)]
    access_key: String,
}

#[derive(Args, Debug)]
struct UserEditArgs {
    /// The key to edit. This never changes — access keys are what clients
    /// and ACL grants are bound to.
    #[arg(long)]
    access_key: String,

    /// New POSIX user name. Lower-cased like `user add`.
    #[arg(long)]
    username: Option<String>,

    /// New numeric uid.
    #[arg(long)]
    uid: Option<u32>,

    /// New numeric gid.
    #[arg(long)]
    gid: Option<u32>,

    /// Write even if the result does not match this host's passwd database.
    #[arg(long)]
    force: bool,
}

/// One field changed by `user edit`, for the confirmation printout.
#[derive(Debug, PartialEq, Eq)]
struct FieldChange {
    field: &'static str,
    from:  String,
    to:    String,
}

/// Apply a `user edit` to an existing document. `lookup` resolves a username
/// to passwd ids (injected so the rules can be tested without a fixture
/// account). Returns the new document and the list of fields that changed;
/// an empty list means the edit was a no-op.
///
/// Rules:
/// - `--username` without `--uid`/`--gid` re-derives the missing ids from the
///   new name's passwd entry when it resolves; when it does not, the stored
///   ids are kept (the caller's passwd check will then flag it).
/// - explicit `--uid` / `--gid` always win.
/// - access key and secret are never touched.
fn apply_user_edit(
    mut doc: UserDoc,
    args: &UserEditArgs,
    lookup: impl Fn(&str) -> Result<Option<s32p_directory::posix_users::PosixIds>>,
) -> Result<(UserDoc, Vec<FieldChange>)> {
    if args.username.is_none() && args.uid.is_none() && args.gid.is_none() {
        return Err(anyhow!("nothing to change: pass at least one of --username, --uid, --gid"));
    }

    let mut changes = Vec::new();

    let (mut uid, mut gid) = (doc.uid, doc.gid);

    if let Some(name) = &args.username {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(anyhow!("--username must not be empty"));
        }
        if name != doc.username {
            changes.push(FieldChange {
                field: "username",
                from:  doc.username.clone(),
                to:    name.clone(),
            });
            // Re-derive what the caller did not pin. A name that does not
            // resolve leaves the stored ids alone; the verify step decides.
            let needs_lookup = args.uid.is_none() || args.gid.is_none();
            if let Some(ids) = if needs_lookup { lookup(&name)? } else { None } {
                if args.uid.is_none() {
                    uid = ids.uid;
                }
                if args.gid.is_none() {
                    gid = ids.gid;
                }
            }
            doc.username = name;
        }
    }

    if let Some(u) = args.uid {
        uid = u;
    }
    if let Some(g) = args.gid {
        gid = g;
    }

    if uid != doc.uid {
        changes.push(FieldChange {
            field: "uid",
            from:  doc.uid.to_string(),
            to:    uid.to_string(),
        });
        doc.uid = uid;
    }
    if gid != doc.gid {
        changes.push(FieldChange {
            field: "gid",
            from:  doc.gid.to_string(),
            to:    gid.to_string(),
        });
        doc.gid = gid;
    }

    Ok((doc, changes))
}

#[derive(Args, Debug)]
struct UserVerifyArgs {
    /// Emit one JSON object per line instead of a table.
    #[arg(long)]
    json:          bool,
    /// Only print entries that have a problem.
    #[arg(long)]
    problems_only: bool,
}

#[derive(serde::Serialize)]
struct VerifyFinding {
    access_key: String,
    username:   String,
    uid:        u32,
    gid:        u32,
    status:     &'static str,
    detail:     String,
}

fn verify_user_docs(users: &[UserDoc]) -> Vec<VerifyFinding> {
    users
        .iter()
        .map(|u| match s32p_directory::posix_users::verify_identity(&u.username, u.uid, u.gid) {
            Ok(check) => VerifyFinding {
                access_key: u.access_key.clone(),
                username:   u.username.clone(),
                uid:        u.uid,
                gid:        u.gid,
                status:     check.label(),
                detail:     check.to_string(),
            },
            Err(e) => VerifyFinding {
                access_key: u.access_key.clone(),
                username:   u.username.clone(),
                uid:        u.uid,
                gid:        u.gid,
                status:     "error",
                detail:     format!("{e:#}"),
            },
        })
        .collect()
}

/// Which buckets have an owner the host no longer knows (companion §10.9).
///
/// `resolve` is `posix_users::username_for_uid` in production: `Ok(None)` is a
/// uid with no passwd entry, and an `Err` is a resolver that could not be asked
/// — told apart in the report, because "nobody owns this any more" and "NSS is
/// down" are not the same finding and only one of them is about the bucket.
///
/// A bucket with `owner_uid: None` is operator-managed: it never had a person
/// behind it, so it cannot be orphaned.
fn orphaned_buckets<'a>(
    buckets: &'a [BucketDoc],
    resolve: impl Fn(u32) -> Result<Option<String>>,
) -> Vec<(&'a BucketDoc, u32, &'static str)> {
    buckets
        .iter()
        .filter_map(|b| {
            let owner = b.owner_uid?;
            match resolve(owner) {
                Ok(Some(_)) => None,
                Ok(None) => Some((b, owner, "unknown_uid")),
                Err(_) => Some((b, owner, "error")),
            }
        })
        .collect()
}

/// Print findings and return the process exit status (0 clean, 2 problems).
fn report_verify(findings: &[VerifyFinding], args: &UserVerifyArgs) -> Result<i32> {
    let problems = findings.iter().filter(|f| f.status != "ok").count();
    for f in findings {
        if args.problems_only && f.status == "ok" {
            continue;
        }
        if args.json {
            println!("{}", serde_json::to_string(f)?);
        } else {
            println!(
                "{}\t{}\tuid={}\tgid={}\t{}\t{}",
                f.access_key, f.username, f.uid, f.gid, f.status, f.detail
            );
        }
    }
    if !args.json {
        eprintln!("{} users checked, {} with problems", findings.len(), problems);
        if problems > 0 {
            eprintln!(
                "fix with: s32p-ctl user edit --access-key <ak> [--username <name>] [--uid <n>] [--gid <n>]"
            );
        }
    }
    Ok(if problems == 0 { 0 } else { 2 })
}

#[derive(Args, Debug)]
struct UserAddArgs {
    /// POSIX user name the workers run as. Lower-cased before use.
    #[arg(long)]
    username: String,

    /// Access key clients authenticate with. Defaults to `--username`.
    /// Stored verbatim when given — SigV4 matches it exactly.
    #[arg(long)]
    access_key: Option<String>,

    /// Secret key clients sign with. Defaults to a freshly generated random
    /// secret, printed once on creation.
    #[arg(long)]
    secret_key: Option<String>,

    /// Numeric uid. Defaults to the uid in `--username`'s passwd entry.
    #[arg(long)]
    uid: Option<u32>,

    /// Numeric gid. Defaults to the gid in `--username`'s passwd entry.
    #[arg(long)]
    gid: Option<u32>,

    /// A service's credential, such as the web UI backend's, rather than a
    /// person's key: never listed or managed as one of that account's keys. A
    /// key that already exists keeps its kind unless this or --long-term is given.
    #[arg(long, conflicts_with = "long_term")]
    service: bool,

    /// A person's key, which a new key is anyway: given, it turns an existing
    /// service credential into one.
    #[arg(long)]
    long_term: bool,
}

/// A key written again stays a person's key or a service's credential unless
/// `user add` was told which: re-adding a service credential to replace its
/// secret must not hand it to the person whose uid it runs as.
fn keep_kind(user: &mut UserDoc, kind_given: bool, stored: Option<&UserDoc>) {
    if let Some(stored) = stored
        && !kind_given
    {
        user.kind = stored.kind.clone();
    }
}

/// Fill in the fields `user add` can derive from `--username`, so creating a
/// user for an existing POSIX account needs nothing but that account's name.
///
/// The user name is lower-cased first: POSIX user names are lower-case by
/// convention (`getpwnam_r` matches exactly, so `Alice` would not resolve to
/// the account `alice`), and the access key derived from it inherits that
/// form. An explicitly given `--access-key` is *not* folded — SigV4 compares
/// access keys byte-for-byte against what the client sends, and AWS-style keys
/// are upper-case.
///
/// Returns the resolved user plus the generated secret if one was generated:
/// that value exists nowhere else, so the caller has to print it.
fn resolve_user_add(args: UserAddArgs) -> Result<(UserDoc, Option<String>)> {
    let username = args.username.to_ascii_lowercase();
    if username.is_empty() {
        return Err(anyhow!("--username must not be empty"));
    }

    let access_key = args.access_key.unwrap_or_else(|| username.clone());
    validate_new_access_key(&access_key)?;

    let (uid, gid) = match (args.uid, args.gid) {
        // Both given: no passwd entry needed, so a directory can be built on a
        // host that doesn't know the account.
        (Some(uid), Some(gid)) => (uid, gid),
        (uid, gid) => {
            let ids = ids_for_username(&username)?.ok_or_else(|| {
                anyhow!(
                    "no passwd entry for user {username:?}; pass --uid and --gid explicitly to \
                     create the user anyway"
                )
            })?;
            (uid.unwrap_or(ids.uid), gid.unwrap_or(ids.gid))
        }
    };

    let (secret_key, generated) = match args.secret_key {
        Some(s) => (s, None),
        None => {
            let s = s32p_support::keygen::secret_key();
            (s.clone(), Some(s))
        }
    };

    let kind = if args.service { KeyKind::Service } else { KeyKind::LongTerm };
    let user = UserDoc {
        last_used_at: None,
        access_key,
        secret_key,
        username,
        uid,
        gid,
        kind,
        // For a key that already exists, the stored date is kept
        // (`UserDoc::keep_from`).
        created_at: Some(s32p_directory::now_unix()),
        rotated_at: None,
        // A key that already exists keeps its stored scope.
        scope: None,
        // And its disabled stamp: `user add` over a disabled key must not
        // re-enable it. `user enable` is what clears it (§10.9).
        disabled_at: None,
    };
    Ok((user, generated))
}

#[derive(Args, Debug)]
struct UserRmArgs {
    #[arg(long)]
    access_key: String,

    /// Remove this access_key from bucket ACLs (best-effort): `true` or `false`.
    /// Takes a value, since a flag defaulting to true could never be turned off.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    cleanup_acls: bool,
}

/* ------------------- bucket commands ------------------- */

#[derive(Subcommand, Debug)]
enum BucketCmd {
    Add(BucketAddArgs),
    Rm(BucketRmArgs),
    Ls(BucketLsArgs),
    AclSet(BucketAclSetArgs),
    /// Record which Unix user owns a bucket, and therefore whose namespace its
    /// name lives in. Ownership decides naming, not access: it gives the name
    /// top priority for that user and nothing else.
    SetOwner(BucketSetOwnerArgs),
    /// Grant a person access to a bucket, optionally under a name of your
    /// choosing. The grant names their uid, so it survives every change to
    /// their access keys.
    Share(BucketShareArgs),
    /// Withdraw a person's grant on a bucket.
    Unshare(BucketUnshareArgs),
    /// Publish a bucket for anonymous read under a name you choose, without
    /// the random prefix the portal adds (design note 2026-12-09). Such a name
    /// is not a secret: anyone can guess it, so use it for data meant to be
    /// public. The owner can still withdraw it, toggle listing or rotate it to
    /// a random name, but cannot edit it.
    Publish(BucketPublishArgs),
    /// Withdraw a bucket's publication, whoever made it.
    Unpublish(BucketUnpublishArgs),
}

#[derive(Args, Debug)]
struct BucketPublishArgs {
    #[arg(long)]
    bucket_id:   String,
    /// The public name: a valid bucket name that does not look like a random
    /// one (twelve letters or digits, alone or before a dash). Unique across
    /// the site.
    #[arg(long)]
    name:        String,
    /// Let anonymous callers list the bucket's keys. Without it, an existing
    /// publication's choice is kept, and a new one is not listable.
    #[arg(long, conflicts_with = "no_listable")]
    listable:    bool,
    /// Turn anonymous listing off.
    #[arg(long, conflicts_with = "listable")]
    no_listable: bool,
    /// Who is recorded as having assigned the name. Defaults to `$SUDO_USER`,
    /// then `$USER`.
    #[arg(long)]
    by:          Option<String>,
}

#[derive(Args, Debug)]
struct BucketUnpublishArgs {
    #[arg(long)]
    bucket_id: String,
}

#[derive(Args, Debug)]
struct BucketLsArgs {
    /// Only buckets whose owner no longer exists on this host: their
    /// `owner_uid` has no passwd entry, so nobody can act as the owner again
    /// (companion §10.9). The deprovisioning sweep leaves such buckets in
    /// place — the data is untouched and other people's grants on it still
    /// stand — and this is how an operator finds them for hand-over or
    /// removal.
    ///
    /// A bucket with no owner at all is operator-managed and never orphaned.
    #[arg(long)]
    orphaned: bool,
    /// Only buckets published for anonymous read, with their public name as a
    /// fourth column (companion §17.6): the Access-Analyzer-style report of
    /// what this site serves to the internet.
    #[arg(long)]
    public:   bool,
}

/// A Unix user named either numerically or by name. `--user` needs a passwd
/// entry on this host; `--uid` always works, which matters for synthetic test
/// identities and for hosts that are not NSS-configured.
#[derive(Args, Debug)]
struct OwnerRef {
    #[arg(long, conflicts_with = "user", required_unless_present = "user")]
    uid:  Option<u32>,
    #[arg(long, conflicts_with = "uid", required_unless_present = "uid")]
    user: Option<String>,
}

/// The same, for the recipient of a share: a person or a group. Spelled
/// `--to-*` so a command that names two parties cannot confuse them.
#[derive(Args, Debug)]
struct RecipientRef {
    #[arg(
        long = "to-uid",
        conflicts_with_all = ["to_user", "to_group"],
        required_unless_present_any = ["to_user", "to_group"],
    )]
    to_uid:   Option<u32>,
    #[arg(
        long = "to-user",
        conflicts_with_all = ["to_uid", "to_group"],
        required_unless_present_any = ["to_uid", "to_group"],
    )]
    to_user:  Option<String>,
    /// Every member sees the bucket. `admind` refuses the groups in
    /// `sharing.deny_groups`; this operator path does not read that file.
    #[arg(
        long = "to-group",
        conflicts_with_all = ["to_uid", "to_user"],
        required_unless_present_any = ["to_uid", "to_user"],
    )]
    to_group: Option<String>,
}

#[derive(Args, Debug)]
struct BucketSetOwnerArgs {
    #[arg(long)]
    bucket_id: String,

    #[arg(
        long,
        conflicts_with_all = ["user", "none"],
        required_unless_present_any = ["user", "none"],
    )]
    uid: Option<u32>,

    #[arg(
        long,
        conflicts_with_all = ["uid", "none"],
        required_unless_present_any = ["uid", "none"],
    )]
    user: Option<String>,

    /// Make the bucket operator-managed: no owner, and its name lives in the
    /// shared `_operator` namespace.
    ///
    /// This is a real destination, not only an undo. Group-owned project data
    /// (§15 Q2 is still open), data whose POSIX owner is a service account, and
    /// browse roots all belong to nobody. It is also the "hand back to the
    /// operator" half of taking over a departed user's buckets, the other half
    /// being `--uid`/`--user` to hand them to a person.
    ///
    /// Note what it withdraws: sharing requires ownership, so an
    /// operator-managed bucket can only be shared with `s32p-ctl`, never by a
    /// user through the portal.
    #[arg(
        long,
        conflicts_with_all = ["uid", "user"],
        required_unless_present_any = ["uid", "user"],
    )]
    none: bool,
}

#[derive(Args, Debug)]
struct BucketShareArgs {
    #[arg(long)]
    bucket_id: String,
    #[command(flatten)]
    to:        RecipientRef,
    /// read_only (default) or read_write.
    #[arg(long, default_value = "read_only")]
    access:    String,
    /// The name the recipient sees the bucket under. Defaults to the bucket's
    /// own name. Their own buckets and aliases still outrank it.
    #[arg(long)]
    share_as:  Option<String>,
}

#[derive(Args, Debug)]
struct BucketUnshareArgs {
    #[arg(long)]
    bucket_id: String,
    #[command(flatten)]
    to:        RecipientRef,
}

#[derive(Args, Debug)]
struct BucketAddArgs {
    /// Optional bucket id. If omitted, a UUID is generated.
    #[arg(long)]
    bucket_id: Option<String>,

    #[arg(long)]
    name:      String,
    #[arg(long)]
    data_path: String,

    /// Repeatable: "<KIND>:<WHO>:<ACCESS>[:<SHARE_AS>]" where KIND is ak, uid
    /// or group and ACCESS is read_only|read_write. The optional fourth field
    /// is the name the recipient sees the bucket under.
    #[arg(long = "grant")]
    grants: Vec<String>,
}

#[derive(Args, Debug)]
struct BucketRmArgs {
    #[arg(long)]
    bucket_id: String,
}

#[derive(Args, Debug)]
struct BucketAclSetArgs {
    #[arg(long)]
    bucket_id: String,

    /// Repeatable: "<KIND>:<WHO>:<ACCESS>[:<SHARE_AS>]" where KIND is ak, uid
    /// or group and ACCESS is read_only|read_write. The optional fourth field
    /// is the name the recipient sees the bucket under.
    #[arg(long = "grant")]
    grants: Vec<String>,
}

/* ------------------- browse root commands ------------------- */

#[derive(Subcommand, Debug)]
enum BrowseRootCmd {
    /// Add a browse root, or replace the one --root-id names. Prints its id.
    Add(BrowseRootAddArgs),
    /// Remove a browse root. Nothing on the filesystem is touched.
    Rm(BrowseRootRmArgs),
    /// List every browse root with its grants.
    Ls,
    /// Set one group's or person's grant on a browse root, replacing the one
    /// they held there.
    Grant(BrowseRootGrantArgs),
    /// Withdraw one group's or person's grant on a browse root.
    Revoke(BrowseRootRevokeArgs),
}

#[derive(Args, Debug)]
struct BrowseRootAddArgs {
    /// Optional root id. If omitted, a UUID is generated.
    #[arg(long)]
    root_id: Option<String>,
    /// The name people ask for it by: bucket-name rules, and unique among roots.
    #[arg(long)]
    name:    String,
    /// The absolute directory browsing starts at.
    #[arg(long)]
    path:    String,
    /// Repeatable: "<KIND>:<WHO>:<GRANT>" where KIND is group or uid and GRANT is
    /// browse or browse_register. A root meant for everyone is granted to the
    /// login group.
    #[arg(long = "grant")]
    grants:  Vec<String>,
}

#[derive(Args, Debug)]
struct BrowseRootRmArgs {
    #[arg(long)]
    root_id: String,
}

/// Who a browse-root grant names: a group, or a person by uid or by name. Never
/// an access key.
#[derive(Args, Debug)]
struct BrowsePrincipalRef {
    #[arg(long, conflicts_with_all = ["uid", "user"], required_unless_present_any = ["uid", "user"])]
    group: Option<String>,
    #[arg(long, conflicts_with_all = ["group", "user"], required_unless_present_any = ["group", "user"])]
    uid:   Option<u32>,
    #[arg(long, conflicts_with_all = ["group", "uid"], required_unless_present_any = ["group", "uid"])]
    user:  Option<String>,
}

#[derive(Args, Debug)]
struct BrowseRootGrantArgs {
    #[arg(long)]
    root_id: String,
    #[command(flatten)]
    to:      BrowsePrincipalRef,
    /// browse (default) or browse_register.
    #[arg(long, default_value = "browse")]
    grant:   String,
}

#[derive(Args, Debug)]
struct BrowseRootRevokeArgs {
    #[arg(long)]
    root_id: String,
    #[command(flatten)]
    from:    BrowsePrincipalRef,
}

/* ------------------- import/export ------------------- */

#[derive(Args, Debug)]
struct ImportYamlArgs {
    #[arg(long)]
    yaml: PathBuf,

    /// Replace existing data (yaml: overwrite the file; openbao: purge the
    /// prefix subtrees first). The default.
    #[arg(long, default_value_t = true)]
    replace: bool,

    /// Merge into the existing directory instead of replacing it: users by
    /// access key and buckets by id are overwritten, everything else is left
    /// alone.
    ///
    /// `--replace` is a switch whose default is already `true`, so the other
    /// mode needs a flag of its own.
    #[arg(long, conflicts_with = "replace")]
    merge: bool,
}

#[derive(Args, Debug)]
struct ExportYamlArgs {
    #[arg(long)]
    yaml: PathBuf,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum OnMissingUserArg {
    /// Hard error and stop the import (default).
    Error,
    /// Use the VG access key string as the `username`.
    UseAccessKey,
    /// Log a warning and skip the entry.
    Skip,
}

impl From<OnMissingUserArg> for s32p_admin::versity_iam::OnMissingUser {
    fn from(v: OnMissingUserArg) -> Self {
        match v {
            OnMissingUserArg::Error => Self::Error,
            OnMissingUserArg::UseAccessKey => Self::UseAccessKey,
            OnMissingUserArg::Skip => Self::Skip,
        }
    }
}

#[derive(Args, Debug)]
struct ImportVersityIamArgs {
    /// Path to the VersityGW IAM JSON file.
    #[arg(long)]
    json: PathBuf,

    /// What to do when `getpwuid_r(userID)` returns no entry.
    #[arg(long, value_enum, default_value_t = OnMissingUserArg::Error)]
    on_missing_user: OnMissingUserArg,

    /// Only import these access keys (repeatable). Mutually exclusive with --exclude.
    #[arg(long = "include")]
    include: Vec<String>,

    /// Skip these access keys (repeatable). Mutually exclusive with --include.
    #[arg(long = "exclude", conflicts_with = "include")]
    exclude: Vec<String>,
}

/* ------------------- parsing helpers ------------------- */

fn parse_access_level(s: &str) -> Result<AccessLevel> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ro" | "read" | "read_only" | "readonly" => Ok(AccessLevel::ReadOnly),
        "rw" | "write" | "read_write" | "readwrite" => Ok(AccessLevel::ReadWrite),
        _ => Err(anyhow!("invalid access level '{s}', expected read_only|read_write")),
    }
}

fn parse_grant(s: &str) -> Result<AclEntry> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 3 || parts.len() > 4 {
        return Err(anyhow!(
            "invalid grant '{s}'. expected '<KIND>:<WHO>:<ACCESS>[:<SHARE_AS>]', where <KIND> is \
             ak, uid or group and <ACCESS> is read_only or read_write. The optional fourth field \
             is the name the recipient sees the bucket under; ':' cannot appear in a bucket name, \
             so it is unambiguous"
        ));
    }

    let principal = match parts[0].trim().to_ascii_lowercase().as_str() {
        "ak" | "access_key" => Principal::AccessKey { access_key: parts[1].trim().to_string() },
        "uid" => Principal::Uid {
            uid: parts[1]
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid uid '{}' in grant '{s}'", parts[1].trim()))?,
        },
        "group" | "group_name" => Principal::GroupName { name: parts[1].trim().to_string() },
        other => return Err(anyhow!("invalid grant principal type '{other}' in '{s}'")),
    };

    s32p_directory::validate_principal(&principal)?;

    let access = parse_access_level(parts[2])?;
    // Stamped now; the write paths carry an older stamp forward when this
    // principal is already granted (`inherit_acl_created_at`).
    let share_as = match parts.get(3).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        Some(name) => {
            // An alias or share name becomes a staged directory name and an S3
            // bucket name, so it is held to the same rules as a canonical one.
            s32p_directory::validate_bucket_name(name).context("grant share_as")?;
            Some(name.to_string())
        }
        None => None,
    };

    Ok(AclEntry {
        principal,
        access,
        share_as,
        // Stamped now; the write paths carry an older stamp forward when this
        // principal is already granted (`inherit_acl_created_at`).
        created_at: Some(s32p_directory::now_unix()),
    })
}

/* ------------------- YAML backend operations ------------------- */

/// A key already in the file keeps what `OpenBaoAdmin::upsert_user` keeps of a
/// stored one (`UserDoc::keep_from`), so the two backends agree on a re-add.
fn yaml_user_upsert(doc: &mut DirectoryFileV1, mut user: UserDoc) {
    if let Some(stored) = doc.users.iter().find(|u| u.access_key == user.access_key) {
        user.keep_from(stored);
    }
    doc.users.retain(|u| u.access_key != user.access_key);
    doc.users.push(user);
    doc.users.sort_by(|a, b| a.access_key.cmp(&b.access_key));
}

fn yaml_user_delete(doc: &mut DirectoryFileV1, access_key: &str, cleanup_acls: bool) {
    doc.users.retain(|u| u.access_key != access_key);

    if cleanup_acls {
        for b in &mut doc.buckets {
            b.acl.retain(|e| match &e.principal {
                Principal::AccessKey { access_key: ak } => ak != access_key,
                _ => true,
            });
            b.acl = normalize_acl(std::mem::take(&mut b.acl));
        }
    }
}

fn yaml_bucket_upsert(doc: &mut DirectoryFileV1, mut bucket: BucketDoc) {
    if let Some(old) = doc.buckets.iter().find(|b| b.id == bucket.id) {
        // Re-writing a bucket must not re-date it or its standing grants.
        bucket.created_at = old.created_at.or(bucket.created_at);
        bucket.acl = s32p_directory::inherit_acl_created_at(&old.acl, bucket.acl);
    }
    bucket.acl = normalize_acl(bucket.acl);
    doc.buckets.retain(|b| b.id != bucket.id);
    doc.buckets.push(bucket);
    doc.buckets.sort_by(|a, b| a.id.cmp(&b.id));
}

fn yaml_bucket_delete(doc: &mut DirectoryFileV1, bucket_id: &str) {
    doc.buckets.retain(|b| b.id != bucket_id);
}

fn print_versity_report(r: &s32p_admin::versity_iam::ImportReport) {
    println!(
        "imported={} filtered={} missing-user-skipped={}",
        r.imported.len(),
        r.filtered.len(),
        r.missing_user_skipped.len()
    );
    if !r.filtered.is_empty() {
        println!("filtered: {}", r.filtered.join(", "));
    }
    if !r.missing_user_skipped.is_empty() {
        println!("missing-user skipped: {}", r.missing_user_skipped.join(", "));
    }
}

fn yaml_bucket_set_acl(
    doc: &mut DirectoryFileV1,
    bucket_id: &str,
    acl: Vec<AclEntry>,
) -> Result<()> {
    let b = doc
        .buckets
        .iter_mut()
        .find(|b| b.id == bucket_id)
        .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
    // Re-stating a grant keeps its original stamp (incumbency, see resolve.rs).
    b.acl = normalize_acl(s32p_directory::inherit_acl_created_at(&b.acl, acl));
    Ok(())
}

/// Resolve a user named either numerically or by name.
fn resolve_uid(uid: Option<u32>, user: Option<&str>) -> Result<u32> {
    if let Some(uid) = uid {
        return Ok(uid);
    }
    let name =
        user.ok_or_else(|| anyhow!("one of --uid/--user (or --to-uid/--to-user) is required"))?;
    // `getpwnam_r` matches exactly, so a case-variant name does not resolve —
    // which is the same rule the proxy applies, and the reason `--uid` exists as
    // an escape hatch.
    let ids = s32p_directory::directory::posix_users::ids_for_username(name)?
        .ok_or_else(|| anyhow!("no passwd entry for user {name:?}; pass --uid instead"))?;
    Ok(ids.uid)
}

impl OwnerRef {
    fn resolve(&self) -> Result<u32> {
        resolve_uid(self.uid, self.user.as_deref())
    }
}

impl RecipientRef {
    fn resolve(&self) -> Result<Principal> {
        let principal = match &self.to_group {
            Some(name) => Principal::GroupName { name: name.trim().to_string() },
            None => Principal::Uid { uid: resolve_uid(self.to_uid, self.to_user.as_deref())? },
        };
        s32p_directory::validate_principal(&principal)?;
        Ok(principal)
    }
}

fn yaml_bucket_set_owner(
    doc: &mut DirectoryFileV1,
    bucket_id: &str,
    owner_uid: Option<u32>,
) -> Result<()> {
    let b = doc
        .buckets
        .iter_mut()
        .find(|b| b.id == bucket_id)
        .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
    b.owner_uid = owner_uid;
    Ok(())
}

/// Add or replace one person's or group's grant, leaving every other grant
/// alone. Re-sharing an existing grant keeps its original `created_at`, so it
/// does not lose its incumbency on a contested name.
fn yaml_bucket_share(
    doc: &mut DirectoryFileV1,
    bucket_id: &str,
    principal: Principal,
    access: AccessLevel,
    share_as: Option<String>,
) -> Result<()> {
    let b = doc
        .buckets
        .iter_mut()
        .find(|b| b.id == bucket_id)
        .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;

    s32p_admin::put_grant(b, principal, access, share_as);
    b.acl = normalize_acl(std::mem::take(&mut b.acl));
    Ok(())
}

fn yaml_bucket_unshare(
    doc: &mut DirectoryFileV1,
    bucket_id: &str,
    principal: &Principal,
) -> Result<bool> {
    let b = doc
        .buckets
        .iter_mut()
        .find(|b| b.id == bucket_id)
        .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
    let before = b.acl.len();
    b.acl.retain(|e| e.principal != *principal);
    Ok(b.acl.len() != before)
}

/// Publish a bucket of the YAML directory under an operator-assigned name.
/// Returns the name it was published under before, if any. Refuses a name
/// another bucket holds, as the OpenBao backend's claim does.
fn yaml_bucket_publish(
    doc: &mut DirectoryFileV1,
    bucket_id: &str,
    name: &str,
    listable: Option<bool>,
    by: &str,
) -> Result<Option<String>> {
    if let Some(holder) = doc
        .buckets
        .iter()
        .find(|b| b.id != bucket_id && b.public.as_ref().is_some_and(|p| p.name == name))
    {
        return Err(anyhow!("public name {name:?} is already published by bucket {}", holder.id));
    }
    let b = doc
        .buckets
        .iter_mut()
        .find(|b| b.id == bucket_id)
        .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
    refuse_ownerless_publication(b)?;
    let old = b.public.take();
    let public = s32p_directory::PublicDoc {
        name:         name.to_string(),
        published_at: s32p_directory::now_unix(),
        published_by: by.to_string(),
        listable:     listable.or(old.as_ref().map(|p| p.listable)).unwrap_or(false),
        assigned_by:  Some(by.to_string()),
    };
    s32p_directory::validate_public_doc(&public)?;
    b.public = Some(public);
    Ok(old.map(|p| p.name))
}

/// The proxy serves a public bucket as its owner, and an ownerless one stays
/// dark (§17.5): publishing it would hand out an address that never answers.
fn refuse_ownerless_publication(bucket: &BucketDoc) -> Result<()> {
    if bucket.owner_uid.is_none() {
        return Err(anyhow!(
            "bucket {} has no owner, and the proxy serves a public bucket as its owner; \
             give it one with `bucket set-owner` first",
            bucket.id
        ));
    }
    Ok(())
}

/// What an operator should know after a public name was given up: `s32p-ctl`
/// does not reach the proxy, so the proxy forgets the old name only when its
/// cache entry expires.
fn stale_public_name_note(old: &str) -> String {
    format!(
        "{old} stops resolving once the proxy's cache entry for it expires \
         (auth.cache.buckets_ttl_secs, 30 s by default); restart the proxy to drop it at once."
    )
}

/* ------------------- browse roots ------------------- */

fn parse_browse_grant_level(s: &str) -> Result<BrowseGrant> {
    match s.trim().to_ascii_lowercase().as_str() {
        "browse" => Ok(BrowseGrant::Browse),
        "browse_register" | "browse-register" => Ok(BrowseGrant::BrowseRegister),
        _ => Err(anyhow!("invalid browse grant '{s}', expected browse|browse_register")),
    }
}

/// A `--grant` of `browse-root add`: `<KIND>:<WHO>:<GRANT>`.
fn parse_browse_grant(s: &str) -> Result<BrowseAclEntry> {
    let parts: Vec<&str> = s.split(':').collect();
    let &[kind, who, grant] = parts.as_slice() else {
        return Err(anyhow!(
            "invalid grant '{s}'. expected '<KIND>:<WHO>:<GRANT>', where <KIND> is group or uid \
             and <GRANT> is browse or browse_register"
        ));
    };
    let principal = match kind.trim().to_ascii_lowercase().as_str() {
        "group" | "group_name" => Principal::GroupName { name: who.trim().to_string() },
        "uid" => Principal::Uid {
            uid: who
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid uid '{}' in grant '{s}'", who.trim()))?,
        },
        "ak" | "access_key" => {
            return Err(anyhow!(
                "a browse root cannot be granted to an access key ('{s}'): browsing is asked for \
                 by uid, with no key involved; grant a group or a uid"
            ));
        }
        other => return Err(anyhow!("invalid grant principal type '{other}' in '{s}'")),
    };
    s32p_directory::validate_principal(&principal)?;
    Ok(BrowseAclEntry {
        principal,
        grant: parse_browse_grant_level(grant)?,
        // Stamped now; a grant the root already holds keeps its own.
        created_at: Some(s32p_directory::now_unix()),
    })
}

impl BrowsePrincipalRef {
    fn resolve(&self) -> Result<Principal> {
        let principal = match &self.group {
            Some(name) => Principal::GroupName { name: name.trim().to_string() },
            None => Principal::Uid { uid: resolve_uid(self.uid, self.user.as_deref())? },
        };
        s32p_directory::validate_principal(&principal)?;
        Ok(principal)
    }
}

/// One `browse-root ls` line: id, name, path and grants, tab-separated.
fn browse_root_line(root: &BrowseRootDoc) -> String {
    let grants = if root.acl.is_empty() {
        "-".to_string()
    } else {
        root.acl
            .iter()
            .map(|e| {
                format!("{}={}", s32p_directory::principal_key(&e.principal), e.grant.as_str())
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    format!("{}\t{}\t{}\t{}", root.id, root.name, root.path, grants)
}

/// A root and a bucket of one name never meet — a root is no S3 bucket — but a
/// person told both may confuse them (companion §9.5). Said, never refused.
fn warn_browse_name_is_a_bucket_name(name: &str, buckets: &[BucketDoc]) {
    let ids: Vec<&str> = buckets.iter().filter(|b| b.name == name).map(|b| b.id.as_str()).collect();
    if !ids.is_empty() {
        eprintln!(
            "warning: browse root name {name:?} is also the name of bucket(s) {}; the two never \
             meet, but people may confuse them",
            ids.join(", ")
        );
    }
}

/// Store a root in the file as `OpenBaoAdmin::upsert_browse_root` stores one:
/// validated, under a name no other root holds, and keeping a stored root's date
/// and the dates of its standing grants.
fn yaml_browse_root_upsert(doc: &mut DirectoryFileV1, mut root: BrowseRootDoc) -> Result<()> {
    root.id = root.id.trim().to_string();
    root.name = root.name.trim().to_string();
    root.path = root.path.trim().to_string();
    validate_browse_root(&root)?;
    if let Some(other) = doc.browse_roots.iter().find(|r| r.name == root.name && r.id != root.id) {
        return Err(anyhow!(
            "browse root name {:?} is already used by browse root {}; pick another name",
            root.name,
            other.id
        ));
    }
    if let Some(stored) = doc.browse_roots.iter().find(|r| r.id == root.id) {
        root.created_at = stored.created_at.or(root.created_at);
        root.acl = inherit_browse_acl_created_at(&stored.acl, root.acl);
    }
    root.acl = normalize_browse_acl(root.acl);
    doc.browse_roots.retain(|r| r.id != root.id);
    doc.browse_roots.push(root);
    doc.browse_roots.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(())
}

fn yaml_browse_root(doc: &DirectoryFileV1, root_id: &str) -> Result<BrowseRootDoc> {
    doc.browse_roots
        .iter()
        .find(|r| r.id == root_id)
        .cloned()
        .ok_or_else(|| anyhow!("browse root not found: {root_id}"))
}

/// Duplicate canonical names, grouped by namespace. The order within a group is
/// the incumbency order `resolve` uses, so the first entry is the one that will
/// keep the name.
/// How a name namespace is written in operator-facing output: the owner's uid,
/// or the reserved segment that holds owner-less buckets.
fn namespace_label(owner_uid: Option<u32>) -> String {
    match owner_uid {
        Some(uid) => format!("uid {uid}"),
        None => s32p_directory::directory::layout::OPERATOR_NAMESPACE.to_string(),
    }
}

/* ------------------- retired access-key grants ------------------- */

/// Warn when a write stores a grant to an access key.
///
/// A warning, not a refusal: directories in use hold these grants, and until
/// every site has converted, refusing them would break `import-yaml` of a
/// directory that works today.
fn warn_retired_key_grants<'a>(acl: impl IntoIterator<Item = &'a AclEntry>) {
    let mut keys: Vec<&str> = acl
        .into_iter()
        .filter_map(|e| match &e.principal {
            Principal::AccessKey { access_key } => Some(access_key.as_str()),
            _ => None,
        })
        .collect();
    keys.sort_unstable();
    keys.dedup();
    if !keys.is_empty() {
        eprintln!(
            "warning: grant(s) to access key(s) {}: a grant to a key reaches that key alone, and \
             such grants are retired. Grant the person's uid instead (uid:<UID>:<ACCESS>, or \
             `bucket share`); `convert-key-grants` converts existing ones.",
            keys.join(", ")
        );
    }
}

/// How many access-key grants remain, as one line, or `None` if there are none.
/// For the reports that are not about grants but are where an operator looks.
fn retired_key_grants_note(buckets: &[BucketDoc]) -> Option<String> {
    let per_bucket = |b: &BucketDoc| {
        b.acl
            .iter()
            .filter(|e| matches!(e.principal, Principal::AccessKey { .. }))
            .count()
    };
    let grants: usize = buckets.iter().map(per_bucket).sum();
    let on = buckets.iter().filter(|b| per_bucket(b) > 0).count();
    (grants > 0).then(|| {
        format!(
            "{grants} access-key grant(s) remain on {on} bucket(s); they are retired but still \
             honoured, and `convert-key-grants` reports and converts them"
        )
    })
}

/// Each access key's uid, for [`convert_access_key_grants`].
fn uids_by_access_key(users: &[UserDoc]) -> std::collections::HashMap<&str, u32> {
    users.iter().map(|u| (u.access_key.as_str(), u.uid)).collect()
}

/// Each uid's access keys, for naming the keys a conversion reaches.
fn access_keys_by_uid(users: &[UserDoc]) -> std::collections::BTreeMap<u32, Vec<&str>> {
    let mut keys_of: std::collections::BTreeMap<u32, Vec<&str>> = Default::default();
    for u in users {
        keys_of.entry(u.uid).or_default().push(u.access_key.as_str());
    }
    keys_of
}

/// One bucket's ACL with its access-key grants converted, and what changed.
/// `None` if the bucket holds no access-key grant.
fn convert_bucket_key_grants(
    uid_of: &std::collections::HashMap<&str, u32>,
    bucket: &BucketDoc,
) -> Option<(Vec<AclEntry>, Vec<KeyGrantChange>)> {
    let (acl, changes) = convert_access_key_grants(&bucket.acl, |ak| uid_of.get(ak).copied());
    (!changes.is_empty()).then_some((acl, changes))
}

/// Print what converting one bucket did or would do, one line per grant.
///
/// A conversion widens a grant from one key to all of the person's keys, so
/// each line names the other keys it now reaches: that is the part an operator
/// relying on one key being confined needs to see before running `--write`.
///
/// A bucket whose every grant named a key nobody holds is left with no grants —
/// an ACL `bucket add` and `acl-set` refuse to write — so that gets a line of
/// its own, as a decision the operator sees rather than a side effect.
fn print_key_grant_changes(
    bucket: &BucketDoc,
    acl: &[AclEntry],
    changes: &[KeyGrantChange],
    keys_of: &std::collections::BTreeMap<u32, Vec<&str>>,
    write: bool,
) {
    for change in changes {
        match change {
            KeyGrantChange::Converted { access_key, uid, merged } => {
                let verb = if write { "converted" } else { "would convert" };
                let mut line = format!(
                    "{verb} ak:{access_key} -> uid:{uid} on {} ({})",
                    bucket.id, bucket.name
                );
                if *merged {
                    line.push_str(", merged with that uid's existing grant");
                }
                let others: Vec<&str> = keys_of
                    .get(uid)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|k| k != access_key)
                    .collect();
                if !others.is_empty() {
                    line.push_str(&format!("; now also reaches key(s) {}", others.join(", ")));
                }
                println!("{line}");
            }
            KeyGrantChange::Orphaned { access_key } => {
                let verb = if write { "removed" } else { "would remove" };
                println!(
                    "{verb} ak:{access_key} on {} ({}): no user holds this key",
                    bucket.id, bucket.name
                );
            }
        }
    }
    if acl.is_empty() {
        let verb = if write { "left" } else { "would leave" };
        println!(
            "{verb} {} ({}) with no grants: nobody can use it until one is added",
            bucket.id, bucket.name
        );
    }
}

/// A bucket as it was converted, its new ACL, and what changed.
type ConvertedBucket = (BucketDoc, Vec<AclEntry>, Vec<KeyGrantChange>);

/// The uids converted grants now name.
fn converted_uids(converted: &[ConvertedBucket]) -> BTreeSet<u32> {
    converted
        .iter()
        .flat_map(|(_, _, changes)| changes)
        .filter_map(|c| match c {
            KeyGrantChange::Converted { uid, .. } => Some(*uid),
            KeyGrantChange::Orphaned { .. } => None,
        })
        .collect()
}

/// The directory before and after a conversion: `listing` with each converted
/// bucket as it was when converted, and then with its new ACL.
fn before_and_after(
    listing: &[BucketDoc],
    converted: &[ConvertedBucket],
) -> (Vec<BucketDoc>, Vec<BucketDoc>) {
    let by_id: HashMap<&str, (&BucketDoc, &Vec<AclEntry>)> =
        converted.iter().map(|(b, acl, _)| (b.id.as_str(), (b, acl))).collect();
    let before: Vec<BucketDoc> = listing
        .iter()
        .map(|b| by_id.get(b.id.as_str()).map_or(b, |(as_converted, _)| *as_converted).clone())
        .collect();
    let after = before
        .iter()
        .map(|b| match by_id.get(b.id.as_str()) {
            Some((_, acl)) => BucketDoc { acl: (*acl).clone(), ..b.clone() },
            None => b.clone(),
        })
        .collect();
    (before, after)
}

/// One way a person is shown their buckets: through one of their keys, as the
/// S3 path resolves it, or the admin API's view of them — what the web UI and
/// `s32p-ctl` show (companion §6.1).
struct PersonView {
    uid:        u32,
    /// How the report names the view: `key <ACCESS_KEY>`, or `admin API`.
    label:      String,
    access_key: Option<String>,
    groups:     HashSet<String>,
    aliases:    BTreeMap<String, String>,
    /// The key's scope, which narrows what it is shown. `None` for the admin
    /// API's view, which is the person's and never scoped.
    scope:      Option<Vec<String>>,
}

/// Every view of each of `uids`: one per key, with groups from the key's
/// `UserDoc` as the S3 path takes them, and the admin API's, with groups from
/// passwd — unless the uid has no passwd entry, which the admin API refuses.
///
/// Looked up before anything is written, so that a failed lookup stops the
/// command rather than the report after the writes.
fn person_views(
    users: &[UserDoc],
    aliases: &BTreeMap<u32, AliasDoc>,
    uids: &BTreeSet<u32>,
) -> Result<Vec<PersonView>> {
    let group_set = |username: &str, gid: u32| -> Result<HashSet<String>> {
        Ok(groups_for_user(username, gid)?.into_iter().collect())
    };
    let mut views = Vec::new();
    for &uid in uids {
        let aliases = aliases.get(&uid).map(|d| d.names.clone()).unwrap_or_default();
        for u in users.iter().filter(|u| u.uid == uid) {
            views.push(PersonView {
                uid,
                label: format!("key {}", u.access_key),
                access_key: Some(u.access_key.clone()),
                groups: group_set(&u.username, u.gid)?,
                aliases: aliases.clone(),
                scope: u.scope.clone(),
            });
        }
        if let Some(account) = account_for_uid(uid)? {
            views.push(PersonView {
                uid,
                label: "admin API".to_string(),
                access_key: None,
                groups: group_set(&account.username, account.gid)?,
                aliases,
                scope: None,
            });
        }
    }
    Ok(views)
}

/// How a bucket that was shown under a name is shown after a conversion.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shown {
    As(String),
    /// Hidden by a name collision; listed among the conflicts.
    InConflicts,
    Not,
}

/// A name one view shows differently after a conversion. Buckets a view newly
/// reaches are not listed: the conversion's own line names the keys it reaches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NameChange {
    /// `name` named bucket `from` and names bucket `to` instead. An S3 client
    /// using the name reads and writes the other bucket.
    Moved { name: String, from: String, to: String, from_shown: Shown },
    /// Bucket `bucket` was shown as `from` and is shown as `to` instead.
    Renamed { bucket: String, from: String, to: String },
    /// Bucket `bucket`, shown as `name`, is not shown under any name.
    Lost { bucket: String, name: String, shown: Shown },
}

/// What differs between two resolutions of one view.
fn name_changes(before: &Resolved, after: &Resolved) -> Vec<NameChange> {
    let names_before: BTreeMap<&str, &str> = before
        .views
        .iter()
        .map(|v| (v.bucket_name.as_str(), v.bucket_id.as_str()))
        .collect();
    let names_after: BTreeMap<&str, &str> = after
        .views
        .iter()
        .map(|v| (v.bucket_name.as_str(), v.bucket_id.as_str()))
        .collect();
    let shown_after = |bucket: &str| match after.views.iter().find(|v| v.bucket_id == bucket) {
        Some(v) => Shown::As(v.bucket_name.clone()),
        None if after.shadowed.iter().any(|s| s.bucket_id == bucket) => Shown::InConflicts,
        None => Shown::Not,
    };

    let mut changes = Vec::new();
    let mut explained: BTreeSet<&str> = BTreeSet::new();
    for (&name, &from) in &names_before {
        if let Some(&to) = names_after.get(name)
            && to != from
        {
            changes.push(NameChange::Moved {
                name:       name.to_string(),
                from:       from.to_string(),
                to:         to.to_string(),
                from_shown: shown_after(from),
            });
            explained.insert(from);
        }
    }
    for (&name, &bucket) in &names_before {
        if explained.contains(bucket) {
            continue;
        }
        match shown_after(bucket) {
            Shown::As(now) if now == name => {}
            Shown::As(now) => changes.push(NameChange::Renamed {
                bucket: bucket.to_string(),
                from:   name.to_string(),
                to:     now,
            }),
            shown => changes.push(NameChange::Lost {
                bucket: bucket.to_string(),
                name: name.to_string(),
                shown,
            }),
        }
    }
    changes
}

/// Every name a conversion changes, per uid, with the views that see the
/// change: `before` and `after` resolved in memory for each view.
///
/// Only the converted grants' uids can be affected: a uid grant matches one
/// person, so nobody else's view changes.
fn conversion_name_changes(
    views: &[PersonView],
    before: &[BucketDoc],
    after: &[BucketDoc],
) -> Vec<(u32, NameChange, Vec<String>)> {
    // The resolver logs every collision it settles, for the data path. Here the
    // collisions are what gets reported, on stdout, and a log line each would
    // only repeat them.
    let _quiet = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());

    let mut seen_by: BTreeMap<(u32, NameChange), Vec<String>> = BTreeMap::new();
    for view in views {
        let caller = Caller {
            access_key: view.access_key.as_deref(),
            uid:        view.uid,
            aliases:    &view.aliases,
        };
        // Scoped as the S3 path scopes the key: a bucket outside the scope is
        // not shown on it before or after, so nothing about it changes there.
        let scope = view.scope.as_deref();
        let was = resolve_in_memory(&caller, before, &view.groups).scoped(scope);
        let will_be = resolve_in_memory(&caller, after, &view.groups).scoped(scope);
        for change in name_changes(&was, &will_be) {
            seen_by.entry((view.uid, change)).or_default().push(view.label.clone());
        }
    }
    seen_by
        .into_iter()
        .map(|((uid, change), labels)| (uid, change, labels))
        .collect()
}

/// Print [`conversion_name_changes`], one line per change.
fn print_name_changes(changes: &[(u32, NameChange, Vec<String>)], write: bool) {
    let tense = |would: &str, did: &str| if write { did.to_string() } else { would.to_string() };
    let fate = |shown: &Shown| match shown {
        Shown::As(name) => format!("{} {name:?}", tense("would be", "is now")),
        Shown::InConflicts => format!("{} hidden as a conflict", tense("would be", "is now")),
        Shown::Not => format!("{} no longer shown", tense("would be", "is")),
    };
    for (uid, change, views) in changes {
        let line = match change {
            NameChange::Moved { name, from, to, from_shown } => format!(
                "{name:?} {} {to} instead of {from}, which {}",
                tense("would name", "now names"),
                fate(from_shown)
            ),
            NameChange::Renamed { bucket, from, to } => {
                format!("{bucket} {} {to:?} instead of {from:?}", tense("would be", "is now"))
            }
            NameChange::Lost { bucket, name, shown } => {
                format!("{bucket} ({name:?}) {}", fate(shown))
            }
        };
        println!("uid:{uid} ({}): {line}", views.join(", "));
    }
}

fn duplicate_names(buckets: &[BucketDoc]) -> Vec<(Option<u32>, String, Vec<String>)> {
    let mut by_ns: std::collections::BTreeMap<(Option<u32>, String), Vec<&BucketDoc>> =
        std::collections::BTreeMap::new();
    for b in buckets {
        by_ns.entry((b.owner_uid, b.name.clone())).or_default().push(b);
    }
    let mut out = Vec::new();
    for ((owner, name), mut group) in by_ns {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| {
            a.created_at
                .unwrap_or(i64::MIN)
                .cmp(&b.created_at.unwrap_or(i64::MIN))
                .then_with(|| a.id.cmp(&b.id))
        });
        out.push((owner, name, group.iter().map(|b| b.id.clone()).collect()));
    }
    out
}

/* ------------------- main ------------------- */

fn main() -> Result<()> {
    // Capture the local UTC offset before tokio spawns its worker threads —
    // `time` refuses to determine it once other threads exist.
    let timer = tracing_subscriber::fmt::time::OffsetTime::local_rfc_3339().unwrap_or_else(|_| {
        tracing_subscriber::fmt::time::OffsetTime::new(
            time::UtcOffset::UTC,
            time::format_description::well_known::Rfc3339,
        )
    });
    tracing_subscriber::fmt()
        .with_timer(timer)
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()))
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<()> {
    let mut cli = Cli::parse();
    apply_config_defaults(&mut cli)?;
    let backend = cli.backend.unwrap_or(Backend::Openbao);
    let yaml_path = cli.yaml_path.clone();
    let openbao = cli.openbao.clone();
    let config_files = cli.config_files.clone();
    let cmd = cli.cmd;

    match cmd {
        Cmd::Setup(args) => match backend {
            Backend::Openbao => {
                let address = openbao
                    .address
                    .as_ref()
                    .ok_or_else(|| {
                        anyhow!("missing OpenBao address: provide --address or VAULT_ADDR")
                    })?
                    .clone();

                let root_token = openbao
                    .auth
                    .token
                    .clone()
                    .ok_or_else(|| anyhow!("setup(openbao) requires --token or VAULT_TOKEN"))?;

                let approle_mount =
                    openbao.auth.approle_mount.clone().unwrap_or_else(|| "approle".to_string());
                let kv_mount = openbao.kv_mount.clone().unwrap_or_else(|| "secret".to_string());
                let prefix = openbao.prefix.clone().unwrap_or_else(|| "s32p".to_string());

                let roles = args.roles();
                let cidrs = args.role_cidrs(roles)?;
                let admind_cfg = match (&args.admind_config, roles.admind) {
                    (Some(path), true) => Some(read_admind_config(
                        path,
                        &address,
                        &approle_mount,
                        &kv_mount,
                        &prefix,
                    )?),
                    (Some(_), false) => {
                        return Err(anyhow!("--admind-config given, but --role leaves admind out"));
                    }
                    (None, _) => None,
                };
                let files = args.role_files(roles, &config_files, admind_cfg.as_ref())?;
                let binding = args.secret_id_binding()?;

                let res = OpenBaoAdmin::setup(
                    address,
                    root_token,
                    approle_mount,
                    kv_mount,
                    prefix,
                    &SetupPlan { roles, cidrs: cidrs.clone(), binding: binding.clone() },
                )
                .await?;

                let issued: [(Option<&AppRoleCredentials>, &Option<Vec<String>>, _); 3] = [
                    (res.proxy.as_ref(), &cidrs.proxy, &files.proxy),
                    (res.admin.as_ref(), &cidrs.admin, &files.admin),
                    (res.admind.as_ref(), &cidrs.admind, &files.admind),
                ];
                println!("Created/updated AppRoles:");
                for (creds, bound, _) in &issued {
                    let Some(creds) = creds else { continue };
                    let bound = match bound {
                        Some(list) => format!(" bound to {}", list.join(",")),
                        None => String::new(),
                    };
                    println!("- {} role_id={}{bound}", creds.role_name, creds.role_id);
                }
                println!();
                print!("Secret IDs, for host {}", binding.host.as_deref().unwrap_or("-"));
                if !binding.cidrs.is_empty() {
                    print!(", bound to {}", binding.cidrs.join(","));
                }
                println!(" (store securely):");
                for (creds, _, _) in &issued {
                    let Some(creds) = creds else { continue };
                    println!("- {} secret_id={}", creds.role_name, creds.secret_id);
                }

                let mut written = Vec::new();
                for (creds, _, (role_file, secret_file)) in &issued {
                    let Some(creds) = creds else { continue };
                    if let Some(p) = role_file {
                        write_secret_file(p, &creds.role_id)?;
                        written.push(p);
                    }
                    if let Some(p) = secret_file {
                        write_secret_file(p, &creds.secret_id)?;
                        written.push(p);
                    }
                }
                println!();
                for p in &written {
                    println!("wrote {}", p.display());
                }
                println!(
                    "Earlier secret ids are still valid: `s32p-ctl secret-id prune` revokes them."
                );
            }
            Backend::Yaml => {
                let path = require_yaml_path(&yaml_path)?;
                let doc = DirectoryFileV1 {
                    version:      1,
                    users:        vec![],
                    buckets:      vec![],
                    browse_roots: vec![],
                    aliases:      Default::default(),
                };
                save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                println!("ok: wrote {}", path.display());
            }
        },

        Cmd::User(sub) => match sub {
            UserCmd::Add(args) => {
                let kind_given = args.service || args.long_term;
                let (mut user, generated_secret) = resolve_user_add(args)?;
                let summary = format!(
                    "user {} uid={} gid={} access_key={}",
                    user.username, user.uid, user.gid, user.access_key
                );

                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        let stored = admin.get_user_versioned(&user.access_key).await?;
                        keep_kind(&mut user, kind_given, stored.as_ref().map(|(key, _)| key));
                        admin
                            .upsert_user_at(user, stored.map_or(0, |(_, version)| version))
                            .await?;
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let stored = doc.users.iter().find(|u| u.access_key == user.access_key);
                        keep_kind(&mut user, kind_given, stored);
                        yaml_user_upsert(&mut doc, user);
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    }
                }

                println!("ok");
                println!("{summary}");
                // Only shown when generated here — a caller-supplied secret is
                // already in the caller's hands, and this one is unrecoverable
                // afterwards.
                if let Some(secret) = generated_secret {
                    println!("secret_key={secret}");
                }
            }

            UserCmd::Rm(args) => match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    admin.delete_user(&args.access_key, args.cleanup_acls).await?;
                    println!("ok");
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    yaml_user_delete(&mut doc, args.access_key.trim(), args.cleanup_acls);
                    save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    println!("ok");
                }
            },

            UserCmd::Ls => match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let users = admin.list_users().await?;
                    for u in users {
                        println!("{}\t{}\tuid={}\tgid={}", u.access_key, u.username, u.uid, u.gid);
                    }
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let doc = load_yaml_or_default(&path)?;
                    for u in doc.users {
                        println!("{}\t{}\tuid={}\tgid={}", u.access_key, u.username, u.uid, u.gid);
                    }
                }
            },
            UserCmd::Edit(args) => {
                let ak = args.access_key.trim().to_string();
                // With the version read, so that the write is refused if the key
                // changes before it.
                let (existing, version) = match backend {
                    Backend::Openbao => {
                        match openbao_admin(&openbao).await?.get_user_versioned(&ak).await? {
                            Some((key, version)) => (Some(key), version),
                            None => (None, 0),
                        }
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let doc = load_yaml_or_default(&path)?;
                        (doc.users.into_iter().find(|u| u.access_key == ak), 0)
                    }
                };
                let Some(existing) = existing else {
                    return Err(anyhow!("user not found: {ak}"));
                };

                let (user, changes) = apply_user_edit(existing, &args, ids_for_username)?;
                if changes.is_empty() {
                    println!("no change");
                    return Ok(());
                }

                // Same comparison the proxy makes before a spawn. A refusal
                // there means this edit would lock the user out, or — worse —
                // describes a recycled account; make the operator say so.
                let check = s32p_directory::posix_users::verify_identity(
                    &user.username,
                    user.uid,
                    user.gid,
                )?;
                if check.is_refusal() {
                    if !args.force {
                        return Err(anyhow!(
                            "refusing: result does not match passwd ({check}); the proxy would \
                             refuse to spawn for it. Pass --force if this host's passwd is not \
                             authoritative (e.g. a yaml dev directory)."
                        ));
                    }
                    eprintln!("warning: {check} (written anyway because of --force)");
                } else if check != s32p_directory::posix_users::IdentityCheck::Ok {
                    eprintln!("warning: {check}");
                }

                match backend {
                    Backend::Openbao => {
                        openbao_admin(&openbao).await?.upsert_user_at(user, version).await?;
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        yaml_user_upsert(&mut doc, user);
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    }
                }

                println!("ok");
                for c in &changes {
                    println!("{}: {} -> {}", c.field, c.from, c.to);
                }
                println!(
                    "running workers for {ak} are recycled by the reconciler; a cached identity \
                     verdict expires within workers.identity_check.ttl_secs"
                );
            }

            UserCmd::Disable(ref args) | UserCmd::Enable(ref args) => {
                // Set the stamp, or clear it: one read-modify-write either way.
                let stamp = matches!(sub, UserCmd::Disable(_)).then(s32p_directory::now_unix);
                let ak = args.access_key.trim().to_string();
                let before = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        match admin.set_user_disabled(&ak, stamp).await? {
                            Some(user) => user,
                            None => return Err(anyhow!("user not found: {ak}")),
                        }
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let Some(user) = doc.users.iter_mut().find(|u| u.access_key == ak) else {
                            return Err(anyhow!("user not found: {ak}"));
                        };
                        user.disabled_at = stamp;
                        let user = user.clone();
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        user
                    }
                };
                println!("ok");
                match before.disabled_at {
                    Some(at) => println!("disabled_at: {at}"),
                    None => println!("disabled_at: none"),
                }
                println!(
                    "the proxy refuses this key within its cache TTL, and at once if \
                     s32p-admind is running with a proxy channel; running workers for it are \
                     retired by the reconciler"
                );
            }

            UserCmd::Verify(args) => {
                let (users, buckets) = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        (admin.list_users().await?, admin.list_buckets().await?)
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let doc = load_yaml_or_default(&path)?;
                        (doc.users, doc.buckets)
                    }
                };
                let findings = verify_user_docs(&users);
                let code = report_verify(&findings, &args)?;
                // On stderr, so `--json` stays one object per line; and not a
                // problem for the exit status, since these grants still work.
                if let Some(note) = retired_key_grants_note(&buckets) {
                    eprintln!("{note}");
                }
                if code != 0 {
                    std::process::exit(code);
                }
            }
        },

        Cmd::Bucket(sub) => match sub {
            BucketCmd::Add(args) => match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let mut acl = Vec::new();
                    for g in args.grants {
                        acl.push(parse_grant(&g)?);
                    }
                    if acl.is_empty() {
                        return Err(anyhow!("bucket must have at least one --grant"));
                    }
                    warn_retired_key_grants(&acl);

                    if let Some(id) = args.bucket_id {
                        let bucket = BucketDoc {
                            id,
                            name: args.name,
                            data_path: args.data_path,
                            acl,
                            owner_uid: None,
                            created_at: Some(s32p_directory::now_unix()),
                            public: None,
                        };
                        admin.upsert_bucket(bucket).await?;
                        println!("ok");
                    } else {
                        let bucket_id =
                            admin.create_bucket(&args.name, &args.data_path, acl).await?;
                        println!("{bucket_id}");
                    }
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    let mut acl = Vec::new();
                    for g in args.grants {
                        acl.push(parse_grant(&g)?);
                    }
                    if acl.is_empty() {
                        return Err(anyhow!("bucket must have at least one --grant"));
                    }
                    warn_retired_key_grants(&acl);

                    let id = args.bucket_id.unwrap_or_else(|| Uuid::new_v4().to_string());
                    let bucket = BucketDoc {
                        id: id.clone(),
                        name: args.name,
                        data_path: args.data_path,
                        acl,
                        owner_uid: None,
                        created_at: Some(s32p_directory::now_unix()),
                        public: None,
                    };
                    yaml_bucket_upsert(&mut doc, bucket);
                    save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    println!("{id}");
                }
            },

            BucketCmd::Rm(args) => match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    admin.delete_bucket(&args.bucket_id).await?;
                    println!("ok");
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    yaml_bucket_delete(&mut doc, args.bucket_id.trim());
                    save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    println!("ok");
                }
            },

            BucketCmd::Ls(args) => {
                let buckets = match backend {
                    Backend::Openbao => openbao_admin(&openbao).await?.list_buckets().await?,
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        load_yaml_or_default(&path)?.buckets
                    }
                };
                if args.orphaned {
                    let found =
                        orphaned_buckets(&buckets, s32p_directory::posix_users::username_for_uid);
                    for (b, owner, why) in &found {
                        println!("{}\t{}\t{}\t{owner}\t{why}", b.id, b.name, b.data_path);
                    }
                    if !found.is_empty() {
                        eprintln!(
                            "{} bucket(s) whose owner this host does not know. The data is \
                             untouched and every grant on it still stands; hand them over with \
                             `bucket set-owner`, or remove them with `bucket rm`.",
                            found.len()
                        );
                    }
                } else if args.public {
                    let published: Vec<&s32p_directory::BucketDoc> =
                        buckets.iter().filter(|b| b.public.is_some()).collect();
                    for b in &published {
                        let public = b.public.as_ref().expect("filtered above");
                        // A fifth column says how the name came about: an
                        // assigned one is guessable, a random one is not.
                        let kind = match &public.assigned_by {
                            Some(by) => format!("assigned by {by}"),
                            None => "random".to_string(),
                        };
                        println!(
                            "{}\t{}\t{}\t{}\tlistable={}\tpublished by {}\t{kind}",
                            b.id,
                            b.name,
                            b.data_path,
                            public.name,
                            public.listable,
                            public.published_by
                        );
                    }
                    if published.is_empty() {
                        eprintln!("no bucket is published for anonymous read");
                    }
                } else {
                    for b in buckets {
                        println!("{}\t{}\t{}", b.id, b.name, b.data_path);
                    }
                }
            }

            BucketCmd::AclSet(args) => match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let mut acl = Vec::new();
                    for g in args.grants {
                        acl.push(parse_grant(&g)?);
                    }
                    if acl.is_empty() {
                        return Err(anyhow!("acl-set requires at least one --grant"));
                    }
                    warn_retired_key_grants(&acl);
                    admin.set_bucket_acl(&args.bucket_id, acl).await?;
                    println!("ok");
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    let mut acl = Vec::new();
                    for g in args.grants {
                        acl.push(parse_grant(&g)?);
                    }
                    if acl.is_empty() {
                        return Err(anyhow!("acl-set requires at least one --grant"));
                    }
                    warn_retired_key_grants(&acl);
                    yaml_bucket_set_acl(&mut doc, args.bucket_id.trim(), acl)?;
                    save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    println!("ok");
                }
            },

            BucketCmd::SetOwner(args) => {
                // `--none` is a value, not the absence of one: clap already
                // guarantees exactly one of the three was given.
                let owner: Option<u32> = if args.none {
                    None
                } else {
                    Some(resolve_uid(args.uid, args.user.as_deref())?)
                };
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin.set_bucket_owner(args.bucket_id.trim(), owner).await?;
                        println!("ok");
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        yaml_bucket_set_owner(&mut doc, args.bucket_id.trim(), owner)?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        println!("ok");
                    }
                }
            }

            BucketCmd::Share(args) => {
                let to = args.to.resolve()?;
                let access = parse_access_level(&args.access)?;
                if let Some(name) = &args.share_as {
                    s32p_directory::validate_bucket_name(name).context("--share-as")?;
                }
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin
                            .share_bucket(args.bucket_id.trim(), to, access, args.share_as.clone())
                            .await?;
                        println!("ok");
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        yaml_bucket_share(
                            &mut doc,
                            args.bucket_id.trim(),
                            to,
                            access,
                            args.share_as.clone(),
                        )?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        println!("ok");
                    }
                }
            }

            BucketCmd::Unshare(args) => {
                let to = args.to.resolve()?;
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        let removed = admin.unshare_bucket(args.bucket_id.trim(), &to).await?;
                        println!("{}", if removed { "ok" } else { "no such grant" });
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let removed = yaml_bucket_unshare(&mut doc, args.bucket_id.trim(), &to)?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        println!("{}", if removed { "ok" } else { "no such grant" });
                    }
                }
            }

            BucketCmd::Publish(args) => {
                let name = args.name.trim().to_string();
                s32p_directory::validate_assigned_public_name(&name)?;
                let by = args
                    .by
                    .clone()
                    .or_else(|| std::env::var("SUDO_USER").ok())
                    .or_else(|| std::env::var("USER").ok())
                    .map(|b| b.trim().to_string())
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| anyhow!("cannot tell who you are; pass --by"))?;
                let listable = match (args.listable, args.no_listable) {
                    (true, _) => Some(true),
                    (_, true) => Some(false),
                    _ => None,
                };
                let bucket_id = args.bucket_id.trim();
                let old = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        let current = admin
                            .get_bucket(bucket_id)
                            .await?
                            .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
                        refuse_ownerless_publication(&current)?;
                        let listable = listable
                            .or(current.public.as_ref().map(|p| p.listable))
                            .unwrap_or(false);
                        admin.set_bucket_public(bucket_id, &name, listable, &by, Some(&by)).await?;
                        current.public.map(|p| p.name)
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let old = yaml_bucket_publish(&mut doc, bucket_id, &name, listable, &by)?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        old
                    }
                };
                println!("{name}");
                eprintln!(
                    "{name} is not a secret address: anyone can guess it. The proxy serves it \
                     within seconds."
                );
                if let Some(old) = old.filter(|o| *o != name) {
                    eprintln!("{}", stale_public_name_note(&old));
                }
            }

            BucketCmd::Unpublish(args) => {
                let bucket_id = args.bucket_id.trim();
                let old = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        let current = admin
                            .get_bucket(bucket_id)
                            .await?
                            .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
                        admin.clear_bucket_public(bucket_id).await?;
                        current.public.map(|p| p.name)
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let b = doc
                            .buckets
                            .iter_mut()
                            .find(|b| b.id == bucket_id)
                            .ok_or_else(|| anyhow!("bucket not found: {bucket_id}"))?;
                        let old = b.public.take().map(|p| p.name);
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        old
                    }
                };
                match old {
                    Some(old) => {
                        println!("ok");
                        eprintln!("{}", stale_public_name_note(&old));
                    }
                    None => println!("not published"),
                }
            }
        },

        Cmd::BrowseRoot(sub) => match sub {
            BrowseRootCmd::Add(args) => {
                let acl = args
                    .grants
                    .iter()
                    .map(|g| parse_browse_grant(g))
                    .collect::<Result<Vec<_>>>()?;
                let id = args.root_id.unwrap_or_else(|| Uuid::new_v4().to_string());
                let root = BrowseRootDoc {
                    id: id.trim().to_string(),
                    name: args.name.trim().to_string(),
                    path: args.path.trim().to_string(),
                    acl,
                    created_at: Some(s32p_directory::now_unix()),
                };
                // Before anything is read: a root that cannot be written costs no
                // directory request.
                validate_browse_root(&root)?;
                let name = root.name.clone();
                let buckets = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin.upsert_browse_root(root).await?;
                        admin.list_buckets().await?
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        yaml_browse_root_upsert(&mut doc, root)?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        doc.buckets
                    }
                };
                warn_browse_name_is_a_bucket_name(&name, &buckets);
                println!("{}", id.trim());
            }

            BrowseRootCmd::Rm(args) => {
                let root_id = args.root_id.trim();
                let removed = match backend {
                    Backend::Openbao => {
                        openbao_admin(&openbao).await?.delete_browse_root(root_id).await?
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let before = doc.browse_roots.len();
                        doc.browse_roots.retain(|r| r.id != root_id);
                        let removed = doc.browse_roots.len() != before;
                        if removed {
                            save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        }
                        removed
                    }
                };
                println!("{}", if removed { "ok" } else { "no such browse root" });
            }

            BrowseRootCmd::Ls => {
                let roots = match backend {
                    Backend::Openbao => openbao_admin(&openbao).await?.list_browse_roots().await?,
                    Backend::Yaml => {
                        load_yaml_or_default(&require_yaml_path(&yaml_path)?)?.browse_roots
                    }
                };
                for root in &roots {
                    println!("{}", browse_root_line(root));
                }
            }

            BrowseRootCmd::Grant(args) => {
                let principal = args.to.resolve()?;
                let grant = parse_browse_grant_level(&args.grant)?;
                let root_id = args.root_id.trim();
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin.grant_browse_root(root_id, principal, grant).await?;
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let mut root = yaml_browse_root(&doc, root_id)?;
                        root.acl = with_browse_grant(
                            &root.acl,
                            principal,
                            grant,
                            s32p_directory::now_unix(),
                        );
                        yaml_browse_root_upsert(&mut doc, root)?;
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    }
                }
                println!("ok");
            }

            BrowseRootCmd::Revoke(args) => {
                let principal = args.from.resolve()?;
                let root_id = args.root_id.trim();
                let removed = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin.revoke_browse_root(root_id, &principal).await?
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let mut root = yaml_browse_root(&doc, root_id)?;
                        match without_browse_grant(&root.acl, &principal) {
                            Some(acl) => {
                                root.acl = acl;
                                yaml_browse_root_upsert(&mut doc, root)?;
                                save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                                true
                            }
                            None => false,
                        }
                    }
                };
                println!("{}", if removed { "ok" } else { "no such grant" });
            }
        },

        Cmd::Alias(cmd) => match cmd {
            AliasCmd::Set(args) => {
                let uid = args.owner.resolve()?;
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        // Refuses an alias on a bucket this user owns: rank 0
                        // beats rank 1, so it could never apply.
                        admin.set_alias(uid, args.bucket_id.trim(), args.name.trim()).await?;
                        println!("ok");
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let bid = args.bucket_id.trim();
                        let name = args.name.trim();
                        s32p_directory::validate_bucket_name(name).context("alias name")?;
                        let bucket = doc
                            .buckets
                            .iter()
                            .find(|b| b.id == bid)
                            .ok_or_else(|| anyhow!("bucket not found: {bid}"))?;
                        if bucket.owner_uid == Some(uid) {
                            return Err(anyhow!(
                                "uid {uid} owns bucket {bid}, so an alias on it would never \
                                 apply: rename the bucket instead"
                            ));
                        }
                        doc.aliases
                            .entry(uid)
                            .or_default()
                            .names
                            .insert(bid.to_string(), name.to_string());
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        println!("ok");
                    }
                }
            }

            AliasCmd::Rm(args) => {
                let uid = args.owner.resolve()?;
                match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        let removed = admin.remove_alias(uid, args.bucket_id.trim()).await?;
                        println!("{}", if removed { "ok" } else { "no such alias" });
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let mut doc = load_yaml_or_default(&path)?;
                        let removed = doc
                            .aliases
                            .get_mut(&uid)
                            .and_then(|d| d.names.remove(args.bucket_id.trim()))
                            .is_some();
                        // Drop the whole entry rather than leaving an empty one,
                        // matching the OpenBao path.
                        if doc.aliases.get(&uid).is_some_and(|d| d.names.is_empty()) {
                            doc.aliases.remove(&uid);
                        }
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                        println!("{}", if removed { "ok" } else { "no such alias" });
                    }
                }
            }

            AliasCmd::Ls(args) => {
                let uid = args.owner.resolve()?;
                let names = match backend {
                    Backend::Openbao => {
                        let admin = openbao_admin(&openbao).await?;
                        admin.get_alias(uid).await?.names
                    }
                    Backend::Yaml => {
                        let path = require_yaml_path(&yaml_path)?;
                        let doc = load_yaml_or_default(&path)?;
                        doc.aliases.get(&uid).map(|d| d.names.clone()).unwrap_or_default()
                    }
                };
                for (bucket_id, name) in names {
                    println!("{bucket_id}\t{name}");
                }
            }
        },

        Cmd::ReindexNames(args) => {
            let buckets = match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    admin.list_buckets().await?
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    load_yaml_or_default(&path)?.buckets
                }
            };

            let dupes = duplicate_names(&buckets);
            for (owner, name, ids) in &dupes {
                let ns = namespace_label(*owner);
                let keeps = &ids[0];
                let losers = ids[1..].join(", ");
                println!("duplicate {name:?} in {ns}: {keeps} keeps the name, shadowed: {losers}");
            }
            // Reported here because this is the directory health check operators
            // run; not counted towards the exit status, since the grants work.
            if let Some(note) = retired_key_grants_note(&buckets) {
                println!("{note}");
            }

            // The claim index only exists in OpenBao. A YAML directory is one
            // file, read whole at startup, and `resolve` derives the same answer
            // from the documents themselves — the duplicate report above is the
            // whole check, and there is nothing to repair.
            let mut unrepaired = false;
            match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let report =
                        admin.reindex_names(&buckets, args.write, args.min_age_secs).await?;

                    for c in &report.stale {
                        let ns = namespace_label(c.owner_uid);
                        let why = match c.reason {
                            StaleReason::Vanished => "its bucket no longer exists",
                            StaleReason::Moved => "its bucket is called something else now",
                        };
                        let verb = if args.write { "removed" } else { "stale" };
                        println!(
                            "{verb} claim {:?} in {ns}: pointed at {} ({why})",
                            c.name, c.bucket_id,
                        );
                    }
                    for (owner, name, bucket_id) in &report.missing {
                        let ns = namespace_label(*owner);
                        let verb = if args.write { "claimed" } else { "missing claim for" };
                        println!("{verb} {name:?} in {ns}: {bucket_id}");
                    }
                    if report.too_young > 0 {
                        println!(
                            "{} claim(s) look stale but are newer than {}s, so they were left \
                             alone: a registration between its two writes looks the same. \
                             Re-run later.",
                            report.too_young, args.min_age_secs
                        );
                    }
                    if args.write {
                        println!("claims written: {}", report.claims_written);
                        println!("claims removed: {}", report.claims_removed);
                    }

                    // On a write run the findings above were repaired; what
                    // remains is a duplicate name, which no repair can settle,
                    // and a claim too young to judge.
                    unrepaired = report.outstanding(args.write);
                }
                Backend::Yaml if args.write => {
                    return Err(anyhow!(
                        "--write is meaningless for the yaml backend: it has no name index. \
                         The report above is the whole check."
                    ));
                }
                Backend::Yaml => {}
            }

            if !dupes.is_empty() || unrepaired {
                // Same convention as `user verify`: a non-zero exit is the
                // monitoring hook.
                std::process::exit(2);
            }
        }

        Cmd::SecretId(sub) => {
            let Backend::Openbao = backend else {
                return Err(anyhow!("secret-id needs --backend openbao"));
            };
            let (admin, mount) = openbao_token_admin(&openbao).await?;
            match sub {
                SecretIdCmd::Ls(args) => {
                    let host = args.hosts.host()?;
                    let roles =
                        if args.role.is_empty() { RoleArg::ALL.to_vec() } else { args.role };
                    for role in roles {
                        let role = role.role_name();
                        let in_use =
                            in_use_accessors(&admin, &mount, role, &args.in_use, false).await?;
                        let mut ids = admin.list_secret_ids(&mount, role).await?;
                        if let Some(host) = &host {
                            ids.retain(|i| secret_id_host(i) == Some(host.as_str()));
                        }
                        if ids.is_empty() {
                            println!("{role}\t(no secret ids)");
                        }
                        for info in &ids {
                            println!("{}", secret_id_line(role, info, in_use.get(&info.accessor)));
                        }
                    }
                }
                SecretIdCmd::Rm(args) => {
                    let role = args.role.role_name();
                    // OpenBao answers an unknown accessor with a 500, so check
                    // first and say which one is wrong.
                    let known: HashSet<String> = admin
                        .list_secret_ids(&mount, role)
                        .await?
                        .into_iter()
                        .map(|i| i.accessor)
                        .collect();
                    if let Some(bad) = args.accessor.iter().find(|a| !known.contains(*a)) {
                        return Err(anyhow!("role {role} has no secret id with accessor {bad}"));
                    }
                    for accessor in &args.accessor {
                        admin.destroy_secret_id(&mount, role, accessor).await?;
                        println!("revoked {role} {accessor}");
                    }
                }
                SecretIdCmd::Prune(args) => {
                    let role = args.role.role_name();
                    if args.in_use.is_empty() && args.keep_newest == 0 {
                        return Err(anyhow!(
                            "prune would revoke every secret id of {role}: name the ones in use \
                             with --in-use, or keep some with --keep-newest"
                        ));
                    }
                    let in_use = in_use_accessors(&admin, &mount, role, &args.in_use, true).await?;
                    let host = args.hosts.host()?;
                    let mut ids = admin.list_secret_ids(&mount, role).await?;
                    let all = ids.len();
                    if let Some(host) = &host {
                        ids.retain(|i| secret_id_host(i) == Some(host.as_str()));
                    }
                    let elsewhere = all - ids.len();
                    // oldest first, so the newest are the tail
                    let newest: HashSet<&str> = ids
                        .iter()
                        .rev()
                        .take(args.keep_newest)
                        .map(|i| i.accessor.as_str())
                        .collect();
                    let mut revoke = Vec::new();
                    for info in &ids {
                        let kept = in_use.get(&info.accessor);
                        if kept.is_some() || newest.contains(info.accessor.as_str()) {
                            println!("keep\t{}", secret_id_line(role, info, kept));
                        } else {
                            revoke.push(info);
                        }
                    }
                    for info in &revoke {
                        if args.write {
                            admin.destroy_secret_id(&mount, role, &info.accessor).await?;
                            println!("revoked\t{}", secret_id_line(role, info, None));
                        } else {
                            println!("revoke\t{}", secret_id_line(role, info, None));
                        }
                    }
                    if let Some(host) = &host {
                        println!(
                            "{elsewhere} secret id(s) of {role} not issued for {host} left alone"
                        );
                    }
                    if !args.write && !revoke.is_empty() {
                        println!("{} secret id(s) would be revoked; --write revokes", revoke.len());
                        std::process::exit(2);
                    }
                }
            }
        }

        Cmd::ReindexKeys(args) => {
            // Self-service keys need OpenBao (companion §10.2), and so does their
            // index: a yaml directory is one file with nothing to keep in step.
            let Backend::Openbao = backend else {
                return Err(anyhow!(
                    "reindex-keys needs --backend openbao: a yaml directory has no key index"
                ));
            };
            let admin = openbao_admin(&openbao).await?;
            let users = admin.list_users().await?;
            let report = admin.reindex_keys(&users, args.write, args.min_age_secs).await?;

            for e in &report.stale {
                let why = match e.reason {
                    StaleKeyReason::Vanished => "no key by that name exists".to_string(),
                    StaleKeyReason::OtherUid(uid) => format!("the key belongs to uid {uid}"),
                };
                let verb = if args.write { "removed" } else { "stale" };
                println!("{verb} entry {} in the key index of uid {}: {why}", e.access_key, e.uid);
            }
            for (uid, access_key) in &report.missing {
                let verb = if args.write { "indexed" } else { "missing from the key index:" };
                println!("{verb} {access_key} (uid {uid})");
            }
            if report.too_young > 0 {
                println!(
                    "{} entr(ies) look stale but their index was written within {}s, so they were \
                     left alone: a key being created looks the same. Re-run later.",
                    report.too_young, args.min_age_secs
                );
            }
            if args.write {
                println!("entries written: {}", report.entries_written);
                println!("entries removed: {}", report.entries_removed);
            }
            // A write run exits non-zero for what it left behind — an entry in
            // an index written within the grace period, which it could not tell
            // from a key being created. Anything else it found it repaired, or
            // raised. Same convention as `user verify`: a non-zero exit is the
            // monitoring hook, and a repair run that says nothing is left must
            // mean it.
            if report.outstanding(args.write) {
                std::process::exit(2);
            }
        }

        Cmd::ConvertKeyGrants(args) => {
            let grants: usize = match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let users = admin.list_users().await?;
                    let aliases = admin.list_aliases().await?;
                    let uid_of = uids_by_access_key(&users);
                    let keys_of = access_keys_by_uid(&users);
                    let listing = admin.list_buckets().await?;
                    let planned: Vec<ConvertedBucket> = listing
                        .iter()
                        .filter_map(|b| {
                            convert_bucket_key_grants(&uid_of, b)
                                .map(|(acl, changes)| (b.clone(), acl, changes))
                        })
                        .collect();
                    let views = person_views(&users, &aliases, &converted_uids(&planned))?;

                    let converted = if args.write {
                        let mut written = Vec::new();
                        for (listed, _, _) in &planned {
                            // Converted again from the stored document, not from
                            // the listing: listing a large directory takes a while,
                            // and a grant made since would be replaced by the
                            // listed ACL. The write is conditional on the version
                            // converted, and converted again if it lost a race.
                            //
                            // Through the ordinary bucket write, which moves the
                            // bucket from the access-key index to the uid index: a
                            // converted grant left out of the index is stored and
                            // never found.
                            let mut done = None;
                            admin
                                .modify_bucket(&listed.id, |current| {
                                    done = convert_bucket_key_grants(&uid_of, current)
                                        .map(|(acl, changes)| (current.clone(), acl, changes));
                                    let Some((_, acl, _)) = &done else {
                                        return Ok(false); // converted since the listing
                                    };
                                    current.acl = acl.clone();
                                    Ok(true)
                                })
                                .await?;
                            // `None` too if it was deleted since the listing.
                            let Some((current, acl, changes)) = done else {
                                continue;
                            };
                            // After the write, so a failure part-way leaves no line
                            // claiming a conversion that did not happen.
                            print_key_grant_changes(&current, &acl, &changes, &keys_of, true);
                            written.push((current, acl, changes));
                        }
                        written
                    } else {
                        for (bucket, acl, changes) in &planned {
                            print_key_grant_changes(bucket, acl, changes, &keys_of, false);
                        }
                        planned
                    };

                    let (before, after) = before_and_after(&listing, &converted);
                    print_name_changes(
                        &conversion_name_changes(&views, &before, &after),
                        args.write,
                    );
                    converted.iter().map(|(_, _, changes)| changes.len()).sum()
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    let users = doc.users.clone();
                    let uid_of = uids_by_access_key(&users);
                    let keys_of = access_keys_by_uid(&users);
                    let converted: Vec<ConvertedBucket> = doc
                        .buckets
                        .iter()
                        .filter_map(|b| {
                            convert_bucket_key_grants(&uid_of, b)
                                .map(|(acl, changes)| (b.clone(), acl, changes))
                        })
                        .collect();
                    let views = person_views(&users, &doc.aliases, &converted_uids(&converted))?;
                    let (before, after) = before_and_after(&doc.buckets, &converted);

                    if args.write && !converted.is_empty() {
                        for (bucket, acl, _) in &converted {
                            yaml_bucket_set_acl(&mut doc, &bucket.id, acl.clone())?;
                        }
                        save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    }
                    // After the save, so a failed save leaves no line claiming a
                    // change.
                    for (bucket, acl, changes) in &converted {
                        print_key_grant_changes(bucket, acl, changes, &keys_of, args.write);
                    }
                    print_name_changes(
                        &conversion_name_changes(&views, &before, &after),
                        args.write,
                    );
                    converted.iter().map(|(_, _, changes)| changes.len()).sum()
                }
            };

            if grants == 0 {
                println!("no access-key grants");
            } else if args.write {
                println!("{grants} access-key grant(s) converted or removed");
            } else {
                println!("{grants} access-key grant(s); --write converts them");
                // Same convention as `reindex-names`: a finding is exit 2.
                std::process::exit(2);
            }
        }

        Cmd::ImportYaml(args) => match backend {
            Backend::Openbao => {
                let text = std::fs::read_to_string(&args.yaml)
                    .with_context(|| format!("read {}", args.yaml.display()))?;
                warn_retired_key_grants(
                    parse_directory_yaml_str(&text)?.buckets.iter().flat_map(|b| &b.acl),
                );
                let admin = openbao_admin(&openbao).await?;
                admin.import_yaml_file(args.yaml.to_str().unwrap(), !args.merge).await?;
                println!("ok");
            }
            Backend::Yaml => {
                let dst = require_yaml_path(&yaml_path)?;
                let src_text = std::fs::read_to_string(&args.yaml)
                    .with_context(|| format!("read {}", args.yaml.display()))?;
                let imported = parse_directory_yaml_str(&src_text)?;
                warn_retired_key_grants(imported.buckets.iter().flat_map(|b| &b.acl));

                if !args.merge {
                    // Refused as the OpenBao import refuses it, rather than written
                    // for the loader to settle.
                    check_browse_names_unique(&imported.browse_roots)
                        .context("the imported directory would not be resolvable")?;
                    save_directory_yaml_file(dst.to_str().unwrap(), &imported)?;
                } else {
                    // merge: users by access_key, buckets and browse roots by id
                    let mut cur = load_yaml_or_default(&dst)?;
                    for u in imported.users {
                        yaml_user_upsert(&mut cur, u);
                    }
                    for b in imported.buckets {
                        yaml_bucket_upsert(&mut cur, b);
                    }
                    // Upserted one by one, each against the names already in the
                    // file, so a merge that swaps two roots' names is refused here;
                    // `import-yaml` without `--merge` takes it.
                    for r in imported.browse_roots {
                        yaml_browse_root_upsert(&mut cur, r)?;
                    }
                    save_directory_yaml_file(dst.to_str().unwrap(), &cur)?;
                }

                println!("ok");
            }
        },

        Cmd::ImportVersityIam(args) => {
            use s32p_admin::versity_iam::{
                ImportFilter, parse_versity_iam_file, versity_iam_to_user_docs,
            };

            let filter = ImportFilter {
                include: if args.include.is_empty() {
                    None
                } else {
                    Some(args.include.iter().cloned().collect())
                },
                exclude: if args.exclude.is_empty() {
                    None
                } else {
                    Some(args.exclude.iter().cloned().collect())
                },
            };
            let on_missing = args.on_missing_user.into();

            match backend {
                Backend::Openbao => {
                    let admin = openbao_admin(&openbao).await?;
                    let report = admin
                        .import_versity_iam_file(args.json.to_str().unwrap(), &filter, on_missing)
                        .await?;
                    print_versity_report(&report);
                }
                Backend::Yaml => {
                    let path = require_yaml_path(&yaml_path)?;
                    let mut doc = load_yaml_or_default(&path)?;
                    let file = parse_versity_iam_file(args.json.to_str().unwrap())?;
                    let (users, report) = versity_iam_to_user_docs(&file, &filter, on_missing)?;
                    for u in users {
                        yaml_user_upsert(&mut doc, u);
                    }
                    save_directory_yaml_file(path.to_str().unwrap(), &doc)?;
                    print_versity_report(&report);
                }
            }
        }

        Cmd::ExportYaml(args) => match backend {
            Backend::Openbao => {
                let admin = openbao_admin(&openbao).await?;
                admin.export_yaml_file(args.yaml.to_str().unwrap()).await?;
                println!("ok");
            }
            Backend::Yaml => {
                let src = require_yaml_path(&yaml_path)?;
                let doc = load_yaml_or_default(&src)?;
                let text = render_directory_yaml_string(&doc)?;
                write_secret_file(&args.yaml, &text)?;
                println!("ok");
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use s32p_directory::posix_users::PosixIds;

    use super::*;

    #[test]
    fn a_bare_address_is_bound_as_a_single_host() {
        assert_eq!(validate_cidr("10.1.2.3").unwrap(), "10.1.2.3/32");
        assert_eq!(validate_cidr(" 2001:db8::1 ").unwrap(), "2001:db8::1/128");
        assert_eq!(validate_cidr("10.0.0.0/8").unwrap(), "10.0.0.0/8");
        assert!(validate_cidr("10.0.0.300").is_err());
        assert!(validate_cidr("s3.example.org").is_err());
    }

    #[derive(Parser)]
    struct SetupOnly {
        #[command(flatten)]
        args: SetupArgs,
    }

    fn setup_args(argv: &[&str]) -> SetupArgs {
        let mut full = vec!["setup"];
        full.extend_from_slice(argv);
        SetupOnly::try_parse_from(full).unwrap().args
    }

    #[test]
    fn setup_without_role_sets_up_all_three() {
        assert_eq!(setup_args(&[]).roles(), SetupRoles::ALL);
        let only = setup_args(&["--role", "proxy", "--role", "admind"]).roles();
        assert!(only.proxy && !only.admin && only.admind);
    }

    #[test]
    fn an_option_for_a_role_left_out_is_refused() {
        let a = setup_args(&["--role", "proxy", "--admin-cidr", "10.0.0.1"]);
        let err = a.role_cidrs(a.roles()).unwrap_err().to_string();
        assert!(err.contains("--admin-cidr"), "{err}");

        let a = setup_args(&["--role", "proxy", "--admind-secret-id-file", "/x"]);
        let err = a.role_files(a.roles(), &ConfigFiles::default(), None).unwrap_err().to_string();
        assert!(err.contains("--admind-secret-id-file"), "{err}");

        // --cidr is for the roles being set up, so it is no error here
        let a = setup_args(&["--role", "proxy", "--cidr", "10.0.0.1"]);
        let c = a.role_cidrs(a.roles()).unwrap();
        assert!(c.proxy.is_some() && c.admin.is_none() && c.admind.is_none());
    }

    #[test]
    fn file_names_come_from_the_options_then_the_configs() {
        let config = ConfigFiles {
            proxy_role_id:   Some("/etc/s32p/proxy_role_id".into()),
            proxy_secret_id: Some("/etc/s32p/proxy_secret_id".into()),
            admin_role_id:   Some("/etc/s32p/admin_role_id".into()),
            admin_secret_id: Some("/etc/s32p/admin_secret_id".into()),
        };
        let admind = AdmindOpenBaoFiles {
            address:        "https://bao".into(),
            approle_mount:  None,
            role_id_file:   "/etc/s32p/admind_role_id".into(),
            secret_id_file: "/etc/s32p/admind_secret_id".into(),
            kv_mount:       "secret".into(),
            prefix:         "s32p".into(),
        };
        let a = setup_args(&["--proxy-secret-id-file", "/tmp/override"]);
        let f = a.role_files(a.roles(), &config, Some(&admind)).unwrap();
        assert_eq!(f.proxy.0.as_deref(), Some(Path::new("/etc/s32p/proxy_role_id")));
        assert_eq!(f.proxy.1.as_deref(), Some(Path::new("/tmp/override")));
        assert_eq!(f.admind.1.as_deref(), Some(Path::new("/etc/s32p/admind_secret_id")));

        // a role left out writes nothing, whatever the config names
        let a = setup_args(&["--role", "admind"]);
        let f = a.role_files(a.roles(), &config, Some(&admind)).unwrap();
        assert_eq!(f.proxy, (None, None));
        assert_eq!(f.admin, (None, None));
        assert!(f.admind.0.is_some());
    }

    #[test]
    fn an_admind_config_for_another_directory_is_refused() {
        let dir = std::env::temp_dir().join(format!("s32p-ctl-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("admind.yaml");
        std::fs::write(
            &path,
            "bind: 0.0.0.0:8081\nopenbao:\n  address: https://bao:8200/\n  role_id_file: /r\n  \
             secret_id_file: /s\n  kv_mount: secret\n  prefix: other\n",
        )
        .unwrap();
        let err = read_admind_config(&path, "https://bao:8200", "approle", "secret", "s32p")
            .unwrap_err()
            .to_string();
        assert!(err.contains("openbao.prefix"), "{err}");

        // the same with the prefix setup uses is accepted; the trailing slash
        // on the address does not count
        let ok =
            read_admind_config(&path, "https://bao:8200", "approle", "secret", "other").unwrap();
        assert_eq!(ok.secret_id_file, Path::new("/s"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_role_takes_its_own_binding_before_the_common_one() {
        let args = SetupOnly::try_parse_from([
            "setup",
            "--cidr",
            "10.0.0.5",
            "--admin-cidr",
            "192.0.2.0/24,192.0.2.77",
        ])
        .unwrap()
        .args;
        let c = args.role_cidrs(args.roles()).unwrap();
        assert_eq!(c.proxy.as_deref(), Some(&["10.0.0.5/32".to_string()][..]));
        assert_eq!(c.admind, c.proxy);
        assert_eq!(
            c.admin.as_deref(),
            Some(&["192.0.2.0/24".to_string(), "192.0.2.77/32".to_string()][..])
        );

        let none = SetupOnly::try_parse_from(["setup"]).unwrap().args;
        let none = none.role_cidrs(none.roles()).unwrap();
        assert!(none.proxy.is_none() && none.admin.is_none() && none.admind.is_none());
    }

    /* ------------------- names a key-grant conversion changes ------------------- */

    fn bucket(id: &str, name: &str, acl: Vec<AclEntry>) -> BucketDoc {
        BucketDoc {
            id: id.into(),
            name: name.into(),
            data_path: format!("/{id}"),
            acl,
            owner_uid: None,
            created_at: None,
            public: None,
        }
    }

    fn grant(principal: Principal, created_at: i64, share_as: Option<&str>) -> AclEntry {
        AclEntry {
            principal,
            access: AccessLevel::ReadOnly,
            share_as: share_as.map(str::to_string),
            created_at: Some(created_at),
        }
    }

    fn key(access_key: &str) -> Principal {
        Principal::AccessKey { access_key: access_key.into() }
    }

    /// `k1` and `k2` are the keys of uid 1000; with the admin API's view, the
    /// three views of that person. No groups, no aliases.
    fn views_of_1000() -> Vec<PersonView> {
        let view = |label: &str, access_key: Option<&str>| PersonView {
            uid:        1000,
            label:      label.to_string(),
            access_key: access_key.map(str::to_string),
            groups:     HashSet::new(),
            aliases:    BTreeMap::new(),
            scope:      None,
        };
        vec![view("key k1", Some("k1")), view("key k2", Some("k2")), view("admin API", None)]
    }

    /// `buckets` with their key grants converted, as `convert-key-grants` does.
    fn converted(buckets: &[BucketDoc]) -> Vec<BucketDoc> {
        let uid_of = |k: &str| k.starts_with('k').then_some(1000);
        buckets
            .iter()
            .map(|b| BucketDoc { acl: convert_access_key_grants(&b.acl, uid_of).0, ..b.clone() })
            .collect()
    }

    #[test]
    fn a_name_an_older_converted_grant_takes_is_reported_for_the_views_that_lose_it() {
        // `data` names `x` through the person's grant (500). Only `k1` holds the
        // older grant (100) sharing `y` as `data`, so only `k1` sees `y` there.
        // Converted, that grant reaches `k2` and the admin API as well.
        let before = vec![
            bucket("x", "data", vec![grant(Principal::Uid { uid: 1000 }, 500, None)]),
            bucket("y", "taker", vec![grant(key("k1"), 100, Some("data"))]),
        ];
        assert_eq!(
            conversion_name_changes(&views_of_1000(), &before, &converted(&before)),
            vec![(
                1000,
                NameChange::Moved {
                    name:       "data".into(),
                    from:       "x".into(),
                    to:         "y".into(),
                    from_shown: Shown::InConflicts,
                },
                vec!["key k2".to_string(), "admin API".to_string()],
            )]
        );
    }

    #[test]
    fn a_bucket_a_merge_renames_is_reported() {
        // The person's unnamed grant shows `b` as `canonical`; `k1`'s named grant
        // shows it as `key-name`, and a named grant outranks an unnamed one. So
        // once they merge, `key-name` is the name for everyone.
        let before = vec![bucket(
            "b",
            "canonical",
            vec![
                grant(Principal::Uid { uid: 1000 }, 5, None),
                grant(key("k1"), 5, Some("key-name")),
            ],
        )];
        assert_eq!(
            conversion_name_changes(&views_of_1000(), &before, &converted(&before)),
            vec![(
                1000,
                NameChange::Renamed {
                    bucket: "b".into(),
                    from:   "canonical".into(),
                    to:     "key-name".into(),
                },
                vec!["key k2".to_string(), "admin API".to_string()],
            )]
        );
    }

    #[test]
    fn a_conversion_that_only_widens_changes_no_name() {
        let before = vec![
            bucket("x", "data", vec![grant(Principal::Uid { uid: 1000 }, 5, None)]),
            bucket("y", "other", vec![grant(key("k1"), 1, None)]),
        ];
        assert!(conversion_name_changes(&views_of_1000(), &before, &converted(&before)).is_empty());
    }

    #[test]
    fn before_and_after_swap_in_the_converted_buckets_only() {
        let listing = vec![
            bucket("a", "a-name", vec![grant(key("k1"), 1, None)]),
            bucket("b", "b-name", vec![]),
        ];
        // `a` as re-read before its write, with a grant made since the listing.
        let reread = bucket(
            "a",
            "a-name",
            vec![grant(key("k1"), 1, None), grant(Principal::Uid { uid: 7 }, 2, None)],
        );
        let new_acl = vec![grant(Principal::Uid { uid: 1000 }, 1, None)];
        let (before, after) =
            before_and_after(&listing, &[(reread.clone(), new_acl.clone(), vec![])]);

        // Each bucket as its id and the principals of its ACL.
        let shape = |buckets: &[BucketDoc]| -> Vec<(String, Vec<Principal>)> {
            buckets
                .iter()
                .map(|b| (b.id.clone(), b.acl.iter().map(|e| e.principal.clone()).collect()))
                .collect()
        };
        assert_eq!(shape(&before), shape(&[reread.clone(), listing[1].clone()]));
        assert_eq!(
            shape(&after),
            shape(&[BucketDoc { acl: new_acl, ..reread }, listing[1].clone()])
        );
    }

    /* ------------------- browse roots ------------------- */

    fn browse_root(id: &str, name: &str, acl: Vec<BrowseAclEntry>) -> BrowseRootDoc {
        BrowseRootDoc {
            id: id.into(),
            name: name.into(),
            path: format!("/{id}"),
            acl,
            created_at: Some(1),
        }
    }

    #[test]
    fn a_bucket_is_orphaned_when_its_owner_is_gone_and_not_when_nss_is_down() {
        let bucket = |id: &str, owner: Option<u32>| BucketDoc {
            id:         id.into(),
            name:       id.into(),
            data_path:  format!("/srv/{id}"),
            acl:        vec![],
            owner_uid:  owner,
            created_at: None,
            public:     None,
        };
        let buckets =
            [bucket("mine", Some(1000)), bucket("gone", Some(4242)), bucket("operators", None)];

        // 1000 resolves, 4242 does not, and an operator-managed bucket has no
        // owner to lose.
        let found =
            orphaned_buckets(&buckets, |uid| Ok((uid == 1000).then(|| "alice".to_string())));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].0.id.as_str(), found[0].1, found[0].2), ("gone", 4242, "unknown_uid"));

        // A resolver that cannot answer is reported as such, not as a departure:
        // the two need different actions and only one is about the bucket.
        let down = orphaned_buckets(&buckets, |_| Err(anyhow!("nss is not answering")));
        assert_eq!(down.len(), 2, "both owned buckets, and neither as unknown_uid");
        assert!(down.iter().all(|(_, _, why)| *why == "error"), "{down:?}");
    }

    fn physics(grant: BrowseGrant, created_at: i64) -> BrowseAclEntry {
        BrowseAclEntry {
            principal: Principal::GroupName { name: "physics".into() },
            grant,
            created_at: Some(created_at),
        }
    }

    #[test]
    fn a_browse_grant_names_a_group_or_a_uid_and_what_it_allows() {
        let e = parse_browse_grant("group:physics:browse_register").unwrap();
        assert_eq!(e.principal, Principal::GroupName { name: "physics".into() });
        assert_eq!(e.grant, BrowseGrant::BrowseRegister);
        assert_eq!(parse_browse_grant("uid:1000:browse").unwrap().grant, BrowseGrant::Browse);

        let refused = parse_browse_grant("ak:alice:browse").unwrap_err().to_string();
        assert!(refused.contains("cannot be granted to an access key"), "{refused}");
        for bad in [
            "group:physics:read_write",
            "group:physics",
            "uid:x:browse",
            "group:physics:browse:extra",
            "group:*:browse",
        ] {
            assert!(parse_browse_grant(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_yaml_browse_root_name_is_one_roots_and_a_rewrite_keeps_the_dates() {
        let mut doc = DirectoryFileV1 {
            version:      1,
            users:        vec![],
            buckets:      vec![],
            browse_roots: vec![],
            aliases:      Default::default(),
        };
        let first = browse_root("r1", "scratch", vec![physics(BrowseGrant::Browse, 5)]);
        yaml_browse_root_upsert(&mut doc, first).unwrap();
        let refused = yaml_browse_root_upsert(&mut doc, browse_root("r2", "scratch", vec![]));
        let shown = refused.unwrap_err().to_string();
        assert!(shown.contains("already used by browse root r1"), "{shown}");

        // Written again later, with a wider grant.
        let again = BrowseRootDoc {
            created_at: Some(900),
            ..browse_root("r1", "scratch", vec![physics(BrowseGrant::BrowseRegister, 900)])
        };
        yaml_browse_root_upsert(&mut doc, again).unwrap();
        let [stored] = doc.browse_roots.as_slice() else { panic!("{:?}", doc.browse_roots) };
        assert_eq!(stored.created_at, Some(1), "the root keeps its date");
        assert_eq!(stored.acl, [physics(BrowseGrant::BrowseRegister, 5)], "and its grant too");
    }

    fn doc() -> UserDoc {
        UserDoc {
            last_used_at: None,
            access_key:   "alice".into(),
            secret_key:   "s3cr3t".into(),
            username:     "alice".into(),
            uid:          1001,
            gid:          2002,
            kind:         KeyKind::LongTerm,
            created_at:   Some(1_700_000_000),
            rotated_at:   None,
            scope:        None,
            disabled_at:  None,
        }
    }
    fn edit(username: Option<&str>, uid: Option<u32>, gid: Option<u32>) -> UserEditArgs {
        UserEditArgs {
            access_key: "alice".into(),
            username: username.map(str::to_string),
            uid,
            gid,
            force: false,
        }
    }
    /// Fake passwd: only `alice.smith` exists, as 1001/3003.
    fn passwd(name: &str) -> Result<Option<PosixIds>> {
        Ok((name == "alice.smith").then_some(PosixIds { uid: 1001, gid: 3003 }))
    }
    fn fields(changes: &[FieldChange]) -> Vec<&str> {
        changes.iter().map(|c| c.field).collect()
    }

    #[test]
    fn edit_requires_at_least_one_field() {
        assert!(apply_user_edit(doc(), &edit(None, None, None), passwd).is_err());
    }

    #[test]
    fn edit_gid_only_touches_gid_and_keeps_secret() {
        let (u, ch) = apply_user_edit(doc(), &edit(None, None, Some(4004)), passwd).unwrap();
        assert_eq!(fields(&ch), vec!["gid"]);
        assert_eq!((u.uid, u.gid), (1001, 4004));
        assert_eq!(u.secret_key, "s3cr3t");
        assert_eq!(u.access_key, "alice");
    }

    #[test]
    fn rename_rederives_ids_from_passwd_when_not_pinned() {
        let (u, ch) =
            apply_user_edit(doc(), &edit(Some("Alice.Smith"), None, None), passwd).unwrap();
        assert_eq!(u.username, "alice.smith", "lower-cased like user add");
        assert_eq!(
            fields(&ch),
            vec!["username", "gid"],
            "uid unchanged at 1001, gid followed passwd"
        );
        assert_eq!(u.gid, 3003);
    }

    #[test]
    fn explicit_ids_win_over_passwd() {
        let (u, ch) =
            apply_user_edit(doc(), &edit(Some("alice.smith"), Some(7), Some(8)), passwd).unwrap();
        assert_eq!(fields(&ch), vec!["username", "uid", "gid"]);
        assert_eq!((u.uid, u.gid), (7, 8));
    }

    #[test]
    fn rename_to_unknown_name_keeps_stored_ids() {
        // Not refused here — the caller's passwd check (needs --force) decides.
        let (u, ch) = apply_user_edit(doc(), &edit(Some("ghost"), None, None), passwd).unwrap();
        assert_eq!(fields(&ch), vec!["username"]);
        assert_eq!((u.uid, u.gid), (1001, 2002));
    }

    #[test]
    fn same_values_are_a_no_op() {
        let (_, ch) =
            apply_user_edit(doc(), &edit(Some("alice"), Some(1001), Some(2002)), passwd).unwrap();
        assert!(ch.is_empty());
    }

    fn args(username: &str) -> UserAddArgs {
        UserAddArgs {
            username:   username.to_string(),
            access_key: None,
            secret_key: None,
            // Supplied so the resolution path under test never depends on the
            // build host's passwd database.
            uid:        Some(1001),
            gid:        Some(2002),
            service:    false,
            long_term:  false,
        }
    }

    #[test]
    fn a_new_key_is_dated_and_a_persons_unless_it_is_a_service() {
        let before = s32p_directory::now_unix();
        let (user, _) = resolve_user_add(args("alice")).expect("resolve");
        assert_eq!(user.kind, KeyKind::LongTerm);
        assert!(user.created_at.is_some_and(|at| at >= before), "{:?}", user.created_at);
        assert_eq!(user.rotated_at, None);

        let (service, _) =
            resolve_user_add(UserAddArgs { service: true, ..args("webui") }).expect("resolve");
        assert_eq!(service.kind, KeyKind::Service);
    }

    #[test]
    fn a_temporary_keys_shape_names_no_key() {
        let asia = format!("ASIA{}", "A".repeat(16));
        let refused = resolve_user_add(UserAddArgs { access_key: Some(asia), ..args("alice") });
        let shown = format!("{:#}", refused.unwrap_err());
        assert!(shown.contains("temporary key"), "{shown}");
    }

    #[test]
    fn a_key_added_again_keeps_its_kind_unless_told() {
        let stored =
            UserDoc { kind: KeyKind::Service, ..resolve_user_add(args("webui")).unwrap().0 };

        let (mut again, _) = resolve_user_add(args("webui")).expect("resolve");
        keep_kind(&mut again, false, Some(&stored));
        assert_eq!(again.kind, KeyKind::Service, "re-adding a service credential");

        let (mut told, _) =
            resolve_user_add(UserAddArgs { long_term: true, ..args("webui") }).expect("resolve");
        keep_kind(&mut told, true, Some(&stored));
        assert_eq!(told.kind, KeyKind::LongTerm, "--long-term");

        let (mut new, _) = resolve_user_add(args("alice")).expect("resolve");
        keep_kind(&mut new, false, None);
        assert_eq!(new.kind, KeyKind::LongTerm, "a new key");
    }

    #[test]
    fn a_yaml_key_added_again_keeps_what_an_openbao_one_keeps() {
        let (mut stored, _) = resolve_user_add(args("alice")).expect("resolve");
        stored.created_at = Some(1_600_000_000);
        stored.scope = Some(vec!["b-1".into()]);
        let mut doc = DirectoryFileV1 {
            version:      1,
            users:        vec![stored.clone()],
            buckets:      vec![],
            browse_roots: vec![],
            aliases:      Default::default(),
        };

        // A fresh secret, as `user add` without --secret-key generates.
        let (again, _) = resolve_user_add(args("alice")).expect("resolve");
        yaml_user_upsert(&mut doc, again.clone());

        let [written] = doc.users.as_slice() else { panic!("{:?}", doc.users) };
        assert_eq!(written.secret_key, again.secret_key);
        assert_eq!(written.created_at, stored.created_at, "created once");
        assert_eq!(written.scope, stored.scope, "not widened");
        assert!(written.rotated_at.is_some(), "a new secret is a rotation");
    }

    #[test]
    fn username_only_derives_access_key_and_secret() {
        let (user, generated) = resolve_user_add(args("alice")).expect("resolve");

        assert_eq!(user.username, "alice");
        assert_eq!(user.access_key, "alice");
        assert_eq!(generated.as_deref(), Some(user.secret_key.as_str()));
        assert_eq!(user.secret_key.len(), 43); // 32 bytes, URL-safe base64, no pad
    }

    #[test]
    fn user_name_and_derived_access_key_are_lower_cased() {
        let (user, _) = resolve_user_add(args("Robert.Redl")).expect("resolve");

        assert_eq!(user.username, "robert.redl");
        assert_eq!(user.access_key, "robert.redl");
    }

    /// SigV4 compares access keys byte-for-byte against what the client sends,
    /// so an explicitly named one is stored exactly as typed.
    #[test]
    fn explicit_access_key_keeps_its_case() {
        let (user, _) = resolve_user_add(UserAddArgs {
            access_key: Some("TESTACCESSKEY123".into()),
            ..args("Alice")
        })
        .expect("resolve");

        assert_eq!(user.username, "alice");
        assert_eq!(user.access_key, "TESTACCESSKEY123");
    }

    #[test]
    fn explicit_secret_key_is_kept_and_not_reported_as_generated() {
        let (user, generated) =
            resolve_user_add(UserAddArgs { secret_key: Some("sekrit".into()), ..args("alice") })
                .expect("resolve");

        assert_eq!(user.secret_key, "sekrit");
        assert_eq!(generated, None);
    }

    #[test]
    fn two_generated_secrets_differ() {
        let (a, _) = resolve_user_add(args("alice")).expect("resolve");
        let (b, _) = resolve_user_add(args("alice")).expect("resolve");
        assert_ne!(a.secret_key, b.secret_key);
    }

    /// A user name that cannot be a valid access key must fail at creation
    /// rather than produce a user no ACL grant could ever name.
    #[test]
    fn user_name_that_is_not_a_valid_access_key_is_rejected() {
        assert!(resolve_user_add(args("foo/bar")).is_err());
        assert!(resolve_user_add(args("")).is_err());
    }
}
