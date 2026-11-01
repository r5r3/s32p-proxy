//! `s32p-admind` — the admin HTTP service.
//!
//! A separate process from the proxy, unprivileged, holding the OpenBao **write**
//! role that the proxy deliberately does not have (companion §10.8). It listens
//! on its own TLS socket (§8.1); it has no plaintext listener and no option to
//! ask for one.

mod aliases;
mod api;
mod audit;
mod auth;
mod authorize;
mod browse;
mod buckets;
mod config;
mod credentials;
mod deprovision;
mod directory_search;
mod host_pin;
mod keys;
mod ldap;
mod login;
mod provider;
mod proxy_channel;
mod public;
mod ratelimit;
mod recipients;
mod registration;
mod s3;
mod server;
mod shares;
mod sharing;
mod source_filter;
#[cfg(any(test, feature = "static-auth"))]
mod static_users;
mod tls;
mod tokens;

#[cfg(test)]
mod client_tests;

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use clap::Parser;
use config::AdmindConfig;
use s32p_admin::OpenBaoAdmin;
use s32p_directory::openbao::OpenBaoDirectory;
use source_filter::SourceFilter;

#[derive(Parser, Debug)]
#[command(name = "s32p-admind", about = "s32p admin HTTP service")]
struct Args {
    #[arg(long, default_value = "/etc/s32p/admind.yaml")]
    config: std::path::PathBuf,
}

/// Install the process-level rustls crypto provider.
///
/// **Must happen before any rustls use.** Both `ring` and `aws-lc-rs` end up
/// linked into a workspace build — pingora brings one, this workspace's `rustls`
/// feature the other — so rustls finds no unambiguous default and *panics* when
/// a `ServerConfig` is built. At runtime, on the first TLS setup, not at compile
/// time. The proxy installs a provider in its own `main` for the same reason.
///
/// This is also why `cargo build -p s32p-admind` and `cargo build --workspace`
/// produce behaviourally different binaries: built alone, this crate links only
/// `aws-lc-rs` and rustls picks it without help. The shipped binary is the
/// workspace one, so it is the one that has to be right.
///
/// rustls's default suite order is used as-is, and that is a deliberate
/// difference from the proxy. The proxy reorders suites to put AES-128 first,
/// which is a **throughput** choice for a process moving bulk object data. This
/// service moves small JSON documents at human request rates, so it has nothing
/// to gain from the weaker-but-faster preference and keeps the stronger default.
fn install_crypto_provider() -> bool {
    rustls::crypto::aws_lc_rs::default_provider().install_default().is_ok()
}

fn main() -> Result<()> {
    // Stays first: everything else here that speaks TLS reads the process-level
    // provider rather than installing its own.
    let provider_installed = install_crypto_provider();

    // Capture the local UTC offset before tokio starts its worker threads —
    // `time` refuses to determine it once other threads exist.
    let timer = tracing_subscriber::fmt::time::OffsetTime::local_rfc_3339().unwrap_or_else(|_| {
        tracing_subscriber::fmt::time::OffsetTime::new(
            time::UtcOffset::UTC,
            time::format_description::well_known::Rfc3339,
        )
    });
    tracing_subscriber::fmt()
        .with_timer(timer)
        // The systemd unit appends stderr to a file, where colour codes are
        // noise that every grep and log shipper then has to strip.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if !provider_installed {
        // Only reachable if something in-process got there first. Reported after
        // the subscriber exists, since a warning before that goes nowhere.
        tracing::warn!("a rustls CryptoProvider was already installed; using that one");
    }

    let args = Args::parse();
    let cfg = AdmindConfig::load(&args.config)?;

    // Everything that can be refused before the socket opens, is. An operator
    // finding out about an unreadable secret id on the first request has an
    // outage with no obvious cause.
    cfg.check_secret_files()?;
    let tls = tls::server_config(&cfg.tls)?;
    let directory = open_directory(&cfg.openbao)?;
    let key_store = open_key_store(&cfg.openbao)?;
    let sources = SourceFilter::new(cfg.allowed_source_cidrs.clone());
    let names = host_pin::ServerNames::new(&cfg.server_names)?;
    let portal_tokens = Arc::new(tokens::PortalTokens::new(&cfg.auth.portal_tokens));
    let login_provider = open_login_provider(&cfg)?;
    let recipients = open_recipients(&cfg)?;
    if login_provider.is_none() {
        tracing::info!("no login provider is configured: POST /v1/auth/login is not served");
    }

    if cfg.allowed_source_cidrs.is_empty() {
        tracing::warn!(
            "allowed_source_cidrs is empty: every source that can reach {} may attempt a \
             request. This is defence in depth, not authentication — every request is still \
             authenticated per user — but it is worth setting.",
            cfg.bind
        );
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind(cfg.bind)
                .await
                .with_context(|| format!("bind {}", cfg.bind))?;

            tracing::info!(
                bind = %cfg.bind,
                source_filter = cfg.allowed_source_cidrs.len(),
                server_names = %cfg.server_names.join(","),
                "s32p-admind listening (TLS only)"
            );

            tokens::spawn_sweeper(portal_tokens.clone());

            // One client under both traits: authentication looks keys up, the
            // routes resolve people (companion §6.1).
            let auth_state = auth::AuthState::new(
                directory.clone(),
                portal_tokens.clone(),
                &cfg.auth.rate_limit,
            );
            // Taken before login moves the Arc: the sweep ends a disabled
            // person's portal tokens (§10.9).
            let sweep_tokens = portal_tokens.clone();
            let login = login_provider.map(|(provider, required_group)| login::LoginState {
                provider,
                tokens: portal_tokens,
                // One allowance per source, spent by logins and failed
                // authentications alike.
                limits: auth_state.limits.clone(),
                auth: auth_state.clone(),
                required_group,
                never_login: Arc::from(cfg.auth.never_login.clone()),
                accounts: login::account_of,
            });
            let poller_keys: Arc<dyn keys::KeyStore> = key_store.clone();
            let sweep_keys: Arc<dyn keys::KeyStore> = key_store.clone();
            // The same client again, as the writer of buckets (companion §7.2).
            let bucket_store: Arc<dyn buckets::BucketStore> = key_store.clone();
            let alias_store: Arc<dyn buckets::AliasStore> = key_store.clone();
            let credentials = credentials::CredentialState::new(
                key_store,
                directory.clone(),
                login.clone(),
                cfg.credentials.max_keys_per_user,
            );
            // The proxy, told about every credential change, and polled for what
            // its keys served (companion §6.4, §10.5).
            let proxy = cfg.proxy_channel.as_ref().map(|channel| {
                let proxy = Arc::new(proxy_channel::ProxyChannel::new(&channel.socket));
                proxy_channel::spawn_usage_poller(
                    Arc::clone(&proxy),
                    poller_keys,
                    std::time::Duration::from_secs(channel.usage_poll_interval_secs),
                );
                tracing::info!(
                    socket = %channel.socket.display(),
                    usage_poll_interval_secs = channel.usage_poll_interval_secs,
                    "the proxy's channel is configured: credential changes are sent to it, its \
                     usage counts polled, and GET /v1/browse and the ownership check behind \
                     POST /v1/buckets served through it"
                );
                proxy
            });
            // One client, under the two traits its callers name.
            let invalidate: Option<Arc<dyn proxy_channel::Invalidate>> =
                proxy.clone().map(|p| p as Arc<dyn proxy_channel::Invalidate>);
            let sweep_channel = invalidate.clone();
            let browse: Option<Arc<dyn proxy_channel::Browse>> =
                proxy.clone().map(|p| p as Arc<dyn proxy_channel::Browse>);
            let stat: Option<Arc<dyn proxy_channel::Stat>> =
                proxy.clone().map(|p| p as Arc<dyn proxy_channel::Stat>);
            let invalidate_person: Option<Arc<dyn proxy_channel::InvalidatePerson>> =
                proxy.clone().map(|p| p as Arc<dyn proxy_channel::InvalidatePerson>);
            // What this deployment looks like from outside (web UI §12 Q13).
            // Read once and held: it changes only when the proxy restarts, and
            // the page that shows a secret cannot be reloaded to try again.
            let facts: Option<Arc<dyn proxy_channel::Facts>> = proxy
                .clone()
                .map(|p| Arc::new(proxy_channel::CachedFacts::new(p)) as Arc<dyn proxy_channel::Facts>);
            let registration_invalidate = invalidate_person.clone();
            let registration_facts = facts.clone();
            let shares_facts = facts.clone();
            let credentials = match invalidate {
                Some(invalidate) => credentials.with_channel(invalidate),
                None => {
                    tracing::warn!(
                        "proxy_channel is not configured: a credential change reaches the proxy \
                         only when its cache expires, no last_used_at is written, and \
                         GET /v1/browse and POST /v1/buckets answer browse_unavailable"
                    );
                    credentials
                }
            };
            // Registering needs a password to authorise it and a worker to
            // prove ownership with, so it is served only with both.
            // Sharing, like registering, is authorised by a password, so it is
            // served only with a login provider.
            let shares = login.clone().map(|login| {
                let state = shares::SharesState::new(
                    bucket_store.clone(),
                    alias_store.clone(),
                    directory.clone(),
                    Some(login),
                    cfg.sharing.clone(),
                );
                let state = match shares_facts {
                    Some(facts) => state.with_facts(facts),
                    None => state,
                };
                match invalidate_person {
                    Some(channel) => state.with_invalidate(channel),
                    None => state,
                }
            });
            // Publishing needs a password to authorise it, so it is served
            // only with a login provider, like sharing.
            let invalidate_public: Option<Arc<dyn proxy_channel::InvalidatePublic>> =
                proxy.clone().map(|p| p as Arc<dyn proxy_channel::InvalidatePublic>);
            let public = login.clone().map(|login| {
                let state = public::PublicState::new(bucket_store.clone(), Some(login));
                let state = match facts.clone() {
                    Some(facts) => state.with_facts(facts),
                    None => state,
                };
                match invalidate_public {
                    Some(channel) => state.with_invalidate(channel),
                    None => state,
                }
            });
            match &shares {
                None => tracing::info!(
                    "no login provider is configured: the share routes under \
                     /v1/buckets/{{id}}/shares are not served"
                ),
                Some(_) => tracing::info!(
                    max_shares_per_bucket = cfg.sharing.max_shares_per_bucket,
                    deny_groups = ?cfg.sharing.deny_groups,
                    "sharing is served; the login group is refused as a recipient whether or not \
                     deny_groups lists it"
                ),
            }
            let registration = login.clone().map(|login| {
                let state = registration::RegistrationState::new(
                    bucket_store,
                    directory.clone(),
                    Some(login),
                    cfg.registration.clone(),
                );
                let state = match stat {
                    Some(stat) => state.with_stat(stat),
                    None => state,
                };
                let state = state.with_propagation_secs(cfg.sharing.group_propagation_secs);
                let state = match registration_facts {
                    Some(facts) => state.with_facts(facts),
                    None => state,
                };
                match registration_invalidate {
                    Some(channel) => state.with_invalidate(channel),
                    None => state,
                }
            });
            if registration.is_none() {
                tracing::info!(
                    "no login provider is configured: POST /v1/buckets and DELETE \
                     /v1/buckets/{{id}} are not served"
                );
            } else {
                tracing::info!(
                    require_owner = cfg.registration.require_owner,
                    deny_paths = cfg.registration.deny_paths.len(),
                    max_buckets_per_user = cfg.registration.max_buckets_per_user,
                    "registration is served"
                );
            }
            // The deprovisioning sweep, when a site has asked for one (§10.9
            // control 3). Off otherwise, and said either way: a sweep that
            // disables keys is not something an operator should have to read the
            // config to find out about.
            match cfg.credentials.deprovision.clone() {
                Some(deprovision) => {
                    tracing::warn!(
                        sweep_interval_secs = deprovision.sweep_interval_secs,
                        grace_days = ?deprovision.grace_days,
                        max_disabled_per_pass = deprovision.max_disabled_per_pass,
                        "the deprovisioning sweep is on: a key whose username stops resolving is                          disabled after two passes agree, and one whose username resolves to                          another uid is disabled and kept for an operator. Proxies must be new                          enough to refuse a disabled key (UserDoc::disabled_at)"
                    );
                    deprovision::spawn(Arc::new(deprovision::Deprovision::new(
                        sweep_keys,
                        sweep_tokens,
                        sweep_channel,
                        Arc::new(deprovision::Passwd),
                        deprovision,
                    )));
                }
                None => tracing::info!(
                    "credentials.deprovision is not configured: nothing disables or deletes a                      departed user's keys. `s32p-ctl user verify` reports what a sweep would act                      on"
                ),
            }
            let api = match browse {
                Some(browse) => api::ApiState::new(directory).with_browse(browse),
                None => api::ApiState::new(directory),
            }
            .with_login_group(cfg.auth.required_group.clone());
            // The suggestion list filters itself with the share routes' own
            // rules, so a name it offers is a name they accept. Without
            // sharing there is nothing to suggest for.
            let recipients = recipients::RecipientsState {
                shareable: shares.clone().map(|state| Arc::new(state) as Arc<dyn recipients::Shareable>),
                ..recipients
            };
            let features = server::Features {
                credentials: Some(credentials),
                registration,
                shares,
                public,
                recipients: Some(recipients),
                s3: crate::s3::S3State { facts: facts.clone() },
            };
            let app = server::router(auth_state, api, login, names, features);
            server::serve(listener, tls, sources, app, server::shutdown_signal()).await
        })
}

/// The login provider and the group login requires, or `None` when no provider
/// is configured and login is not served. The config holds a configured provider
/// to a `required_group`, and to being the only one.
///
/// `ldap` is the site's directory. `static` exists only in a build with the
/// `static-auth` feature and announces itself at `warn`: passwords from a file
/// belong in a test run, and an operator reading the log should not have to
/// wonder.
/// Where `GET /v1/recipients` looks, when the site configured somewhere.
///
/// Its own block and its own connection, independent of the login provider:
/// see [`crate::directory_search`]. A site may search one directory for names
/// while checking passwords against another, against a file, or against
/// something that is not LDAP at all.
fn open_recipients(cfg: &AdmindConfig) -> Result<recipients::RecipientsState> {
    let Some(search) = &cfg.directory_search else {
        tracing::info!(
            "directory_search is not configured: the portal's share dialog asks for a name and \
             suggests none"
        );
        return Ok(recipients::RecipientsState::default());
    };
    tracing::info!(
        url = %search.url,
        users = search.users.is_some(),
        groups = search.groups.is_some(),
        "the share dialog suggests names from an anonymous directory search"
    );
    Ok(recipients::RecipientsState {
        directory: Some(Arc::new(directory_search::DirectorySearch::new(search)?)),
        shareable: None,
    })
}

fn open_login_provider(
    cfg: &AdmindConfig,
) -> Result<Option<(Arc<dyn provider::AuthProvider>, String)>> {
    let Some(group) = cfg.auth.required_group.clone() else {
        return Ok(None);
    };
    if let Some(ldap) = &cfg.ldap {
        let provider = ldap::Ldap::new(ldap)?;
        tracing::info!(
            url = %ldap.url,
            templates = ldap.user_dn_templates.len(),
            account_filter = ldap.account_filter.is_some(),
            "logins are checked against LDAP"
        );
        return Ok(Some((Arc::new(provider), group)));
    }
    #[cfg(feature = "static-auth")]
    if let Some(path) = &cfg.auth.static_users {
        let users = static_users::StaticUsers::load(path)?;
        tracing::warn!(
            file = %path.display(),
            "auth.static_users is set: logins are checked against passwords in a file. The \
             static provider exists for tests and development; do not run this build in production."
        );
        return Ok(Some((Arc::new(users), group)));
    }
    Ok(None)
}

/// The OpenBao directory, with the **write** role, uncached.
///
/// Built before the listener opens so a missing or empty AppRole file stops
/// startup. Nothing here talks to OpenBao yet — the client logs in lazily, on
/// the first lookup — so an unreachable directory is reported per request as
/// `internal`, not as a refusal to start; this service should come up and say
/// what is wrong rather than restart-loop while OpenBao is down.
fn open_directory(cfg: &config::OpenBaoConfig) -> Result<Arc<OpenBaoDirectory>> {
    let directory = OpenBaoDirectory::new(
        cfg.address.clone(),
        cfg.approle_mount.clone(),
        read_approle_file("openbao.role_id_file", &cfg.role_id_file)?,
        read_approle_file("openbao.secret_id_file", &cfg.secret_id_file)?,
        cfg.kv_mount.clone(),
        cfg.prefix.clone(),
    )
    .context("build the OpenBao directory client")?;
    Ok(Arc::new(directory))
}

/// The directory again, as the writer of people's keys: the same AppRole, and a
/// client of its own that logs in lazily like the reader's.
fn open_key_store(cfg: &config::OpenBaoConfig) -> Result<Arc<OpenBaoAdmin>> {
    let admin = OpenBaoAdmin::new_approle(
        cfg.address.clone(),
        cfg.approle_mount.clone(),
        read_approle_file("openbao.role_id_file", &cfg.role_id_file)?,
        read_approle_file("openbao.secret_id_file", &cfg.secret_id_file)?,
        cfg.kv_mount.clone(),
        cfg.prefix.clone(),
    )
    .context("build the OpenBao key store client")?;
    Ok(Arc::new(admin))
}

fn read_approle_file(what: &str, path: &Path) -> Result<String> {
    let value = std::fs::read_to_string(path)
        .with_context(|| format!("read {what} {}", path.display()))?
        .trim()
        .to_string();
    if value.is_empty() {
        bail!("{what} {} is empty", path.display());
    }
    Ok(value)
}
