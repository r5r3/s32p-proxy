//! `s32p` — your buckets on s32p, through the admin API.
//!
//! The user's tool, apart from the operator's `s32p-ctl`: it talks only to
//! `s32p-admind`, never to the directory, and needs nothing an ordinary user on a
//! login node does not have (companion §13, phase 2). The site file gives the
//! service's address and CA ([`config`]). `s32p login` trades a password for a
//! token, kept for the other commands to sign with ([`session`]); an access key
//! given as a flag signs instead, its secret typed or piped ([`secret`]). A table
//! or the service's JSON comes out ([`render`]). `s32p keys` lists your keys with
//! either, and changes them with the login only ([`keys`]). Your buckets are
//! registered, shared and named the same way: `s32p shares` reads with either,
//! every change needs the login ([`buckets`]).

mod buckets;
mod config;
mod keys;
mod render;
mod secret;
mod session;

use std::{path::PathBuf, process::ExitCode, time::SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use s32p_api::{
    AccessLevel, AliasRequest, Client, ClientError, CreateKeyRequest, Credentials, ErrorCode,
    LoginRequest, PasswordRequest, PublicUpdateRequest, PublishRequest, RegisterRequest,
    ScopeRequest, ShareCheckQuery, ShareRequest,
};
use session::StoredToken;
use tokio::runtime::Runtime;

#[derive(Parser, Debug)]
#[command(name = "s32p", version, about = "Your buckets on s32p, through the admin API")]
struct Cli {
    /// The site file with the admin URL and CA [default: /etc/s32p/client.yaml]
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// https://host[:port] of s32p-admind; overrides admin_url in the site file
    #[arg(long, global = true, value_name = "URL")]
    admin_url: Option<String>,

    /// PEM file of the CA that signed the service's certificate; overrides
    /// ca_file in the site file
    #[arg(long, global = true, value_name = "PATH")]
    ca_file: Option<PathBuf>,

    /// Sign with this access key instead of your login. Its secret is asked for at
    /// a prompt, or read from stdin when stdin is not a terminal
    #[arg(long, global = true, value_name = "KEY")]
    access_key: Option<String>,

    /// Print the service's JSON response instead of a table
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Log in with your password, and keep the login for the commands below
    Login {
        /// The account to log in as [default: yours]
        #[arg(long, value_name = "NAME")]
        username: Option<String>,
    },
    /// End the kept login, on the service and here
    Logout,
    /// The buckets you can see, and the ones a name conflict hides
    Buckets,
    /// Only the buckets a name conflict hides
    Conflicts,
    /// Your keys; with a subcommand, a change to one, which needs your login
    Keys {
        #[command(subcommand)]
        change: Option<KeyChange>,
    },
    /// Who one of your buckets is shared with
    Shares {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
    },
    #[command(flatten)]
    Bucket(BucketChange),
}

/// A change to your buckets: made with your login, never with an access key.
#[derive(Subcommand, Debug)]
enum BucketChange {
    /// Make a directory you own a bucket
    Register {
        /// The directory, as `ls` would name it
        path: PathBuf,
        /// The bucket's name: 3–63 characters of a–z, 0–9, dots and dashes
        name: String,
    },
    /// Stop serving one of your buckets over S3, and end every share of it; the
    /// directory and its files are untouched
    Unregister {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
    },
    /// Share one of your buckets with a person or a group. Asks for your password
    Share {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
        /// user:<name> or group:<name>; a bare name is a user
        to:     String,
        /// The name they see it under [default: its name for a person,
        /// <group>-<name> for a group]
        #[arg(long = "as", value_name = "NAME")]
        name:   Option<String>,
        /// Let them write, not only read
        #[arg(long)]
        write:  bool,
    },
    /// Withdraw a share of one of your buckets
    Unshare {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
        /// As `s32p shares` lists it; a bare name is a user
        to:     String,
    },
    /// Your own name for a bucket shared with you, or --remove to drop it
    Alias {
        /// The bucket, by the name `s32p buckets` shows; one a name conflict
        /// hides, by its BUCKET ID
        bucket: String,
        #[arg(required_unless_present = "remove", conflicts_with = "remove")]
        name:   Option<String>,
        #[arg(long)]
        remove: bool,
    },
    /// Publish one of your buckets for anonymous read, on the internet,
    /// read-only. Asks for your password
    Publish {
        /// Your bucket, by the name `s32p buckets` shows
        bucket:      String,
        /// The tail of the public name [default: the bucket's name]
        #[arg(long = "as", value_name = "SUFFIX", conflicts_with = "prefix_only")]
        suffix:      Option<String>,
        /// Use only the random prefix as the public name, no readable tail
        #[arg(long)]
        prefix_only: bool,
        /// Also let anonymous callers list the bucket's keys [default: no]
        #[arg(long)]
        listable:    bool,
    },
    /// Change the settings of a published bucket: the tail of its public name
    /// and/or whether anonymous callers may list its keys. Asks for your
    /// password to turn listing on
    PublicSet {
        /// Your bucket, by the name `s32p buckets` shows
        bucket:      String,
        /// The new tail of the public name [default: unchanged]
        #[arg(long = "as", value_name = "SUFFIX", conflicts_with = "prefix_only")]
        suffix:      Option<String>,
        /// Strip the name down to only the random prefix
        #[arg(long)]
        prefix_only: bool,
        /// Let anonymous callers list the bucket's keys
        #[arg(long, conflicts_with = "no_listable")]
        listable:    bool,
        /// Forbid anonymous listing [default]
        #[arg(long)]
        no_listable: bool,
    },
    /// Give a published bucket a new random prefix; every URL under the old
    /// one stops working
    RotatePublic {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
    },
    /// Stop publishing one of your buckets
    Unpublish {
        /// Your bucket, by the name `s32p buckets` shows
        bucket: String,
    },
}

#[derive(Subcommand, Debug)]
enum KeyChange {
    /// Create a key and print its secret, once. Asks for your password
    Create {
        /// Name the key <username>-<suffix>; without one, it is named like your
        /// username
        suffix: Option<String>,
    },
    /// Give a key a new secret and print it, once. Asks for your password
    Rotate { key: String },
    /// Delete a key
    Rm { key: String },
    /// Confine a key to some of your buckets, or give it every one back. Asks
    /// for your password when the key would reach more than it does now
    Scope {
        key:     String,
        /// Buckets by the names `s32p buckets` shows; one a name conflict hides,
        /// by its BUCKET ID
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        buckets: Vec<String>,
        /// Every bucket you can see, as for a key without a scope
        #[arg(long)]
        all:     bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("s32p: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let (config_path, named) = match cli.config {
        Some(path) => (path, true),
        None => (PathBuf::from(config::DEFAULT_PATH), false),
    };
    let file = config::load(&config_path, named)?;
    let settings = config::resolve(file, &config_path, cli.admin_url, cli.ca_file)?;

    install_crypto_provider();
    // Before any secret or password: an unusable URL or CA bundle is reported
    // before anyone has typed one.
    let client =
        Client::new(&settings.admin_url, settings.trust).map_err(|e| explain(e, Call::Key))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("start the async runtime")?;
    // As the client spells it, which is how a kept login names its service.
    let admin_url = client.base_url();

    match cli.command {
        Command::Login { username } => {
            no_signing_flags(cli.access_key.as_deref(), cli.json, "login")?;
            login(&client, &runtime, admin_url, username)
        }
        Command::Logout => {
            no_signing_flags(cli.access_key.as_deref(), cli.json, "logout")?;
            logout(&client, &runtime, admin_url)
        }
        Command::Buckets => {
            let signer = Signer::choose(cli.access_key, admin_url)?;
            let response = runtime
                .block_on(client.buckets(&signer.credentials()))
                .map_err(|e| signer.refused(e))?;
            let output =
                if cli.json { render::json(&response)? } else { render::buckets(&response) };
            print!("{output}");
            Ok(())
        }
        Command::Conflicts => {
            let signer = Signer::choose(cli.access_key, admin_url)?;
            let response = runtime
                .block_on(client.conflicts(&signer.credentials()))
                .map_err(|e| signer.refused(e))?;
            let output =
                if cli.json { render::json(&response)? } else { render::conflicts(&response) };
            print!("{output}");
            Ok(())
        }
        Command::Keys { change: None } => {
            let signer = Signer::choose(cli.access_key, admin_url)?;
            let credentials = signer.credentials();
            let response =
                runtime.block_on(client.keys(&credentials)).map_err(|e| signer.refused(e))?;
            let output = if cli.json {
                render::json(&response)?
            } else {
                // Names for a scope's bucket ids, asked for only when a key has one.
                let seen = if response.keys.iter().any(|k| k.scope.is_some()) {
                    let seen = runtime
                        .block_on(client.buckets(&credentials))
                        .map_err(|e| signer.refused(e))?;
                    Some(seen)
                } else {
                    None
                };
                render::keys(&response, seen.as_ref())
            };
            print!("{output}");
            Ok(())
        }
        Command::Keys { change: Some(change) } => {
            login_only(cli.access_key.as_deref())?;
            change_key(&client, &runtime, admin_url, change, cli.json)
        }
        Command::Shares { bucket } => {
            let signer = Signer::choose(cli.access_key, admin_url)?;
            let credentials = signer.credentials();
            let seen =
                runtime.block_on(client.buckets(&credentials)).map_err(|e| signer.refused(e))?;
            let (bucket_id, name) = buckets::owned(&bucket, &seen)?;
            let response = runtime
                .block_on(client.shares(&credentials, bucket_id))
                .map_err(|e| signer.refused(e))?;
            let output =
                if cli.json { render::json(&response)? } else { render::shares(name, &response) };
            print!("{output}");
            Ok(())
        }
        Command::Bucket(change) => {
            login_only(cli.access_key.as_deref())?;
            change_bucket(&client, &runtime, admin_url, change, cli.json)
        }
    }
}

/// `s32p register|unregister|share|unshare|alias`: a change to your buckets,
/// signed with your login.
///
/// As for a key, everything that can be refused without the password is refused
/// before it is asked for: a name that cannot be a bucket's, a bucket that is not
/// yours to change, one you would alias that is, a recipient no share is made
/// to — and for a share, a name the recipient already uses, which the service is
/// asked about first and answers with one that is free.
fn change_bucket(
    client: &Client,
    runtime: &Runtime,
    admin_url: &str,
    change: BucketChange,
    json: bool,
) -> Result<()> {
    if json && matches!(change, BucketChange::Unregister { .. }) {
        bail!("--json has nothing to print for `s32p unregister`");
    }
    let path = session::default_path()?;
    let token = usable_token(session::load(&path)?, admin_url, SystemTime::now())?;
    let username = token.username.clone();
    let signer = Signer::Token { token, path };
    let credentials = signer.credentials();
    let refused = |e| signer.explained(e, Call::BucketChange);
    let password_for = |doing: &str| secret::read(&format!("Password for {username} ({doing}): "));
    // Every change names a bucket as `s32p buckets` shows it; that listing is
    // also what tells whether the login still works, before any password.
    let seen = runtime.block_on(client.buckets(&credentials)).map_err(refused)?;

    let output = match change {
        BucketChange::Register { path, name } => {
            let data_path = buckets::directory(&path)?;
            let name = buckets::bucket_name(&name)?.to_string();
            buckets::name_free(&name, &seen)?;
            let data_path = data_path
                .to_str()
                .ok_or_else(|| anyhow!("{} is not valid UTF-8", data_path.display()))?
                .to_string();
            let request = RegisterRequest { data_path, name };
            let made =
                runtime.block_on(client.register(&credentials, &request)).map_err(refused)?;
            if json { render::json(&made)? } else { render::registered(&made) }
        }
        BucketChange::Unregister { bucket } => {
            let (bucket_id, _) = buckets::owned(&bucket, &seen)?;
            let gone =
                runtime.block_on(client.unregister(&credentials, bucket_id)).map_err(refused)?;
            if json { render::json(&gone)? } else { render::unregistered(&gone) }
        }
        BucketChange::Share { bucket, to, name, write } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            let to = buckets::share_recipient(&to)?;
            if let Some(name) = &name {
                buckets::bucket_name(name)?;
            }
            // The service's own check, token only: a taken name is found out, and
            // a free one offered, before anyone types a password.
            let query = ShareCheckQuery { to: to.clone(), name: name.clone() };
            let checked = runtime
                .block_on(client.check_share(&credentials, bucket_id, &query))
                .map_err(refused)?;
            if !checked.available {
                let instead = match &checked.suggestion {
                    Some(free) => format!("; share it with --as {free}"),
                    None => "; choose another name with --as".to_string(),
                };
                bail!("{to} already has a bucket named {:?}{instead}", checked.name);
            }
            let password = password_for(&format!("to share {bucket_name} with {to}"))?;
            let access = if write { AccessLevel::ReadWrite } else { AccessLevel::ReadOnly };
            let request = ShareRequest { to, access, share_as: name, password: Some(password) };
            let result = runtime
                .block_on(client.share(&credentials, bucket_id, &request))
                .map_err(refused)?;
            if json { render::json(&result)? } else { render::shared(bucket_name, &result) }
        }
        BucketChange::Unshare { bucket, to } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            let to = buckets::recipient(&to)?;
            let revoked = runtime
                .block_on(client.revoke_share(&credentials, bucket_id, &to))
                .map_err(refused)?;
            if json { render::json(&revoked)? } else { render::unshared(bucket_name, &revoked) }
        }
        BucketChange::Alias { bucket, remove: true, .. } => {
            // Not resolved against the view: a share withdrawn since takes the
            // bucket out of it, and that stale name is exactly the one to be
            // able to drop. The service reads only the caller's own aliases, so
            // the id is all it needs.
            let bucket_id = buckets::shared_with_me(&bucket, &seen).unwrap_or(&bucket);
            let result = runtime
                .block_on(client.remove_alias(&credentials, bucket_id))
                .map_err(refused)?;
            if json { render::json(&result)? } else { render::aliased(&result) }
        }
        BucketChange::Alias { bucket, name, .. } => {
            let bucket_id = buckets::shared_with_me(&bucket, &seen)?;
            let name = buckets::bucket_name(name.as_deref().unwrap_or_default())?.to_string();
            let result = runtime
                .block_on(client.set_alias(&credentials, bucket_id, &AliasRequest { name }))
                .map_err(refused)?;
            if json { render::json(&result)? } else { render::aliased(&result) }
        }
        BucketChange::Publish { bucket, suffix, prefix_only, listable } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            if let Some(suffix) = &suffix {
                buckets::bucket_name(suffix)?;
            }
            // An empty suffix on the wire means "bare prefix only" (§17.2).
            let suffix = if prefix_only { Some(String::new()) } else { suffix.clone() };
            let password = password_for(&format!("to publish {bucket_name} on the internet"))?;
            let request =
                PublishRequest { suffix, listable: Some(listable), password: Some(password) };
            let result = runtime
                .block_on(client.publish(&credentials, bucket_id, &request))
                .map_err(refused)?;
            if json {
                render::json(&result)?
            } else {
                let endpoint =
                    runtime.block_on(client.s3_facts(&credentials)).ok().and_then(|f| f.endpoint);
                render::published(bucket_name, &result, endpoint.as_deref())
            }
        }
        BucketChange::PublicSet { bucket, suffix, prefix_only, listable, no_listable } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            if let Some(suffix) = &suffix {
                buckets::bucket_name(suffix)?;
            }
            // An empty suffix on the wire means "bare prefix only" (§17.2).
            let suffix = if prefix_only { Some(String::new()) } else { suffix.clone() };
            let listable = if no_listable {
                Some(false)
            } else if listable {
                Some(true)
            } else {
                None
            };
            if suffix.is_none() && listable.is_none() {
                bail!(
                    "nothing to change: give --as SUFFIX, --prefix-only, --listable or --no-listable"
                );
            }
            // Asked without the password first: only turning listing on needs
            // it, and only the service knows whether it is on already.
            let mut request = PublicUpdateRequest { suffix, listable, password: None };
            let result =
                match runtime.block_on(client.update_public(&credentials, bucket_id, &request)) {
                    Err(e) if needs_password(&e) => {
                        request.password = Some(password_for(&format!(
                            "to let anyone list the keys of {bucket_name}"
                        ))?);
                        runtime.block_on(client.update_public(&credentials, bucket_id, &request))
                    }
                    answered => answered,
                }
                .map_err(refused)?;
            if json { render::json(&result)? } else { render::public_updated(bucket_name, &result) }
        }
        BucketChange::RotatePublic { bucket } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            let result = runtime
                .block_on(client.rotate_public(&credentials, bucket_id))
                .map_err(refused)?;
            if json { render::json(&result)? } else { render::public_rotated(bucket_name, &result) }
        }
        BucketChange::Unpublish { bucket } => {
            let (bucket_id, bucket_name) = buckets::owned(&bucket, &seen)?;
            let gone =
                runtime.block_on(client.unpublish(&credentials, bucket_id)).map_err(refused)?;
            if json { render::json(&gone)? } else { render::unpublished(bucket_name, &gone) }
        }
    };
    print!("{output}");
    Ok(())
}

/// `s32p keys create|rotate|rm|scope`: a change to one of your keys, signed with
/// your login.
///
/// Everything that can be refused without the password is refused before it is
/// asked for: a login that has ended, a name that cannot be a key, a key that is
/// not one of yours or, for a creation, already is, one key more than you may
/// hold, a scope naming a bucket you do not see.
fn change_key(
    client: &Client,
    runtime: &Runtime,
    admin_url: &str,
    change: KeyChange,
    json: bool,
) -> Result<()> {
    if json && matches!(change, KeyChange::Rm { .. }) {
        bail!("--json has nothing to print for `s32p keys rm`");
    }
    let path = session::default_path()?;
    let token = usable_token(session::load(&path)?, admin_url, SystemTime::now())?;
    let username = token.username.clone();
    let signer = Signer::Token { token, path };
    let credentials = signer.credentials();
    let refused = |e| signer.explained(e, Call::KeyChange);
    let password_for = |doing: &str| secret::read(&format!("Password for {username} ({doing}): "));

    let output = match change {
        KeyChange::Create { suffix } => {
            let name = keys::new_key_name(&username, suffix.as_deref())?;
            // A signed call first, as `own_key` makes for a rotation: it also tells
            // whether the login still works.
            let listed = runtime.block_on(client.keys(&credentials)).map_err(refused)?;
            keys::room_for(&name, &listed)?;
            let password = password_for(&format!("to create {name}"))?;
            let issued = runtime
                .block_on(client.create_key(&credentials, &CreateKeyRequest { suffix, password }))
                .map_err(refused)?;
            if json { render::json(&issued)? } else { render::issued(&issued, false) }
        }
        KeyChange::Rotate { key } => {
            let key = own_key(client, runtime, &signer, &key)?;
            let password = PasswordRequest { password: password_for(&format!("to rotate {key}"))? };
            let issued = runtime
                .block_on(client.rotate_key(&credentials, key, &password))
                .map_err(refused)?;
            if json { render::json(&issued)? } else { render::issued(&issued, true) }
        }
        KeyChange::Rm { key } => {
            let key = own_key(client, runtime, &signer, &key)?;
            runtime.block_on(client.delete_key(&credentials, key)).map_err(refused)?;
            render::deleted(key)
        }
        KeyChange::Scope { key, buckets, all } => {
            let key = keys::key_name(&key)?;
            let seen = runtime.block_on(client.buckets(&credentials)).map_err(refused)?;
            let bucket_ids = if all { None } else { Some(keys::bucket_ids(&buckets, &seen)?) };
            // Asked without the password first: a narrowing needs none, and the
            // service is what knows the key's scope now.
            let mut request = ScopeRequest { bucket_ids, password: None };
            let scoped =
                match runtime.block_on(client.set_key_scope(&credentials, key, &request)) {
                    Err(e) if needs_password(&e) => {
                        request.password =
                            Some(password_for(&format!("to let {key} reach more buckets"))?);
                        runtime.block_on(client.set_key_scope(&credentials, key, &request))
                    }
                    answered => answered,
                }
                .map_err(refused)?;
            if json { render::json(&scoped)? } else { render::scoped(&scoped, &seen) }
        }
    };
    print!("{output}");
    Ok(())
}

/// Whether the service answered that the change widens reach and needs the
/// password: the one refusal a command answers by asking for it and sending
/// the request again.
fn needs_password(error: &ClientError) -> bool {
    matches!(error, ClientError::Api(api) if api.error == ErrorCode::PasswordRequired)
}

/// `key`, once the service lists it as one of yours: any other name is refused
/// before a password is typed for it.
fn own_key<'a>(
    client: &Client,
    runtime: &Runtime,
    signer: &Signer,
    key: &'a str,
) -> Result<&'a str> {
    let key = keys::key_name(key)?;
    let listed = runtime
        .block_on(client.keys(&signer.credentials()))
        .map_err(|e| signer.explained(e, Call::KeyChange))?;
    if !listed.keys.iter().any(|k| k.access_key == key) {
        bail!("you have no key named {key:?}; `s32p keys` lists yours");
    }
    Ok(key)
}

/// A change to a key is signed with a login only — `admind` refuses an access
/// key — so `--access-key` is refused before any secret is read for it.
fn login_only(access_key: Option<&str>) -> Result<()> {
    if access_key.is_some() {
        bail!(
            "a change needs your login, not an access key: run `s32p login`, and leave out \
             --access-key"
        );
    }
    Ok(())
}

/// `s32p login`: a password for a token, kept for the other commands.
fn login(
    client: &Client,
    runtime: &Runtime,
    admin_url: &str,
    username: Option<String>,
) -> Result<()> {
    let username = match username {
        Some(username) => username,
        None => own_username()?,
    };
    let path = session::default_path()?;
    session::prepare(&path)?;
    let password = secret::read(&format!("Password for {username}: "))?;
    let login = runtime
        .block_on(client.login(&LoginRequest { username, password }))
        .map_err(|e| explain(e, Call::Login))?;
    let token = StoredToken::new(admin_url, &login);
    if let Err(keeping) = session::save(&path, &token) {
        // Kept nowhere, it is ended: nobody could use it, or log it out.
        return Err(match runtime.block_on(client.logout(&token.credentials())) {
            Ok(()) => keeping.context("logged in, but the login could not be kept here; ended it"),
            Err(_) => keeping.context(
                "logged in, but the login could not be kept here, nor ended on the service, where \
                 it ends on its own once unused",
            ),
        });
    }
    print!("{}", render::logged_in(&login, &path));
    Ok(())
}

/// `s32p logout`: the kept login ends on the service, and its file goes.
///
/// The file goes whatever the service answers: it is this machine's login that
/// is ending. A token the service no longer holds is already logged out.
fn logout(client: &Client, runtime: &Runtime, admin_url: &str) -> Result<()> {
    let path = session::default_path()?;
    let Some(token) = session::load(&path)? else {
        println!("not logged in");
        return Ok(());
    };
    session::remove(&path)?;
    if !token.issued_by(admin_url) {
        println!(
            "logged out here; the login was for {}, which was not asked to end it",
            token.admin_url
        );
        return Ok(());
    }
    match runtime.block_on(client.logout(&token.credentials())) {
        Ok(()) => {}
        Err(ClientError::Api(e)) if e.error == ErrorCode::InvalidCredentials => {}
        Err(e) => {
            return Err(explain(e, Call::Token).context(
                "removed the login here, but could not end it on the service, where it ends on \
                 its own once unused",
            ));
        }
    }
    println!("logged out");
    Ok(())
}

/// `--access-key` and `--json` belong to the commands that read.
fn no_signing_flags(access_key: Option<&str>, json: bool, command: &str) -> Result<()> {
    if access_key.is_some() {
        bail!(
            "--access-key signs `buckets`, `conflicts`, `keys` and `shares`; `s32p {command}` does \
             not use it"
        );
    }
    if json {
        bail!("--json has nothing to print for `s32p {command}`");
    }
    Ok(())
}

/// The running user's passwd name: who `s32p login` logs in as, unless told.
fn own_username() -> Result<String> {
    let uid = unsafe { libc::getuid() };
    s32p_directory::posix_users::username_for_uid(uid)
        .context("look up your username")?
        .ok_or_else(|| anyhow!("uid {uid} has no passwd entry here: pass --username"))
}

/// What a read is signed with.
enum Signer {
    /// `--access-key`, and the secret read for it.
    Key(Credentials),
    /// The login kept at `path`.
    Token { token: StoredToken, path: PathBuf },
}

impl Signer {
    /// The access key when one is given — its secret read now — and the kept
    /// login otherwise.
    fn choose(access_key: Option<String>, admin_url: &str) -> Result<Self> {
        if let Some(access_key) = access_key {
            let secret = secret::read(&format!("Secret for {access_key}: "))?;
            return Ok(Self::Key(Credentials::new(access_key, secret)));
        }
        let path = session::default_path()?;
        let token = usable_token(session::load(&path)?, admin_url, SystemTime::now())?;
        Ok(Self::Token { token, path })
    }

    fn credentials(&self) -> Credentials {
        match self {
            Self::Key(credentials) => credentials.clone(),
            Self::Token { token, .. } => token.credentials(),
        }
    }

    /// The error a read signed this way came back with, explained.
    fn refused(&self, error: ClientError) -> anyhow::Error {
        let call = match self {
            Self::Key(_) => Call::Key,
            Self::Token { .. } => Call::Token,
        };
        self.explained(error, call)
    }

    /// The error a `call` signed this way came back with, explained. A token the
    /// service refuses as a credential is removed: it will never work again.
    fn explained(&self, error: ClientError, call: Call) -> anyhow::Error {
        if let Self::Token { path, .. } = self
            && matches!(&error, ClientError::Api(e) if e.error == ErrorCode::InvalidCredentials)
            && let Err(removing) = session::remove(path)
        {
            return removing.context("your login has ended, and its file could not be removed");
        }
        explain(error, call)
    }
}

/// The kept token, if it can sign for `admin_url` at `now`.
fn usable_token(
    token: Option<StoredToken>,
    admin_url: &str,
    now: SystemTime,
) -> Result<StoredToken> {
    let Some(token) = token else {
        bail!("not logged in: run `s32p login`, or pass --access-key");
    };
    // Sent to another service, a token would hand it a working credential.
    if !token.issued_by(admin_url) {
        bail!(
            "the login kept here is for {}, not {admin_url}: run `s32p login` for this service",
            token.admin_url
        );
    }
    if token.expired(now) {
        bail!("your login has expired: run `s32p login` again");
    }
    Ok(token)
}

/// Install the process-level rustls crypto provider, before anything speaks TLS.
///
/// reqwest falls back to aws-lc-rs on its own, but a workspace build links `ring`
/// as well, and rustls panics on the ambiguity wherever a path asks for the
/// process default. One provider installed here takes the question away, as in
/// `s32p-admind`.
fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Which kind of call failed. The same code means different things to a person
/// logging in, to one whose key or login signed a read, and to one changing a
/// key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Login,
    Key,
    Token,
    /// A change to a key, which only a login signs.
    KeyChange,
    /// A change to a bucket, a share or an alias, which only a login signs.
    BucketChange,
}

/// What went wrong, as a sentence for the person at the terminal, with the
/// contract's code in parentheses for whoever searches for it.
///
/// The sentence is composed here and not by the service, which answers codes
/// only (`s32p_api` crate docs). The match is exhaustive, so a new code does not
/// build until it has a sentence.
///
/// Any other failure keeps the client's own message and causes: a connection
/// error already names the URL it was for.
fn explain(error: ClientError, call: Call) -> anyhow::Error {
    let ClientError::Api(api) = error else {
        return anyhow::Error::new(error);
    };
    let sentence = match (api.error, call) {
        (ErrorCode::InvalidCredentials, Call::Login) => "the username or password is wrong",
        (ErrorCode::InvalidCredentials, Call::Key) => "the access key or its secret is wrong",
        (ErrorCode::InvalidCredentials, Call::Token | Call::KeyChange | Call::BucketChange) => {
            "your login has ended — it went unused too long, or the service restarted; run \
             `s32p login` again"
        }
        (ErrorCode::NotEntitled, Call::Login) => {
            "your account may not use this service yet; your site's support can tell you how to \
             get access"
        }
        (ErrorCode::NotEntitled, Call::Key) => {
            "the account this key belongs to does not exist on the service's host"
        }
        (ErrorCode::NotEntitled, Call::Token) => {
            "your account does not exist on the service's host"
        }
        // The password is checked again, and with it whether the account may
        // still use the service.
        (ErrorCode::NotEntitled, Call::KeyChange) => {
            "your account may no longer change keys: it no longer exists on the service's host \
             under this name, or no longer has access to the service"
        }
        (ErrorCode::NotEntitled, Call::BucketChange) => {
            "your account may no longer change buckets: it no longer exists on the service's \
             host under this name, or no longer has access to the service"
        }
        (ErrorCode::NotFound, Call::BucketChange) => {
            "no such bucket, share or name of yours — it may have changed since you listed it — \
             or the service does not offer this; `s32p buckets` lists yours"
        }
        (ErrorCode::NotFound, Call::KeyChange) => {
            "you have no key by that name, or the service cannot change keys; `s32p keys` lists \
             yours"
        }
        (ErrorCode::TooManyAttempts, Call::KeyChange | Call::BucketChange) => {
            "too many password attempts; wait a minute and try again"
        }
        (ErrorCode::TooManyAttempts, Call::Key | Call::Token) => {
            "too many failed attempts to authenticate from this address; wait a minute and try \
             again"
        }
        (ErrorCode::RequestExpired, _) => {
            "this machine's clock is more than 15 minutes off the service's; correct it and try again"
        }
        (ErrorCode::NotFound, _) => {
            "the service has no such endpoint; it may be older than this s32p"
        }
        (ErrorCode::Overloaded, _) => "the service is busy; try again shortly",
        // Not "try again shortly", which is what `Overloaded` says: this one
        // clears when somebody's session times out, not in a moment. The
        // service's own log says so to whoever runs it.
        (ErrorCode::TooManySessions, _) => {
            "the service is holding as many sessions as it may; try again later"
        }
        (ErrorCode::TooManyRequests, _) => {
            "you are sending requests faster than the service allows; wait a moment and try again"
        }
        (ErrorCode::TooManyAttempts, _) => {
            "too many login attempts from here; wait a minute and try again"
        }
        (ErrorCode::Internal, _) => "the service failed; its log has the details",
        (ErrorCode::InvalidPassword, _) => "the password is wrong",
        (ErrorCode::PasswordRequired, _) => "this change needs your password",
        (ErrorCode::PortalTokenRequired, _) => {
            "a change needs a login, not an access key: run `s32p login` and try again"
        }
        (ErrorCode::KeyNameTaken, _) => {
            "a key by that name already exists, or the name is another account's; choose a \
             different suffix"
        }
        (ErrorCode::InvalidKeyName, _) => {
            "that suffix cannot name a key: use letters, digits, '.', '_' and '-'"
        }
        (ErrorCode::TooManyKeys, _) => "you hold as many keys as you may; delete one first",
        (ErrorCode::InvalidScope, _) => {
            "a scope may name only buckets you can see; `s32p buckets` lists them"
        }
        (ErrorCode::ConcurrentChange, _) => {
            "the key was changed by something else at the same time; try again"
        }
        (ErrorCode::MisdirectedRequest, _) => {
            "the service does not answer to the host name in the admin URL; use the name your \
             site's client configuration gives"
        }
        (
            ErrorCode::MalformedRequest | ErrorCode::UnsignedPayload | ErrorCode::BodyHashMismatch,
            _,
        ) => "the service refused the request as malformed, which is a bug in s32p",
        // Browsing has no command here yet; the sentences exist because the
        // match is exhaustive, and they are the ones `s32p browse` will want.
        (ErrorCode::NotADirectory, _) => "that path is not a directory",
        (ErrorCode::DirectoryTooLarge, _) => {
            "that directory holds too many entries to list; name a path further down"
        }
        (ErrorCode::PermissionDenied, _) => "your account may not read that directory",
        (ErrorCode::BrowseUnavailable, _) => {
            "the service cannot browse the filesystem right now; try again shortly"
        }
        // Registering has no command here yet either.
        (ErrorCode::NotTheOwner, _) => {
            "that directory is not yours; registering it decides who else may see it, so its \
             owner has to do it"
        }
        (ErrorCode::NotRegisterable, _) => {
            "buckets may not be registered there; your site decides where they may be, and an \
             operator can say where"
        }
        (ErrorCode::BucketNameTaken, _) => "you already have a bucket of that name",
        (ErrorCode::InvalidBucketName, _) => {
            "that is not a usable bucket name: 3–63 characters of a–z, 0–9, dots and dashes, \
             starting and ending with a letter or digit"
        }
        (ErrorCode::TooManyBuckets, _) => {
            "you have as many buckets as your site allows; unregister one, or ask an operator"
        }
        // Sharing has no command here yet (phase 5.5).
        (ErrorCode::ShareNameTaken, _) => {
            "the recipient already has a bucket of that name; share it under another"
        }
        (ErrorCode::InvalidRecipient, _) => {
            "that is not someone this bucket can be shared with: a person who can log in to \
             this service, or a group your site allows sharing with"
        }
        (ErrorCode::OwnBucket, _) => {
            "that bucket is yours, and your own name for it always wins; rename the bucket \
             instead"
        }
        (ErrorCode::PublicNameAssigned, _) => {
            "your site's operators assigned this public name, so its tail cannot be changed; \
             `s32p bucket rotate-public` replaces it with a random one, `s32p bucket unpublish` \
             withdraws it"
        }
        (ErrorCode::PublicNameTaken, _) => {
            "the generated public name was taken — astronomically unlikely; retrying mints \
             another"
        }
        (ErrorCode::TooManyShares, _) => {
            "that bucket is shared with as many recipients as your site allows; share it with a \
             group instead, or withdraw a share"
        }
    };
    match api.request_id {
        Some(id) => anyhow!("{sentence} ({}, request {id})", api.error),
        None => anyhow!("{sentence} ({})", api.error),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        path::Path,
        time::{Duration, UNIX_EPOCH},
    };

    use clap::CommandFactory;
    use s32p_api::ApiError;

    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_flags_go_before_or_after_the_command() {
        for args in [
            &["s32p", "--access-key", "K", "--json", "buckets"][..],
            &["s32p", "buckets", "--access-key", "K", "--json"][..],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.access_key.as_deref(), Some("K"), "{args:?}");
            assert!(cli.json && matches!(cli.command, Command::Buckets), "{args:?}");
        }
        let cli = Cli::try_parse_from(["s32p", "login", "--username", "alice"]).unwrap();
        assert!(matches!(cli.command, Command::Login { username: Some(ref u) } if u == "alice"));
    }

    #[test]
    fn there_is_no_flag_for_a_secret_or_a_password() {
        for flag in ["--secret-key", "--password"] {
            let refused = Cli::try_parse_from(["s32p", flag, "S", "login"]);
            assert!(refused.is_err(), "{flag}: a command line lands in shell history and `ps`");
        }
    }

    #[test]
    fn keys_lists_without_a_subcommand_and_a_scope_is_buckets_or_all() {
        let parsed = |args: &[&str]| Cli::try_parse_from([&["s32p", "keys"][..], args].concat());
        assert!(matches!(parsed(&[]).unwrap().command, Command::Keys { change: None }));
        assert!(matches!(
            parsed(&["create", "ci"]).unwrap().command,
            Command::Keys { change: Some(KeyChange::Create { suffix: Some(ref s) }) } if s == "ci"
        ));
        assert!(matches!(
            parsed(&["scope", "alice-ci", "data", "team"]).unwrap().command,
            Command::Keys { change: Some(KeyChange::Scope { ref buckets, all: false, .. }) }
                if buckets == &["data", "team"]
        ));
        assert!(matches!(
            parsed(&["scope", "alice-ci", "--all"]).unwrap().command,
            Command::Keys { change: Some(KeyChange::Scope { all: true, .. }) }
        ));
        assert!(parsed(&["scope", "alice-ci"]).is_err(), "no scope given is not an empty one");
        assert!(parsed(&["scope", "alice-ci", "data", "--all"]).is_err());
    }

    #[test]
    fn a_change_to_a_key_refuses_an_access_key() {
        let refused = login_only(Some("K")).unwrap_err().to_string();
        assert!(refused.contains("run `s32p login`"), "{refused}");
        assert!(login_only(None).is_ok());
    }

    #[test]
    fn a_change_to_a_key_is_explained_as_one() {
        let sentence =
            |code, call| explain(ClientError::Api(ApiError::new(code)), call).to_string();
        for code in [ErrorCode::NotFound, ErrorCode::NotEntitled, ErrorCode::TooManyAttempts] {
            assert_ne!(sentence(code, Call::KeyChange), sentence(code, Call::Token), "{code:?}");
        }
        assert!(sentence(ErrorCode::NotFound, Call::KeyChange).contains("no key by that name"));
        assert!(
            sentence(ErrorCode::InvalidCredentials, Call::KeyChange).contains("run `s32p login`")
        );
    }

    #[test]
    fn login_and_logout_refuse_the_flags_that_belong_to_reads() {
        assert!(no_signing_flags(Some("K"), false, "login").is_err());
        assert!(no_signing_flags(None, true, "logout").is_err());
        assert!(no_signing_flags(None, false, "login").is_ok());
    }

    fn token() -> StoredToken {
        StoredToken {
            admin_url:             "https://admind.example:8081".into(),
            username:              "alice".into(),
            access_key:            "ASIAEXAMPLE".into(),
            secret_key:            "token-secret".into(),
            expires_at_epoch_secs: 2_000_000_000,
        }
    }

    #[test]
    fn a_kept_token_signs_only_for_its_service_and_only_until_it_ends() {
        let before_end = UNIX_EPOCH + Duration::from_secs(1_999_999_999);
        let url = "https://admind.example:8081";

        assert_eq!(usable_token(Some(token()), url, before_end).unwrap(), token());
        let respelled = StoredToken { admin_url: "https://ADMIND.example:8081/".into(), ..token() };
        assert!(
            usable_token(Some(respelled), url, before_end).is_ok(),
            "one service, spelled twice"
        );

        let shown = |r: Result<StoredToken>| format!("{:#}", r.unwrap_err());
        assert!(shown(usable_token(None, url, before_end)).contains("not logged in"));
        let elsewhere = shown(usable_token(Some(token()), "https://other.example", before_end));
        assert!(elsewhere.contains("for this service"), "{elsewhere}");
        let ended = shown(usable_token(Some(token()), url, before_end + Duration::from_secs(1)));
        assert!(ended.contains("expired"), "{ended}");
    }

    #[test]
    fn every_code_gets_a_sentence_for_every_kind_of_call() {
        for call in [Call::Login, Call::Key, Call::Token, Call::KeyChange, Call::BucketChange] {
            for code in ErrorCode::ALL {
                let shown = explain(ClientError::Api(ApiError::new(*code)), call).to_string();
                assert!(shown.ends_with(&format!("({})", code.as_str())), "{call:?}: {shown}");
            }
        }
        let with_id = ApiError::with_request_id(ErrorCode::Internal, "r-7");
        let shown = explain(ClientError::Api(with_id), Call::Key).to_string();
        assert!(shown.ends_with("(internal, request r-7)"), "{shown}");
    }

    #[test]
    fn a_refused_credential_is_told_apart_by_what_it_was() {
        let sentences: Vec<String> = [Call::Login, Call::Key, Call::Token]
            .into_iter()
            .map(|call| {
                explain(ClientError::Api(ApiError::new(ErrorCode::InvalidCredentials)), call)
                    .to_string()
            })
            .collect();
        assert!(sentences[0].starts_with("the username or password is wrong"), "{sentences:?}");
        assert!(sentences[1].starts_with("the access key or its secret is wrong"), "{sentences:?}");
        assert!(sentences[2].contains("run `s32p login` again"), "{sentences:?}");
    }

    #[test]
    fn any_other_failure_keeps_the_clients_message() {
        let error = ClientError::InvalidConfig("admin URL must use https".into());
        let shown = format!("{:#}", explain(error, Call::Key));
        assert_eq!(shown, "invalid admin API client setup: admin URL must use https");
    }

    #[test]
    fn a_token_the_service_refuses_is_forgotten_and_nothing_else_is() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(".s32p").join("token.json");
        let refusal = |code| ClientError::Api(ApiError::new(code));

        session::save(&path, &token()).unwrap();
        let signer = Signer::Token { token: token(), path: path.clone() };
        let _ = signer.refused(refusal(ErrorCode::Overloaded));
        assert!(Path::new(&path).exists(), "a busy service says nothing about the token");
        let _ = signer.refused(refusal(ErrorCode::RequestExpired));
        assert!(Path::new(&path).exists(), "nor does a skewed clock");
        let _ = signer.refused(refusal(ErrorCode::InvalidCredentials));
        assert!(!Path::new(&path).exists(), "a refused token will never work again");
    }
}
