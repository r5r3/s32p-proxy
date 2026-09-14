//! `s32p` — your buckets on s32p, through the admin API.
//!
//! The user's tool, apart from the operator's `s32p-ctl`: it talks only to
//! `s32p-admind`, never to the directory, and needs nothing an ordinary user on a
//! login node does not have (companion §13, phase 2). The site file gives the
//! service's address and CA ([`config`]). `s32p login` trades a password for a
//! token, kept for the other commands to sign with ([`session`]); an access key
//! given as a flag signs instead, its secret typed or piped ([`secret`]). A table
//! or the service's JSON comes out ([`render`]).

mod config;
mod render;
mod secret;
mod session;

use std::{path::PathBuf, process::ExitCode, time::SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use s32p_api::{Client, ClientError, Credentials, ErrorCode, LoginRequest};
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
    let admin_url = settings.admin_url.as_str();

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
    }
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
    let password = secret::read(&format!("Password for {username}: "))?;
    let login = runtime
        .block_on(client.login(&LoginRequest { username, password }))
        .map_err(|e| explain(e, Call::Login))?;
    session::save(&path, &StoredToken::new(admin_url, &login))?;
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
    if token.admin_url != admin_url {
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
        bail!("--access-key signs `buckets` and `conflicts`; `s32p {command}` does not use it");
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

    /// The error a call signed this way came back with, explained. A token the
    /// service refuses as a credential is removed: it will never work again.
    fn refused(&self, error: ClientError) -> anyhow::Error {
        match self {
            Self::Key(_) => explain(error, Call::Key),
            Self::Token { path, .. } => {
                if matches!(&error, ClientError::Api(e) if e.error == ErrorCode::InvalidCredentials)
                    && let Err(removing) = session::remove(path)
                {
                    return removing
                        .context("your login has ended, and its file could not be removed");
                }
                explain(error, Call::Token)
            }
        }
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
    if token.admin_url != admin_url {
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
/// logging in and to one whose key or login signed a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Login,
    Key,
    Token,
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
        (ErrorCode::InvalidCredentials, Call::Token) => {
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
        (ErrorCode::RequestExpired, _) => {
            "this machine's clock is more than 15 minutes off the service's; correct it and try again"
        }
        (ErrorCode::NotFound, _) => {
            "the service has no such endpoint; it may be older than this s32p"
        }
        (ErrorCode::Overloaded, _) => "the service is busy; try again shortly",
        (ErrorCode::TooManyAttempts, _) => {
            "too many login attempts from here; wait a minute and try again"
        }
        (ErrorCode::Internal, _) => "the service failed; its log has the details",
        (ErrorCode::InvalidPassword, _) => "the password is wrong",
        (ErrorCode::PortalTokenRequired, _) => {
            "changing keys needs a login, not an access key: run `s32p login` and try again"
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

        let shown = |r: Result<StoredToken>| format!("{:#}", r.unwrap_err());
        assert!(shown(usable_token(None, url, before_end)).contains("not logged in"));
        let elsewhere = shown(usable_token(Some(token()), "https://other.example", before_end));
        assert!(elsewhere.contains("for this service"), "{elsewhere}");
        let ended = shown(usable_token(Some(token()), url, before_end + Duration::from_secs(1)));
        assert!(ended.contains("expired"), "{ended}");
    }

    #[test]
    fn every_code_gets_a_sentence_for_every_kind_of_call() {
        for call in [Call::Login, Call::Key, Call::Token] {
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
