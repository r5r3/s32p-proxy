//! `s32p` — your buckets on s32p, through the admin API.
//!
//! The user's tool, apart from the operator's `s32p-ctl`: it talks only to
//! `s32p-admind`, never to the directory, and needs nothing an ordinary user on a
//! login node does not have (companion §13, phase 2). The site file gives the
//! service's address and CA ([`config`]); the access key is a flag and its secret
//! is typed or piped ([`secret`]); a table or the service's JSON comes out
//! ([`render`]).

mod config;
mod render;
mod secret;

use std::{path::PathBuf, process::ExitCode};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use s32p_api::{Client, ClientError, Credentials, ErrorCode};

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

    /// The access key to sign with. Its secret is asked for at a prompt, or read
    /// from stdin when stdin is not a terminal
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
    let Some(access_key) = cli.access_key else {
        bail!("pass --access-key: the key to sign with");
    };

    install_crypto_provider();
    // Before the secret: an unusable URL or CA bundle is reported before anyone
    // has typed one.
    let client = Client::new(&settings.admin_url, settings.trust).map_err(explain)?;
    let secret = secret::read(&access_key)?;
    let credentials = Credentials::new(access_key, secret);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("start the async runtime")?;

    let output = match cli.command {
        Command::Buckets => {
            let response = runtime.block_on(client.buckets(&credentials)).map_err(explain)?;
            if cli.json { render::json(&response)? } else { render::buckets(&response) }
        }
        Command::Conflicts => {
            let response = runtime.block_on(client.conflicts(&credentials)).map_err(explain)?;
            if cli.json { render::json(&response)? } else { render::conflicts(&response) }
        }
    };
    print!("{output}");
    Ok(())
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

/// What went wrong, as a sentence for the person at the terminal, with the
/// contract's code in parentheses for whoever searches for it.
///
/// The sentence is composed here and not by the service, which answers codes
/// only (`s32p_api` crate docs). The match is exhaustive, so a new code does not
/// build until it has a sentence.
///
/// Any other failure keeps the client's own message and causes: a connection
/// error already names the URL it was for.
fn explain(error: ClientError) -> anyhow::Error {
    let ClientError::Api(api) = error else {
        return anyhow::Error::new(error);
    };
    let sentence = match api.error {
        ErrorCode::InvalidCredentials => "the access key or its secret is wrong",
        ErrorCode::RequestExpired => {
            "this machine's clock is more than 15 minutes off the service's; correct it and try again"
        }
        ErrorCode::NotEntitled => {
            "the account this key belongs to does not exist on the service's host"
        }
        ErrorCode::NotFound => "the service has no such endpoint; it may be older than this s32p",
        ErrorCode::Overloaded => "the service is busy; try again shortly",
        ErrorCode::TooManyAttempts => {
            "too many login attempts from here; wait a minute and try again"
        }
        ErrorCode::Internal => "the service failed; its log has the details",
        ErrorCode::MalformedRequest | ErrorCode::UnsignedPayload | ErrorCode::BodyHashMismatch => {
            "the service refused the request as malformed, which is a bug in s32p"
        }
    };
    match api.request_id {
        Some(id) => anyhow!("{sentence} ({}, request {id})", api.error),
        None => anyhow!("{sentence} ({})", api.error),
    }
}

#[cfg(test)]
mod tests {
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
    }

    #[test]
    fn there_is_no_flag_for_the_secret() {
        let refused = Cli::try_parse_from(["s32p", "--secret-key", "S", "buckets"]);
        assert!(refused.is_err(), "a secret on the command line lands in shell history and `ps`");
    }

    #[test]
    fn every_code_gets_a_sentence_and_keeps_the_code() {
        for code in ErrorCode::ALL {
            let shown = explain(ClientError::Api(ApiError::new(*code))).to_string();
            assert!(shown.ends_with(&format!("({})", code.as_str())), "{shown}");
        }
        let with_id = ApiError::with_request_id(ErrorCode::Internal, "r-7");
        let shown = explain(ClientError::Api(with_id)).to_string();
        assert!(shown.ends_with("(internal, request r-7)"), "{shown}");
    }

    #[test]
    fn any_other_failure_keeps_the_clients_message() {
        let error = ClientError::InvalidConfig("admin URL must use https".into());
        let shown = format!("{:#}", explain(error));
        assert_eq!(shown, "invalid admin API client setup: admin URL must use https");
    }
}
