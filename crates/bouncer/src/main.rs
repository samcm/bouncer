use anyhow::{Context, bail};
use bouncer::approvals::{self, DecideError};
use bouncer::config::{Config, PipelineConfig};
use bouncer::model::OpenAiModelClient;
use bouncer::pipeline::FALLBACK_ANSWER;
use bouncer::server::{AppState, build_secrets, router};
use bouncer::store::{ApprovalKind, Store};
use bouncer::vault::Vault;
use clap::{Parser, Subcommand};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "bouncer",
    version,
    about = "Self-hosted privacy firewall and data broker for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP API, the MCP facade, and the approvals worker.
    Serve {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
    ValidateConfig {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
    /// Manage encrypted connector credentials.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Authorize an MCP connector that uses OAuth.
    Connector {
        #[command(subcommand)]
        command: ConnectorCommand,
    },
    /// Review and decide held requests and quota requests.
    Approvals {
        #[command(subcommand)]
        command: ApprovalsCommand,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
    /// Print a new random vault key.
    Keygen,
    /// Store a secret read from stdin.
    Set {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        name: String,
    },
    List {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
    Delete {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        name: String,
    },
}

#[derive(Subcommand)]
enum ConnectorCommand {
    Login {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        name: String,
    },
}

#[derive(Subcommand)]
enum ApprovalsCommand {
    List {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
    /// Show the held question, answer and choices for one approval.
    Show {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        id: String,
    },
    Approve {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        id: String,
        /// The choice ID to take, as listed by `show`. Defaults to `send_once` for held
        /// answers and `run` for lookups; quota approvals need one.
        #[arg(long)]
        choice: Option<String>,
    },
    Deny {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
        id: String,
    },
}

fn open(config: &Path) -> anyhow::Result<(Config, Arc<Store>)> {
    let cfg = Config::load(config)?;
    let store = Arc::new(Store::open(&cfg.database)?);
    Ok((cfg, store))
}

fn open_vault(config: &Path) -> anyhow::Result<Vault> {
    let (cfg, store) = open(config)?;
    let vault = cfg.vault.as_ref().context("no vault is configured")?;
    Vault::from_config(store, vault)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .json()
        .init();
    bouncer::http::install_crypto_provider();

    match Cli::parse().command {
        Command::ValidateConfig { config } => {
            PipelineConfig::from_config(&Config::load(&config)?)?;
            println!("ok");
        }
        Command::Serve { config } => serve(config).await?,
        Command::Vault { command } => vault(command)?,
        Command::Connector {
            command: ConnectorCommand::Login { config, name },
        } => {
            let (cfg, store) = open(&config)?;
            let connector = cfg
                .connector(&name)
                .with_context(|| format!("unknown connector '{name}'"))?;
            let secrets = build_secrets(&cfg, &store)?;
            let vault = secrets.vault().context("no vault is configured")?.clone();
            bouncer::connectors::mcp::login(connector, &secrets, vault, |url| async move {
                eprintln!("Open this URL, approve access, then paste the full URL you were redirected to:\n\n{url}\n");
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line)?;
                Ok(line)
            })
            .await?;
            println!("authorized {name}");
        }
        Command::Approvals { command } => approvals_cli(command)?,
    }
    Ok(())
}

async fn serve(config: PathBuf) -> anyhow::Result<()> {
    let (cfg, store) = open(&config)?;
    let listen = cfg.listen;
    let secrets = build_secrets(&cfg, &store)?;
    let model = Arc::new(OpenAiModelClient::new(cfg.models.clone(), secrets.clone())?);
    let state = Arc::new(AppState::new(cfg, store, secrets, model)?);
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind {listen}"))?;
    let interrupted = state.store.deny_interrupted_requests(FALLBACK_ANSWER)?;
    if interrupted > 0 {
        tracing::warn!(
            count = interrupted,
            "denied requests interrupted by a restart"
        );
    }
    tokio::spawn(approvals::run_worker(state.clone()));
    tracing::info!(%listen, "bouncer listening");
    axum::serve(listener, router(state))
        .await
        .context("server exited with error")
}

fn vault(command: VaultCommand) -> anyhow::Result<()> {
    match command {
        VaultCommand::Keygen => println!("{}", Vault::generate_key()),
        VaultCommand::Set { config, name } => {
            let vault = open_vault(&config)?;
            let mut value = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut value)?;
            let trimmed = value.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                bail!("no secret on stdin");
            }
            vault.put(&name, trimmed.as_bytes())?;
            println!("stored {name}");
        }
        VaultCommand::List { config } => {
            for name in open_vault(&config)?.names()? {
                println!("{name}");
            }
        }
        VaultCommand::Delete { config, name } => {
            if !open_vault(&config)?.delete(&name)? {
                bail!("no secret named '{name}'");
            }
            println!("deleted {name}");
        }
    }
    Ok(())
}

fn approvals_cli(command: ApprovalsCommand) -> anyhow::Result<()> {
    let (config, id, choice) = match command {
        ApprovalsCommand::List { config } => {
            let (_, store) = open(&config)?;
            let mut out = std::io::stdout().lock();
            for a in store.pending_approvals()? {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    a.id,
                    a.kind.as_str(),
                    a.client,
                    a.reason
                )?;
            }
            return Ok(());
        }
        ApprovalsCommand::Show { config, id } => {
            let (cfg, store) = open(&config)?;
            let approval = store
                .get_approval(&id)?
                .with_context(|| format!("no approval '{id}'"))?;
            let ticket = approvals::ticket(&cfg, &store, &approval)?;
            println!("{}", serde_json::to_string_pretty(&ticket)?);
            return Ok(());
        }
        ApprovalsCommand::Approve { config, id, choice } => (config, id, choice),
        ApprovalsCommand::Deny { config, id } => (config, id, Some(approvals::DENY.to_string())),
    };
    let (cfg, store) = open(&config)?;
    let approval = store
        .get_approval(&id)?
        .with_context(|| format!("no approval '{id}'"))?;
    let choice = match (choice, approval.kind) {
        (Some(choice), _) => choice,
        (None, ApprovalKind::Release) => approvals::SEND_ONCE.to_string(),
        (None, ApprovalKind::Run) => approvals::RUN.to_string(),
        (None, ApprovalKind::Quota) => bail!("quota approvals need --choice; see `show`"),
    };
    let ticket = approvals::ticket(&cfg, &store, &approval)?;
    let decision = approvals::Decision {
        revision: ticket.revision,
        choice,
        displayed: ticket.choices.into_iter().map(|c| c.id).collect(),
    };
    match approvals::decide(&cfg, &store, &id, &decision)? {
        Ok(()) => println!("recorded; the server applies it on its next approvals pass"),
        Err(DecideError::NotFound) => bail!("no approval '{id}'"),
        Err(DecideError::AlreadySettled | DecideError::Expired) => {
            bail!("approval '{id}' is already settled")
        }
        Err(DecideError::StaleRevision) => bail!("approval '{id}' changed; run `show` again"),
        Err(DecideError::InvalidChoice | DecideError::NotEditable | DecideError::InvalidEdit) => {
            bail!(
                "'{}' is not a choice of approval '{id}'; see `show`",
                decision.choice
            )
        }
    }
    Ok(())
}
