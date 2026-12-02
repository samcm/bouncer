use anyhow::Context;
use bouncer::config::Config;
use bouncer::model::OpenAiModelClient;
use bouncer::server::{AppState, router};
use bouncer::store::Store;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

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
    Serve {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
    ValidateConfig {
        #[arg(long, env = "BOUNCER_CONFIG")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::ValidateConfig { config } => {
            let _ = Config::load(&config)?;
            println!("ok");
            Ok(())
        }
        Command::Serve { config } => {
            let cfg = Config::load(&config)?;
            let listen = cfg.listen;
            let store = Store::open(&cfg.database)?;
            let model = Arc::new(OpenAiModelClient::new(cfg.models.clone())?);
            let state = Arc::new(AppState {
                config: cfg,
                store,
                model,
            });
            let listener = TcpListener::bind(listen)
                .await
                .with_context(|| format!("failed to bind {listen}"))?;
            tracing::info!(%listen, "bouncer listening");
            axum::serve(listener, router(state))
                .await
                .context("server exited with error")
        }
    }
}
