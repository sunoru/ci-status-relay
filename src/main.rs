use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::{Args, Parser, Subcommand};
use crossterm::style::Stylize;
use tokio::signal;

use crate::state::AppState;

pub(crate) mod dns;
pub(crate) mod error;
pub(crate) mod github;
mod keygen;
pub(crate) mod relay;
pub(crate) mod routes;
pub(crate) mod sealed;
pub(crate) mod state;

#[derive(Debug, Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(long = "keys", short = 'k', default_value = "keys.txt")]
    keys_file: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Serve(ServeArgs),
    Keygen,
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(long, short = 'b', default_value = "127.0.0.1:9774")]
    listen: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve(args) => serve(&cli.keys_file, args).await,
        Commands::Keygen => keygen::keygen(&cli.keys_file),
    }
}

async fn serve(keys_file: &Path, args: ServeArgs) -> anyhow::Result<()> {
    let state = Arc::new(AppState::init(keys_file).await?);
    let router = routes::build_router(state);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    println!(
        "{} Server started on http://{}",
        "✔".green().bold(),
        args.listen
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
