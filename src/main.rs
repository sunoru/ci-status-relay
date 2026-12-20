use std::path::PathBuf;

use clap::{Parser, Subcommand};

mod keygen;

#[derive(Parser, Debug)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(long = "keys", short = 'k', default_value = "keys.txt")]
    keys_file: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Serve,
    Keygen,
    Seal,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve => todo!(),
        Commands::Keygen => keygen::keygen(&cli.keys_file),
        Commands::Seal => todo!(),
    }
}
