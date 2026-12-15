use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::{Map, Value, json};

use mail_review::config::{self, Config};

/// Mail for agents that reads and saves drafts, never sends, and saves
/// nothing without review.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the configured accounts. The mail adapters are not written yet,
    /// so no server is reached.
    Status {
        /// The configuration file, in place of config.toml in
        /// $XDG_CONFIG_HOME/mail-review (or ~/.config/mail-review).
        #[arg(long, env = "MAIL_REVIEW_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Serve the Tracon plugin contract on a Unix socket.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        /// This instance's data directory; its plugin.toml names the accounts.
        #[arg(long)]
        data: PathBuf,
        /// The node's socket for calling it back (`notify`).
        #[arg(long)]
        node_socket: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mail-review: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Status { config } => {
            let path = match config {
                Some(p) => p,
                None => config::standalone_dir(|k| std::env::var(k).ok())?.join("config.toml"),
            };
            let c = Config::load(&path)?;
            let accounts: Map<String, Value> = c
                .accounts
                .iter()
                .map(|(name, a)| (name.clone(), a.describe()))
                .collect();
            let v = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config": path.display().to_string(),
                "default": c.default,
                "accounts": accounts,
                "server": "not checked: this build has no mail adapter",
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&v).expect("JSON serializes")
            );
            Ok(())
        }
        Command::Serve {
            socket,
            data,
            node_socket,
        } => {
            #[cfg(unix)]
            return mail_review::serve::run(&socket, &data, node_socket.as_deref()).await;
            #[cfg(not(unix))]
            return Err(format!(
                "serve needs Unix sockets ({socket:?}, {data:?}, {node_socket:?})"
            ));
        }
    }
}
