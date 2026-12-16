use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};

use mail_review::adapter::Login;
use mail_review::config::{self, Account, Config};
use mail_review::tools;

/// Mail for agents that reads and saves drafts, never sends, and saves
/// nothing without review.
///
/// Standalone, the accounts come from config.toml in
/// $XDG_CONFIG_HOME/mail-review (or ~/.config/mail-review), and each
/// account's login from the environment: MAIL_REVIEW_<ACCOUNT>_USERNAME and
/// MAIL_REVIEW_<ACCOUNT>_PASSWORD for IMAP, MAIL_REVIEW_<ACCOUNT>_TOKEN for
/// proton-local-api, the account name upper-cased with anything but letters
/// and digits as `_`. Every command answers in JSON.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Common {
    /// The configuration file, in place of config.toml in
    /// $XDG_CONFIG_HOME/mail-review (or ~/.config/mail-review).
    #[arg(long, env = "MAIL_REVIEW_CONFIG")]
    config: Option<PathBuf>,
    /// The account to read; the configured default unless given.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Show the configured accounts, and whether the server answers and
    /// takes the account's login.
    Status {
        #[command(flatten)]
        common: Common,
    },
    /// List the account's folders with their roles and counts.
    Folders {
        #[command(flatten)]
        common: Common,
    },
    /// Search one folder, newest first, a page at a time.
    Search {
        #[command(flatten)]
        common: Common,
        /// The folder; INBOX unless given.
        #[arg(long)]
        folder: Option<String>,
        /// Sender address or name contains this.
        #[arg(long)]
        from: Option<String>,
        /// A recipient's address or name contains this.
        #[arg(long)]
        to: Option<String>,
        /// Subject contains this.
        #[arg(long)]
        subject: Option<String>,
        /// Headers or body contain this.
        #[arg(long)]
        text: Option<String>,
        /// Received on or after this date, YYYY-MM-DD.
        #[arg(long)]
        since: Option<String>,
        /// Received before this date, YYYY-MM-DD.
        #[arg(long)]
        before: Option<String>,
        /// Only unread messages.
        #[arg(long)]
        unread: bool,
        /// At most 50, 20 unless given.
        #[arg(long)]
        limit: Option<i64>,
        /// The next_cursor a page gave, to read on from there.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Read one message in full. Marks nothing read.
    Read {
        #[command(flatten)]
        common: Common,
        /// The message's id, as search, read or thread gave it.
        id: String,
    },
    /// Read the conversation a message belongs to, oldest first.
    Thread {
        #[command(flatten)]
        common: Common,
        /// The message's id, as search, read or thread gave it.
        id: String,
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

fn print(v: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).expect("JSON serializes")
    );
}

impl Common {
    fn load(&self) -> Result<(PathBuf, Config), String> {
        let path = match &self.config {
            Some(p) => p.clone(),
            None => config::standalone_dir(|k| std::env::var(k).ok())?.join("config.toml"),
        };
        let c = Config::load(&path)?;
        Ok((path, c))
    }
}

/// The login fields the environment holds for `account`.
fn env_login(account: &str) -> HashMap<String, String> {
    config::LOGIN_FIELDS
        .iter()
        .filter_map(|f| {
            std::env::var(config::login_env(account, f))
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (f.to_string(), v))
        })
        .collect()
}

/// The variables an account's login is read from, for messages and status.
fn login_vars(account: &str, configured: &Account) -> Vec<String> {
    let fields: &[&str] = match configured {
        Account::Imap { .. } => &["USERNAME", "PASSWORD"],
        Account::ProtonLocalApi { .. } => &["TOKEN"],
    };
    fields
        .iter()
        .map(|f| config::login_env(account, f))
        .collect()
}

async fn read_tool(common: &Common, tool: &str, args: Value) -> Result<(), String> {
    let (_, c) = common.load()?;
    if let Some(a) = &common.account {
        config::account_name(a)?;
    }
    let (name, configured) = c.account(common.account.as_deref())?;
    let fields = env_login(name);
    if fields.is_empty() {
        return Err(format!(
            "no login for account {name}: set {} in the environment",
            login_vars(name, configured).join(" and ")
        ));
    }
    let backend =
        tools::backend(configured, Login::new(fields), None).map_err(|e| e.to_string())?;
    let answer = backend.call(tool, &args).await.map_err(|e| e.to_string())?;
    print(&answer);
    Ok(())
}

async fn status(common: &Common) -> Result<(), String> {
    let (path, c) = common.load()?;
    let accounts: Map<String, Value> = c
        .accounts
        .iter()
        .map(|(name, a)| (name.clone(), a.describe()))
        .collect();
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "config": path.display().to_string(),
        "default": c.default,
        "accounts": accounts,
    });
    match c.account(common.account.as_deref()) {
        Ok((name, configured)) => {
            let fields = env_login(name);
            let mut set: Vec<&String> = fields.keys().collect();
            set.sort();
            v["account"] = json!(name);
            v["login_env"] = json!(login_vars(name, configured));
            v["login_fields_set"] = json!(set);
            let login = (!fields.is_empty()).then(|| Login::new(fields.clone()));
            v["server"] = tools::server_status(configured, login).await;
        }
        Err(e) => {
            v["account"] = Value::Null;
            v["server"] = json!({ "checked": false, "error": e });
        }
    }
    print(&v);
    Ok(())
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Status { common } => status(&common).await,
        Command::Folders { common } => read_tool(&common, "folders", json!({})).await,
        Command::Search {
            common,
            folder,
            from,
            to,
            subject,
            text,
            since,
            before,
            unread,
            limit,
            cursor,
        } => {
            let args = json!({
                "folder": folder, "from": from, "to": to, "subject": subject, "text": text,
                "since": since, "before": before, "unread": unread, "limit": limit,
                "cursor": cursor,
            });
            read_tool(&common, "search", args).await
        }
        Command::Read { common, id } => read_tool(&common, "read", json!({ "id": id })).await,
        Command::Thread { common, id } => read_tool(&common, "thread", json!({ "id": id })).await,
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
