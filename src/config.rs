//! The accounts mail-review reaches, and how. Under Tracon they are the
//! instance's `<data>/plugin.toml`; standalone, `config.toml` in the config
//! directory (`$XDG_CONFIG_HOME/mail-review`, or `~/.config/mail-review`).
//! Both hold the same shape:
//!
//! ```toml
//! # The account a call reads when it names none.
//! default = "personal"
//!
//! [accounts.personal]
//! adapter = "imap"
//! host = "imap.example.com"
//! port = 993              # 993 for tls = "implicit", 143 for "starttls" unless given
//! tls = "implicit"        # or "starttls"
//! tls_trust = "system"    # or the absolute path of a PEM file: its certificates
//!                         # are then the only ones trusted
//! drafts_folder = "Drafts" # where draft_save saves; the folder the server marks
//!                         # \Drafts (SPECIAL-USE) unless given
//!
//! [accounts.other]
//! adapter = "proton-local-api"
//! base_url = "http://127.0.0.1:8080"
//! ```
//!
//! No secret is kept here: under Tracon the login comes with each call, lent
//! by the node; standalone, the CLI reads it from the environment (see
//! [`login_env`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

/// The binding a call reads with: `mail`, or `mail-<account>`.
pub const READ_CREDENTIAL: &str = "mail";
/// The binding an approved write saves with: `mail-write`, or
/// `mail-write-<account>`. Lent only to a call allowed on a card.
pub const WRITE_CREDENTIAL: &str = "mail-write";

/// The login fields an adapter may use: `USERNAME` and `PASSWORD` for IMAP,
/// `TOKEN` for proton-local-api.
pub const LOGIN_FIELDS: [&str; 3] = ["USERNAME", "PASSWORD", "TOKEN"];

/// The environment variable the standalone CLI reads `field` of `account`'s
/// login from: `MAIL_REVIEW_<ACCOUNT>_<FIELD>`, the account name upper-cased
/// with anything but letters and digits as `_` (so `work-imap` is
/// `MAIL_REVIEW_WORK_IMAP_PASSWORD`).
pub fn login_env(account: &str, field: &str) -> String {
    let account: String = account
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("MAIL_REVIEW_{account}_{field}")
}

/// The binding of `credential` a call naming `account` is lent, as the
/// node's `select = "account"` names it: the credential itself when the call
/// names none, `<credential>-<account>` otherwise.
pub fn binding(credential: &str, account: Option<&str>) -> String {
    match account {
        None => credential.to_string(),
        Some(a) => format!("{credential}-{a}"),
    }
}

/// An account name: 1-64 letters, digits, `_`, `-` or `.`, which a Tracon
/// binding name (`mail-<account>`) can hold. `write` and `write-...` are
/// refused: `mail-write...` is the write credential's, and the node would
/// refuse to lend it to a read.
pub fn account_name(raw: &str) -> Result<&str, String> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "account {raw:?} must be 1-64 letters, digits, '_', '-' or '.'"
        ));
    }
    if raw == "write" || raw.starts_with("write-") {
        return Err(format!(
            "account {raw:?} would be lent mail-{raw}, which is the write credential's binding; \
             name it otherwise"
        ));
    }
    Ok(raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// TLS from the first byte (IMAPS, usually port 993).
    Implicit,
    /// Plain IMAP upgraded with STARTTLS before login (usually port 143).
    Starttls,
}

/// Which certificates a TLS connection trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsTrust {
    /// The system's roots.
    System,
    /// Only the certificates in this PEM file, as for a local service with a
    /// certificate of its own.
    Pem(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    Imap {
        host: String,
        port: u16,
        tls: Tls,
        tls_trust: TlsTrust,
        /// The folder drafts are saved in, by name as `folders` lists it;
        /// `None` for the one the server marks `\Drafts`.
        drafts_folder: Option<String>,
    },
    ProtonLocalApi {
        base_url: String,
    },
}

impl Account {
    pub fn adapter(&self) -> &'static str {
        match self {
            Account::Imap { .. } => "imap",
            Account::ProtonLocalApi { .. } => "proton-local-api",
        }
    }

    /// What the account is configured with, as `status` shows it.
    pub fn describe(&self) -> Value {
        match self {
            Account::Imap {
                host,
                port,
                tls,
                tls_trust,
                drafts_folder,
            } => json!({
                "adapter": self.adapter(),
                "host": host,
                "port": port,
                "tls": match tls { Tls::Implicit => "implicit", Tls::Starttls => "starttls" },
                "tls_trust": match tls_trust {
                    TlsTrust::System => "system".to_string(),
                    TlsTrust::Pem(p) => p.display().to_string(),
                },
                "drafts_folder": drafts_folder,
            }),
            Account::ProtonLocalApi { base_url } => json!({
                "adapter": self.adapter(),
                "base_url": base_url,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "adapter", rename_all = "kebab-case", deny_unknown_fields)]
enum RawAccount {
    Imap {
        host: String,
        port: Option<u16>,
        tls: Option<Tls>,
        tls_trust: Option<String>,
        drafts_folder: Option<String>,
    },
    ProtonLocalApi {
        base_url: String,
    },
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    default: Option<String>,
    #[serde(default)]
    accounts: BTreeMap<String, RawAccount>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// The account a call that names none reads.
    pub default: Option<String>,
    pub accounts: BTreeMap<String, Account>,
}

fn account(name: &str, raw: RawAccount) -> Result<Account, String> {
    Ok(match raw {
        RawAccount::Imap {
            host,
            port,
            tls,
            tls_trust,
            drafts_folder,
        } => {
            if host.trim().is_empty() || host.contains(['/', ' ']) {
                return Err(format!("accounts.{name}.host {host:?} is not a host name"));
            }
            let tls = tls.unwrap_or(Tls::Implicit);
            let port = port.unwrap_or(match tls {
                Tls::Implicit => 993,
                Tls::Starttls => 143,
            });
            if port == 0 {
                return Err(format!("accounts.{name}.port must be 1-65535"));
            }
            let tls_trust = match tls_trust.as_deref() {
                None | Some("system") => TlsTrust::System,
                Some(p) if Path::new(p).is_absolute() => TlsTrust::Pem(PathBuf::from(p)),
                Some(p) => {
                    return Err(format!(
                        "accounts.{name}.tls_trust {p:?} is neither \"system\" nor an absolute path"
                    ));
                }
            };
            if let Some(f) = &drafts_folder
                && (f.trim().is_empty() || f.chars().any(char::is_control))
            {
                return Err(format!(
                    "accounts.{name}.drafts_folder {f:?} is not a folder name"
                ));
            }
            Account::Imap {
                host,
                port,
                tls,
                tls_trust,
                drafts_folder,
            }
        }
        RawAccount::ProtonLocalApi { base_url } => {
            let rest = base_url
                .strip_prefix("http://")
                .or_else(|| base_url.strip_prefix("https://"));
            let authority = rest.map(|r| r.split('/').next().unwrap_or_default());
            match authority {
                Some(a) if !a.is_empty() && !a.contains('@') => {}
                _ => {
                    return Err(format!(
                        "accounts.{name}.base_url {base_url:?} must be an http:// or https:// URL \
                         with a host and no credentials"
                    ));
                }
            }
            Account::ProtonLocalApi {
                base_url: base_url.trim_end_matches('/').to_string(),
            }
        }
    })
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut accounts = BTreeMap::new();
        for (name, raw) in raw.accounts {
            account_name(&name)?;
            accounts.insert(name.clone(), account(&name, raw)?);
        }
        if let Some(d) = &raw.default
            && !accounts.contains_key(d)
        {
            return Err(format!(
                "default names account {d:?}, which is not configured"
            ));
        }
        Ok(Self {
            default: raw.default,
            accounts,
        })
    }

    /// Read `path` when it exists. A missing file configures no account; an
    /// unreadable or invalid one is an error naming it.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// The account a call reads: the one it names, or the default.
    pub fn account(&self, named: Option<&str>) -> Result<(&str, &Account), String> {
        let name = match named.or(self.default.as_deref()) {
            Some(n) => n,
            None => return Err("the call names no account and no default is configured".into()),
        };
        self.accounts
            .get_key_value(name)
            .map(|(k, v)| (k.as_str(), v))
            .ok_or_else(|| format!("account {name:?} is not configured"))
    }
}

/// `<data>/plugin.toml`: the one place a node gives a plugin instance its own
/// configuration.
pub fn plugin_file(data: &Path) -> PathBuf {
    data.join("plugin.toml")
}

/// The standalone configuration directory: `$XDG_CONFIG_HOME/mail-review`, or
/// `~/.config/mail-review`.
pub fn standalone_dir(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    if let Some(x) = get("XDG_CONFIG_HOME").filter(|x| Path::new(x).is_absolute()) {
        return Ok(Path::new(&x).join("mail-review"));
    }
    let home = get("HOME")
        .filter(|h| !h.is_empty())
        .ok_or("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(Path::new(&home).join(".config").join("mail-review"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: &str = r#"
        default = "personal"

        [accounts.personal]
        adapter = "imap"
        host = "imap.example.com"

        [accounts.local]
        adapter = "imap"
        host = "127.0.0.1"
        port = 1143
        tls = "starttls"
        tls_trust = "/etc/mail-review/local.pem"
        drafts_folder = "Entwürfe"

        [accounts.other]
        adapter = "proton-local-api"
        base_url = "http://127.0.0.1:8080/"
    "#;

    #[test]
    fn both_adapters_parse_with_their_defaults() {
        let c = Config::parse(BOTH).unwrap();
        assert_eq!(c.default.as_deref(), Some("personal"));
        assert_eq!(
            c.accounts["personal"],
            Account::Imap {
                host: "imap.example.com".into(),
                port: 993,
                tls: Tls::Implicit,
                tls_trust: TlsTrust::System,
                drafts_folder: None,
            }
        );
        assert_eq!(
            c.accounts["local"],
            Account::Imap {
                host: "127.0.0.1".into(),
                port: 1143,
                tls: Tls::Starttls,
                tls_trust: TlsTrust::Pem("/etc/mail-review/local.pem".into()),
                drafts_folder: Some("Entwürfe".into()),
            }
        );
        assert_eq!(
            c.accounts["other"],
            Account::ProtonLocalApi {
                base_url: "http://127.0.0.1:8080".into()
            }
        );
        assert_eq!(c.account(None).unwrap().0, "personal");
        assert_eq!(
            c.account(Some("other")).unwrap().1.adapter(),
            "proton-local-api"
        );
        assert!(c.account(Some("nope")).is_err());
    }

    #[test]
    fn mistakes_are_refused_by_name() {
        for (bad, says) in [
            ("[accounts.a]\nadapter = \"pop3\"\nhost = \"h\"", "pop3"),
            (
                "[accounts.a]\nadapter = \"imap\"\nhost = \"h\"\npassword = \"x\"",
                "password",
            ),
            (
                "[accounts.a]\nadapter = \"imap\"\nhost = \"h\"\ntls = \"none\"",
                "none",
            ),
            (
                "[accounts.a]\nadapter = \"imap\"\nhost = \"h\"\ntls_trust = \"x.pem\"",
                "tls_trust",
            ),
            (
                "[accounts.a]\nadapter = \"imap\"\nhost = \"h\"\ndrafts_folder = \" \"",
                "drafts_folder",
            ),
            (
                "[accounts.a]\nadapter = \"proton-local-api\"\nbase_url = \"ftp://h\"",
                "base_url",
            ),
            (
                "[accounts.a]\nadapter = \"proton-local-api\"\nbase_url = \"http://u:p@h\"",
                "base_url",
            ),
            (
                "[accounts.write]\nadapter = \"imap\"\nhost = \"h\"",
                "write credential",
            ),
            (
                "[accounts.write-x]\nadapter = \"imap\"\nhost = \"h\"",
                "write credential",
            ),
            (
                "[accounts.\"a b\"]\nadapter = \"imap\"\nhost = \"h\"",
                "letters",
            ),
            ("default = \"a\"", "not configured"),
        ] {
            let err = Config::parse(bad).unwrap_err();
            assert!(err.contains(says), "{bad}: {err}");
        }
    }

    #[test]
    fn a_missing_file_configures_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::load(&plugin_file(dir.path())).unwrap();
        assert_eq!(c, Config::default());
        assert!(c.account(None).is_err());
    }

    #[test]
    fn bindings_follow_the_select_rule() {
        assert_eq!(binding(READ_CREDENTIAL, None), "mail");
        assert_eq!(binding(READ_CREDENTIAL, Some("work")), "mail-work");
        assert_eq!(binding(WRITE_CREDENTIAL, Some("work")), "mail-write-work");
    }

    #[test]
    fn standalone_logins_are_named_for_their_account() {
        assert_eq!(
            login_env("work-imap", "PASSWORD"),
            "MAIL_REVIEW_WORK_IMAP_PASSWORD"
        );
        assert_eq!(
            login_env("personal", "USERNAME"),
            "MAIL_REVIEW_PERSONAL_USERNAME"
        );
    }

    #[test]
    fn the_standalone_directory_follows_xdg() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            standalone_dir(env(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])).unwrap(),
            Path::new("/x/mail-review")
        );
        assert_eq!(
            standalone_dir(env(&[("XDG_CONFIG_HOME", "rel"), ("HOME", "/h")])).unwrap(),
            Path::new("/h/.config/mail-review")
        );
        assert!(standalone_dir(env(&[])).is_err());
    }
}
