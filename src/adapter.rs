//! What every mail backend answers, in terms neither IMAP's folders and UIDs
//! nor an HTTP API's labels and conversations leak into: folders, a paged
//! search, one message, and the conversation it belongs to; and the one
//! write, saving a draft.
//!
//! An adapter is made for one call, with the account's configuration and the
//! login lent for that call, and keeps nothing once the call is answered.
//! Message ids, thread ids and cursors are strings the adapter mints; callers
//! pass them back and never parse them.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;

use serde::Serialize;

/// The most text a body is given as: the rest is cut, with a marker saying
/// so.
pub const BODY_CAP: usize = 64 * 1024;
/// Rows a search page holds unless the call says.
pub const PAGE_DEFAULT: u32 = 20;
/// The most rows a search page holds.
pub const PAGE_MAX: u32 = 50;
/// The most messages a thread answers with: the newest ones, when it holds
/// more.
pub const THREAD_MAX: usize = 50;

/// The fields of the login lent for a call (`USERNAME` and `PASSWORD` for
/// IMAP, `TOKEN` for proton-local-api). Never shown: `Debug` names the
/// fields only.
#[derive(Clone, Default)]
pub struct Login(HashMap<String, String>);

impl Login {
    pub fn new(fields: HashMap<String, String>) -> Self {
        Self(fields)
    }

    pub fn field(&self, name: &str) -> Result<&str, Error> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::Login(format!("the login lent has no {name}")))
    }

    /// Every secret value, for scrubbing them from anything a server says.
    pub(crate) fn values(&self) -> impl Iterator<Item = &str> {
        self.0.values().map(String::as_str).filter(|v| v.len() >= 4)
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&String> = self.0.keys().collect();
        names.sort();
        f.debug_tuple("Login").field(&names).finish()
    }
}

/// Why an operation could not be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The call's own arguments are wrong.
    Input(String),
    /// The message is no longer where its id says (moved, deleted, or the
    /// folder was rebuilt).
    Gone(String),
    /// The server could not be reached, or TLS failed.
    Unreachable(String),
    /// The server refused the login, or no usable login was lent.
    Login(String),
    /// The server refused or failed a command.
    Server(String),
    /// What an approved write's card showed has changed since: nothing was
    /// saved.
    Stale(String),
    /// The service holds the mailbox locked until a person acts on it (a
    /// proton-local-api service that is sealed or logged out): nothing is
    /// wrong with the call. `state` is the service's own name for it.
    Locked { state: String, message: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Input(m) => write!(f, "{m}"),
            Error::Gone(m) => write!(f, "message no longer at this id: {m}"),
            Error::Unreachable(m) => write!(f, "server unreachable: {m}"),
            Error::Login(m) => write!(f, "login failed: {m}"),
            Error::Server(m) => write!(f, "server error: {m}"),
            Error::Stale(m) => write!(f, "stale: {m}"),
            Error::Locked { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {}

/// The first byte of each kind of opaque id the adapters mint (base64url of
/// that byte and the id's fields), so that an id given to an account of the
/// other adapter is refused by name rather than misread.
pub(crate) mod id_kind {
    pub const IMAP_MESSAGE: u8 = 1;
    pub const IMAP_CURSOR: u8 = 2;
    pub const PROTON_MESSAGE: u8 = 3;
    pub const PROTON_CURSOR: u8 = 4;
}

/// When `raw` is an id another adapter minted, what it is, to say so.
pub(crate) fn foreign_id(raw: &str, mine: &[u8]) -> Option<&'static str> {
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.trim())
        .ok()?;
    let first = *b.first()?;
    if mine.contains(&first) {
        return None;
    }
    match first {
        id_kind::IMAP_MESSAGE => Some("a message id from an IMAP account"),
        id_kind::IMAP_CURSOR => Some("a search cursor from an IMAP account"),
        id_kind::PROTON_MESSAGE => Some("a message id from a proton-local-api account"),
        id_kind::PROTON_CURSOR => Some("a search cursor from a proton-local-api account"),
        _ => None,
    }
}

/// A date as search takes it, YYYY-MM-DD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let bad = || format!("{raw:?} is not a date as YYYY-MM-DD");
        let mut it = raw.splitn(3, '-');
        let (y, m, d) = match (it.next(), it.next(), it.next()) {
            (Some(y), Some(m), Some(d)) if y.len() == 4 && m.len() == 2 && d.len() == 2 => {
                (y, m, d)
            }
            _ => return Err(bad()),
        };
        let num = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u16>().ok())
                .flatten()
        };
        let (year, month, day) = match (num(y), num(m), num(d)) {
            (Some(y), Some(m), Some(d)) => (y, m as u8, d as u8),
            _ => return Err(bad()),
        };
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(bad()),
        };
        if year < 1970 || day == 0 || day > days {
            return Err(bad());
        }
        Ok(Self { year, month, day })
    }
}

/// A folder (IMAP) or label (proton-local-api).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Folder {
    /// The name search takes.
    pub name: String,
    /// The backend's own id for it; for IMAP, the name.
    pub id: String,
    /// inbox, drafts, sent, archive, junk, trash, all or flagged, when the
    /// server marks one.
    pub role: Option<&'static str>,
    /// Messages in it, when the server says.
    pub total: Option<u32>,
    pub unread: Option<u32>,
}

/// What search looks for. Every condition given must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Search {
    /// The folder's name, as folders gives it; the inbox when `None`.
    pub folder: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    pub text: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    pub unread: bool,
    /// 1 to [`PAGE_MAX`].
    pub limit: u32,
    /// A page's `next_cursor`, to read on from there.
    pub cursor: Option<String>,
}

/// One row of a search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub id: String,
    pub thread_id: String,
    pub date: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub subject: Option<String>,
    pub unread: bool,
    pub has_attachments: bool,
}

/// One page of a search, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Page {
    pub folder: String,
    pub messages: Vec<Summary>,
    /// How many messages match, across every page.
    pub total: usize,
    /// Pass back as `cursor` for the next page; `None` on the last one.
    pub next_cursor: Option<String>,
    /// How the backend searched.
    pub method: String,
}

/// A message's body as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Body {
    pub text: String,
    /// Which part the text came from: `text`, `html` (converted), or `none`.
    pub source: &'static str,
    /// Whether the text was cut at [`BODY_CAP`]; the text then ends with a
    /// marker saying so.
    pub truncated: bool,
}

/// An attachment, listed and never fetched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attachment {
    pub name: Option<String>,
    pub mime_type: String,
    /// Decoded size in bytes.
    pub size: usize,
}

/// One message in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub id: String,
    pub thread_id: String,
    pub folder: String,
    pub date: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub unread: bool,
    pub body: Body,
    pub attachments: Vec<Attachment>,
}

/// One message of a thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreadMessage {
    pub id: String,
    pub date: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub subject: Option<String>,
    pub unread: bool,
    pub body: Body,
}

/// A conversation, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Thread {
    pub thread_id: String,
    /// What the conversation was looked for in; for IMAP, the folder of the
    /// message asked about.
    pub scope: String,
    /// How the conversation was found.
    pub method: String,
    pub messages: Vec<ThreadMessage>,
    /// How many older messages were left out to stay within [`THREAD_MAX`].
    pub omitted: usize,
}

/// A draft to save: plain text, never sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    /// Recipients, each `addr@domain` or `Name <addr@domain>`, checked.
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    /// Plain text, with any line endings.
    pub body: String,
    /// The id of the message this answers, as the reads gave it.
    pub in_reply_to: Option<String>,
    /// The id of a draft this one takes the place of, removed once this one
    /// is saved.
    pub replace: Option<String>,
    /// What names this save, so that saving it again finds the draft the
    /// first save made rather than making a second (under Tracon, the
    /// approval it was allowed on).
    pub key: Option<String>,
}

/// A draft saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Saved {
    /// The new draft's id, as `read` takes it.
    pub id: String,
    /// The folder (IMAP) or label it was saved in.
    pub folder: String,
    /// Its Message-ID, without angle brackets.
    pub message_id: String,
    /// The id of the draft it replaced, now removed.
    pub replaced: Option<String>,
    /// Whether it carries In-Reply-To and References for the message it
    /// answers (`false` when that message has no Message-ID).
    pub threaded: bool,
    /// Saved by an earlier attempt with the same key: nothing was saved
    /// twice.
    pub already_saved: bool,
    /// How the backend saved it.
    pub method: String,
}

/// Whether the server answers and takes the login, as `status` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reach {
    pub reachable: bool,
    /// `ok`, `refused`, or `not tried` (when the server was not reached or
    /// no login was lent).
    pub login: &'static str,
    /// What went wrong, when something did. Never holds a secret.
    pub error: Option<String>,
    /// What the service says of itself, for a backend that reports a state
    /// of its own (proton-local-api); absent for IMAP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceState>,
}

/// A service's own account of itself, as `status` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceState {
    /// proton-local-api: `unsealed`, `sealed`, `logged_out` or
    /// `awaiting_2fa`.
    pub state: String,
    /// What the state means for a call, in words.
    pub meaning: String,
    /// Whether the service saves drafts at all, when it said (it needs the
    /// read login to say).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writes_enabled: Option<bool>,
}

/// One backend, for one call. Each operation connects, logs in, does its
/// work and disconnects; nothing outlives it.
pub trait Adapter: Send + Sync {
    /// Reach the server and log in, reporting rather than failing.
    fn check(&self) -> impl Future<Output = Reach> + Send;
    fn folders(&self) -> impl Future<Output = Result<Vec<Folder>, Error>> + Send;
    fn search(&self, query: &Search) -> impl Future<Output = Result<Page, Error>> + Send;
    fn read(&self, id: &str) -> impl Future<Output = Result<Message, Error>> + Send;
    fn thread(&self, id: &str) -> impl Future<Output = Result<Thread, Error>> + Send;

    /// The version of the draft `id` names: a string that changes whenever
    /// the draft does (IMAP: where it is and when it arrived; an HTTP API:
    /// its last-modified time). Refused for a message that is not a draft.
    fn draft_version(&self, id: &str) -> impl Future<Output = Result<String, Error>> + Send;

    /// Save `draft`, replacing `draft.replace` when it names one. With
    /// `expected`, the replaced draft must still be at that version (as
    /// [`Adapter::draft_version`] gave it), or nothing is saved and the
    /// answer is [`Error::Stale`].
    fn save_draft(
        &self,
        draft: &Draft,
        expected: Option<&str>,
    ) -> impl Future<Output = Result<Saved, Error>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_checked() {
        assert_eq!(
            Date::parse("2024-02-29").unwrap(),
            Date {
                year: 2024,
                month: 2,
                day: 29
            }
        );
        for bad in [
            "2023-02-29",
            "2024-13-01",
            "2024-1-01",
            "24-01-01",
            "2024-01-00",
            "2024-04-31",
            "2024-01-01T00:00",
            "+024-01-01",
            "",
        ] {
            assert!(Date::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_login_never_shows_its_values() {
        let login = Login::new(HashMap::from([
            ("USERNAME".to_string(), "me".to_string()),
            ("PASSWORD".to_string(), "hunter22".to_string()),
        ]));
        let shown = format!("{login:?}");
        assert!(!shown.contains("hunter22"), "{shown}");
        assert!(shown.contains("PASSWORD"), "{shown}");
        assert_eq!(login.field("USERNAME").unwrap(), "me");
        assert!(matches!(login.field("TOKEN"), Err(Error::Login(_))));
    }
}
