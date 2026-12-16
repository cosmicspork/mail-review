//! The proton-local-api adapter: a proton-local-api service's JSON API over
//! HTTP, which holds a Proton mailbox decrypted on the operator's machine.
//!
//! Folders are the service's labels (system folders, folders and labels);
//! search is its message list, answered from its local index once that is
//! built; a message is read decrypted, with its text and HTML; a thread is
//! Proton's conversation. Reading never marks anything read: the service has
//! no route that would.
//!
//! Saving a draft is the one write, through the service's drafts routes
//! (`POST /v1/mail/drafts`, and `PUT /v1/mail/drafts/{id}` for a replace,
//! which updates the draft in place). Those take the write token when the
//! service has one, and the service saves only when started with
//! `--allow-writes`. It has no route that sends.
//!
//! Every call sends `Authorization: Bearer <TOKEN>`. While the service is
//! sealed or logged out it answers `423`, which becomes [`Error::Locked`]:
//! nothing is wrong with the call, and the operator has to act. Each call
//! makes its own client and keeps nothing.

pub mod id;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

use crate::adapter::{
    Adapter, Attachment, Body, Date, Draft, Error, Folder, Login, Message, Page, Reach, Saved,
    Search, ServiceState, Summary, THREAD_MAX, Thread, ThreadMessage,
};
use crate::compose;
use crate::config::{Account, TlsTrust};
use crate::imap::tls_config;
use crate::message;
use id::{Cursor, MessageId};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// The most of one answer read. A conversation with 50 decrypted bodies is
/// the largest the service gives.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// How many drafts with the same subject and recipients are read to find
/// an earlier save of the same approved call.
const SAME_DRAFT_READS: usize = 5;
/// The label the service names `drafts`: every draft, wherever it is.
const DRAFTS: &str = "drafts";

/// One proton-local-api account, for one call.
pub struct ProtonLocalApi {
    base_url: String,
    /// The read login, `TOKEN`.
    login: Login,
    /// The write login, lent only to an approved `draft_save`.
    write: Option<Login>,
    client: reqwest::Client,
}

/// Which token a request goes with.
#[derive(Clone, Copy)]
enum Token {
    /// None: `/healthz` takes no token.
    None,
    Read,
    Write,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiAddress {
    name: String,
    address: String,
}

impl ApiAddress {
    /// As the IMAP adapter shows a mailbox: `Name <addr>`, or `addr`.
    fn shown(&self) -> String {
        if self.name.trim().is_empty() {
            self.address.clone()
        } else {
            format!("{} <{}>", self.name, self.address)
        }
    }
}

fn shown(list: &[ApiAddress]) -> Vec<String> {
    list.iter().map(ApiAddress::shown).collect()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiLabel {
    id: String,
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: String,
    total: u32,
    unread: u32,
}

impl ApiLabel {
    /// The name `folders` gives and `search` takes: a nested folder's path.
    fn name(&self) -> &str {
        if self.path.is_empty() {
            &self.name
        } else {
            &self.path
        }
    }
}

#[derive(Deserialize)]
struct ApiLabels {
    labels: Vec<ApiLabel>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiMeta {
    id: String,
    conversation_id: String,
    message_id: String,
    subject: String,
    from: Option<ApiAddress>,
    to: Vec<ApiAddress>,
    cc: Vec<ApiAddress>,
    bcc: Vec<ApiAddress>,
    time: String,
    size: i64,
    unread: bool,
    draft: bool,
    label_ids: Vec<String>,
    num_attachments: u32,
}

impl ApiMeta {
    fn minted(&self) -> String {
        MessageId {
            id: self.id.clone(),
            conversation: self.conversation_id.clone(),
        }
        .mint()
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiAttachment {
    name: String,
    size: i64,
    mime_type: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiMessage {
    #[serde(flatten)]
    meta: ApiMeta,
    headers: HashMap<String, Vec<String>>,
    text: String,
    html: String,
    text_from_html: bool,
    attachments: Vec<ApiAttachment>,
    error: String,
}

impl ApiMessage {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiPage {
    messages: Vec<ApiMeta>,
    total: usize,
    source: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiThread {
    messages: Vec<ApiMessage>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiSession {
    state: String,
    email: String,
    writes_enabled: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiStatus {
    session: ApiSession,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ApiHealth {
    state: String,
}

/// What `state` means for a call, in words.
fn meaning(state: &str) -> String {
    match state {
        "unsealed" => "unsealed: mail can be read".into(),
        "sealed" => "sealed: nothing can be read until the operator unseals it with the \
                     mailbox password on its admin page"
            .into(),
        "logged_out" => "logged out: nothing can be read until the operator logs it in again \
                         on its admin page"
            .into(),
        "awaiting_2fa" => "waiting for a two-factor code: nothing can be read until the \
                           operator finishes logging it in on its admin page"
            .into(),
        other => format!("{other}: a state this build does not know"),
    }
}

/// The error for a `423`: the service is locked, the call is not wrong.
pub fn locked(state: &str) -> Error {
    let message = match state {
        "logged_out" => {
            "the mail service is logged out of its mailbox. Nothing is wrong with this call: \
             the operator has to log the service in again on its admin page. Nothing was read \
             or saved; call again once that is done"
        }
        "awaiting_2fa" => {
            "the mail service is waiting for a two-factor code to finish logging in. Nothing \
             is wrong with this call: the operator has to finish logging it in on its admin \
             page. Nothing was read or saved; call again once that is done"
        }
        _ => {
            "the mail service is sealed: it keeps the mailbox locked until the operator \
             unseals it with the mailbox password on its admin page. Nothing is wrong with this \
             call, and nothing was read or saved; call again once it is unsealed"
        }
    };
    Error::Locked {
        state: state.to_string(),
        message: message.to_string(),
    }
}

/// A TLS configuration with no root at all, for an `http://` service: the
/// client needs one to be built, and never uses it.
fn no_tls() -> Result<ClientConfig, Error> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Unreachable(format!("TLS: {e}")))
        .map(|b| {
            b.with_root_certificates(RootCertStore::empty())
                .with_no_client_auth()
        })
}

/// A Message-ID as a header holds it, without angle brackets.
fn bare_id(raw: &str) -> Option<String> {
    let id = raw.split_whitespace().next()?;
    let id = id.trim_start_matches('<').trim_end_matches('>');
    (!id.is_empty()).then(|| id.to_string())
}

/// Text compared as a saved draft holds it: LF line endings, no trailing
/// space on any line (the service strips it before signing), none at the
/// end.
fn normal_text(s: &str) -> String {
    s.replace("\r\n", "\n")
        .replace('\r', "\n")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim_end()
        .to_string()
}

fn address_set<'a>(list: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    list.into_iter().map(str::to_ascii_lowercase).collect()
}

/// The day before `d`.
fn day_before(d: Date) -> Date {
    if d.day > 1 {
        return Date {
            day: d.day - 1,
            ..d
        };
    }
    let (year, month) = if d.month == 1 {
        (d.year - 1, 12)
    } else {
        (d.year, d.month - 1)
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let day = match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 31,
    };
    Date { year, month, day }
}

fn ymd(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year, d.month, d.day)
}

/// A digest of everything that decides which rows a search gives, and in
/// what pages.
fn digest(q: &Search, label: &str) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"mail-review proton search\0");
    for part in [
        Some(label),
        q.from.as_deref(),
        q.to.as_deref(),
        q.subject.as_deref(),
        q.text.as_deref(),
    ] {
        match part {
            Some(p) => {
                h.update([1]);
                h.update((p.len() as u64).to_be_bytes());
                h.update(p.as_bytes());
            }
            None => h.update([0]),
        }
    }
    for d in [q.since, q.before] {
        h.update(d.map(ymd).unwrap_or_default().as_bytes());
        h.update([0]);
    }
    h.update([u8::from(q.unread)]);
    h.update(q.limit.to_be_bytes());
    h.finalize()[..8].try_into().expect("eight bytes")
}

/// inbox, drafts, sent, archive, junk, trash, all or flagged, for Proton's
/// fixed system label ids.
fn role(id: &str) -> Option<&'static str> {
    Some(match id {
        "0" => "inbox",
        "8" => "drafts",
        "7" => "sent",
        "6" => "archive",
        "4" => "junk",
        "3" => "trash",
        "5" => "all",
        "10" => "flagged",
        _ => return None,
    })
}

/// Whether a label is where a message is, rather than a tag on it: a user
/// folder, or a system folder a message is filed in.
fn is_location(label: &ApiLabel) -> bool {
    label.kind == "folder"
        || matches!(
            label.id.as_str(),
            "0" | "3" | "4" | "6" | "7" | "8" | "9" | "12"
        )
}

/// A thread id: the same for every message of one conversation.
fn thread_id(conversation: &str, fallback: &str) -> String {
    let root = if conversation.is_empty() {
        fallback
    } else {
        conversation
    };
    let digest = Sha256::digest(format!("proton conversation\0{root}").as_bytes());
    format!("t{}", hex::encode(&digest[..8]))
}

/// The body as text, as the IMAP adapter gives it: the text part, else the
/// HTML converted (links as numbered footnotes), cut at the cap.
fn body_of(m: &ApiMessage) -> Body {
    if !m.error.is_empty() {
        return Body {
            text: format!(
                "[mail-review: the service could not decrypt this body: {}]",
                m.error
            ),
            source: "none",
            truncated: false,
        };
    }
    if !m.text.is_empty() && !m.text_from_html {
        message::text_body(&m.text, "text")
    } else if !m.html.is_empty() {
        message::text_body(&message::html_to_text(&m.html), "html")
    } else if !m.text.is_empty() {
        message::text_body(&m.text, "html")
    } else {
        message::no_body()
    }
}

/// A draft's version: a digest of everything a person could change in it,
/// with Proton's time for it. The service gives no last-modified time of
/// its own.
fn version(m: &ApiMessage) -> String {
    let mut h = Sha256::new();
    let meta = &m.meta;
    let addresses = |l: &[ApiAddress]| shown(l).join("\n");
    for part in [
        meta.id.as_str(),
        meta.time.as_str(),
        &meta.size.to_string(),
        &meta.num_attachments.to_string(),
        &meta.subject,
        &meta
            .from
            .as_ref()
            .map(ApiAddress::shown)
            .unwrap_or_default(),
        &addresses(&meta.to),
        &addresses(&meta.cc),
        &addresses(&meta.bcc),
        &m.text,
        &m.html,
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("proton:{}", hex::encode(&h.finalize()[..16]))
}

fn summary(m: &ApiMeta) -> Summary {
    let id = m.minted();
    Summary {
        thread_id: thread_id(&m.conversation_id, &id),
        id,
        date: (!m.time.is_empty()).then(|| m.time.clone()),
        from: m.from.as_ref().map(ApiAddress::shown),
        to: shown(&m.to),
        subject: (!m.subject.is_empty()).then(|| m.subject.clone()),
        unread: m.unread,
        has_attachments: m.num_attachments > 0,
    }
}

impl ProtonLocalApi {
    /// The adapter for `account`, reading with `login` and, for an approved
    /// save, writing with `write`.
    pub fn new(account: &Account, login: Login, write: Option<Login>) -> Result<Self, Error> {
        let Account::ProtonLocalApi { base_url } = account else {
            return Err(Error::Input(format!(
                "the account's adapter is {}, not proton-local-api",
                account.adapter()
            )));
        };
        let tls = if base_url.starts_with("https://") {
            tls_config(&TlsTrust::System)?
        } else {
            no_tls()?
        };
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(CALL_TIMEOUT)
            // The token goes only where the configuration says: never to a
            // proxy from the environment, never on to a redirect.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("mail-review/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Unreachable(format!("HTTP client: {e}")))?;
        Ok(Self {
            base_url: base_url.clone(),
            login,
            write,
            client,
        })
    }

    /// What a server or library says, without a token in it and not too
    /// long to show.
    fn scrub(&self, said: impl std::fmt::Display) -> String {
        let mut s = said.to_string();
        let write = self.write.iter().flat_map(Login::values);
        for secret in self.login.values().chain(write) {
            s = s.replace(secret, "[redacted]");
        }
        if s.len() > 300 {
            let mut at = 300;
            while !s.is_char_boundary(at) {
                at -= 1;
            }
            s.truncate(at);
            s.push_str("...");
        }
        s
    }

    fn url(&self, segments: &[&str], query: &[(&str, String)]) -> Result<Url, Error> {
        let mut url = Url::parse(&self.base_url)
            .map_err(|e| Error::Input(format!("base_url {:?}: {e}", self.base_url)))?;
        url.path_segments_mut()
            .map_err(|_| Error::Input(format!("base_url {:?} takes no path", self.base_url)))?
            .pop_if_empty()
            .extend(segments);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn token(&self, which: Token) -> Result<Option<&str>, Error> {
        match which {
            Token::None => Ok(None),
            Token::Read => self.login.field("TOKEN").map(Some),
            Token::Write => match &self.write {
                Some(w) => w.field("TOKEN").map(Some).map_err(|_| {
                    Error::Login(
                        "the write login lent (mail-write) has no TOKEN: nothing was saved".into(),
                    )
                }),
                None => Err(Error::Login(
                    "no write login (mail-write) was lent for this save, and the service takes \
                     drafts only with it: nothing was saved"
                        .into(),
                )),
            },
        }
    }

    /// One request: the status and the body, read up to [`MAX_RESPONSE`].
    async fn exchange(
        &self,
        method: Method,
        url: Url,
        which: Token,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), Error> {
        let mut req = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(t) = self.token(which)? {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_string());
        }
        let mut res = req.send().await.map_err(|e| {
            let e = e.without_url();
            if e.is_timeout() {
                Error::Unreachable(format!("no answer within {} s", CALL_TIMEOUT.as_secs()))
            } else {
                Error::Unreachable(self.scrub(&e))
            }
        })?;
        let status = res.status().as_u16();
        let mut bytes = Vec::new();
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|e| Error::Server(self.scrub(e.without_url())))?
        {
            if bytes.len() + chunk.len() > MAX_RESPONSE {
                return Err(Error::Server(format!(
                    "the service answered with more than {} MiB",
                    MAX_RESPONSE / 1024 / 1024
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, bytes))
    }

    /// A request that must succeed. `gone` says what a `404` means for it:
    /// the message its id names is not there any more.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        which: Token,
        body: Option<&Value>,
        gone: Option<&str>,
    ) -> Result<T, Error> {
        let (status, bytes) = self.exchange(method, url, which, body).await?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&bytes).map_err(|e| {
                Error::Server(format!(
                    "the service answered with what is not its JSON: {e}"
                ))
            });
        }
        Err(self.failure(status, &bytes, which, gone))
    }

    /// The error a refused request becomes.
    fn failure(&self, status: u16, bytes: &[u8], which: Token, gone: Option<&str>) -> Error {
        let said: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
        let code = said["error"]["code"].as_str().unwrap_or_default();
        let message = self.scrub(said["error"]["message"].as_str().unwrap_or_default());
        match status {
            401 => Error::Login(match which {
                Token::Write => "the service refused the write token (the mail-write login): \
                                 nothing was saved"
                    .into(),
                _ => "the service refused the token (the mail login)".into(),
            }),
            423 => locked(if code.is_empty() { "sealed" } else { code }),
            404 if gone.is_some() => Error::Gone(gone.unwrap_or_default().to_string()),
            403 if code == "writes_disabled" => Error::Server(
                "the service does not save drafts: it was started without --allow-writes. \
                 Nothing was saved"
                    .into(),
            ),
            409 => Error::Input(format!(
                "{message}: only a draft can be replaced. Nothing was saved"
            )),
            400 | 413 | 415 => Error::Input(format!("the service refused it: {message}")),
            502 => Error::Server(format!(
                "Proton answered the service with an error: {message}"
            )),
            _ => Error::Server(format!(
                "the service answered {status}{}{message}",
                if message.is_empty() { "" } else { ": " }
            )),
        }
    }

    async fn get<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
        gone: Option<&str>,
    ) -> Result<T, Error> {
        let url = self.url(segments, query)?;
        self.call(Method::GET, url, Token::Read, None, gone).await
    }

    async fn labels(&self) -> Result<Vec<ApiLabel>, Error> {
        let l: ApiLabels = self.get(&["v1", "mail", "labels"], &[], None).await?;
        Ok(l.labels)
    }

    /// One message, decrypted.
    async fn message(&self, id: &MessageId) -> Result<ApiMessage, Error> {
        self.get(
            &["v1", "mail", "messages", &id.id],
            &[],
            Some("the service has no message with this id any more; it was deleted"),
        )
        .await
    }

    /// The label a search names: by name as `folders` gives it, by id, or
    /// by name in any case (so `INBOX` is the inbox, as for IMAP).
    fn resolve<'a>(labels: &'a [ApiLabel], folder: Option<&str>) -> Result<&'a ApiLabel, Error> {
        let Some(f) = folder else {
            return labels
                .iter()
                .find(|l| l.id == "0")
                .ok_or_else(|| Error::Server("the service lists no inbox".into()));
        };
        let named: Vec<&ApiLabel> = labels.iter().filter(|l| l.name() == f).collect();
        let found = match named.as_slice() {
            [one] => Some(*one),
            [] => labels.iter().find(|l| l.id == f).or_else(|| {
                let any_case: Vec<&ApiLabel> = labels
                    .iter()
                    .filter(|l| l.name().eq_ignore_ascii_case(f))
                    .collect();
                match any_case.as_slice() {
                    [one] => Some(*one),
                    _ => None,
                }
            }),
            _ => {
                return Err(Error::Input(format!(
                    "more than one folder or label is named {f:?}: pass the id folders gives \
                     for the one you mean"
                )));
            }
        };
        found.ok_or_else(|| {
            Error::Input(format!(
                "no folder or label is named {f:?}: folders lists them"
            ))
        })
    }

    /// The folder a message is in, by name: the first of its labels that is
    /// a location, else All Mail.
    fn folder_of(labels: &[ApiLabel], m: &ApiMeta) -> String {
        let by_id: HashMap<&str, &ApiLabel> = labels.iter().map(|l| (l.id.as_str(), l)).collect();
        m.label_ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()))
            .find(|l| is_location(l))
            .map(|l| l.name().to_string())
            .unwrap_or_else(|| "All Mail".into())
    }

    async fn search_in(&self, q: &Search) -> Result<Page, Error> {
        let labels = self.labels().await?;
        let label = Self::resolve(&labels, q.folder.as_deref())?;
        let search = digest(q, &label.id);
        let offset = match &q.cursor {
            None => 0,
            Some(c) => {
                let c = Cursor::parse(c).map_err(Error::Input)?;
                if c.search != search || c.offset % q.limit != 0 {
                    return Err(Error::Input(
                        "this cursor continues a different search: repeat that search's \
                         conditions, or start again without a cursor"
                            .into(),
                    ));
                }
                c.offset
            }
        };
        let mut query: Vec<(&str, String)> = vec![
            ("label", label.id.clone()),
            ("page", (offset / q.limit).to_string()),
            ("page_size", q.limit.to_string()),
            ("tz", "UTC".into()),
        ];
        for (key, value) in [
            ("from", &q.from),
            ("to", &q.to),
            ("subject", &q.subject),
            ("q", &q.text),
        ] {
            if let Some(v) = value {
                query.push((key, v.clone()));
            }
        }
        if let Some(d) = q.since {
            query.push(("after", ymd(d)));
        }
        if let Some(d) = q.before {
            // The service's before is inclusive, to the second.
            query.push(("before", format!("{}T23:59:59Z", ymd(day_before(d)))));
        }
        if q.unread {
            query.push(("unread", "true".into()));
        }
        let page: ApiPage = self.get(&["v1", "mail", "messages"], &query, None).await?;
        let shown = offset as usize + page.messages.len();
        let next_cursor = (!page.messages.is_empty() && shown < page.total).then(|| {
            Cursor {
                offset: offset + q.limit,
                search,
            }
            .mint()
        });
        let answered = match page.source.as_str() {
            "index" => "answered from the service's local index",
            "proton" => "passed to Proton's own filters while the service's index is still built",
            _ => "answered by the service",
        };
        Ok(Page {
            folder: label.name().to_string(),
            messages: page.messages.iter().map(summary).collect(),
            total: page.total,
            next_cursor,
            method: format!(
                "proton-local-api message list, {answered}; newest first. text matches the \
                 subject, sender and recipients only, never bodies (Proton stores them \
                 encrypted); since and before are UTC days. Paged by position, so mail that \
                 arrives or leaves between pages can shift rows across a page boundary"
            ),
        })
    }

    async fn read_in(&self, id: &MessageId) -> Result<Message, Error> {
        let m = self.message(id).await?;
        let labels = self.labels().await?;
        let minted = MessageId {
            id: m.meta.id.clone(),
            conversation: if m.meta.conversation_id.is_empty() {
                id.conversation.clone()
            } else {
                m.meta.conversation_id.clone()
            },
        }
        .mint();
        Ok(Message {
            thread_id: thread_id(&m.meta.conversation_id, &minted),
            folder: Self::folder_of(&labels, &m.meta),
            date: (!m.meta.time.is_empty()).then(|| m.meta.time.clone()),
            from: m.meta.from.as_ref().map(ApiAddress::shown),
            to: shown(&m.meta.to),
            cc: shown(&m.meta.cc),
            subject: (!m.meta.subject.is_empty()).then(|| m.meta.subject.clone()),
            message_id: bare_id(&m.meta.message_id)
                .or_else(|| m.header("Message-Id").and_then(bare_id)),
            in_reply_to: m.header("In-Reply-To").and_then(bare_id),
            unread: m.meta.unread,
            body: body_of(&m),
            attachments: m
                .attachments
                .iter()
                .map(|a| Attachment {
                    name: (!a.name.is_empty()).then(|| a.name.clone()),
                    mime_type: if a.mime_type.is_empty() {
                        "application/octet-stream".into()
                    } else {
                        a.mime_type.to_ascii_lowercase()
                    },
                    size: a.size.max(0) as usize,
                })
                .collect(),
            id: minted,
        })
    }

    async fn thread_in(&self, id: &MessageId) -> Result<Thread, Error> {
        let conversation = if id.conversation.is_empty() {
            self.message(id).await?.meta.conversation_id
        } else {
            id.conversation.clone()
        };
        if conversation.is_empty() {
            return Err(Error::Server(
                "the service did not say which conversation this message is in".into(),
            ));
        }
        let t: ApiThread = self
            .get(
                &["v1", "mail", "conversations", &conversation],
                &[("bodies", "true".into())],
                Some("the service has no conversation with this message any more; it was deleted"),
            )
            .await?;
        // Oldest first; the newest when there are too many to read.
        let omitted = t.messages.len().saturating_sub(THREAD_MAX);
        let messages = t.messages[omitted..]
            .iter()
            .map(|m| ThreadMessage {
                id: MessageId {
                    id: m.meta.id.clone(),
                    conversation: conversation.clone(),
                }
                .mint(),
                date: (!m.meta.time.is_empty()).then(|| m.meta.time.clone()),
                from: m.meta.from.as_ref().map(ApiAddress::shown),
                to: shown(&m.meta.to),
                subject: (!m.meta.subject.is_empty()).then(|| m.meta.subject.clone()),
                unread: m.meta.unread,
                body: body_of(m),
            })
            .collect();
        Ok(Thread {
            thread_id: thread_id(&conversation, ""),
            scope: "the whole conversation, in every folder".into(),
            method: "Proton's own conversation, as the service gives it: every message in it, \
                     whatever folder it is in"
                .into(),
            messages,
            omitted,
        })
    }

    /// A draft by its id, refused when it is not one.
    async fn draft_at(&self, id: &MessageId) -> Result<ApiMessage, Error> {
        let m = self.message(id).await?;
        if !m.meta.draft {
            return Err(Error::Input(
                "this id names a message that is not a draft: only a draft can be replaced".into(),
            ));
        }
        Ok(m)
    }

    /// The address drafts are saved from: the account's own, as the service
    /// reports it.
    async fn sender(&self) -> Result<String, Error> {
        let s: ApiStatus = self.get(&["v1", "status"], &[], None).await?;
        if s.session.email.is_empty() {
            return Err(Error::Server(
                "the service did not say which address the account sends from: nothing was \
                 saved"
                    .into(),
            ));
        }
        Ok(s.session.email)
    }

    /// Whether `m` holds what `draft` would save.
    fn holds(
        m: &ApiMessage,
        draft: &Draft,
        to: &[compose::Address],
        cc: &[compose::Address],
    ) -> bool {
        let ours = |l: &[compose::Address]| address_set(l.iter().map(|a| a.addr.as_str()));
        let theirs = |l: &[ApiAddress]| address_set(l.iter().map(|a| a.address.as_str()));
        m.meta.subject == draft.subject
            && theirs(&m.meta.to) == ours(to)
            && theirs(&m.meta.cc) == ours(cc)
            && m.meta.bcc.is_empty()
            && normal_text(&m.text) == normal_text(&draft.body)
    }

    /// A draft that already holds exactly what `draft` saves: an earlier
    /// save of the same approved call. The service takes no Message-ID for a
    /// draft, so this is found by content; only a few with the same subject
    /// and recipients are read.
    async fn earlier_save(
        &self,
        draft: &Draft,
        to: &[compose::Address],
        cc: &[compose::Address],
    ) -> Result<Option<ApiMessage>, Error> {
        let mut query = vec![("label", DRAFTS.to_string()), ("page_size", "50".into())];
        if !draft.subject.is_empty() {
            query.push(("subject", draft.subject.clone()));
        }
        let page: ApiPage = self.get(&["v1", "mail", "messages"], &query, None).await?;
        let ours = |l: &[compose::Address]| address_set(l.iter().map(|a| a.addr.as_str()));
        let theirs = |l: &[ApiAddress]| address_set(l.iter().map(|a| a.address.as_str()));
        let candidates = page.messages.iter().filter(|m| {
            m.draft
                && m.subject == draft.subject
                && theirs(&m.to) == ours(to)
                && theirs(&m.cc) == ours(cc)
        });
        for m in candidates.take(SAME_DRAFT_READS) {
            let full = self
                .message(&MessageId {
                    id: m.id.clone(),
                    conversation: m.conversation_id.clone(),
                })
                .await?;
            if Self::holds(&full, draft, to, cc) {
                return Ok(Some(full));
            }
        }
        Ok(None)
    }

    async fn save_in(&self, draft: &Draft, expected: Option<&str>) -> Result<Saved, Error> {
        // Asked first, so that a save without the write login touches
        // nothing.
        self.token(Token::Write)?;
        let to = compose::addresses(&draft.to).map_err(Error::Input)?;
        let cc = compose::addresses(&draft.cc).map_err(Error::Input)?;
        compose::check_subject(&draft.subject).map_err(Error::Input)?;
        let replace = draft
            .replace
            .as_deref()
            .map(MessageId::parse)
            .transpose()
            .map_err(Error::Input)?;
        let parent = draft
            .in_reply_to
            .as_deref()
            .map(MessageId::parse)
            .transpose()
            .map_err(Error::Input)?;
        let people = |l: &[compose::Address]| -> Vec<Value> {
            l.iter()
                .map(|a| match &a.name {
                    Some(n) => json!({ "name": n, "address": a.addr }),
                    None => json!({ "address": a.addr }),
                })
                .collect()
        };

        let Some(r) = replace else {
            if draft.key.is_some()
                && let Some(found) = self.earlier_save(draft, &to, &cc).await?
            {
                return Ok(Saved {
                    id: found.meta.minted(),
                    folder: "Drafts".into(),
                    message_id: bare_id(&found.meta.message_id).unwrap_or_default(),
                    replaced: None,
                    threaded: found.header("In-Reply-To").is_some(),
                    already_saved: true,
                    method: "found: a draft holding exactly this was already saved, taken as an \
                             earlier save of this same approved call (the service takes no \
                             Message-ID to find it by)"
                        .into(),
                });
            }
            let mut body = json!({
                "from": self.sender().await?,
                "to": people(&to),
                "cc": people(&cc),
                "bcc": [],
                "subject": draft.subject,
                "text": draft.body,
            });
            if let Some(p) = &parent {
                body["parent_id"] = json!(p.id);
                body["action"] = json!("reply");
            }
            let url = self.url(&["v1", "mail", "drafts"], &[])?;
            let m: ApiMessage = self
                .call(Method::POST, url, Token::Write, Some(&body), None)
                .await?;
            return Ok(Saved {
                id: m.meta.minted(),
                folder: "Drafts".into(),
                message_id: bare_id(&m.meta.message_id).unwrap_or_default(),
                replaced: None,
                threaded: parent.is_some(),
                already_saved: false,
                method: if parent.is_some() {
                    "proton-local-api POST /v1/mail/drafts as a reply; Proton sets In-Reply-To \
                     and References from the message it answers"
                        .into()
                } else {
                    "proton-local-api POST /v1/mail/drafts".into()
                },
            });
        };

        let current = match self.draft_at(&r).await {
            Err(Error::Gone(_)) if expected.is_some() => {
                return Err(Error::Stale(
                    "the draft this one replaces was removed since the card was shown: nothing \
                     was saved"
                        .into(),
                ));
            }
            other => other?,
        };
        if let Some(e) = expected
            && version(&current) != e
        {
            if draft.key.is_some() && Self::holds(&current, draft, &to, &cc) {
                return Ok(Saved {
                    id: current.meta.minted(),
                    folder: "Drafts".into(),
                    message_id: bare_id(&current.meta.message_id).unwrap_or_default(),
                    replaced: draft.replace.clone(),
                    threaded: current.header("In-Reply-To").is_some(),
                    already_saved: true,
                    method: "found: the draft already holds exactly this, so an earlier save of \
                             this same approved call went through"
                        .into(),
                });
            }
            return Err(Error::Stale(
                "the draft this one replaces changed since the card was shown: nothing was saved"
                    .into(),
            ));
        }
        // The draft keeps its sender: the service refuses to change it on a
        // draft with attachments.
        let from = match current.meta.from.as_ref().filter(|f| !f.address.is_empty()) {
            Some(f) => f.address.clone(),
            None => self.sender().await?,
        };
        let body = json!({
            "from": from,
            "to": people(&to),
            "cc": people(&cc),
            "bcc": [],
            "subject": draft.subject,
            "text": draft.body,
        });
        let url = self.url(&["v1", "mail", "drafts", &r.id], &[])?;
        let m: ApiMessage = self
            .call(
                Method::PUT,
                url,
                Token::Write,
                Some(&body),
                Some("the draft this one replaces is no longer there: nothing was saved"),
            )
            .await?;
        let mut method = "proton-local-api PUT /v1/mail/drafts/{id}: the draft was updated in \
                          place, so it keeps its id"
            .to_string();
        if parent.is_some() {
            method.push_str(
                "; Proton threads a draft only when it is created, so in_reply_to does not \
                 change what a replaced draft answers",
            );
        }
        Ok(Saved {
            id: MessageId {
                id: m.meta.id.clone(),
                conversation: if m.meta.conversation_id.is_empty() {
                    r.conversation.clone()
                } else {
                    m.meta.conversation_id.clone()
                },
            }
            .mint(),
            folder: "Drafts".into(),
            message_id: bare_id(&m.meta.message_id).unwrap_or_default(),
            replaced: draft.replace.clone(),
            threaded: m.header("In-Reply-To").is_some(),
            already_saved: false,
            method,
        })
    }
}

impl Adapter for ProtonLocalApi {
    /// `/healthz` (no token) for whether the service answers and its state,
    /// then `/v1/status` with the token for whether it takes it. A sealed
    /// service is reported, never an error.
    async fn check(&self) -> Reach {
        let health = match self.url(&["healthz"], &[]) {
            Ok(url) => self.exchange(Method::GET, url, Token::None, None).await,
            Err(e) => Err(e),
        };
        let state = match health {
            Err(e) => {
                return Reach {
                    reachable: false,
                    login: "not tried",
                    error: Some(e.to_string()),
                    service: None,
                };
            }
            Ok((200, bytes)) => serde_json::from_slice::<ApiHealth>(&bytes)
                .map(|h| h.state)
                .unwrap_or_default(),
            Ok((status, bytes)) => {
                return Reach {
                    reachable: true,
                    login: "not tried",
                    error: Some(self.failure(status, &bytes, Token::None, None).to_string()),
                    service: None,
                };
            }
        };
        let mut service = ServiceState {
            meaning: meaning(&state),
            state,
            writes_enabled: None,
        };
        if let Err(e) = self.token(Token::Read) {
            return Reach {
                reachable: true,
                login: "not tried",
                error: Some(e.to_string()),
                service: Some(service),
            };
        }
        let status: Result<ApiStatus, Error> = self.get(&["v1", "status"], &[], None).await;
        match status {
            Ok(s) => {
                if !s.session.state.is_empty() {
                    service.meaning = meaning(&s.session.state);
                    service.state = s.session.state;
                }
                service.writes_enabled = s.session.writes_enabled;
                Reach {
                    reachable: true,
                    login: "ok",
                    error: None,
                    service: Some(service),
                }
            }
            Err(e @ Error::Login(_)) => Reach {
                reachable: true,
                login: "refused",
                error: Some(e.to_string()),
                service: Some(service),
            },
            Err(e) => Reach {
                reachable: true,
                login: "not tried",
                error: Some(e.to_string()),
                service: Some(service),
            },
        }
    }

    async fn folders(&self) -> Result<Vec<Folder>, Error> {
        Ok(self
            .labels()
            .await?
            .iter()
            .map(|l| Folder {
                name: l.name().to_string(),
                id: l.id.clone(),
                role: role(&l.id),
                total: Some(l.total),
                unread: Some(l.unread),
            })
            .collect())
    }

    async fn search(&self, query: &Search) -> Result<Page, Error> {
        self.search_in(query).await
    }

    async fn read(&self, id: &str) -> Result<Message, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        self.read_in(&id).await
    }

    async fn thread(&self, id: &str) -> Result<Thread, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        self.thread_in(&id).await
    }

    async fn draft_version(&self, id: &str) -> Result<String, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        Ok(version(&self.draft_at(&id).await?))
    }

    async fn save_draft(&self, draft: &Draft, expected: Option<&str>) -> Result<Saved, Error> {
        self.save_in(draft, expected).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_day_before_crosses_months_years_and_leap_days() {
        let d = |s: &str| Date::parse(s).unwrap();
        assert_eq!(day_before(d("2026-12-16")), d("2026-12-15"));
        assert_eq!(day_before(d("2026-03-01")), d("2026-02-28"));
        assert_eq!(day_before(d("2024-03-01")), d("2024-02-29"));
        assert_eq!(day_before(d("2027-01-01")), d("2026-12-31"));
        assert_eq!(day_before(d("2026-05-01")), d("2026-04-30"));
    }

    #[test]
    fn bodies_prefer_text_and_convert_html() {
        let mut m = ApiMessage {
            text: "plain".into(),
            html: "<p>rich</p>".into(),
            ..ApiMessage::default()
        };
        assert_eq!(body_of(&m).source, "text");
        m.text_from_html = true;
        let b = body_of(&m);
        assert_eq!(b.source, "html");
        assert!(b.text.contains("rich"), "{}", b.text);
        m.error = "no key".into();
        assert_eq!(body_of(&m).source, "none");
        let long = ApiMessage {
            text: "x".repeat(crate::adapter::BODY_CAP + 10),
            ..ApiMessage::default()
        };
        assert!(body_of(&long).truncated);
    }

    #[test]
    fn message_ids_lose_their_brackets() {
        assert_eq!(bare_id("<a@b>").as_deref(), Some("a@b"));
        assert_eq!(bare_id(" <a@b> <c@d>").as_deref(), Some("a@b"));
        assert_eq!(bare_id("").as_deref(), None);
    }

    #[test]
    fn errors_never_carry_a_token() {
        let account = Account::ProtonLocalApi {
            base_url: "http://127.0.0.1:9".into(),
        };
        let login = |t: &str| Login::new(HashMap::from([("TOKEN".into(), t.into())]));
        let a = ProtonLocalApi::new(&account, login("read-secret"), Some(login("write-secret")))
            .unwrap();
        let s = a.scrub("bad read-secret and write-secret");
        assert!(!s.contains("secret"), "{s}");
    }
}
