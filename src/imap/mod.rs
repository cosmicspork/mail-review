//! The IMAP adapter: any IMAP4rev1 server, over implicit TLS or STARTTLS.
//!
//! Every operation opens one connection, logs in, opens its folder with
//! `EXAMINE` (read-only, so no flag can change), fetches bodies with
//! `BODY.PEEK[]` (so `\Seen` is never set), and logs out. Nothing is kept.
//!
//! Saving a draft is the one write: `APPEND` to the drafts folder (the one
//! the server marks `\Drafts`, or the account's `drafts_folder`), and for a
//! replace, `UID STORE` and `UID EXPUNGE` of exactly the old draft's UID,
//! which needs UIDPLUS. `APPEND` is written beneath async-imap too, as it
//! drops the APPENDUID the server answers with.
//!
//! Built on async-imap (tokio, imap-proto parser) with rustls. imap-proto
//! does not parse `THREAD` responses, so that one command is written to and
//! read from the TLS stream beneath async-imap, between two commands, when
//! async-imap has nothing buffered.

pub mod id;
pub mod query;
pub mod thread;
pub mod utf7;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_imap::imap_proto::rfc4315::UidSetMember;
use async_imap::imap_proto::{
    BodyStructure, Capability, ContentDisposition, Response, ResponseCode, Status,
};
use async_imap::types::{Fetch, Flag, NameAttribute};
use async_imap::{Authenticator, Client, Session};
use futures_util::TryStreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

use crate::adapter::{
    Adapter, Attachment, Body, Draft, Error, Folder, Login, Message, Page, Reach, Saved, Search,
    Summary, THREAD_MAX, Thread, ThreadMessage,
};
use crate::compose::{self, Compose};
use crate::config::{Account, Tls, TlsTrust};
use crate::message;
use id::{Cursor, MessageId};

pub type Stream = TlsStream<TcpStream>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// The largest message fetched whole. A bigger one is read by its header
/// only, and says so.
pub const MAX_MESSAGE: u32 = 64 * 1024 * 1024;
/// The most `THREAD` response read.
const MAX_THREAD_RESPONSE: usize = 16 * 1024 * 1024;
/// The most Message-IDs a derived thread searches on.
const MAX_THREAD_IDS: usize = 20;
/// The header fields a search row and a thread need, without the body.
const HEADER_FIELDS: &str =
    "BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT MESSAGE-ID IN-REPLY-TO REFERENCES)]";
/// The tag of the commands written beneath async-imap; its own tags are
/// different.
const RAW_TAG: &str = "mrraw";

/// One IMAP account, for one call.
pub struct Imap {
    host: String,
    port: u16,
    tls: Tls,
    trust: TlsTrust,
    login: Login,
    drafts_folder: Option<String>,
    /// Use `THREAD=REFERENCES` when the server offers it. Off only to test
    /// the derived threads servers without it get.
    pub use_thread_extension: bool,
    /// Use UIDPLUS when the server offers it. Off only to test how a save
    /// goes on servers without it.
    pub use_uidplus: bool,
}

struct Conn {
    session: Session<Stream>,
    caps: HashSet<String>,
}

struct Plain<'a> {
    user: &'a str,
    pass: &'a str,
}

impl Authenticator for Plain<'_> {
    type Response = Vec<u8>;
    fn process(&mut self, _challenge: &[u8]) -> Vec<u8> {
        format!("\0{}\0{}", self.user, self.pass).into_bytes()
    }
}

/// A folder's name as the server is sent it: `INBOX` in any case is the
/// inbox, anything else is encoded in modified UTF-7.
fn wire_name(folder: &str) -> String {
    if folder.eq_ignore_ascii_case("INBOX") {
        "INBOX".into()
    } else {
        utf7::encode(folder)
    }
}

fn caps_of<'a>(caps: impl Iterator<Item = &'a Capability<'a>>) -> HashSet<String> {
    caps.map(|c| match c {
        Capability::Imap4rev1 => "IMAP4REV1".to_string(),
        Capability::Auth(a) => format!("AUTH={}", a.to_ascii_uppercase()),
        Capability::Atom(a) => a.to_ascii_uppercase(),
    })
    .collect()
}

pub(crate) fn tls_config(trust: &TlsTrust) -> Result<ClientConfig, Error> {
    let mut roots = RootCertStore::empty();
    match trust {
        TlsTrust::System => {
            let found = rustls_native_certs::load_native_certs();
            for cert in found.certs {
                // A system store can hold a certificate rustls cannot use;
                // the others still serve.
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(Error::Unreachable(
                    "no system root certificate could be loaded".into(),
                ));
            }
        }
        TlsTrust::Pem(path) => {
            let shown = path.display();
            let certs = CertificateDer::pem_file_iter(Path::new(path))
                .map_err(|e| Error::Unreachable(format!("tls_trust {shown}: {e}")))?;
            for cert in certs {
                let cert =
                    cert.map_err(|e| Error::Unreachable(format!("tls_trust {shown}: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| Error::Unreachable(format!("tls_trust {shown}: {e}")))?;
            }
            if roots.is_empty() {
                return Err(Error::Unreachable(format!(
                    "tls_trust {shown} holds no certificate"
                )));
            }
        }
    }
    // ring rather than aws-lc-rs: it cross-compiles with nothing but a C
    // compiler, as the release builds do. rustls deprecates its provider
    // only for lacking post-quantum key exchange.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Unreachable(format!("TLS: {e}")))
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
}

/// The server's greeting, which must be OK.
async fn greeting<T>(client: &mut Client<T>) -> Result<(), Error>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let res = client
        .read_response()
        .await
        .map_err(|e| Error::Unreachable(format!("reading the greeting: {e}")))?
        .ok_or_else(|| Error::Unreachable("the server closed the connection at once".into()))?;
    match res.parsed() {
        Response::Data {
            status: Status::Ok, ..
        } => Ok(()),
        Response::Data { status, outcome } => Err(Error::Unreachable(format!(
            "the server greeted with {status:?}: {}",
            outcome.information.as_deref().unwrap_or_default()
        ))),
        other => Err(Error::Unreachable(format!(
            "the server greeted with {other:?}"
        ))),
    }
}

impl Imap {
    pub fn new(account: &Account, login: Login) -> Result<Self, Error> {
        match account {
            Account::Imap {
                host,
                port,
                tls,
                tls_trust,
                drafts_folder,
            } => Ok(Self {
                host: host.clone(),
                port: *port,
                tls: *tls,
                trust: tls_trust.clone(),
                login,
                drafts_folder: drafts_folder.clone(),
                use_thread_extension: true,
                use_uidplus: true,
            }),
            other => Err(Error::Input(format!(
                "the account's adapter is {}, not imap",
                other.adapter()
            ))),
        }
    }

    /// What a server or library says, without the password in it and not
    /// too long to show.
    fn scrub(&self, said: impl std::fmt::Display) -> String {
        let mut s = said.to_string();
        for secret in self.login.values() {
            if let Ok(user) = self.login.field("USERNAME")
                && user == secret
            {
                continue;
            }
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

    fn server(&self, e: impl std::fmt::Display) -> Error {
        Error::Server(self.scrub(e))
    }

    /// Connect and get past TLS and the greeting.
    async fn connect(&self) -> Result<Client<Stream>, Error> {
        let at = format!("{}:{}", self.host, self.port);
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((&*self.host, self.port)),
        )
        .await
        .map_err(|_| Error::Unreachable(format!("{at}: timed out connecting")))?
        .map_err(|e| Error::Unreachable(format!("{at}: {e}")))?;
        let connector = TlsConnector::from(Arc::new(tls_config(&self.trust)?));
        let name = ServerName::try_from(self.host.clone())
            .map_err(|e| Error::Unreachable(format!("{}: {e}", self.host)))?;
        let tcp = match self.tls {
            Tls::Implicit => tcp,
            Tls::Starttls => {
                let mut plain = Client::new(tcp);
                greeting(&mut plain).await?;
                plain
                    .run_command_and_check_ok("STARTTLS", None)
                    .await
                    .map_err(|e| Error::Unreachable(format!("{at}: STARTTLS refused: {e}")))?;
                // Whatever async-imap had buffered past the OK is dropped
                // with it: nothing sent before TLS is read after.
                plain.into_inner()
            }
        };
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| Error::Unreachable(format!("{at}: timed out in the TLS handshake")))?
            .map_err(|e| Error::Unreachable(format!("{at}: TLS: {e}")))?;
        let mut client = Client::new(tls);
        if self.tls == Tls::Implicit {
            greeting(&mut client).await?;
        }
        Ok(client)
    }

    /// The capabilities a not yet authenticated connection offers.
    async fn pre_login_caps(&self, client: &mut Client<Stream>) -> Result<HashSet<String>, Error> {
        let stream = client.get_mut();
        stream
            .write_all(format!("{RAW_TAG} CAPABILITY\r\n").as_bytes())
            .await
            .map_err(|e| self.server(e))?;
        stream.flush().await.map_err(|e| self.server(e))?;
        let mut caps = HashSet::new();
        loop {
            let res = client
                .read_response()
                .await
                .map_err(|e| self.server(e))?
                .ok_or_else(|| Error::Server("connection lost asking for CAPABILITY".into()))?;
            match res.parsed() {
                Response::Capabilities(c) => caps.extend(caps_of(c.iter())),
                Response::Done { tag, status, .. } if tag.0 == RAW_TAG => {
                    if *status != Status::Ok {
                        return Err(Error::Server("CAPABILITY refused".into()));
                    }
                    return Ok(caps);
                }
                _ => {}
            }
        }
    }

    async fn log_in(&self, mut client: Client<Stream>) -> Result<Conn, Error> {
        let user = self.login.field("USERNAME")?;
        let pass = self.login.field("PASSWORD")?;
        let pre = self.pre_login_caps(&mut client).await?;
        let session = if pre.contains("AUTH=PLAIN") {
            client
                .authenticate("PLAIN", Plain { user, pass })
                .await
                .map_err(|(e, _)| Error::Login(self.scrub(e)))?
        } else if !pre.contains("LOGINDISABLED") {
            client
                .login(user, pass)
                .await
                .map_err(|(e, _)| Error::Login(self.scrub(e)))?
        } else {
            return Err(Error::Login(
                "the server offers neither AUTHENTICATE PLAIN nor LOGIN".into(),
            ));
        };
        let mut session = session;
        let caps = session
            .capabilities()
            .await
            .map_err(|e| self.server(e))?
            .iter()
            .map(|c| match c {
                async_imap::types::Capability::Imap4rev1 => "IMAP4REV1".to_string(),
                async_imap::types::Capability::Auth(a) => {
                    format!("AUTH={}", a.to_ascii_uppercase())
                }
                async_imap::types::Capability::Atom(a) => a.to_ascii_uppercase(),
            })
            .collect();
        Ok(Conn { session, caps })
    }

    async fn open(&self) -> Result<Conn, Error> {
        let client = self.connect().await?;
        self.log_in(client).await
    }

    async fn close(&self, mut conn: Conn) {
        let _ = conn.session.logout().await;
    }

    /// Open `folder` read-only; its UIDVALIDITY.
    async fn examine(&self, conn: &mut Conn, wire: &str) -> Result<u32, Error> {
        let mbox = conn.session.examine(wire).await.map_err(|e| match e {
            async_imap::error::Error::No(m) => Error::Input(format!(
                "no folder {:?} to open: {}",
                utf7::decode(wire),
                self.scrub(m)
            )),
            e => self.server(e),
        })?;
        mbox.uid_validity
            .ok_or_else(|| Error::Server("the server gives no UIDVALIDITY".into()))
    }

    /// Open the folder a message id names, checking it is still the one the
    /// id was given for.
    async fn examine_for(&self, conn: &mut Conn, id: &MessageId) -> Result<(), Error> {
        let validity = self.examine(conn, &id.folder).await.map_err(|e| match e {
            Error::Input(m) => Error::Gone(m),
            e => e,
        })?;
        if validity != id.uidvalidity {
            return Err(Error::Gone(format!(
                "the folder {:?} was rebuilt since this id was given (its UIDVALIDITY changed); \
                 search again",
                utf7::decode(&id.folder)
            )));
        }
        Ok(())
    }

    async fn fetch(&self, conn: &mut Conn, uids: &[u32], items: &str) -> Result<Vec<Fetch>, Error> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let stream = conn
            .session
            .uid_fetch(query::uid_set(uids), items)
            .await
            .map_err(|e| self.server(e))?;
        let all: Vec<Fetch> = stream.try_collect().await.map_err(|e| self.server(e))?;
        // A server may add FETCH responses for other messages whose flags
        // changed; keep only those asked for.
        Ok(all
            .into_iter()
            .filter(|f| f.uid.is_some_and(|u| wanted.contains(&u)))
            .collect())
    }

    /// Messages read in full, each parsed as it arrives so only one raw
    /// message is held at a time. One past [`MAX_MESSAGE`] is read by its
    /// header only, and its body says so.
    async fn fetch_whole(
        &self,
        conn: &mut Conn,
        uids: &[u32],
    ) -> Result<HashMap<u32, Fetched>, Error> {
        let sizes = self.fetch(conn, uids, "(UID RFC822.SIZE)").await?;
        let (mut small, mut large) = (Vec::new(), Vec::new());
        for f in &sizes {
            if let Some(uid) = f.uid {
                if f.size.unwrap_or(0) <= MAX_MESSAGE {
                    small.push(uid);
                } else {
                    large.push(uid);
                }
            }
        }
        let mut out = HashMap::new();
        for (set, items, whole) in [
            (small, "(UID FLAGS INTERNALDATE BODY.PEEK[])", true),
            (
                large,
                "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])",
                false,
            ),
        ] {
            if set.is_empty() {
                continue;
            }
            let wanted: HashSet<u32> = set.iter().copied().collect();
            let mut stream = conn
                .session
                .uid_fetch(query::uid_set(&set), items)
                .await
                .map_err(|e| self.server(e))?;
            while let Some(f) = stream.try_next().await.map_err(|e| self.server(e))? {
                let Some(uid) = f.uid.filter(|u| wanted.contains(u)) else {
                    continue;
                };
                let internal_date = f.internal_date().map(|d| d.to_rfc3339());
                let (headers, body, attachments) = if whole {
                    message::parse(f.body().unwrap_or_default())
                } else {
                    too_large(f.header().unwrap_or_default(), f.size.unwrap_or(0))
                };
                out.insert(
                    uid,
                    Fetched {
                        unread: unread(&f),
                        date: headers.date.clone().or(internal_date),
                        headers,
                        body,
                        attachments,
                    },
                );
            }
        }
        Ok(out)
    }

    /// `UID THREAD REFERENCES UTF-8 ALL`, written beneath async-imap.
    async fn thread_command(&self, conn: &mut Conn) -> Result<Vec<Vec<u32>>, Error> {
        let stream = conn.session.get_mut();
        let command = format!("{RAW_TAG} UID THREAD REFERENCES UTF-8 ALL\r\n");
        stream
            .write_all(command.as_bytes())
            .await
            .map_err(|e| self.server(e))?;
        stream.flush().await.map_err(|e| self.server(e))?;
        let done = format!("\r\n{RAW_TAG} ");
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut chunk).await.map_err(|e| self.server(e))?;
            if n == 0 {
                return Err(Error::Server("connection lost during THREAD".into()));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_THREAD_RESPONSE {
                return Err(Error::Server("the THREAD response is too large".into()));
            }
            if buf.ends_with(b"\r\n") {
                let text = String::from_utf8_lossy(&buf);
                let framed = format!("\r\n{text}");
                if let Some(at) = framed.rfind(&done) {
                    let tagged = &framed[at + done.len()..];
                    if !tagged.starts_with("OK") {
                        return Err(Error::Server(format!(
                            "THREAD refused: {}",
                            self.scrub(tagged.trim_end())
                        )));
                    }
                    let mut threads = Vec::new();
                    for line in framed[..at].split("\r\n") {
                        if let Some(data) = line.strip_prefix("* THREAD") {
                            threads.extend(thread::parse(data).map_err(Error::Server)?);
                        }
                    }
                    return Ok(threads);
                }
            }
        }
    }

    async fn folders_in(&self, conn: &mut Conn) -> Result<Vec<Folder>, Error> {
        let names: Vec<async_imap::types::Name> = conn
            .session
            .list(Some(""), Some("*"))
            .await
            .map_err(|e| self.server(e))?
            .try_collect()
            .await
            .map_err(|e| self.server(e))?;
        let mut folders = Vec::new();
        for n in &names {
            let wire = n.name().to_string();
            let attrs = n.attributes();
            let selectable = !attrs.iter().any(|a| {
                matches!(a, NameAttribute::NoSelect)
                    || matches!(a, NameAttribute::Extension(x) if x.eq_ignore_ascii_case("\\NonExistent"))
            });
            let role = if wire.eq_ignore_ascii_case("INBOX") {
                Some("inbox")
            } else {
                attrs.iter().find_map(|a| match a {
                    NameAttribute::Drafts => Some("drafts"),
                    NameAttribute::Sent => Some("sent"),
                    NameAttribute::Archive => Some("archive"),
                    NameAttribute::Junk => Some("junk"),
                    NameAttribute::Trash => Some("trash"),
                    NameAttribute::All => Some("all"),
                    NameAttribute::Flagged => Some("flagged"),
                    _ => None,
                })
            };
            let (total, unread) = if selectable {
                let status = conn
                    .session
                    .status(&wire, "(MESSAGES UNSEEN)")
                    .await
                    .map_err(|e| self.server(e))?;
                (Some(status.exists), status.unseen)
            } else {
                (None, None)
            };
            let name = utf7::decode(&wire);
            folders.push(Folder {
                id: name.clone(),
                name,
                role,
                total,
                unread,
            });
        }
        Ok(folders)
    }

    async fn search_in(&self, conn: &mut Conn, q: &Search) -> Result<Page, Error> {
        let folder = q.folder.as_deref().unwrap_or("INBOX");
        let wire = wire_name(folder);
        let validity = self.examine(conn, &wire).await?;
        let digest = query::digest(q, &wire);
        let below = match &q.cursor {
            None => None,
            Some(c) => {
                let c = Cursor::parse(c).map_err(Error::Input)?;
                if c.folder != wire || c.search != digest {
                    return Err(Error::Input(
                        "this cursor continues a different search: repeat that search's \
                         conditions, or start again without a cursor"
                            .into(),
                    ));
                }
                if c.uidvalidity != validity {
                    return Err(Error::Input(
                        "the folder was rebuilt since this cursor was given (its UIDVALIDITY \
                         changed): start the search again without a cursor"
                            .into(),
                    ));
                }
                Some(c.below)
            }
        };
        let literal_plus = conn.caps.contains("LITERAL+") || conn.caps.contains("LITERAL-");
        let criteria = query::criteria(q, literal_plus).map_err(Error::Input)?;
        let mut uids: Vec<u32> = conn
            .session
            .uid_search(&criteria)
            .await
            .map_err(|e| self.server(e))?
            .into_iter()
            .collect();
        uids.sort_unstable_by(|a, b| b.cmp(a));
        let total = uids.len();
        if let Some(b) = below {
            uids.retain(|u| *u < b);
        }
        let page: Vec<u32> = uids.iter().take(q.limit as usize).copied().collect();
        let next_cursor = (uids.len() > page.len()).then(|| {
            Cursor {
                folder: wire.clone(),
                uidvalidity: validity,
                below: *page
                    .last()
                    .expect("a page shorter than the rest is not empty"),
                search: digest,
            }
            .mint()
        });
        let items = format!("(UID FLAGS INTERNALDATE BODYSTRUCTURE {HEADER_FIELDS})");
        let fetched: HashMap<u32, Fetch> = self
            .fetch(conn, &page, &items)
            .await?
            .into_iter()
            .map(|f| (f.uid.expect("filtered on uid"), f))
            .collect();
        let messages = page
            .iter()
            .filter_map(|uid| fetched.get(uid))
            .map(|f| summary(f, &wire, validity))
            .collect();
        Ok(Page {
            folder: utf7::decode(&wire),
            messages,
            total,
            next_cursor,
            method: "IMAP UID SEARCH on the server; newest first by arrival in the folder (UID)"
                .into(),
        })
    }

    async fn read_in(&self, conn: &mut Conn, id: &MessageId) -> Result<Message, Error> {
        self.examine_for(conn, id).await?;
        let mut fetched = self.fetch_whole(conn, &[id.uid]).await?;
        let f = fetched.remove(&id.uid).ok_or_else(|| gone(id))?;
        let minted = id.mint();
        let h = f.headers;
        Ok(Message {
            thread_id: message::thread_id(&h, &minted),
            id: minted,
            folder: utf7::decode(&id.folder),
            date: f.date,
            from: h.from,
            to: h.to,
            cc: h.cc,
            subject: h.subject,
            message_id: h.message_id,
            in_reply_to: h.in_reply_to.into_iter().next(),
            unread: f.unread,
            body: f.body,
            attachments: f.attachments,
        })
    }

    async fn thread_in(&self, conn: &mut Conn, id: &MessageId) -> Result<Thread, Error> {
        self.examine_for(conn, id).await?;
        let items = format!("(UID {HEADER_FIELDS})");
        let asked = self
            .fetch(conn, &[id.uid], &items)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| gone(id))?;
        let headers = message::headers(asked.header().unwrap_or_default());
        let minted = id.mint();
        let (mut uids, method) =
            if self.use_thread_extension && conn.caps.contains("THREAD=REFERENCES") {
                let threads = self.thread_command(conn).await?;
                let group = threads
                    .into_iter()
                    .find(|t| t.contains(&id.uid))
                    .unwrap_or_else(|| vec![id.uid]);
                (
                    group,
                    "THREAD=REFERENCES on the server, within this folder".to_string(),
                )
            } else {
                let mut uids = vec![id.uid];
                if let Some(criteria) = thread_criteria(&headers) {
                    uids.extend(
                        conn.session
                            .uid_search(&criteria)
                            .await
                            .map_err(|e| self.server(e))?,
                    );
                }
                (
                    uids,
                    "derived: the server offers no THREAD=REFERENCES, so these are the messages \
                     in this folder whose Message-ID, In-Reply-To or References share an id with \
                     this one"
                        .to_string(),
                )
            };
        uids.sort_unstable();
        uids.dedup();
        // The newest arrivals, when there are too many to read.
        let omitted = uids.len().saturating_sub(THREAD_MAX);
        let fetched = self.fetch_whole(conn, &uids[omitted..]).await?;
        let mut messages: Vec<(Option<i64>, u32, ThreadMessage)> = fetched
            .into_iter()
            .map(|(uid, f)| {
                let m = ThreadMessage {
                    id: MessageId {
                        folder: id.folder.clone(),
                        uidvalidity: id.uidvalidity,
                        uid,
                    }
                    .mint(),
                    date: f.date,
                    from: f.headers.from,
                    to: f.headers.to,
                    subject: f.headers.subject,
                    unread: f.unread,
                    body: f.body,
                };
                (sort_key(m.date.as_deref()), uid, m)
            })
            .collect();
        messages.sort_by_key(|m| (m.0, m.1));
        Ok(Thread {
            thread_id: message::thread_id(&headers, &minted),
            scope: utf7::decode(&id.folder),
            method,
            messages: messages.into_iter().map(|(_, _, m)| m).collect(),
            omitted,
        })
    }

    /// The drafts folder's name on the wire: the account's `drafts_folder`,
    /// else the folder the server marks `\Drafts`.
    async fn drafts_wire(&self, conn: &mut Conn) -> Result<String, Error> {
        if let Some(f) = &self.drafts_folder {
            return Ok(wire_name(f));
        }
        let names: Vec<async_imap::types::Name> = conn
            .session
            .list(Some(""), Some("*"))
            .await
            .map_err(|e| self.server(e))?
            .try_collect()
            .await
            .map_err(|e| self.server(e))?;
        names
            .iter()
            .find(|n| {
                n.attributes()
                    .iter()
                    .any(|a| matches!(a, NameAttribute::Drafts))
            })
            .map(|n| n.name().to_string())
            .ok_or_else(|| {
                Error::Input(
                    "no folder on this server is marked \\Drafts (SPECIAL-USE), so there is \
                     nowhere known to save a draft: set drafts_folder for this account in its \
                     configuration. Nothing was saved"
                        .into(),
                )
            })
    }

    /// Open the drafts folder, read-only or read-write; its UIDVALIDITY.
    async fn open_drafts(&self, conn: &mut Conn, wire: &str, write: bool) -> Result<u32, Error> {
        let named = |m: String| {
            let how = if self.drafts_folder.is_some() {
                "the account's drafts_folder"
            } else {
                "the folder marked \\Drafts"
            };
            Error::Input(format!("{how} cannot be opened: {m}"))
        };
        if !write {
            return self.examine(conn, wire).await.map_err(|e| match e {
                Error::Input(m) => named(m),
                e => e,
            });
        }
        let mbox = conn.session.select(wire).await.map_err(|e| match e {
            async_imap::error::Error::No(m) => named(format!(
                "no folder {:?} to open: {}",
                utf7::decode(wire),
                self.scrub(m)
            )),
            e => self.server(e),
        })?;
        mbox.uid_validity
            .ok_or_else(|| Error::Server("the server gives no UIDVALIDITY".into()))
    }

    /// A draft id, checked to name a message in the drafts folder.
    fn in_drafts(&self, id: &MessageId, drafts: &str) -> Result<(), Error> {
        if id.folder != drafts {
            return Err(Error::Input(format!(
                "this id names a message in {:?}, not in the drafts folder {:?}: only a draft \
                 can be replaced",
                utf7::decode(&id.folder),
                utf7::decode(drafts)
            )));
        }
        Ok(())
    }

    /// The version of the message at `id` in the folder open now, whose
    /// UIDVALIDITY is `validity`; `None` when it is not there.
    async fn version_in(
        &self,
        conn: &mut Conn,
        id: &MessageId,
        validity: u32,
    ) -> Result<Option<String>, Error> {
        if validity != id.uidvalidity {
            return Ok(None);
        }
        let fetched = self.fetch(conn, &[id.uid], "(UID INTERNALDATE)").await?;
        Ok(fetched.first().map(|f| {
            let arrived = f
                .internal_date()
                .map(|d| d.to_rfc3339())
                .unwrap_or_default();
            format!("imap:{}:{}:{arrived}", id.uidvalidity, id.uid)
        }))
    }

    async fn draft_version_in(&self, conn: &mut Conn, id: &MessageId) -> Result<String, Error> {
        let drafts = self.drafts_wire(conn).await?;
        self.in_drafts(id, &drafts)?;
        let validity = self.open_drafts(conn, &drafts, false).await?;
        self.version_in(conn, id, validity)
            .await?
            .ok_or_else(|| gone(id))
    }

    /// The UIDs in the folder open now whose Message-ID is `message_id`.
    async fn find_message_id(&self, conn: &mut Conn, message_id: &str) -> Result<Vec<u32>, Error> {
        let mut uids: Vec<u32> = conn
            .session
            .uid_search(format!("HEADER Message-ID \"<{message_id}>\""))
            .await
            .map_err(|e| self.server(e))?
            .into_iter()
            .collect();
        uids.sort_unstable();
        Ok(uids)
    }

    /// `APPEND` `raw` to `wire` as a read draft, written beneath async-imap
    /// so the APPENDUID in its answer is read: `(UIDVALIDITY, UID)` when the
    /// server gives it.
    async fn append(
        &self,
        conn: &mut Conn,
        wire: &str,
        raw: &[u8],
    ) -> Result<Option<(u32, u32)>, Error> {
        let plus = conn.caps.contains("LITERAL+");
        let command = format!(
            "APPEND {} (\\Seen \\Draft) {{{}{}}}",
            quoted(wire),
            raw.len(),
            if plus { "+" } else { "" }
        );
        let tag = conn
            .session
            .run_command(&command)
            .await
            .map_err(|e| self.server(e))?;
        let refused = |info: Option<&str>| {
            Error::Server(format!(
                "APPEND to {:?} refused: {}",
                utf7::decode(wire),
                self.scrub(info.unwrap_or_default())
            ))
        };
        if !plus {
            loop {
                let res = conn
                    .session
                    .read_response()
                    .await
                    .map_err(|e| self.server(e))?
                    .ok_or_else(|| Error::Server("connection lost during APPEND".into()))?;
                match res.parsed() {
                    Response::Continue { .. } => break,
                    Response::Done {
                        tag: t, outcome, ..
                    } if t.0 == tag.0 => {
                        return Err(refused(outcome.information.as_deref()));
                    }
                    _ => {}
                }
            }
        }
        let stream = conn.session.get_mut();
        stream.write_all(raw).await.map_err(|e| self.server(e))?;
        stream
            .write_all(b"\r\n")
            .await
            .map_err(|e| self.server(e))?;
        stream.flush().await.map_err(|e| self.server(e))?;
        loop {
            let res = conn
                .session
                .read_response()
                .await
                .map_err(|e| self.server(e))?
                .ok_or_else(|| Error::Server("connection lost during APPEND".into()))?;
            if let Response::Done {
                tag: t,
                status,
                outcome,
            } = res.parsed()
                && t.0 == tag.0
            {
                if *status != Status::Ok {
                    return Err(refused(outcome.information.as_deref()));
                }
                return Ok(match &outcome.code {
                    Some(ResponseCode::AppendUid(validity, uids)) => match uids.as_slice() {
                        [UidSetMember::Uid(uid)] => Some((*validity, *uid)),
                        _ => None,
                    },
                    _ => None,
                });
            }
        }
    }

    /// Remove exactly the message `uid` from the folder open now.
    async fn remove(&self, conn: &mut Conn, uid: u32) -> Result<(), Error> {
        let _: Vec<Fetch> = conn
            .session
            .uid_store(uid.to_string(), "+FLAGS.SILENT (\\Deleted)")
            .await
            .map_err(|e| self.server(e))?
            .try_collect()
            .await
            .map_err(|e| self.server(e))?;
        let _: Vec<u32> = conn
            .session
            .uid_expunge(uid.to_string())
            .await
            .map_err(|e| self.server(e))?
            .try_collect()
            .await
            .map_err(|e| self.server(e))?;
        Ok(())
    }

    async fn save_in(
        &self,
        conn: &mut Conn,
        draft: &Draft,
        expected: Option<&str>,
    ) -> Result<Saved, Error> {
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
        let uidplus = self.use_uidplus && conn.caps.contains("UIDPLUS");
        if replace.is_some() && !uidplus {
            return Err(Error::Input(
                "this server does not offer UIDPLUS, so the old draft could not be removed \
                 without risking other messages marked deleted: nothing was saved. Save it as a \
                 new draft (without replace) and remove the old one in a mail client"
                    .into(),
            ));
        }
        let drafts = self.drafts_wire(conn).await?;
        if let Some(r) = &replace {
            self.in_drafts(r, &drafts)?;
        }

        // What the draft answers: its Message-ID and References.
        let (parent_id, parent_refs) = match &parent {
            None => (None, Vec::new()),
            Some(p) => {
                self.examine_for(conn, p).await?;
                let items = format!("(UID {HEADER_FIELDS})");
                let f = self
                    .fetch(conn, &[p.uid], &items)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(|| gone(p))?;
                let h = message::headers(f.header().unwrap_or_default());
                (h.message_id, h.references)
            }
        };

        let validity = self.open_drafts(conn, &drafts, true).await?;
        let from = self
            .login
            .field("USERNAME")
            .ok()
            .and_then(|u| compose::addresses(&[u.to_string()]).ok())
            .filter(|a| a.len() == 1)
            .map(|mut a| a.remove(0));
        let domain = from
            .as_ref()
            .map_or(compose::NEUTRAL_DOMAIN, compose::Address::domain);
        let message_id = compose::message_id(draft.key.as_deref(), domain);
        let earlier = match &draft.key {
            Some(_) => self.find_message_id(conn, &message_id).await?.pop(),
            None => None,
        };

        let old = match &replace {
            None => None,
            Some(r) => {
                let now = self.version_in(conn, r, validity).await?;
                match (now, expected, earlier) {
                    // An earlier attempt saved this draft and removed the
                    // old one: done already.
                    (None, _, Some(_)) => None,
                    (None, Some(_), None) => {
                        return Err(Error::Stale(
                            "the draft this one replaces was changed or removed since the card \
                             was shown: nothing was saved"
                                .into(),
                        ));
                    }
                    (None, None, None) => return Err(gone(r)),
                    (Some(v), Some(e), _) if v != e => {
                        return Err(Error::Stale(
                            "the draft this one replaces changed since the card was shown: \
                             nothing was saved"
                                .into(),
                        ));
                    }
                    (Some(_), _, _) => Some(r.uid),
                }
            }
        };

        let (uid, method) = match earlier {
            Some(uid) => (
                uid,
                "found: an earlier save of this same approved call already holds it".to_string(),
            ),
            None => {
                let raw = Compose {
                    from: from.as_ref(),
                    to: &to,
                    cc: &cc,
                    subject: &draft.subject,
                    body: &draft.body,
                    message_id: &message_id,
                    in_reply_to: parent_id.as_deref(),
                    parent_references: &parent_refs,
                    date: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs() as i64),
                }
                .build();
                let appended = self.append(conn, &drafts, &raw).await?;
                match appended.filter(|(v, _)| uidplus && *v == validity) {
                    Some((_, uid)) => (uid, "IMAP APPEND; its id from APPENDUID".to_string()),
                    None => {
                        conn.session.noop().await.map_err(|e| self.server(e))?;
                        let uid = self
                            .find_message_id(conn, &message_id)
                            .await?
                            .pop()
                            .ok_or_else(|| {
                                Error::Server(format!(
                                    "the draft was appended, but the server does not say where: \
                                     look for Message-ID <{message_id}> in {:?}",
                                    utf7::decode(&drafts)
                                ))
                            })?;
                        (
                            uid,
                            "IMAP APPEND; its id found by its Message-ID (no APPENDUID)"
                                .to_string(),
                        )
                    }
                }
            }
        };
        if let Some(old) = old {
            self.remove(conn, old).await?;
        }
        Ok(Saved {
            id: MessageId {
                folder: drafts.clone(),
                uidvalidity: validity,
                uid,
            }
            .mint(),
            folder: utf7::decode(&drafts),
            message_id,
            replaced: draft.replace.clone(),
            threaded: parent_id.as_deref().is_some_and(compose::writable_id),
            already_saved: earlier.is_some(),
            method: if old.is_some() {
                format!("{method}; the old draft removed with UID STORE and UID EXPUNGE")
            } else {
                method
            },
        })
    }

    /// `op` within [`CALL_TIMEOUT`].
    async fn timed<T>(
        &self,
        op: impl std::future::Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::time::timeout(CALL_TIMEOUT, op)
            .await
            .map_err(|_| Error::Server(format!("no answer within {} s", CALL_TIMEOUT.as_secs())))?
    }
}

/// A message fetched and parsed.
struct Fetched {
    unread: bool,
    /// The Date field, else the server's internal date.
    date: Option<String>,
    headers: message::Headers,
    body: Body,
    attachments: Vec<Attachment>,
}

fn too_large(header: &[u8], size: u32) -> (message::Headers, Body, Vec<Attachment>) {
    (
        message::headers(header),
        Body {
            text: format!(
                "[mail-review: this message is {size} bytes, more than the {} MiB it reads, so \
                 only its header was fetched]",
                MAX_MESSAGE / 1024 / 1024
            ),
            source: "none",
            truncated: true,
        },
        Vec::new(),
    )
}

/// `s` as an IMAP quoted string.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn gone(id: &MessageId) -> Error {
    Error::Gone(format!(
        "nothing in {:?} has this id any more; the message was moved or deleted",
        utf7::decode(&id.folder)
    ))
}

fn unread(f: &Fetch) -> bool {
    !f.flags().any(|flag| matches!(flag, Flag::Seen))
}

/// Dates sort as RFC 3339 strings only within one offset, so sort on UTC
/// seconds; a message without a date sorts first.
fn sort_key(date: Option<&str>) -> Option<i64> {
    mail_parser::DateTime::parse_rfc3339(date?).map(|d| d.to_timestamp())
}

fn summary(f: &Fetch, wire: &str, validity: u32) -> Summary {
    let id = MessageId {
        folder: wire.to_string(),
        uidvalidity: validity,
        uid: f.uid.expect("filtered on uid"),
    }
    .mint();
    let h = message::headers(f.header().unwrap_or_default());
    Summary {
        thread_id: message::thread_id(&h, &id),
        id,
        date: h.date.or_else(|| f.internal_date().map(|d| d.to_rfc3339())),
        from: h.from,
        to: h.to,
        subject: h.subject,
        unread: unread(f),
        has_attachments: f.bodystructure().is_some_and(has_attachment),
    }
}

fn disposition_is(d: &Option<ContentDisposition<'_>>, kind: &str) -> bool {
    d.as_ref().is_some_and(|d| d.ty.eq_ignore_ascii_case(kind))
}

/// As mail-parser counts attachments for `read`: a non-text leaf unless
/// marked inline, a text leaf marked as an attachment, or an attached
/// message.
fn has_attachment(b: &BodyStructure<'_>) -> bool {
    match b {
        BodyStructure::Multipart { bodies, .. } => bodies.iter().any(has_attachment),
        BodyStructure::Message { .. } => true,
        BodyStructure::Basic { common, .. } => !disposition_is(&common.disposition, "inline"),
        BodyStructure::Text { common, .. } => disposition_is(&common.disposition, "attachment"),
    }
}

/// The search a derived thread runs: any message whose Message-ID,
/// In-Reply-To or References holds one of the ids this message names.
fn thread_criteria(h: &message::Headers) -> Option<String> {
    let keys: Vec<String> = h
        .ids()
        .into_iter()
        .filter(|id| id.is_ascii() && !id.contains(['"', '\\', '\r', '\n']))
        .take(MAX_THREAD_IDS)
        .flat_map(|id| {
            ["Message-ID", "In-Reply-To", "References"]
                .map(|field| format!("HEADER {field} \"{id}\""))
        })
        .collect();
    if keys.is_empty() {
        return None;
    }
    Some(format!(
        "{}{}",
        "OR ".repeat(keys.len() - 1),
        keys.join(" ")
    ))
}

impl Adapter for Imap {
    async fn check(&self) -> Reach {
        let reached = tokio::time::timeout(CALL_TIMEOUT, async {
            let client = match self.connect().await {
                Ok(c) => c,
                Err(e) => {
                    return Reach {
                        reachable: false,
                        login: "not tried",
                        error: Some(e.to_string()),
                        service: None,
                    };
                }
            };
            if let Err(e) = self
                .login
                .field("USERNAME")
                .and_then(|_| self.login.field("PASSWORD"))
            {
                return Reach {
                    reachable: true,
                    login: "not tried",
                    error: Some(e.to_string()),
                    service: None,
                };
            }
            match self.log_in(client).await {
                Ok(conn) => {
                    self.close(conn).await;
                    Reach {
                        reachable: true,
                        login: "ok",
                        error: None,
                        service: None,
                    }
                }
                Err(e @ Error::Login(_)) => Reach {
                    reachable: true,
                    login: "refused",
                    error: Some(e.to_string()),
                    service: None,
                },
                Err(e) => Reach {
                    reachable: true,
                    login: "not tried",
                    error: Some(e.to_string()),
                    service: None,
                },
            }
        })
        .await;
        reached.unwrap_or_else(|_| Reach {
            reachable: false,
            login: "not tried",
            error: Some(format!("no answer within {} s", CALL_TIMEOUT.as_secs())),
            service: None,
        })
    }

    async fn folders(&self) -> Result<Vec<Folder>, Error> {
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.folders_in(&mut conn).await;
            self.close(conn).await;
            out
        })
        .await
    }

    async fn search(&self, query: &Search) -> Result<Page, Error> {
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.search_in(&mut conn, query).await;
            self.close(conn).await;
            out
        })
        .await
    }

    async fn read(&self, id: &str) -> Result<Message, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.read_in(&mut conn, &id).await;
            self.close(conn).await;
            out
        })
        .await
    }

    async fn thread(&self, id: &str) -> Result<Thread, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.thread_in(&mut conn, &id).await;
            self.close(conn).await;
            out
        })
        .await
    }

    async fn draft_version(&self, id: &str) -> Result<String, Error> {
        let id = MessageId::parse(id).map_err(Error::Input)?;
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.draft_version_in(&mut conn, &id).await;
            self.close(conn).await;
            out
        })
        .await
    }

    async fn save_draft(&self, draft: &Draft, expected: Option<&str>) -> Result<Saved, Error> {
        self.timed(async {
            let mut conn = self.open().await?;
            let out = self.save_in(&mut conn, draft, expected).await;
            self.close(conn).await;
            out
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inbox_is_inbox_in_any_case_and_others_are_encoded() {
        assert_eq!(wire_name("inbox"), "INBOX");
        assert_eq!(wire_name("Entwürfe"), "Entw&APw-rfe");
        assert_eq!(wire_name("Archive/2026"), "Archive/2026");
    }

    #[test]
    fn a_derived_thread_searches_every_id_the_message_names() {
        let h = message::Headers {
            message_id: Some("b@example.com".into()),
            references: vec!["a@example.com".into()],
            ..Default::default()
        };
        assert_eq!(
            thread_criteria(&h).unwrap(),
            "OR OR OR OR OR \
             HEADER Message-ID \"b@example.com\" HEADER In-Reply-To \"b@example.com\" \
             HEADER References \"b@example.com\" HEADER Message-ID \"a@example.com\" \
             HEADER In-Reply-To \"a@example.com\" HEADER References \"a@example.com\""
        );
        assert_eq!(thread_criteria(&message::Headers::default()), None);
        let odd = message::Headers {
            message_id: Some("x\"y".into()),
            ..Default::default()
        };
        assert_eq!(thread_criteria(&odd), None);
    }

    #[test]
    fn errors_never_carry_the_password() {
        let imap = Imap::new(
            &Account::Imap {
                host: "imap.example.com".into(),
                port: 993,
                tls: Tls::Implicit,
                tls_trust: TlsTrust::System,
                drafts_folder: None,
            },
            Login::new(HashMap::from([
                ("USERNAME".to_string(), "me@example.com".to_string()),
                ("PASSWORD".to_string(), "s3cret-pass".to_string()),
            ])),
        )
        .unwrap();
        let said = imap.scrub("LOGIN me@example.com s3cret-pass failed");
        assert_eq!(said, "LOGIN me@example.com [redacted] failed");
        assert!(imap.scrub("x".repeat(1000)).len() < 310);
    }

    #[test]
    fn folder_names_are_quoted_for_the_wire() {
        assert_eq!(quoted("Drafts"), "\"Drafts\"");
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn dates_sort_across_offsets() {
        let early = sort_key(Some("2026-12-01T10:00:00+05:00"));
        let late = sort_key(Some("2026-12-01T06:00:00Z"));
        assert!(early < late);
        assert!(sort_key(None) < early);
    }
}
