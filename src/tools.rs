//! The tools, as `serve` and the CLI run them: arguments checked, the
//! account's adapter made for the call with the login lent to it, and the
//! answer as JSON. `draft_save` is run only by `serve`, once the node has
//! approved it; its preview is built here too.

use serde_json::{Map, Value, json};

use crate::adapter::{
    Adapter, BODY_CAP, Date, Draft, Error, Login, Message, PAGE_DEFAULT, PAGE_MAX, Reach, Search,
};
use crate::compose::{self, MAX_RECIPIENTS};
use crate::config::Account;
use crate::contract;
use crate::imap::Imap;
use crate::proton::ProtonLocalApi;

/// The longest search text taken.
const MAX_TEXT: usize = 1000;

/// The reads an adapter answers; `status` is answered around them.
pub const ADAPTER_READS: [&str; 4] = ["folders", "search", "read", "thread"];

/// The account's adapter, for one call.
pub enum Backend {
    Imap(Imap),
    ProtonLocalApi(ProtonLocalApi),
}

/// The adapter for `account`, reading with `login`. `write` is the login an
/// approved save is lent for writing (`mail-write`): proton-local-api saves
/// drafts with it, and IMAP, whose server takes one login for both, ignores
/// it.
pub fn backend(account: &Account, login: Login, write: Option<Login>) -> Result<Backend, Error> {
    match account {
        Account::Imap { .. } => Ok(Backend::Imap(Imap::new(account, login)?)),
        Account::ProtonLocalApi { .. } => Ok(Backend::ProtonLocalApi(ProtonLocalApi::new(
            account, login, write,
        )?)),
    }
}

impl Backend {
    pub async fn check(&self) -> Reach {
        match self {
            Backend::Imap(a) => a.check().await,
            Backend::ProtonLocalApi(a) => a.check().await,
        }
    }

    pub async fn call(&self, tool: &str, args: &Value) -> Result<Value, Error> {
        match self {
            Backend::Imap(a) => call(a, tool, args).await,
            Backend::ProtonLocalApi(a) => call(a, tool, args).await,
        }
    }

    pub async fn draft_preview(&self, draft: &Draft) -> Result<Value, Error> {
        match self {
            Backend::Imap(a) => draft_preview(a, draft).await,
            Backend::ProtonLocalApi(a) => draft_preview(a, draft).await,
        }
    }

    pub async fn draft_save(&self, draft: &Draft, token: &Token) -> Result<Value, Error> {
        match self {
            Backend::Imap(a) => draft_save(a, draft, token).await,
            Backend::ProtonLocalApi(a) => draft_save(a, draft, token).await,
        }
    }
}

/// Run one of [`ADAPTER_READS`] with `args` (the call's arguments without
/// `account`).
pub async fn call<A: Adapter>(adapter: &A, tool: &str, args: &Value) -> Result<Value, Error> {
    let args = arguments(tool, args)?;
    let to_json = |v: serde_json::Result<Value>| v.map_err(|e| Error::Server(e.to_string()));
    match tool {
        "folders" => Ok(json!({ "folders": adapter.folders().await? })),
        "search" => to_json(serde_json::to_value(adapter.search(&search(&args)?).await?)),
        "read" => to_json(serde_json::to_value(adapter.read(&id(&args)?).await?)),
        "thread" => to_json(serde_json::to_value(adapter.thread(&id(&args)?).await?)),
        other => Err(Error::Input(format!("no read tool named {other}"))),
    }
}

/// The arguments each tool takes, besides `account`.
fn takes(tool: &str) -> &'static [&'static str] {
    match tool {
        "search" => &[
            "folder", "from", "to", "subject", "text", "since", "before", "unread", "limit",
            "cursor",
        ],
        "read" | "thread" => &["id"],
        "draft_save" => &["to", "cc", "subject", "body", "in_reply_to", "replace"],
        _ => &[],
    }
}

/// The arguments as an object holding only what `tool` takes. A null is
/// the same as leaving the argument out.
fn arguments(tool: &str, args: &Value) -> Result<Map<String, Value>, Error> {
    let obj = match args {
        Value::Null => Map::new(),
        Value::Object(o) => o.clone(),
        _ => return Err(Error::Input("arguments must be an object".into())),
    };
    let known = takes(tool);
    let mut out = Map::new();
    for (k, v) in obj {
        if !known.contains(&k.as_str()) {
            return Err(Error::Input(format!("{tool} takes no argument named {k}")));
        }
        if !v.is_null() {
            out.insert(k, v);
        }
    }
    Ok(out)
}

/// A string argument; an empty one is the same as none.
fn text(args: &Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) if s.chars().count() > MAX_TEXT => Err(Error::Input(format!(
            "{key} is longer than {MAX_TEXT} characters"
        ))),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::Input(format!("{key} expects a string"))),
    }
}

fn date(args: &Map<String, Value>, key: &str) -> Result<Option<Date>, Error> {
    text(args, key)?
        .map(|s| Date::parse(&s).map_err(|e| Error::Input(format!("{key}: {e}"))))
        .transpose()
}

fn id(args: &Map<String, Value>) -> Result<String, Error> {
    text(args, "id")?.ok_or_else(|| Error::Input("id is required".into()))
}

/// The search a call's arguments ask for.
pub fn search(args: &Map<String, Value>) -> Result<Search, Error> {
    let unread = match args.get("unread") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Error::Input("unread expects true or false".into())),
    };
    let limit = match args.get("limit") {
        None => PAGE_DEFAULT,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 1 => n.min(PAGE_MAX as i64) as u32,
            _ => {
                return Err(Error::Input(format!(
                    "limit expects a whole number from 1 to {PAGE_MAX}"
                )));
            }
        },
    };
    let q = Search {
        folder: text(args, "folder")?,
        from: text(args, "from")?,
        to: text(args, "to")?,
        subject: text(args, "subject")?,
        text: text(args, "text")?,
        since: date(args, "since")?,
        before: date(args, "before")?,
        unread,
        limit,
        cursor: text(args, "cursor")?,
    };
    if let (Some(s), Some(b)) = (q.since, q.before)
        && s >= b
    {
        return Err(Error::Input("since must be before before".into()));
    }
    Ok(q)
}

/// A list of recipients: a list of strings (or one string), each holding one
/// address or several separated by commas.
fn recipients(args: &Map<String, Value>, key: &str) -> Result<Vec<compose::Address>, Error> {
    let entries: Vec<String> = match args.get(key) {
        None => Vec::new(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    Error::Input(format!("{key} expects a list of addresses as strings"))
                })
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(Error::Input(format!(
                "{key} expects a list of addresses as strings"
            )));
        }
    };
    compose::addresses(&entries).map_err(|e| Error::Input(format!("{key}: {e}")))
}

fn shown(list: &[compose::Address]) -> Vec<String> {
    list.iter().map(compose::Address::shown).collect()
}

/// The draft a `draft_save` call's arguments (without `account`) ask for,
/// checked. Its recipients are written as the draft will hold them.
pub fn draft(args: &Value) -> Result<Draft, Error> {
    let args = arguments("draft_save", args)?;
    let to = recipients(&args, "to")?;
    let cc = recipients(&args, "cc")?;
    if to.len() + cc.len() > MAX_RECIPIENTS {
        return Err(Error::Input(format!(
            "a draft takes at most {MAX_RECIPIENTS} recipients, to and cc together"
        )));
    }
    let subject = match args.get("subject") {
        Some(Value::String(s)) => s.clone(),
        None => return Err(Error::Input("subject is required".into())),
        Some(_) => return Err(Error::Input("subject expects a string".into())),
    };
    compose::check_subject(&subject).map_err(Error::Input)?;
    let body = match args.get("body") {
        Some(Value::String(s)) => s.clone(),
        None => return Err(Error::Input("body is required".into())),
        Some(_) => return Err(Error::Input("body expects a string".into())),
    };
    if body.len() > BODY_CAP {
        return Err(Error::Input(format!(
            "body is longer than {BODY_CAP} bytes; a draft this long is better written by hand"
        )));
    }
    Ok(Draft {
        to: shown(&to),
        cc: shown(&cc),
        subject,
        body,
        in_reply_to: text(&args, "in_reply_to")?,
        replace: text(&args, "replace")?,
        key: None,
    })
}

/// What a preview's token says the approved call must find: the version of
/// the draft it replaces, or that it replaces none. Its JSON is
/// `{"replace": <version or null>}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// Approved without a preview token: nothing to check.
    None,
    /// A new draft: nothing it replaces can change.
    New,
    /// The replaced draft's version when the card was shown.
    Replace(String),
}

impl Token {
    pub fn mint(replace: Option<&str>) -> String {
        contract::canonical(&json!({ "replace": replace }))
    }

    /// The token an approved call carries, checked to fit `draft`.
    pub fn read(token: Option<&str>, draft: &Draft) -> Result<Self, String> {
        let Some(token) = token else {
            return Ok(Token::None);
        };
        let bad = || "preview_token is not a draft token from this plugin".to_string();
        let v: Value = serde_json::from_str(token).map_err(|_| bad())?;
        let obj = v.as_object().filter(|o| o.len() == 1).ok_or_else(bad)?;
        let read = match obj.get("replace").ok_or_else(bad)? {
            Value::Null => Token::New,
            Value::String(s) => Token::Replace(s.clone()),
            _ => return Err(bad()),
        };
        match (&read, &draft.replace) {
            (Token::New, Some(_)) | (Token::Replace(_), None) => Err(
                "preview_token does not fit this call: its card was shown for a draft that                  replaces a different one, or none"
                    .into(),
            ),
            _ => Ok(read),
        }
    }
}

/// `s` as Markdown inline code, whatever backticks it holds.
fn code(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with('`') || s.ends_with('`') || s.is_empty() {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{s}{pad}{fence}")
}

/// The first `max` characters of `s`, with an ellipsis when cut.
fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_string(),
        Some((at, _)) => format!("{}...", &s[..at]),
    }
}

/// What a `draft_save` would save, as `tracon/preview` answers it: one
/// change per field the operator can edit on the card (to, cc and subject
/// as text, the body as prose, each naming its argument), with the
/// replaced draft's values as `before`. Reads only.
pub async fn draft_preview<A: Adapter>(adapter: &A, d: &Draft) -> Result<Value, Error> {
    let (old, version): (Option<Message>, Option<String>) = match &d.replace {
        None => (None, None),
        Some(r) => {
            let version = adapter.draft_version(r).await?;
            (Some(adapter.read(r).await?), Some(version))
        }
    };
    let parent = match &d.in_reply_to {
        None => None,
        Some(p) => Some(adapter.read(p).await?),
    };
    let joined = |l: &[String]| l.join(", ");
    let before = |f: &dyn Fn(&Message) -> Option<String>| old.as_ref().and_then(f);
    let changes = json!([
        { "field": "to", "kind": "text", "argument": "to",
          "before": before(&|m| Some(joined(&m.to))), "after": joined(&d.to) },
        { "field": "cc", "kind": "text", "argument": "cc",
          "before": before(&|m| Some(joined(&m.cc))), "after": joined(&d.cc) },
        { "field": "subject", "kind": "text", "argument": "subject",
          "before": before(&|m| m.subject.clone()), "after": d.subject },
        { "field": "body", "kind": "prose", "argument": "body",
          "before": before(&|m| Some(m.body.text.clone())), "after": d.body },
    ]);

    let to = if d.to.is_empty() {
        "no one yet".to_string()
    } else {
        clip(&joined(&d.to), 120)
    };
    let mut summary = format!("save draft \"{}\" to {to}", clip(&d.subject, 80));
    if !d.cc.is_empty() {
        summary.push_str(&format!(", cc {}", d.cc.len()));
    }
    if let Some(m) = &old {
        summary.push_str(&format!(
            ", replacing draft \"{}\"",
            clip(m.subject.as_deref().unwrap_or_default(), 40)
        ));
    }

    let none = "(none)".to_string();
    let mut body = String::from(
        "Saves a draft in the account's drafts folder, for a person to finish and send. \
         Nothing is sent.\n\n",
    );
    for (name, value) in [
        (
            "To",
            if d.to.is_empty() {
                none.clone()
            } else {
                code(&joined(&d.to))
            },
        ),
        (
            "Cc",
            if d.cc.is_empty() {
                none.clone()
            } else {
                code(&joined(&d.cc))
            },
        ),
        (
            "Subject",
            if d.subject.is_empty() {
                none.clone()
            } else {
                code(&d.subject)
            },
        ),
    ] {
        body.push_str(&format!("- **{name}:** {value}\n"));
    }
    if let Some(p) = &parent {
        let threading = if p.message_id.as_deref().is_some_and(compose::writable_id) {
            "threaded under it with In-Reply-To and References"
        } else {
            "it has no Message-ID, so the draft is not threaded under it"
        };
        body.push_str(&format!(
            "- **In reply to:** {} from {} ({threading})\n",
            code(p.subject.as_deref().unwrap_or_default()),
            code(p.from.as_deref().unwrap_or("an unknown sender")),
        ));
    }
    if let Some(m) = &old {
        body.push_str(&format!(
            "- **Replaces:** the draft {} to {}, removed once this one is saved\n",
            code(m.subject.as_deref().unwrap_or_default()),
            if m.to.is_empty() {
                none.clone()
            } else {
                code(&joined(&m.to))
            },
        ));
    }
    let longest = d.body.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    body.push_str(&format!("\n{fence}text\n{}\n{fence}\n", d.body.trim_end()));

    Ok(json!({
        "previewable": true,
        "summary": summary,
        "body": body,
        "changes": changes,
        "token": Token::mint(version.as_deref()),
    }))
}

/// Save `d`, as an approved call does, against `token`.
pub async fn draft_save<A: Adapter>(adapter: &A, d: &Draft, token: &Token) -> Result<Value, Error> {
    let expected = match token {
        Token::Replace(v) => Some(v.as_str()),
        Token::None | Token::New => None,
    };
    let saved = adapter.save_draft(d, expected).await?;
    let mut v = serde_json::to_value(&saved).map_err(|e| Error::Server(e.to_string()))?;
    v["checked"] = json!(match token {
        Token::Replace(_) => "the draft it replaces was still as its card showed it",
        Token::New => "nothing needed: a new draft replaces nothing that could have changed",
        Token::None => "nothing: approved without a preview token, so it was saved as asked",
    });
    v["sent"] = json!(false);
    Ok(v)
}

/// What `status` says of the server: whether it answers and takes the
/// login, or why it was not asked.
pub async fn server_status(account: &Account, login: Option<Login>) -> Value {
    let lent = login.is_some();
    match backend(account, login.unwrap_or_default(), None) {
        Err(e) => json!({ "checked": false, "error": e.to_string() }),
        Ok(b) => {
            let mut reach = serde_json::to_value(b.check().await).expect("JSON serializes");
            reach["checked"] = json!(true);
            if !lent && reach["login"] == "not tried" && reach["reachable"] == true {
                reach["error"] = json!("no login was lent, so none was tried");
            }
            reach
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> Map<String, Value> {
        arguments("search", &v).unwrap()
    }

    #[test]
    fn search_arguments_are_read_and_checked() {
        let q = search(&args(json!({
            "folder": "Archive", "from": "ada", "subject": "", "since": "2026-01-01",
            "before": null, "unread": true, "limit": 500, "cursor": "abc",
        })))
        .unwrap();
        assert_eq!(q.folder.as_deref(), Some("Archive"));
        assert_eq!(q.from.as_deref(), Some("ada"));
        assert_eq!(q.subject, None);
        assert_eq!(q.since, Some(Date::parse("2026-01-01").unwrap()));
        assert_eq!(q.before, None);
        assert!(q.unread);
        assert_eq!(q.limit, PAGE_MAX);
        assert_eq!(q.cursor.as_deref(), Some("abc"));
        assert_eq!(search(&args(json!({}))).unwrap().limit, PAGE_DEFAULT);

        for bad in [
            json!({ "limit": 0 }),
            json!({ "limit": "5" }),
            json!({ "unread": "yes" }),
            json!({ "since": "yesterday" }),
            json!({ "since": "2026-02-01", "before": "2026-01-01" }),
            json!({ "from": 5 }),
            json!({ "text": "x".repeat(MAX_TEXT + 1) }),
        ] {
            assert!(search(&args(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_arguments_are_refused_by_name() {
        let e = arguments("search", &json!({ "query": "x" })).unwrap_err();
        assert!(e.to_string().contains("query"), "{e}");
        assert!(arguments("read", &json!({ "folder": "x" })).is_err());
        assert!(arguments("folders", &json!([])).is_err());
        assert!(arguments("folders", &Value::Null).unwrap().is_empty());
        assert!(id(&arguments("read", &json!({})).unwrap()).is_err());
    }

    #[test]
    fn draft_arguments_are_read_and_checked() {
        let d = draft(&json!({
            "to": ["Ada Lovelace <ada@example.com>", "bob@example.com, carol@example.com"],
            "cc": "\"Lovelace, Ada\" <ada@example.com>",
            "subject": "Hi", "body": "Hello.\n", "in_reply_to": "abc", "replace": null,
        }))
        .unwrap();
        assert_eq!(
            d.to,
            [
                "Ada Lovelace <ada@example.com>",
                "bob@example.com",
                "carol@example.com"
            ]
        );
        assert_eq!(d.cc, ["\"Lovelace, Ada\" <ada@example.com>"]);
        assert_eq!(d.in_reply_to.as_deref(), Some("abc"));
        assert_eq!(d.replace, None);
        assert_eq!(d.key, None);
        // A draft may wait for its recipients.
        assert!(
            draft(&json!({ "subject": "", "body": "" }))
                .unwrap()
                .to
                .is_empty()
        );

        for (bad, says) in [
            (json!({ "body": "x" }), "subject is required"),
            (json!({ "subject": "x" }), "body is required"),
            (json!({ "subject": "a\nb", "body": "" }), "one line"),
            (json!({ "subject": "x", "body": 5 }), "body expects"),
            (
                json!({ "subject": "x", "body": "", "to": [5] }),
                "to expects",
            ),
            (
                json!({ "subject": "x", "body": "", "to": ["nobody"] }),
                "to:",
            ),
            (
                json!({ "subject": "x", "body": "", "bcc": ["a@example.com"] }),
                "bcc",
            ),
            (
                json!({ "subject": "x", "body": "x".repeat(BODY_CAP + 1) }),
                "longer",
            ),
        ] {
            let e = draft(&bad).unwrap_err().to_string();
            assert!(e.contains(says), "{bad}: {e}");
        }
        let many: Vec<String> = (0..=MAX_RECIPIENTS)
            .map(|i| format!("p{i}@example.com"))
            .collect();
        assert!(draft(&json!({ "subject": "", "body": "", "to": many })).is_err());
    }

    #[test]
    fn tokens_name_the_replaced_draft_and_must_fit_the_call() {
        let new = Draft::default();
        let replace = Draft {
            replace: Some("id".into()),
            ..Draft::default()
        };
        assert_eq!(Token::mint(None), r#"{"replace":null}"#);
        assert_eq!(
            Token::mint(Some("imap:1:2:x")),
            r#"{"replace":"imap:1:2:x"}"#
        );
        assert_eq!(Token::read(None, &replace).unwrap(), Token::None);
        assert_eq!(
            Token::read(Some(&Token::mint(None)), &new).unwrap(),
            Token::New
        );
        assert_eq!(
            Token::read(Some(&Token::mint(Some("v"))), &replace).unwrap(),
            Token::Replace("v".into())
        );
        assert!(Token::read(Some(&Token::mint(None)), &replace).is_err());
        assert!(Token::read(Some(&Token::mint(Some("v"))), &new).is_err());
        for bad in [
            "",
            "x",
            "{}",
            r#"{"replace":1}"#,
            r#"{"replace":null,"x":1}"#,
        ] {
            assert!(Token::read(Some(bad), &new).is_err(), "{bad}");
        }
    }

    #[test]
    fn inline_code_survives_backticks() {
        assert_eq!(code("plain"), "`plain`");
        assert_eq!(code("a `b` c"), "``a `b` c``");
        assert_eq!(code("`x"), "`` `x ``");
        assert_eq!(code("two\nlines"), "`two lines`");
        assert_eq!(clip("abcdef", 3), "abc...");
        assert_eq!(clip("abc", 3), "abc");
    }
}
