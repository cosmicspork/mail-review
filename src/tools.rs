//! The read tools, as `serve` and the CLI both run them: arguments checked,
//! the account's adapter made for the call with the login lent to it, and
//! the answer as JSON.

use serde_json::{Map, Value, json};

use crate::adapter::{Adapter, Date, Error, Login, PAGE_DEFAULT, PAGE_MAX, Reach, Search};
use crate::config::Account;
use crate::imap::Imap;

/// The longest search text taken.
const MAX_TEXT: usize = 1000;

/// The reads an adapter answers; `status` is answered around them.
pub const ADAPTER_READS: [&str; 4] = ["folders", "search", "read", "thread"];

/// The account's adapter, for one call.
pub enum Backend {
    Imap(Imap),
}

pub fn backend(account: &Account, login: Login) -> Result<Backend, Error> {
    match account {
        Account::Imap { .. } => Ok(Backend::Imap(Imap::new(account, login)?)),
        Account::ProtonLocalApi { .. } => Err(Error::Input(
            "the proton-local-api adapter is not implemented yet: nothing was read".into(),
        )),
    }
}

impl Backend {
    pub async fn check(&self) -> Reach {
        match self {
            Backend::Imap(a) => a.check().await,
        }
    }

    pub async fn call(&self, tool: &str, args: &Value) -> Result<Value, Error> {
        match self {
            Backend::Imap(a) => call(a, tool, args).await,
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

/// What `status` says of the server: whether it answers and takes the
/// login, or why it was not asked.
pub async fn server_status(account: &Account, login: Option<Login>) -> Value {
    let lent = login.is_some();
    match backend(account, login.unwrap_or_default()) {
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
    fn proton_local_api_is_not_written_yet() {
        let account = Account::ProtonLocalApi {
            base_url: "http://127.0.0.1:1".into(),
        };
        let e = backend(&account, Login::default()).err().unwrap();
        assert!(e.to_string().contains("not implemented yet"), "{e}");
    }
}
