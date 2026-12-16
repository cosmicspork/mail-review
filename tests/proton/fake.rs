//! A fake proton-local-api service on a local TCP port: the routes, JSON
//! shapes, bearer tokens (a separate write token, as the service takes when
//! one is configured), `423` while sealed and `--allow-writes`, as the
//! service's README and handlers give them. It records every request.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde_json::{Value, json};

pub const READ_TOKEN: &str = "read-token-0123456789abcdef0123456789";
pub const WRITE_TOKEN: &str = "write-token-0123456789abcdef012345678";

/// One request as the fake saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub auth: Option<String>,
    pub body: Value,
}

pub struct Fake {
    /// `unsealed`, `sealed`, `logged_out`.
    pub state: Mutex<String>,
    pub writes: Mutex<bool>,
    pub seen: Mutex<Vec<Seen>>,
    /// Messages by id, as `GET /v1/mail/messages/{id}` answers them.
    pub messages: Mutex<Vec<Value>>,
    next: Mutex<u32>,
}

impl Fake {
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn last(&self, method: &str, path_starts: &str) -> Option<Seen> {
        self.seen()
            .into_iter()
            .rev()
            .find(|s| s.method == method && s.path.starts_with(path_starts))
    }

    pub fn set_state(&self, s: &str) {
        *self.state.lock().unwrap() = s.to_string();
    }

    pub fn message(&self, id: &str) -> Option<Value> {
        self.messages
            .lock()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .cloned()
    }

    /// Change a stored message, as a person editing a draft would.
    pub fn edit(&self, id: &str, f: impl FnOnce(&mut Value)) {
        let mut all = self.messages.lock().unwrap();
        let m = all.iter_mut().find(|m| m["id"] == id).unwrap();
        f(m);
    }
}

fn addr(name: &str, address: &str) -> Value {
    json!({ "name": name, "address": address })
}

fn seed() -> Vec<Value> {
    vec![
        json!({
            "id": "m1", "conversation_id": "c1", "address_id": "a1",
            "message_id": "<m1@example.com>", "subject": "Invoice",
            "from": addr("Ada Lovelace", "ada@example.com"),
            "to": [addr("", "me@example.com")], "cc": [addr("Bob", "bob@example.com")],
            "time": "2026-12-01T10:00:00Z", "size": 2000, "unread": true,
            "label_ids": ["0", "5", "15"], "num_attachments": 1,
            "headers": { "Message-Id": ["<m1@example.com>"], "Subject": ["Invoice"] },
            "mime_type": "text/plain", "text": "Hello, here is the invoice.\r\n",
            "verification": "unverified",
            "attachments": [{ "id": "att1", "name": "report.pdf", "size": 1234,
                              "mime_type": "application/PDF" }],
        }),
        json!({
            "id": "m2", "conversation_id": "c1", "address_id": "a1",
            "message_id": "<m2@example.com>", "subject": "Re: Invoice",
            "from": addr("", "me@example.com"),
            "to": [addr("Ada Lovelace", "ada@example.com")],
            "time": "2026-12-02T09:00:00Z", "size": 900, "unread": false,
            "label_ids": ["0", "5", "f1"], "num_attachments": 0,
            "headers": { "In-Reply-To": ["<m1@example.com>"] },
            "mime_type": "text/html",
            "html": "<p>Thanks, <a href=\"https://pay.example.com/x\">paid</a>.</p>",
            "text": "Thanks, paid.", "text_from_html": true, "verification": "verified",
        }),
        json!({
            "id": "d1", "conversation_id": "c2", "address_id": "a1",
            "subject": "Lunch", "from": addr("Me", "me@example.com"),
            "to": [addr("", "bob@example.com")],
            "time": "2026-12-03T08:00:00Z", "size": 300, "unread": false, "draft": true,
            "label_ids": ["1", "8", "5"], "num_attachments": 0,
            "mime_type": "text/plain", "text": "Thursday?", "verification": "verified",
        }),
    ]
}

fn labels() -> Value {
    let l = |id: &str, name: &str, kind: &str, path: &str, total: u32, unread: u32| {
        let mut v = json!({ "id": id, "name": name, "type": kind, "total": total,
                            "unread": unread });
        if !path.is_empty() {
            v["path"] = json!(path);
        }
        v
    };
    json!({ "labels": [
        l("0", "Inbox", "system", "", 2, 1),
        l("1", "All Drafts", "system", "", 1, 0),
        l("8", "Drafts", "system", "", 1, 0),
        l("7", "Sent", "system", "", 0, 0),
        l("6", "Archive", "system", "", 0, 0),
        l("4", "Spam", "system", "", 0, 0),
        l("3", "Trash", "system", "", 0, 0),
        l("5", "All Mail", "system", "", 3, 1),
        l("10", "Starred", "system", "", 0, 0),
        l("f1", "Clients", "folder", "Work/Clients", 1, 0),
        l("l1", "Important", "label", "", 0, 0),
    ] })
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

fn meta(m: &Value) -> Value {
    let mut m = m.clone();
    for k in [
        "headers",
        "text",
        "html",
        "text_from_html",
        "attachments",
        "verification",
        "mime_type",
    ] {
        m.as_object_mut().unwrap().remove(k);
    }
    m
}

/// The guard: tokens as the service's TCP listener checks them, then the
/// seal. `None` lets the request through.
fn guard(fake: &Fake, method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    let read = method == Method::GET || method == Method::HEAD;
    if read && uri.path() == "/healthz" {
        return None;
    }
    let want = if read { READ_TOKEN } else { WRITE_TOKEN };
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if got != Some(want) {
        return Some(error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a valid bearer token is required",
        ));
    }
    if uri.path() == "/v1/status" {
        return None;
    }
    if !read && !*fake.writes.lock().unwrap() {
        return Some(error(
            StatusCode::FORBIDDEN,
            "writes_disabled",
            "writes are disabled",
        ));
    }
    let state = fake.state.lock().unwrap().clone();
    if state != "unsealed" {
        return Some(error(
            StatusCode::LOCKED,
            &state,
            &format!("session is {state}"),
        ));
    }
    None
}

async fn record(
    State(fake): State<Arc<Fake>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> (Arc<Fake>, Option<Response>) {
    fake.seen.lock().unwrap().push(Seen {
        method: method.to_string(),
        path: uri.path().to_string(),
        query,
        auth: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    });
    let refused = guard(&fake, &method, &uri, &headers);
    (fake, refused)
}

macro_rules! guarded {
    ($state:expr, $method:expr, $uri:expr, $headers:expr, $query:expr, $body:expr) => {{
        let (fake, refused) = record($state, $method, $uri, $headers, $query, $body).await;
        if let Some(r) = refused {
            return r;
        }
        fake
    }};
}

type Q = Query<HashMap<String, String>>;

async fn healthz(s: State<Arc<Fake>>, m: Method, u: Uri, h: HeaderMap, q: Q, b: Bytes) -> Response {
    let fake = guarded!(s, m, u, h, q, b);
    let state = fake.state.lock().unwrap().clone();
    axum::Json(json!({ "state": state })).into_response()
}

async fn status(s: State<Arc<Fake>>, m: Method, u: Uri, h: HeaderMap, q: Q, b: Bytes) -> Response {
    let fake = guarded!(s, m, u, h, q, b);
    let state = fake.state.lock().unwrap().clone();
    let writes = *fake.writes.lock().unwrap();
    axum::Json(json!({
        "session": { "state": state, "email": "me@example.com", "online": true,
                     "since": "2026-12-01T00:00:00Z", "writes_enabled": writes },
        "sync": { "mail": "ready" },
    }))
    .into_response()
}

async fn mail_labels(
    s: State<Arc<Fake>>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    guarded!(s, m, u, h, q, b);
    axum::Json(labels()).into_response()
}

async fn messages(
    s: State<Arc<Fake>>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    let query = q.0.clone();
    let fake = guarded!(s, m, u, h, q, b);
    let label = match query.get("label").map(String::as_str) {
        Some("drafts") => "1".to_string(),
        Some(l) => l.to_string(),
        None => String::new(),
    };
    let mut rows: Vec<Value> = fake
        .messages
        .lock()
        .unwrap()
        .iter()
        .filter(|m| {
            label.is_empty()
                || m["label_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|l| l == &json!(label))
        })
        .filter(|m| match query.get("subject") {
            Some(s) => m["subject"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains(&s.to_lowercase()),
            None => true,
        })
        .map(meta)
        .collect();
    rows.sort_by(|a, b| b["time"].as_str().cmp(&a["time"].as_str()));
    let total = rows.len();
    let page: usize = query.get("page").map_or(0, |p| p.parse().unwrap());
    let size: usize = query.get("page_size").map_or(50, |p| p.parse().unwrap());
    let rows: Vec<Value> = rows.into_iter().skip(page * size).take(size).collect();
    axum::Json(
        json!({ "messages": rows, "total": total, "page": page, "page_size": size,
                       "source": "index" }),
    )
    .into_response()
}

async fn message(
    s: State<Arc<Fake>>,
    Path(id): Path<String>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    let fake = guarded!(s, m, u, h, q, b);
    match fake.message(&id) {
        Some(m) => axum::Json(m).into_response(),
        None => error(StatusCode::NOT_FOUND, "not_found", "not found"),
    }
}

async fn conversation(
    s: State<Arc<Fake>>,
    Path(id): Path<String>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    let bodies = q.0.get("bodies").map(String::as_str) == Some("true");
    let fake = guarded!(s, m, u, h, q, b);
    let mut msgs: Vec<Value> = fake
        .messages
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m["conversation_id"] == id)
        .map(|m| if bodies { m.clone() } else { meta(m) })
        .collect();
    if msgs.is_empty() {
        return error(StatusCode::NOT_FOUND, "not_found", "not found");
    }
    msgs.sort_by(|a, b| a["time"].as_str().cmp(&b["time"].as_str()));
    axum::Json(
        json!({ "id": id, "subject": msgs[0]["subject"], "num_messages": msgs.len(),
                       "messages": msgs }),
    )
    .into_response()
}

fn draft_from(fake: &Fake, id: &str, conversation: &str, body: &Value) -> Value {
    let n = {
        let mut next = fake.next.lock().unwrap();
        *next += 1;
        *next
    };
    json!({
        "id": id, "conversation_id": conversation, "address_id": "a1",
        "subject": body["subject"], "from": addr("Me", body["from"].as_str().unwrap()),
        "to": body["to"], "cc": body["cc"], "bcc": body["bcc"],
        "time": format!("2026-12-16T10:00:{n:02}Z"), "size": 100 + n, "unread": false,
        "draft": true, "label_ids": ["1", "8", "5"], "num_attachments": 0,
        "headers": if body.get("parent_id").is_some() {
            json!({ "In-Reply-To": ["<m1@example.com>"] })
        } else { json!({}) },
        "mime_type": "text/plain", "text": body["text"], "verification": "verified",
    })
}

async fn create_draft(
    s: State<Arc<Fake>>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    let fake = guarded!(s, m, u, h, q, b);
    if body["from"] != "me@example.com" {
        return error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "invalid draft: from",
        );
    }
    let id = format!("new{}", fake.messages.lock().unwrap().len());
    let draft = draft_from(&fake, &id, &format!("c-{id}"), &body);
    fake.messages.lock().unwrap().push(draft.clone());
    (StatusCode::CREATED, axum::Json(draft)).into_response()
}

async fn update_draft(
    s: State<Arc<Fake>>,
    Path(id): Path<String>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    q: Q,
    b: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    let fake = guarded!(s, m, u, h, q, b);
    if body.get("parent_id").is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "parent_id is set on create",
        );
    }
    let Some(old) = fake.message(&id) else {
        return error(StatusCode::NOT_FOUND, "not_found", "not found");
    };
    if old["draft"] != true {
        return error(StatusCode::CONFLICT, "not_a_draft", "not a draft");
    }
    let draft = draft_from(&fake, &id, old["conversation_id"].as_str().unwrap(), &body);
    fake.edit(&id, |m| *m = draft.clone());
    axum::Json(draft).into_response()
}

/// Start the fake, unsealed with writes allowed; its base URL and state.
pub async fn start() -> (String, Arc<Fake>) {
    let fake = Arc::new(Fake {
        state: Mutex::new("unsealed".into()),
        writes: Mutex::new(true),
        seen: Mutex::new(Vec::new()),
        messages: Mutex::new(seed()),
        next: Mutex::new(0),
    });
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/status", get(status))
        .route("/v1/mail/labels", get(mail_labels))
        .route("/v1/mail/messages", get(messages))
        .route("/v1/mail/messages/{id}", get(message))
        .route("/v1/mail/conversations/{id}", get(conversation))
        .route("/v1/mail/drafts", post(create_draft))
        .route("/v1/mail/drafts/{id}", put(update_draft))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, fake)
}
