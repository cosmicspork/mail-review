//! `serve` driven over a real socket, as a node drives it: started with the
//! contract's variables, sent contexts signed with the test key.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use mail_review::contract;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_mail-review");
const TOKEN: &str = "serve-test-token";

fn key() -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 1))
}

fn node_key() -> String {
    hex::encode(key().verifying_key().to_bytes())
}

fn serve(dir: &Path, env: &[(&str, &str)]) -> (Command, PathBuf) {
    let socket = dir.join("s.sock");
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .envs(env.iter().copied())
        .arg("serve")
        .arg("--socket")
        .arg(&socket)
        .arg("--data")
        .arg(dir.join("d"))
        .arg("--node-socket")
        .arg(dir.join("node.sock"))
        .kill_on_drop(true);
    (cmd, socket)
}

/// One HTTP/1.1 exchange on the socket: the status and the JSON body.
async fn http(socket: &Path, method: &str, body: &Value) -> std::io::Result<(u16, Value)> {
    let mut stream = UnixStream::connect(socket).await?;
    let body = body.to_string();
    let request = format!(
        "{method} /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let raw = String::from_utf8_lossy(&raw);
    let status = raw[9..12].parse().unwrap();
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    Ok((status, serde_json::from_str(body).unwrap_or(Value::Null)))
}

struct Plugin {
    _child: Child,
    socket: PathBuf,
    next: u64,
}

impl Plugin {
    async fn start(dir: &Path) -> Self {
        let node = node_key();
        let (mut cmd, socket) = serve(
            dir,
            &[
                ("TRACON_PLUGIN_TOKEN", TOKEN),
                ("TRACON_NODE_KEY", &node),
                ("TRACON_CONTRACT", "1"),
            ],
        );
        let child = cmd.spawn().unwrap();
        // Ready means initialize answers within 30 s.
        let deadline = Instant::now() + Duration::from_secs(30);
        let init = json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize",
                           "params": { "protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": { "name": "node", "version": "0" } } });
        loop {
            if let Ok((200, v)) = http(&socket, "POST", &init).await {
                assert_eq!(v["result"]["serverInfo"]["name"], "mail-review");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "initialize did not answer within 30 s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            _child: child,
            socket,
            next: 1,
        }
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": self.next, "method": method, "params": params });
        let (status, v) = http(&self.socket, "POST", &msg).await.unwrap();
        assert_eq!(status, 200);
        v
    }

    async fn call(&mut self, tool: &str, args: Value, ctx: Option<Value>) -> Value {
        let mut params = json!({ "name": tool, "arguments": args });
        if let Some(ctx) = ctx {
            params["_meta"] = json!({ "tracon": ctx });
        }
        self.rpc("tools/call", params).await
    }

    async fn preview(&mut self, tool: &str, args: Value, ctx: Value) -> Value {
        self.rpc(
            "tracon/preview",
            json!({ "name": tool, "arguments": args, "_meta": { "tracon": ctx } }),
        )
        .await
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn nonce() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{:032x}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A context the node would sign for `tool` with `args`, lending `lent`.
fn unsigned(tool: &str, args: &Value, approval: Option<&str>, lent: Value) -> Value {
    let now = now_ms();
    json!({
        "v": 1, "plugin": "mail-review", "instance": contract::instance_of(TOKEN),
        "tool": tool, "arguments_sha256": contract::arguments_sha256(Some(args)),
        "caller": { "kind": "agent", "session": "s-1", "harness": "claude" },
        "channel": "personal", "approval_id": approval,
        "issued_ms": now, "expires_ms": now + 30_000,
        "nonce": nonce(),
        "credentials": lent,
    })
}

fn signed(tool: &str, args: &Value, approval: Option<&str>, lent: Value) -> Value {
    contract::sign(&unsigned(tool, args, approval, lent), &key())
}

fn lent() -> Value {
    json!({ "mail-work": { "USERNAME": "me@example.com", "PASSWORD": "not-a-real-password" } })
}

fn refused_at(v: &Value) -> u64 {
    assert_eq!(v["error"]["code"], -32001, "{v}");
    v["error"]["data"]["check"].as_u64().unwrap()
}

fn text(v: &Value) -> (bool, Value) {
    let result = &v["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    (
        result["isError"] == true,
        serde_json::from_str(text).unwrap_or_else(|_| json!(text)),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_are_listed_without_a_context_and_get_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let list = plugin.rpc("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    assert!(
        tools
            .iter()
            .all(|t| t["inputSchema"]["properties"]["account"].is_object())
    );
    let (status, _) = http(&plugin.socket, "GET", &json!(null)).await.unwrap();
    assert_eq!(status, 405);
    let mode = std::fs::metadata(&plugin.socket).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_context_does_not_verify_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let args = json!({ "id": "m-1", "account": "work" });

    let v = plugin.call("read", args.clone(), None).await;
    assert_eq!(refused_at(&v), 1);

    let mut ctx = unsigned("read", &args, None, lent());
    ctx["instance"] = json!(contract::instance_of("someone-elses-token"));
    let v = plugin
        .call("read", args.clone(), Some(contract::sign(&ctx, &key())))
        .await;
    assert_eq!(refused_at(&v), 2);

    let ctx = signed(
        "read",
        &json!({ "id": "m-2", "account": "work" }),
        None,
        lent(),
    );
    let v = plugin.call("read", args.clone(), Some(ctx)).await;
    assert_eq!(refused_at(&v), 3);

    let mut ctx = signed("read", &args, None, lent());
    ctx["channel"] = json!("other");
    let v = plugin.call("read", args.clone(), Some(ctx)).await;
    assert_eq!(refused_at(&v), 4);

    let mut ctx = unsigned("read", &args, None, lent());
    ctx["issued_ms"] = json!(now_ms() - 120_000);
    ctx["expires_ms"] = json!(now_ms() - 90_000);
    let v = plugin
        .call("read", args.clone(), Some(contract::sign(&ctx, &key())))
        .await;
    assert_eq!(refused_at(&v), 5);

    let ctx = signed("read", &args, None, lent());
    let first = plugin.call("read", args.clone(), Some(ctx.clone())).await;
    assert!(first.get("error").is_none(), "{first}");
    let v = plugin.call("read", args.clone(), Some(ctx)).await;
    assert_eq!(refused_at(&v), 6);

    let v = plugin.call("send", json!({}), None).await;
    assert_eq!(v["error"]["code"], -32602, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_needs_an_approval_an_account_and_its_login() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let args = json!({ "account": "work", "to": ["ada@example.com"], "subject": "Hi",
                       "body": "Hello.\n" });
    let v = plugin
        .call(
            "draft_save",
            args.clone(),
            Some(signed("draft_save", &args, None, lent())),
        )
        .await;
    assert_eq!(refused_at(&v), 7);

    let said = |v: &Value| {
        let (is_error, said) = text(v);
        assert!(is_error, "{v}");
        said.as_str().unwrap().to_string()
    };
    let approved = |args: &Value, lent: Value| signed("draft_save", args, Some("apv-1"), lent);
    let v = plugin
        .call("draft_save", args.clone(), Some(approved(&args, lent())))
        .await;
    assert!(said(&v).contains("\"work\" is not configured"), "{v}");

    configure(dir.path(), CLOSED);
    // mail-write is lent to an approved call, but IMAP saves with the
    // account's mail login: without it nothing is tried.
    let write_only = json!({ "mail-write-work": { "TOKEN": "w" } });
    let v = plugin
        .call(
            "draft_save",
            args.clone(),
            Some(approved(&args, write_only)),
        )
        .await;
    assert!(said(&v).contains("lent no mail-work login"), "{v}");
    assert!(said(&v).contains("nothing was saved"), "{v}");

    // Lent both, it reaches for the server, which is not there.
    let mut both = lent();
    both["mail-write-work"] = json!({ "TOKEN": "not-a-real-token" });
    let v = plugin
        .call("draft_save", args.clone(), Some(approved(&args, both)))
        .await;
    assert!(said(&v).starts_with("server unreachable"), "{v}");
    assert!(!v.to_string().contains("not-a-real-password"));
    assert!(!v.to_string().contains("not-a-real-token"));

    let bad = json!({ "account": "work", "to": ["nobody"], "subject": "Hi", "body": "" });
    let v = plugin
        .call("draft_save", bad.clone(), Some(approved(&bad, lent())))
        .await;
    assert!(said(&v).contains("nothing was saved"), "{v}");

    // A token that is not this plugin's, or does not fit the call, is a
    // malformed call.
    let mut ctx = unsigned("draft_save", &args, Some("apv-2"), lent());
    ctx["preview_token"] = json!(r#"{"replace":"imap:1:2:x"}"#);
    let v = plugin
        .call(
            "draft_save",
            args.clone(),
            Some(contract::sign(&ctx, &key())),
        )
        .await;
    assert_eq!(v["error"]["code"], -32602, "{v}");

    // proton-local-api saves only with the write login, so without it
    // nothing is tried.
    let args = json!({ "account": "proton", "subject": "Hi", "body": "" });
    let mut proton = lent();
    proton["mail-proton"] = json!({ "TOKEN": "t" });
    let v = plugin
        .call(
            "draft_save",
            args.clone(),
            Some(approved(&args, proton.clone())),
        )
        .await;
    assert!(said(&v).contains("no write login (mail-write)"), "{v}");
    assert!(said(&v).contains("nothing was saved"), "{v}");
    proton["mail-write-proton"] = json!({ "TOKEN": "w" });
    let v = plugin
        .call("draft_save", args.clone(), Some(approved(&args, proton)))
        .await;
    assert!(said(&v).starts_with("server unreachable"), "{v}");
}

/// An IMAP account on a local port nothing listens on, so no test reaches
/// out of the machine.
const CLOSED: &str = "[accounts.work]\nadapter = \"imap\"\nhost = \"127.0.0.1\"\nport = 9\n\n\
                      [accounts.proton]\nadapter = \"proton-local-api\"\n\
                      base_url = \"http://127.0.0.1:9\"\n";

fn configure(dir: &Path, text: &str) {
    std::fs::create_dir_all(dir.join("d")).unwrap();
    std::fs::write(dir.join("d/plugin.toml"), text).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_need_an_account_a_login_and_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let reads = [
        ("folders", json!({ "account": "work" })),
        ("search", json!({ "account": "work", "subject": "invoice" })),
        ("read", json!({ "account": "work", "id": "m-1" })),
        ("thread", json!({ "account": "work", "id": "m-1" })),
    ];
    let said = |v: &Value| {
        let (is_error, said) = text(v);
        assert!(is_error, "{v}");
        said.as_str().unwrap().to_string()
    };

    for (tool, args) in &reads {
        let v = plugin
            .call(tool, args.clone(), Some(signed(tool, args, None, lent())))
            .await;
        assert!(
            said(&v).contains("\"work\" is not configured"),
            "{tool}: {v}"
        );
    }

    configure(dir.path(), CLOSED);
    for (tool, args) in &reads {
        let v = plugin
            .call(
                tool,
                args.clone(),
                Some(signed(tool, args, None, json!({}))),
            )
            .await;
        assert!(said(&v).contains("lent no mail-work login"), "{tool}: {v}");
    }

    let args = json!({ "account": "work" });
    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, lent())),
        )
        .await;
    assert!(said(&v).starts_with("server unreachable"), "{v}");
    assert!(!v.to_string().contains("not-a-real-password"));

    // An id this account never gave is refused before any connection.
    let args = json!({ "account": "work", "id": "m-1" });
    let v = plugin
        .call(
            "read",
            args.clone(),
            Some(signed("read", &args, None, lent())),
        )
        .await;
    assert!(said(&v).contains("not a message id"), "{v}");

    let args = json!({ "account": "work", "query": "x" });
    let v = plugin
        .call(
            "search",
            args.clone(),
            Some(signed("search", &args, None, lent())),
        )
        .await;
    assert!(said(&v).contains("no argument named query"), "{v}");

    let args = json!({ "account": "proton" });
    let mut proton = lent();
    proton["mail-proton"] = json!({ "TOKEN": "t" });
    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, proton)),
        )
        .await;
    assert!(said(&v).starts_with("server unreachable"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_the_configured_account_and_what_was_lent_but_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    configure(dir.path(), CLOSED);
    let mut plugin = Plugin::start(dir.path()).await;

    let args = json!({ "account": "work" });
    let v = plugin
        .call(
            "status",
            args.clone(),
            Some(signed("status", &args, None, lent())),
        )
        .await;
    let (is_error, s) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(s["account"], "work");
    assert_eq!(s["credential"], "mail-work");
    assert_eq!(s["lent"], true);
    assert_eq!(s["lent_fields"], json!(["PASSWORD", "USERNAME"]));
    assert_eq!(s["config"]["adapter"], "imap");
    assert_eq!(s["config"]["port"], 9);
    // A server that is down is reported, not an error.
    assert_eq!(s["server"]["checked"], true, "{s}");
    assert_eq!(s["server"]["reachable"], false, "{s}");
    assert_eq!(s["server"]["login"], "not tried", "{s}");
    assert!(!v.to_string().contains("not-a-real-password"));

    // No account named and no default: the call is answered, saying so.
    let args = json!({});
    let v = plugin
        .call(
            "status",
            args.clone(),
            Some(signed("status", &args, None, json!({}))),
        )
        .await;
    let (is_error, s) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(s["credential"], "mail");
    assert_eq!(s["lent"], false);
    assert!(
        s["config_error"].as_str().unwrap().contains("no default"),
        "{s}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn previews_say_reads_change_nothing_and_show_a_new_draft_field_by_field() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let args = json!({ "account": "work", "id": "m-1" });
    let v = plugin
        .preview("read", args.clone(), signed("read", &args, None, lent()))
        .await;
    assert_eq!(v["result"]["previewable"], false, "{v}");

    let args = json!({ "account": "work", "to": ["Ada Lovelace <ada@example.com>", "bob@example.com"],
                       "subject": "Hi", "body": "Hello.\n" });
    let v = plugin
        .preview(
            "draft_save",
            args.clone(),
            signed("draft_save", &args, None, lent()),
        )
        .await;
    assert_eq!(v["error"]["code"], -32003, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not configured"),
        "{v}"
    );

    // A new draft that answers nothing is shown without reaching the
    // server: there is nothing on it to read.
    configure(dir.path(), CLOSED);
    let v = plugin
        .preview(
            "draft_save",
            args.clone(),
            signed("draft_save", &args, None, lent()),
        )
        .await;
    let p = &v["result"];
    assert_eq!(p["previewable"], true, "{v}");
    assert_eq!(
        p["summary"],
        "save draft \"Hi\" to Ada Lovelace <ada@example.com>, bob@example.com"
    );
    assert_eq!(p["token"], r#"{"replace":null}"#);
    assert_eq!(
        p["changes"],
        json!([
            { "field": "to", "kind": "text", "argument": "to", "before": null,
              "after": "Ada Lovelace <ada@example.com>, bob@example.com" },
            { "field": "cc", "kind": "text", "argument": "cc", "before": null, "after": "" },
            { "field": "subject", "kind": "text", "argument": "subject", "before": null,
              "after": "Hi" },
            { "field": "body", "kind": "prose", "argument": "body", "before": null,
              "after": "Hello.\n" },
        ])
    );
    let body = p["body"].as_str().unwrap();
    assert!(body.contains("Nothing is sent."), "{body}");
    assert!(body.contains("```text\nHello.\n```"), "{body}");

    // A draft the call could not save cannot be previewed either.
    let bad = json!({ "account": "work", "subject": "Hi", "body": "", "bcc": ["e@example.com"] });
    let v = plugin
        .preview(
            "draft_save",
            bad.clone(),
            signed("draft_save", &bad, None, lent()),
        )
        .await;
    assert_eq!(v["error"]["code"], -32003, "{v}");

    // A preview is checked as a call is, approval aside.
    let v = plugin
        .preview(
            "draft_save",
            args.clone(),
            signed("draft_save", &json!({}), None, lent()),
        )
        .await;
    assert_eq!(refused_at(&v), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_to_start_without_the_contract_variables() {
    let dir = tempfile::tempdir().unwrap();
    for env in [
        vec![("TRACON_NODE_KEY", node_key())],
        vec![("TRACON_PLUGIN_TOKEN", TOKEN.to_string())],
        vec![
            ("TRACON_PLUGIN_TOKEN", TOKEN.to_string()),
            ("TRACON_NODE_KEY", node_key()),
            ("TRACON_CONTRACT", "2".to_string()),
        ],
    ] {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (mut cmd, socket) = serve(dir.path(), &env);
        let out = cmd.output().await.unwrap();
        assert!(!out.status.success(), "{env:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("TRACON_"),
            "{env:?}"
        );
        assert!(!socket.exists());
    }
}

/// Against a real server, only when one is given (see tests/imap.rs): the
/// login lent with the call is the one used.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_over_serve_uses_the_login_lent_with_it() {
    let Ok(at) = std::env::var("MAIL_REVIEW_IMAP_TEST") else {
        return;
    };
    let (host, port) = at.rsplit_once(':').unwrap();
    let ca = std::env::var("MAIL_REVIEW_IMAP_TEST_CA").unwrap();
    let password = std::env::var("MAIL_REVIEW_IMAP_TEST_PASSWORD").unwrap();
    let dir = tempfile::tempdir().unwrap();
    configure(
        dir.path(),
        &format!(
            "[accounts.work]\nadapter = \"imap\"\nhost = \"{host}\"\nport = {port}\n\
             tls_trust = \"{ca}\"\n"
        ),
    );
    let mut plugin = Plugin::start(dir.path()).await;
    let user = format!("serve-{}-{}", std::process::id(), now_ms());
    let good = json!({ "mail-work": { "USERNAME": user, "PASSWORD": password } });
    let bad = json!({ "mail-work": { "USERNAME": user, "PASSWORD": "wrong-password" } });

    let args = json!({ "account": "work" });
    let v = plugin
        .call(
            "status",
            args.clone(),
            Some(signed("status", &args, None, good.clone())),
        )
        .await;
    let (is_error, s) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(s["server"]["login"], "ok", "{s}");
    assert!(!v.to_string().contains(&password));

    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, good)),
        )
        .await;
    let (is_error, f) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(f["folders"][0]["name"], "INBOX", "{f}");

    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, bad)),
        )
        .await;
    let (is_error, said) = text(&v);
    assert!(is_error, "{v}");
    assert!(said.as_str().unwrap().starts_with("login failed"), "{said}");
    assert!(!v.to_string().contains("wrong-password"));
}

/// How many messages the work account's INBOX holds.
async fn inbox_total(plugin: &mut Plugin, lent: &Value) -> u64 {
    let args = json!({ "account": "work" });
    let ctx = signed("search", &args, None, lent.clone());
    let v = plugin.call("search", args, Some(ctx)).await;
    let (is_error, page) = text(&v);
    assert!(!is_error, "{v}");
    page["total"].as_u64().unwrap()
}

/// Against a real server, only when one is given (see tests/imap.rs): an
/// approved draft_save saves with the login lent to it, against its card's
/// token, and a second dispatch of the same approval saves nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_draft_save_over_serve_saves_once_against_its_card() {
    let Ok(at) = std::env::var("MAIL_REVIEW_IMAP_TEST") else {
        return;
    };
    let (host, port) = at.rsplit_once(':').unwrap();
    let ca = std::env::var("MAIL_REVIEW_IMAP_TEST_CA").unwrap();
    let password = std::env::var("MAIL_REVIEW_IMAP_TEST_PASSWORD").unwrap();
    let dir = tempfile::tempdir().unwrap();
    // Every user has an INBOX, so it stands in for the drafts folder here.
    configure(
        dir.path(),
        &format!(
            "[accounts.work]\nadapter = \"imap\"\nhost = \"{host}\"\nport = {port}\n\
             tls_trust = \"{ca}\"\ndrafts_folder = \"INBOX\"\n"
        ),
    );
    let mut plugin = Plugin::start(dir.path()).await;
    let user = format!("servedraft-{}-{}", std::process::id(), now_ms());
    let good = json!({ "mail-work": { "USERNAME": user, "PASSWORD": password },
                       "mail-write-work": { "TOKEN": "unused-by-imap" } });
    let approved = |args: &Value, approval: &str, token: &Value| {
        let mut ctx = unsigned("draft_save", args, Some(approval), good.clone());
        ctx["preview_token"] = token.clone();
        contract::sign(&ctx, &key())
    };
    let ok = |v: &Value| {
        let (is_error, said) = text(v);
        assert!(!is_error, "{v}");
        said
    };

    let first = json!({ "account": "work", "to": ["ada@example.com"], "subject": "Hi",
                        "body": "Hello.\n" });
    // Without an approval, nothing is saved.
    let v = plugin
        .call(
            "draft_save",
            first.clone(),
            Some(signed("draft_save", &first, None, good.clone())),
        )
        .await;
    assert_eq!(refused_at(&v), 7);
    assert_eq!(inbox_total(&mut plugin, &good).await, 0);

    let p = plugin
        .preview(
            "draft_save",
            first.clone(),
            signed("draft_save", &first, None, good.clone()),
        )
        .await;
    let token = p["result"]["token"].clone();
    assert_eq!(token, r#"{"replace":null}"#, "{p}");
    let v = plugin
        .call(
            "draft_save",
            first.clone(),
            Some(approved(&first, "apv-1", &token)),
        )
        .await;
    let saved = ok(&v);
    assert_eq!(saved["sent"], false);
    let id = saved["id"].as_str().unwrap().to_string();
    assert!(!v.to_string().contains(&password));
    let args = json!({ "account": "work", "id": id });
    let v = plugin
        .call(
            "read",
            args.clone(),
            Some(signed("read", &args, None, good.clone())),
        )
        .await;
    assert_eq!(ok(&v)["subject"], "Hi");

    // Two cards to replace it, shown while it is unchanged.
    let second = json!({ "account": "work", "subject": "Hi again", "body": "Hello?\n",
                         "replace": id });
    let third = json!({ "account": "work", "subject": "Third", "body": "Hello!\n",
                        "replace": id });
    let mut tokens = Vec::new();
    for args in [&second, &third] {
        let p = plugin
            .preview(
                "draft_save",
                args.clone(),
                signed("draft_save", args, None, good.clone()),
            )
            .await;
        let changes = &p["result"]["changes"];
        assert_eq!(changes[2]["before"], "Hi", "{p}");
        tokens.push(p["result"]["token"].clone());
    }
    assert_eq!(tokens[0], tokens[1]);

    let v = plugin
        .call(
            "draft_save",
            third.clone(),
            Some(approved(&third, "apv-3", &tokens[1])),
        )
        .await;
    let replaced = ok(&v);
    assert_eq!(replaced["replaced"], id.as_str());
    assert_eq!(inbox_total(&mut plugin, &good).await, 1);

    // The other card's draft has changed since: stale, and nothing saved.
    let v = plugin
        .call(
            "draft_save",
            second.clone(),
            Some(approved(&second, "apv-2", &tokens[0])),
        )
        .await;
    assert_eq!(v["error"]["code"], -32002, "{v}");
    assert_eq!(v["error"]["data"]["stale"], true, "{v}");
    assert_eq!(inbox_total(&mut plugin, &good).await, 1);

    // The same approval dispatched again finds what it saved.
    let v = plugin
        .call(
            "draft_save",
            third.clone(),
            Some(approved(&third, "apv-3", &tokens[1])),
        )
        .await;
    let again = ok(&v);
    assert_eq!(again["already_saved"], true, "{again}");
    assert_eq!(again["id"], replaced["id"]);
    assert_eq!(inbox_total(&mut plugin, &good).await, 1);
}

#[path = "proton/fake.rs"]
mod fake;

/// A node socket that answers every JSON-RPC call with an empty result and
/// keeps what it was sent: the Authorization header and the body.
fn fake_node(path: &Path) -> std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>> {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let kept = calls.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let kept = kept.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                // Headers, then Content-Length bytes of body.
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            let auth = head
                                .lines()
                                .find_map(|l| l.strip_prefix("Authorization: "))
                                .unwrap_or_default()
                                .to_string();
                            kept.lock()
                                .unwrap()
                                .push((auth, serde_json::from_str(body).unwrap()));
                            break;
                        }
                    }
                }
                let answer = r#"{"jsonrpc":"2.0","id":1,"result":{"attempts":[]}}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    calls
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_service_is_told_to_the_operator_once_and_never_fails_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let (base, service) = fake::start().await;
    configure(
        dir.path(),
        &format!(
            "default = \"home\"\n[accounts.home]\nadapter = \"proton-local-api\"\n\
             base_url = \"{base}\"\n"
        ),
    );
    let notices = fake_node(&dir.path().join("node.sock"));
    let mut plugin = Plugin::start(dir.path()).await;
    let lent = json!({ "mail": { "TOKEN": fake::READ_TOKEN } });

    // Unsealed: answered, and nothing is told.
    let args = json!({});
    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, lent.clone())),
        )
        .await;
    let (is_error, folders) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(folders["folders"][0]["role"], "inbox", "{folders}");
    assert!(notices.lock().unwrap().is_empty());

    service.set_state("sealed");
    for _ in 0..3 {
        let v = plugin
            .call(
                "folders",
                args.clone(),
                Some(signed("folders", &args, None, lent.clone())),
            )
            .await;
        let (is_error, said) = text(&v);
        assert!(is_error, "{v}");
        let said = said.as_str().unwrap();
        assert!(said.contains("sealed"), "{said}");
        assert!(said.contains("Nothing is wrong with this call"), "{said}");
    }
    // status reports it and does not fail.
    let v = plugin
        .call(
            "status",
            args.clone(),
            Some(signed("status", &args, None, lent.clone())),
        )
        .await;
    let (is_error, s) = text(&v);
    assert!(!is_error, "{v}");
    assert_eq!(s["server"]["service"]["state"], "sealed", "{s}");
    assert_eq!(s["server"]["login"], "ok", "{s}");

    let told = notices.lock().unwrap().clone();
    assert_eq!(told.len(), 1, "told once, not on every call: {told:?}");
    let (auth, call) = &told[0];
    assert_eq!(auth, &format!("Bearer {TOKEN}"));
    assert_eq!(call["method"], "notify");
    assert_eq!(call["params"]["title"], "Mail service sealed");
    assert!(
        call["params"]["message"]
            .as_str()
            .unwrap()
            .contains("account home"),
        "{call}"
    );
    assert!(!call.to_string().contains(fake::READ_TOKEN));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_that_cannot_be_sent_does_not_fail_the_call() {
    // No node listens on the socket serve is given.
    let dir = tempfile::tempdir().unwrap();
    let (base, service) = fake::start().await;
    configure(
        dir.path(),
        &format!("[accounts.home]\nadapter = \"proton-local-api\"\nbase_url = \"{base}\"\n"),
    );
    service.set_state("sealed");
    let mut plugin = Plugin::start(dir.path()).await;
    let args = json!({ "account": "home" });
    let lent = json!({ "mail-home": { "TOKEN": fake::READ_TOKEN } });
    let v = plugin
        .call(
            "folders",
            args.clone(),
            Some(signed("folders", &args, None, lent)),
        )
        .await;
    let (is_error, said) = text(&v);
    assert!(is_error, "{v}");
    assert!(said.as_str().unwrap().contains("sealed"), "{said}");
}
