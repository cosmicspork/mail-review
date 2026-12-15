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
async fn a_write_without_an_approval_is_refused_and_with_one_is_not_implemented() {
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

    let mut write_lent = lent();
    write_lent["mail-write-work"] = json!({ "USERNAME": "me@example.com", "PASSWORD": "w" });
    let v = plugin
        .call(
            "draft_save",
            args.clone(),
            Some(signed("draft_save", &args, Some("apv-1"), write_lent)),
        )
        .await;
    let (is_error, said) = text(&v);
    assert!(is_error, "{v}");
    assert!(said.as_str().unwrap().contains("not implemented"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reads_say_they_are_not_implemented() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    for (tool, args) in [
        ("folders", json!({ "account": "work" })),
        ("search", json!({ "account": "work", "subject": "invoice" })),
        ("read", json!({ "account": "work", "id": "m-1" })),
        ("thread", json!({ "account": "work", "id": "m-1" })),
    ] {
        let v = plugin
            .call(tool, args.clone(), Some(signed(tool, &args, None, lent())))
            .await;
        let (is_error, said) = text(&v);
        assert!(is_error, "{tool}: {v}");
        assert!(
            said.as_str()
                .unwrap()
                .starts_with(&format!("{tool} is not implemented")),
            "{said}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_the_configured_account_and_what_was_lent_but_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("d")).unwrap();
    std::fs::write(
        dir.path().join("d/plugin.toml"),
        "[accounts.work]\nadapter = \"imap\"\nhost = \"imap.example.com\"\n",
    )
    .unwrap();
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
    assert_eq!(s["config"]["port"], 993);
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
async fn previews_say_reads_change_nothing_and_draft_save_cannot_be_shown_yet() {
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = Plugin::start(dir.path()).await;
    let args = json!({ "account": "work", "id": "m-1" });
    let v = plugin
        .preview("read", args.clone(), signed("read", &args, None, lent()))
        .await;
    assert_eq!(v["result"]["previewable"], false, "{v}");

    let args = json!({ "account": "work", "subject": "Hi", "body": "Hello.\n" });
    let v = plugin
        .preview(
            "draft_save",
            args.clone(),
            signed("draft_save", &args, None, lent()),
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
