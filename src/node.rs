//! Calling the node back over the socket it passes with `--node-socket`:
//! one JSON-RPC call per request, `POST /` with the plugin's own token. The
//! only method used is `notify`, to tell the operator that a mail service is
//! locked (sealed or logged out) and waits for them.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The longest a call to the node may take. A notice is a courtesy: the
/// tool's answer waits at most this long for it.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of the node's answer read.
const MAX_RESPONSE: u64 = 1024 * 1024;
/// How often a locked service is told to the operator at most.
pub const NOTICE_EVERY: Duration = Duration::from_secs(60 * 60);

/// The socket the node serves this start, and the token that opens it.
#[derive(Clone)]
pub struct NodeSocket {
    pub path: PathBuf,
    token: String,
}

impl std::fmt::Debug for NodeSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSocket")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl NodeSocket {
    pub fn new(path: &Path, token: &str) -> Self {
        Self {
            path: path.to_path_buf(),
            token: token.to_string(),
        }
    }

    /// One JSON-RPC call: its `result`, or why there is none.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body =
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: node\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.token,
            body.len()
        );
        let response = tokio::time::timeout(CALL_TIMEOUT, self.exchange(request.as_bytes()))
            .await
            .map_err(|_| format!("{method} took over {} s", CALL_TIMEOUT.as_secs()))?
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&response);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or("the node gave no HTTP answer")?;
        if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            return Err("the node answered chunked, which this client does not read".into());
        }
        let reply: Value =
            serde_json::from_str(body.trim()).map_err(|e| format!("not JSON-RPC: {e}"))?;
        if let Some(error) = reply.get("error").filter(|e| !e.is_null()) {
            return Err(format!(
                "{} ({})",
                error["message"].as_str().unwrap_or_default(),
                error["code"]
            ));
        }
        Ok(reply["result"].clone())
    }

    #[cfg(unix)]
    async fn exchange(&self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut stream = tokio::net::UnixStream::connect(&self.path).await?;
        stream.write_all(request).await?;
        let mut response = Vec::new();
        stream.take(MAX_RESPONSE).read_to_end(&mut response).await?;
        Ok(response)
    }

    #[cfg(not(unix))]
    async fn exchange(&self, _request: &[u8]) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the node socket is a Unix socket",
        ))
    }
}

/// When a locked service was last told to the operator, so that it is told
/// on the first locked answer after the process starts and then at most once
/// every [`NOTICE_EVERY`].
pub struct Notices {
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    every: Duration,
    last: Mutex<Option<Instant>>,
}

impl Default for Notices {
    fn default() -> Self {
        Self::new(Arc::new(Instant::now), NOTICE_EVERY)
    }
}

impl Notices {
    pub fn new(clock: Arc<dyn Fn() -> Instant + Send + Sync>, every: Duration) -> Self {
        Self {
            clock,
            every,
            last: Mutex::new(None),
        }
    }

    /// Whether a notice is due now; if so it counts as sent, whether or not
    /// it reaches anyone, so a failing node is not asked again every call.
    pub fn due(&self) -> bool {
        let now = (self.clock)();
        let mut last = self.last.lock().unwrap();
        match *last {
            Some(at) if now.saturating_duration_since(at) < self.every => false,
            _ => {
                *last = Some(now);
                true
            }
        }
    }
}

/// The notice for a service found `state` (as proton-local-api names it)
/// when reaching `account`.
pub fn locked_notice(account: &str, state: &str) -> Value {
    let (title, what) = match state {
        "logged_out" => (
            "Mail service logged out",
            "is logged out of its mailbox. Log it in again on its admin page",
        ),
        "awaiting_2fa" => (
            "Mail service waiting for a code",
            "is waiting for a two-factor code. Finish logging it in on its admin page",
        ),
        _ => (
            "Mail service sealed",
            "is sealed. Unseal it with the mailbox password on its admin page",
        ),
    };
    json!({
        "title": title,
        "message": format!(
            "The proton-local-api service for mail account {account} {what}; until then \
             mail-review cannot read mail or save drafts there."
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[test]
    fn a_notice_goes_first_then_at_most_once_an_hour() {
        let start = Instant::now();
        let minutes = Arc::new(AtomicU64::new(0));
        let at = minutes.clone();
        let notices = Notices::new(
            Arc::new(move || start + Duration::from_secs(60 * at.load(Ordering::SeqCst))),
            NOTICE_EVERY,
        );
        assert!(notices.due(), "the first locked answer is told");
        assert!(!notices.due(), "not again straight away");
        minutes.store(59, Ordering::SeqCst);
        assert!(!notices.due(), "not again within the hour");
        minutes.store(60, Ordering::SeqCst);
        assert!(notices.due(), "again once the hour is up");
        minutes.store(61, Ordering::SeqCst);
        assert!(!notices.due(), "and the hour starts over");
        minutes.store(121, Ordering::SeqCst);
        assert!(notices.due());
    }

    #[test]
    fn notices_name_the_state_and_the_account() {
        for (state, says) in [
            ("sealed", "Unseal"),
            ("logged_out", "Log it in"),
            ("awaiting_2fa", "two-factor"),
        ] {
            let n = locked_notice("home", state);
            let message = n["message"].as_str().unwrap();
            assert!(message.contains(says), "{state}: {message}");
            assert!(message.contains("account home"), "{message}");
        }
    }

    #[test]
    fn the_token_is_not_shown() {
        let s = NodeSocket::new(Path::new("/tmp/n.sock"), "secret-token");
        assert!(!format!("{s:?}").contains("secret-token"));
    }
}
