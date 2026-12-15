//! `tracon-plugin.toml` must mirror what `serve` lists: the node checks it
//! against `tools/list` at start.

use mail_review::{config, mcp};

fn manifest() -> toml::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tracon-plugin.toml");
    toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_manifest_tools_are_the_ones_serve_lists() {
    let m = manifest();
    let declared: Vec<(String, String)> = m["tool"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_string(),
                t["hint"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let listed: Vec<(String, String)> = mcp::plugin_tools()
        .iter()
        .map(|t| {
            let read = t["annotations"]["readOnlyHint"] == true;
            (
                t["name"].as_str().unwrap().to_string(),
                if read { "read" } else { "write" }.to_string(),
            )
        })
        .collect();
    assert_eq!(declared, listed);
    let writes: Vec<&str> = declared
        .iter()
        .filter(|(_, hint)| hint == "write")
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(writes, mcp::WRITES);
    let consequential: Vec<&str> = m["tool"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t.get("consequential").and_then(toml::Value::as_bool) == Some(true))
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(consequential, ["draft_save"]);
}

#[test]
fn the_manifest_is_contract_1_and_versioned_with_the_crate() {
    let m = manifest();
    assert_eq!(m["name"].as_str(), Some("mail-review"));
    assert_eq!(m["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(m["contract"].as_integer(), Some(1));
    assert_eq!(
        m["exec"].as_array().unwrap(),
        &[
            toml::Value::from("bin/mail-review"),
            toml::Value::from("serve")
        ]
    );
    assert_eq!(m["egress"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        m["node_methods"].as_array().unwrap(),
        &[toml::Value::from("notify")]
    );
    // Credentials are lent per call, so the data is never replicated.
    assert!(m.get("replica").is_none());
    assert!(m.get("formats").is_none());
}

/// The first credential a binding matches owns it, and `mail-*` matches
/// `mail-write-*`: the write credential, lent only on approval, comes first,
/// as the node requires.
#[test]
fn the_write_credential_is_declared_first_and_lent_only_on_approval() {
    let m = manifest();
    let creds = m["credential"].as_array().unwrap();
    assert_eq!(creds.len(), 2);
    let (write, read) = (&creds[0], &creds[1]);
    assert_eq!(write["name"].as_str(), Some(config::WRITE_CREDENTIAL));
    assert_eq!(write["pattern"].as_str(), Some("mail-write-*"));
    assert_eq!(write["lend"].as_str(), Some("approved"));
    assert_eq!(read["name"].as_str(), Some(config::READ_CREDENTIAL));
    assert_eq!(read["pattern"].as_str(), Some("mail-*"));
    assert!(read.get("lend").is_none());
    for c in creds {
        assert_eq!(c["select"].as_str(), Some("account"), "{}", c["name"]);
    }
}

/// `select = "account"` lends a call only the binding its `account` names, so
/// every tool must take `account` by that name, or its calls would only ever
/// be lent the default account's login.
#[test]
fn every_tool_takes_the_argument_the_credentials_select_by() {
    let m = manifest();
    let select = m["credential"].as_array().unwrap()[0]["select"]
        .as_str()
        .unwrap()
        .to_string();
    for tool in mcp::plugin_tools() {
        let schema = &tool["inputSchema"];
        assert_eq!(
            schema["properties"][&select]["type"], "string",
            "{} takes no {select}",
            tool["name"]
        );
        let required = schema["required"].as_array().cloned().unwrap_or_default();
        assert!(
            !required.contains(&select.clone().into()),
            "{}",
            tool["name"]
        );
    }
}

/// The node adds `operation_id` to a consequential tool's schema and strips
/// it from the arguments, so the plugin never declares it.
#[test]
fn no_tool_declares_operation_id() {
    for tool in mcp::plugin_tools() {
        assert!(
            tool["inputSchema"]["properties"]
                .get("operation_id")
                .is_none(),
            "{}",
            tool["name"]
        );
    }
}

#[test]
fn every_tool_that_returns_mail_says_it_is_untrusted() {
    for tool in mcp::plugin_tools() {
        let name = tool["name"].as_str().unwrap();
        let description = tool["description"].as_str().unwrap();
        if ["search", "read", "thread", "draft_save"].contains(&name) {
            assert!(
                description.contains("untrusted data") && description.contains("instructions"),
                "{name}: {description}"
            );
        }
    }
}
