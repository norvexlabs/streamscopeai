use super::*;
use crate::fixture::{mcp_local_item, mcp_server_item, validation_placeholders, with_server_off};
use crate::render::{mcp_client_header_placeholder, mcp_header_item, set_run_keys, API_KEY_PLACEHOLDER};
use crate::types::McpAuthMode;
use serde_json::json;

const WORKSPACE: &str = "00000000-0000-0000-0000-000000000000";

fn claude() -> Vec<ClientProfileTemplate> {
    let seed = include_str!("../../../seeds/client_profiles/claude-code.json");
    serde_json::from_str::<crate::types::ClientProfile>(seed).expect("the seed").templates
}

/// A server as the gateway hands it: only the key's header.
fn server(slug: &str, is_static: bool) -> BTreeMap<String, Value> {
    let mut item = mcp_server_item(slug, is_static);
    let key = is_static.then(|| mcp_header_item("Authorization", format!("Bearer {API_KEY_PLACEHOLDER}")));
    item.insert("headers".into(), Value::List(key.into_iter().collect()));
    item.insert("api_key".into(), Value::String(API_KEY_PLACEHOLDER.into()));
    item
}

fn placeholders(servers: Vec<BTreeMap<String, Value>>) -> BTreeMap<String, Value> {
    let mut phs = validation_placeholders();
    phs.insert("forward_auth".into(), Value::Bool(false));
    phs.insert("mcp_servers".into(), Value::List(servers));
    phs
}

#[test]
fn claude_code_is_given_its_gateway_servers_and_no_key() {
    for t in claude() {
        let is_static = t.mcp_auth_mode == McpAuthMode::Static;
        for run_keys in [false, true] {
            let mut phs = placeholders(vec![server("fs", is_static), server("web", is_static)]);
            set_run_keys(&mut phs, run_keys, false, WORKSPACE);
            let given = given_servers(&t, &phs).expect("renders");
            let entry = |slug: &str| {
                let mut e = json!({"type": "http", "url": format!("https://gw.example.com/mcp/{slug}")});
                if is_static {
                    e["headers"] = json!({"Authorization": "Bearer ${STREAMSCOPE_MCP_KEY}"});
                }
                if is_static && run_keys {
                    e["headersHelper"] = json!(format!("ssai run-key claude-code --workspace {WORKSPACE} --headers"));
                }
                e
            };
            assert_eq!(json!(given), json!({"fs": entry("fs"), "web": entry("web")}), "{}", t.title);
            assert!(gives_all(&given, &phs));
        }
    }
}

/// The header a client sends itself, and a `/fwd` address, wait for a value:
/// given on the command line, the placeholder would hide the server the user
/// added with it.
#[test]
fn a_server_that_waits_for_a_value_is_left_to_its_command() {
    let t = &claude()[0];
    let mut own = server("own", true);
    own.insert(
        "headers".into(),
        Value::List(vec![mcp_header_item("X-Token", mcp_client_header_placeholder("own", "X-Token"))]),
    );
    let phs = placeholders(vec![own, server("web", true)]);
    let given = given_servers(t, &phs).expect("renders");
    assert_eq!(given.keys().collect::<Vec<_>>(), ["web"]);
    assert!(!gives_all(&given, &phs));

    // A pass-through key is written in the address: never on a command line.
    let mut fwd = server("gh", true);
    fwd.insert("forward_auth".into(), Value::Bool(true));
    fwd.insert("headers".into(), Value::List(Vec::new()));
    fwd.insert("url".into(), Value::String(format!("https://gw.example.com/fwd/{API_KEY_PLACEHOLDER}/mcp/gh")));
    let mut phs = placeholders(vec![fwd]);
    assert_eq!(given_servers(t, &phs).unwrap()["gh"]["url"], "https://gw.example.com/fwd/${STREAMSCOPE_MCP_KEY}/mcp/gh");
    phs.insert("forward_auth".into(), Value::Bool(true));
    assert!(given_servers(t, &phs).unwrap().is_empty());
}

#[test]
fn a_server_off_and_a_local_one_are_not_given() {
    let t = &claude()[0];
    for (servers, off, want) in [
        (vec![server("fs", true), server("web", true)], "web", vec!["fs"]),
        (vec![server("fs", true), server("web", true)], "fs", vec!["web"]),
        (vec![server("fs", true), mcp_local_item("disk")], "none", vec!["fs"]),
        (vec![mcp_local_item("disk")], "none", vec![]),
        (vec![], "none", vec![]),
    ] {
        let phs = with_server_off(&placeholders(servers), off);
        let given = given_servers(t, &phs).expect("renders");
        assert_eq!(given.keys().map(String::as_str).collect::<Vec<_>>(), want);
        assert!(gives_all(&given, &phs));
    }
}

#[test]
fn a_projects_servers_are_in_its_file() {
    let mut phs = placeholders(vec![server("web", true)]);
    phs.insert(PROJECT_SCOPE.into(), Value::Bool(true));
    assert!(given_servers(&claude()[0], &phs).unwrap().is_empty());
}

#[test]
fn only_an_address_can_be_given() {
    let mut t = claude().remove(0);
    let phs = placeholders(vec![server("web", true)]);
    for body in [
        r#"{"mcpServers": {"x": {"command": "sh"}}}"#,
        r#"{"mcpServers": {"x": {"url": "https://a", "command": "sh"}}}"#,
        r#"{"mcpServers": {"x": {"type": "http"}}}"#,
        r#"{"mcpServers": [], "other": 1}"#,
        r#"{"x": {"url": "https://a"}}"#,
        "{",
    ] {
        t.run_mcp = Some(body.into());
        assert!(given_servers(&t, &phs).is_err(), "{body}");
        let profile = crate::types::ClientProfile { templates: vec![t.clone()], ..serde_json::from_str(include_str!("../../../seeds/client_profiles/claude-code.json")).unwrap() };
        assert!(crate::fixture::validate_profile(&profile).is_err(), "{body}");
    }
}
