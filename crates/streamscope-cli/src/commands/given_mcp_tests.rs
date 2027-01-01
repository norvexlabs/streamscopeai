use super::*;
use serde_json::json;
use streamscope_client_templates::render;

/// Claude Code as the gateway hands it: `servers` by name and whether each is
/// on, under a workspace that requires the sandbox or not.
fn bundle(servers: &[(&str, bool)], enforced: bool) -> ClientBundle {
    let seed: serde_json::Value = serde_json::from_str(include_str!("../../../../seeds/client_profiles/claude-code.json")).unwrap();
    let mut placeholders = streamscope_client_templates::fixture::validation_placeholders();
    let key = format!("Bearer {}", render::API_KEY_PLACEHOLDER);
    let items = servers
        .iter()
        .map(|(slug, on)| {
            let mut item = streamscope_client_templates::fixture::mcp_server_item(slug, true);
            item.insert("headers".into(), Value::List(vec![render::mcp_header_item("Authorization", key.clone())]));
            item.insert("enabled".into(), Value::Bool(*on));
            item
        })
        .collect();
    placeholders.insert("mcp_servers".into(), Value::List(items));
    placeholders.insert("forward_auth".into(), Value::Bool(false));
    render::set_run_keys(&mut placeholders, true, enforced, "00000000-0000-0000-0000-000000000001");
    serde_json::from_value(json!({
        "client_id": "claude-code", "label": "Claude Code", "template_index": 0, "template": seed["templates"][0],
        "placeholders": placeholders, "rendered_body": "", "rendered_instructions": null, "launch_command": "claude", "warnings": [],
    }))
    .expect("a bundle client")
}

#[test]
fn the_commands_are_printed_only_where_they_are_of_use() {
    let required = bundle(&[("fs", false), ("web", true)], true);
    let given = servers(&required, false).unwrap();
    assert_eq!(given.keys().collect::<Vec<_>>(), ["web"]);
    assert!(!steps_needed(&required, &given), "a start without `ssai run` is refused");
    let optional = bundle(&[("web", true)], false);
    assert!(steps_needed(&optional, &servers(&optional, false).unwrap()));
    // One server `ssai run` does not give keeps its command.
    assert!(steps_needed(&bundle(&[("fs", true), ("web", true)], true), &given));
    // A project's servers are in its file.
    assert!(servers(&required, true).unwrap().is_empty());
}

#[test]
fn a_client_with_the_sandboxes_address_starts_only_in_one() {
    let mut pass_through = bundle(&[("web", true)], false);
    assert!(!sandbox_required(&pass_through));
    pass_through.gateway_origin = Some("https://gw.example.com".into());
    assert!(sandbox_required(&pass_through));
}

fn recorded(launch: &str, run_mcp: serde_json::Value) -> ManagedClient {
    serde_json::from_value(json!({
        "client_id": "claude-code", "template_index": 0, "mode": "gateway", "provider_id": null, "key_id": null,
        "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {}, "files": [], "last_provisioned": "2026-12-01T00:00:00Z", "launch_command": launch, "run_mcp": run_mcp,
    }))
    .expect("a managed client")
}

#[test]
fn a_run_gives_only_what_is_at_the_gateway() {
    let ws = WorkspaceManifest { proxy_origins: vec!["https://api.example.com".into()], ..Default::default() };
    let helper = "ssai run-key claude-code --workspace 00000000-0000-0000-0000-000000000001 --headers";
    let record = json!({
        "web": {"type": "http", "url": "https://api.example.com/mcp/web", "headers": {"Authorization": "Bearer ${STREAMSCOPE_MCP_KEY}"}, "headersHelper": helper},
        "own-door": {"type": "http", "url": "https://gw.example.com/mcp/x"},
        "elsewhere": {"type": "http", "url": "https://other.example.net/mcp"},
        "program": {"command": "sh"},
        "helped": {"type": "http", "url": "https://api.example.com/mcp/y", "headersHelper": "curl x"},
        "text": "x",
    });
    let given = |launch: &str| for_run(&recorded(launch, record.clone()), &ws, "https://gw.example.com#acme");
    assert_eq!(given("claude").keys().collect::<Vec<_>>(), ["own-door", "web"]);
    assert!(given("codex").is_empty());
}

/// A record written before servers were given by the run reads as one that
/// gives none, and one that gives none says nothing of it.
#[test]
fn a_record_without_servers_reads_and_writes_as_before() {
    let mut old = serde_json::to_value(recorded("claude", json!({}))).unwrap();
    assert!(old.as_object_mut().unwrap().remove("run_mcp").is_none());
    assert!(serde_json::from_value::<ManagedClient>(old).unwrap().run_mcp.is_empty());
}
