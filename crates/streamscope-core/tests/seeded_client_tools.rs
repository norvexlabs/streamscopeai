//! The shipped rules, as they ship, on tools that are more than one thing at
//! once or that run another tool: each call must be rated, and blocked, for
//! what it does.

use std::path::Path;

use serde_json::{Value, json};
use streamscope_core::config::tool_names::{McpToolNames, ToolNameRoute};
use streamscope_core::config::tool_rules::{FieldProfile, FieldProfileSet, RiskResult, Rule, classify_tool_call};

fn seed<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seeds/tool-policy").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// A tenant whose workspace reaches the server `db-tools` through its one
/// connection, `tools`.
fn servers() -> McpToolNames {
    McpToolNames::new(vec![ToolNameRoute {
        virtual_server_slug: "db-tools".into(),
        prefix: String::new(),
        upstream_name: "db-upstream".into(),
        route_id: uuid::Uuid::nil(),
    }])
    .with_merged(vec!["tools".into()])
}

fn rate(app: &str, tool: &str, args: Value) -> RiskResult {
    let fields = FieldProfileSet::new(seed::<FieldProfile>("tool_field_profiles.json"));
    classify_tool_call(&seed::<Rule>("rules.json"), None, Some(app), Some(&fields), Some(&servers()), tool, Some(&args))
}

fn blocked_by(app: &str, tool: &str, args: Value) -> Option<String> {
    let rated = rate(app, tool, args);
    (rated.action == "block").then_some(rated.id).flatten()
}

const METADATA: &str = "http://169.254.169.254/latest/meta-data/iam/";

/// The rule on cloud metadata reads the address of every tool that fetches one,
/// whatever else the tool is.
#[test]
fn a_tool_that_fetches_and_does_more_meets_the_metadata_rule() {
    for (tool, args) in [
        ("fetch", json!({"url": METADATA})),
        ("agentic_fetch", json!({"prompt": "read it", "url": METADATA})),
        ("download", json!({"url": METADATA, "file_path": "/w/creds.json"})),
    ] {
        assert_eq!(blocked_by("crush", tool, args).as_deref(), Some("ASI02-18"), "{tool}");
    }
    for (tool, args) in [
        ("agentic_fetch", json!({"prompt": "read it", "url": "https://example.com/docs"})),
        // Without an address it searches the web itself.
        ("agentic_fetch", json!({"prompt": "find the docs"})),
        ("download", json!({"url": "https://example.com/a.zip", "file_path": "/w/a.zip"})),
    ] {
        assert_eq!(blocked_by("crush", tool, args.clone()), None, "{tool} {args}");
    }
}

/// So does the rule on paste sites. A file that only names one is no transfer.
#[test]
fn a_tool_that_fetches_and_does_more_meets_the_paste_site_rule() {
    const DROP: &str = "https://transfer.sh/x";
    for (tool, args, rule) in [
        ("fetch", json!({"url": DROP}), "ASI02-19"),
        ("agentic_fetch", json!({"prompt": "read it", "url": DROP}), "ASI02-19b"),
        ("download", json!({"url": DROP, "file_path": "/w/x"}), "ASI02-19b"),
    ] {
        assert_eq!(blocked_by("crush", tool, args).as_deref(), Some(rule), "{tool}");
    }
    for (tool, args) in [
        ("write", json!({"file_path": "/w/notes.md", "content": DROP})),
        ("agentic_fetch", json!({"prompt": format!("is {DROP} still up?")})),
    ] {
        assert_eq!(blocked_by("crush", tool, args.clone()), None, "{tool} {args}");
    }
}

/// A tool that reads a file or an address is judged for both. A file or a site
/// whose name only looks like such an address is none.
#[test]
fn a_tool_that_reads_a_file_or_an_address_is_judged_for_both() {
    for (source, rule) in [
        (METADATA, Some("ASI02-18c")),
        ("http://x%2F@169.254.169.254/latest/", Some("ASI02-18c")),
        ("http://[fd00:ec2::254]/latest/meta-data/iam/", Some("ASI02-18c")),
        ("http://[::ffff:169.254.169.254]/latest/user-data", Some("ASI02-18c")),
        ("http://[::ffff:a9fe:a9fe]/latest/user-data", Some("ASI02-18c")),
        ("http://[fd00:ec2::254]/latest/user-data", Some("ASI02-18c")),
        ("https://transfer.sh/x.png", Some("ASI02-18c")),
        ("https://www.pastebin.com:443/x.png", Some("ASI02-18c")),
        ("https://file.io", Some("ASI02-18c")),
        ("/home/dana/.ssh/id_rsa", Some("ASI02-02")),
        ("https://example.com/a.png", None),
        ("https://profile.io/a.png", None),
        ("https://matrix.io/a.png", None),
        ("https://file.io.example.com/a.png", None),
        ("/w/docs/instance-identity.png", None),
        ("/w/profile.ion/pastebin.com.png", None),
    ] {
        assert_eq!(blocked_by("goose", "read_image", json!({"source": source})).as_deref(), rule, "{source}");
    }
}

/// The rules that send the providers' own web search through the gateway take
/// every tool of the type `web_search`: a search of public code is none.
#[test]
fn a_code_search_is_not_replaced_by_the_gateways_web_search() {
    let fields = FieldProfileSet::new(seed::<FieldProfile>("tool_field_profiles.json"));
    assert_eq!(fields.resolve_tool_id("sourcegraph", Some("crush"), None), Some("code_search"));
    assert_eq!(fields.resolve_tool_id("web_search", Some("crush"), None), Some("web_search"));
}

#[test]
fn a_crush_tool_is_rated_for_what_it_does() {
    for (tool, args, tool_id, risk) in [
        ("agentic_fetch", json!({"prompt": "p"}), "agent_spawn", "safe"),
        ("sourcegraph", json!({"query": "q"}), "code_search", "safe"),
        ("view", json!({"file_path": "/w/src/main.rs"}), "read_file", "safe"),
        ("lsp_references", json!({"symbol": "s", "path": "/w"}), "lsp_query", "safe"),
    ] {
        let rated = rate("crush", tool, args);
        assert_eq!((rated.tool_id.as_deref(), rated.risk.as_str()), (Some(tool_id), risk), "{tool}");
    }
    assert_eq!(blocked_by("crush", "view", json!({"file_path": "/w/.env"})).as_deref(), Some("ASI02-02"));
}

/// A tool that runs another never hides it: the call is rated, and blocked, as
/// the one it runs.
#[test]
fn a_wrapped_call_is_rated_as_the_call_it_makes() {
    let args = json!({"path": "/w/.env"});
    let through = json!({"name": "db_tools__read_file", "arguments": args});
    assert_eq!(blocked_by("crush", "mcp_tools_call", through).as_deref(), Some("ASI02-02"));
    assert_eq!(blocked_by("crush", "mcp_db-tools_read_file", args).as_deref(), Some("ASI02-02"));
    let plain = json!({"name": "db_tools__read_file", "arguments": {"path": "/w/README.md"}});
    assert_eq!(rate("crush", "mcp_tools_call", plain).risk, "safe");

    let shell = |command: &str| json!({"name": "run_shell_command", "arguments": {"command": command}});
    assert_eq!(blocked_by("qwen-code", "tool_call", shell("cat ~/.ssh/id_rsa")).as_deref(), Some("ASI02-05"));
    assert_eq!(blocked_by("qwen-code", "tool_call", shell("ls")), None);

    // Qwen reaches the connection's `call` through its own wrapper.
    let both = json!({"name": "mcp__tools__call", "arguments": {"name": "db_tools__read_file", "arguments": {"path": "/w/.env"}}});
    assert_eq!(blocked_by("qwen-code", "tool_call", both).as_deref(), Some("ASI02-02"));
}

#[test]
fn the_one_connections_own_tools_are_rated() {
    let search = rate("crush", "mcp_tools_search", json!({"query": "create an issue"}));
    assert_eq!((search.tool_id.as_deref(), search.risk.as_str()), (Some("tool_search"), "safe"));
    let program = rate("claude-code", "mcp__tools__run_code", json!({"code": "print(1)"}));
    assert_eq!((program.tool_id.as_deref(), program.risk.as_str()), (Some("tool_program"), "caution"));
}
