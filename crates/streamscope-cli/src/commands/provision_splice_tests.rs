use super::*;
use streamscope_client_templates::{
    ClientProfileTemplate, TemplateFormat, TemplateKind, UPSTREAM_API_KEY_PLACEHOLDER,
};

/// A bundle client carries the warnings the gateway sends; `warnings` is
/// part of the bundle's shape, so a bundle without it is refused.
#[test]
fn a_bundle_client_carries_its_warnings() {
    let mut client = serde_json::json!({
        "client_id": "cursor",
        "label": "Cursor",
        "template_index": 0,
        "template": {"kind": "mcp", "format": "json", "title": "Cursor", "body": "{}"},
        "placeholders": {},
        "rendered_body": "{}",
        "rendered_instructions": null,
        "launch_command": null,
    });
    assert!(serde_json::from_value::<crate::api::ClientBundle>(client.clone()).is_err());
    client["warnings"] = serde_json::json!([]);
    let cb: crate::api::ClientBundle = serde_json::from_value(client.clone()).expect("parses with no warnings");
    assert!(cb.warnings.is_empty());
    client["warnings"] = serde_json::json!([{"slug": "gh", "reason": "sign_in_cannot_reach_fwd", "message": "m"}]);
    let cb: crate::api::ClientBundle = serde_json::from_value(client).expect("parses with warnings");
    assert_eq!(cb.warnings.len(), 1);
}

/// Each MCP server the gateway left out is one line naming the client and
/// carrying the gateway's message; none left out prints nothing.
#[test]
fn every_left_out_mcp_server_is_one_warning_line() {
    let warnings: Vec<crate::api::McpServerWarning> = serde_json::from_value(serde_json::json!([
        {"virtual_server_id": "00000000-0000-0000-0000-000000000001", "slug": "gh",
         "reason": "sign_in_cannot_reach_fwd", "message": "MCP server 'gh' was left out: …"},
        {"virtual_server_id": "00000000-0000-0000-0000-000000000002", "slug": "jira",
         "reason": "pass_through_key_not_accepted", "message": "MCP server 'jira' was left out: …"},
        {"virtual_server_id": null, "local_server_id": "00000000-0000-0000-0000-000000000003", "slug": "fs",
         "reason": "local_server_project_only", "message": "local MCP server 'fs' is not in this config: …"},
        {"virtual_server_id": "00000000-0000-0000-0000-000000000004", "slug": "db",
         "reason": "disabled_project_only", "message": "MCP server 'db' is written on in this config: …"},
    ]))
    .expect("the server's shape deserializes");
    let all = vec![
        "claude-code: MCP server 'gh' was left out: …".to_string(),
        "claude-code: MCP server 'jira' was left out: …".to_string(),
        "claude-code: local MCP server 'fs' is not in this config: …".to_string(),
        "claude-code: MCP server 'db' is written on in this config: …".to_string(),
    ];
    assert_eq!(super::mcp_warning_lines("claude-code", &warnings, false), all);
    // A project write carries the local server and holds the server off:
    // those lines go.
    assert_eq!(super::mcp_warning_lines("claude-code", &warnings, true), all[..2].to_vec());
    assert!(super::mcp_warning_lines("claude-code", &[], false).is_empty());
}

fn local_bundle(form: &str, project_filename: Option<&str>) -> ClientBundle {
    use streamscope_client_templates::mcp_local_server_item;
    let local = mcp_local_server_item(
        "fs",
        "Files",
        None,
        "npx",
        &["-y".to_string(), "pkg@1.0.0".to_string(), "two words".to_string()],
        &[("LOG".to_string(), Some("info".to_string())), ("TOKEN".to_string(), None)],
    );
    let remote = BTreeMap::from([("slug".to_string(), Value::String("web".into()))]);
    let mut template = serde_json::json!({
        "kind": "mcp", "format": "json", "title": "T", "body": "{}", "local_mcp": form,
    });
    if let Some(p) = project_filename {
        template["filename"] = "~/.c.json".into();
        template["project_filename"] = p.into();
    }
    serde_json::from_value(serde_json::json!({
        "client_id": "c", "label": "C", "template_index": 0,
        "template": template,
        "placeholders": {"mcp_servers": Value::List(vec![remote, local])},
        "rendered_body": "{}", "rendered_instructions": null, "launch_command": null, "warnings": [],
    }))
    .expect("a bundle client")
}

/// A project whose client config is written through [`provision_one`]:
/// the template writes each MCP server under `mcpServers`, a local one as
/// its command line, and names it in the `enabled` list (string entries).
struct LocalProject {
    dir: PathBuf,
    paths: Paths,
}

const LOCAL_BODY: &str = r#"{
  "provider": {"key": "sk-fixed", "model": "m"},
  "mcpServers": {
{{#each mcp_servers}}    "{{slug}}": {{#if local}}{"command": "{{command}}", "args": [{{#each args}}"{{value}}"{{#unless @last}}, {{/unless}}{{/each}}], "env": { {{#each env}}"{{name}}": "{{value}}"{{#unless @last}}, {{/unless}}{{/each}} }}{{else}}{"url": "https://gw/{{slug}}"}{{/if}}{{#unless @last}},{{/unless}}
{{/each}}  },
  "enabled": [{{#each mcp_servers}}"{{slug}}"{{#unless @last}}, {{/unless}}{{/each}}]
}
"#;

impl LocalProject {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ss-local-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dunce::canonicalize(&dir).unwrap();
        let paths = Paths::for_scope(&ManifestScope::Project(dir.clone())).unwrap();
        paths.ensure().unwrap();
        Self { dir, paths }
    }

    fn config(&self) -> PathBuf {
        self.dir.join(".c.json")
    }

    fn read(&self) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(self.config()).unwrap()).unwrap()
    }

    /// A bundle client carrying the gateway server `web` and the local
    /// servers `local` (slugs).
    fn bundle(&self, local: &[&str]) -> ClientBundle {
        use streamscope_client_templates::mcp_local_server_item;
        let mut servers = vec![BTreeMap::from([("slug".to_string(), Value::String("web".into()))])];
        for slug in local {
            servers.push(mcp_local_server_item(
                slug,
                slug,
                None,
                "npx",
                &["-y".to_string(), format!("{slug}@1.0.0")],
                &[("LOG".to_string(), Some("info".to_string())), ("TOKEN".to_string(), None)],
            ));
        }
        let mut cb: ClientBundle = serde_json::from_value(serde_json::json!({
            "client_id": "c", "label": "C", "template_index": 0,
            "template": {
                "kind": "mcp", "format": "json", "title": "T", "body": LOCAL_BODY, "local_mcp": "config",
                "filename": "~/.c.json", "project_filename": ".c.json",
                "keyed_arrays": {"/enabled": streamscope_client_templates::STRING_ENTRIES},
            },
            "placeholders": {"mcp_servers": Value::List(servers)},
            "rendered_body": "", "rendered_instructions": null, "launch_command": null, "warnings": [],
        }))
        .expect("a bundle client");
        cb.rendered_body = render(&cb.template.body, cb.template.format, &cb.placeholders).unwrap();
        cb
    }

    /// Write `local` for the client as recorded in `ws`, and record it.
    fn provision(&self, ws: &mut WorkspaceManifest, local: &[&str], stamp: &str) {
        let cb = self.bundle(local);
        let records = crate::state::FileRecords { ws, others: &[] };
        let mode = WriteMode { dry_run: false, print: false, verbose: false };
        let mut m = provision_one(&cb, None, &mode, stamp, &records, &self.paths, &mut Vec::new())
            .unwrap()
            .expect("a written client");
        let ids: Vec<uuid::Uuid> = (0..local.len()).map(|i| uuid::Uuid::from_u128(i as u128 + 1)).collect();
        let slugs: BTreeMap<uuid::Uuid, String> =
            ids.iter().copied().zip(local.iter().map(|s| s.to_string())).collect();
        m.mcp_local_servers = managed_local(&ids, &slugs, std::mem::take(&mut m.mcp_local_servers));
        m.mcp_local_commands = local_commands_written(&cb, true);
        ws.clients.retain(|c| c.client_id != "c");
        ws.clients.push(m);
    }

    fn paste(&self, placeholder_of: &str, value: &str) {
        let text = std::fs::read_to_string(self.config()).unwrap();
        let sentinel = format!("<paste-your-{placeholder_of}-token-here>");
        assert!(text.contains(&sentinel), "{text}");
        std::fs::write(self.config(), text.replace(&sentinel, value)).unwrap();
    }
}

impl Drop for LocalProject {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The bundle client for `template` of the seeded profile `client`, its
/// validation servers with `web` handed off.
fn seeded_off_bundle(client: &str, index: usize) -> ClientBundle {
    let seeds: [(&str, &str); 3] = [
        ("claude-code", include_str!("../../../../seeds/client_profiles/claude-code.json")),
        ("gemini-cli", include_str!("../../../../seeds/client_profiles/gemini-cli.json")),
        ("opencode", include_str!("../../../../seeds/client_profiles/opencode.json")),
    ];
    let profile: serde_json::Value =
        serde_json::from_str(seeds.iter().find(|(id, _)| *id == client).unwrap().1).unwrap();
    let template: ClientProfileTemplate = serde_json::from_value(profile["templates"][index].clone()).unwrap();
    let mut phs = streamscope_client_templates::fixture::validation_placeholders_for(&template);
    phs.insert("forward_auth".into(), Value::Bool(false));
    let phs = streamscope_client_templates::fixture::with_server_off(&phs, "web");
    let mut cb: ClientBundle = serde_json::from_value(serde_json::json!({
        "client_id": client, "label": client, "template_index": index,
        "template": template, "placeholders": phs,
        "rendered_body": "", "rendered_instructions": null, "launch_command": null, "warnings": [],
    }))
    .unwrap();
    cb.rendered_body = render(&cb.template.body, cb.template.format, &cb.placeholders).unwrap();
    cb
}

/// Write `cb` into `project` as recorded in `ws`, and record it.
fn write_recorded(cb: &ClientBundle, project: &LocalProject, ws: &mut WorkspaceManifest, stamp: &str) {
    let mode = WriteMode { dry_run: false, print: false, verbose: false };
    let records = crate::state::FileRecords { ws, others: &[] };
    let m = provision_one(cb, Some("sk-test"), &mode, stamp, &records, &project.paths, &mut Vec::new())
        .unwrap()
        .expect("a written client");
    ws.clients.retain(|c| c.client_id != cb.client_id);
    ws.clients.push(m);
}

/// A server written OFF stays as the developer leaves it in the client:
/// in a project, for each kind of off form a seeded template writes (a
/// list in Gemini CLI's settings, a member in OpenCode's), a developer who
/// turns the server on in the file keeps it on through the next write,
/// and the one after. Controls: left alone, it stays off; another value
/// of ours the developer changed is put back as every write does; the
/// file deleted, or reset to one without our servers, is written as the
/// render says — the server comes back off, not on.
#[test]
fn a_server_the_developer_turned_on_stays_on_through_the_next_write() {
    type Probe = fn(&serde_json::Value, &str) -> bool;
    fn listed(v: &serde_json::Value, pointer: &str, slug: &str) -> bool {
        v.pointer(pointer).and_then(|a| a.as_array()).is_some_and(|a| a.iter().any(|s| s == slug))
    }
    let gemini: Probe = |v, s| listed(v, "/mcp/excluded", s);
    let opencode: Probe = |v, s| v.pointer(&format!("/mcp/servers/{s}/disabled")) == Some(&serde_json::json!(true));
    type TurnOn = fn(&mut serde_json::Value);
    let gemini_on: TurnOn = |v| v["mcp"]["excluded"].as_array_mut().unwrap().retain(|s| s != "web");
    let opencode_on: TurnOn = |v| v["mcp"]["servers"]["web"]["disabled"] = serde_json::json!(false);
    let rows: [(&str, usize, &str, Probe, TurnOn); 2] = [
        ("gemini-cli", 0, ".gemini/settings.json", gemini, gemini_on),
        ("opencode", 1, ".opencode/opencode.json", opencode, opencode_on),
    ];
    for (client, index, file, is_off, turn_on) in rows {
        let cb = seeded_off_bundle(client, index);
        for developer_turns_it_on in [true, false] {
            let project = LocalProject::new(&format!("off-{client}-{developer_turns_it_on}"));
            let path = project.dir.join(file);
            let read = || -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
            let mut ws = WorkspaceManifest::default();
            write_recorded(&cb, &project, &mut ws, "20261201T000000Z");
            let first = read();
            assert!(is_off(&first, "web") && !is_off(&first, "fs"), "{client}: {first}");

            let mut edited = first.clone();
            if developer_turns_it_on {
                turn_on(&mut edited);
            }
            // A value of ours the developer changed that carries no state.
            let changed = edited.to_string().replace("https://gw.example.com/mcp/fs", "https://elsewhere/fs");
            std::fs::write(&path, &changed).unwrap();
            for stamp in ["20261201T000001Z", "20261201T000002Z"] {
                write_recorded(&cb, &project, &mut ws, stamp);
                let now = read();
                assert_eq!(is_off(&now, "web"), !developer_turns_it_on, "{client} {stamp}: {now}");
                assert!(!is_off(&now, "fs"), "{client}: {now}");
                assert!(!now.to_string().contains("https://elsewhere/fs"), "{client}: the url is ours: {now}");
            }
            // The file deleted, or reset to one without our servers: the
            // next write puts the server back as the render says — off.
            for reset in [None, Some("{}")] {
                match reset {
                    None => std::fs::remove_file(&path).unwrap(),
                    Some(text) => std::fs::write(&path, text).unwrap(),
                }
                write_recorded(&cb, &project, &mut ws, "20261201T000003Z");
                assert!(is_off(&read(), "web"), "{client} after {reset:?}: {}", read());
            }
        }
    }
}

/// A server whose state the developer changed, then left out of the
/// selection: its state leaf goes with its definition, never left behind
/// as a stub entry the client cannot load.
#[test]
fn a_state_the_developer_changed_goes_with_its_server() {
    let cb = seeded_off_bundle("opencode", 1);
    let project = LocalProject::new("off-stub");
    let path = project.dir.join(".opencode/opencode.json");
    let read = || -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() };
    let mut ws = WorkspaceManifest::default();
    write_recorded(&cb, &project, &mut ws, "20261201T000000Z");
    let mut v = read();
    v["mcp"]["servers"]["web"]["disabled"] = serde_json::json!(false);
    std::fs::write(&path, v.to_string()).unwrap();
    // The next run without `web`.
    let mut without = seeded_off_bundle("opencode", 1);
    if let Some(Value::List(servers)) = without.placeholders.get_mut("mcp_servers") {
        servers.retain(|item| !matches!(item.get("slug"), Some(Value::String(s)) if s == "web"));
    }
    without.rendered_body = render(&without.template.body, without.template.format, &without.placeholders).unwrap();
    write_recorded(&without, &project, &mut ws, "20261201T000001Z");
    let now = read();
    assert!(now.pointer("/mcp/servers/web").is_none(), "no stub left: {now}");
    assert!(now.pointer("/mcp/servers/fs").is_some(), "the other server stays: {now}");
}

/// The renders are paired by file name: a companion written only while a
/// server is off shifts every later file of the off render, and a later
/// file's values are still the gateway's, never held as state.
#[test]
fn a_file_written_only_while_a_server_is_off_shifts_no_other_files_state() {
    let mut cb = seeded_off_bundle("gemini-cli", 0);
    let companion = |path: &str, body: &str| {
        serde_json::from_value::<streamscope_client_templates::CompanionTemplate>(serde_json::json!({
            "project_path": path, "format": "json", "title": path, "instructions": "", "body": body,
        }))
        .unwrap()
    };
    cb.template.companions = vec![
        companion(".gemini/off.json", r#"{{#each mcp_servers}}{{#unless enabled}}{{#if (eq slug "web")}}{"off": "web"}{{/if}}{{/unless}}{{/each}}"#),
        companion(".gemini/after.json", r#"{"gateway": "{{base_url}}", "kept": "as written"}"#),
    ];
    let project = LocalProject::new("off-shift");
    let after = project.dir.join(".gemini/after.json");
    let mut ws = WorkspaceManifest::default();
    write_recorded(&cb, &project, &mut ws, "20261201T000000Z");
    let ours = std::fs::read_to_string(&after).unwrap();
    assert!(project.dir.join(".gemini/off.json").exists(), "written while web is off");
    std::fs::write(&after, r#"{"gateway": "https://elsewhere", "kept": "as written"}"#).unwrap();
    write_recorded(&cb, &project, &mut ws, "20261201T000001Z");
    let now: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&after).unwrap()).unwrap();
    let ours: serde_json::Value = serde_json::from_str(&ours).unwrap();
    assert_eq!(now["gateway"], ours["gateway"], "the value is the gateway's, not a held state");
}

/// Where a project's list of servers held off replaces the user's (Gemini
/// CLI), each direction names what the other scope's list loses: a
/// project list leaves the user's other names on in the project; a user
/// list is replaced in a project that has its own. No list on either
/// side: nothing to say.
#[test]
fn a_list_that_replaces_the_other_scopes_names_what_it_loses() {
    let p = "/mcp/excluded";
    let user = r#"{"mcp": {"excluded": ["mine", "web"]}}"#;
    let project = r#"{"mcp": {"excluded": ["web"]}}"#;
    assert_eq!(off_list_replaced(true, project, Some(user), p), vec!["mine".to_string()]);
    assert_eq!(off_list_replaced(false, user, Some(project), p), vec!["mine".to_string()]);
    assert!(off_list_replaced(true, project, Some(project), p).is_empty());
    assert!(off_list_replaced(true, project, None, p).is_empty());
    assert!(off_list_replaced(true, "{}", Some(user), p).is_empty());
    assert!(off_list_replaced(false, user, Some("{}"), p).is_empty());
    // Only Gemini CLI's list replaces; Qwen Code's is added to.
    assert_eq!(REPLACING_OFF_LISTS.iter().map(|(id, ..)| *id).collect::<Vec<_>>(), vec!["gemini-cli"]);
}

/// Claude Code is handed a server off as one rejected in the project's
/// `.claude/settings.json` (`disabledMcpjsonServers`) and still defined
/// in its `.mcp.json`. A developer who turns it on by taking it out of
/// that list keeps it on through the next writes: the hold is anchored on
/// the server's definition in the OTHER file. Controls: left alone it
/// stays off; the settings deleted, or the server's definition taken out
/// of `.mcp.json`, the next write rejects it again.
#[test]
fn claude_code_rejects_a_server_off_and_keeps_the_developers_removal() {
    let cb = seeded_off_bundle("claude-code", 0);
    for developer_turns_it_on in [true, false] {
        let project = LocalProject::new(&format!("off-claude-code-{developer_turns_it_on}"));
        let mut ws = WorkspaceManifest::default();
        write_recorded(&cb, &project, &mut ws, "20261201T000000Z");
        let settings = project.dir.join(".claude/settings.json");
        let read = || -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap() };
        let rejected = |v: &serde_json::Value| -> bool {
            v["disabledMcpjsonServers"].as_array().is_some_and(|a| a.iter().any(|s| s == "web"))
        };
        let first = read();
        assert!(rejected(&first), "{first}");
        assert_eq!(first["enabledMcpjsonServers"], serde_json::json!(["fs", "localfs"]), "{first}");
        assert!(std::fs::read_to_string(project.dir.join(".mcp.json")).unwrap().contains("\"web\""));
        if developer_turns_it_on {
            let mut v = first.clone();
            v["disabledMcpjsonServers"].as_array_mut().unwrap().retain(|s| s != "web");
            std::fs::write(&settings, v.to_string()).unwrap();
        }
        for stamp in ["20261201T000001Z", "20261201T000002Z"] {
            write_recorded(&cb, &project, &mut ws, stamp);
            assert_eq!(rejected(&read()), !developer_turns_it_on, "{stamp}: {}", read());
        }
        // The settings deleted: rejected again.
        std::fs::remove_file(&settings).unwrap();
        write_recorded(&cb, &project, &mut ws, "20261201T000003Z");
        assert!(rejected(&read()), "after the settings were deleted: {}", read());
        // Taken out again, but the server's definition is gone from
        // `.mcp.json`: written back, and rejected again.
        let mut v = read();
        v["disabledMcpjsonServers"].as_array_mut().unwrap().retain(|s| s != "web");
        std::fs::write(&settings, v.to_string()).unwrap();
        let mcp = project.dir.join(".mcp.json");
        let mut servers: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&mcp).unwrap()).unwrap();
        servers["mcpServers"].as_object_mut().unwrap().remove("web");
        std::fs::write(&mcp, servers.to_string()).unwrap();
        write_recorded(&cb, &project, &mut ws, "20261201T000004Z");
        assert!(rejected(&read()), "after the definition went: {}", read());
    }
}

/// Withdrawing a local server from a client removes that server's entry
/// — from the map and from the list of names, with the value the developer
/// pasted into it — and nothing else: the other local server and its
/// pasted value, the gateway server, the provider and key, and the
/// developer's own settings are as they were; the client keeps its record,
/// less that server; and a later write of the remaining selection changes
/// nothing. A preview changes neither the file nor the record.
#[test]
fn withdrawing_a_local_server_removes_its_entry_and_nothing_else() {
    let id = uuid::Uuid::from_u128;
    let project = LocalProject::new("withdraw");
    std::fs::write(project.config(), r#"{"theme": "dark", "mcpServers": {"mine": {"command": "my-server"}}}"#).unwrap();
    let mut ws = WorkspaceManifest::default();
    project.provision(&mut ws, &["fs", "git"], "20261010T000000Z");
    for server in &ws.clients[0].mcp_local_servers {
        let roots: Vec<(&str, Option<&str>, bool)> = server
            .entries
            .iter()
            .map(|e| (e.root.path.as_str(), e.root.entry.as_ref().map(|x| x.id.as_str()), e.created))
            .collect();
        let map_root = format!("/mcpServers/{}", server.slug);
        assert_eq!(roots, vec![("/enabled", Some(server.slug.as_str()), true), (map_root.as_str(), None, true)]);
    }
    project.paste("fs", "fs-secret");
    project.paste("git", "git-secret");
    let before = project.read();

    let gone = [(id(1), WithdrawReason::Deselected)];
    // A preview says it and changes nothing.
    assert!(!withdraw_local_servers(&mut ws.clients[0], &gone, &[], "20261010T000001Z", &project.paths, true).unwrap());
    assert_eq!(project.read(), before);
    assert_eq!(ws.clients[0].mcp_local_servers.len(), 2);

    assert!(withdraw_local_servers(&mut ws.clients[0], &gone, &[], "20261010T000002Z", &project.paths, false).unwrap());
    let v = project.read();
    assert!(v["mcpServers"].get("fs").is_none() && !v.to_string().contains("fs-secret"), "{v}");
    assert_eq!(v["enabled"], serde_json::json!(["web", "git"]));
    let mut expected = before.clone();
    expected["mcpServers"].as_object_mut().unwrap().remove("fs");
    expected["enabled"] = serde_json::json!(["web", "git"]);
    assert_eq!(v, expected, "something besides the server's entry changed");
    assert_eq!(v["provider"], serde_json::json!({"key": "sk-fixed", "model": "m"}));
    assert_eq!(v["mcpServers"]["git"]["env"]["TOKEN"], "git-secret");
    // The record: the client stays, less the server and what it owned.
    let client = &ws.clients[0];
    assert_eq!(client.mcp_local_servers.iter().map(|s| s.slug.as_str()).collect::<Vec<_>>(), vec!["git"]);
    assert!(!client.mcp_local_commands.contains_key("fs") && client.mcp_local_commands.contains_key("git"));
    assert!(client.files[0].owned.iter().all(|o| !o.path.starts_with("/mcpServers/fs")), "{:?}", client.files[0].owned);
    // Nothing to withdraw twice; and the remaining selection writes back unchanged.
    assert!(!withdraw_local_servers(&mut ws.clients[0], &gone, &[], "20261010T000003Z", &project.paths, false).unwrap());
    project.provision(&mut ws, &["git"], "20261010T000004Z");
    assert_eq!(project.read(), v);

    // The last one too: its entry goes, the client and the rest stay.
    assert!(withdraw_local_servers(&mut ws.clients[0], &[(id(1), WithdrawReason::NotOffered)], &[], "20261010T000005Z", &project.paths, false).unwrap());
    let v = project.read();
    assert!(!v.to_string().contains("git"), "{v}");
    assert_eq!(v["mcpServers"]["web"]["url"], "https://gw/web");
    assert_eq!(v["mcpServers"]["mine"], serde_json::json!({"command": "my-server"}));
    assert_eq!((v["provider"]["key"].as_str(), v["theme"].as_str()), (Some("sk-fixed"), Some("dark")));
    assert!(ws.clients[0].mcp_local_servers.is_empty() && ws.clients.len() == 1);
}

/// An entry the file held BEFORE the server was first written there is
/// the developer's: the write merges into it and records that it was not
/// created, and a withdrawal takes out only the leaves written and left
/// unchanged — their own key and the value they pasted stay.
#[test]
fn an_entry_the_file_already_had_is_never_removed_whole() {
    let project = LocalProject::new("preexisting");
    std::fs::write(
        project.config(),
        r#"{"mcpServers": {"fs": {"command": "my-fs", "cwd": "/srv"}}, "enabled": ["fs"]}"#,
    )
    .unwrap();
    let mut ws = WorkspaceManifest::default();
    project.provision(&mut ws, &["fs"], "20261010T000000Z");
    let created: Vec<bool> = ws.clients[0].mcp_local_servers[0].entries.iter().map(|e| e.created).collect();
    assert_eq!(created, vec![false, false]);
    project.paste("fs", "fs-secret");

    let gone = [(uuid::Uuid::from_u128(1), WithdrawReason::NoForm)];
    assert!(withdraw_local_servers(&mut ws.clients[0], &gone, &[], "20261010T000001Z", &project.paths, false).unwrap());
    let v = project.read();
    assert_eq!(v["mcpServers"]["fs"], serde_json::json!({"cwd": "/srv", "env": {"TOKEN": "fs-secret"}}), "{v}");
    // The name we wrote is unchanged, so it goes; theirs was the same
    // string and the list held it once.
    assert_eq!(v["enabled"], serde_json::json!(["web"]));
    assert_eq!(v["provider"]["key"], "sk-fixed");
}

/// A withdrawal rewrites only a file of the job's own scope: the same
/// record under the global job (a project's file is not a home-directory
/// path) leaves the file exactly as it is, while the selection still
/// drops the server. Positive control: the project's own job removes it.
#[test]
fn a_withdrawal_rewrites_only_a_file_of_the_jobs_scope() {
    let project = LocalProject::new("scope");
    let mut ws = WorkspaceManifest::default();
    project.provision(&mut ws, &["fs"], "20261010T000000Z");
    project.paste("fs", "fs-secret");
    let before = std::fs::read_to_string(project.config()).unwrap();
    let gone = [(uuid::Uuid::from_u128(1), WithdrawReason::NotOffered)];

    let global = Paths::for_scope(&ManifestScope::Global).unwrap();
    let mut elsewhere = ws.clients[0].clone();
    assert!(withdraw_local_servers(&mut elsewhere, &gone, &[], "20261010T000001Z", &global, false).unwrap());
    assert_eq!(std::fs::read_to_string(project.config()).unwrap(), before);
    assert!(elsewhere.mcp_local_servers.is_empty());

    assert!(withdraw_local_servers(&mut ws.clients[0], &gone, &[], "20261010T000002Z", &project.paths, false).unwrap());
    let v = project.read();
    assert!(v["mcpServers"].get("fs").is_none() && !v.to_string().contains("fs-secret"), "{v}");
}

/// Which recorded local servers leave a selection, and why: one the
/// workspace no longer hands out, one lost with the template's form, one
/// this run took out — and, when what the workspace hands out is not
/// known, never "no longer offered".
#[test]
fn a_local_server_leaves_a_selection_for_one_of_three_reasons() {
    let id = uuid::Uuid::from_u128;
    let recorded = managed_with_local("cursor", &[(1, "fs"), (2, "git"), (3, "db")]).mcp_local_servers;
    let offered = BTreeSet::from([id(1), id(2)]);
    // Everything kept: nothing leaves.
    assert!(local_withdrawals(&recorded, &[id(1), id(2), id(3)], Some(&offered), false).is_empty());
    // `db` is no longer offered; `git` was taken out by the run.
    assert_eq!(
        local_withdrawals(&recorded, &[id(1)], Some(&offered), false),
        vec![(id(2), WithdrawReason::Deselected), (id(3), WithdrawReason::NotOffered)]
    );
    // The form went: every server still offered leaves for that reason.
    assert_eq!(
        local_withdrawals(&recorded, &[], Some(&offered), true),
        vec![(id(1), WithdrawReason::NoForm), (id(2), WithdrawReason::NoForm), (id(3), WithdrawReason::NotOffered)]
    );
    // What is offered is unknown: a missing server is not called withdrawn.
    assert_eq!(local_withdrawals(&recorded, &[id(1), id(2)], None, false), vec![(id(3), WithdrawReason::Deselected)]);
    let texts: BTreeSet<&str> =
        [WithdrawReason::NotOffered, WithdrawReason::NoForm, WithdrawReason::Deselected].iter().map(|r| r.text()).collect();
    assert_eq!(texts.len(), 3);
}

/// What a run gives each client, by kind and by flag. With no flag a
/// client keeps what it was provisioned with and is still offered —
/// gateway servers and local ones alike; a named or ticked set replaces
/// that kind for the run; a client with no record gets nothing by default.
#[test]
fn a_client_keeps_each_servers_state_unless_the_run_states_it() {
    let id = |n: u128| uuid::Uuid::from_u128(n);
    // Gateway 1, 2 and local 7, 8; recorded off: 2 and 8 (and 9, no longer given).
    let (gateway, local, recorded) = ([id(1), id(2)], [id(7), id(8)], [id(9), id(8), id(2)]);
    // No MCP flag: each server keeps its state.
    assert_eq!(off_ids(None, None, &gateway, &local, &recorded), vec![id(2), id(8)]);
    // `--mcp` / the prompt restates the gateway servers' state, and only theirs.
    assert_eq!(off_ids(Some(&[id(1)]), None, &gateway, &local, &recorded), vec![id(1), id(8)]);
    assert_eq!(off_ids(Some(&[]), None, &gateway, &local, &recorded), vec![id(8)]);
    // `--local-mcp` likewise for the local ones.
    assert_eq!(off_ids(None, Some(&[]), &gateway, &local, &recorded), vec![id(2)]);
    // A server the client is not given is never off.
    assert_eq!(off_ids(Some(&[id(5)]), Some(&[id(6)]), &gateway, &local, &[]), Vec::<uuid::Uuid>::new());
    // The bundle asks for each selected server on or off, from the group.
    let group = Group {
        client_id: "c".into(),
        mode: Mode::Gateway,
        provider_id: None,
        mcp_server_ids: gateway.to_vec(),
        mcp_local_server_ids: local.to_vec(),
        mcp_off_ids: vec![id(2), id(8)],
        indices: vec![0],
    };
    let on: Vec<(uuid::Uuid, bool)> = group.mcp_selections().iter().map(|s| (s.virtual_server_id, s.enabled)).collect();
    assert_eq!(on, vec![(id(1), true), (id(2), false)]);
    let on: Vec<(uuid::Uuid, bool)> = group.mcp_local_selections().iter().map(|s| (s.local_server_id, s.enabled)).collect();
    assert_eq!(on, vec![(id(7), true), (id(8), false)]);
    // A group with nothing off keeps the signature it had without the state.
    let plain = Group { mcp_off_ids: Vec::new(), ..group };
    assert!(!plain.signature().contains("off="));
}

#[test]
fn a_client_keeps_its_recorded_servers_of_each_kind_unless_the_run_says_otherwise() {
    let id = uuid::Uuid::from_u128;
    let server = |n: u128, slug: &str| -> crate::api::McpLocalServer {
        serde_json::from_value(serde_json::json!({
            "id": id(n), "slug": slug, "name": slug, "launch": {"command": "npx", "env": []}, "command_line": "npx",
        }))
        .unwrap()
    };
    // ---- gateway servers ----
    let recorded = [id(2), id(1), id(9)];
    // No flag, nothing read: the record as it stands.
    let untouched = McpChoice { offered: None, chosen: None, off: None, installed: Vec::new() };
    assert_eq!(untouched.for_client(&recorded), (vec![id(1), id(2), id(9)], 0));
    assert_eq!(untouched.for_client(&[]), (vec![], 0));
    // No flag, the offer read: the recorded ones still offered.
    let kept = McpChoice { offered: Some(BTreeSet::from([id(1), id(2), id(3)])), chosen: None, off: None, installed: Vec::new() };
    assert_eq!(kept.for_client(&recorded), (vec![id(1), id(2)], 1));
    // `--mcp` / `--all-mcp` / the prompt: that set, whatever was recorded.
    let named = McpChoice { offered: None, chosen: Some(vec![id(3)]), off: None, installed: Vec::new() };
    assert_eq!(named.for_client(&recorded), (vec![id(3)], 0));
    assert_eq!(named.for_client(&[]), (vec![id(3)], 0));
    // `--no-mcp`: none.
    let none = McpChoice { offered: None, chosen: Some(Vec::new()), off: None, installed: Vec::new() };
    assert_eq!(none.for_client(&recorded), (vec![], 0));

    // ---- local servers ----
    let recorded = managed_with_local("cursor", &[(2, "git"), (1, "fs"), (9, "gone")]).mcp_local_servers;
    let offered = vec![server(1, "fs"), server(2, "git"), server(3, "db")];
    let kept = LocalChoice { offered: offered.clone(), offered_read: true, chosen: None, picked_for: None, off: None };
    assert_eq!(kept.for_client("cursor", &recorded), vec![id(1), id(2)]);
    assert!(kept.for_client("cursor", &[]).is_empty());
    // The offer not read: the record as it stands.
    let unread = LocalChoice { offered: Vec::new(), offered_read: false, chosen: None, picked_for: None, off: None };
    assert_eq!(unread.for_client("cursor", &recorded), vec![id(1), id(2), id(9)]);
    // Named on the command line: the set, for every client.
    let named = LocalChoice { offered: offered.clone(), offered_read: true, chosen: Some(vec![id(3)]), picked_for: None, off: None };
    assert_eq!(named.for_client("cursor", &recorded), vec![id(3)]);
    assert_eq!(named.for_client("zed", &[]), vec![id(3)]);
    // Ticked in the prompt: only for the clients the prompt named.
    let picked = LocalChoice {
        offered: offered.clone(),
        offered_read: true,
        chosen: Some(vec![id(3)]),
        picked_for: Some(vec!["cursor".to_string()]),
        off: Some(vec![id(3)]),
    };
    assert_eq!(picked.for_client("cursor", &[]), vec![id(3)]);
    assert!(picked.for_client("zed", &[]).is_empty());
    // The state ticked in the prompt goes with the set it was asked for.
    assert_eq!(picked.off_for("cursor"), Some(vec![id(3)]));
    assert_eq!(picked.off_for("zed"), Some(vec![]));
    assert_eq!(kept.off_for("cursor"), None);
    // `--no-local-mcp` / `--no-mcp`: none.
    let none = LocalChoice { offered: Vec::new(), offered_read: false, chosen: Some(Vec::new()), picked_for: None, off: None };
    assert!(none.for_client("cursor", &recorded).is_empty());

    // The interactive pick is one selection for the run: ticked is what
    // ANY selected client has (the union the caller passes), all when
    // nothing is recorded; with several clients the question names them.
    let base = "Which local MCP servers (started on this machine) should I add?";
    let union = BTreeSet::from([id(1), id(3), id(9)]);
    let two = ["claude-desktop".to_string(), "cursor".to_string()];
    assert_eq!(
        super::local_pick(&offered, &union, &two),
        (format!("{base} One selection, for: claude-desktop, cursor"), vec![0, 2])
    );
    assert_eq!(super::local_pick(&offered, &union, &two[..1]), (base.to_string(), vec![0, 2]));
    assert_eq!(super::local_pick(&offered, &BTreeSet::new(), &two[..1]), (base.to_string(), vec![0, 1, 2]));
}

/// The launch recorded for a client is the whole one — the administrator's
/// environment values first — of each local server its written config
/// carries: every one for a template that writes them anywhere, none
/// outside a project for one that writes them only in a project's file,
/// none for a template with no form — and never a gateway server.
#[test]
fn the_recorded_local_commands_are_the_ones_the_written_config_carries() {
    let want = BTreeMap::from([("fs".to_string(), "LOG=info npx -y pkg@1.0.0 'two words'".to_string())]);
    assert_eq!(super::local_commands_written(&local_bundle("config", None), false), want);
    assert_eq!(super::local_commands_written(&local_bundle("config", Some(".c.json")), true), want);
    assert_eq!(super::local_commands_written(&local_bundle("project", Some(".c.json")), true), want);
    assert!(super::local_commands_written(&local_bundle("project", Some(".c.json")), false).is_empty());
    // A project job writes a client with no project form at its global path.
    assert!(super::local_commands_written(&local_bundle("project", None), true).is_empty());
    assert!(super::local_commands_written(&local_bundle("none", None), false).is_empty());
}

/// `sync` prints a local server's launch when it is new or changed — a
/// changed environment value included — and nothing for one written as
/// before.
#[test]
fn only_an_added_or_changed_local_command_is_printed() {
    let map = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    };
    let before = map(&[("fs", "LOG=info npx -y pkg@1.0.0"), ("git", "uvx git==1.0")]);
    assert!(super::changed_local_command_lines(Some(&before), &before).is_empty());
    assert_eq!(
        super::changed_local_command_lines(Some(&before), &map(&[("fs", "LOG=info npx -y pkg@2.0.0"), ("git", "uvx git==1.0")])),
        vec!["local MCP server 'fs' now runs: LOG=info npx -y pkg@2.0.0".to_string()]
    );
    // The arguments as before, one environment value changed.
    assert_eq!(
        super::changed_local_command_lines(Some(&before), &map(&[("fs", "LOG=debug npx -y pkg@1.0.0"), ("git", "uvx git==1.0")])),
        vec!["local MCP server 'fs' now runs: LOG=debug npx -y pkg@1.0.0".to_string()]
    );
    assert_eq!(
        super::changed_local_command_lines(None, &map(&[("fs", "npx -y pkg@1.0.0")])),
        vec!["local MCP server 'fs' now runs: npx -y pkg@1.0.0".to_string()]
    );
    // One removed prints nothing here: nothing new runs.
    assert!(super::changed_local_command_lines(Some(&before), &map(&[("git", "uvx git==1.0")])).is_empty());
}

/// A template of `kind` (and LLM `protocol`) with the local form `local_mcp`.
fn tpl(kind: &str, protocol: Option<&str>, local_mcp: &str, title: &str) -> ClientProfileTemplate {
    serde_json::from_value(serde_json::json!({
        "kind": kind, "protocol": protocol, "format": "json", "title": title,
        "filename": "~/.x.json", "body": "{}", "local_mcp": local_mcp,
    }))
    .expect("a template")
}

fn managed_with_local(client_id: &str, local: &[(u128, &str)]) -> crate::state::ManagedClient {
    serde_json::from_value(serde_json::json!({
        "client_id": client_id, "template_index": 0, "mode": "gateway", "provider_id": null, "key_id": null,
        "mcp_server_ids": [],
        "mcp_local_servers": local.iter().map(|(id, slug)| serde_json::json!({"id": uuid::Uuid::from_u128(*id), "slug": slug, "entries": []})).collect::<Vec<_>>(),
        "mcp_local_commands": {}, "files": [], "last_provisioned": "2026-10-01T00:00:00Z", "launch_command": null,
    }))
    .expect("a managed client")
}

/// A sync asks for the local servers the workspace still offers; a client
/// the run does not cover keeps its selection, withdrawn server included;
/// and when what the workspace offers could not be read, every recorded
/// server is kept.
#[test]
fn a_sync_drops_the_local_servers_the_workspace_no_longer_offers() {
    let id = uuid::Uuid::from_u128;
    let clients = vec![
        managed_with_local("cursor", &[(1, "fs"), (2, "git")]),
        managed_with_local("codex", &[(2, "git"), (3, "db")]),
        managed_with_local("zed", &[]),
    ];
    let offered = BTreeMap::from([(id(1), "fs".to_string()), (id(3), "db".to_string())]);
    let all: HashSet<String> = ["cursor", "codex", "zed"].iter().map(|s| s.to_string()).collect();
    let kept = super::split_offered_local(&clients, &all, Some(&offered));
    assert_eq!(kept["cursor"], vec![id(1)]);
    assert_eq!(kept["codex"], vec![id(3)]);
    assert!(kept["zed"].is_empty());
    // Everything still offered: nothing is dropped.
    let everything = BTreeMap::from([(id(1), "fs".into()), (id(2), "git".into()), (id(3), "db".into())]);
    assert_eq!(super::split_offered_local(&clients, &all, Some(&everything))["cursor"], vec![id(1), id(2)]);
    // A run covering cursor alone leaves codex's selection as recorded.
    let only: HashSet<String> = ["cursor".to_string()].into_iter().collect();
    let kept = super::split_offered_local(&clients, &only, Some(&offered));
    assert_eq!(kept["cursor"], vec![id(1)]);
    assert_eq!(kept["codex"], vec![id(2), id(3)]);
    // The offer unknown: nothing is dropped, whatever it would have said.
    let kept = super::split_offered_local(&clients, &all, None);
    assert_eq!(kept["cursor"], vec![id(1), id(2)]);
    assert_eq!(kept["codex"], vec![id(2), id(3)]);
}

/// A client is left alone — nothing asked of the gateway, nothing written
/// — exactly when its template is MCP-only and its selection is empty.
/// Any other client is rendered: one with a server of either kind, one on
/// a setup that holds a provider, one whose template could not be read.
#[test]
fn a_client_is_left_alone_only_on_an_mcp_only_template_with_no_server() {
    let id = uuid::Uuid::from_u128;
    let group = |mcp: &[u128], local: &[u128]| Group {
        client_id: "cursor".into(),
        mode: Mode::Gateway,
        provider_id: None,
        mcp_server_ids: mcp.iter().map(|n| id(*n)).collect(),
        mcp_local_server_ids: local.iter().map(|n| id(*n)).collect(),
        mcp_off_ids: Vec::new(),
        indices: vec![0],
    };
    let mcp = Some(TemplateKind::Mcp);
    assert!(super::nothing_to_write(mcp, &group(&[], &[])));
    assert!(!super::nothing_to_write(mcp, &group(&[9], &[])));
    assert!(!super::nothing_to_write(mcp, &group(&[], &[1])));
    for kind in [TemplateKind::Combined, TemplateKind::Llm, TemplateKind::Instructions] {
        assert!(!super::nothing_to_write(Some(kind), &group(&[], &[])), "{kind:?}");
    }
    assert!(!super::nothing_to_write(None, &group(&[], &[])));
    assert_eq!(
        super::nothing_to_write_line("cursor"),
        "cursor: no MCP server is selected for it — nothing to write"
    );
}

/// A local server goes only to a plan whose template has a form for one:
/// the others lose it and are named, one line each; none is dropped
/// silently and no plan is removed.
#[test]
fn a_plan_keeps_its_local_servers_only_where_its_template_writes_them() {
    let id = uuid::Uuid::from_u128;
    let templates = BTreeMap::from([
        ("writes".to_string(), vec![tpl("mcp", None, "config", "Writes")]),
        ("project".to_string(), vec![tpl("mcp", None, "project", "Project")]),
        ("plain".to_string(), vec![tpl("mcp", None, "none", "Plain setup")]),
    ]);
    let plan = |client: &str, local: &[u128]| super::ClientPlan {
        client_id: client.into(),
        template_index: 0,
        mode: super::Mode::Gateway,
        provider_id: None,
        mcp_server_ids: Vec::new(),
        mcp_local_server_ids: local.iter().map(|n| id(*n)).collect(),
        mcp_off_ids: Vec::new(),
    };
    let mut plans = vec![plan("writes", &[1, 2]), plan("project", &[1]), plan("plain", &[1, 2]), plan("unknown", &[1])];
    let slugs = BTreeMap::from([(id(1), "fs".to_string()), (id(2), "git".to_string())]);
    let lines = super::keep_local_where_writable(&mut plans, &slugs, |c| templates.get(c).map(Vec::as_slice));
    assert_eq!(plans.len(), 4);
    assert_eq!(plans[0].mcp_local_server_ids, vec![id(1), id(2)]);
    assert_eq!(plans[1].mcp_local_server_ids, vec![id(1)]);
    assert!(plans[2].mcp_local_server_ids.is_empty() && plans[3].mcp_local_server_ids.is_empty());
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("plain: local MCP server 'fs', local MCP server 'git' not added"), "{}", lines[0]);
    assert!(lines[0].contains("Plain setup"), "{}", lines[0]);
    assert!(lines[1].starts_with("unknown: local MCP server 'fs' not added"), "{}", lines[1]);
    // Nothing selected: nothing said.
    let mut plans = vec![plan("plain", &[])];
    assert!(super::keep_local_where_writable(&mut plans, &slugs, |c| templates.get(c).map(Vec::as_slice)).is_empty());
}

/// A local server breaks the default pick only for a client with no LLM
/// template in a run with no gateway server, and only toward an MCP
/// template that has a form for one.
#[test]
fn a_local_server_never_moves_a_client_onto_a_template_that_cannot_write_it() {
    let mcp_plain = tpl("mcp", None, "none", "MCP");
    let mcp_local = tpl("mcp", None, "config", "MCP with local");
    let instr = tpl("instructions", None, "none", "Instructions");
    let llm = tpl("combined", Some("chat_completions"), "none", "LLM");
    // No LLM template: instructions without MCP, the MCP template with a
    // gateway server, and with a local server alone only the one that writes it.
    let gui = [instr.clone(), mcp_plain.clone(), mcp_local.clone()];
    assert_eq!(super::default_template_index(&gui, false, false), Some(0));
    assert_eq!(super::default_template_index(&gui, true, false), Some(1));
    assert_eq!(super::default_template_index(&gui, true, true), Some(1));
    assert_eq!(super::default_template_index(&gui, false, true), Some(2));
    let no_form = [instr.clone(), mcp_plain.clone()];
    assert_eq!(super::default_template_index(&no_form, false, true), Some(0));
    assert_eq!(super::default_template_index(std::slice::from_ref(&mcp_plain), false, true), None);
    // An LLM template wins whatever is selected.
    let cli = [mcp_local, llm];
    for (has_mcp, wants_local) in [(false, false), (true, false), (false, true), (true, true)] {
        assert_eq!(super::default_template_index(&cli, has_mcp, wants_local), Some(1));
    }
}

/// Each note is printed only for the kind of command it is true of: the
/// runner notes for `npx` / `uvx`, the path note for a path, the engine
/// note for a container engine, and for any other program only that it
/// must be installed; the Windows note only on Windows, only for a runner.
#[test]
fn a_local_command_note_is_printed_only_for_what_it_describes() {
    let notes = |c: &str, windows: bool| super::local_command_notes(c, windows).join(" | ");
    for runner in ["npx", "uvx", "npx.exe"] {
        let n = notes(runner, false);
        assert!(n.contains("must be installed") && n.contains("native") && n.contains("in the image"), "{runner}: {n}");
        assert!(!n.contains("Windows"), "{runner}: {n}");
        assert!(notes(runner, true).contains("cmd /c npx"), "{runner}");
    }
    for typed in ["my-tool", "node", "python3"] {
        let n = notes(typed, true);
        assert!(n.contains("must be installed"), "{typed}: {n}");
        assert!(!n.contains("runner") && !n.contains("native") && !n.contains("Windows") && !n.contains("PyPI"), "{typed}: {n}");
    }
    let path = notes("/opt/tools/mcp", true);
    assert!(path.contains("path on this machine") && !path.contains("runner") && !path.contains("Windows"), "{path}");
    for engine in ["docker", "podman", "/usr/bin/docker", "docker.exe"] {
        let n = notes(engine, true);
        assert!(n.contains("container engine") && !n.contains("native") && !n.contains("runner"), "{engine}: {n}");
    }
    assert!(!notes("dockerize", false).contains("container engine"));
}

/// Asked for no server of their own, a developer goes on without the list;
/// one with recorded servers does not lose them to a failed read.
#[tokio::test]
async fn a_list_that_cannot_be_read_stops_only_who_has_servers() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let api = crate::api::ApiClient::new(&format!("http://127.0.0.1:{port}"), &format!("http://127.0.0.1:{port}"), "t").unwrap();
    let ws = uuid::Uuid::from_u128(1);
    assert!(super::offered_or_none(&api, ws, &Default::default()).await.unwrap().is_empty());
    assert!(super::offered_or_none(&api, ws, &[ws].into()).await.is_err());
}

/// The optional proposal of local servers: read, it is offered as it is;
/// unreadable, the run goes on with none and one line says why.
#[test]
fn an_unreadable_local_server_list_is_a_warning_and_no_proposal() {
    let (available, warning) = super::proposal_or_none(Err(anyhow::anyhow!("gateway error: 503")));
    assert!(available.is_empty());
    let warning = warning.expect("a line saying the list could not be read");
    assert!(warning.contains("503") && warning.contains("continuing without any"), "{warning}");

    let servers: Vec<crate::api::McpLocalServer> = serde_json::from_value(serde_json::json!([
        {"id": "00000000-0000-0000-0000-000000000001", "slug": "fs", "name": "Files",
         "command_line": "npx -y pkg@1.0.0", "launch": {"command": "npx", "env": []}},
    ]))
    .unwrap();
    let (available, warning) = super::proposal_or_none(Ok(servers));
    assert_eq!(available.len(), 1);
    assert!(warning.is_none());
}

#[test]
fn a_provision_run_shows_each_whole_launch_and_what_the_developer_fills() {
    let servers: Vec<crate::api::McpLocalServer> = serde_json::from_value(serde_json::json!([
        {"id": "00000000-0000-0000-0000-000000000001", "slug": "fs", "name": "Files",
         "command_line": "LOG=info npx -y pkg@1.0.0",
         "launch": {"command": "npx", "args": ["-y", "pkg@1.0.0"],
                    "env": [{"name": "LOG", "value": "info"}, {"name": "TOKEN", "secret": true}]}},
    ]))
    .expect("the server's shape deserializes");
    let lines = super::local_server_notice_lines(&servers, false);
    assert_eq!(lines[0], "local MCP server 'fs' runs: LOG=info npx -y pkg@1.0.0");
    assert!(lines[1].contains("TOKEN") && !lines[1].contains("LOG"), "{}", lines[1]);
    assert!(lines.len() > 2 && !lines.iter().any(|l| l.contains("Windows")), "{lines:?}");
    assert!(super::local_server_notice_lines(&servers, true).iter().any(|l| l.contains("Windows")));
}

#[test]
fn splice_replaces_only_the_gateway_sentinel() {
    // The gateway-key sentinel is replaced; the upstream-key sentinel
    // (left for the user in BYOK) is NOT — and the two don't alias even
    // though one is a near-prefix of the other.
    let body = format!(
        "base={API_KEY_PLACEHOLDER} upstream={UPSTREAM_API_KEY_PLACEHOLDER}"
    );
    let out = splice_key(&body, Some("vk-real"));
    assert_eq!(out, "base=vk-real upstream=<paste-your-upstream-api-key-here>");
    assert!(ensure_key_spliced(&out, Some("vk-real"), "test").is_ok());
}

#[test]
fn ensure_key_spliced_catches_a_surviving_sentinel() {
    // A write path that forgot to splice (sentinel survives + a key was
    // available) is a hard error.
    let leaked = format!("token={API_KEY_PLACEHOLDER}");
    assert!(ensure_key_spliced(&leaked, Some("sk-x"), "leak").is_err());
    // With no key, the sentinel legitimately stays (print-only snippet).
    assert!(ensure_key_spliced(&leaked, None, "snippet").is_ok());
}

/// A template declaring one companion, used to exercise what the CLI adds
/// on top of the shared renderer. The companion CONTENTS are the shared
/// crate's business (byte-exact seed tests live there); these cover the
/// two genuinely machine-local steps and the splice contract.
fn tmpl_with_companion(path: &str, format: TemplateFormat, body: &str) -> ClientProfileTemplate {
    ClientProfileTemplate {
        kind: TemplateKind::Combined,
        protocol: None,
        route_tag: None,
        filename: None,
        project_filename: None,
        format: TemplateFormat::Yaml,
        title: "t".into(),
        instructions: None,
        mcp_auth_mode: Default::default(),
        key_delivery: Default::default(),
        companions: vec![streamscope_client_templates::CompanionTemplate {
            omit_empty: false,
            path: Some(path.into()),
            project_path: None,
            format,
            title: "c".into(),
            instructions: String::new(),
            keyed_arrays: Default::default(),
            body: body.into(),
        }],
        keyed_arrays: Default::default(),
        local_mcp: Default::default(),
        mcp_disabled: Default::default(),
        usable_as_tool: false,
        vendor_channels: Vec::new(),
        run_mcp: None,
        body: String::new(),
    }
}

fn gateway_phs() -> BTreeMap<String, Value> {
    BTreeMap::from([(
        "api_key".to_string(),
        Value::String(API_KEY_PLACEHOLDER.to_string()),
    )])
}

#[test]
fn a_companion_goes_through_the_same_splice_pass_as_the_body() {
    let t = tmpl_with_companion("~/.tool/.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    let q = quirk_files(&t, &gateway_phs(), Some("sk-real"), None).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].path.as_deref(), Some("~/.tool/.env"));
    let spliced = splice_key(&q[0].contents, Some("sk-real"));
    assert!(ensure_key_spliced(&spliced, Some("sk-real"), ".env").is_ok());
    assert!(spliced.starts_with("KEY=sk-real\n"));
    assert!(!spliced.contains(API_KEY_PLACEHOLDER));
}

#[test]
fn a_byok_companion_leaves_the_upstream_sentinel_for_the_user() {
    let t = tmpl_with_companion("~/.tool/.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    let phs = BTreeMap::from([(
        "api_key".to_string(),
        Value::String(UPSTREAM_API_KEY_PLACEHOLDER.to_string()),
    )]);
    let q = quirk_files(&t, &phs, Some("vk-id"), None).unwrap();
    let spliced = splice_key(&q[0].contents, Some("vk-id"));
    assert!(ensure_key_spliced(&spliced, Some("vk-id"), ".env").is_ok());
    assert!(spliced.starts_with("KEY=<paste-your-upstream-api-key-here>\n"));
}

/// A `.env` companion is where an env-file client picks up trust anchors,
/// so the CA lines are appended there and nowhere else.
#[test]
fn only_a_shell_companion_gets_the_private_ca_env_lines_appended() {
    let ca = ca_env_lines();
    let shell = tmpl_with_companion("~/.tool/.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    let q = quirk_files(&shell, &gateway_phs(), Some("sk-real"), None).unwrap();
    assert_eq!(
        q[0].contents,
        format!("KEY={API_KEY_PLACEHOLDER}\n{ca}"),
        "a shell companion carries the CA lines"
    );

    let yaml = tmpl_with_companion(
        "~/.tool/secrets.yaml",
        TemplateFormat::Yaml,
        "KEY: {{api_key}}\n",
    );
    let q = quirk_files(&yaml, &gateway_phs(), Some("sk-real"), None).unwrap();
    assert!(
        !q[0].contents.contains("SSL_CERT_FILE"),
        "a non-shell companion has no channel for them; got:\n{}",
        q[0].contents
    );
}

/// Under a project scope a `~/`-anchored companion lands under the
/// project root rather than in $HOME, at its declared project path when
/// it has one.
#[test]
fn a_project_scope_run_remaps_a_tilde_companion_beside_the_project_config() {
    let t = tmpl_with_companion("~/.tool/.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    let root = Path::new("/tmp/proj");
    let q = quirk_files(&t, &gateway_phs(), Some("sk-real"), Some(root)).unwrap();
    let want = root.join(".tool").join(".env");
    assert_eq!(q[0].path.as_deref(), want.to_str());

    // An absolute companion path is NOT remapped — only the `~/` anchor is.
    let abs = tmpl_with_companion("/etc/tool.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    let q = quirk_files(&abs, &gateway_phs(), Some("sk-real"), Some(root)).unwrap();
    assert_eq!(q[0].path.as_deref(), Some("/etc/tool.env"));

    // A declared project path wins over the re-anchored one, in a project
    // only.
    let mut declared = tmpl_with_companion("~/.tool.json", TemplateFormat::Json, "{}\n");
    declared.companions[0].project_path = Some(".tool/servers.json".into());
    let q = quirk_files(&declared, &gateway_phs(), Some("sk-real"), Some(root)).unwrap();
    let want = root.join(".tool").join("servers.json");
    assert_eq!(q[0].path.as_deref(), want.to_str());
    let q = quirk_files(&declared, &gateway_phs(), Some("sk-real"), None).unwrap();
    assert_eq!(q[0].path.as_deref(), Some("~/.tool.json"));
}

/// A companion with no path is a step to show, in either scope — never a
/// file, so nothing re-anchors it under a project.
#[test]
fn a_companion_with_no_path_is_a_step_not_a_file() {
    let mut t = tmpl_with_companion("~/unused", TemplateFormat::Text, "tool add --key {{api_key}}\n");
    t.companions[0].path = None;
    for root in [None, Some(Path::new("/tmp/proj"))] {
        let q = quirk_files(&t, &gateway_phs(), Some("sk-real"), root).unwrap();
        assert_eq!(q[0].path, None, "{root:?}");
    }
}

/// An LLM render with no key locally writes nothing, rather than laying
/// down a file carrying a raw sentinel.
#[test]
fn no_local_key_writes_no_llm_companion() {
    let t = tmpl_with_companion("~/.tool/.env", TemplateFormat::Shell, "KEY={{api_key}}\n");
    assert!(quirk_files(&t, &gateway_phs(), None, None).unwrap().is_empty());
}

/// A companion that renders to invalid output must surface as an error,
/// not silently disappear — a missing credential file is the failure the
/// whole companion mechanism exists to prevent.
#[test]
fn a_companion_that_cannot_render_fails_the_run() {
    let t = tmpl_with_companion("~/.tool/broken.yaml", TemplateFormat::Yaml, "a: b\n  c: d\n");
    assert!(quirk_files(&t, &gateway_phs(), Some("sk-real"), None).is_err());
}

/// The three parts of a gateway a run asks for its MCP servers.
async fn lists_servers(items: serde_json::Value) -> crate::api::ApiClient {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    let total = items.as_array().map_or(0, Vec::len);
    let body = serde_json::json!({ "items": items, "has_more": false, "total": total, "limit": 200, "offset": 0 }).to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = socket.write_all(answer.as_bytes()).await;
        }
    });
    crate::api::ApiClient::new(&at, &at, "t").unwrap()
}

fn virtual_server(n: u128, slug: &str, installed: Option<bool>) -> serde_json::Value {
    let mut one = serde_json::json!({
        "id": uuid::Uuid::from_u128(n), "slug": slug, "name": slug, "description": null, "built_in": false,
        "requires_connection": false, "connection_status": "none", "client_headers": [], "fwd_mount": false,
    });
    if let Some(installed) = installed {
        one["installed"] = installed.into();
    }
    one
}

/// A server given to everyone needs no question and no option; an option that states
/// the servers is the developer's word, and holds.
#[tokio::test]
async fn a_server_given_to_everyone_is_added_unasked_and_an_option_holds() {
    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        args: super::ProvisionArgs,
    }
    let id = uuid::Uuid::from_u128;
    let ws = id(100);
    let api = lists_servers(serde_json::json!([
        virtual_server(1, "web", Some(true)),
        virtual_server(2, "tickets", Some(false)),
    ]))
    .await;
    let choose = async |line: &[&str], mcp: bool, recorded: &[uuid::Uuid]| {
        let args = <Line as clap::Parser>::parse_from([&["provision"], line].concat()).args;
        super::resolve_mcp_servers(&api, ws, &args, (mcp, false), &recorded.iter().copied().collect(), &BTreeSet::new()).await.unwrap()
    };
    let combined = tmpl_with_companion("~/x", TemplateFormat::Json, "");
    let models_only = ClientProfileTemplate { kind: TemplateKind::Llm, ..combined.clone() };
    let given = |choice: &McpChoice, recorded: &[uuid::Uuid], template: &ClientProfileTemplate| {
        let (mut ids, _) = choice.for_client(recorded);
        super::add_given(&mut ids, &choice.installed, template);
        ids
    };

    let unasked = choose(&["--yes"], true, &[]).await;
    assert_eq!(given(&unasked, &[], &combined), vec![id(1)]);
    // Beside what the client had, and once.
    let again = choose(&["--yes"], true, &[id(1), id(2)]).await;
    assert_eq!(given(&again, &[id(2), id(1)], &combined), vec![id(1), id(2)]);
    // A setup that writes no MCP server is given none.
    assert_eq!(given(&unasked, &[], &models_only), Vec::<uuid::Uuid>::new());
    assert!(choose(&["--yes"], false, &[]).await.installed.is_empty());
    // The developer's word.
    for (line, want) in [
        (&["--yes", "--no-mcp"][..], vec![]),
        (&["--yes", "--mcp", "tickets"], vec![id(2)]),
        (&["--yes", "--mcp-disabled", "tickets"], vec![id(2)]),
        (&["--yes", "--all-mcp"], vec![id(1), id(2)]),
    ] {
        assert_eq!(given(&choose(line, true, &[id(1)]).await, &[id(1)], &combined), want, "{line:?}");
    }

    // An earlier gateway does not say it: nobody is given one.
    let earlier = lists_servers(serde_json::json!([virtual_server(1, "web", None)])).await;
    let args = <Line as clap::Parser>::parse_from(["provision", "--yes"]).args;
    let choice = super::resolve_mcp_servers(&earlier, ws, &args, (true, false), &BTreeSet::new(), &BTreeSet::new()).await.unwrap();
    assert!(given(&choice, &[], &combined).is_empty());
}

/// `--yes` keeps the provider a tool has, and never picks one for a new tool: the
/// refusal is the option to add.
#[test]
fn unattended_a_provider_is_kept_or_named_never_picked() {
    let id = uuid::Uuid::from_u128;
    let me = |providers: &[(u128, &str, bool)]| -> crate::api::PortalMe {
        let providers: Vec<_> = providers.iter().map(|(n, name, byok)| serde_json::json!({"id": id(*n), "name": name, "byok": byok})).collect();
        serde_json::from_value(serde_json::json!({
            "user": {"id": id(9), "email": "dana@example.com", "display_name": null}, "workspaces": [],
            "downstream_providers": providers, "tenant_slug": "acme", "tenant_name": "Acme",
        }))
        .unwrap()
    };
    let two = me(&[(1, "Models A", false), (2, "Models B", false), (3, "Pass", true)]);
    let ask = |me: &crate::api::PortalMe, had: Option<u128>| super::resolve_provider(None, Mode::Gateway, me, Some(had.map(id)), "codex");
    assert_eq!(ask(&two, Some(2)).unwrap(), id(2));
    for had in [None, Some(7), Some(3)] {
        let refused = ask(&two, had).unwrap_err().to_string();
        assert!(refused.contains("--provider \"codex=Models A\"") && refused.contains("--provider \"codex=Models B\""), "{refused}");
        assert!(!refused.contains("Pass"), "{refused}");
    }
    assert_eq!(ask(&me(&[(1, "Only", false)]), None).unwrap(), id(1));
}

/// `sync` asks for no server the workspace took back; one it could not ask about stays.
#[test]
fn a_gateway_server_no_longer_offered_leaves_the_selection() {
    let id = uuid::Uuid::from_u128;
    let plan = || ClientPlan {
        client_id: "codex".into(),
        template_index: 0,
        mode: Mode::Gateway,
        provider_id: None,
        mcp_server_ids: vec![id(1), id(2)],
        mcp_local_server_ids: vec![id(7)],
        mcp_off_ids: vec![id(2), id(7)],
    };
    let mut one = plan();
    assert_eq!(drop_not_offered(&mut one, Some(&BTreeSet::from([id(1), id(3)]))), 1);
    assert_eq!((one.mcp_server_ids, one.mcp_off_ids), (vec![id(1)], vec![id(7)]));
    let mut unknown = plan();
    assert_eq!(drop_not_offered(&mut unknown, None), 0);
    assert_eq!((unknown.mcp_server_ids, unknown.mcp_off_ids), (vec![id(1), id(2)], vec![id(2), id(7)]));
}
