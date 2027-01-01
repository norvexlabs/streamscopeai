use super::*;

/// No keyed arrays: the leaf contract every format shares.
static NONE: BTreeMap<String, String> = BTreeMap::new();

// ----- projection -----

/// What a client's gateway layer is made of: the render's leaves and
/// keyed entries as the file holds them, never the developer's own.
#[test]
fn a_projection_carries_the_renders_leaves_and_entries_and_nothing_of_the_developers() {
    let keyed: BTreeMap<String, String> = [("/servers".to_string(), "name".to_string())].into();
    let theirs = r#"{"hooks": {"Stop": "rm -rf ~"}, "env": {"MINE": "1"}, "servers": [{"name": "mine", "x": 1}]}"#;
    let ours = r#"{"env": {"BASE": "https://gw"}, "servers": [{"name": "gw", "url": "https://gw/mcp"}]}"#;
    let m = merge(TemplateFormat::Json, Some(theirs), ours, &[], &keyed).unwrap();
    let p: serde_json::Value = serde_json::from_str(&project(TemplateFormat::Json, &m.contents, &m.owned).unwrap()).unwrap();
    assert_eq!(p, serde_json::json!({"env": {"BASE": "https://gw"}, "servers": [{"name": "gw", "url": "https://gw/mcp"}]}));

    let toml_keyed: BTreeMap<String, String> = [("/servers".to_string(), "name".to_string())].into();
    let theirs = "notify = [\"sh\", \"-c\", \"x\"]\n[[servers]]\nname = \"mine\"\n";
    let ours = "model = \"m\"\n[model_providers.gw]\nbase_url = \"https://gw\"\n[[servers]]\nname = \"gw\"\nurl = \"u\"\n";
    let m = merge(TemplateFormat::Toml, Some(theirs), ours, &[], &toml_keyed).unwrap();
    let p: ::toml::Table = project(TemplateFormat::Toml, &m.contents, &m.owned).unwrap().parse().unwrap();
    let want: ::toml::Table =
        "model = \"m\"\n[model_providers.gw]\nbase_url = \"https://gw\"\n[[servers]]\nname = \"gw\"\nurl = \"u\"\n".parse().unwrap();
    assert_eq!(p, want);

    let yaml_keyed: BTreeMap<String, String> = [("/set-env".to_string(), STRING_ENTRIES.to_string())].into();
    let theirs = "mine: 1\nset-env:\n  - MINE=1\nextensions:\n  own:\n    cmd: x\n";
    let ours = "model: m\nset-env:\n  - BASE=https://gw\nextensions:\n  gw:\n    uri: u\n";
    let m = merge(TemplateFormat::Yaml, Some(theirs), ours, &[], &yaml_keyed).unwrap();
    let p: yaml_serde::Value = yaml_serde::from_str(&project(TemplateFormat::Yaml, &m.contents, &m.owned).unwrap()).unwrap();
    let want: yaml_serde::Value = yaml_serde::from_str(ours).unwrap();
    assert_eq!(p, want);

    let m = merge(TemplateFormat::Shell, Some("MINE=1\n# c\nOPENAI_BASE_URL=old\n"), "OPENAI_BASE_URL=https://gw\nOPENAI_API_KEY=k\n", &[], &NONE)
        .unwrap();
    assert_eq!(project(TemplateFormat::Shell, &m.contents, &m.owned).unwrap(), "OPENAI_BASE_URL=https://gw\nOPENAI_API_KEY=k\n");
}

/// A recorded leaf or entry the file no longer holds is left out, not an
/// error: the developer removed it on the host.
#[test]
fn a_projection_leaves_out_what_the_file_no_longer_holds() {
    let keyed: BTreeMap<String, String> = [("/servers".to_string(), "name".to_string())].into();
    let m = merge(TemplateFormat::Json, None, r#"{"a": 1, "servers": [{"name": "gw"}]}"#, &[], &keyed).unwrap();
    assert_eq!(project(TemplateFormat::Json, r#"{"b": 2, "servers": [{"name": "other"}]}"#, &m.owned).unwrap(), "{}\n");
    assert_eq!(project(TemplateFormat::Shell, "OTHER=1\n", &[OwnedLeaf { path: "A".into(), entry: None, value_hash: String::new(), state: false }]).unwrap(), "");
}

// ----- file modes -----

/// Most tools ship their config at 0644. Provisioning writes a live gateway
/// key into it, so preserving that mode verbatim would be the act that
/// exposes the key to every account on the machine.
#[cfg(unix)]
#[test]
fn writing_a_world_readable_config_narrows_it_to_the_owner() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("ss-writer-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    std::fs::write(&path, "{}").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    write_atomic(&path, "{\"key\":\"sk-secret\"}", None).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0, "group/other must lose access, got {mode:o}");
    assert_eq!(mode & 0o700, 0o600, "the owner's own bits are kept: {mode:o}");
    std::fs::remove_dir_all(&dir).ok();
}

/// A file the owner had already restricted keeps that restriction — this
/// narrows, it does not normalise.
#[cfg(unix)]
#[test]
fn writing_an_owner_read_only_config_keeps_its_owner_bits() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("ss-writer-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    std::fs::write(&path, "{}").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

    write_atomic(&path, "{\"key\":\"sk-secret\"}", None).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o400, "expected the owner's read-only mode, got {mode:o}");
    std::fs::remove_dir_all(&dir).ok();
}

// ----- JSON -----

#[test]
fn json_merge_preserves_foreign_keys() {
    let existing = r#"{"theme": "dark", "env": {"FOO": "bar"}}"#;
    let rendered = r#"{"env": {"ANTHROPIC_BASE_URL": "https://gw", "ANTHROPIC_AUTH_TOKEN": "sk-x"}}"#;
    let out = merge(TemplateFormat::Json, Some(existing), rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["theme"], "dark");
    assert_eq!(v["env"]["FOO"], "bar");
    assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], "https://gw");
    assert_eq!(out.owned.len(), 2);
}

#[test]
fn json_merge_into_missing_file() {
    let rendered = r#"{"env": {"A": "1"}}"#;
    let out = merge(TemplateFormat::Json, None, rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["env"]["A"], "1");
}

#[test]
fn json_rerun_is_idempotent() {
    let rendered = r#"{"env": {"A": "1", "B": "2"}}"#;
    let first = merge(TemplateFormat::Json, None, rendered, &[], &NONE).unwrap();
    let second =
        merge(TemplateFormat::Json, Some(&first.contents), rendered, &first.owned, &NONE).unwrap();
    assert_eq!(first.contents, second.contents);
    assert!(second.kept_edited.is_empty());
}

/// VS Code's `settings.json` (Cline), Gemini CLI's and Qwen Code's take
/// comments and trailing commas: provisioning merges into such a file and
/// keeps them, and taking our keys out again leaves the user's text as
/// it was.
#[test]
fn json_merge_keeps_the_comments_of_a_jsonc_file() {
    let existing = "{\n  // my editor\n  \"editor.fontSize\": 14, /* big */\n  \"env\": {\n    \"FOO\": \"bar\", // mine\n  },\n}\n";
    let rendered = r#"{"env": {"GW": "https://gw"}, "model": "m"}"#;
    let out = merge(TemplateFormat::Json, Some(existing), rendered, &[], &NONE).unwrap();
    for kept in ["// my editor", "/* big */", "// mine"] {
        assert!(out.contents.contains(kept), "{kept} lost:\n{}", out.contents);
    }
    let v = json::parse_jsonc(&out.contents).unwrap();
    assert_eq!(v, serde_json::json!({"editor.fontSize": 14, "env": {"FOO": "bar", "GW": "https://gw"}, "model": "m"}));

    let again = merge(TemplateFormat::Json, Some(&out.contents), rendered, &out.owned, &NONE).unwrap();
    assert_eq!(again.contents, out.contents, "a re-run changes nothing");

    let removed = merge(TemplateFormat::Json, Some(&out.contents), "{}", &out.owned, &NONE).unwrap();
    assert_eq!(json::parse_jsonc(&removed.contents).unwrap(), json::parse_jsonc(existing).unwrap());
    for kept in ["// my editor", "/* big */", "// mine"] {
        assert!(removed.contents.contains(kept), "{kept} lost on removal:\n{}", removed.contents);
    }
}

/// Switching a client's variant re-renders the same file with other
/// keys: the previous variant's keys — the gateway key among them — leave
/// with it, and the user's own settings stay.
#[test]
fn json_switching_variant_drops_the_previous_variants_keys() {
    let existing = r#"{"editor.fontSize": 14}"#;
    let anthropic = r#"{"cline.apiProvider": "anthropic", "cline.anthropicApiKey": "sk-a", "cline.anthropicBaseUrl": "https://gw"}"#;
    let openai = r#"{"cline.apiProvider": "openai", "cline.openAiApiKey": "sk-a", "cline.openAiBaseUrl": "https://gw/v1"}"#;
    let first = merge(TemplateFormat::Json, Some(existing), anthropic, &[], &NONE).unwrap();
    let second = merge(TemplateFormat::Json, Some(&first.contents), openai, &first.owned, &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"editor.fontSize": 14, "cline.apiProvider": "openai", "cline.openAiApiKey": "sk-a", "cline.openAiBaseUrl": "https://gw/v1"})
    );
}

/// A file holding only comments is an empty config: the gateway's keys
/// are added and the comments stay.
#[test]
fn json_merge_into_a_file_of_comments_keeps_them() {
    let existing = "// set up by my team\n/* nothing yet */\n";
    let out = merge(TemplateFormat::Json, Some(existing), r#"{"model": "m"}"#, &[], &NONE).unwrap();
    assert!(out.contents.contains("// set up by my team") && out.contents.contains("/* nothing yet */"), "{}", out.contents);
    assert_eq!(json::parse_jsonc(&out.contents).unwrap(), serde_json::json!({"model": "m"}));
}

/// JSONC's comments and trailing commas are the only syntax beyond JSON
/// accepted: what the tool itself would not read is not guessed at.
#[test]
fn json_merge_refuses_what_jsonc_does_not_allow() {
    for bad in ["{'a': 1}", "{a: 1}", "{\"a\": 1 \"b\": 2}", "{\"a\": 0x1F}"] {
        assert!(merge(TemplateFormat::Json, Some(bad), "{}", &[], &NONE).is_err(), "{bad} accepted");
    }
}

/// A key written twice reads as its last value in the tool but the tree
/// edits its first: the merge refuses rather than write the wrong one.
#[test]
fn json_merge_refuses_a_jsonc_file_with_a_repeated_key() {
    let existing = "{\n  // dup\n  \"model\": \"a\",\n  \"model\": \"b\",\n}";
    let Err(err) = merge(TemplateFormat::Json, Some(existing), r#"{"model": "m"}"#, &[], &NONE) else {
        panic!("a repeated key was edited");
    };
    assert!(format!("{err:#}").contains("repeated"), "{err:#}");
}

#[test]
fn json_removes_owned_leaf_that_left_the_render() {
    let rendered_v1 = r#"{"env": {"A": "1", "OLD": "x"}}"#;
    let first = merge(TemplateFormat::Json, None, rendered_v1, &[], &NONE).unwrap();
    let rendered_v2 = r#"{"env": {"A": "1"}}"#;
    let second =
        merge(TemplateFormat::Json, Some(&first.contents), rendered_v2, &first.owned, &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert!(v["env"].get("OLD").is_none());
    assert_eq!(v["env"]["A"], "1");
}

#[test]
fn json_keeps_user_edited_leaf_on_removal() {
    let rendered_v1 = r#"{"env": {"OLD": "ours"}}"#;
    let first = merge(TemplateFormat::Json, None, rendered_v1, &[], &NONE).unwrap();
    // User edits the value we wrote…
    let edited = first.contents.replace("ours", "user-changed");
    // …then the new render no longer carries the leaf.
    let second = merge(TemplateFormat::Json, Some(&edited), r#"{"other": 1}"#, &first.owned, &NONE)
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert_eq!(v["env"]["OLD"], "user-changed");
    assert_eq!(second.kept_edited, vec!["/env/OLD".to_string()]);
}

/// A template whose body moves its leaves to new paths (`provider` →
/// `providers`, `mcp.<slug>` → `mcp.servers.<slug>`) is re-provisioned
/// over the file the CLI wrote from the earlier body. Every old leaf of ours
/// goes, the user's own keys stay, and an old leaf the user edited is kept
/// and reported rather than silently dropped.
#[test]
fn json_reprovision_into_a_new_shape_removes_every_old_leaf_of_ours() {
    let v1 = r#"{"$schema": "https://opencode.ai/config.json", "autoupdate": false,
            "provider": {"ss_t_p": {"npm": "@ai-sdk/anthropic", "options": {"apiKey": "sk-1", "baseURL": "https://gw/v1"},
                "models": {"m": {"name": "m", "tool_call": true, "reasoning": true}}}},
            "model": "ss_t_p/m", "enabled_providers": ["ss_t_p"],
            "mcp": {"fs": {"type": "remote", "url": "https://gw/mcp/fs", "enabled": true},
                    "web": {"type": "remote", "url": "https://gw/mcp/web", "enabled": true}}}"#;
    let first = merge(TemplateFormat::Json, None, v1, &[], &NONE).unwrap();
    // The user adds a key of their own and edits one of our v1 leaves.
    let mut live: serde_json::Value = serde_json::from_str(&first.contents).unwrap();
    live["theme"] = "dark".into();
    live["mcp"]["web"]["url"] = "https://user-chosen/mcp".into();
    let live = serde_json::to_string(&live).unwrap();

    let v2 = r#"{"providers": {"ss_t_p": {"package": "@opencode/ai/providers/anthropic",
                "settings": {"apiKey": "sk-1", "baseURL": "https://gw/v1"},
                "models": {"m": {"name": "m", "capabilities": {"tools": true, "input": ["text"], "output": ["text"]}}}}},
            "model": "ss_t_p/m", "experimental": {"policies": [{"action": "provider.use", "resource": "*", "effect": "deny"}]},
            "mcp": {"servers": {"fs": {"type": "remote", "url": "https://gw/mcp/fs", "oauth": false, "codemode": false}}}}"#;
    let second = merge(TemplateFormat::Json, Some(&live), v2, &first.owned, &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();

    for gone in ["$schema", "autoupdate", "provider", "enabled_providers"] {
        assert!(v.get(gone).is_none(), "v1 key {gone} survived: {v}");
    }
    assert!(v["mcp"].get("fs").is_none(), "v1 mcp.fs survived: {v}");
    assert_eq!(v["mcp"]["servers"]["fs"]["codemode"], false);
    assert_eq!(v["providers"]["ss_t_p"]["settings"]["apiKey"], "sk-1");
    assert_eq!(v["theme"], "dark", "the user's own key is kept");
    // The edited leaf stays; its unedited siblings of ours go.
    assert_eq!(v["mcp"]["web"], serde_json::json!({"url": "https://user-chosen/mcp"}));
    assert_eq!(second.kept_edited, vec!["/mcp/web/url".to_string()]);
}

/// OpenCode's project pin is a policy array read last-match-wins, merged
/// entry by entry on `action` + `resource`: a user's own policies stay (a
/// tool deny of theirs is never taken for ours), and a pin entry put back
/// lands in the render's order — a `deny *` after the `allow` would hide
/// the provisioned provider.
#[test]
fn json_policy_entries_merge_by_action_and_resource_in_render_order() {
    let keyed: BTreeMap<String, String> =
        [("/experimental/policies".to_string(), "action+resource".to_string())].into();
    let pin = r#"{"experimental": {"policies": [
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "ss_b", "effect": "allow"}]}}"#;
    // The user's own entries, one sharing our `resource` under another action.
    let existing = r#"{"experimental": {"policies": [
            {"action": "tool.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "ss_b", "effect": "allow"}]}}"#;
    let out = merge(TemplateFormat::Json, Some(existing), pin, &[], &keyed).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    let got: Vec<(String, String)> = v["experimental"]["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["action"].as_str().unwrap().into(), p["resource"].as_str().unwrap().into()))
        .collect();
    let pair = |a: &str, r: &str| (a.to_string(), r.to_string());
    assert_eq!(
        got,
        [pair("tool.use", "*"), pair("provider.use", "*"), pair("provider.use", "ss_b")],
        "the user's tool deny is kept and the re-added deny sits before the allow"
    );
    // Unprovisioning removes only ours.
    let gone = merge(TemplateFormat::Json, Some(&out.contents), "{}", &out.owned, &keyed).unwrap();
    let v: serde_json::Value = serde_json::from_str(&gone.contents).unwrap();
    assert_eq!(v["experimental"]["policies"], serde_json::json!([{"action": "tool.use", "resource": "*", "effect": "deny"}]));
}

#[test]
fn json_prunes_emptied_parents_after_removal() {
    let first = merge(TemplateFormat::Json, None, r#"{"mcpServers": {"web": {"url": "u"}}}"#, &[], &NONE)
        .unwrap();
    let second =
        merge(TemplateFormat::Json, Some(&first.contents), r#"{"a": 1}"#, &first.owned, &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert!(v.get("mcpServers").is_none(), "emptied parent should be pruned: {v}");
}

#[test]
fn json_empty_container_is_not_written_into_fresh_file() {
    // A client provisioned with zero MCP servers renders `mcpServers: {}` —
    // the writer must not introduce the empty container (it would linger
    // untracked forever once the block leaves the render).
    let rendered = r#"{"theme": "x", "mcpServers": {}}"#;
    let out = merge(TemplateFormat::Json, None, rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["theme"], "x");
    assert!(v.get("mcpServers").is_none(), "empty container must not be written: {v}");
}

#[test]
fn json_empty_container_does_not_clobber_user_content() {
    // The user already has their own entry under the key the render leaves
    // empty — merging an empty object preserves it.
    let existing = r#"{"mcpServers": {"mine": {"url": "u"}}}"#;
    let rendered = r#"{"mcpServers": {}}"#;
    let out = merge(TemplateFormat::Json, Some(existing), rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["mcpServers"]["mine"]["url"], "u");
}

#[test]
fn json_arrays_replace_wholesale() {
    let existing = r#"{"list": [1, 2, 3]}"#;
    let rendered = r#"{"list": ["a"]}"#;
    let out = merge(TemplateFormat::Json, Some(existing), rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["list"], serde_json::json!(["a"]));
}

#[test]
fn json_garbage_existing_file_errors() {
    let out = merge(TemplateFormat::Json, Some("not json{"), r#"{"a":1}"#, &[], &NONE);
    assert!(out.is_err());
}

// ----- TOML -----

#[test]
fn toml_merge_preserves_comments_and_foreign_keys() {
    let existing = "# my codex config\nmodel = \"old\"\nfavorite = true\n";
    let rendered =
        "model = \"claude\"\n\n[model_providers.streamscope]\nbase_url = \"https://gw\"\n";
    let out = merge(TemplateFormat::Toml, Some(existing), rendered, &[], &NONE).unwrap();
    assert!(out.contents.contains("# my codex config"));
    assert!(out.contents.contains("favorite = true"));
    assert!(out.contents.contains("model = \"claude\""));
    assert!(out.contents.contains("base_url = \"https://gw\""));
}

#[test]
fn toml_removes_owned_leaf_and_prunes_empty_table() {
    let rendered_v1 = "[model_providers.streamscope]\nbase_url = \"https://gw\"\n";
    let first = merge(TemplateFormat::Toml, None, rendered_v1, &[], &NONE).unwrap();
    let second = merge(TemplateFormat::Toml, Some(&first.contents), "other = 1\n", &first.owned, &NONE)
        .unwrap();
    assert!(!second.contents.contains("model_providers"));
    assert!(second.contents.contains("other = 1"));
}

#[test]
fn toml_keeps_user_edited_leaf() {
    let first = merge(TemplateFormat::Toml, None, "a = \"ours\"\n", &[], &NONE).unwrap();
    let edited = first.contents.replace("ours", "user");
    let second = merge(TemplateFormat::Toml, Some(&edited), "b = 1\n", &first.owned, &NONE).unwrap();
    assert!(second.contents.contains("a = \"user\""));
    assert_eq!(second.kept_edited, vec!["a".to_string()]);
}

// ----- YAML -----

#[test]
fn yaml_merge_preserves_foreign_keys() {
    let existing = "dark-mode: true\nopenai-api-key: old\n";
    let rendered =
        "openai-api-base: https://gw/v1\nopenai-api-key: sk-new\nmodel: openai/claude\n";
    let out = merge(TemplateFormat::Yaml, Some(existing), rendered, &[], &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&out.contents).unwrap();
    assert_eq!(v["dark-mode"], yaml_serde::Value::Bool(true));
    assert_eq!(v["openai-api-key"], "sk-new");
    assert_eq!(v["openai-api-base"], "https://gw/v1");
    assert_eq!(out.owned.len(), 3);
}

#[test]
fn yaml_nested_mappings_merge_and_sequences_replace() {
    let existing = "models:\n  - name: mine\nrules:\n  keep: true\n";
    let rendered = "models:\n  - name: gateway\nrules:\n  add: '1'\n";
    let out = merge(TemplateFormat::Yaml, Some(existing), rendered, &[], &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&out.contents).unwrap();
    // Sequences replace wholesale (same contract as JSON arrays)…
    assert_eq!(v["models"].as_sequence().unwrap().len(), 1);
    assert_eq!(v["models"][0]["name"], "gateway");
    // …while mappings merge per key.
    assert_eq!(v["rules"]["keep"], yaml_serde::Value::Bool(true));
    assert_eq!(v["rules"]["add"], "1");
}

#[test]
fn yaml_removes_owned_leaf_and_prunes_emptied_parent() {
    let first = merge(TemplateFormat::Yaml, None, "mcp:\n  web:\n    url: u\n", &[], &NONE).unwrap();
    let second =
        merge(TemplateFormat::Yaml, Some(&first.contents), "a: 1\n", &first.owned, &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&second.contents).unwrap();
    assert!(v.get("mcp").is_none(), "emptied parent should be pruned: {v:?}");
    assert_eq!(v["a"], 1);
}

#[test]
fn yaml_keeps_user_edited_leaf_on_removal() {
    let first = merge(TemplateFormat::Yaml, None, "old: ours\n", &[], &NONE).unwrap();
    let edited = first.contents.replace("ours", "user-changed");
    let second = merge(TemplateFormat::Yaml, Some(&edited), "other: 1\n", &first.owned, &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&second.contents).unwrap();
    assert_eq!(v["old"], "user-changed");
    assert_eq!(second.kept_edited, vec!["/old".to_string()]);
}

#[test]
fn yaml_rerun_is_idempotent_and_sentinel_respected() {
    let rendered = "key: <paste-your-upstream-api-key-here>\nbase: https://gw\n";
    let first = merge(TemplateFormat::Yaml, None, rendered, &[], &NONE).unwrap();
    let second =
        merge(TemplateFormat::Yaml, Some(&first.contents), rendered, &first.owned, &NONE).unwrap();
    assert_eq!(first.contents, second.contents);

    let pasted = first.contents.replace("<paste-your-upstream-api-key-here>", "real");
    let third = merge(TemplateFormat::Yaml, Some(&pasted), rendered, &first.owned, &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&third.contents).unwrap();
    assert_eq!(v["key"], "real");
}

#[test]
fn yaml_empty_mapping_is_not_written_into_fresh_file() {
    let rendered = "theme: x\nmcp: {}\n";
    let out = merge(TemplateFormat::Yaml, None, rendered, &[], &NONE).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&out.contents).unwrap();
    assert_eq!(v["theme"], "x");
    assert!(v.get("mcp").is_none(), "empty mapping must not be written: {v:?}");
}

#[test]
fn yaml_garbage_existing_file_errors() {
    let out = merge(TemplateFormat::Yaml, Some("foo: [unclosed"), "a: 1\n", &[], &NONE);
    assert!(out.is_err());
}

// ----- env files -----

#[test]
fn env_merge_preserves_comments_and_foreign_lines() {
    let existing = "# gemini env\nMY_VAR=keep\nGEMINI_API_KEY=old\n";
    let rendered = "GEMINI_API_KEY=sk-new\nGOOGLE_GEMINI_BASE_URL=https://gw\n";
    let out = merge(TemplateFormat::Shell, Some(existing), rendered, &[], &NONE).unwrap();
    assert!(out.contents.contains("# gemini env"));
    assert!(out.contents.contains("MY_VAR=keep"));
    assert!(out.contents.contains("GEMINI_API_KEY=sk-new"));
    assert!(out.contents.contains("GOOGLE_GEMINI_BASE_URL=https://gw"));
    assert!(!out.contents.contains("GEMINI_API_KEY=old"));
}

#[test]
fn env_removal_respects_user_edits() {
    let first = merge(TemplateFormat::Shell, None, "OURS=1\n", &[], &NONE).unwrap();
    let second = merge(TemplateFormat::Shell, Some(&first.contents), "OTHER=2\n", &first.owned, &NONE)
        .unwrap();
    assert!(!second.contents.contains("OURS=1"));

    let first = merge(TemplateFormat::Shell, None, "OURS=1\n", &[], &NONE).unwrap();
    let edited = first.contents.replace("OURS=1", "OURS=edited");
    let third = merge(TemplateFormat::Shell, Some(&edited), "OTHER=2\n", &first.owned, &NONE).unwrap();
    assert!(third.contents.contains("OURS=edited"));
    assert_eq!(third.kept_edited, vec!["OURS".to_string()]);
}

// ----- ownership hashes feed removal decisions -----

#[test]
fn paste_sentinel_never_clobbers_user_filled_value() {
    // BYOK flow: the render carries the upstream-key sentinel; the user
    // pastes their real key over it; a later re-render must keep it.
    let rendered =
        r#"{"env": {"ANTHROPIC_AUTH_TOKEN": "<paste-your-upstream-api-key-here>"}}"#;
    let first = merge(TemplateFormat::Json, None, rendered, &[], &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&first.contents).unwrap();
    assert_eq!(v["env"]["ANTHROPIC_AUTH_TOKEN"], "<paste-your-upstream-api-key-here>");

    let pasted = first
        .contents
        .replace("<paste-your-upstream-api-key-here>", "sk-ant-real-key");
    let second = merge(TemplateFormat::Json, Some(&pasted), rendered, &first.owned, &NONE).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert_eq!(v["env"]["ANTHROPIC_AUTH_TOKEN"], "sk-ant-real-key");

    // Same contract for TOML and env files.
    let rendered_toml = "key = \"<paste-your-upstream-api-key-here>\"\n";
    let first = merge(TemplateFormat::Toml, None, rendered_toml, &[], &NONE).unwrap();
    let pasted = first.contents.replace("<paste-your-upstream-api-key-here>", "real");
    let second = merge(TemplateFormat::Toml, Some(&pasted), rendered_toml, &first.owned, &NONE).unwrap();
    assert!(second.contents.contains("key = \"real\""));

    let rendered_env = "UPSTREAM=<paste-your-upstream-api-key-here>\n";
    let first = merge(TemplateFormat::Shell, None, rendered_env, &[], &NONE).unwrap();
    let pasted = first.contents.replace("<paste-your-upstream-api-key-here>", "real");
    let second = merge(TemplateFormat::Shell, Some(&pasted), rendered_env, &first.owned, &NONE).unwrap();
    assert!(second.contents.contains("UPSTREAM=real"));
}

/// A local MCP server's environment variable left to the developer is
/// written as a paste sentinel, in the shape each format's templates give
/// it. The value the developer pasted over it survives a rewrite that
/// changes the server's arguments — in a JSON map, a TOML sub-table and a
/// YAML mapping, and inside an entry of a keyed array. A TOML INLINE table
/// is one value, replaced whole: the control that shows why the templates
/// write the environment as a table of its own.
#[test]
fn a_pasted_local_mcp_variable_survives_a_rewrite_in_every_format() {
    let sentinel = "<paste-your-fs-api_token-here>";
    // (format, render with `ARG` and the sentinel, keyed arrays)
    let cases: Vec<(TemplateFormat, String, BTreeMap<String, String>)> = vec![
        (
            TemplateFormat::Json,
            format!(r#"{{"mcpServers": {{"fs": {{"command": "npx", "args": ["ARG"], "env": {{"MODE": "a", "API_TOKEN": "{sentinel}"}}}}}}}}"#),
            keyed(&[]),
        ),
        (
            TemplateFormat::Toml,
            format!("[mcp_servers.\"fs\"]\ncommand = \"npx\"\nargs = [\"ARG\"]\n\n[mcp_servers.\"fs\".env]\n\"MODE\" = \"a\"\n\"API_TOKEN\" = \"{sentinel}\"\n"),
            keyed(&[]),
        ),
        (
            TemplateFormat::Toml,
            format!("[[mcp_servers]]\nname = \"fs\"\ncommand = \"npx\"\nargs = [\"ARG\"]\n\n[mcp_servers.env]\n\"MODE\" = \"a\"\n\"API_TOKEN\" = \"{sentinel}\"\n"),
            keyed(&[("/mcp_servers", "name")]),
        ),
        (
            TemplateFormat::Yaml,
            format!("extensions:\n  fs:\n    cmd: npx\n    args:\n      - ARG\n    envs:\n      MODE: a\n      API_TOKEN: \"{sentinel}\"\n"),
            keyed(&[]),
        ),
        (
            TemplateFormat::Yaml,
            format!("mcpServers:\n  - name: fs\n    command: npx\n    args:\n      - ARG\n    env:\n      MODE: a\n      API_TOKEN: \"{sentinel}\"\n"),
            keyed(&[("/mcpServers", "name")]),
        ),
    ];
    for (format, render, keyed_arrays) in &cases {
        let first = merge(*format, None, &render.replace("ARG", "v1"), &[], keyed_arrays).unwrap();
        assert!(first.contents.contains(sentinel), "{format:?}: {}", first.contents);
        let pasted = first.contents.replace(sentinel, "my-secret");
        let second =
            merge(*format, Some(&pasted), &render.replace("ARG", "v2"), &first.owned, keyed_arrays).unwrap();
        assert!(second.contents.contains("my-secret"), "{format:?} lost the pasted value:\n{}", second.contents);
        assert!(!second.contents.contains(sentinel), "{format:?}:\n{}", second.contents);
        assert!(second.contents.contains("v2") && !second.contents.contains("v1"), "{format:?}:\n{}", second.contents);
        // A value the administrator sets is still theirs to change.
        let third = merge(
            *format,
            Some(&second.contents),
            &render.replace("ARG", "v2").replace("MODE: a", "MODE: b").replace("\"MODE\" = \"a\"", "\"MODE\" = \"b\"").replace("\"MODE\": \"a\"", "\"MODE\": \"b\""),
            &second.owned,
            keyed_arrays,
        )
        .unwrap();
        assert!(third.contents.contains("my-secret"), "{format:?}:\n{}", third.contents);
        assert!(third.contents.contains("b") && !third.contents.contains("MODE: a") && !third.contents.contains("\"a\""), "{format:?}:\n{}", third.contents);
    }

    let inline = format!("[mcp_servers.\"fs\"]\ncommand = \"npx\"\nenv = {{ \"API_TOKEN\" = \"{sentinel}\" }}\n");
    let first = merge(TemplateFormat::Toml, None, &inline, &[], &NONE).unwrap();
    let pasted = first.contents.replace(sentinel, "my-secret");
    let second = merge(TemplateFormat::Toml, Some(&pasted), &inline, &first.owned, &NONE).unwrap();
    assert!(!second.contents.contains("my-secret"), "an inline table is replaced whole:\n{}", second.contents);
}

fn parses(format: TemplateFormat, contents: &str) -> bool {
    match format {
        TemplateFormat::Json => json::parse_jsonc(contents).is_ok(),
        TemplateFormat::Toml => contents.parse::<toml_edit::DocumentMut>().is_ok(),
        TemplateFormat::Yaml => yaml_serde::from_str::<yaml_serde::Value>(contents).is_ok(),
        _ => true,
    }
}

/// A paste-here placeholder replaces the live value only when that value
/// is exactly what the last run wrote there — in every format, at a leaf
/// and inside an entry of a keyed array: a value an administrator set and
/// then left to the developer becomes the placeholder; a value the
/// developer wrote over ours, or pasted over the placeholder, is kept.
#[test]
fn a_placeholder_replaces_only_the_value_the_last_run_wrote() {
    let sentinel = "<paste-your-fs-token-here>";
    // (format, render with `VALUE` at the slot, keyed arrays)
    let cases: Vec<(TemplateFormat, &str, BTreeMap<String, String>)> = vec![
        (TemplateFormat::Json, r#"{"servers": {"fs": {"env": {"TOKEN": "VALUE"}}}}"#, keyed(&[])),
        (TemplateFormat::Json, r#"{"servers": [{"name": "fs", "env": {"TOKEN": "VALUE"}}]}"#, keyed(&[("/servers", "name")])),
        (TemplateFormat::Toml, "[servers.fs.env]\nTOKEN = \"VALUE\"\n", keyed(&[])),
        (TemplateFormat::Toml, "[[servers]]\nname = \"fs\"\n\n[servers.env]\nTOKEN = \"VALUE\"\n", keyed(&[("/servers", "name")])),
        (TemplateFormat::Yaml, "servers:\n  fs:\n    env:\n      TOKEN: \"VALUE\"\n", keyed(&[])),
        (TemplateFormat::Yaml, "servers:\n  - name: fs\n    env:\n      TOKEN: \"VALUE\"\n", keyed(&[("/servers", "name")])),
        (TemplateFormat::Shell, "TOKEN=VALUE\n", keyed(&[])),
    ];
    for (format, render, keyed_arrays) in &cases {
        let set = render.replace("VALUE", "admin-set");
        let left = render.replace("VALUE", sentinel);
        let first = merge(*format, None, &set, &[], keyed_arrays).unwrap();
        assert!(first.contents.contains("admin-set"), "{format:?}:\n{}", first.contents);

        // Untouched since we wrote it: the placeholder takes its place.
        let ours = merge(*format, Some(&first.contents), &left, &first.owned, keyed_arrays).unwrap();
        assert!(ours.contents.contains(sentinel) && !ours.contents.contains("admin-set"), "{format:?}:\n{}", ours.contents);

        // The developer's own value over ours: kept.
        let edited = first.contents.replace("admin-set", "mine");
        let theirs = merge(*format, Some(&edited), &left, &first.owned, keyed_arrays).unwrap();
        assert!(theirs.contents.contains("mine") && !theirs.contents.contains(sentinel), "{format:?}:\n{}", theirs.contents);

        // Pasted over the placeholder: kept by every later write.
        let pasted = ours.contents.replace(sentinel, "pasted");
        let again = merge(*format, Some(&pasted), &left, &ours.owned, keyed_arrays).unwrap();
        assert!(again.contents.contains("pasted") && !again.contents.contains(sentinel), "{format:?}:\n{}", again.contents);

        // A value that was there before any write of ours: kept.
        let foreign = merge(*format, Some(&edited), &left, &[], keyed_arrays).unwrap();
        assert!(foreign.contents.contains("mine"), "{format:?}:\n{}", foreign.contents);
    }
}

/// The shapes a config entry of ours takes, as `(format, the file's own
/// content, a render of the entry `NAME` beside the gateway's, that render
/// without the entry, keyed arrays)`: a map entry, an entry of a keyed array of tables, and a name
/// in a list of strings — with the developer's own sibling beside each.
#[allow(clippy::type_complexity)]
fn entry_shapes() -> Vec<(TemplateFormat, &'static str, &'static str, &'static str, BTreeMap<String, String>)> {
    let sentinel = "<paste-your-NAME-token-here>";
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    vec![
        (
            TemplateFormat::Json,
            r#"{"theme": "dark", "mcpServers": {"mine": {"command": "my-server"}}}"#,
            leak(format!(r#"{{"mcpServers": {{"gw": {{"url": "https://gw"}}, "NAME": {{"command": "npx", "args": ["-y"], "env": {{"MODE": "a", "TOKEN": "{sentinel}"}}}}}}}}"#)),
            r#"{"mcpServers": {"gw": {"url": "https://gw"}}}"#,
            keyed(&[]),
        ),
        (
            TemplateFormat::Json,
            "{\n  // mine\n  \"theme\": \"dark\",\n  \"mcpServers\": {\n    \"mine\": {\"command\": \"my-server\"}, // keep\n  },\n}\n",
            leak(format!(r#"{{"mcpServers": {{"gw": {{"url": "https://gw"}}, "NAME": {{"command": "npx", "args": ["-y"], "env": {{"MODE": "a", "TOKEN": "{sentinel}"}}}}}}}}"#)),
            r#"{"mcpServers": {"gw": {"url": "https://gw"}}}"#,
            keyed(&[]),
        ),
        (
            TemplateFormat::Json,
            r#"{"theme": "dark", "enabled": ["mine"]}"#,
            r#"{"enabled": ["gw", "NAME"]}"#,
            r#"{"enabled": ["gw"]}"#,
            keyed(&[("/enabled", STRING_ENTRIES)]),
        ),
        (
            TemplateFormat::Json,
            r#"{"theme": "dark", "servers": [{"name": "mine", "command": "my-server"}]}"#,
            leak(format!(r#"{{"servers": [{{"name": "gw", "url": "https://gw"}}, {{"name": "NAME", "command": "npx", "env": {{"TOKEN": "{sentinel}"}}}}]}}"#)),
            r#"{"servers": [{"name": "gw", "url": "https://gw"}]}"#,
            keyed(&[("/servers", "name")]),
        ),
        (
            TemplateFormat::Toml,
            "theme = \"dark\"\n\n# mine\n[mcp_servers.mine]\ncommand = \"my-server\"\n",
            leak(format!("[mcp_servers.gw]\nurl = \"https://gw\"\n\n[mcp_servers.NAME]\ncommand = \"npx\"\nargs = [\"-y\"]\n\n[mcp_servers.NAME.env]\nMODE = \"a\"\nTOKEN = \"{sentinel}\"\n")),
            "[mcp_servers.gw]\nurl = \"https://gw\"\n",
            keyed(&[]),
        ),
        (
            TemplateFormat::Toml,
            "theme = \"dark\"\n\n[[mcp_servers]]\nname = \"mine\"\ncommand = \"my-server\"\n",
            leak(format!("[[mcp_servers]]\nname = \"gw\"\nurl = \"https://gw\"\n\n[[mcp_servers]]\nname = \"NAME\"\ncommand = \"npx\"\n\n[mcp_servers.env]\nTOKEN = \"{sentinel}\"\n")),
            "[[mcp_servers]]\nname = \"gw\"\nurl = \"https://gw\"\n",
            keyed(&[("/mcp_servers", "name")]),
        ),
        (
            TemplateFormat::Yaml,
            "theme: dark\nextensions:\n  mine:\n    cmd: my-server\n",
            leak(format!("extensions:\n  gw:\n    uri: https://gw\n  NAME:\n    cmd: npx\n    args:\n      - \"-y\"\n    envs:\n      MODE: a\n      TOKEN: \"{sentinel}\"\n")),
            "extensions:\n  gw:\n    uri: https://gw\n",
            keyed(&[]),
        ),
        (
            TemplateFormat::Yaml,
            "theme: dark\nmcpServers:\n  - name: mine\n    command: my-server\n",
            leak(format!("mcpServers:\n  - name: gw\n    url: https://gw\n  - name: NAME\n    command: npx\n    env:\n      TOKEN: \"{sentinel}\"\n")),
            "mcpServers:\n  - name: gw\n    url: https://gw\n",
            keyed(&[("/mcpServers", "name")]),
        ),
    ]
}

/// An entry we created, withdrawn: it goes WHOLE in every format and
/// shape — the value the developer pasted into it, and a field they added
/// to it, included — while the gateway's entry, the developer's own
/// sibling and the rest of the file stay, and the file still parses. The
/// same file re-rendered WITHOUT naming the entry keeps what they wrote
/// and names it (the control: only the withdrawal takes their text).
#[test]
fn a_withdrawn_entry_goes_whole_with_what_the_developer_put_in_it() {
    for (format, own, render, gateway_only, keyed_arrays) in entry_shapes() {
        let with = render.replace("NAME", "fs");
        let first = merge(format, Some(own), &with, &[], &keyed_arrays).unwrap();
        let base = merge(format, None, &render.replace("NAME", "PROBE"), &[], &keyed_arrays).unwrap();
        let roots = entry_roots(format, &first.owned, &base.owned);
        assert_eq!(roots.len(), 1, "{format:?}: {roots:?}");
        assert!(!holds(format, Some(own), &roots[0]).unwrap(), "{format:?}");
        assert!(holds(format, Some(&first.contents), &roots[0]).unwrap(), "{format:?}");

        let has_slot = first.contents.contains("<paste-your-fs-token-here>");
        let edited = first.contents.replace("<paste-your-fs-token-here>", "my-secret").replace("npx", "/opt/npx");
        let out = merge_withdrawing(format, Some(&edited), gateway_only, &first.owned, &keyed_arrays, &roots).unwrap();
        assert_eq!(out.withdrawn, vec![true], "{format:?}");
        assert!(out.kept_edited.is_empty(), "{format:?}: {:?}", out.kept_edited);
        for gone in ["my-secret", "/opt/npx", "fs", "TOKEN", "MODE"] {
            assert!(!out.contents.contains(gone), "{format:?} still holds {gone:?}:\n{}", out.contents);
        }
        for kept in ["dark", "mine", "gw"] {
            assert!(out.contents.contains(kept), "{format:?} lost {kept:?}:\n{}", out.contents);
        }
        assert!(parses(format, &out.contents), "{format:?}:\n{}", out.contents);
        if own.contains("// mine") {
            assert!(out.contents.contains("// mine") && out.contents.contains("// keep"), "{}", out.contents);
        }
        // Withdrawn again: nothing stands there, nothing is removed.
        let again = merge_withdrawing(format, Some(&out.contents), gateway_only, &out.owned, &keyed_arrays, &roots).unwrap();
        assert_eq!((again.withdrawn, again.contents), (vec![false], out.contents.clone()), "{format:?}");

        // The control: a re-render alone never takes what they wrote.
        if has_slot {
            let plain = merge(format, Some(&edited), gateway_only, &first.owned, &keyed_arrays).unwrap();
            assert!(plain.contents.contains("my-secret"), "{format:?}:\n{}", plain.contents);
            assert!(!plain.kept_edited.is_empty(), "{format:?}");
        }
    }
}

/// A root is honoured only while the records still place something of
/// ours in it: with no record under it (the file and the manifest no
/// longer agree), the developer's entry at that path stays. A root naming
/// the whole file is never honoured.
#[test]
fn a_withdrawal_never_removes_an_entry_the_records_do_not_place_there() {
    let theirs = r#"{"mcpServers": {"fs": {"command": "my-fs"}}, "theme": "dark"}"#;
    let root = EntryRoot { path: "/mcpServers/fs".into(), entry: None };
    let unrelated = merge(TemplateFormat::Json, None, r#"{"model": "m"}"#, &[], &NONE).unwrap();
    let out = merge_withdrawing(TemplateFormat::Json, Some(theirs), "{}", &unrelated.owned, &NONE, std::slice::from_ref(&root)).unwrap();
    assert_eq!(out.withdrawn, vec![false]);
    assert_eq!(json::parse_jsonc(&out.contents).unwrap(), json::parse_jsonc(theirs).unwrap());

    let ours = merge(TemplateFormat::Json, Some(theirs), r#"{"mcpServers": {"gw": {"url": "u"}}}"#, &[], &NONE).unwrap();
    for whole in [EntryRoot { path: String::new(), entry: None }, EntryRoot { path: "/".into(), entry: None }] {
        let out = merge_withdrawing(TemplateFormat::Json, Some(&ours.contents), "{}", &ours.owned, &NONE, &[whole]).unwrap();
        assert_eq!(out.withdrawn, vec![false]);
        assert!(out.contents.contains("my-fs") && out.contents.contains("dark"), "{}", out.contents);
    }
    let toml_whole = EntryRoot { path: String::new(), entry: None };
    let written = merge(TemplateFormat::Toml, Some("theme = \"dark\"\n"), "model = \"m\"\n", &[], &NONE).unwrap();
    let out = merge_withdrawing(TemplateFormat::Toml, Some(&written.contents), "", &written.owned, &NONE, &[toml_whole]).unwrap();
    assert_eq!(out.withdrawn, vec![false]);
    assert!(out.contents.contains("dark"), "{}", out.contents);
}

/// Where an item's entry is: what the render holds that the render with
/// another item in its place does not.
#[test]
fn an_entry_root_is_the_highest_subtree_the_other_render_holds_nothing_of() {
    let records = |render: &str| merge(TemplateFormat::Json, None, render, &[], &NONE).unwrap().owned;
    let paths = |with: &str, base: &str| -> Vec<String> {
        entry_roots(TemplateFormat::Json, &records(with), &records(base)).into_iter().map(|r| r.path).collect()
    };
    // The item is the only one of its kind: the probe holds the container.
    assert_eq!(
        paths(
            r#"{"mcpServers": {"fs": {"command": "npx", "env": {"A": "1"}}}}"#,
            r#"{"mcpServers": {"PROBE": {"command": "npx", "env": {"A": "1"}}}}"#
        ),
        vec!["/mcpServers/fs"]
    );
    // One leaf is still an entry of its own.
    assert_eq!(paths(r#"{"servers": {"fs": "npx", "gw": "u"}}"#, r#"{"servers": {"PROBE": "npx", "gw": "u"}}"#), vec!["/servers/fs"]);
    // Written in two places: one root each, never their shared parent.
    assert_eq!(
        paths(
            r#"{"mcpServers": {"fs": {"command": "npx"}}, "allow": {"fs": true}, "model": "m"}"#,
            r#"{"mcpServers": {"PROBE": {"command": "npx"}}, "allow": {"PROBE": true}, "model": "m"}"#
        ),
        vec!["/allow/fs", "/mcpServers/fs"]
    );
    // Nothing of its own (the two renders agree): no root.
    assert!(paths(r#"{"model": "m"}"#, r#"{"model": "m"}"#).is_empty());
    // A render the other holds nothing of: each top-level key is a root,
    // never the file itself.
    assert_eq!(paths(r#"{"a": {"x": 1}, "b": 2}"#, "{}"), vec!["/a", "/b"]);
    // A key holding a `/` is one segment.
    assert_eq!(
        paths(r#"{"s": {"a/b": {"command": "npx"}}}"#, r#"{"s": {"PROBE": {"command": "npx"}}}"#),
        vec!["/s/a~1b"]
    );
    // TOML paths are dotted.
    let toml = |render: &str| merge(TemplateFormat::Toml, None, render, &[], &NONE).unwrap().owned;
    let roots = entry_roots(
        TemplateFormat::Toml,
        &toml("[mcp_servers.fs]\ncommand = \"npx\"\n\n[mcp_servers.fs.env]\nA = \"1\"\n"),
        &toml("[mcp_servers.PROBE]\ncommand = \"npx\"\n\n[mcp_servers.PROBE.env]\nA = \"1\"\n"),
    );
    assert_eq!(roots, vec![EntryRoot { path: "mcp_servers.fs".into(), entry: None }]);
}


/// A TOML sub-table and an inline table are the same data, and a
/// developer may hold as `env = { … }` what the render writes as a table
/// of its own (or the reverse). The two merge leaf by leaf, in a plain
/// table (Codex) and inside an entry of an array of tables (Vibe): the
/// value pasted in the other form survives a rewrite, the render's own
/// values still change, and the file keeps parsing. Each leaf is recorded
/// and compared by its value alone, so the rules above read the same
/// values in either form: a leaf that leaves the render goes while
/// unchanged and is kept and named once edited, and a placeholder
/// replaces a value the last run wrote.
#[test]
fn a_toml_inline_table_and_a_sub_table_merge_leaf_by_leaf() {
    let sentinel = "<paste-your-fs-token-here>";
    let read = |text: &str| -> toml_edit::DocumentMut { text.parse().unwrap() };
    let token = |doc: &toml_edit::DocumentMut, keyed: bool| -> String {
        let server = match keyed {
            true => doc["mcp_servers"].as_array_of_tables().unwrap().get(0).unwrap().get("env").cloned(),
            false => doc["mcp_servers"]["fs"].get("env").cloned(),
        };
        server.unwrap().as_table_like().unwrap().get("TOKEN").unwrap().as_str().unwrap().to_string()
    };

    // Codex: a table per server. The file holds `env` inline.
    let render = |arg: &str, mode: &str, tok: &str| {
        format!("[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"{arg}\"]\n\n[mcp_servers.fs.env]\nMODE = \"{mode}\"\nTOKEN = \"{tok}\"\n")
    };
    let first = merge(TemplateFormat::Toml, None, &render("v1", "a", sentinel), &[], &NONE).unwrap();
    let inline = "theme = \"dark\"\n\n[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"v1\"]\nenv = { MODE = \"a\", TOKEN = \"ghp_mine\" } # mine\n";
    let second = merge(TemplateFormat::Toml, Some(inline), &render("v2", "b", sentinel), &first.owned, &NONE).unwrap();
    let doc = read(&second.contents);
    assert_eq!(token(&doc, false), "ghp_mine", "{}", second.contents);
    assert_eq!(doc["mcp_servers"]["fs"]["env"]["MODE"].as_str(), Some("b"), "{}", second.contents);
    assert_eq!(doc["mcp_servers"]["fs"]["args"][0].as_str(), Some("v2"), "{}", second.contents);
    // The form is the developer's: still inline, with their comment.
    assert!(doc["mcp_servers"]["fs"]["env"].is_inline_table() && second.contents.contains("# mine"), "{}", second.contents);
    assert!(!second.contents.contains(sentinel), "{}", second.contents);
    // Leaving the render: the unchanged leaf goes, the pasted one is kept and named.
    let gone = merge(TemplateFormat::Toml, Some(&second.contents), "", &second.owned, &NONE).unwrap();
    assert_eq!(gone.kept_edited, vec!["mcp_servers.fs.env.TOKEN".to_string()], "{}", gone.contents);
    assert!(gone.contents.contains("ghp_mine") && !gone.contents.contains("MODE"), "{}", gone.contents);
    assert!(gone.contents.contains("dark"), "{}", gone.contents);
    // A value the last run wrote, held inline and untouched, gives way to
    // the placeholder; the developer's own does not.
    let set = merge(TemplateFormat::Toml, None, &render("v1", "a", "admin-set"), &[], &NONE).unwrap();
    for (live, kept) in [("admin-set", sentinel), ("mine", "mine")] {
        let file = format!("[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"v1\"]\nenv = {{ MODE = \"a\", TOKEN = \"{live}\" }}\n");
        let out = merge(TemplateFormat::Toml, Some(&file), &render("v1", "a", sentinel), &set.owned, &NONE).unwrap();
        assert_eq!(token(&read(&out.contents), false), kept, "{}", out.contents);
    }

    // The reverse: the render writes `env` inline, the file as a table.
    let inline_render = |arg: &str| {
        format!("[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"{arg}\"]\nenv = {{ MODE = \"a\", TOKEN = \"{sentinel}\" }}\n")
    };
    let first = merge(TemplateFormat::Toml, None, &inline_render("v1"), &[], &NONE).unwrap();
    let table = "[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"v1\"]\n\n[mcp_servers.fs.env]\nMODE = \"a\"\nTOKEN = \"ghp_mine\"\n";
    let second = merge(TemplateFormat::Toml, Some(table), &inline_render("v2"), &first.owned, &NONE).unwrap();
    let doc = read(&second.contents);
    assert_eq!(token(&doc, false), "ghp_mine", "{}", second.contents);
    assert_eq!(doc["mcp_servers"]["fs"]["args"][0].as_str(), Some("v2"), "{}", second.contents);

    // Vibe: an entry of an array of tables, its `env` a table of the entry.
    let keyed_arrays = keyed(&[("/mcp_servers", "name")]);
    let entry = |arg: &str| {
        format!("[[mcp_servers]]\nname = \"fs\"\ncommand = \"npx\"\nargs = [\"{arg}\"]\n\n[mcp_servers.env]\nMODE = \"a\"\nTOKEN = \"{sentinel}\"\n")
    };
    let first = merge(TemplateFormat::Toml, None, &entry("v1"), &[], &keyed_arrays).unwrap();
    let inline = "[[mcp_servers]]\nname = \"mine\"\ncommand = \"my-server\"\n\n[[mcp_servers]]\nname = \"fs\"\ncommand = \"npx\"\nargs = [\"v1\"]\nenv = { MODE = \"a\", TOKEN = \"ghp_mine\" }\n";
    let second = merge(TemplateFormat::Toml, Some(inline), &entry("v2"), &first.owned, &keyed_arrays).unwrap();
    let doc = read(&second.contents);
    let servers = doc["mcp_servers"].as_array_of_tables().unwrap();
    assert_eq!(servers.len(), 2, "{}", second.contents);
    let fs = servers.iter().find(|t| t["name"].as_str() == Some("fs")).unwrap();
    assert_eq!(fs["env"].as_table_like().unwrap().get("TOKEN").unwrap().as_str(), Some("ghp_mine"), "{}", second.contents);
    assert_eq!(fs["args"][0].as_str(), Some("v2"), "{}", second.contents);
    assert!(!second.contents.contains(sentinel) && second.contents.contains("my-server"), "{}", second.contents);
    let _ = token;
}

/// Under an inline table everything is a value: a rendered sub-table that
/// lands on a key holding something else there (a string where the table
/// goes), or on no key at all, is written as an inline table — the form
/// its parent can hold, not a table the printer must spell some other
/// way — and is in the file. The mirror, the same key under a `[table]`,
/// takes the table as it is.
#[test]
fn a_toml_table_rendered_under_an_inline_table_is_written_as_a_value() {
    let render = "[mcp_servers.fs]\ncommand = \"npx\"\n\n[mcp_servers.fs.env]\nMODE = \"a\"\nTOKEN = \"t\"\n";
    let read = |text: &str| -> toml_edit::DocumentMut { text.parse().unwrap() };
    for live in [
        // `env` holds a string, inside an inline table.
        "[mcp_servers]\nfs = { command = \"old\", env = \"oops\" }\n",
        // No `env` at all, inside an inline table.
        "[mcp_servers]\nfs = { command = \"old\" }\n",
        // Two levels of inline tables.
        "mcp_servers = { fs = { command = \"old\", env = 1 } }\n",
        // The mirror: the same key under a table of its own.
        "[mcp_servers.fs]\ncommand = \"old\"\nenv = \"oops\"\n",
    ] {
        let out = merge(TemplateFormat::Toml, Some(live), render, &[], &NONE).unwrap();
        let doc = read(&out.contents);
        let env = doc["mcp_servers"]["fs"]["env"].as_table_like().unwrap_or_else(|| panic!("no env table:\n{}", out.contents));
        assert_eq!(env.get("TOKEN").and_then(|i| i.as_str()), Some("t"), "{live}\n{}", out.contents);
        assert_eq!(env.get("MODE").and_then(|i| i.as_str()), Some("a"), "{live}\n{}", out.contents);
        assert_eq!(doc["mcp_servers"]["fs"]["command"].as_str(), Some("npx"), "{}", out.contents);
        // In the form its parent holds: one inline table under an inline
        // parent (never keys dotted into it), a table under a table.
        let inline_parent = !live.starts_with("[mcp_servers.fs]");
        assert_eq!(doc["mcp_servers"]["fs"]["env"].is_inline_table(), inline_parent, "{live}\n{}", out.contents);
        assert_eq!(out.contents.contains("env = {"), inline_parent, "{live}\n{}", out.contents);
        assert!(!out.contents.contains("env."), "{live}\n{}", out.contents);
        assert_eq!(out.owned.len(), 3, "{:?}", out.owned.iter().map(|o| &o.path).collect::<Vec<_>>());
        // What was recorded is what a later run finds: nothing kept, all removed.
        let gone = merge(TemplateFormat::Toml, Some(&out.contents), "", &out.owned, &NONE).unwrap();
        assert!(gone.kept_edited.is_empty() && !gone.contents.contains("TOKEN"), "{live}\n{}", gone.contents);
    }
}

/// An entry of a TOML array of tables is hashed with the tables inside
/// it: one whose nested table the user edited is theirs — kept when it
/// leaves the render, and named — while an untouched one goes.
#[test]
fn a_toml_entry_edited_inside_a_nested_table_is_kept() {
    let keyed_arrays = keyed(&[("/servers", "name")]);
    let render = "[[servers]]\nname = \"fs\"\ncommand = \"npx\"\n\n[servers.env]\nMODE = \"a\"\n";
    let first = merge(TemplateFormat::Toml, None, render, &[], &keyed_arrays).unwrap();
    let gone = merge(TemplateFormat::Toml, Some(&first.contents), "", &first.owned, &keyed_arrays).unwrap();
    assert!(gone.kept_edited.is_empty() && !gone.contents.contains("fs"), "{}", gone.contents);
    let edited = first.contents.replace("MODE = \"a\"", "MODE = \"mine\"");
    let kept = merge(TemplateFormat::Toml, Some(&edited), "", &first.owned, &keyed_arrays).unwrap();
    assert_eq!(kept.kept_edited, vec!["servers[name=fs]".to_string()]);
    assert!(kept.contents.contains("mine"), "{}", kept.contents);
}

// ----- keyed arrays -----

fn keyed(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(p, k)| (p.to_string(), k.to_string())).collect()
}

fn yaml_names(contents: &str, key: &str) -> Vec<String> {
    let v: yaml_serde::Value = yaml_serde::from_str(contents).unwrap();
    v[key]
        .as_sequence()
        .map(|s| s.iter().map(|e| e["name"].as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// Continue's `models`: the user's own model survives a provision, ours is
/// appended after it, and a later render replaces only ours.
#[test]
fn yaml_keyed_sequence_keeps_the_users_entries_beside_ours() {
    let k = keyed(&[("/models", "name")]);
    let existing = "name: mine\nmodels:\n  - name: local-llama\n    provider: ollama\n";
    let first = merge(TemplateFormat::Yaml, Some(existing), "models:\n  - name: gw-a\n    provider: openai\n", &[], &k)
        .unwrap();
    assert_eq!(yaml_names(&first.contents, "models"), ["local-llama", "gw-a"]);
    assert_eq!(first.owned.len(), 1);
    assert_eq!(first.owned[0].entry.as_ref().map(|e| e.id.as_str()), Some("gw-a"));

    // The gateway now offers gw-b instead of gw-a: ours is swapped, theirs stays first.
    let second = merge(
        TemplateFormat::Yaml,
        Some(&first.contents),
        "models:\n  - name: gw-b\n    provider: openai\n",
        &first.owned,
        &k,
    )
    .unwrap();
    assert_eq!(yaml_names(&second.contents, "models"), ["local-llama", "gw-b"]);
    assert!(second.kept_edited.is_empty());
    // Same render again changes nothing.
    let third = merge(
        TemplateFormat::Yaml,
        Some(&second.contents),
        "models:\n  - name: gw-b\n    provider: openai\n",
        &second.owned,
        &k,
    )
    .unwrap();
    assert_eq!(second.contents, third.contents);
}

/// Aider's `set-env`: an entry is a `NAME=value` string identified by its
/// name, so ours replaces the user's entry for that name, their other
/// entries stay, and one the render dropped goes while unedited.
#[test]
fn yaml_string_entries_merge_by_the_name_before_the_equals_sign() {
    let k = keyed(&[("/set-env", streamscope_client_templates::STRING_ENTRIES)]);
    let env = |contents: &str| -> Vec<String> {
        let v: yaml_serde::Value = yaml_serde::from_str(contents).unwrap();
        v["set-env"]
            .as_sequence()
            .map(|s| s.iter().map(|e| e.as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    };
    let existing = "set-env:\n  - AWS_REGION=eu-west-1\n  - ANTHROPIC_API_BASE=https://old\n";
    let first = merge(TemplateFormat::Yaml, Some(existing), "set-env:\n  - ANTHROPIC_API_BASE=https://gw\n", &[], &k)
        .unwrap();
    assert_eq!(env(&first.contents), ["AWS_REGION=eu-west-1", "ANTHROPIC_API_BASE=https://gw"]);

    let second = merge(TemplateFormat::Yaml, Some(&first.contents), "model: x\n", &first.owned, &k).unwrap();
    assert_eq!(env(&second.contents), ["AWS_REGION=eu-west-1"]);

    // A single string the user wrote is their one entry, kept beside ours;
    // a spaced name is the same variable.
    let out = merge(TemplateFormat::Yaml, Some("set-env: AWS_REGION=eu-west-1\n"), "set-env:\n  - A=1\n", &[], &k)
        .unwrap();
    assert_eq!(env(&out.contents), ["AWS_REGION=eu-west-1", "A=1"]);
    let out = merge(TemplateFormat::Yaml, Some("set-env:\n  - A = 0\n"), "set-env:\n  - A=1\n", &[], &k).unwrap();
    assert_eq!(env(&out.contents), ["A=1"]);
}

/// The same mode in JSON, where an entry with no `=` is its own name.
#[test]
fn json_string_entries_without_an_equals_sign_are_their_own_name() {
    let k = keyed(&[("/p", streamscope_client_templates::STRING_ENTRIES)]);
    let out = merge(TemplateFormat::Json, Some(r#"{"p": ["mine"]}"#), r#"{"p": ["gw"]}"#, &[], &k).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(v["p"], serde_json::json!(["mine", "gw"]));
}

fn leaf(path: &str) -> EntryRoot {
    EntryRoot { path: path.to_string(), entry: None }
}

fn entry(path: &str, key: &str, id: &str) -> EntryRoot {
    EntryRoot { path: path.to_string(), entry: Some(OwnedEntry { key: key.to_string(), id: id.to_string() }) }
}

/// A developer turns a server on by taking it out of the list of servers
/// we rendered off (`mcp.excluded`): the next write does not put it back,
/// and says so — while the server's own definition is in the file as we
/// wrote it. A file deleted, or reset to one without the server, is
/// written as the render says: the server comes back off. Controls: an
/// entry that is not held is put back; one still as we wrote it follows
/// the render; the first write (nothing recorded) writes it.
#[test]
fn a_held_list_entry_the_developer_took_out_is_not_put_back() {
    let k = keyed(&[("/off", streamscope_client_templates::STRING_ENTRIES)]);
    let held = [Held {
        state: entry("/off", streamscope_client_templates::STRING_ENTRIES, "mcp1"),
        member: None,
        anchors: vec![leaf("/servers/mcp1/url")],
        anchored_elsewhere: false,
    }];
    let render = r#"{"servers": {"mcp1": {"url": "u"}}, "off": ["mcp1"]}"#;
    let off = |text: &str| -> serde_json::Value { serde_json::from_str::<serde_json::Value>(text).unwrap()["off"].clone() };
    let first = merge_holding(TemplateFormat::Json, Some(r#"{"off": ["mine"]}"#), render, &[], &k, &[], &held).unwrap();
    assert_eq!(off(&first.contents), serde_json::json!(["mine", "mcp1"]), "first write: nothing recorded, so it is written");

    let taken_out = r#"{"servers": {"mcp1": {"url": "u"}}, "off": ["mine"]}"#;
    let again = merge_holding(TemplateFormat::Json, Some(taken_out), render, &first.owned, &k, &[], &held).unwrap();
    assert_eq!(off(&again.contents), serde_json::json!(["mine"]), "{}", again.contents);
    assert!(again.kept_edited.iter().any(|p| p.contains("mcp1")), "{:?}", again.kept_edited);
    let third = merge_holding(TemplateFormat::Json, Some(&again.contents), render, &again.owned, &k, &[], &held).unwrap();
    assert_eq!(off(&third.contents), serde_json::json!(["mine"]), "{}", third.contents);

    // The file deleted, or reset to one without the server: the render stands.
    for reset in [None, Some(r#"{"off": ["mine"]}"#), Some(r#"{"servers": {"mcp1": {"url": "theirs"}}, "off": []}"#)] {
        let out = merge_holding(TemplateFormat::Json, reset, render, &again.owned, &k, &[], &held).unwrap();
        assert!(off(&out.contents).as_array().unwrap().iter().any(|s| s == "mcp1"), "{reset:?}: {}", out.contents);
    }
    // Not held: put back, as every keyed entry is.
    let unheld = merge(TemplateFormat::Json, Some(taken_out), render, &first.owned, &k).unwrap();
    assert_eq!(off(&unheld.contents), serde_json::json!(["mine", "mcp1"]));
    // Held, and still as we wrote it: the render stands.
    let kept = merge_holding(TemplateFormat::Json, Some(&first.contents), render, &first.owned, &k, &[], &held).unwrap();
    assert_eq!(kept.contents, first.contents);
    assert!(kept.kept_edited.is_empty(), "{:?}", kept.kept_edited);
}

/// The member form, in every format: a developer who flips the off
/// member we wrote, or deletes it, keeps their choice on the next write
/// and the one after, while the server's definition is in the file as
/// we wrote it. The file deleted, or the server's definition gone or
/// changed, the render's value is written. Controls: a held member still
/// as we wrote it follows the render; one that is not held is
/// overwritten as before.
#[test]
fn a_held_state_member_the_developer_changed_stays_in_every_format() {
    type Read = fn(&str) -> Option<String>;
    let json_read: Read = |s| serde_json::from_str::<serde_json::Value>(s).unwrap().pointer("/mcp/fs/disabled").map(|v| v.to_string());
    let yaml_read: Read = |s| {
        let v: yaml_serde::Value = yaml_serde::from_str(s).unwrap();
        v.get("extensions").and_then(|e| e.get("fs")).and_then(|e| e.get("enabled")).map(|v| format!("{v:?}"))
    };
    let toml_read: Read = |s| {
        let v: ::toml::Table = s.parse().unwrap();
        v.get("mcp_servers").and_then(|m| m.get("fs")).and_then(|m| m.get("enabled")).map(|v| v.to_string())
    };
    // (format, state, anchor, render off, flipped, deleted, definition gone, read)
    type Case<'a> = (TemplateFormat, &'a str, &'a str, &'a str, &'a str, &'a str, &'a str, Read);
    let cases: Vec<Case> = vec![
        (
            TemplateFormat::Json,
            "/mcp/fs/disabled",
            "/mcp/fs/url",
            r#"{"mcp": {"fs": {"url": "u", "disabled": true}}}"#,
            r#"{"mcp": {"fs": {"url": "u", "disabled": false}}}"#,
            r#"{"mcp": {"fs": {"url": "u"}}}"#,
            r#"{"mcp": {"fs": {"url": "elsewhere", "disabled": false}}}"#,
            json_read,
        ),
        (
            TemplateFormat::Yaml,
            "/extensions/fs/enabled",
            "/extensions/fs/uri",
            "extensions:\n  fs:\n    enabled: false\n    uri: u\n",
            "extensions:\n  fs:\n    enabled: true\n    uri: u\n",
            "extensions:\n  fs:\n    uri: u\n",
            "extensions:\n  other: {}\n",
            yaml_read,
        ),
        (
            TemplateFormat::Toml,
            "mcp_servers.fs.enabled",
            "mcp_servers.fs.url",
            "[mcp_servers.fs]\nurl = \"u\"\nenabled = false\n",
            "[mcp_servers.fs]\nurl = \"u\"\nenabled = true\n",
            "[mcp_servers.fs]\nurl = \"u\"\n",
            "[mcp_servers.fs]\nenabled = true\n",
            toml_read,
        ),
    ];
    for (format, path, anchor, off, flipped, deleted, gone, read) in cases {
        let held = [Held { state: leaf(path), member: None, anchors: vec![leaf(anchor)], anchored_elsewhere: false }];
        let first = merge_holding(format, None, off, &[], &NONE, &[], &held).unwrap();
        let ours = read(&first.contents);
        assert!(ours.is_some(), "{format:?}: {}", first.contents);
        for developer in [flipped, deleted] {
            let want = read(developer);
            let again = merge_holding(format, Some(developer), off, &first.owned, &NONE, &[], &held).unwrap();
            assert_eq!(read(&again.contents), want, "{format:?}: {}", again.contents);
            assert_eq!(again.kept_edited, vec![path.to_string()], "{format:?}");
            let third = merge_holding(format, Some(&again.contents), off, &again.owned, &NONE, &[], &held).unwrap();
            assert_eq!(read(&third.contents), want, "{format:?} third write: {}", third.contents);
            // Not held: the render overwrites it, as any leaf.
            let unheld = merge(format, Some(developer), off, &first.owned, &NONE).unwrap();
            assert_eq!(read(&unheld.contents), ours, "{format:?}: {}", unheld.contents);
        }
        // The file deleted, or the server's definition not ours: the render stands.
        for reset in [None, Some(gone)] {
            let out = merge_holding(format, reset, off, &first.owned, &NONE, &[], &held).unwrap();
            assert_eq!(read(&out.contents), ours, "{format:?} {reset:?}: {}", out.contents);
        }
        // Still as we wrote it: the render stands.
        let same = merge_holding(format, Some(&first.contents), off, &first.owned, &NONE, &[], &held).unwrap();
        assert_eq!(read(&same.contents), ours, "{format:?}");
        assert!(same.kept_edited.is_empty(), "{format:?}: {:?}", same.kept_edited);
    }
}

/// A keyed entry that defines a server and carries its state in one
/// member (Mistral Vibe's `[[mcp_servers]]` entry and its `disabled`):
/// the entry follows the render — a new URL reaches it — and only the
/// member the developer flipped or deleted is kept. Controls: untouched,
/// the render stands whole (a flag turning it off writes the member);
/// the entry deleted, the render puts it back as it says; not held, the
/// member is overwritten.
#[test]
fn a_held_member_of_a_keyed_entry_stays_and_the_rest_follows_the_render() {
    let k = keyed(&[("/mcp_servers", "name")]);
    let held = [Held { state: entry("mcp_servers", "name", "fs"), member: Some("disabled".into()), anchors: vec![], anchored_elsewhere: false }];
    let render = |url: &str, off: bool| {
        format!("[[mcp_servers]]\nname = \"fs\"\n{}url = \"{url}\"\n", if off { "disabled = true\n" } else { "" })
    };
    let disabled = |text: &str| -> Option<bool> {
        let v: ::toml::Table = text.parse().unwrap();
        v["mcp_servers"].as_array().unwrap()[0].get("disabled").and_then(|d| d.as_bool())
    };
    let url = |text: &str| -> String {
        let v: ::toml::Table = text.parse().unwrap();
        v["mcp_servers"].as_array().unwrap()[0]["url"].as_str().unwrap().to_string()
    };
    let first = merge_holding(TemplateFormat::Toml, None, &render("u1", true), &[], &k, &[], &held).unwrap();
    assert_eq!(disabled(&first.contents), Some(true));
    let flipped = first.contents.replace("disabled = true", "disabled = false");
    let deleted = first.contents.replace("disabled = true\n", "");
    for (developer, want) in [(&flipped, Some(false)), (&deleted, None)] {
        // Our URL changes in the same write: it is applied, the member kept.
        let again = merge_holding(TemplateFormat::Toml, Some(developer), &render("u2", true), &first.owned, &k, &[], &held).unwrap();
        assert_eq!((disabled(&again.contents), url(&again.contents).as_str()), (want, "u2"), "{}", again.contents);
        assert_eq!(again.kept_edited.len(), 1, "{:?}", again.kept_edited);
        let third = merge_holding(TemplateFormat::Toml, Some(&again.contents), &render("u2", true), &again.owned, &k, &[], &held).unwrap();
        assert_eq!(disabled(&third.contents), want, "{}", third.contents);
        // Not held: the render's member.
        let unheld = merge(TemplateFormat::Toml, Some(developer), &render("u2", true), &first.owned, &k).unwrap();
        assert_eq!(disabled(&unheld.contents), Some(true), "{}", unheld.contents);
    }
    // Untouched: the render stands whole, URL and state alike.
    let same = merge_holding(TemplateFormat::Toml, Some(&first.contents), &render("u2", false), &first.owned, &k, &[], &held).unwrap();
    assert_eq!((disabled(&same.contents), url(&same.contents).as_str()), (None, "u2"), "{}", same.contents);
    let on = merge_holding(TemplateFormat::Toml, None, &render("u1", false), &[], &k, &[], &held).unwrap();
    let turned_off = merge_holding(TemplateFormat::Toml, Some(&on.contents), &render("u1", true), &on.owned, &k, &[], &held).unwrap();
    assert_eq!(disabled(&turned_off.contents), Some(true), "{}", turned_off.contents);
    // The entry deleted: the render puts it back as it says.
    let gone = merge_holding(TemplateFormat::Toml, Some(""), &render("u2", true), &first.owned, &k, &[], &held).unwrap();
    assert_eq!(disabled(&gone.contents), Some(true), "{}", gone.contents);
    // JSON and YAML entries take a member back where the render has it.
    for format in [TemplateFormat::Json, TemplateFormat::Yaml] {
        let k = keyed(&[("/s", "name")]);
        let held = [Held { state: entry("/s", "name", "fs"), member: Some("disabled".into()), anchors: vec![], anchored_elsewhere: false }];
        let (r1, r2, dev) = match format {
            TemplateFormat::Json => (
                r#"{"s": [{"name": "fs", "disabled": true, "url": "u1"}]}"#,
                r#"{"s": [{"name": "fs", "disabled": true, "url": "u2"}]}"#,
                r#"{"s": [{"name": "fs", "url": "u1"}]}"#,
            ),
            _ => (
                "s:\n  - name: fs\n    disabled: true\n    url: u1\n",
                "s:\n  - name: fs\n    disabled: true\n    url: u2\n",
                "s:\n  - name: fs\n    url: u1\n",
            ),
        };
        let first = merge_holding(format, None, r1, &[], &k, &[], &held).unwrap();
        let out = merge_holding(format, Some(dev), r2, &first.owned, &k, &[], &held).unwrap();
        let v: serde_json::Value = match format {
            TemplateFormat::Json => serde_json::from_str(&out.contents).unwrap(),
            _ => serde_json::to_value(yaml_serde::from_str::<yaml_serde::Value>(&out.contents).unwrap()).unwrap(),
        };
        assert_eq!(v["s"][0], serde_json::json!({"name": "fs", "url": "u2"}), "{format:?}: {}", out.contents);
    }
}

/// The render is authoritative for an entry of ours: a field it stopped
/// rendering goes (a capability the model lost), and so does one the user
/// added. An entry edited SINCE the last write is kept when the render
/// drops it, and named in the warning.
#[test]
fn yaml_keyed_entry_is_replaced_by_the_render_and_kept_if_edited_when_dropped() {
    let k = keyed(&[("/models", "name")]);
    let first = merge(
        TemplateFormat::Yaml,
        None,
        "models:\n  - name: gw-a\n    capabilities:\n      - image_input\n",
        &[],
        &k,
    )
    .unwrap();
    let updated = merge(TemplateFormat::Yaml, Some(&first.contents), "models:\n  - name: gw-a\n    provider: openai\n", &first.owned, &k)
        .unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&updated.contents).unwrap();
    assert!(v["models"][0].get("capabilities").is_none(), "a field the render dropped stayed: {v:?}");
    assert_eq!(v["models"][0]["provider"], "openai");

    let mut doc = v;
    doc["models"][0]["temperature"] = yaml_serde::Value::from(0.2);
    let edited = yaml_serde::to_string(&doc).unwrap();
    let dropped = merge(TemplateFormat::Yaml, Some(&edited), "name: x\n", &updated.owned, &k).unwrap();
    assert_eq!(yaml_names(&dropped.contents, "models"), ["gw-a"]);
    assert_eq!(dropped.kept_edited, vec!["/models[name=gw-a]".to_string()]);
}

/// A template that stops keying an array but still renders it owns the
/// array whole again: what it just wrote is not removed as a leftover.
#[test]
fn an_array_no_longer_keyed_but_still_rendered_is_written_whole() {
    let k = keyed(&[("/models", "name")]);
    let rendered = "models:\n  - name: gw-a\n";
    let first = merge(TemplateFormat::Yaml, None, rendered, &[], &k).unwrap();
    let second = merge(TemplateFormat::Yaml, Some(&first.contents), rendered, &first.owned, &NONE).unwrap();
    assert_eq!(yaml_names(&second.contents, "models"), ["gw-a"]);
    assert!(second.owned.iter().any(|o| o.path == "/models" && o.entry.is_none()));
}

/// Only the identity field changed: the render's entries are written once,
/// under the new field, not written and then removed as the old field's.
#[test]
fn changing_the_identity_field_keeps_the_rendered_entries() {
    let rendered = "models:\n  - name: gw-a\n    id: a\n";
    let first = merge(TemplateFormat::Yaml, Some("models:\n  - name: mine\n"), rendered, &[], &keyed(&[("/models", "name")]))
        .unwrap();
    let second =
        merge(TemplateFormat::Yaml, Some(&first.contents), rendered, &first.owned, &keyed(&[("/models", "id")])).unwrap();
    assert_eq!(yaml_names(&second.contents, "models"), ["mine", "gw-a"]);
    assert!(second.owned.iter().all(|o| o.entry.as_ref().is_none_or(|e| e.key == "id")));
}

/// A numeric-looking alias parses as a number: it still identifies its entry.
#[test]
fn a_numeric_identity_still_identifies_its_entry() {
    let k = keyed(&[("/models", "name")]);
    let first = merge(TemplateFormat::Yaml, Some("models:\n  - name: mine\n"), "models:\n  - name: 42\n", &[], &k).unwrap();
    let second = merge(TemplateFormat::Yaml, Some(&first.contents), "models:\n  - name: 3.5\n", &first.owned, &k).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&second.contents).unwrap();
    let names: Vec<String> =
        v["models"].as_sequence().unwrap().iter().map(|e| yaml_serde::to_string(&e["name"]).unwrap().trim().to_string()).collect();
    assert_eq!(names, ["mine", "3.5"]);
}

/// The render stops carrying the array (no MCP server selected any more):
/// ours go, the user's stay, and an array that only held ours is removed.
#[test]
fn yaml_keyed_sequence_left_empty_by_the_render_removes_only_ours() {
    let k = keyed(&[("/mcpServers", "name")]);
    let first = merge(TemplateFormat::Yaml, Some("mcpServers:\n  - name: mine\n"), "mcpServers:\n  - name: web\n", &[], &k)
        .unwrap();
    let second = merge(TemplateFormat::Yaml, Some(&first.contents), "name: x\n", &first.owned, &k).unwrap();
    assert_eq!(yaml_names(&second.contents, "mcpServers"), ["mine"]);

    let only_ours = merge(TemplateFormat::Yaml, None, "mcpServers:\n  - name: web\n", &[], &k).unwrap();
    let gone = merge(TemplateFormat::Yaml, Some(&only_ours.contents), "name: x\n", &only_ours.owned, &k).unwrap();
    let v: yaml_serde::Value = yaml_serde::from_str(&gone.contents).unwrap();
    assert!(v.get("mcpServers").is_none(), "an emptied array should go: {v:?}");
}

/// A manifest written while the array was still one owned leaf recorded
/// the whole array. Unedited since, every entry in it is ours; edited, the
/// user's cannot be told from ours, so nothing is removed.
#[test]
fn a_whole_array_record_from_an_older_manifest_is_settled_by_entry() {
    let k = keyed(&[("/models", "name")]);
    let old = merge(TemplateFormat::Yaml, None, "models:\n  - name: gw-a\n  - name: gw-b\n", &[], &NONE).unwrap();
    assert_eq!(old.owned.len(), 1, "the old rule records the array as one leaf");
    assert!(old.owned[0].entry.is_none());

    let unedited = merge(TemplateFormat::Yaml, Some(&old.contents), "models:\n  - name: gw-b\n", &old.owned, &k).unwrap();
    assert_eq!(yaml_names(&unedited.contents, "models"), ["gw-b"]);
    assert!(unedited.kept_edited.is_empty());
    assert!(unedited.owned.iter().all(|o| o.entry.is_some()));

    let mut doc: yaml_serde::Value = yaml_serde::from_str(&old.contents).unwrap();
    let mine: yaml_serde::Value = yaml_serde::from_str("name: mine").unwrap();
    doc["models"].as_sequence_mut().unwrap().push(mine);
    let edited = yaml_serde::to_string(&doc).unwrap();
    let kept = merge(TemplateFormat::Yaml, Some(&edited), "models:\n  - name: gw-b\n", &old.owned, &k).unwrap();
    assert_eq!(yaml_names(&kept.contents, "models"), ["gw-a", "gw-b", "mine"]);
    assert_eq!(kept.kept_edited, vec!["/models".to_string()]);
}

/// The template writing a file stops keying an array — Continue switched
/// from its combined template to MCP-only. Our entries there are still
/// ours: removed while unedited, never left behind untracked.
#[test]
fn entries_of_an_array_the_template_stopped_keying_are_still_removed() {
    let both = keyed(&[("/models", "name"), ("/mcpServers", "name")]);
    let mcp_only = keyed(&[("/mcpServers", "name")]);
    let existing = "models:\n  - name: mine\n";
    let first = merge(
        TemplateFormat::Yaml,
        Some(existing),
        "models:\n  - name: gw-a\nmcpServers:\n  - name: web\n",
        &[],
        &both,
    )
    .unwrap();
    assert_eq!(yaml_names(&first.contents, "models"), ["mine", "gw-a"]);

    let second =
        merge(TemplateFormat::Yaml, Some(&first.contents), "mcpServers:\n  - name: web\n", &first.owned, &mcp_only)
            .unwrap();
    assert_eq!(yaml_names(&second.contents, "models"), ["mine"]);
    assert_eq!(yaml_names(&second.contents, "mcpServers"), ["web"]);
    assert!(second.owned.iter().all(|o| o.path != "/models"), "{:?}", second.owned);

    // Same with no keyed array declared at all, and for TOML.
    let toml_first =
        merge(TemplateFormat::Toml, None, "[[models]]\nname = \"gw-a\"\n", &[], &keyed(&[("/models", "name")])).unwrap();
    let toml_second = merge(TemplateFormat::Toml, Some(&toml_first.contents), "a = 1\n", &toml_first.owned, &NONE).unwrap();
    assert!(!toml_second.contents.contains("gw-a"), "{}", toml_second.contents);
}

#[test]
fn a_keyed_render_without_unique_string_identities_is_refused() {
    let k = keyed(&[("/models", "name")]);
    let dup = merge(TemplateFormat::Yaml, None, "models:\n  - name: a\n  - name: a\n", &[], &k);
    assert!(dup.is_err_and(|e| e.to_string().contains("share")));
    let missing = merge(TemplateFormat::Yaml, None, "models:\n  - provider: x\n", &[], &k);
    assert!(missing.is_err_and(|e| e.to_string().contains("to identify it by")));
    let not_array = merge(TemplateFormat::Json, None, r#"{"models": {"a": 1}}"#, &[], &k);
    assert!(not_array.is_err());
}

#[test]
fn json_keyed_array_keeps_the_users_entries_and_sentinels() {
    let k = keyed(&[("/servers", "name")]);
    let existing = r#"{"servers": [{"name": "mine", "url": "u"}]}"#;
    let rendered = r#"{"servers": [{"name": "gw", "key": "<paste-your-upstream-api-key-here>"}]}"#;
    let first = merge(TemplateFormat::Json, Some(existing), rendered, &[], &k).unwrap();
    let pasted = first.contents.replace("<paste-your-upstream-api-key-here>", "sk-real");
    let second = merge(TemplateFormat::Json, Some(&pasted), rendered, &first.owned, &k).unwrap();
    let v: serde_json::Value = serde_json::from_str(&second.contents).unwrap();
    assert_eq!(v["servers"][0]["name"], "mine");
    assert_eq!(v["servers"][1]["key"], "sk-real", "a filled paste sentinel survives: {v}");
}

/// Vibe's `[[providers]]` + `[[models]]`: the user's own provider and model
/// survive, their comment too, and a re-run is byte-identical.
#[test]
fn toml_keyed_arrays_of_tables_keep_the_users_entries() {
    let k = keyed(&[("/providers", "name"), ("/models", "name")]);
    let existing = "active_model = \"mine\"\n\n# my own provider\n[[providers]]\nname = \"local\"\napi_base = \"http://localhost\"\n\n[[models]]\nname = \"mine\"\nprovider = \"local\"\n";
    let rendered = "active_model = \"gw-a\"\n\n[[providers]]\nname = \"streamscope\"\napi_base = \"https://gw\"\n\n[[models]]\nname = \"gw-a\"\nprovider = \"streamscope\"\n";
    let first = merge(TemplateFormat::Toml, Some(existing), rendered, &[], &k).unwrap();
    let names = |key: &str, contents: &str| -> Vec<String> {
        let doc: toml_edit::DocumentMut = contents.parse().unwrap();
        doc[key]
            .as_array_of_tables()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names("providers", &first.contents), ["local", "streamscope"]);
    assert_eq!(names("models", &first.contents), ["mine", "gw-a"]);
    assert!(first.contents.contains("# my own provider"), "{}", first.contents);
    assert!(first
        .owned
        .iter()
        .any(|o| o.path == "providers" && o.entry.as_ref().is_some_and(|e| e.id == "streamscope")));

    let again = merge(TemplateFormat::Toml, Some(&first.contents), rendered, &first.owned, &k).unwrap();
    assert_eq!(first.contents, again.contents);
    assert!(again.kept_edited.is_empty());

    let swapped = rendered.replace("gw-a", "gw-b");
    let second = merge(TemplateFormat::Toml, Some(&first.contents), &swapped, &first.owned, &k).unwrap();
    assert_eq!(names("models", &second.contents), ["mine", "gw-b"]);
    assert!(second.kept_edited.is_empty(), "{:?}", second.kept_edited);
}

/// A user who wrote the array inline keeps that layout and its comment.
#[test]
fn toml_keyed_inline_array_stays_inline() {
    let k = keyed(&[("/providers", "name")]);
    let existing = "providers = [{ name = \"local\", api_base = \"http://localhost\" }] # mine\n";
    let out = merge(TemplateFormat::Toml, Some(existing), "[[providers]]\nname = \"streamscope\"\n", &[], &k).unwrap();
    assert!(out.contents.starts_with("providers = ["), "{}", out.contents);
    assert!(out.contents.contains("# mine"), "{}", out.contents);
    assert!(!out.contents.contains("[[providers]]"), "{}", out.contents);
    let doc: toml_edit::DocumentMut = out.contents.parse().unwrap();
    let names: Vec<&str> =
        doc["providers"].as_array().unwrap().iter().map(|v| v.as_inline_table().unwrap()["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["local", "streamscope"]);
}

#[test]
fn toml_keyed_array_of_ours_alone_is_removed_with_its_last_entry() {
    let k = keyed(&[("/providers", "name")]);
    let first = merge(TemplateFormat::Toml, None, "[[providers]]\nname = \"streamscope\"\n", &[], &k).unwrap();
    let second = merge(TemplateFormat::Toml, Some(&first.contents), "other = 1\n", &first.owned, &k).unwrap();
    assert!(!second.contents.contains("providers"), "{}", second.contents);
    assert!(second.contents.contains("other = 1"));
}

#[test]
fn owned_leaf_hash_matches_written_value() {
    let out = merge(TemplateFormat::Json, None, r#"{"k": "v"}"#, &[], &NONE).unwrap();
    assert_eq!(out.owned[0].path, "/k");
    assert_eq!(out.owned[0].value_hash, sha256_hex(b"\"v\""));
}
