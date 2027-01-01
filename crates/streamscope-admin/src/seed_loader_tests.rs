use super::*;

#[test]
fn parse_yaml_list_basic() {
    assert_eq!(
        parse_yaml_list("[session, session_cluster]"),
        vec!["session", "session_cluster"]
    );
}

#[test]
fn parse_yaml_list_empty() {
    assert!(parse_yaml_list("[]").is_empty());
}

#[test]
fn split_frontmatter_basic() {
    let content = "---\nkey: value\n---\nbody text";
    let (fm, body) = split_frontmatter(content).unwrap();
    assert_eq!(fm, "key: value");
    assert_eq!(body, "body text");
}

#[test]
fn split_frontmatter_no_delimiters() {
    assert!(split_frontmatter("no frontmatter here").is_none());
}

#[test]
fn parse_expert_frontmatter_valid() {
    let content = "\
---
axis: security
description: Detects threats
input_types: [session, session_cluster]
output_types: [alert, session_label]
---

You are a security expert.";
    let expert = parse_expert_frontmatter(content).unwrap();
    assert_eq!(expert.axis, "security");
    assert_eq!(expert.description, "Detects threats");
    assert_eq!(expert.input_types, vec!["session", "session_cluster"]);
    assert_eq!(expert.output_types, vec!["alert", "session_label"]);
    assert!(expert.raw_prompt.contains("You are a security expert."));
}

/// A ready-made question is one an administrator could have written.
#[test]
fn each_seeded_question_is_one_the_console_would_take() {
    let seeds: Vec<QuestionSeed> = serde_json::from_str(include_str!("../../../seeds/guardrail/questions.json")).unwrap();
    assert!(!seeds.is_empty());
    for q in seeds {
        let body = serde_json::json!({
            "name": q.name,
            "question": { "instructions": q.instructions, "answer": { "type": "noul", "problem_from": q.problem_from } },
        });
        crate::routes::detectors::would_take(body).unwrap_or_else(|e| panic!("{}: {}", q.name, e.message));
    }
}

#[test]
fn parse_snippet_frontmatter_valid() {
    let content = "\
---
key: session
label: Session Analysis
---

## Session Analysis

Content here.";
    let snippet = parse_snippet_frontmatter(content).unwrap();
    assert_eq!(snippet.key, "session");
    assert_eq!(snippet.label, "Session Analysis");
    assert!(snippet.content.contains("## Session Analysis"));
}

#[test]
fn parse_script_valid() {
    let raw = r#"# name = "test_script"
# description = "A test"
# phase = "request"
# scope = "global"
# priority = 50

let x = 1;
"#;
    let script = parse_script(raw).unwrap();
    assert_eq!(script.name, "test_script");
    assert_eq!(script.description, "A test");
    assert_eq!(script.phase, "request");
    assert_eq!(script.scope, "global");
    assert_eq!(script.priority, 50);
    assert!(script.source.contains("let x = 1;"));
}

#[test]
fn parse_script_with_filters() {
    let raw = r#"# name = "filtered"
# description = "test"
# phase = "request"
# scope = "tools"
# model_filter = "claude-3"
# app_filter = "claude-code"
# trigger_regex = "@"
# match_mode = "span"

let y = 2;
"#;
    let script = parse_script(raw).unwrap();
    assert_eq!(script.model_filter.as_deref(), Some("claude-3"));
    assert_eq!(script.app_filter.as_deref(), Some("claude-code"));
    assert_eq!(script.trigger_regex.as_deref(), Some("@"));
    assert_eq!(script.match_mode.as_deref(), Some("span"));
}

#[test]
fn parse_script_missing_name() {
    let raw = "# description = \"no name\"\nlet x = 1;";
    assert!(parse_script(raw).is_none());
}

/// Every shipped script compiles, and keeps its own comments.
#[test]
fn the_shipped_scripts_load_and_compile() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../seeds/scripts");
    let mut names = Vec::new();
    for path in read_dir_sorted(std::path::Path::new(dir), "py") {
        let script = parse_script(&std::fs::read_to_string(&path).unwrap()).expect("a name");
        streamscope_core::scripting::ScriptEngine::new()
            .validate(&script.source)
            .unwrap_or_else(|e| panic!("{}: {e}", script.name));
        assert!(!script.source.contains("# name ="), "{}", script.name);
        names.push(script.name);
    }
    assert_eq!(names.len(), 9, "{names:?}");
}

/// The header holds the pattern as it is: a doubled backslash would match no address.
#[test]
fn the_email_scripts_find_an_email() {
    for name in ["email_anonymizer_request", "email_anonymizer_response"] {
        let path = format!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seeds/scripts/{}.py"), name);
        let script = parse_script(&std::fs::read_to_string(path).unwrap()).unwrap();
        let trigger = regex::Regex::new(script.trigger_regex.as_deref().unwrap()).unwrap();
        assert!(trigger.is_match("write to john@company.com today"), "{name}");
        assert!(!trigger.is_match("john at company"), "{name}");
        assert!(script.source.starts_with("# A span script"), "{name}: its comments are kept");
    }
}

// ─── Seed-consistency: merged panel prompts compose cleanly ───
//
// Assembles the REAL default pools' merged prompts from seeds/ and asserts
// the composition invariants: no cross-expert deference text, no solo
// identity openers, no duplicated boilerplate, every axis section present
// exactly once, snippet references resolvable, and output-channel mentions
// consistent with each axis's schema slice. Keeps future seed edits from
// silently reintroducing leak-inducing or contradictory panel text.

#[test]
fn every_seeded_list_parses_and_its_entries_are_canonical() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../seeds/destination_lists");
    let files = std::fs::read_dir(dir).expect("seed dir").count();
    let seeds = repo_seed_loader().load_destination_lists();
    assert_eq!(seeds.len(), files, "a seed file failed to load");
    let mut keys = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    for s in &seeds {
        assert!(keys.insert(s.key.clone()), "duplicate seed key {}", s.key);
        assert!(names.insert(s.name.clone()), "duplicate seed name {}", s.name);
        assert!(!s.entries.is_empty(), "{} has no entries", s.key);
        assert_eq!(crate::routes::destination_lists::canonical_entries(&s.entries).unwrap(), s.entries, "{}", s.key);
    }
    assert!(seeds.iter().any(|s| s.sandbox_default == Some(crate::routes::destination_lists::DestinationMode::Allow)));
    assert!(seeds.iter().any(|s| s.sandbox_default == Some(crate::routes::destination_lists::DestinationMode::Block)));
}

fn repo_seed_loader() -> SeedLoader {
    SeedLoader {
        base_dir: PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seeds")),
    }
}

/// The shipped MCP catalog parses, every document validates, and its seed
/// keys are unique (the upsert's conflict target).
#[test]
fn the_shipped_mcp_catalog_validates() {
    let entries = repo_seed_loader().load_mcp_catalog().expect("the shipped MCP catalog loads");
    assert!(!entries.is_empty());
    let mut keys = std::collections::HashSet::new();
    for e in &entries {
        assert!(keys.insert(e.source_name.clone()), "duplicate source_name {}", e.source_name);
    }
}

/// Every package offered gives a pinned command, but the one that needs an
/// argument only the administrator knows.
#[test]
fn the_shipped_local_servers_derive_a_pinned_command() {
    let entries = repo_seed_loader().load_mcp_catalog().expect("the shipped MCP catalog loads");
    let mut typed = Vec::new();
    let mut derived = 0;
    for e in entries.iter().filter(|e| e.source_name.starts_with("local:")) {
        let packages = e.server_json.packages.clone().unwrap_or_default();
        let packages: Vec<streamscope_core::mcp::local_server::PackageView> =
            serde_json::from_value(packages).unwrap_or_else(|err| panic!("{}: {err}", e.source_name));
        let [package] = packages.as_slice() else { panic!("{}: one package", e.source_name) };
        let start = streamscope_core::mcp::local_server::prefill(package);
        if start.underived.is_some() {
            typed.push(e.source_name.as_str());
            continue;
        }
        start.launch.validate().unwrap_or_else(|err| panic!("{}: {err}", e.source_name));
        derived += 1;
    }
    assert_eq!(typed, ["local:@azure-devops/mcp"]);
    assert!(derived >= 20, "{derived}");
}

#[test]
fn the_shipped_skills_read_and_one_that_does_not_fails_the_load() {
    let skills = repo_seed_loader().load_skills().expect("the shipped skills load");
    assert!(skills.len() >= 20);
    let mut keys = std::collections::HashSet::new();
    assert!(skills.iter().all(|s| keys.insert((&s.name, &s.source))), "the library's live name is unique");
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../seeds/skills/skills.json")).unwrap();
    for (from, to) in [("\"sha256:", "\"sha512:"), ("https://github.com/", "https://github.example/")] {
        assert!(parse_skills(&text.replacen(from, to, 1)).is_err(), "{to}");
    }
}

/// One entry that does not validate fails the whole load — never an empty
/// or partial catalog.
#[test]
fn an_invalid_mcp_catalog_entry_fails_the_load() {
    let good = r#"{"source_name": "a", "server_json": {"name": "io.x/a", "description": "A",
            "version": "1", "remotes": [{"type": "streamable-http", "url": "https://a.example/mcp"}]}}"#;
    let bad = r#"{"source_name": "b", "server_json": {"name": "no-slash", "description": "B",
            "version": "1", "remotes": [{"type": "streamable-http", "url": "https://b.example/mcp"}]}}"#;
    assert_eq!(parse_mcp_catalog(&format!("[{good}]")).map(|v| v.len()), Ok(1));
    assert!(parse_mcp_catalog(&format!("[{good}, {bad}]")).is_err());
    assert!(parse_mcp_catalog("{}").is_err());
}

/// The opening of each client's real system prompt (its latest release),
/// and the app the prompt tier must name from it. The negatives are prompts
/// that reach the gateway beside them: the gateway's own analysis agent, a
/// title-generation side request, a plain SDK caller.
const PROMPT_OPENINGS: &[(&str, Option<&str>)] = &[
    ("You are a general-purpose AI agent called goose, created by AAIF (Agentic AI Foundation). goose is being developed as an open-source software project.", Some("goose")),
    ("You are an agent in the Continue CLI. Given the user's prompt, you should use the tools available to you to answer the user's question.", Some("continue")),
    ("You are Mistral Vibe, an interactive coding agent.", Some("vibe")),
    ("You help users get complex tasks done. Act directly and proactively. Find relevant skills with the `skill` tool, discover additional tools with `search_tool_functions`, and call them using `run_typescript`.", Some("vibe")),
    ("You are a coding agent running in the Codex CLI, a terminal-based coding assistant. Codex CLI is an open source project led by OpenAI.", Some("codex")),
    ("You are Codex, based on GPT-5. You are running as a coding agent in the Codex CLI on a user's computer.", Some("codex")),
    ("You are Crush, a powerful AI Assistant that runs in the CLI. <critical_rules> These rules override everything else.", Some("crush")),
    ("You are Gemini CLI, an autonomous CLI agent specializing in software engineering tasks. You are currently operating in **YOLO** mode.", Some("gemini-cli")),
    ("You are Qwen Code, a non-interactive CLI agent developed by Alibaba Group, specializing in software engineering tasks.", Some("qwen-code")),
    // Aider, one opening per edit format (whole, diff, udiff, editor-diff,
    // editor-whole, architect, ask, context, help), then its weak-model calls.
    ("Act as an expert software developer.\nTake requests for changes to the supplied code.\nIf the request is ambiguous, ask questions.", Some("aider")),
    ("Act as an expert software developer.\nAlways use best practices when coding.\nRespect and use existing conventions, libraries, etc that are already present in the code base.\nReply in English.\n\nTake requests for changes to the supplied code.", Some("aider")),
    ("Act as an expert software developer.\nReply in English.\n\nAlways use best practices when coding.\nRespect and use existing conventions, libraries, etc that are already present in the code base.\n\nTake requests for changes to the supplied code.", Some("aider")),
    ("Act as an expert software developer who edits source code.\nReply in English.\n\nDescribe each change with a *SEARCH/REPLACE block* per the examples below.", Some("aider")),
    ("Act as an expert software developer and make changes to source code.\nReply in English.\n\nOutput a copy of each file that needs changes.", Some("aider")),
    ("Act as an expert architect engineer and provide direction to your editor engineer.\nStudy the change request and the current code.", Some("aider")),
    ("Act as an expert code analyst.\nAnswer questions about the supplied code.\nAlways reply to the user in English.", Some("aider")),
    ("Act as an expert code analyst.\nUnderstand the user's question or request, solely to determine ALL the existing sources files which will need to be modified.", Some("aider")),
    ("You are an expert on the AI coding tool called Aider.\nAnswer the user's questions about how to use aider.", Some("aider")),
    // Aider's weak-model calls: the commit message and the chat summary.
    ("You are an expert software engineer that generates concise, one-line Git commit messages based on the provided diffs.\nReview the provided context and diffs which are about to be committed to a git repo.", Some("aider")),
    ("*Briefly* summarize this partial conversation about programming.\nInclude less detail about older parts and more detail about the most recent messages.", Some("aider")),
    // A neighbour's generic opening is not Aider's.
    ("Act as an expert software developer.", None),
    // Open Code Review: its review, planning and connection-test tasks.
    ("## Role\nYou are a code review assistant. You are responsible for producing professional review feedback on pull requests before they are merged. The diffs show what changed; use context tools to read or search related code when needed.", Some("open-code-review")),
    ("You are an expert in code review task planning. You have access to a set of tools for retrieving relevant context about code changes, and your responsibility is to analyze those changes and produce a structured review plan.", Some("open-code-review")),
    ("## Role\nYou are open-code-review, a code review assistant developed by Alibaba, running in the user's command-line environment.", Some("open-code-review")),
    // A generic reviewer prompt is not Open Code Review's.
    ("You are a code reviewer.", None),
    // FreeHand: its agent prompt and the call that names a conversation.
    ("You are a coding agent. You run inside a minimal framework: one loop that sends this conversation to you, executes the tools you call, and appends their results.", Some("freehand")),
    ("You name conversations. Given the start of one, reply with a title for it and nothing else: at most six words, in the language the person writes in, without quotes, Markdown or a full stop. Do not call a tool.", Some("freehand")),
    // A generic coding-agent opening is not FreeHand's.
    ("You are a coding agent.", None),
    // Pi: the opening of its system prompt.
    ("You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.", Some("pi")),
    // A generic coding-assistant opening is not Pi's.
    ("You are a coding assistant.", None),
    ("You are opencode, an interactive CLI tool that helps users with software engineering tasks.", Some("opencode")),
    ("You are OpenCode, a coding agent that helps users with software engineering tasks.", Some("opencode")),
    ("You are OpenCode, an interactive general AI agent running on a user's computer.", Some("opencode")),
    ("x-anthropic-billing-header: cc_version=2.1.278.027; cc_entrypoint=sdk-cli; You are a Claude agent, built on Anthropic's Claude Agent SDK.", None),
    ("You are the `tool_policy` analysis expert. Confine your entire answer to this axis; ignore concerns that belong to other analysis dimensions.", None),
    ("Generate a short title (four words or less) for this conversation. Title what the work is ABOUT, not the mechanical activity.", None),
    ("You are a title generator. You output ONLY a thread title. Nothing else.", None),
    ("You are a helpful assistant.", None),
];

/// User-Agents the clients really send, read off their requests, each with
/// the app the seeded registry must name for it (`None`: a generic client
/// library no app owns — Open Code Review's MCP client is Go's own).
const USER_AGENTS: &[(&str, Option<&str>)] = &[
    ("open-code-review/1.13.9", Some("open-code-review")),
    ("opencode/latest/2.2.5/cli", Some("opencode")),
    ("freehand/0.1.3", Some("freehand")),
    // Pi's own User-Agent names no app: `pi/` is in every `…api/` token
    // (`billing-api/1.4`), so Pi is recognised by its system prompt.
    ("pi/1.8.0 (linux; node/v22.19.0; x64)", None),
    ("billing-api/1.4", None),
    ("Go-http-client/1.1", None),
    // FreeHand's Anthropic path: the SDK's own User-Agent, which no app owns.
    ("Anthropic/Python 1.17.0", None),
];

/// The seeded User-Agent patterns, folded as the proxy folds them, name
/// each client's real User-Agent — and a generic client library none.
#[test]
fn every_seeded_user_agent_pattern_names_its_client() {
    use streamscope_core::config::AppPattern;
    use streamscope_core::middleware::attribution::{extract_attribution, normalize_patterns};

    let patterns: Vec<AppPattern> = repo_seed_loader()
        .load_apps()
        .into_iter()
        .map(|a| AppPattern { ua_patterns: normalize_patterns(&a.ua_patterns, 1), app_id: a.id, ..Default::default() })
        .collect();
    for (ua, expected) in USER_AGENTS {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("user-agent", ua.parse().unwrap());
        let found = extract_attribution(&headers, uuid::Uuid::nil(), &patterns, false);
        assert_eq!(found.app_id.as_deref(), *expected, "User-Agent {ua}");
        assert_eq!(found.detection_method.as_deref(), expected.map(|_| "user_agent"), "User-Agent {ua}");
    }
}

/// A prompt pattern is tried against every request no header named, so a
/// useful one names its own client from that client's real prompt and
/// NOTHING else that reaches the gateway — one generic enough to occur in a
/// neighbour's prompt would take the neighbour's traffic. Every shipped
/// pattern must also be exercised here: one no opening matches has no
/// evidence behind it.
#[test]
fn every_seeded_prompt_pattern_names_only_its_own_client() {
    use streamscope_core::config::AppPattern;
    use streamscope_core::middleware::attribution::{
        MIN_PROMPT_PATTERN_CHARS, infer_app_from_system_prompt, normalize_patterns,
    };

    let apps = repo_seed_loader().load_apps();
    // Every seeded pattern survives the normalization the proxy applies —
    // one it would drop can never match.
    for app in &apps {
        assert_eq!(
            normalize_patterns(&app.prompt_patterns, MIN_PROMPT_PATTERN_CHARS).len(),
            app.prompt_patterns.len(),
            "{}: a seeded prompt pattern is dropped by the proxy's normalization",
            app.id
        );
    }
    let patterns: Vec<AppPattern> = apps
        .into_iter()
        .map(|a| AppPattern {
            prompt_patterns: normalize_patterns(&a.prompt_patterns, MIN_PROMPT_PATTERN_CHARS),
            app_id: a.id,
            ..Default::default()
        })
        .collect();
    assert!(patterns.iter().any(|a| !a.prompt_patterns.is_empty()), "no seeded prompt pattern");

    for (opening, expected) in PROMPT_OPENINGS {
        assert_eq!(
            infer_app_from_system_prompt(opening, &patterns).as_deref(),
            *expected,
            "prompt opening: {opening}"
        );
    }
    for app in &patterns {
        for p in &app.prompt_patterns {
            assert!(
                PROMPT_OPENINGS.iter().any(|(opening, expected)| {
                    *expected == Some(app.app_id.as_str()) && opening.to_ascii_lowercase().contains(p.as_str())
                }),
                "{}: prompt pattern {p:?} matches none of its client's real prompt openings",
                app.app_id
            );
        }
    }
}

// ── Seed stamp ──────────────────────────────────────────────────────────
//
// The stamp gates whether a tenant's startup reconcile runs at all, so a
// stamp that fails to change is a silent, permanent skip. These lock the
// encoding.

/// Build a throwaway seed tree. `name` keeps concurrent tests isolated —
/// they run in parallel in one process.
fn stamp_fixture(name: &str, files: &[(&str, &str)]) -> SeedLoader {
    let base = std::env::temp_dir().join(format!("ss-stamp-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&base);
    for (rel, body) in files {
        let path = base.join(rel);
        std::fs::create_dir_all(path.parent().expect("has parent")).expect("mkdir");
        std::fs::write(&path, body).expect("write");
    }
    SeedLoader { base_dir: base }
}

#[test]
fn stamp_is_deterministic_and_tracks_seed_bytes() {
    let a = stamp_fixture("bytes-a", &[("apps/one.json", "{\"id\":\"x\"}")]);
    let first = a.content_stamp().expect("stamp");
    assert_eq!(first, a.content_stamp().expect("stamp"), "not deterministic");

    let b = stamp_fixture("bytes-b", &[("apps/one.json", "{\"id\":\"y\"}")]);
    assert_ne!(first, b.content_stamp().expect("stamp"), "byte change must restamp");
}

#[test]
fn stamp_tracks_file_paths_not_just_contents() {
    // Renaming a seed file changes which builtin it defines, so identical
    // bytes at a different path must not hash the same.
    let a = stamp_fixture("path-a", &[("apps/alpha.json", "{}")]);
    let b = stamp_fixture("path-b", &[("apps/beta.json", "{}")]);
    assert_ne!(a.content_stamp().expect("stamp"), b.content_stamp().expect("stamp"));
}

#[test]
fn stamp_length_prefixing_defeats_concatenation_collisions() {
    // The two trees must feed the hasher the SAME byte stream once the
    // length prefixes are removed, or this proves nothing: `"apps/ab" +
    // "c"` and `"apps/a" + "bc"` both concatenate to `apps/abc`, so only
    // the prefixes keep them apart. Do not "tidy" these into `.json`
    // names — a fixed suffix between the moved character and the content
    // makes the streams differ anyway, and the test would then pass even
    // with the prefixing deleted.
    let a = stamp_fixture("collide-a", &[("apps/ab", "c")]);
    let b = stamp_fixture("collide-b", &[("apps/a", "bc")]);
    assert_ne!(
        a.content_stamp().expect("stamp"),
        b.content_stamp().expect("stamp"),
        "concatenation ambiguity — length prefixes are load-bearing"
    );
}

#[test]
fn stamp_is_none_when_the_tree_cannot_be_read() {
    // Must be None, never a stable value: the caller treats None as
    // "reconcile unconditionally". A stamp derived from an unreadable tree
    // would match across genuinely different seed sets and skip forever.
    let missing = SeedLoader {
        base_dir: std::env::temp_dir().join("ss-stamp-does-not-exist-zzz"),
    };
    assert!(missing.content_stamp().is_none());
}

/// The committed provider seed is the single root of provider data. This
/// binds it to the `Provider` discriminant (one row per concrete variant),
/// so a new enum variant or a mistyped/aliased seed key fails the build.
#[test]
fn provider_seed_consistency() {
    use std::collections::HashSet;
    use streamscope_core::config::model_map::Provider;
    use streamscope_core::config::upstream_transport::UpstreamTransport;

    let rows = repo_seed_loader().load_providers();
    assert!(!rows.is_empty(), "provider seed is empty");

    // Unique provider keys.
    let keys: HashSet<&str> = rows.iter().map(|r| r.provider.as_str()).collect();
    assert_eq!(keys.len(), rows.len(), "duplicate provider key in seed");

    // Unique FOLDED keys — the generated frontend module keys the icon map by
    // `provider` folded (lowercase, `_`/`-`/space stripped), so two rows that
    // fold equal (e.g. `x_ai` beside `xai`) would emit a duplicate TS object
    // key. Fail here, closer to the cause than a downstream svelte-check error.
    let folded: HashSet<String> = rows
        .iter()
        .map(|r| r.provider.to_lowercase().replace(['_', '-', ' '], ""))
        .collect();
    assert_eq!(folded.len(), rows.len(), "two provider keys fold to the same frontend key");

    // Field constraints per row.
    const VALID_FORMATS: &[&str] =
        &["chat_completions", "responses", "anthropic_messages", "google_gemini", "systemone"];
    // Rows checked under each half of the transport rule below — neither
    // half may hold vacuously.
    let (mut sign_in_rows, mut deployment_rows) = (0, 0);
    for r in &rows {
        assert!(!r.label.is_empty(), "{}: empty label", r.provider);
        assert!(!r.icon.is_empty(), "{}: empty icon", r.provider);
        assert!(
            VALID_FORMATS.contains(&r.default_api_format.as_str()),
            "{}: invalid default_api_format {:?}",
            r.provider,
            r.default_api_format
        );
        if let Some(f) = &r.byok_api_format {
            assert!(VALID_FORMATS.contains(&f.as_str()), "{}: invalid byok_api_format", r.provider);
        }
        // A transport says the endpoint is addressed some way other than the
        // canonical one, which only a deployment knows — so such a provider has no
        // fixed URL to ship and cannot be a built-in pass-through. Both halves are
        // asserted because a transport rewrites exactly the address `default_url`
        // states: the pair would describe an endpoint the provider does not serve.
        //
        // A sign-in transport is the opposite case: its backend is one vendor
        // service at a known address, and a server on it may ONLY be a
        // pass-through. Such a provider is a built-in pass-through, at a URL its
        // backend admits, speaking the backend's protocol.
        if let Some(name) = &r.default_transport {
            let transport = UpstreamTransport::ALL
                .into_iter()
                .find(|t| t.as_str() == name)
                .unwrap_or_else(|| panic!("{}: unknown default_transport {name:?}", r.provider));
            if let Some(backend) = transport.sign_in() {
                sign_in_rows += 1;
                assert!(
                    r.byok_builtin,
                    "{}: a provider on a sign-in transport must be byok_builtin",
                    r.provider
                );
                let url = r.default_url.as_deref().unwrap_or_else(|| {
                    panic!("{}: a provider on a sign-in transport needs its default_url", r.provider)
                });
                assert!(
                    backend.admits_url(url),
                    "{}: default_url {url} is not on the sign-in backend's hosts",
                    r.provider
                );
                assert!(
                    transport.allows_format(r.effective_byok_api_format()),
                    "{}: a sign-in pass-through must speak its backend's protocol",
                    r.provider
                );
            } else {
                deployment_rows += 1;
                assert!(
                    !r.byok_builtin,
                    "{}: a provider carrying default_transport cannot be byok_builtin",
                    r.provider
                );
                assert!(
                    r.default_url.is_none(),
                    "{}: a provider carrying default_transport must have null default_url",
                    r.provider
                );
            }
        }
        if r.byok_builtin {
            assert!(r.default_url.is_some(), "{}: byok needs default_url", r.provider);
            assert!(r.byok_display_name.is_some(), "{}: byok needs display name", r.provider);
            assert!(!r.icon_only, "{}: byok row can't be icon_only", r.provider);
        } else if !r.icon_only {
            // Self-hosted / no fixed host: URL must be absent (operator supplies it).
            assert!(r.default_url.is_none(), "{}: non-byok row must have null default_url", r.provider);
        }
        // A chat-endpoint-path override is a rooted path and only meaningful
        // for the `chat_completions` protocol (other protocols' paths are fixed).
        if let Some(path) = &r.chat_endpoint_path {
            assert!(path.starts_with('/'), "{}: chat_endpoint_path must start with '/': {path}", r.provider);
            assert_eq!(
                r.default_api_format, "chat_completions",
                "{}: chat_endpoint_path only applies to chat_completions", r.provider
            );
        }
    }

    assert!(sign_in_rows > 0, "no provider row exercises a sign-in transport");
    assert!(deployment_rows > 0, "no provider row exercises a deployment transport");

    // BYOK keys must be unique: byok_display_name is the (tenant_id, name)
    // downstream upsert key (a dup silently skips the second provider's
    // downstream + grant).
    let mut byok_names: HashSet<&str> = HashSet::new();
    for r in rows.iter().filter(|r| r.byok_builtin) {
        let name = r.byok_display_name.as_deref().unwrap();
        assert!(byok_names.insert(name), "duplicate byok_display_name: {name}");
        // Structural URL guard: the proxy appends the hardcoded protocol path
        // (`/v1/chat/completions`, …) to this base, so a byok base must be a real
        // https URL with a host (a malformed one would 404 the pass-through).
        // Doesn't validate that the remote path exists.
        let url = r.default_url.as_deref().unwrap();
        assert!(url.starts_with("https://"), "{}: byok default_url must be https: {url}", r.provider);
        let host = url.split("://").nth(1).and_then(|s| s.split('/').next()).unwrap_or("");
        assert!(!host.is_empty(), "{}: byok default_url has no host: {url}", r.provider);
    }

    // Every concrete `Provider` variant is covered by exactly one non-icon_only
    // row; exactly one row is the literal `custom`; every other Custom-mapped
    // row is an added SaaS (maps to Custom, key != "custom").
    const ENUM_PROVIDERS: &[&str] = &[
        "openai", "anthropic", "groq", "together", "fireworks", "deepseek", "mistral",
        "openrouter", "nvidia", "ollama", "vllm", "azure_openai", "aws_bedrock",
        "google_vertex", "google_gemini",
    ];
    for p in ENUM_PROVIDERS {
        assert!(
            !matches!(Provider::from_str_relaxed(p), Provider::Custom),
            "test list stale: {p} no longer a concrete variant"
        );
        let matched: Vec<&ProviderSeed> = rows
            .iter()
            .filter(|r| !r.icon_only && Provider::from_str_relaxed(&r.provider) == Provider::from_str_relaxed(p))
            .collect();
        assert_eq!(matched.len(), 1, "variant {p} must have exactly one seed row, found {}", matched.len());
    }
    let custom_rows: Vec<&ProviderSeed> =
        rows.iter().filter(|r| !r.icon_only && r.provider == "custom").collect();
    assert_eq!(custom_rows.len(), 1, "exactly one `custom` row required");
    // Every remaining non-icon_only row is an added OpenAI-compatible SaaS: it
    // maps to `Custom` (routes by its explicit format) and is not the literal
    // `custom`. A row that instead collided with a concrete variant's alias
    // would have been caught above as a second row for that variant.
    for r in rows.iter().filter(|r| {
        !r.icon_only && r.provider != "custom" && !ENUM_PROVIDERS.contains(&r.provider.as_str())
    }) {
        assert!(
            matches!(Provider::from_str_relaxed(&r.provider), Provider::Custom),
            "added provider {} must map to Custom (route by explicit format)",
            r.provider
        );
    }
}

fn seed_expert_to_expert(seed: &ExpertSeed) -> crate::agent::experts::Expert {
    let snippet_keys =
        crate::agent::experts::default_snippet_keys(&seed.input_types, &seed.output_types);
    crate::agent::experts::Expert {
        axis: seed.axis.clone(),
        description: Some(seed.description.clone()),
        prompt: String::new(),
        raw_prompt: seed.raw_prompt.clone(),
        input_types: seed.input_types.clone(),
        output_types: seed.output_types.clone(),
        model_override: None,
        color: None,
        snippet_keys,
    }
}

#[test]
fn seed_expert_bodies_carry_no_cross_expert_text() {
    let experts = repo_seed_loader().load_experts();
    assert!(experts.len() >= 7, "expected the 7 seeded experts, got {}", experts.len());

    let banned = [
        "another expert",
        "other experts",
        "owned by another",
        "defer to",
        "defers to",
    ];
    for e in &experts {
        let lower = e.raw_prompt.to_lowercase();
        for phrase in banned {
            assert!(
                !lower.contains(phrase),
                "{}: body contains banned cross-expert phrase {phrase:?}",
                e.axis
            );
        }
        // No solo identity opener — the panel preamble (or the generated
        // solo preamble) supplies the identity.
        let first_line = e
            .raw_prompt
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        assert!(
            !first_line.trim_start().starts_with("You are"),
            "{}: body opens with a solo identity claim: {first_line:?}",
            e.axis
        );
    }
}

#[test]
fn seed_merged_panel_prompts_compose_consistently() {
    let loader = repo_seed_loader();
    let experts = loader.load_experts();
    let snippets: std::collections::HashMap<String, String> = loader
        .load_snippets()
        .into_iter()
        .map(|s| (s.key, s.content))
        .collect();
    assert!(
        snippets.contains_key(crate::agent::experts::PANEL_SNIPPET_KEY),
        "panel contract snippet missing from seeds/snippets"
    );

    // Default pools mirror the runtime grouping: same primary input path,
    // merge-enabled, default routing/scope.
    let session_pool: Vec<_> = experts
        .iter()
        .filter(|e| e.merge_enabled && e.input_types.iter().any(|t| t == "session"))
        .map(seed_expert_to_expert)
        .collect();
    let cluster_pool: Vec<_> = experts
        .iter()
        .filter(|e| e.merge_enabled && e.input_types.iter().any(|t| t == "session_cluster"))
        .map(seed_expert_to_expert)
        .collect();
    assert!(session_pool.len() >= 2, "session pool unexpectedly small");
    assert!(cluster_pool.len() >= 2, "cluster pool unexpectedly small");

    for (pool_name, pool) in [("session", &session_pool), ("cluster", &cluster_pool)] {
        let members: Vec<&crate::agent::experts::Expert> = pool.iter().collect();
        let prompt = crate::agent::experts::assemble_group_prompt(&members, &snippets);

        // Panel contract present, each axis section present exactly once.
        assert!(prompt.contains("## Analysis Panel"), "{pool_name}: panel contract missing");
        for m in &members {
            let heading = format!("# Axis: {}", m.axis);
            let count = prompt.matches(&heading).count();
            assert_eq!(count, 1, "{pool_name}: axis heading {heading:?} appears {count} times");
            // Roster line present for attribution.
            assert!(
                prompt.contains(&format!("`{}`", m.axis)),
                "{pool_name}: roster missing axis `{}`",
                m.axis
            );
        }

        // No paragraph duplicated (normalized, substantial ones only —
        // short list items legitimately repeat shapes).
        let mut seen = std::collections::HashMap::new();
        for para in prompt.split("\n\n") {
            let norm = para.split_whitespace().collect::<Vec<_>>().join(" ");
            if norm.len() < 200 {
                continue;
            }
            if let Some(prev) = seen.insert(norm.clone(), para) {
                panic!(
                    "{pool_name}: duplicated paragraph in merged prompt:\n{}",
                    prev.chars().take(160).collect::<String>()
                );
            }
        }

        // Every "appended … snippet" reference resolves within the pool's
        // snippet union.
        let union: std::collections::HashSet<&str> = members
            .iter()
            .flat_map(|m| m.snippet_keys.iter().map(String::as_str))
            .collect();
        for (phrase, key) in [
            ("Session Label Output snippet", "session_label"),
            ("Session Label snippet", "session_label"),
        ] {
            if prompt.contains(phrase) {
                assert!(
                    union.contains(key),
                    "{pool_name}: prompt references {phrase:?} but snippet {key:?} not in union"
                );
            }
        }

        // A body may only mention an output channel its axis carries.
        for m in &members {
            for (token, output_type) in [
                ("session_labels", "session_label"),
                ("alert_level", "alert"),
            ] {
                if m.raw_prompt.contains(token) {
                    assert!(
                        m.output_types.iter().any(|t| t == output_type),
                        "{pool_name}/{}: body mentions {token} but lacks output type {output_type}",
                        m.axis
                    );
                }
            }
        }
    }

    // The two cluster axes: anomaly analyzes singletons, linkage doesn't —
    // the singleton note must be in the cluster prompt.
    let members: Vec<&crate::agent::experts::Expert> = cluster_pool.iter().collect();
    let cluster_prompt = crate::agent::experts::assemble_group_prompt(&members, &snippets);
    assert!(
        cluster_prompt.contains("SINGLE session"),
        "cluster prompt missing the singleton-cluster note"
    );
}

#[test]
fn seed_expert_frontmatter_matches_default_pools() {
    // The seeded topology this release ships: 5 session-path axes, 2 cluster-path axes (linkage + anomaly),
    // everything merge-enabled.
    let experts = repo_seed_loader().load_experts();
    let by_axis: std::collections::HashMap<&str, &ExpertSeed> =
        experts.iter().map(|e| (e.axis.as_str(), e)).collect();

    let anomaly = by_axis["anomaly"];
    assert!(
        anomaly.input_types.iter().any(|t| t == "session_cluster"),
        "anomaly is cross-session by definition — its input must be session_cluster"
    );
    assert!(!anomaly.input_types.iter().any(|t| t == "session"));

    let link = by_axis["session_linkage"];
    assert!(link.input_types.iter().any(|t| t == "session_cluster"));

    for axis in ["security", "compliance", "cost_efficiency", "quality", "tool_policy"] {
        assert!(
            by_axis[axis].input_types.iter().any(|t| t == "session"),
            "{axis} should run the session path"
        );
    }
    for e in &experts {
        assert!(e.merge_enabled, "{}: seeded experts default to merge-enabled", e.axis);
        // The loader only warns about a type the agent does not know.
        for raw in &e.input_types {
            assert!(raw.parse::<crate::agent::experts::ExpertInput>().is_ok(), "{}: input {raw}", e.axis);
        }
        for raw in &e.output_types {
            assert!(raw.parse::<crate::agent::experts::ExpertOutput>().is_ok(), "{}: output {raw}", e.axis);
        }
        assert!(!e.input_types.is_empty() && !e.output_types.is_empty(), "{}: reads or reports nothing", e.axis);
    }
}

/// Every provider the model catalog is keyed by must be reachable from the
/// provider vocabulary a server can actually be created with.
///
/// Pricing resolves only from a catalog row whose provider matches the
/// server's, both sides folded through `canonical_provider_key`. So a catalog
/// provider string that no selectable provider folds onto can never price
/// anything — its rows are dead weight, and every model under it silently
/// reports as unpriced. `google` is the case that motivated this: it is an
/// `icon_only` vendor row, never a selectable upstream, so catalog rows
/// carrying it must fold onto `google_gemini`.
///
/// Deliberately NOT an equality check between the two vocabularies: a catalog
/// may legitimately carry a vendor we do not model as an upstream (its rows
/// still supply capabilities, which cross providers). What must hold is that
/// anything claiming to be a *modelled* provider actually reaches one.
#[test]
fn catalog_providers_reach_the_provider_vocabulary() {
    use crate::routes::upstreams::canonical_provider_key;

    // `repo_seed_loader`, not `provider_catalog()`: the latter resolves the
    // seed tree relative to the runtime CWD, which under `cargo test` is the
    // package directory, so it reads as empty and every assertion below would
    // pass vacuously.
    let providers = repo_seed_loader().load_providers();
    assert!(!providers.is_empty(), "provider seed must not be empty");
    let selectable: std::collections::HashSet<String> = providers
        .iter()
        .filter(|p| !p.icon_only)
        .map(|p| canonical_provider_key(&p.provider))
        .collect();

    // An icon-only vendor row is never a server's provider, so a catalog row
    // carrying one must fold onto something selectable.
    for row in providers.iter().filter(|p| p.icon_only) {
        assert!(
            selectable.contains(&canonical_provider_key(&row.provider)),
            "icon-only provider `{}` folds to `{}`, which no selectable provider \
                 matches — catalog rows carrying it could never price a server",
            row.provider,
            canonical_provider_key(&row.provider),
        );
    }

    // Any catalog provider that collides with a selectable one after folding
    // is fine; one that folds to something unreachable is only acceptable for
    // a vendor we genuinely do not model as an upstream.
    let entries = repo_seed_loader().load_catalog();
    assert!(!entries.is_empty(), "catalog seed must not be empty");
    let unreachable: std::collections::BTreeSet<String> = entries
        .iter()
        .map(|e| canonical_provider_key(&e.provider))
        .filter(|k| !selectable.contains(k))
        .collect();
    // Keep this list explicit: a NEW unreachable provider is either a typo in
    // the generator's provider map or a vendor that needs adding to
    // providers.json, and both should be noticed here rather than shipped.
    let known_unmodelled: std::collections::BTreeSet<String> =
        ["qwen".to_string()].into_iter().collect();
    assert_eq!(
        unreachable, known_unmodelled,
        "catalog providers that no server can match changed; \
             add the provider to seeds/providers/providers.json, fix the \
             generator's PROVIDER_MAP, or extend the known-unmodelled list"
    );
}

/// Every unit key the catalog seed publishes must be one this build knows.
///
/// `Rates` deliberately DROPS an unrecognised unit rather than failing, so a
/// newer admin's rate map folds in cleanly. That tolerance is also what makes
/// a misspelled key in the generator invisible: the entry deserializes, the
/// rate is gone, and the model quietly reports as unpriced. Reading the raw
/// file is the only place the dropped keys are still visible.
#[test]
fn catalog_rate_units_are_all_recognised() {
    use streamscope_core::pricing::Unit;

    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../seeds/models/models.json"
    ))
    .expect("catalog seed must be readable");
    let entries: Vec<serde_json::Value> =
        serde_json::from_str(&raw).expect("catalog seed must be valid JSON");
    assert!(!entries.is_empty(), "catalog seed must not be empty");

    for entry in &entries {
        let Some(units) = entry.pointer("/rates/units").and_then(|u| u.as_object()) else {
            continue;
        };
        for key in units.keys() {
            assert!(
                Unit::from_wire(key).is_some(),
                "{}/{}: rate unit `{key}` is not a known pricing unit, so it is \
                     dropped on load and the model reads as unpriced",
                entry["provider"],
                entry["model"],
            );
        }
    }
}

/// Seeded rates must stay in each unit's natural scale — per 1M for token
/// units, per unit otherwise.
///
/// A scale slip (per-token where per-1M is meant, or the reverse) leaves
/// every number in the file looking plausible while mis-billing by a factor
/// of a million, and no downstream check can see it. Anchoring models whose
/// published price is stable is what catches it. Bands are wide enough that
/// an ordinary repricing does not trip them.
#[test]
fn catalog_rates_are_in_each_unit_s_natural_scale() {
    use streamscope_core::pricing::Unit;

    let entries = repo_seed_loader().load_catalog();
    assert!(!entries.is_empty(), "catalog seed must not be empty");

    let priced = entries.iter().filter(|e| !e.rates.is_empty()).count();
    assert!(
        priced * 2 > entries.len(),
        "only {priced} of {} catalog entries carry a rate map; a transform that \
             emptied them would leave every model unpriced",
        entries.len(),
    );

    for (provider, model, lo, hi) in [
        // The generator's PRICE_ANCHORS: kept in step with them.
        ("anthropic", "claude-sonnet-4-6", 1.0, 10.0),
        ("openai", "gpt-5.4", 1.0, 10.0),
        ("openai", "gpt-5.4-mini", 0.01, 1.0),
    ] {
        let anchor = entries
            .iter()
            .find(|e| e.provider == provider && e.model == model)
            .unwrap_or_else(|| panic!("price anchor {provider}/{model} left the catalog"));
        let rate = anchor
            .rates
            .units
            .get(&Unit::InputToken)
            .unwrap_or_else(|| panic!("price anchor {provider}/{model} lost its input rate"))
            .resolve(0);
        assert!(
            (lo..=hi).contains(&rate),
            "price anchor {provider}/{model}: input {rate} outside ${lo}-${hi}/1M",
        );
    }
}

/// The seeded long-context surcharges must load as step tables and bill
/// above their threshold.
///
/// `Rate` is an untagged union, so a step table the catalog publishes but
/// this build cannot read does not fail the load — it drops to the other
/// arm or takes the unit with it, and the model quietly reverts to one
/// price for prompts of every length. Nothing else notices: the base rate
/// stays correct, which is the only rate the price anchors check.
/// Resolving each table on both sides of its threshold is what sees it.
#[test]
fn catalog_long_context_surcharges_load_and_bill() {
    use streamscope_core::pricing::Rate;

    let entries = repo_seed_loader().load_catalog();
    let mut tiered = 0usize;
    for entry in &entries {
        for (unit, rate) in &entry.rates.units {
            let Rate::Tiered { rate: base, tiers } = rate else {
                continue;
            };
            tiered += 1;
            let top = tiers
                .iter()
                .max_by_key(|t| t.above)
                .expect("a step table with no steps is a flat rate wearing a costume");
            let (provider, model) = (&entry.provider, &entry.model);
            assert!(
                top.above > 0,
                "{provider}/{model} {unit:?}: a threshold of 0 surcharges every request",
            );
            // What applies exactly AT the top threshold is the step below it,
            // since the engine selects on a strict `>` — the base only when
            // `top` is the sole step. Asserting the base unconditionally
            // would fail a correct multi-step table, and blame the strict
            // comparison for it.
            let below_top = tiers
                .iter()
                .filter(|t| t.above < top.above)
                .max_by_key(|t| t.above)
                .map_or(*base, |t| t.rate);
            assert_eq!(
                rate.resolve(top.above),
                below_top,
                "{provider}/{model} {unit:?}: the surcharge starts AT its threshold, \
                     not above it",
            );
            assert_eq!(
                rate.resolve(top.above + 1),
                top.rate,
                "{provider}/{model} {unit:?}: a prompt past the threshold is still \
                     billed at the base rate",
            );
        }
    }
    // Below the observed count with headroom, like the generator's own gate:
    // this catches the surcharges vanishing wholesale, not their churn.
    assert!(
        tiered >= 40,
        "only {tiered} seeded rates carry a long-context surcharge; the catalog \
             generator has stopped emitting them, so every long prompt is billed at \
             the short-prompt price",
    );
}
