use super::*;
use serde_json::json;

const P: &str = "streamscope_default_vllm-a100";

fn any(_: &str) -> bool {
    true
}

fn provider_allowed(config: &Value, provider: &str) -> bool {
    last_decision(config, provider).unwrap_or(true)
}

fn docs(files: &[(&str, Value)]) -> Vec<Document> {
    files.iter().map(|(path, config)| (PathBuf::from(path), config.clone())).collect()
}

fn pol(effect: &str, resource: &str) -> Value {
    json!({ "action": "provider.use", "resource": resource, "effect": effect })
}

#[test]
fn no_statement_allows() {
    assert!(provider_allowed(&json!({}), P));
    assert!(provider_allowed(&json!({ "experimental": { "policies": [] } }), P));
}

#[test]
fn deny_all_then_allow_another_denies_ours() {
    let c = json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", "ai-code-labo-int")] } });
    assert!(!provider_allowed(&c, P));
    assert!(provider_allowed(&c, "ai-code-labo-int"));
}

#[test]
fn a_later_allow_of_ours_lifts_the_deny_and_a_later_deny_takes_it_back() {
    let lifted = json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", P)] } });
    assert!(provider_allowed(&lifted, P));
    let retaken =
        json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", P), pol("deny", "streamscope_*")] } });
    assert!(!provider_allowed(&retaken, P));
}

#[test]
fn other_actions_do_not_decide_provider_use() {
    let c = json!({ "experimental": { "policies": [
        { "action": "websearch", "resource": "*", "effect": "deny" }
    ] } });
    assert!(provider_allowed(&c, P));
    let any_action = json!({ "experimental": { "policies": [{ "action": "*", "resource": "*", "effect": "deny" }] } });
    assert!(!provider_allowed(&any_action, P));
}

#[test]
fn v1_lists_load_as_policies() {
    assert!(!provider_allowed(&json!({ "enabled_providers": ["ai-code-labo-int"] }), P));
    assert!(provider_allowed(&json!({ "enabled_providers": ["ai-code-labo-int", P] }), P));
    assert!(!provider_allowed(&json!({ "disabled_providers": [P] }), P));
    // A V2 allow after the V1 list lifts it.
    let mixed = json!({ "enabled_providers": ["x"], "experimental": { "policies": [pol("allow", P)] } });
    assert!(provider_allowed(&mixed, P));
}

#[test]
fn agents_pinned_to_another_provider_are_listed_ours_are_not() {
    let c = json!({
        "agents": {
            "build": { "model": { "providerID": "ai-code-labo-int", "model": "Q" } },
            "plan": { "model": { "providerID": P, "model": "Q" } },
            "title": { "model": "ai-code-labo-int/Q" },
            "explore": {}
        },
        "agent": { "summary": { "model": "other/x" }, "build": { "model": "other/x" } }
    });
    assert_eq!(agents_pinned_elsewhere(&c, P, &any), vec!["build", "summary", "title"]);
    assert!(agents_pinned_elsewhere(&json!({}), P, &any).is_empty());
}

fn pin(agent: &str, provider: &str) -> Value {
    json!({ "agents": { agent: { "model": { "providerID": provider, "model": "x" } } } })
}

fn agents(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// Policies go to the earliest-loaded document, pins to the latest: the
/// project's pin wins under plain `opencode`, which loads it last, and loses
/// to a root file's under `ssai run`, which loads it first.
#[test]
fn a_pin_is_left_out_only_where_a_later_document_pins_that_agent() {
    let root_pin = pin("build", "other");
    let ours = pin("build", P);
    let root = Path::new("root.json");
    let plain = docs(&[("root.json", root_pin.clone()), ("dot.json", ours.clone())]);
    let run = docs(&[("dot.json", ours.clone()), ("root.json", root_pin.clone())]);
    assert!(pinned_under(&root_pin, P, &plain, root).is_empty());
    assert_eq!(pinned_under(&root_pin, P, &run, root), agents(&["build"]));
    // An agent nothing later pins is the file's under both.
    let own = pin("reviewer", "other");
    let beside = docs(&[("root.json", own.clone()), ("dot.json", ours)]);
    assert_eq!(pinned_under(&own, P, &beside, root), agents(&["reviewer"]));
    // A launch that does not load the file never sees the pin.
    assert!(pinned_under(&root_pin, P, &docs(&[("dot.json", json!({}))]), root).is_empty());
}

#[test]
fn a_pin_counts_under_each_launch_by_its_own_rules() {
    let deny = json!({ "experimental": { "policies": [pol("deny", "other")] } });
    let own = pin("reviewer", "other");
    let file = Path::new("root.json");
    let plain = docs(&[("home.json", deny), ("root.json", own.clone())]);
    let run = docs(&[("root.json", own.clone())]);
    assert!(pinned_under(&own, P, &plain, file).is_empty());
    assert_eq!(pinned_under(&own, P, &run, file), agents(&["reviewer"]));
}

#[test]
fn the_pin_warning_names_the_launches_it_reaches() {
    let build = agents(&["build"]);
    let w = pins_warnings("g.json", "this project's config", PLAIN, build.clone(), Some(Vec::new()));
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("build") && w[0].contains("this project's config"), "{w:?}");
    assert!(w[0].contains("under plain `opencode` they") && w[0].contains("is unaffected"), "{w:?}");
    let w = pins_warnings("g.json", "this project's config", PLAIN, Vec::new(), Some(build.clone()));
    assert!(w[0].contains("under `ssai run opencode` they") && !w[0].contains("is unaffected"), "{w:?}");
    let w = pins_warnings("g.json", "this project's config", PLAIN, build.clone(), Some(build.clone()));
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("under plain `opencode` and `ssai run opencode` they"), "{w:?}");
    let w = pins_warnings("g.json", "this project's config", PLAIN, build.clone(), Some(agents(&["plan"])));
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w[0].contains("build") && !w[0].contains("is unaffected") && w[1].contains("plan"), "{w:?}");
    // A global provisioning: one launch.
    let w = pins_warnings("g.json", "the provisioned config", PLAIN, build, None);
    assert!(w[0].contains("under `opencode` they") && w[0].contains("the provisioned config"), "{w:?}");
    assert!(pins_warnings("g.json", "this project's config", PLAIN, Vec::new(), Some(Vec::new())).is_empty());
    assert!(pins_warnings("g.json", "the provisioned config", PLAIN, Vec::new(), None).is_empty());
}

/// The document that decides is named, whichever launch it reaches, and a
/// document it outranks is not.
#[test]
fn a_deny_of_the_gateway_is_reported_from_the_document_that_decides() {
    let deny_all = json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", "other")] } });
    let allow = json!({ "experimental": { "policies": [pol("allow", P)] } });
    let silent = json!({ "share": "disabled" });
    let plain = docs(&[("home.json", deny_all.clone()), ("dot.json", silent.clone())]);
    let run = docs(&[("dot.json", silent.clone())]);
    let w = gateway_denied(&Launches { plain: &plain, run: Some(&run[..]), single: PLAIN }, P);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("home.json") && w[0].contains(P) && w[0].contains("plain `opencode` will not use"), "{w:?}");
    assert!(w[0].contains("`ssai run opencode` is unaffected"), "{w:?}");
    // A repository's root file, which `run` loads too.
    let both = docs(&[("root.json", deny_all.clone())]);
    let w = gateway_denied(&Launches { plain: &both, run: Some(&both[..]), single: PLAIN }, P);
    assert!(w[0].contains("plain `opencode` and `ssai run opencode` will not use"), "{w:?}");
    assert!(!w[0].contains("is unaffected"), "{w:?}");
    // A global provisioning: one launch, and an earlier allow outranks a deny after it.
    assert!(gateway_denied(&Launches { plain: &docs(&[("g.json", deny_all.clone())]), run: None, single: PLAIN }, P)[0].contains("— `opencode` will not use"));
    assert!(gateway_denied(&Launches { plain: &docs(&[("a.json", allow), ("b.json", deny_all)]), run: None, single: PLAIN }, P).is_empty());
    assert!(gateway_denied(&Launches { plain: &docs(&[("a.json", silent)]), run: None, single: PLAIN }, P).is_empty());
}

/// A global provisioning merged over a home config that pins the built-in
/// agents elsewhere repoints those pins and keeps everything else the user
/// set on them; only an agent of the user's own is still reported.
#[test]
fn a_global_provisioning_repoints_the_built_in_agents_and_reports_the_users_own() {
    let user = json!({
        "agents": {
            "build": { "model": { "providerID": "other", "model": "x" }, "prompt": "mine" },
            "title": { "model": "other/x" },
            "reviewer": { "model": { "providerID": "other", "model": "x" } }
        },
        "agent": { "plan": { "model": "other/x" } }
    });
    let pin = json!({ "model": { "providerID": P, "model": "Q" } });
    let ours = json!({ "model": format!("{P}/Q"), "agents": { "build": pin, "title": pin } });
    let out = crate::writer::merge(
        streamscope_client_templates::TemplateFormat::Json,
        Some(&user.to_string()),
        &ours.to_string(),
        &[],
        &Default::default(),
    )
    .unwrap();
    let merged: Value = serde_json::from_str(&out.contents).unwrap();
    assert_eq!(merged["agents"]["build"]["model"], pin["model"]);
    assert_eq!(merged["agents"]["build"]["prompt"], "mine");
    assert_eq!(merged["agents"]["title"]["model"], pin["model"]);
    // A pin under the V1 `agent` key is not rewritten, so it is reported.
    assert_eq!(agents_pinned_elsewhere(&merged, P, &any), vec!["plan", "reviewer"]);
    let w = pins_warnings("g.json", "the provisioned config", PLAIN, agents_pinned_elsewhere(&merged, P, &any), None);
    assert!(w[0].contains("plan, reviewer") && !w[0].contains("build"), "{w:?}");
}

/// Only a statement that matches and allows is reported: a config saying
/// nothing about the provider leaves the provisioned deny standing.
#[test]
fn a_config_allowing_the_hosted_provider_is_reported() {
    let deny = ("p/.opencode/opencode.json", json!({ "experimental": { "policies": [pol("deny", "opencode")] } }));
    for allowing in [
        json!({ "experimental": { "policies": [pol("allow", "opencode")] } }),
        json!({ "experimental": { "policies": [pol("allow", "*")] } }),
        json!({ "experimental": { "policies": [pol("deny", "opencode"), pol("allow", "open*")] } }),
        json!({ "enabled_providers": ["opencode", P] }),
    ] {
        let plain = docs(&[("g.json", allowing.clone()), deny.clone()]);
        let alone = hosted_allowed(&Launches { plain: &plain, run: None, single: PLAIN });
        assert_eq!(alone.len(), 1, "{alone:?}");
        assert!(alone[0].contains("g.json") && alone[0].contains("on offer under `opencode`,"), "{alone:?}");
        let run = docs(&[deny.clone(), ("g.json", allowing)]);
        let w = hosted_allowed(&Launches { plain: &plain, run: Some(&run[..]), single: PLAIN });
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("g.json") && w[0].contains("on offer under plain `opencode`,"), "{w:?}");
        assert!(w[0].contains("`ssai run opencode` is unaffected"), "{w:?}");
    }
    for silent in [
        json!({}),
        json!({ "experimental": { "policies": [pol("allow", P)] } }),
        json!({ "experimental": { "policies": [pol("allow", P), pol("deny", "opencode")] } }),
        json!({ "experimental": { "policies": [pol("allow", "opencode"), pol("deny", "opencode")] } }),
        json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", P)] } }),
        json!({ "enabled_providers": [P] }),
        json!({ "enabled_providers": ["opencode"], "disabled_providers": ["opencode"] }),
    ] {
        assert_eq!(hosted_allowed(&Launches { plain: &docs(&[("g.json", silent.clone()), deny.clone()]), run: None, single: PLAIN }), Vec::<String>::new(), "{silent}");
    }
}

/// Each launch is decided on its own, and the warning says which it reaches.
#[test]
fn the_hosted_warning_names_the_launches_each_file_reaches() {
    let allow = json!({ "experimental": { "policies": [pol("allow", "opencode")] } });
    let deny = json!({ "experimental": { "policies": [pol("deny", "opencode")] } });
    // A statement after the deny in the provisioned file itself, with nothing above it.
    let plain = docs(&[("dot.json", allow.clone())]);
    let w = hosted_allowed(&Launches { plain: &plain, run: Some(&plain[..]), single: PLAIN });
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("under plain `opencode` and `ssai run opencode`,"), "{w:?}");
    // A home deny hides it from plain `opencode`; `run` leaves that home out.
    let w = hosted_allowed(&Launches { plain: &docs(&[("home.json", deny), ("dot.json", allow.clone())]), run: Some(&plain[..]), single: PLAIN });
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("dot.json") && w[0].contains("on offer under `ssai run opencode`,"), "{w:?}");
    // Two different files, one per launch: both are named.
    let w = hosted_allowed(&Launches { plain: &docs(&[("home.json", allow.clone()), ("dot.json", allow)]), run: Some(&plain[..]), single: PLAIN });
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w[0].contains("home.json") && w[0].contains("on offer under plain `opencode`,"), "{w:?}");
    assert!(!w[0].contains("is unaffected"), "{w:?}");
    assert!(w[1].contains("dot.json") && w[1].contains("on offer under `ssai run opencode`,"), "{w:?}");
}

/// The order the real binary was measured to apply: the user config dir
/// outranks a repository's root file, which outranks its `.opencode/`, an
/// ancestor outranks the directory below it, and `.json` outranks `.jsonc`.
#[test]
fn the_load_order_is_the_user_dir_then_each_directorys_files_then_its_dot_dir() {
    let paths = |order: Vec<Source>| order.into_iter().map(|s| s.path).collect::<Vec<_>>();
    let order = paths(load_order(Path::new("/h/.config/opencode"), Some(Path::new("/h/p"))));
    let expected: Vec<PathBuf> = [
        "/h/.config/opencode/opencode.json",
        "/h/.config/opencode/opencode.jsonc",
        "/opencode.json",
        "/opencode.jsonc",
        "/h/opencode.json",
        "/h/opencode.jsonc",
        "/h/p/opencode.json",
        "/h/p/opencode.jsonc",
        "/.opencode/opencode.json",
        "/.opencode/opencode.jsonc",
        "/h/.opencode/opencode.json",
        "/h/.opencode/opencode.jsonc",
        "/h/p/.opencode/opencode.json",
        "/h/p/.opencode/opencode.jsonc",
    ]
    .map(PathBuf::from)
    .to_vec();
    assert_eq!(order, expected);
    // `ssai run` makes the project's `.opencode` the user config dir: it comes
    // first, and only once.
    let run = paths(load_order(Path::new("/h/p/.opencode"), Some(Path::new("/h/p"))));
    assert_eq!(run[0], Path::new("/h/p/.opencode/opencode.json"));
    assert_eq!(run.iter().filter(|p| p.starts_with("/h/p/.opencode")).count(), 2, "{run:?}");
    assert_eq!(load_order(Path::new("/u"), None).len(), 2);
    // A project outside the home directory never reaches `~/.opencode`.
    let outside = paths(load_order(Path::new("/h/.config/opencode"), Some(Path::new("/srv/p"))));
    assert!(!outside.iter().any(|p| p.starts_with("/h/.opencode")), "{outside:?}");
}

#[test]
fn the_earliest_loaded_document_with_a_match_decides() {
    let allow = json!({ "experimental": { "policies": [pol("allow", "x")] } });
    let deny = json!({ "experimental": { "policies": [pol("deny", "x")] } });
    let silent = json!({ "experimental": { "policies": [pol("deny", "other")] } });
    let decided = |files: &[(&str, Value)]| {
        let documents = docs(files);
        decide(&documents, "x").map(|(allowed, file)| (allowed, file.display().to_string()))
    };
    assert_eq!(decided(&[("a", deny.clone()), ("b", allow.clone())]), Some((false, "a".into())));
    assert_eq!(decided(&[("a", allow), ("b", deny)]), Some((true, "a".into())));
    assert_eq!(decided(&[("a", silent.clone())]), None);
    assert_eq!(decided(&[]), None);
    let later = json!({ "experimental": { "policies": [pol("deny", "x"), pol("allow", "x")] } });
    assert_eq!(decided(&[("a", silent), ("b", later)]), Some((true, "b".into())));
}


/// OpenCode runs an agent pinned to a denied provider on the default model,
/// so the pin takes nothing away from the provisioned config.
#[test]
fn a_pin_to_a_denied_provider_is_not_reported() {
    let c = json!({ "agents": {
        "reviewer": { "model": { "providerID": "denied", "model": "x" } },
        "writer": { "model": "usable/x" }
    } });
    let allowed = |p: &str| p != "denied";
    assert_eq!(agents_pinned_elsewhere(&c, P, &allowed), vec!["writer"]);
    // With its provider usable, the same pin is reported.
    assert_eq!(agents_pinned_elsewhere(&c, P, &any), vec!["reviewer", "writer"]);
}

/// The warning says a deny was taken away, so it needs a deny: an admin's
/// profile without one leaves nothing to report.
#[test]
fn only_a_provisioned_deny_of_the_hosted_provider_counts() {
    assert!(states_hosted_deny(&json!({ "experimental": { "policies": [pol("deny", "opencode")] } })));
    assert!(states_hosted_deny(&json!({ "policies": [pol("deny", "opencode")] })));
    for not_the_deny in [
        json!({}),
        json!({ "experimental": { "policies": [pol("allow", "opencode")] } }),
        json!({ "experimental": { "policies": [pol("deny", "*")] } }),
        json!({ "experimental": { "policies": [
            { "action": "tool.use", "resource": "opencode", "effect": "deny" }
        ] } }),
    ] {
        assert!(!states_hosted_deny(&not_the_deny), "{not_the_deny}");
    }
}

/// The render states the deny before the allow, in both lists: the merge
/// puts a missing entry right before the next rendered one the file holds,
/// so an allow rendered first would land ahead of a user's `deny *` after an
/// old deny; a `deny *` in either list is lifted.
#[test]
fn a_merge_keeps_the_gateway_allow_after_a_users_deny_of_everything() {
    let keyed = [
        ("/experimental/policies".to_string(), "action+resource".to_string()),
        ("/policies".to_string(), "action+resource".to_string()),
    ]
    .into();
    let ours = [pol("deny", "opencode"), pol("allow", P)];
    let rendered = json!({ "experimental": { "policies": ours }, "policies": ours });
    for existing in [
        // The top-level list, read after the experimental one, denying everything.
        json!({ "policies": [pol("deny", "*"), pol("allow", "mine")] }),
        json!({ "experimental": { "policies": [pol("allow", "mine")] }, "policies": [pol("deny", "*"), pol("allow", "mine")] }),
        json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", "mine")] } }),
        json!({ "experimental": { "policies": [pol("deny", "opencode"), pol("deny", "*"), pol("allow", "mine")] } }),
        // A home config an earlier provisioning wrote: the deny joins ahead of the allow it holds.
        json!({ "experimental": { "policies": [pol("deny", "*"), pol("allow", "mine"), pol("allow", P)] } }),
    ] {
        let out = crate::writer::merge(
            streamscope_client_templates::TemplateFormat::Json,
            Some(&existing.to_string()),
            &rendered.to_string(),
            &[],
            &keyed,
        )
        .unwrap();
        let merged: Value = serde_json::from_str(&out.contents).unwrap();
        assert!(provider_allowed(&merged, P), "{merged}");
        assert!(provider_allowed(&merged, "mine"), "{merged}");
        assert_eq!(last_decision(&merged, HOSTED_PROVIDER), Some(false), "{merged}");
    }
}

/// A fresh directory for one test, canonical (macOS's temp dir is a symlink).
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ss-og-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dunce::canonicalize(&dir).unwrap()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// The provisioned form's shape, as far as these checks read it.
fn provisioned_form() -> String {
    json!({
        "model": format!("{P}/m"),
        "agents": { "build": { "model": { "providerID": P, "model": "m" } } },
        "experimental": { "policies": [pol("deny", "opencode")] }
    })
    .to_string()
}

/// OpenCode 2 merges the native top-level `policies` after
/// `experimental.policies`, the later statement of a document winning.
#[test]
fn the_top_level_policies_decide_after_the_experimental_ones() {
    assert_eq!(last_decision(&json!({ "policies": [pol("deny", P)] }), P), Some(false));
    let both = json!({ "experimental": { "policies": [pol("deny", P)] }, "policies": [pol("allow", P)] });
    assert_eq!(last_decision(&both, P), Some(true));
    let back = json!({ "experimental": { "policies": [pol("allow", P)] }, "policies": [pol("deny", "*")] });
    assert_eq!(last_decision(&back, P), Some(false));
    assert_eq!(last_decision(&json!({ "policies": [pol("deny", "other")] }), P), None);
    let w = gateway_denied(&Launches { plain: &docs(&[("home.json", json!({ "policies": [pol("deny", P)] }))]), run: None, single: PLAIN }, P);
    assert!(w.len() == 1 && w[0].contains("home.json"), "{w:?}");
}

/// A config dir's Markdown agents load right after its files, in
/// OpenCode's order, named by their path under their folder; a `mode/`
/// is read at its top only.
#[test]
fn a_config_dirs_markdown_agents_load_after_its_files() {
    let dir = scratch("md-order");
    let user = dir.join("u");
    for rel in ["agents/b.md", "agent/review/deep.md", "agent/a.md", "agent/notes.txt", "mode/m.md", "mode/sub/x.md", "agent/node_modules/n.md"] {
        write(&user.join(rel), "---\nmodel: other/x\n---\nBody.\n");
    }
    let order = load_order(&user, None);
    let agents: Vec<(PathBuf, String)> = order
        .iter()
        .filter_map(|s| Some((s.path.strip_prefix(&user).ok()?.to_path_buf(), s.agent.clone()?)))
        .collect();
    let expected = [("agent/a.md", "a"), ("agent/review/deep.md", "review/deep"), ("agents/b.md", "b"), ("mode/m.md", "m")];
    assert_eq!(agents, expected.map(|(p, n)| (PathBuf::from(p), n.to_string())).to_vec());
    assert!(order[..2].iter().all(|s| s.agent.is_none()), "the dir's files come first: {order:?}");
    let documents = read_documents(&order);
    let (_, deep) = documents.iter().find(|(p, _)| p.ends_with("deep.md")).unwrap();
    assert_eq!(deep["agents"]["review/deep"]["model"], "other/x");
}

/// A folder linking back up to itself is read once, and the agents it
/// holds are found.
#[cfg(unix)]
#[test]
fn an_agent_folder_linking_to_itself_is_searched_within_a_bound() {
    let dir = scratch("md-loop");
    write(&dir.join("agents/a.md"), "---\nmodel: other/x\n---\n");
    for i in 0..4 {
        std::os::unix::fs::symlink(dir.join("agents"), dir.join(format!("agents/loop{i}"))).unwrap();
    }
    let found = markdown_agents(&dir);
    let names: Vec<_> = found.iter().filter_map(|s| s.agent.as_deref()).collect();
    assert_eq!(names, ["a"]);
    let provisioned = dir.join("p/.opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    let w = at_launch(P, &provisioned, false, &dir, &dir.join("p"));
    assert!(w.len() == 1 && w[0].contains("agent(s) a"), "{w:#?}");
}

/// An agent search cut at its budget says so; one that read every entry,
/// the budget's last included, does not.
#[test]
fn an_agent_search_cut_at_its_budget_is_named() {
    for (entries, cut) in [(AGENT_ENTRIES, false), (AGENT_ENTRIES + 1, true)] {
        let dir = scratch(&format!("md-budget-{entries}"));
        for i in 0..entries {
            write(&dir.join(format!("agents/a{i:04}.md")), "Prompt.\n");
        }
        let provisioned = dir.join("p/.opencode/opencode.json");
        write(&provisioned, &provisioned_form());
        let w = at_launch(P, &provisioned, false, &dir, &dir.join("p"));
        assert_eq!(w.iter().any(|t| t.contains("are not checked here")), cut, "{entries}: {w:#?}");
    }
    // A project's `.opencode`, in both launches' load orders, is named once.
    let root = scratch("md-budget-project");
    let provisioned = root.join(".opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    for i in 0..=AGENT_ENTRIES {
        write(&root.join(format!(".opencode/agents/a{i:04}.md")), "Prompt.\n");
    }
    let w = judged(&provisioned, Some(&root));
    assert_eq!(w.iter().filter(|t| t.contains("are not checked here")).count(), 1, "{w:#?}");
}

/// A Markdown agent without front matter OpenCode reads pins nothing, and
/// is never reported as a broken config.
#[test]
fn a_markdown_agent_without_front_matter_pins_nothing() {
    let dir = scratch("md-plain");
    for (name, text) in [("plain.md", "Just a prompt.\n"), ("broken.md", "---\nmodel: [unclosed\n---\n"), ("list.md", "---\n- a\n---\n")] {
        let path = dir.join(name);
        write(&path, text);
        assert_eq!(read_config(&path, Some("x")), Ok(json!({ "agents": { "x": {} } })), "{name}");
    }
    // An unquoted value with a colon: OpenCode retries it as a block scalar,
    // and the model pin beside it stands.
    let colon = dir.join("colon.md");
    write(&colon, "---\ndescription: Reviews code: carefully\nmodel: other/x\n---\nBody\n");
    assert_eq!(read_config(&colon, Some("x")).unwrap()["agents"]["x"]["model"], "other/x");
    let tagged = dir.join("tagged.md");
    write(&tagged, "---\ndescription: [Tag] a reviewer\nmodel: other/y\n---\n");
    assert_eq!(read_config(&tagged, Some("x")).unwrap()["agents"]["x"]["model"], "other/y");
    let windows = dir.join("crlf.md");
    write(&windows, "---\r\nmodel: other/x\r\n---\r\nBody\r\n");
    assert_eq!(read_config(&windows, Some("x")).unwrap()["agents"]["x"]["model"], "other/x");
}

/// [`conflicts_in`]'s texts on a host of the test's own: an empty
/// environment, a home with no config, started in the project.
fn judged(provisioned: &Path, project: Option<&Path>) -> Vec<String> {
    let home = scratch(&format!("home-{}", project.and_then(Path::file_name).map_or("global".into(), |n| n.to_string_lossy())));
    let cwd = project.map_or_else(|| home.clone(), Path::to_path_buf);
    conflicts_in(&Host { home, cwd, var: &|_| None }, P, Some(provisioned), project).into_iter().map(|c| c.text).collect()
}

/// A global provisioning in the home's config, read from another user
/// config dir: named by the path it was written at, even when that file
/// links into a dotfiles repository.
#[test]
fn a_global_config_opencode_does_not_read_is_named_by_its_recorded_path() {
    let home = scratch("recorded");
    let dotfiles = home.join("dotfiles/opencode.json");
    write(&dotfiles, &provisioned_form());
    let recorded = home.join(".config/opencode/opencode.json");
    std::fs::create_dir_all(recorded.parent().unwrap()).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dotfiles, &recorded).unwrap();
    #[cfg(windows)]
    std::fs::copy(&dotfiles, &recorded).unwrap();
    let elsewhere = home.join("xdg");
    let judge = |xdg: Option<&Path>| -> Vec<String> {
        let xdg = xdg.map(|x| x.display().to_string());
        let var = move |k: &str| (k == "XDG_CONFIG_HOME").then(|| xdg.clone()).flatten();
        conflicts_in(&Host { home: home.clone(), cwd: home.clone(), var: &var }, P, Some(&recorded), None)
            .into_iter()
            .map(|c| c.text)
            .collect()
    };
    let w = judge(Some(&elsewhere));
    assert!(
        w.iter().any(|t| t.contains("reads its user config from") && t.contains(&recorded.display().to_string())),
        "{w:#?}"
    );
    assert!(!judge(None).iter().any(|t| t.contains("reads its user config from")));
    // The reverse: recorded under `$XDG_CONFIG_HOME`, judged without it.
    let xdg_file = elsewhere.join("opencode/opencode.json");
    write(&xdg_file, &provisioned_form());
    let none = |_: &str| None;
    let w: Vec<String> = conflicts_in(&Host { home: home.clone(), cwd: home.clone(), var: &none }, P, Some(&xdg_file), None)
        .into_iter()
        .map(|c| c.text)
        .collect();
    assert!(w.iter().any(|t| t.contains("reads its user config from")), "{w:#?}");
}

/// A project's `.opencode/agent/rev.md` pinned to another provider takes
/// `rev` off the gateway under both launches; a repository root
/// `opencode.json` setting the default model outranks the provisioned one
/// under `ssai run`, which loads it after the project's config dir (its user
/// config dir there), but not under plain `opencode`, which loads it before.
#[test]
fn a_markdown_pin_and_a_repository_default_model_are_reported() {
    let root = scratch("md-project");
    let provisioned = root.join(".opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    write(&root.join(".opencode/agent/rev.md"), "---\ndescription: reviewer\nmodel: other/x\n---\nReview.\n");
    write(&root.join("opencode.json"), r#"{ "model": "other/x" }"#);
    let texts: Vec<String> = judged(&provisioned, Some(&root));
    let pin = texts.iter().find(|t| t.contains("rev.md")).unwrap_or_else(|| panic!("{texts:#?}"));
    assert!(pin.contains("agent(s) rev") && pin.contains("plain `opencode` and `ssai run opencode`"), "{pin}");
    let model = texts.iter().find(|t| t.contains("default `model`")).unwrap_or_else(|| panic!("{texts:#?}"));
    assert!(model.contains(&root.join("opencode.json").display().to_string()), "{model}");
    assert!(model.contains("under `ssai run opencode` an agent"), "{model}");
    // Without the root file's model nothing is said about the default.
    write(&root.join("opencode.json"), "{}");
    assert!(!judged(&provisioned, Some(&root)).iter().any(|t| t.contains("default `model`")));
}

/// The default model is the latest-loaded document's; one on the gateway,
/// on a denied provider, or in the provisioned file itself takes nothing away.
#[test]
fn only_a_later_default_model_on_a_usable_provider_is_reported() {
    let ours = ("ours.json", json!({ "model": format!("{P}/m") }));
    let elsewhere = ("repo.json", json!({ "model": { "providerID": "other", "model": "x" } }));
    let report = |files: &[(&str, Value)]| {
        let documents = docs(files);
        default_model_elsewhere(&Launches { plain: &documents, run: None, single: PLAIN }, P, Some(Path::new("ours.json")))
    };
    let w = report(&[ours.clone(), elsewhere.clone()]);
    assert!(w.len() == 1 && w[0].contains("repo.json") && w[0].contains("under `opencode` an agent"), "{w:?}");
    assert!(report(&[elsewhere.clone(), ours.clone()]).is_empty());
    assert!(report(&[ours.clone(), ("repo.json", json!({ "model": format!("{P}/other") }))]).is_empty());
    let denied = ("home.json", json!({ "policies": [pol("deny", "other")] }));
    assert!(report(&[denied, ours.clone(), elsewhere.clone()]).is_empty());
    assert!(report(&[ours, ("repo.json", json!({ "share": "disabled" }))]).is_empty());
}

/// `ssai run` hands OpenCode the directory holding a project's config
/// whatever it is named (an admin's template may not use `.opencode/`):
/// that launch is judged with that directory as the user config dir.
#[test]
fn a_project_config_dir_of_any_name_is_the_run_launchs_user_dir() {
    let root = scratch("cfg-name");
    let provisioned = root.join("config/opencode.json");
    write(&provisioned, &provisioned_form());
    write(&root.join("config/opencode.jsonc"), &json!({ "policies": [pol("deny", P)] }).to_string());
    let texts: Vec<String> = judged(&provisioned, Some(&root));
    assert!(
        texts.iter().any(|t| t.contains(&root.join("config").join("opencode.jsonc").display().to_string())
            && t.contains("`ssai run opencode` will not use")),
        "{texts:#?}"
    );
}

/// A run judges the one launch it starts: what it loads, and a
/// provisioned config OpenCode does not load there at all.
#[test]
fn a_run_judges_the_launch_it_starts() {
    let dir = scratch("container");
    let (home, work) = (dir.join("home"), dir.join("ws"));
    let user = home.join(".config/opencode");
    let provisioned = work.join(".opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    write(&user.join("opencode.json"), &json!({ "policies": [pol("deny", P)] }).to_string());
    write(&user.join("agents/rev.md"), "---\nmodel: other/x\n---\n");
    let w = at_launch(P, &provisioned, false, &user, &work);
    assert_eq!(w.len(), 2, "{w:#?}");
    assert!(w.iter().any(|t| t.contains("rev.md") && t.contains("under this run they")), "{w:#?}");
    assert!(w.iter().any(|t| t.contains("denies provider") && t.contains("this run will not use")), "{w:#?}");
    // The run's own config dir: nothing above it.
    assert!(at_launch(P, &provisioned, false, &work.join(".opencode"), &work).is_empty());
    // A config the container never loads is named.
    let w = at_launch(P, &home.join("elsewhere/opencode.json"), false, &work.join(".opencode"), &work);
    assert!(w.len() == 1 && w[0].contains("does not load the provisioned config"), "{w:#?}");
}

/// The docker sandbox's inline layer is judged as the document OpenCode
/// loads last: never "not loaded", and a project's agent pinning another
/// provider is still named — it wins whatever the load order.
#[test]
fn an_inline_config_is_judged_as_the_last_document() {
    let dir = scratch("inline");
    let (home, work) = (dir.join("home"), dir.join("ws"));
    let user = home.join(".config/opencode");
    let layer = dir.join("run/layers/opencode/0-opencode.json");
    write(&layer, &provisioned_form());
    assert!(at_launch_inline(P, &layer, true, &user, &work).is_empty());
    write(&work.join(".opencode/agents/rev.md"), "---\nmodel: other/x\n---\n");
    let w = at_launch_inline(P, &layer, true, &user, &work);
    assert!(w.iter().any(|t| t.contains("rev.md")), "{w:#?}");
    assert!(w.iter().all(|t| !t.contains("does not load the provisioned config")), "{w:#?}");
    // The same layer judged as a file OpenCode must find: never loaded.
    assert!(at_launch(P, &layer, true, &user, &work).iter().any(|t| t.contains("does not load the provisioned config")));
}

/// `ssai run` judges its launch with the config dir it sets for the client
/// (over this process's own), from the directory it starts in — a global
/// client's started outside home included.
#[test]
fn a_run_here_judges_with_the_config_dir_it_sets() {
    let dir = scratch("here");
    let (user, work) = (dir.join("cfg"), dir.join("srv/p"));
    let provisioned = user.join("opencode.json");
    write(&provisioned, &provisioned_form());
    write(&dir.join("srv/opencode.json"), &json!({ "policies": [pol("deny", P)] }).to_string());
    let launch = crate::sandbox::OpencodeLaunch { provider: P.into(), config: provisioned.clone(), global: true };
    let env = [("OPENCODE_CONFIG_DIR".to_string(), user.display().to_string())];
    let w = at_launch_here(&launch, &env, &work);
    assert!(w.len() == 1 && w[0].contains("srv") && w[0].contains("denies provider"), "{w:#?}");
    // Started where that file is not loaded: nothing to say.
    assert!(at_launch_here(&launch, &env, &dir).is_empty());
}

/// A global provisioning's own file is the user's too: in the container,
/// as on the host, a pin it still holds under the V1 `agent` key is named.
#[test]
fn the_container_judges_a_global_provisionings_own_pins() {
    let dir = scratch("container-global");
    let (home, work) = (dir.join("home"), dir.join("ws"));
    let user = home.join(".config/opencode");
    let provisioned = user.join("opencode.json");
    let mut form: Value = serde_json::from_str(&provisioned_form()).unwrap();
    form["agent"] = json!({ "plan": { "model": "other/x" } });
    write(&provisioned, &form.to_string());
    std::fs::create_dir_all(&work).unwrap();
    let w = at_launch(P, &provisioned, true, &user, &work);
    assert!(w.len() == 1 && w[0].contains("agent(s) plan"), "{w:#?}");
    assert!(at_launch(P, &provisioned, false, &user, &work).is_empty());
}

/// A config too big to read is said to be unchecked, never called invalid.
#[test]
fn a_config_too_big_to_read_is_named_as_unchecked() {
    let dir = scratch("too-big");
    let (user, work) = (dir.join("u"), dir.join("ws"));
    let provisioned = work.join(".opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    write(&user.join("opencode.json"), &format!("{{\"x\": \"{}\"}}", "a".repeat(MAX_CONFIG_BYTES as usize)));
    let w = at_launch(P, &provisioned, false, &user, &work);
    assert!(w.len() == 1 && w[0].contains("larger than 1 MiB") && !w[0].contains("not valid JSON"), "{w:#?}");
    write(&user.join("opencode.json"), "{ not json");
    assert!(at_launch(P, &provisioned, false, &user, &work)[0].contains("not valid JSON"));
}

/// A config the reader may not open is said to be unchecked, never called
/// invalid. Root reads any file, so this holds only for another user (the
/// macOS and Windows runs of these tests).
#[cfg(unix)]
#[test]
fn a_config_that_cannot_be_read_is_named_as_unchecked() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = scratch("unreadable");
    let (user, work) = (dir.join("u"), dir.join("ws"));
    let provisioned = work.join(".opencode/opencode.json");
    write(&provisioned, &provisioned_form());
    let config = user.join("opencode.json");
    write(&config, "{}");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();
    let w = at_launch(P, &provisioned, false, &user, &work);
    assert!(w.len() == 1 && w[0].contains("cannot be read here") && !w[0].contains("not valid JSON"), "{w:#?}");
}

/// The agent writes the home init reads: a FIFO where a config goes is
/// read as missing, never waited on.
#[cfg(unix)]
#[test]
fn a_fifo_in_place_of_a_config_is_never_waited_on() {
    let dir = scratch("fifo");
    let fifo = dir.join("opencode.json");
    let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(read_config(&fifo, None), Err(()));
    assert_eq!(read_config(&fifo, Some("x")), Ok(json!({ "agents": { "x": {} } })));
    let big = dir.join("big.json");
    std::fs::write(&big, vec![b' '; MAX_CONFIG_BYTES as usize + 1]).unwrap();
    assert_eq!(read_config(&big, None), Err(()));
}

#[test]
fn provider_key_is_read_from_owned_paths() {
    assert_eq!(
        provider_key(&["/model", "/providers/ss_t_p/settings/apiKey", "/providers/other/name"]).as_deref(),
        Some("ss_t_p")
    );
    assert_eq!(provider_key(&["/model", "/mcp/servers/web/url"]), None);
}

#[test]
fn glob_matches_literal_prefix_suffix_and_infix() {
    assert!(glob_match("*", ""));
    assert!(glob_match("*", "anything"));
    assert!(glob_match("abc", "abc"));
    assert!(!glob_match("abc", "abcd"));
    assert!(glob_match("ab*", "abcd"));
    assert!(!glob_match("ab*", "a"));
    assert!(glob_match("*cd", "abcd"));
    assert!(glob_match("a*c*e", "abcde"));
    assert!(!glob_match("a*c*e", "abde"));
    assert!(!glob_match("ab*ba", "aba"), "the prefix and suffix may not overlap");
}
