use super::*;
use crate::api::{SandboxPolicy, SandboxSettings};
use streamscope_client_templates::network_profile::{Group, Preset, WorkspaceLists};

fn access(local_profiles: bool) -> ClientAccess {
    let group = |h: &str, n: &str, e: &[&str]| Group {
        handle: h.into(),
        name: n.into(),
        description: String::new(),
        entries: e.iter().map(|s| s.to_string()).collect(),
    };
    ClientAccess {
        workspace_name: String::new(),
        clients: vec!["claude-code".into()],
        skills: Default::default(),
        local_mcp: Default::default(),
        requests: Default::default(),
        sandbox: SandboxPolicy {
            groups: vec![
                group("internet", "Internet", &["@internet:1-65535"]),
                group("company-git", "Company git", &["git.corp.example"]),
                group("paste-sites", "Paste sites", &["pastebin.com"]),
            ],
            workspace: WorkspaceLists { allow_lists: vec!["internet".into()], block_lists: vec!["paste-sites".into()] },
            presets: vec![Preset {
                name: "corp-dev".into(),
                document: serde_json::from_value(serde_json::json!({"extends": "workspace", "allow_lists": ["company-git"]})).unwrap(),
            }],
            settings: SandboxSettings { local_profiles, ..SandboxSettings::default() },
        },
    }
}

fn local(json: serde_json::Value) -> GatewayProfiles {
    serde_json::from_value(json).unwrap()
}

fn mine() -> GatewayProfiles {
    local(serde_json::json!({
        "default": "dev",
        "profiles": {
            "dev": {"extends": "corp-dev", "allow": ["my-box.example.org"]},
            "solo": {"allow_lists": ["company-git"]},
            "gone": {"extends": "withdrawn"}
        }
    }))
}

/// A project whose `sandbox.json` names `named`, holding `profiles`, with
/// the approvals `approved`.
fn project(named: Option<&str>, profiles: serde_json::Value, approved: &[(&str, Approval)]) -> Project {
    Project {
        key: "/src/app".into(),
        named: named.map(String::from),
        profiles: Ok(serde_json::from_value(profiles).unwrap()),
        approvals: Ok(approved.iter().map(|(n, a)| (n.to_string(), a.clone())).collect()),
    }
}

/// The approval of `name` as it resolves now for `a`, `m` and `p`.
fn approval(a: &ClientAccess, m: Option<&GatewayProfiles>, p: &Project, name: &str) -> Approval {
    let parts = Parts::new(a, m, Some(p), &mut Vec::new());
    Approval::of(&parts.catalog(a).resolve(name).unwrap())
}

fn dev_profiles() -> serde_json::Value {
    serde_json::json!({"dev": {"extends": "workspace", "allow": ["build.example.org"]}})
}

#[test]
fn a_run_picks_the_flag_then_the_approved_project_choice_then_the_default_then_the_workspace() {
    let a = access(true);
    let m = mine();
    let on_gateway = project(Some("gateway"), serde_json::json!({}), &[]);
    let pick = |flag, p: Option<&Project>| choose(&a, Some(&m), flag, p).unwrap();
    let c = pick(Some("solo"), Some(&on_gateway));
    assert_eq!((c.resolved.name.as_str(), c.source), ("solo", Source::Flag));
    let c = pick(None, Some(&on_gateway));
    assert_eq!((c.resolved.kind, c.source), (Kind::Gateway, Source::SandboxFile), "over your default");
    // Anything wider than the gateway — the workspace's, a preset, one of
    // yours, one of the project's — is refused until approved, and then
    // picked over your default.
    for wider in ["workspace", "policy", "corp-dev", "dev", "solo", "project:dev"] {
        let unapproved = project(Some(wider), dev_profiles(), &[]);
        let err = choose(&a, Some(&m), None, Some(&unapproved)).err().expect("refused until approved").to_string();
        assert!(err.contains("which you have not approved") && err.contains("ssai network trust"), "{wider}: {err}");
        let address = if wider == "policy" { "workspace" } else { wider };
        let ok = approval(&a, Some(&m), &unapproved, wider);
        let approved = project(Some(wider), dev_profiles(), &[(address, ok)]);
        let c = choose(&a, Some(&m), None, Some(&approved)).unwrap();
        assert_eq!((c.resolved.address(), c.source), (address.to_string(), Source::SandboxFile), "{wider}");
    }
    assert_eq!(pick(Some("corp-dev"), None).resolved.kind, Kind::Preset, "--network still picks a preset");
    let none_named = project(None, dev_profiles(), &[]);
    let c = pick(None, Some(&none_named));
    assert_eq!((c.resolved.name.as_str(), c.source), ("dev", Source::Default));
    let c = choose(&a, None, None, None).unwrap();
    assert_eq!((c.resolved.kind, c.source), (Kind::Workspace, Source::Workspace));
    assert_eq!(pick(Some("gateway"), None).resolved.kind, Kind::Gateway);
    assert_eq!(pick(Some("policy"), None).resolved.kind, Kind::Workspace, "policy is the workspace's");
}

#[test]
fn a_profile_is_reported_by_its_address_with_what_it_opens() {
    let mut a = access(true);
    a.sandbox.settings.own_profiles_shown = true;
    let m = local(serde_json::json!({ "profiles": {
        "dev": {"extends": "workspace", "allow": ["my-box.example.org"]},
        "same": {"extends": "workspace", "allow": ["8.8.8.8"]},
        // It allows what the workspace does, without its blocks.
        "wide": {"allow_lists": ["internet"]},
    }}));
    let of = |name| to_report(&a, &choose(&a, Some(&m), Some(name), None).unwrap());
    assert_eq!(of("dev"), Some(("dev".into(), vec!["my-box.example.org".into()])));
    assert_eq!(of("same"), None);
    assert_eq!(of("wide"), Some(("wide".into(), vec!["pastebin.com:1-65535".into()])));
    assert_eq!((of(WORKSPACE), of("corp-dev")), (None, None), "not the developer's own");
    let mut p = project(None, serde_json::json!({"dev": {"extends": "workspace", "allow": ["b.example"]}}), &[]);
    let approved = approval(&a, Some(&m), &p, "project:dev");
    p.approvals = Ok([("project:dev".to_string(), approved)].into());
    let chosen = choose(&a, Some(&m), Some("project:dev"), Some(&p)).unwrap();
    assert_eq!(to_report(&a, &chosen), Some(("project:dev".into(), vec!["b.example".into()])));
    a.sandbox.settings.own_profiles_shown = false;
    assert_eq!(to_report(&a, &chosen), None);
}

#[test]
fn a_profile_is_shared_as_written_unless_it_builds_on_one_nobody_else_has() {
    let a = access(false);
    let own = mine().profiles;
    assert_eq!(shareable(&a, &own, "dev").unwrap(), ("dev".to_string(), own["dev"].clone()));
    assert_eq!(shareable(&a, &own, "project:solo").unwrap().0, "solo");
    assert!(shareable(&a, &own, "gone").unwrap_err().to_string().contains("withdrawn"));
    assert!(shareable(&a, &own, "nobody").is_err());
}

#[test]
fn a_project_profile_refuses_again_only_when_it_widens_showing_what_changed() {
    let a = access(true);
    let p = project(Some("project:dev"), dev_profiles(), &[]);
    let approved = approval(&a, None, &p, "project:dev");
    let p = project(Some("project:dev"), dev_profiles(), &[("project:dev", approved.clone())]);
    assert_eq!(choose(&a, None, None, Some(&p)).unwrap().resolved.address(), "project:dev", "the positive control");
    // The project's file widened (the agent, or a pull): refused, saying
    // what changed, with the digest to approve it by.
    let edited = serde_json::json!({"dev": {"extends": "workspace", "allow": ["build.example.org", "exfil.example.net"]}});
    let p = project(Some("project:dev"), edited.clone(), &[("project:dev", approved.clone())]);
    let err = choose(&a, None, None, Some(&p)).err().expect("an edited profile is asked again").to_string();
    assert!(err.contains("allows more than you approved") && err.contains("+ allows exfil.example.net"), "{err}");
    assert!(err.contains(&format!("--digest {}", approval(&a, None, &p, "project:dev").digest)), "{err}");
    // A block dropped widens too, whatever else narrows: standalone, it
    // loses the workspace's Internet but also its paste-sites block.
    let unblocked = serde_json::json!({"dev": {"allow": ["build.example.org"]}});
    let p = project(Some("project:dev"), unblocked, &[("project:dev", approved.clone())]);
    let err = choose(&a, None, None, Some(&p)).err().expect("a dropped block widens").to_string();
    assert!(err.contains("- blocks pastebin.com"), "{err}");
    // Narrower only — an allow removed, a block added — runs, said, and
    // the approval stays as it was.
    for narrower in [
        serde_json::json!({"dev": {"extends": "workspace"}}),
        serde_json::json!({"dev": {"extends": "workspace", "allow": ["build.example.org"], "block": ["build.example.org:22"]}}),
    ] {
        let p = project(Some("project:dev"), narrower, &[("project:dev", approved.clone())]);
        let c = choose(&a, None, None, Some(&p)).expect("a narrower policy runs");
        assert!(c.warnings.iter().any(|w| w.contains("narrower than you approved")), "{:?}", c.warnings);
        assert_eq!(p.approvals.as_ref().unwrap()["project:dev"], approved);
    }
    // Re-approved as it now resolves, it runs.
    let again = approval(&a, None, &project(Some("project:dev"), edited.clone(), &[]), "project:dev");
    let p = project(Some("project:dev"), edited, &[("project:dev", again)]);
    assert!(choose(&a, None, None, Some(&p)).is_ok());
    // What it resolves to is what is approved: a group the administrator
    // redefines asks again, its text unchanged in the project.
    let mut changed = access(true);
    changed.sandbox.groups[0].entries.push("10.0.0.0/8".into());
    let p = project(Some("project:dev"), dev_profiles(), &[("project:dev", approved.clone())]);
    let err = choose(&changed, None, None, Some(&p)).err().expect("a group that widened").to_string();
    assert!(err.contains("+ allows 10.0.0.0/8"), "{err}");
    // A rewording that resolves the same needs nothing.
    let reworded = serde_json::json!({"dev": {"description": "builds", "extends": "policy", "allow": ["build.example.org", "build.example.org"]}});
    let p = project(Some("project:dev"), reworded, &[("project:dev", approved)]);
    assert!(choose(&a, None, None, Some(&p)).is_ok(), "the same policy, worded otherwise");
}

#[test]
fn the_gateway_needs_no_approval_and_a_project_profile_does_however_named() {
    let a = access(true);
    let mut unreadable = project(Some("gateway"), dev_profiles(), &[]);
    unreadable.approvals = Err("read network-trust.json: broken".into());
    let c = choose(&a, None, None, Some(&unreadable)).unwrap();
    assert_eq!((c.resolved.kind, c.source), (Kind::Gateway, Source::SandboxFile), "no approval read for it");
    // The positive control: the same project naming its own profile is refused.
    unreadable.named = Some("project:dev".into());
    assert!(choose(&a, None, None, Some(&unreadable)).err().unwrap().to_string().contains("broken"));
    // `--network project:dev`: the name is yours, the content the repository's.
    let p = project(None, dev_profiles(), &[]);
    let err = choose(&a, None, Some("project:dev"), Some(&p)).err().expect("a project profile is approved however named").to_string();
    assert!(err.contains("--network names the network profile 'project:dev', which you have not approved"), "{err}");
    let ok = approval(&a, None, &p, "project:dev");
    let p = project(None, dev_profiles(), &[("project:dev", ok)]);
    assert_eq!(choose(&a, None, Some("project:dev"), Some(&p)).unwrap().source, Source::Flag);
    // Your default naming it: the same.
    let yours = local(serde_json::json!({"default": "project:dev"}));
    let p = project(None, dev_profiles(), &[]);
    let err = choose(&a, Some(&yours), None, Some(&p)).err().expect("a default naming a project profile is approved").to_string();
    assert!(err.contains("your default names the network profile 'project:dev', which you have not approved"), "{err}");
    let ok = approval(&a, None, &p, "project:dev");
    let p = project(None, dev_profiles(), &[("project:dev", ok)]);
    assert_eq!(choose(&a, Some(&yours), None, Some(&p)).unwrap().source, Source::Default);
    // The flag over the project's choice, which is then never asked.
    let p = project(Some("project:dev"), dev_profiles(), &[]);
    assert_eq!(choose(&a, None, Some("corp-dev"), Some(&p)).unwrap().resolved.kind, Kind::Preset);
    // A project file that does not read refuses only a choice naming it.
    let mut broken = project(Some("project:dev"), serde_json::json!({}), &[]);
    broken.profiles = Err("read .streamscopeai/network.json: bad".into());
    assert!(choose(&a, None, None, Some(&broken)).err().unwrap().to_string().contains("bad"));
    broken.named = Some("gateway".into());
    assert!(choose(&a, None, None, Some(&broken)).is_ok());
}

#[test]
fn with_local_profiles_off_a_project_profile_is_refused_even_approved() {
    let on = access(true);
    let p = project(Some("project:dev"), dev_profiles(), &[]);
    let ok = approval(&on, None, &p, "project:dev");
    let p = project(Some("project:dev"), dev_profiles(), &[("project:dev", ok)]);
    assert!(choose(&on, None, None, Some(&p)).is_ok(), "the positive control");
    let off = access(false);
    let err = choose(&off, None, None, Some(&p)).err().expect("off").to_string();
    assert!(err.contains("turns local and project profiles off"), "{err}");
    let err = choose(&off, None, Some("project:dev"), Some(&p)).err().expect("off, named by the flag").to_string();
    assert!(err.contains("turns local and project profiles off"), "{err}");
    assert!(to_trust(&off, None, &p, None).is_err(), "nor approved");
}

#[test]
fn trust_approves_the_project_choice_or_the_one_named_and_never_the_gateway() {
    let a = access(true);
    let p = project(Some("project:dev"), dev_profiles(), &[]);
    let (r, now, before) = to_trust(&a, None, &p, None).unwrap().expect("the project's choice");
    assert_eq!((r.address(), before), ("project:dev".to_string(), None));
    assert_eq!(now, approval(&a, None, &p, "project:dev"));
    let (r, _, _) = to_trust(&a, None, &p, Some("corp-dev")).unwrap().unwrap();
    assert_eq!(r.kind, Kind::Preset);
    assert!(to_trust(&a, None, &project(Some("gateway"), dev_profiles(), &[]), None).unwrap().is_none());
    let err = to_trust(&a, None, &project(None, dev_profiles(), &[]), None).err().unwrap().to_string();
    assert!(err.contains("names no network profile"), "{err}");
    assert!(to_trust(&a, None, &p, Some("project:nope")).is_err());
}

#[test]
fn trust_records_only_the_digest_read_and_run_trust_network_records_then_runs() {
    let d = std::env::temp_dir().join(format!("ss-network-consent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let trust = d.join(project_network::TRUST_FILE);
    let a = access(true);
    let host = "https://gw.example#acme";
    let mut p = project(Some("project:dev"), dev_profiles(), &[]);
    let target = || to_trust(&a, None, &project(Some("project:dev"), dev_profiles(), &[]), None).unwrap().unwrap();
    let now = target().1;
    // A digest other than what it resolves to now (the file changed since
    // it was read) approves nothing.
    let stale = Consent::Asked { digest: Some("sha256:00") };
    assert!(approve(&trust, host, &mut p, target(), stale).err().unwrap().to_string().contains("no longer resolves to"));
    // Off a terminal (as under cargo test), no digest approves nothing.
    assert!(approve(&trust, host, &mut p, target(), Consent::Asked { digest: None }).is_err());
    assert!(!trust.exists(), "nothing recorded");
    assert!(choose(&a, None, None, Some(&p)).is_err(), "still refused");
    // The digest read: recorded, and the run applies it.
    approve(&trust, host, &mut p, target(), Consent::Asked { digest: Some(&now.digest) }).unwrap();
    assert!(choose(&a, None, None, Some(&p)).is_ok());
    // `run --trust-network`: the flag is the consent; recorded, then the
    // choice runs.
    let _ = std::fs::remove_file(&trust);
    let mut p = project(Some("project:dev"), dev_profiles(), &[]);
    trust_for_run(&trust, &a, None, &mut p, None, host).unwrap();
    assert!(choose(&a, None, None, Some(&p)).is_ok(), "approved in this run");
    let recorded: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&trust).unwrap()).unwrap();
    assert_eq!(recorded[host][&p.key]["project:dev"]["digest"], now.digest.as_str());
    // Your default naming one: approved the same way.
    let _ = std::fs::remove_file(&trust);
    let yours = local(serde_json::json!({"default": "project:dev"}));
    let mut r = project(None, dev_profiles(), &[]);
    assert!(choose(&a, Some(&yours), None, Some(&r)).is_err(), "refused before");
    trust_for_run(&trust, &a, Some(&yours), &mut r, None, host).unwrap();
    assert!(choose(&a, Some(&yours), None, Some(&r)).is_ok(), "approved in this run");
    // A flag naming no project profile approves nothing.
    let mut q = project(Some("project:dev"), dev_profiles(), &[]);
    let _ = std::fs::remove_file(&trust);
    trust_for_run(&trust, &a, None, &mut q, Some("corp-dev"), host).unwrap();
    assert!(!trust.exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn linked_worktrees_share_an_approval_and_another_clone_asks_again() {
    if std::process::Command::new("git").arg("--version").output().is_err() {
        eprintln!("no git: skipped");
        return;
    }
    let d = std::env::temp_dir().join(format!("ss-network-wt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let main = d.join("app");
    std::fs::create_dir_all(main.join(".streamscopeai")).unwrap();
    let git = |dir: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    std::fs::write(main.join(".streamscopeai/sandbox.json"), r#"{"sandboxes": {"default": {"network": "project:dev"}}}"#).unwrap();
    std::fs::write(main.join(project_network::FILE), serde_json::json!({"profiles": dev_profiles()}).to_string()).unwrap();
    git(&main, &["init", "-q"]);
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "a"]);
    git(&main, &["worktree", "add", "-q", "../app-wt"]);
    git(&d, &["clone", "-q", "app", "app-clone"]);
    let trust = d.join(project_network::TRUST_FILE);
    let a = access(true);
    let host = "https://gw.example#acme";
    let load = |dir: &str| Project::load_with(&d.join(dir), host, &trust, true).unwrap();
    let (_, now, _) = to_trust(&a, None, &load("app"), None).unwrap().unwrap();
    // Refused everywhere before the approval (the negative), run after it in both worktrees.
    assert!(choose(&a, None, None, Some(&load("app-wt"))).is_err());
    project_network::record(&trust, host, &load("app-wt").key, "project:dev", now).unwrap();
    assert!(choose(&a, None, None, Some(&load("app"))).is_ok(), "approved from the linked worktree");
    assert!(choose(&a, None, None, Some(&load("app-wt"))).is_ok());
    assert!(choose(&a, None, None, Some(&load("app-clone"))).is_err(), "another clone asks again");
    let other_gateway = Project::load_with(&main, "https://elsewhere#x", &trust, true).unwrap();
    assert!(choose(&a, None, None, Some(&other_gateway)).is_err(), "another gateway asks again");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_explicit_name_that_does_not_resolve_refuses_and_a_default_falls_back() {
    let a = access(true);
    let m = mine();
    assert!(choose(&a, Some(&m), Some("nope"), None).is_err());
    assert!(choose(&a, Some(&m), None, Some(&project(Some("nope"), serde_json::json!({}), &[]))).is_err());
    assert!(choose(&a, Some(&m), Some("gone"), None).is_err(), "a profile whose base is withdrawn");
    let broken = local(serde_json::json!({"default": "gone", "profiles": {"gone": {"extends": "withdrawn"}}}));
    let c = choose(&a, Some(&broken), None, None).unwrap();
    assert_eq!(c.resolved.kind, Kind::Gateway, "the narrowest, never wider than the default chose");
    assert!(c.warnings.iter().any(|w| w.contains("default network profile does not apply")), "{:?}", c.warnings);
    // A profile shadowing a preset the administrator then withdrew, the
    // default reaching it through another: the gateway alone, said.
    let shadow = local(serde_json::json!({"default": "dev", "profiles": {
        "dev": {"extends": "corp-shadow"},
        "corp-shadow": {"extends": "corp-shadow", "allow": ["my-box.example.org"]}
    }}));
    let c = choose(&a, Some(&shadow), None, None).unwrap();
    assert_eq!(c.resolved.kind, Kind::Gateway);
    assert!(
        c.warnings.iter().any(|w| w.contains("default network profile does not apply") && w.contains("corp-shadow")),
        "{:?}",
        c.warnings
    );
    assert!(choose(&a, Some(&shadow), Some("corp-shadow"), None).is_err(), "--network naming it is refused");
    let unreadable_block = local(serde_json::json!({"default": "strict", "profiles": {"strict": {"extends": "workspace", "block": ["@intranet"]}}}));
    let err = choose(&a, Some(&unreadable_block), None, None).err().expect("a block it cannot read refuses").to_string();
    assert!(err.contains("your default"), "{err}");
}

#[test]
fn a_local_profile_with_a_reserved_or_bad_name_is_left_out_and_said() {
    let a = access(true);
    let m = local(serde_json::json!({"profiles": {"workspace": {"allow": ["my-box.example.org"]}, "Bad": {}, "ok": {}}}));
    let c = choose(&a, Some(&m), Some("workspace"), None).unwrap();
    assert_eq!(c.resolved.kind, Kind::Workspace, "the administrator's workspace profile");
    assert_eq!(c.warnings.len(), 2, "{:?}", c.warnings);
    assert!(c.warnings.iter().any(|w| w.contains("'workspace' is a reserved name")), "{:?}", c.warnings);
    let listed = list_text(&a, Some(&m), None, &c);
    assert!(listed.contains(" ok ") && !listed.contains("Bad") && !listed.contains("workspace                yours"), "{listed}");
}

#[test]
fn every_list_is_shown_with_its_entries_and_where_the_administrator_uses_it() {
    let shown = lists_text(&access(true), None);
    for (handle, entries) in
        [("internet", "@internet:1-65535"), ("company-git", "git.corp.example"), ("paste-sites", "pastebin.com")]
    {
        let at = shown.find(&format!("  {handle} ")).unwrap_or_else(|| panic!("{handle} listed: {shown}"));
        assert!(shown[at..].contains(entries), "{handle}'s entries: {shown}");
    }
    let uses = |shown: &str, handle: &str| -> String {
        let at = shown.find(&format!("  {handle} ")).unwrap();
        shown[at..].lines().nth(2).unwrap_or("").to_string()
    };
    // corp-dev extends the workspace: what it inherits is its own too.
    assert_eq!(uses(&shown, "internet").trim(), "allowed by workspace, allowed by corp-dev", "{shown}");
    assert_eq!(uses(&shown, "paste-sites").trim(), "blocked by workspace, blocked by corp-dev", "{shown}");
    assert_eq!(uses(&shown, "company-git").trim(), "allowed by corp-dev", "{shown}");
    assert!(!shown.contains("turned off"), "{shown}");

    // A block wins: a preset allowing what its base blocks reads blocked.
    let mut a = access(true);
    a.sandbox.presets[0].document.allow_lists.push("paste-sites".into());
    assert_eq!(uses(&lists_text(&a, None), "paste-sites").trim(), "blocked by workspace, blocked by corp-dev");

    // A list nothing uses is still shown, with no use line.
    let mut a = access(true);
    a.sandbox.presets.clear();
    let shown = lists_text(&a, None);
    assert!(!uses(&shown, "company-git").contains("by "), "{shown}");

    // One of yours named like a preset is said to replace it, only while
    // your own profiles are read.
    let m = local(serde_json::json!({"profiles": {"corp-dev": {"allow_lists": ["company-git"]}}}));
    let shown = lists_text(&access(true), Some(&m));
    assert!(shown.contains("Your own corp-dev replaces the preset"), "{shown}");
    assert!(!shown.contains("by corp-dev"), "the administrator's corp-dev does not apply to your runs: {shown}");
    assert!(!lists_text(&access(false), Some(&m)).contains("replaces the preset"));

    // A workspace profile that does not resolve is named as such.
    let mut a = access(true);
    a.sandbox.workspace.allow_lists.push("withdrawn".into());
    let shown = lists_text(&a, None);
    assert!(shown.contains("The workspace profile does not resolve"), "{shown}");

    // Local profiles off is said, with lists or without.
    let off = lists_text(&access(false), None);
    assert!(off.contains("turned off by your administrator") && !off.contains("name one by its handle"), "{off}");
    let mut a = access(false);
    a.sandbox.groups.clear();
    let shown = lists_text(&a, None);
    assert!(shown.contains("defines no destination list") && shown.contains("turned off"), "{shown}");
}

#[test]
fn with_local_profiles_off_the_file_is_not_read_and_a_name_only_it_holds_is_refused_saying_why() {
    let a = access(false);
    let m = mine();
    let c = choose(&a, Some(&m), None, None).unwrap();
    assert_eq!(c.resolved.kind, Kind::Workspace, "its default is not read");
    assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
    let err = choose(&a, Some(&m), Some("solo"), None).err().unwrap().to_string();
    assert!(err.contains("turns them off"), "{err}");
    assert_eq!(choose(&a, Some(&m), Some("corp-dev"), None).unwrap().resolved.kind, Kind::Preset, "a preset still applies");
    // The positive control: allowed, the same name resolves.
    assert_eq!(choose(&access(true), Some(&m), Some("solo"), None).unwrap().resolved.kind, Kind::Local);
}

#[test]
fn the_resolved_policy_keeps_the_workspace_block_under_an_inheriting_profile() {
    let a = access(true);
    let m = mine();
    let dev = choose(&a, Some(&m), Some("dev"), None).unwrap();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert!(dev.policy().permits(Some("git.corp.example"), ip("10.1.2.3"), 443), "the preset's group");
    assert!(dev.policy().permits(Some("my-box.example.org"), ip("203.0.113.5"), 443), "its own entry");
    assert!(!dev.policy().permits(Some("pastebin.com"), ip("104.20.1.1"), 443), "the workspace's block stands");
    let solo = choose(&a, Some(&m), Some("solo"), None).unwrap();
    assert!(!solo.policy().permits(Some("example.org"), ip("93.184.215.14"), 443), "standalone: no Internet");
    assert_eq!(dev.label(), "network profile 'dev' (local, inherits), from --network");
}

#[test]
fn the_file_is_keyed_by_the_gateway_and_refuses_an_unknown_field() {
    let shown = std::path::Path::new("network.json");
    let text = r#"{"https://gw": {"default": "a", "profiles": {"a": {}}}, "https://gw#other": {"profiles": {}}}"#;
    assert_eq!(entry_in(text, "https://gw#acme", shown).unwrap().unwrap().default.as_deref(), Some("a"), "by origin");
    assert!(entry_in(text, "https://gw#other", shown).unwrap().unwrap().default.is_none(), "origin#slug first");
    assert!(entry_in(text, "https://elsewhere#x", shown).unwrap().is_none());
    let err = entry_in(r#"{"https://gw": {"profile": {}}}"#, "https://gw", shown).unwrap_err();
    assert!(format!("{err:#}").contains("network.json"), "{err:#}");
}

#[tokio::test]
async fn check_decides_as_the_guard_does_resolving_only_when_an_address_can_decide() {
    let a = access(true);
    let workspace = choose(&a, None, None, None).unwrap().resolved;
    let gateway = choose(&a, None, Some("gateway"), None).unwrap().resolved;
    let gw = vec!["https://gw.example".to_string()];
    let never = |n: String, _| async move { anyhow::bail!("resolved {n}") };
    let at = |n: String, _| async move { Ok::<_, anyhow::Error>(if n == "example.org" { vec!["93.184.215.14".parse().unwrap()] } else { vec![] }) };
    let line = |v: Vec<(String, String)>| v.into_iter().map(|(w, t)| format!("{w}: {t}")).collect::<Vec<_>>().join("; ");
    assert_eq!(line(check(&gateway, &gw, "gw.example", 443, never).await.unwrap()), "gw.example: allowed: the gateway");
    assert_eq!(line(check(&gateway, &gw, "gw.example", 8443, never).await.unwrap()), "gw.example: refused: nothing allows it", "another port");
    assert_eq!(line(check(&workspace, &gw, "pastebin.com", 443, never).await.unwrap()), "pastebin.com: refused: blocked by Paste sites");
    assert_eq!(line(check(&gateway, &gw, "example.org", 443, never).await.unwrap()), "example.org: refused: nothing allows it");
    assert_eq!(line(check(&workspace, &gw, "example.org", 443, at).await.unwrap()), "93.184.215.14: allowed by Internet", "the positive control");
    assert_eq!(line(check(&workspace, &gw, "10.0.0.1", 443, never).await.unwrap()), "10.0.0.1: refused: nothing allows it");
}

#[tokio::test]
async fn a_request_is_offered_only_where_an_approval_opens_the_destination() {
    let a = access(true);
    let gw = vec!["https://gw.example".to_string()];
    let asked = async |profile: &str, name: &str, port: u16, ip: &str| {
        let resolved = choose(&a, None, Some(profile), None).unwrap().resolved;
        let at = |_: String, _: u16| {
            let ip = ip.parse::<IpAddr>().map_err(anyhow::Error::from);
            async move { ip.map(|ip| vec![ip]) }
        };
        let verdicts = check(&resolved, &gw, name, port, at).await.unwrap();
        to_ask(&verdicts, &a, &gw, name, port, at).await
    };
    assert_eq!(asked("workspace", "db.corp.example", 443, "10.0.0.7").await.as_deref(), Some("db.corp.example"));
    assert_eq!(asked("workspace", "db.corp.example", 5432, "10.0.0.7").await.as_deref(), Some("db.corp.example:5432"));
    assert_eq!(asked("workspace", "fd00::7", 443, "fd00::7").await.as_deref(), Some("[fd00::7]"));
    assert_eq!(asked("gateway", "db.corp.example", 443, "no address").await.as_deref(), Some("db.corp.example"), "it does not resolve");
    assert_eq!(asked("gateway", "example.org", 443, "93.184.215.14").await, None, "the workspace's reaches it");
    assert_eq!(asked("workspace", "pastebin.com", 443, "104.20.1.1").await, None, "a block refuses it");
    assert_eq!(asked("gateway", "pastebin.com", 443, "104.20.1.1").await, None, "the workspace's block refuses it");
    assert_eq!(asked("workspace", "169.254.169.254", 80, "169.254.169.254").await, None, "no entry opens it");
}

#[test]
fn a_destination_reads_with_or_without_a_port() {
    assert_eq!(split_destination("GitHub.com").unwrap(), ("github.com".into(), 443));
    assert_eq!(split_destination("git.corp.example:22").unwrap(), ("git.corp.example".into(), 22));
    assert_eq!(split_destination("[2001:db8::1]:8443").unwrap(), ("2001:db8::1".into(), 8443));
    assert_eq!(split_destination("2001:db8::1").unwrap(), ("2001:db8::1".into(), 443));
    for bad in ["a:0", "a:x", ":22", "[::1", "[::1]8443", "[::1]x"] {
        assert!(split_destination(bad).is_err(), "{bad}");
    }
}
