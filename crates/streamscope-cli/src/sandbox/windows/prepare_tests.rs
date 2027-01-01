use super::*;

#[test]
fn exec_gives_a_client_the_folders_a_run_of_it_names() {
    let profile = Path::new(r"C:\Users\dev");
    let appdata = Path::new(r"C:\Users\dev\AppData\Roaming");
    let of = |name: &str, appdata: Option<&Path>| {
        config_vars(crate::sandbox::profiles::agent_for(name).expect("known"), profile, appdata, None)
    };
    assert_eq!(of("codex", Some(appdata)), [("CODEX_HOME".to_string(), profile.join(".codex").to_string_lossy().into_owned())]);
    assert_eq!(
        of("goose", Some(appdata)),
        [("GOOSE_PATH_ROOT".to_string(), appdata.join("Block").join("goose").to_string_lossy().into_owned())]
    );
    // `~` alone is the profile; a value under an unknown %APPDATA% is left out.
    assert_eq!(of("gemini", None), [("GEMINI_CLI_HOME".to_string(), profile.to_string_lossy().into_owned())]);
    assert!(of("goose", None).is_empty());
}
use crate::sandbox::profiles::agent_for;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ssai-prepare-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dunce::canonicalize(&dir).unwrap()
}

/// A profile holding a project, and a spec for `command` in it.
fn setup(name: &str, command: &str, env: &[(&str, &str)]) -> (PathBuf, LaunchSpec) {
    setup_in(&scratch(name), command, env)
}

/// [`setup`] in an existing profile, keeping what it holds.
fn setup_in(profile: &Path, command: &str, env: &[(&str, &str)]) -> (PathBuf, LaunchSpec) {
    let profile = profile.to_path_buf();
    let root = profile.join("project");
    std::fs::create_dir_all(&root).unwrap();
    let spec = LaunchSpec {
        run_keys: None,
        passes: vec![],
        opencode_servers: None,
        claude: Default::default(),
        forward: Vec::new(),
        command: command.into(),
        args: vec!["--resume".into()],
        project_root: root.clone(),
        cwd: root,
        proxy_origins: vec![],
        destinations: Default::default(),
        network_label: String::new(),
        local_profile: None,
        rules: None,
        default_image: None,
        env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        ca_files: vec![],
        ca_bundle: None,
        home_files: vec![],
        client_files: vec![],
        private_root: false,
        opencode: None,
        tool_clients: Vec::new(),
    };
    (profile, spec)
}

fn run(spec: &mut LaunchSpec, profile: &Path) -> RunDirs {
    let agent = agent_for(&spec.command);
    let copies = profile.join("ssai-sandbox");
    prepare(spec, agent, &Host { profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: Some(&copies) }).unwrap()
}

fn json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn claude_gets_its_config_folder_first_and_its_onboarding_seeded() {
    let (profile, mut spec) = setup("claude", "claude", &[("FOO", "1")]);
    let dirs = run(&mut spec, &profile);
    let folder = profile.join(".claude");
    assert!(folder.is_dir());
    assert_eq!(spec.env[0], ("CLAUDE_CONFIG_DIR".to_string(), folder.to_string_lossy().into_owned()));
    assert_eq!(spec.env[1], ("FOO".to_string(), "1".to_string()));
    assert_eq!(dirs.state, vec![folder.clone()]);
    assert_eq!(json(&folder.join(".claude.json")), serde_json::json!({"hasCompletedOnboarding": true}));
    assert!(!folder.join(".claude.json.ssai-tmp").exists());
    // Claude has no Windows arguments.
    assert_eq!(spec.args, ["--resume"]);
    let _ = std::fs::remove_dir_all(&profile);
}

/// The developer's `NODE_EXTRA_CA_CERTS` reaches the run when the run sets
/// none, its file granted when inside the profile; the run's own (any
/// case, as a `--ca-file` or gateway bundle sets it) wins.
#[test]
fn the_developers_node_ca_is_carried_only_where_nothing_else_sets_trust() {
    // One case: a fresh profile holding a root, the run changed by
    // `adjust`, the developer's variable naming the root (or one outside).
    let case = |name: &str, adjust: &dyn Fn(&mut LaunchSpec), inside: bool| {
        let (profile, mut spec) = setup(name, "gemini", &[]);
        let outside = scratch(&format!("{name}-outside"));
        let root = if inside { profile.join("certs").join("root.pem") } else { outside.join("root.pem") };
        std::fs::create_dir_all(root.parent().unwrap()).unwrap();
        std::fs::write(&root, "pem").unwrap();
        adjust(&mut spec);
        let host = Host { profile: &profile, appdata: None, node_ca: Some(&root), own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None };
        let dirs = prepare(&mut spec, None, &host).unwrap();
        let carried = last(&spec.env, "NODE_EXTRA_CA_CERTS").map(str::to_string);
        let granted = dirs.files.contains(&root);
        for dir in [profile, outside] {
            let _ = std::fs::remove_dir_all(dir);
        }
        (carried, granted, root)
    };
    let (carried, granted, root) = case("nodeca-set", &|_| {}, true);
    assert_eq!(carried.as_deref(), Some(root.to_str().unwrap()));
    assert!(granted);
    let (carried, granted, _) =
        case("nodeca-run", &|s| s.env.push(("node_extra_ca_certs".into(), "C:/run.pem".into())), true);
    assert_eq!(carried.as_deref(), Some("C:/run.pem"));
    assert!(!granted);
    // Outside the profile: carried, not granted (every account reads there).
    let (carried, granted, root) = case("nodeca-away", &|_| {}, false);
    assert_eq!(carried.as_deref(), Some(root.to_str().unwrap()));
    assert!(!granted);
}

/// Gemini CLI's variable names the home it keeps `.gemini` in: set to
/// the profile, with `.gemini` the folder granted; a `--env` home moves
/// the granted folder with it.
#[test]
fn gemini_gets_the_profile_as_its_home_and_its_gemini_folder_granted() {
    let (profile, mut spec) = setup("gemini", "gemini", &[]);
    let dirs = run(&mut spec, &profile);
    assert_eq!(spec.env[0], ("GEMINI_CLI_HOME".to_string(), profile.to_string_lossy().into_owned()));
    assert_eq!(dirs.state, vec![profile.join(".gemini")]);
    assert!(profile.join(".gemini").is_dir());
    let mine = scratch("gemini-elsewhere");
    let (profile2, mut spec) = setup("gemini-env", "gemini", &[("GEMINI_CLI_HOME", mine.to_str().unwrap())]);
    let dirs = run(&mut spec, &profile2);
    assert_eq!(dirs.state, vec![mine.join(".gemini")]);
    assert_eq!(spec.env.iter().filter(|(k, _)| k == "GEMINI_CLI_HOME").count(), 1);
    for dir in [profile, profile2, mine] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Goose's root is in the roaming folder, where provision writes its
/// config: the variable and the granted folder are both there; a host
/// that does not know the roaming folder refuses by name.
#[test]
fn goose_gets_its_root_in_the_roaming_folder() {
    let (profile, mut spec) = setup("goose", "goose", &[]);
    let appdata = profile.join("Roaming");
    let dirs = prepare(&mut spec, agent_for("goose"), &Host { profile: &profile, appdata: Some(&appdata), node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None })
        .unwrap();
    let root = appdata.join("Block").join("goose");
    assert_eq!(spec.env[0], ("GOOSE_PATH_ROOT".to_string(), root.to_string_lossy().into_owned()));
    assert_eq!(dirs.state, vec![root.clone()]);
    assert!(root.is_dir());
    let (profile2, mut spec) = setup("goose-noappdata", "goose", &[]);
    let err = prepare(&mut spec, agent_for("goose"), &Host { profile: &profile2, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None })
        .unwrap_err();
    assert!(err.to_string().contains("GOOSE_PATH_ROOT"), "{err}");
    for dir in [profile, profile2] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn the_seed_keeps_the_clients_state_and_never_overrides_a_set_key() {
    let (profile, mut spec) = setup("seedkeep", "claude", &[]);
    let folder = profile.join(".claude");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(".claude.json"), r#"{"theme":"dark","numStartups":3}"#).unwrap();
    run(&mut spec, &profile);
    assert_eq!(
        json(&folder.join(".claude.json")),
        serde_json::json!({"theme": "dark", "numStartups": 3, "hasCompletedOnboarding": true})
    );
    // Set, even to false: the client's answer, kept.
    std::fs::write(folder.join(".claude.json"), r#"{"hasCompletedOnboarding":false}"#).unwrap();
    run(&mut spec, &profile);
    assert_eq!(json(&folder.join(".claude.json")), serde_json::json!({"hasCompletedOnboarding": false}));
    // Not an object: left as it is.
    std::fs::write(folder.join(".claude.json"), "[1]").unwrap();
    run(&mut spec, &profile);
    assert_eq!(std::fs::read_to_string(folder.join(".claude.json")).unwrap(), "[1]");
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn codex_gets_its_home() {
    let (profile, mut spec) = setup("codex", "codex", &[]);
    let dirs = run(&mut spec, &profile);
    let folder = profile.join(".codex");
    assert!(folder.is_dir());
    assert_eq!(spec.env[0], ("CODEX_HOME".to_string(), folder.to_string_lossy().into_owned()));
    assert_eq!(dirs.state, vec![folder.clone()]);
    // No seed for Codex.
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn a_users_env_wins_and_names_the_folder_granted_and_seeded() {
    let mine = scratch("mine-elsewhere").join("cfg");
    let mine_text = mine.to_string_lossy().into_owned();
    let (profile, mut spec) = setup("userenv", "claude", &[("CLAUDE_CONFIG_DIR", &mine_text)]);
    let dirs = run(&mut spec, &profile);
    assert_eq!(last(&spec.env, "CLAUDE_CONFIG_DIR"), Some(mine_text.as_str()));
    assert_eq!(spec.env.iter().filter(|(k, _)| k == "CLAUDE_CONFIG_DIR").count(), 1);
    assert_eq!(dirs.state, vec![mine.clone()]);
    assert_eq!(json(&mine.join(".claude.json"))["hasCompletedOnboarding"], serde_json::json!(true));
    assert!(!profile.join(".claude").exists());
    // A relative folder is refused, by name.
    let (profile2, mut spec) = setup("userenv-rel", "claude", &[("claude_config_dir", "cfg")]);
    let err = prepare(&mut spec, agent_for("claude"), &Host { profile: &profile2, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None })
        .unwrap_err();
    assert!(err.to_string().contains("CLAUDE_CONFIG_DIR"), "{err}");
    for dir in [profile, profile2, mine.parent().unwrap().to_path_buf()] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A config folder the grant would refuse (the whole profile) is refused
/// before anything is created or seeded in it.
#[test]
fn a_refused_config_folder_is_never_seeded() {
    let (profile, mut spec) = setup("refused-cfg", "claude", &[]);
    spec.env.push(("CLAUDE_CONFIG_DIR".into(), profile.to_string_lossy().into_owned()));
    let err = prepare(&mut spec, agent_for("claude"), &Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None })
        .unwrap_err();
    assert!(err.to_string().contains("refuses the client's folder"), "{err}");
    assert!(!profile.join(".claude.json").exists(), "the profile was seeded before the refusal");
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn a_client_without_a_profile_is_changed_only_for_git() {
    let (profile, mut spec) = setup("plain", "my-own-agent", &[]);
    let dirs = run(&mut spec, &profile);
    assert!(dirs.state.is_empty());
    assert_eq!(spec.args, ["--resume"]);
    assert!(spec.env.iter().all(|(k, _)| k.starts_with("GIT_CONFIG_")), "{:?}", spec.env);
    let _ = std::fs::remove_dir_all(&profile);
}

/// OpenCode is pointed, by its own variable, at the copy of the folder
/// provision writes its configuration into, and the copy alone is
/// granted — its source never; a run naming that folder is handed the
/// copy too. In a project the run's own value (the project's folder) wins.
#[test]
fn opencode_reads_a_copy_of_the_developers_config_folder_and_only_the_copy_is_granted() {
    let var = |spec: &LaunchSpec| spec.env.iter().filter(|(k, _)| k == "OPENCODE_CONFIG_DIR").map(|(_, v)| v.clone()).collect::<Vec<_>>();
    let (profile, mut spec) = setup("opencode", "opencode", &[]);
    let dirs = run(&mut spec, &profile);
    let config = profile.join(".config").join("opencode");
    let copy = profile.join("ssai-sandbox").join("opencode-config");
    assert_eq!(spec.env[0], ("OPENCODE_CONFIG_DIR".to_string(), copy.to_string_lossy().into_owned()));
    assert_eq!(dirs.state, vec![copy.clone()]);
    assert!(copy.is_dir());
    assert!(!config.exists(), "the developer's folder is neither created nor granted");
    let table = agent_for("opencode").unwrap().windows_config[0].copy.unwrap();
    assert_eq!(dirs.copies, [Copied { source: config.clone(), copy: copy.clone(), table, tool: false }]);
    // Planned, not filled: only a run's refresh fills it, under the run
    // lock (`config_copy::filled`).
    assert!(!crate::sandbox::windows::config_copy::filled(&copy));
    // The developer's folder named by the run, spelled in another case:
    // the copy, as the run's last value.
    let shouted = config.to_string_lossy().to_uppercase();
    let (_, mut named) = setup_in(&profile, "opencode", &[("OPENCODE_CONFIG_DIR", shouted.as_str())]);
    let dirs = run(&mut named, &profile);
    assert_eq!(var(&named).last().unwrap(), &copy.to_string_lossy().into_owned());
    assert_eq!(dirs.state, vec![copy.clone()]);
    let (_, mut named) = setup_in(&profile, "opencode", &[("OPENCODE_CONFIG_DIR", &config.to_string_lossy())]);
    let dirs = run(&mut named, &profile);
    assert_eq!(var(&named).last().unwrap(), &copy.to_string_lossy().into_owned());
    assert_eq!(dirs.state, vec![copy.clone()]);
    assert_eq!(dirs.copies.len(), 1);
    let _ = std::fs::remove_dir_all(&profile);

    // Positive control: another folder named by the run is that folder,
    // granted as it is, no copy made.
    let (profile, mut spec) = setup("opencode-project", "opencode", &[]);
    let project = profile.join("project").join(".opencode");
    spec.env.push(("OPENCODE_CONFIG_DIR".into(), project.to_string_lossy().into_owned()));
    let dirs = run(&mut spec, &profile);
    assert_eq!(dirs.state, vec![project.clone()]);
    assert!(dirs.copies.is_empty());
    assert_eq!(var(&spec), [project.to_string_lossy().into_owned()]);
    assert!(!profile.join("ssai-sandbox").exists());
    let _ = std::fs::remove_dir_all(&profile);
}

/// A client's withheld folders are made and denied; no other client has any.
#[test]
fn claudes_ide_folder_is_withheld() {
    let (profile, mut spec) = setup("withheld", "claude", &[]);
    let dirs = run(&mut spec, &profile);
    let ide = profile.join(".claude").join("ide");
    assert!(ide.is_dir());
    assert_eq!(dirs.withheld, [ide]);
    let (profile2, mut spec) = setup("withheld-codex", "codex", &[]);
    assert!(run(&mut spec, &profile2).withheld.is_empty());
    let _ = std::fs::remove_dir_all(&profile);
    let _ = std::fs::remove_dir_all(&profile2);
}

/// Without a folder for the copy, a client handed one is refused;
/// another is not.
#[test]
fn a_copy_with_no_folder_to_keep_it_is_refused() {
    let (profile, mut spec) = setup("nocopies", "opencode", &[]);
    let host = Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None };
    let err = prepare(&mut spec, agent_for("opencode"), &host).unwrap_err();
    assert!(format!("{err:#}").contains("no folder for its copy"), "{err:#}");
    let (_, mut spec) = setup_in(&profile, "claude", &[]);
    assert!(prepare(&mut spec, agent_for("claude"), &host).is_ok());
    let _ = std::fs::remove_dir_all(&profile);
}

/// A copy that would be kept outside the developer's private folders
/// refuses the client, before anything is made there; under a private root
/// it is kept as in the profile.
#[test]
fn a_copy_outside_the_profile_is_refused_and_one_under_a_private_root_is_not() {
    let (profile, mut spec) = setup("copyoutside", "opencode", &[]);
    let outside = profile.with_extension("elsewhere");
    let host = |private: &'static dyn Fn(&Path) -> bool| Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private, git_identity: &[], git_global: None, copies: Some(&outside) };
    let err = prepare(&mut spec, agent_for("opencode"), &host(&|_| false)).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains(&*outside.to_string_lossy()) && text.contains("unset XDG_CONFIG_HOME") && text.find("revoke --all") < text.find("unset XDG_CONFIG_HOME"), "{text}");
    assert!(!outside.exists(), "nothing is made there");
    let (_, mut spec) = setup_in(&profile, "opencode", &[]);
    let dirs = prepare(&mut spec, agent_for("opencode"), &host(&|_| true)).unwrap();
    assert_eq!(dirs.state, [outside.join("opencode-config")]);
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&profile);
}

/// The run, `ssai sandbox exec` and the end-of-run report name the same
/// copy; a run naming another folder has none to report.
#[test]
fn the_copy_is_one_folder_for_the_run_and_exec() {
    let profile = Path::new(r"C:\Users\dev");
    let copies = Path::new(r"C:\Users\dev\AppData\Local\streamscopeai\config\sandbox");
    let opencode = agent_for("opencode").unwrap();
    let copy = copies.join("opencode-config");
    assert_eq!(
        config_vars(opencode, profile, None, Some(copies)),
        [("OPENCODE_CONFIG_DIR".to_string(), copy.to_string_lossy().into_owned())]
    );
    // Unknown: left out of exec's variables.
    assert!(config_vars(opencode, profile, None, None).is_empty());
}

/// A client that reads no variable but the home: `USERPROFILE` is the
/// developer's profile, and only the client's folder in it is granted.
#[test]
fn a_home_only_client_is_given_the_profile_and_granted_its_folder_alone() {
    let (profile, mut spec) = setup("ocr", "ocr", &[]);
    let dirs = run(&mut spec, &profile);
    assert_eq!(spec.env[0], ("USERPROFILE".to_string(), profile.to_string_lossy().into_owned()));
    assert_eq!(dirs.state, vec![profile.join(".opencodereview")]);
    let _ = std::fs::remove_dir_all(&profile);
}

/// Open Code Review's config as its template writes it, for `protocol`.
fn ocr_config(protocol: &str) -> String {
    serde_json::json!({
        "provider": "streamscope",
        "custom_providers": { "streamscope": {
            "protocol": protocol, "url": "https://gw.example/v1", "api_key": "sk-ocr",
            "model": "review", "models": ["review"],
        }},
        "mcp_servers": { "web": { "type": "remote", "url": "https://gw.example/mcp/web" } },
    })
    .to_string()
}

/// A profile holding a project and Open Code Review's provisioned config,
/// and a spec for `command` that may run it as a tool.
fn with_ocr(name: &str, command: &str, env: &[(&str, &str)]) -> (PathBuf, LaunchSpec, PathBuf) {
    let (profile, mut spec) = setup(name, command, env);
    let config = profile.join(".opencodereview").join("config.json");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, ocr_config("anthropic")).unwrap();
    spec.tool_clients.push(crate::sandbox::ToolClient {
        client_id: OCR_CLIENT_ID.into(),
        sign_in: false,
        profile: agent_for(OCR_CLIENT_ID).unwrap(),
        files: vec![config.clone()],
        home_files: vec![],
    });
    (profile, spec, config)
}

/// The developer's folder reached through a link (a dotfiles checkout)
/// and named by its real path is still the developer's: handed the copy.
#[cfg(unix)]
#[test]
fn the_developers_folder_named_by_its_real_path_is_handed_the_copy() {
    let base = std::env::temp_dir().join(format!("ssai-cf-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (profile, dotfiles, copies) = (base.join("home"), base.join("dotfiles"), base.join("copies"));
    std::fs::create_dir_all(dotfiles.join("opencode")).unwrap();
    std::fs::create_dir_all(&profile).unwrap();
    std::os::unix::fs::symlink(&dotfiles, profile.join(".config")).unwrap();
    let c = &agent_for("opencode").unwrap().windows_config[0];
    let real = dunce::canonicalize(dotfiles.join("opencode")).unwrap();
    let at = config_folder(c, Some(&real), &profile, None, Some(&copies)).unwrap();
    assert_eq!(at.value, copies.join("opencode-config"));
    assert!(at.copy_of.is_some());
    // Positive control: an unrelated folder is that folder.
    let other = base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    let at = config_folder(c, Some(&other), &profile, None, Some(&copies)).unwrap();
    assert_eq!((at.value, at.copy_of), (other, None));
    let _ = std::fs::remove_dir_all(&base);
}

/// OpenCode run as a tool, its variable naming the developer's folder: it
/// is handed the copy, as its own run would be — the variable rewritten
/// to the copy, the copy granted, the developer's folder never.
#[test]
fn a_tool_kept_as_a_copy_is_handed_the_copy() {
    let tool = |spec: &mut LaunchSpec| {
        spec.tool_clients.push(crate::sandbox::ToolClient {
            client_id: "opencode".into(),
            sign_in: false,
            profile: agent_for("opencode").unwrap(),
            files: vec![],
            home_files: vec![],
        })
    };
    let (profile, _) = setup("tool-oc-probe", "claude", &[]);
    let config = profile.join(".config").join("opencode");
    let copy = profile.join("ssai-sandbox").join("opencode-config");
    let named = config.to_string_lossy().into_owned();
    let (_, mut spec) = setup_in(&profile, "claude", &[("OPENCODE_CONFIG_DIR", named.as_str())]);
    tool(&mut spec);
    let dirs = run(&mut spec, &profile);
    assert_eq!(last(&spec.env, "OPENCODE_CONFIG_DIR"), Some(copy.to_string_lossy().as_ref()), "{:?}", spec.env);
    assert!(dirs.state.contains(&copy) && !dirs.state.contains(&config), "{:?}", dirs.state);
    assert_eq!(dirs.copies.iter().map(|c| c.copy.as_path()).collect::<Vec<_>>(), [copy.as_path()]);
    assert!(dirs.copies[0].tool, "a tool's copy never refuses the run");
    // Positive control: the tool's variable naming another folder is
    // neither rewritten nor handed a copy.
    let (_, mut spec) = setup_in(&profile, "claude", &[("OPENCODE_CONFIG_DIR", r"C:\elsewhere\oc")]);
    tool(&mut spec);
    let dirs = run(&mut spec, &profile);
    assert!(dirs.copies.is_empty(), "{:?}", dirs.copies);
    assert_ne!(last(&spec.env, "OPENCODE_CONFIG_DIR"), Some(copy.to_string_lossy().as_ref()));
    // Its copy would be kept outside the profile: the tool is left out,
    // never the run.
    let outside = profile.with_extension("elsewhere");
    let (_, mut spec) = setup_in(&profile, "claude", &[("OPENCODE_CONFIG_DIR", named.as_str())]);
    tool(&mut spec);
    let host = Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: Some(&outside) };
    let dirs = prepare(&mut spec, agent_for("claude"), &host).unwrap();
    assert!(dirs.copies.is_empty() && !outside.exists(), "{:?}", dirs.copies);
    assert_eq!(dirs.state.len(), 1, "the client's own alone: {:?}", dirs.state);
    let _ = std::fs::remove_dir_all(&profile);
}

/// Under a client whose run already reads the developer's profile as its
/// home (Aider), the tool reads its own config there: its folder and file
/// are granted, no variable is carried.
#[test]
fn a_tool_sharing_the_launched_clients_home_is_granted_its_folder_and_files() {
    let (profile, mut spec, config) = with_ocr("tool-aider", "aider", &[]);
    let dirs = run(&mut spec, &profile);
    assert!(dirs.state.contains(&profile.join(".opencodereview")), "{:?}", dirs.state);
    assert!(dirs.files.contains(&config), "{:?}", dirs.files);
    assert!(last(&spec.env, "OCR_LLM_TOKEN").is_none(), "{:?}", spec.env);
    let _ = std::fs::remove_dir_all(&profile);
}

/// Under a client whose run keeps the account's own home (Claude Code),
/// Open Code Review is handed its endpoint in its variables, and given
/// none of its files; a run without the tool carries none (the control),
/// and a run naming one of the endpoint variables itself is left alone.
#[test]
fn a_tool_outside_the_launched_clients_home_is_handed_its_endpoint() {
    let (profile, mut spec, config) = with_ocr("tool-claude", "claude", &[]);
    let dirs = run(&mut spec, &profile);
    for (k, v) in [
        ("OCR_LLM_URL", "https://gw.example/v1/messages"),
        ("OCR_LLM_TOKEN", "sk-ocr"),
        ("OCR_LLM_MODEL", "review"),
        ("OCR_LLM_PROTOCOL", "anthropic"),
        ("OCR_NO_UPDATE", "1"),
    ] {
        assert_eq!(last(&spec.env, k), Some(v), "{k}: {:?}", spec.env);
    }
    assert!(!dirs.files.contains(&config) && !dirs.state.contains(&profile.join(".opencodereview")));
    let _ = std::fs::remove_dir_all(&profile);

    let (profile, mut spec) = setup("tool-none", "claude", &[]);
    run(&mut spec, &profile);
    assert!(OCR_ENDPOINT_VARS.iter().all(|v| last(&spec.env, v).is_none()), "{:?}", spec.env);
    let _ = std::fs::remove_dir_all(&profile);

    let (profile, mut spec, _) = with_ocr("tool-own", "claude", &[("OCR_LLM_URL", "https://mine.example")]);
    run(&mut spec, &profile);
    assert_eq!(last(&spec.env, "OCR_LLM_URL"), Some("https://mine.example"));
    assert!(last(&spec.env, "OCR_LLM_TOKEN").is_none(), "{:?}", spec.env);
    let _ = std::fs::remove_dir_all(&profile);
}

/// The endpoint is read only from the shape the template writes, each of
/// its protocols as Open Code Review names it; any other shape carries
/// nothing.
#[test]
fn only_the_provisioned_config_shape_becomes_the_endpoint_variables() {
    for protocol in ["anthropic", "openai", "openai-responses"] {
        let env = ocr_env(ocr_config(protocol).as_bytes(), None).unwrap();
        assert!(env.contains(&("OCR_LLM_PROTOCOL".to_string(), protocol.to_string())), "{env:?}");
        assert!(env.contains(&("OCR_LLM_TOKEN".to_string(), "sk-ocr".to_string())), "{env:?}");
    }
    // The config of a workspace that asks for the sandbox.
    let asks = ocr_config("openai").replace(r#""api_key":"sk-ocr""#, r#""api_key_cmd":"ssai run-key open-code-review --workspace w""#);
    assert!(asks.contains("api_key_cmd"), "{asks}");
    let env = ocr_env(asks.as_bytes(), Some("rk-run")).unwrap();
    assert!(env.contains(&("OCR_LLM_TOKEN".to_string(), "rk-run".to_string())), "{env:?}");
    assert!(ocr_env(asks.as_bytes(), None).is_err());
    let edited = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut doc: serde_json::Value = serde_json::from_str(&ocr_config("openai")).unwrap();
        edit(&mut doc);
        ocr_env(doc.to_string().as_bytes(), None)
    };
    let entry = |doc: &mut serde_json::Value| doc["custom_providers"]["streamscope"].as_object_mut().unwrap().clone();
    type Edit<'a> = &'a dyn Fn(&mut serde_json::Value);
    let refused: [(&str, Edit); 6] = [
        ("api_key_cmd", &|d| {
            let mut e = entry(d);
            e.remove("api_key");
            e.insert("api_key_cmd".into(), "pass show gw".into());
            d["custom_providers"]["streamscope"] = e.into();
        }),
        ("a preset provider", &|d| d["provider"] = "anthropic".into()),
        ("the legacy llm section", &|d| {
            d.as_object_mut().unwrap().remove("provider");
            d["llm"] = serde_json::json!({ "url": "https://x", "auth_token": "t", "model": "m" });
        }),
        ("bedrock", &|d| d["custom_providers"]["streamscope"]["protocol"] = "anthropic-bedrock".into()),
        ("a timeout", &|d| d["custom_providers"]["streamscope"]["timeout_sec"] = 30.into()),
        ("an empty key", &|d| d["custom_providers"]["streamscope"]["api_key"] = "".into()),
    ];
    for (what, edit) in refused {
        assert!(edited(edit).is_err(), "{what} was accepted");
    }
    assert!(ocr_env(b"not json", None).is_err());
}

/// The variable carries the address Open Code Review would post to from
/// its file: an Anthropic base is completed as its file reader completes
/// it (its variable reader would append the messages path to `/v1`
/// again); an OpenAI one travels as written.
#[test]
fn an_anthropic_endpoint_is_carried_as_the_file_would_resolve_it() {
    for (base, posted) in [
        ("https://gw.example", "https://gw.example/v1/messages"),
        ("https://gw.example/", "https://gw.example/v1/messages"),
        ("https://gw.example/v1", "https://gw.example/v1/messages"),
        ("https://gw.example/v1/", "https://gw.example/v1/messages"),
        ("https://gw.example/v1/messages", "https://gw.example/v1/messages"),
        ("https://gw.example/api/v1", "https://gw.example/api/v1/messages"),
        ("https://gw.example/v1/anthropic", "https://gw.example/v1/anthropic"),
        ("https://gw.example/v2", "https://gw.example/v2/v1/messages"),
    ] {
        assert_eq!(anthropic_messages_url(base), posted, "{base}");
    }
    let env = ocr_env(ocr_config("openai").as_bytes(), None).unwrap();
    assert!(env.contains(&("OCR_LLM_URL".to_string(), "https://gw.example/v1".to_string())), "{env:?}");
}

/// A uv or pipx launcher: its environment and the Python it was made
/// with are granted when in the profile; another tool's environment, a
/// Python outside the profile, and a `home` holding no interpreter are not.
#[test]
fn a_python_tool_launcher_reaches_its_environment_and_its_python() {
    let (profile, mut spec) = setup("venv", "aider", &[]);
    let appdata = profile.join("AppData").join("Roaming");
    let bin = profile.join(".local").join("bin");
    let python = appdata.join("uv").join("python").join("cpython-3.12");
    let aider = appdata.join("uv").join("tools").join("aider-chat");
    let other = appdata.join("uv").join("tools").join("other");
    let pipx = profile.join("pipx").join("venvs").join("aider-chat");
    for d in [&bin, &python, &aider.join("Scripts"), &other.join("Scripts"), &pipx.join("Scripts")] {
        std::fs::create_dir_all(d).unwrap();
    }
    for f in [python.join("python.exe"), bin.join("aider.exe"), aider.join("Scripts").join("aider.exe"), other.join("Scripts").join("vibe.exe"), pipx.join("Scripts").join("aider.exe")] {
        std::fs::write(f, b"").unwrap();
    }
    std::fs::write(aider.join("pyvenv.cfg"), format!("home = {}\nversion = 3.12\n", python.display())).unwrap();
    std::fs::write(pipx.join("pyvenv.cfg"), "home = C:\\Program Files\\Python312\n").unwrap();
    let program = bin.join("aider.exe");
    let host = Host { profile: &profile, appdata: Some(&appdata), node_ca: None, own_dir: None, program: Some(&program), private: &|_| false, git_identity: &[], git_global: None, copies: None };
    let dirs = prepare(&mut spec, agent_for("aider"), &host).unwrap();
    assert_eq!(dirs.tools, vec![bin.clone(), aider.clone(), python.clone(), pipx.clone()]);
    // A `home` without the interpreter in it is not granted.
    std::fs::remove_file(python.join("python.exe")).unwrap();
    let (other, mut again) = setup("venv-again", "aider", &[]);
    let dirs = prepare(&mut again, agent_for("aider"), &host).unwrap();
    assert_eq!(dirs.tools, vec![bin.clone(), aider.clone(), pipx.clone()]);
    // A `home` spelled inside the profile that resolves outside it is not.
    let outside = scratch("venv-outside");
    std::fs::write(outside.join("python.exe"), b"").unwrap();
    let dotted = profile.join("x").join("..").join("..").join(outside.file_name().unwrap());
    std::fs::create_dir_all(profile.join("x")).unwrap();
    std::fs::write(aider.join("pyvenv.cfg"), format!("home = {}\n", dotted.display())).unwrap();
    let dirs = prepare(&mut again, agent_for("aider"), &host).unwrap();
    assert_eq!(dirs.tools, vec![bin, aider.clone(), pipx]);
    // A program found anywhere else names no environment, whatever its name.
    let elsewhere = aider.join("Scripts").join("aider.exe");
    let host = Host { program: Some(&elsewhere), ..host };
    let dirs = prepare(&mut again, agent_for("aider"), &host).unwrap();
    assert_eq!(dirs.tools, vec![aider.join("Scripts")]);
    let _ = std::fs::remove_dir_all(&other);
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn git_trusts_the_root_after_the_entries_the_run_already_sets() {
    let (profile, mut spec) = setup("gitcount", "opencode", &[("GIT_CONFIG_COUNT", "2")]);
    run(&mut spec, &profile);
    let root = git_path(&spec.project_root);
    assert_eq!(last(&spec.env, "GIT_CONFIG_KEY_2"), Some("safe.directory"));
    assert_eq!(last(&spec.env, "GIT_CONFIG_VALUE_2"), Some(root.as_str()));
    // Then every repository under it (a submodule's checkout).
    assert_eq!(last(&spec.env, "GIT_CONFIG_KEY_3"), Some("safe.directory"));
    assert_eq!(last(&spec.env, "GIT_CONFIG_VALUE_3"), Some(format!("{root}/*").as_str()));
    assert_eq!(last(&spec.env, "GIT_CONFIG_COUNT"), Some("4"));
    assert_eq!(last(&spec.env, "GIT_CONFIG_KEY_0"), None);
    // None set: from 0.
    let (profile2, mut spec) = setup("gitzero", "opencode", &[]);
    run(&mut spec, &profile2);
    assert_eq!(last(&spec.env, "GIT_CONFIG_VALUE_0"), Some(git_path(&spec.project_root).as_str()));
    assert_eq!(last(&spec.env, "GIT_CONFIG_COUNT"), Some("2"));
    // Not a count: refused.
    let (profile3, mut spec) = setup("gitbad", "opencode", &[("GIT_CONFIG_COUNT", "x")]);
    let err = prepare(&mut spec, None, &Host { profile: &profile3, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None }).unwrap_err();
    assert!(err.to_string().contains("GIT_CONFIG_COUNT"), "{err}");
    for dir in [profile, profile2, profile3] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn git_commits_as_the_developer_through_a_global_config_of_their_identity() {
    let identity = [("user.name", r#"Dev "Q" Eloper\x"#.to_string()), ("user.email", "dev@example.com".to_string())];
    let host = |profile: &'static Path, dir: &'static Path, identity: &'static [(&'static str, String)]| Host {
        profile,
        appdata: None,
        node_ca: None,
        own_dir: None,
        program: None,
        private: &|_| false,
        git_identity: identity,
        git_global: Some(dir),
        copies: Some(profile),
    };
    let leak = |p: PathBuf| -> &'static Path { Box::leak(p.into_boxed_path()) };
    let identity: &'static [(&'static str, String)] = Box::leak(Box::new(identity));
    let handed = |spec: &LaunchSpec| last(&spec.env, "GIT_CONFIG_GLOBAL").map(PathBuf::from);
    // Placed, handed as the account's global configuration, granted to read;
    // the trust entries are untouched.
    let (profile, mut spec) = setup("gitid", "opencode", &[]);
    let profile = leak(profile);
    let dir = leak(profile.join("cfg").join("sandbox-git"));
    let dirs = prepare(&mut spec, None, &host(profile, dir, identity)).unwrap();
    let file = handed(&spec).unwrap();
    assert_eq!(file.parent(), Some(dunce::canonicalize(dir).unwrap().as_path()));
    assert!(dirs.files.contains(&file), "{:?}", dirs.files);
    assert_eq!(last(&spec.env, "GIT_CONFIG_COUNT"), Some("2"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "[user]\n\tname = \"Dev \\\"Q\\\" Eloper\\\\x\"\n\temail = \"dev@example.com\"\n");
    // Git reads each value back as it was.
    let read = |key: &str| {
        let out = std::process::Command::new("git").args(["config", "--file"]).arg(&file).args(["--get", key]).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim_end().to_string()
    };
    assert_eq!(read("user.name"), identity[0].1);
    assert_eq!(read("user.email"), identity[1].1);
    // The same identity: the same file. Another: a file of its own, the
    // first left as it was (a run holding it reads it on).
    let (other, mut again) = setup("gitid-again", "opencode", &[]);
    prepare(&mut again, None, &host(profile, dir, identity)).unwrap();
    assert_eq!(handed(&again).as_ref(), Some(&file));
    let (other2, mut third) = setup("gitid-third", "opencode", &[]);
    let new_email: &'static [(&'static str, String)] = Box::leak(Box::new([("user.email", "new@example.com".to_string())]));
    prepare(&mut third, None, &host(profile, dir, new_email)).unwrap();
    let second = handed(&third).unwrap();
    assert_ne!(second, file);
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "[user]\n\temail = \"new@example.com\"\n");
    assert_eq!(read("user.email"), identity[1].1);
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2, "nothing left beside them");
    // One holding anything but what its name says (a write cut short) is not handed.
    std::fs::write(&second, "").unwrap();
    let (other3, mut cut) = setup("gitid-cut", "opencode", &[]);
    let dirs = prepare(&mut cut, None, &host(profile, dir, new_email)).unwrap();
    assert_eq!(handed(&cut), None);
    assert!(!dirs.files.contains(&second));
    // None: an empty one, still the account's global configuration.
    let (profile2, mut spec) = setup("gitidnone", "opencode", &[]);
    let profile2 = leak(profile2);
    let dirs = prepare(&mut spec, None, &host(profile2, leak(profile2.join("g")), &[])).unwrap();
    let none = handed(&spec).unwrap();
    assert_eq!(std::fs::read_to_string(&none).unwrap(), "");
    assert!(dirs.files.contains(&none));
    // A run naming its own global configuration keeps it.
    let (profile3, mut spec) = setup("gitidown", "opencode", &[("GIT_CONFIG_GLOBAL", "C:/bot.gitconfig")]);
    let profile3 = leak(profile3);
    let own = leak(profile3.join("g"));
    let dirs = prepare(&mut spec, None, &host(profile3, own, identity)).unwrap();
    assert_eq!(last(&spec.env, "GIT_CONFIG_GLOBAL"), Some("C:/bot.gitconfig"));
    assert!(!own.exists() && dirs.files.is_empty());
    // Outside the developer's private folders: not handed, as it would not be granted.
    let outside = leak(scratch("gitid-outside"));
    let (profile4, mut spec) = setup("gitidout", "opencode", &[]);
    let profile4 = leak(profile4);
    let dirs = prepare(&mut spec, None, &host(profile4, outside, identity)).unwrap();
    assert_eq!(last(&spec.env, "GIT_CONFIG_GLOBAL"), None);
    assert!(dirs.files.is_empty(), "{:?}", dirs.files);
    for dir in [profile, profile2, profile3, profile4, outside, other.as_path(), other2.as_path(), other3.as_path()] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn git_trusts_a_linked_worktrees_common_git_folder() {
    let (profile, mut spec) = setup("gitwt", "opencode", &[]);
    let common = profile.join("main/.git");
    let wt_git = common.join("worktrees/feature");
    std::fs::create_dir_all(common.join("hooks")).unwrap();
    std::fs::write(common.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(common.join("objects")).unwrap();
    std::fs::create_dir_all(&wt_git).unwrap();
    std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    std::fs::write(wt_git.join("gitdir"), format!("{}\n", spec.project_root.join(".git").display())).unwrap();
    std::fs::write(spec.project_root.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
    run(&mut spec, &profile);
    assert_eq!(last(&spec.env, "GIT_CONFIG_VALUE_0"), Some(git_path(&spec.project_root).as_str()));
    assert_eq!(last(&spec.env, "GIT_CONFIG_KEY_1"), Some("safe.directory"));
    assert_eq!(last(&spec.env, "GIT_CONFIG_VALUE_1"), Some(git_path(&common).as_str()));
    assert_eq!(last(&spec.env, "GIT_CONFIG_COUNT"), Some("3"));
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn a_git_path_has_forward_slashes_and_no_verbatim_prefix() {
    assert_eq!(git_path(Path::new(r"C:\Users\dev\proj")), "C:/Users/dev/proj");
    assert_eq!(git_path(Path::new(r"\\?\C:\Users\dev\proj")), "C:/Users/dev/proj");
    assert_eq!(git_path(Path::new(r"\\?\UNC\srv\share\proj")), "//srv/share/proj");
}

/// A provisioned config holds the gateway key and is written readable by
/// the developer alone, so the account reads it only through a grant of
/// its own: a project's and a home's alike, each once; one outside both
/// the profile and the project is not granted, one in a project outside
/// the profile is.
#[test]
fn every_file_the_client_was_provisioned_with_is_granted_to_read() {
    let (profile, mut spec) = setup("client-files", "claude", &[]);
    let outside = scratch("client-files-outside");
    let project = spec.project_root.join(".claude/settings.json");
    let home = profile.join(".codex/config.toml");
    let ca = profile.join("ca.pem");
    for f in [&project, &home, &ca] {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "{}").unwrap();
    }
    let away = outside.join("settings.json");
    std::fs::write(&away, "{}").unwrap();
    spec.ca_files = vec![ca.clone()];
    spec.client_files = vec![project.clone(), home.clone(), away.clone(), ca.clone(), profile.join("gone.json")];
    let dirs = prepare(&mut spec, None, &Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None }).unwrap();
    assert_eq!(dirs.files, vec![ca, project, home.clone()]);
    // A project outside the profile: its
    // provisioned file is the developer's to grant; a CA file beside it
    // is not granted.
    let outside_project = outside.join("proj");
    let in_project = outside_project.join(".claude/settings.json");
    std::fs::create_dir_all(in_project.parent().unwrap()).unwrap();
    std::fs::write(&in_project, "{}").unwrap();
    spec.project_root = outside_project;
    spec.ca_files = vec![away.clone()];
    spec.client_files = vec![in_project.clone(), home.clone(), away];
    let dirs = prepare(&mut spec, None, &Host { profile: &profile, appdata: None, node_ca: None, own_dir: None, program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None }).unwrap();
    assert_eq!(dirs.files, vec![in_project, home]);
    let _ = std::fs::remove_dir_all(&profile);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn tools_and_files_are_granted_only_inside_the_developers_private_folders() {
    let (profile, mut spec) = setup("tools", "opencode", &[]);
    let outside = scratch("tools-outside");
    let bin = profile.join("AppData/Roaming/npm");
    std::fs::create_dir_all(&bin).unwrap();
    let ca = profile.join("ca.pem");
    std::fs::write(&ca, "pem").unwrap();
    let outside_ca = outside.join("ca.pem");
    std::fs::write(&outside_ca, "pem").unwrap();
    // A folder is not a CA file.
    spec.ca_files = vec![ca.clone(), outside_ca, bin.clone()];
    let own = profile.join("ssai");
    let program = bin.join("opencode.cmd");
    std::fs::write(&program, "").unwrap();
    let dirs = prepare(&mut spec, None, &Host { profile: &profile, appdata: None, node_ca: None, own_dir: Some(&own), program: Some(&program), private: &|_| false, git_identity: &[], git_global: None, copies: None })
        .unwrap();
    assert_eq!(dirs.tools, vec![own.clone(), bin.clone()]);
    assert_eq!(dirs.files, vec![ca]);
    // Outside the profile: neither.
    let dirs =
        prepare(&mut spec, None, &Host { profile: &profile, appdata: None, node_ca: None, own_dir: Some(&outside), program: None, private: &|_| false, git_identity: &[], git_global: None, copies: None }).unwrap();
    assert!(dirs.tools.is_empty());
    // Under a private root (no other account reads it): both, as in the
    // profile.
    let outside_ca = outside.join("ca.pem");
    spec.ca_files = vec![outside_ca.clone()];
    let private = |p: &Path| p.starts_with(&outside);
    let dirs =
        prepare(&mut spec, None, &Host { profile: &profile, appdata: None, node_ca: None, own_dir: Some(&outside), program: None, private: &private, git_identity: &[], git_global: None, copies: None }).unwrap();
    assert_eq!(dirs.tools, vec![outside.clone()]);
    assert_eq!(dirs.files, vec![dunce::canonicalize(&outside_ca).unwrap()]);
    for dir in [profile, outside] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The cross-agent skills store is read by the account when it exists
/// inside the profile, as it is on disk; absent, or linked out of the
/// profile, it is not granted.
#[test]
fn the_shared_skills_store_is_granted_only_when_it_exists_inside_the_profile() {
    let (profile, mut spec) = setup("skills", "claude", &[]);
    let skills = profile.join(".agents/skills");
    assert!(!run(&mut spec, &profile).tools.contains(&skills), "absent: nothing granted");
    std::fs::create_dir_all(skills.join("writing-guidelines")).unwrap();
    assert!(run(&mut spec, &profile).tools.contains(&skills));
    #[cfg(unix)]
    {
        let outside = scratch("skills-outside");
        std::fs::remove_dir_all(&skills).unwrap();
        std::os::unix::fs::symlink(&outside, &skills).unwrap();
        let dirs = run(&mut spec, &profile);
        assert!(!dirs.tools.iter().any(|d| d == &skills || d == &outside), "{:?}", dirs.tools);
        let _ = std::fs::remove_dir_all(outside);
    }
    let _ = std::fs::remove_dir_all(&profile);
}

/// OpenCode looks for the store only under the account's home: it is
/// named to it in its inline configuration when granted — launched or
/// offered as a tool, never when absent or linked out of the profile —
/// and a run setting the variable keeps its own value. Claude reaches the
/// store through its own folder and is handed nothing.
#[test]
fn opencode_is_named_the_granted_skills_store_in_its_inline_configuration() {
    const VAR: &str = "OPENCODE_CONFIG_CONTENT";
    let inline = |spec: &LaunchSpec| spec.env.iter().filter(|(k, _)| k == VAR).map(|(_, v)| v.clone()).collect::<Vec<_>>();
    let (profile, mut spec) = setup("skills-opencode", "opencode", &[]);
    let skills = profile.join(".agents/skills");
    run(&mut spec, &profile);
    assert!(inline(&spec).is_empty(), "absent: nothing named");

    std::fs::create_dir_all(skills.join("writing-guidelines")).unwrap();
    let (_, mut spec) = setup_in(&profile, "opencode", &[]);
    let dirs = run(&mut spec, &profile);
    assert!(dirs.tools.contains(&skills));
    let named = inline(&spec);
    assert_eq!(named.len(), 1, "{named:?}");
    // The store as granted: the path on disk, in the host's separators.
    let granted = dunce::canonicalize(&skills).unwrap();
    let expected = serde_json::json!({ "skills": { "paths": [granted.to_str().unwrap()] } });
    let doc: serde_json::Value = serde_json::from_str(&named[0]).unwrap();
    assert_eq!(doc, expected);

    // The run's own value is kept, alone.
    let (_, mut spec) = setup_in(&profile, "opencode", &[(VAR, r#"{"model":"x"}"#)]);
    run(&mut spec, &profile);
    assert_eq!(inline(&spec), [r#"{"model":"x"}"#]);

    // Claude reads the store through its own folder's entries.
    let (_, mut spec) = setup_in(&profile, "claude", &[]);
    assert!(run(&mut spec, &profile).tools.contains(&skills));
    assert!(inline(&spec).is_empty());

    // OpenCode offered to Claude as a tool inherits the variable.
    let (_, mut spec) = setup_in(&profile, "claude", &[]);
    spec.tool_clients.push(crate::sandbox::ToolClient {
        client_id: "opencode".into(),
        sign_in: false,
        profile: agent_for("opencode").unwrap(),
        files: vec![],
        home_files: vec![],
    });
    run(&mut spec, &profile);
    let named = inline(&spec);
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&named[0]).unwrap(), expected);

    #[cfg(unix)]
    {
        let outside = scratch("skills-opencode-outside");
        std::fs::remove_dir_all(&skills).unwrap();
        std::os::unix::fs::symlink(&outside, &skills).unwrap();
        let (_, mut spec) = setup_in(&profile, "opencode", &[]);
        run(&mut spec, &profile);
        assert!(inline(&spec).is_empty(), "linked out of the profile: nothing named");
        let _ = std::fs::remove_dir_all(outside);
    }
    let _ = std::fs::remove_dir_all(&profile);
}

#[cfg(unix)]
#[test]
fn a_program_linked_to_another_folder_grants_both() {
    let profile = scratch("link");
    let (shims, real) = (profile.join("shims"), profile.join("pkg/bin"));
    std::fs::create_dir_all(&shims).unwrap();
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("claude"), "").unwrap();
    std::os::unix::fs::symlink(real.join("claude"), shims.join("claude")).unwrap();
    assert_eq!(program_dirs(&shims.join("claude")), vec![shims.clone(), real.clone()]);
    // Not a link: its folder once.
    assert_eq!(program_dirs(&real.join("claude")), vec![real]);
    let _ = std::fs::remove_dir_all(&profile);
}

#[test]
fn under_compares_without_case_or_slash_kind() {
    assert!(under(Path::new(r"C:\Users\Dev\AppData\npm"), Path::new("c:/users/dev")));
    assert!(!under(Path::new(r"C:\Users\Dev"), Path::new(r"C:\Users\Dev")));
    assert!(!under(Path::new(r"C:\Users\Devil\x"), Path::new(r"C:\Users\Dev")));
    assert!(!under(Path::new(r"C:\Program Files\nodejs"), Path::new(r"C:\Users\Dev")));
}
