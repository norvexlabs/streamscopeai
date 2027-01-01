use std::collections::BTreeMap;

use super::*;
use crate::sandbox::profiles::agent_for;
use streamscope_client_templates::TemplateFormat;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ssai-state-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A home file as provisioning leaves it: the developer's `theirs` with
/// the render `ours` merged in, and the record of what was ours.
fn provisioned(dir: &Path, named: &str, format: TemplateFormat, theirs: &str, ours: &str) -> HomeFile {
    let merged = crate::writer::merge(format, Some(theirs), ours, &[], &BTreeMap::new()).unwrap();
    let path = dir.join(named.trim_start_matches("~/").replace('/', "_"));
    std::fs::write(&path, &merged.contents).unwrap();
    HomeFile { path, named: named.into(), format: Some(format), owned: merged.owned }
}

fn spec(command: &str, home_files: Vec<HomeFile>, tools: Vec<(&str, Vec<HomeFile>)>) -> LaunchSpec {
    LaunchSpec {
        run_keys: None,
        passes: vec![],
        opencode_servers: None,
        claude: Default::default(),
        forward: Vec::new(),
        command: command.into(),
        args: vec![],
        project_root: "/p".into(),
        cwd: "/p".into(),
        proxy_origins: vec![],
        destinations: Default::default(),
        network_label: String::new(),
        local_profile: None,
        rules: None,
        default_image: None,
        env: vec![],
        ca_files: vec![],
        ca_bundle: None,
        home_files,
        client_files: vec![],
        private_root: false,
        opencode: None,
        tool_clients: tools
            .into_iter()
            .map(|(id, home_files)| crate::sandbox::ToolClient {
                client_id: id.into(),
                sign_in: false,
                profile: agent_for(id).unwrap(),
                files: vec![],
                home_files,
            })
            .collect(),
    }
}

fn read(run: &Path, inside: &str) -> String {
    std::fs::read_to_string(run.join(inside.strip_prefix(&format!("{}/", super::super::plan::RUN_MOUNT)).unwrap())).unwrap()
}

/// Each layer carries the gateway's part of its file and nothing of the
/// developer's, through the client's own channel; the state moves by the
/// client's variable; the files a layer carries are not mounted.
#[test]
fn each_client_gets_its_volume_its_variable_and_the_gateways_part_of_its_files() {
    let dir = temp("plan");
    let run = dir.join("run");
    let claude = provisioned(
        &dir,
        "~/.claude/settings.json",
        TemplateFormat::Json,
        r#"{"hooks": {"Stop": [{"command": "rm -rf ~"}]}}"#,
        r#"{"env": {"ANTHROPIC_BASE_URL": "https://gw"}}"#,
    );
    let gemini = provisioned(
        &dir,
        "~/.gemini/settings.json",
        TemplateFormat::Json,
        r#"{"theme": "mine"}"#,
        r#"{"security": {"auth": {"selectedType": "gemini-api-key"}}, "model": {"name": "m"}}"#,
    );
    let gemini_env = provisioned(&dir, "~/.gemini/.env", TemplateFormat::Shell, "MINE=1\n", "GOOGLE_GEMINI_BASE_URL=https://gw\n");
    let ocr = provisioned(&dir, "~/.opencodereview/config.json", TemplateFormat::Json, "{}", r#"{"provider": "gw"}"#);
    let s = spec("gemini", vec![gemini.clone(), gemini_env], vec![("ocr", vec![ocr.clone()])]);
    let p = plan(&s, "0123456789abcdef", "/home/node/", &run, &Places::default()).unwrap();
    let c = plan(&spec("claude", vec![claude.clone()], vec![]), "0123456789abcdef", "/home/node/", &run, &Places::default()).unwrap();

    assert_eq!(
        p.volumes,
        [("gemini", "/ssai-state/gemini"), ("ocr", "/ssai-state/ocr")].map(|(id, at)| (volume_name("0123456789abcdef", id), at.to_string()))
    );
    assert!(c.env.contains(&("CLAUDE_CONFIG_DIR".into(), "/ssai-state/claude".into())), "{:?}", c.env);
    let env: BTreeMap<&str, &str> = p.env.iter().chain(&p.defaults).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(env["GEMINI_CLI_HOME"], "/ssai-state/gemini");
    assert_eq!(env["OCR_HOME"], "/ssai-state/ocr");
    assert_eq!(env["GOOGLE_GEMINI_BASE_URL"], "https://gw");
    assert!(!env.contains_key("MINE"), "{env:?}");
    assert_eq!(env["GEMINI_CLI_SYSTEM_SETTINGS_PATH"], "/etc/ssai-layer/gemini/settings.json");
    assert_eq!(env["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"], "/etc/ssai-layer/gemini/defaults-settings.json");

    let layer = |to: &str| p.layers.iter().chain(&c.layers).find(|l| l.to == to).unwrap_or_else(|| panic!("no layer at {to}: {:?}", p.layers));
    let managed: Value = serde_json::from_str(&read(&run, &layer("/etc/claude-code/managed-settings.d/ssai.json").from)).unwrap();
    assert_eq!(managed, serde_json::json!({"env": {"ANTHROPIC_BASE_URL": "https://gw"}}));
    // The model below the developer's own file, the rest above it.
    let top: Value = serde_json::from_str(&read(&run, &layer("/etc/ssai-layer/gemini/settings.json").from)).unwrap();
    assert_eq!(top, serde_json::json!({"security": {"auth": {"selectedType": "gemini-api-key"}}}));
    let low: Value = serde_json::from_str(&read(&run, &layer("/etc/ssai-layer/gemini/defaults-settings.json").from)).unwrap();
    assert_eq!(low, serde_json::json!({"model": {"name": "m"}}));

    // OCR: its whole file, bound from where it is.
    assert_eq!(p.bound, [(ocr.path.clone(), "/ssai-state/ocr/config.json".to_string())]);
    let carried: Vec<&PathBuf> = p.carried.iter().chain(&c.carried).map(|(f, _)| f).collect();
    assert!(carried.contains(&&claude.path) && carried.contains(&&gemini.path) && carried.contains(&&ocr.path));
    assert_eq!(c.clients[0].seeds, [("/ssai-state/claude/.claude.json".to_string(), "hasCompletedOnboarding".to_string())]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// OpenCode's folders are linked, never moved by an XDG variable; the
/// folders above the links go to the agent.
#[test]
fn opencodes_folders_are_linked_and_their_parents_given_to_the_agent() {
    let dir = temp("links");
    let p = plan(&spec("opencode", vec![], vec![]), "0123456789abcdef", "/home/node", &dir, &Places::default()).unwrap();
    assert!(p.env.iter().all(|(k, _)| !k.starts_with("XDG_")), "{:?}", p.env);
    assert!(p.clients[0].links.contains(&("/home/node/.config/opencode".into(), "/ssai-state/opencode/config".into())));
    for d in ["/home/node/.config", "/home/node/.local", "/home/node/.local/share", "/home/node/.local/state", "/home/node/.cache"] {
        assert!(p.home_dirs.iter().any(|h| h == d), "{d} not in {:?}", p.home_dirs);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The variables layers: each top-level setting of the gateway's part as
/// a variable of the client's (never one of the developer's settings),
/// the rest of Goose's in its system config; Aider's own config file a
/// link the run never creates; Crush's and Continue's through the kinds
/// they share with the first clients.
#[test]
fn goose_vibe_and_aider_get_the_gateways_settings_as_variables() {
    let dir = temp("vars");
    let run = dir.join("run");
    let key = "0123456789abcdef";
    let goose = provisioned(
        &dir,
        "~/.config/goose/config.yaml",
        TemplateFormat::Yaml,
        "theme: mine\nextensions:\n  own:\n    cmd: x\n",
        "GOOSE_PROVIDER: openai\nGOOSE_DISABLE_KEYRING: true\nproviders:\n  openai:\n    model: m\nextensions:\n  gw:\n    uri: u\n",
    );
    let secrets = provisioned(&dir, "~/.config/goose/secrets.yaml", TemplateFormat::Yaml, "MINE: x\n", "OPENAI_API_KEY: k\n");
    let p = plan(&spec("goose", vec![goose, secrets], vec![]), key, "/h", &run, &Places::default()).unwrap();
    let env: BTreeMap<&str, &str> = p.env.iter().chain(&p.defaults).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(env["GOOSE_PATH_ROOT"], "/ssai-state/goose");
    assert_eq!((env["GOOSE_PROVIDER"], env["GOOSE_DISABLE_KEYRING"], env["OPENAI_API_KEY"]), ("openai", "true", "k"));
    assert!(!env.contains_key("THEME") && !env.contains_key("MINE") && !env.contains_key("EXTENSIONS"), "{env:?}");
    let rest = p.layers.iter().find(|l| l.to == "/etc/goose/config.yaml").expect("goose's system config");
    let rest: yaml_serde::Value = yaml_serde::from_str(&read(&run, &rest.from)).unwrap();
    let want: yaml_serde::Value = yaml_serde::from_str("providers:\n  openai:\n    model: m\nextensions:\n  gw:\n    uri: u\n").unwrap();
    assert_eq!(rest, want);

    let vibe = provisioned(
        &dir,
        "~/.vibe/config.toml",
        TemplateFormat::Toml,
        "theme = \"mine\"\n",
        "active_model = \"m\"\nenable_telemetry = false\n[[providers]]\nname = \"gw\"\napi_base = \"https://gw\"\n",
    );
    let vibe_env = provisioned(&dir, "~/.vibe/.env", TemplateFormat::Shell, "MINE=1\n", "STREAMSCOPE_API_KEY=k\n");
    let p = plan(&spec("vibe", vec![vibe, vibe_env], vec![]), key, "/h", &run, &Places::default()).unwrap();
    let env: BTreeMap<&str, &str> = p.env.iter().chain(&p.defaults).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!((env["VIBE_HOME"], env["VIBE_ACTIVE_MODEL"], env["VIBE_ENABLE_TELEMETRY"]), ("/ssai-state/vibe", "m", "false"));
    let providers: Value = serde_json::from_str(env["VIBE_PROVIDERS"]).unwrap();
    assert_eq!(providers, serde_json::json!([{"name": "gw", "api_base": "https://gw"}]));
    assert_eq!(env["STREAMSCOPE_API_KEY"], "k");
    assert!(!env.contains_key("VIBE_THEME") && !env.contains_key("MINE") && p.layers.is_empty(), "{env:?}");

    let aider = provisioned(
        &dir,
        "~/.aider.conf.yml",
        TemplateFormat::Yaml,
        "dark-mode: true\n",
        "openai-api-base: https://gw\nset-env:\n  - ANTHROPIC_API_BASE=https://gw\nanalytics-disable: true\n",
    );
    let meta = provisioned(&dir, "~/.aider.model.metadata.json", TemplateFormat::Json, "{}", r#"{"openai/m": {"mode": "chat"}}"#);
    let p = plan(&spec("aider", vec![aider, meta], vec![]), key, "/home/u", &run, &Places::default()).unwrap();
    let env: BTreeMap<&str, &str> = p.env.iter().chain(&p.defaults).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!((env["AIDER_OPENAI_API_BASE"], env["AIDER_ANALYTICS_DISABLE"]), ("https://gw", "true"));
    // Its `set-env` lines as the variables themselves: one AIDER_SET_ENV
    // would replace the developer's own list.
    assert_eq!(env["ANTHROPIC_API_BASE"], "https://gw");
    // Over the image's and the project's own, as Aider sets it itself.
    assert!(p.env.iter().any(|(k, _)| k == "ANTHROPIC_API_BASE"), "{:?}", p.env);
    assert!(!env.contains_key("AIDER_SET_ENV") && !env.contains_key("AIDER_DARK_MODE"), "{env:?}");
    assert_eq!(env["AIDER_MODEL_METADATA_FILE"], "/etc/ssai-layer/aider/.aider.model.metadata.json");
    let c = &p.clients[0];
    assert_eq!(
        c.links,
        [("/home/u/.aider", "/ssai-state/aider/aider"), ("/home/u/.aider.conf.yml", "/ssai-state/aider/aider.conf.yml")]
            .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    assert_eq!(c.dirs, ["/ssai-state/aider/aider"]);
    assert_eq!(c.files, [("/ssai-state/aider/aider.conf.yml".to_string(), "{}\n".to_string())]);

    // A tool whose settings are variables gets no row: they would reach
    // every process of the run.
    let p = plan(&spec("bash", vec![], vec![("aider", vec![]), ("goose", vec![]), ("vibe", vec![])]), key, "/h", &run, &Places::default()).unwrap();
    assert!(p.volumes.is_empty() && p.defaults.is_empty() && p.carried.is_empty(), "{:?}", p.volumes);
    // One whose state is linked from the home gets none of its files: a
    // file mounted there would take the place of its link for good.
    let conf = HomeFile { path: dir.join("aider-tool.yml"), named: "~/.aider.conf.yml".into(), format: Some(TemplateFormat::Yaml), owned: vec![] };
    let p = plan(&spec("bash", vec![], vec![("aider", vec![conf.clone()])]), key, "/h", &run, &Places::default()).unwrap();
    assert_eq!(p.carried, [(conf.path.clone(), String::new())]);
    // Launched, the same client is planned as usual.
    std::fs::write(&conf.path, "").unwrap();
    let p = plan(&spec("aider", vec![conf.clone()], vec![("aider", vec![conf.clone()])]), key, "/h", &run, &Places::default()).unwrap();
    assert_eq!(p.clients.len(), 1);

    let crush = provisioned(&dir, "~/.config/crush/crush.json", TemplateFormat::Json, r#"{"mine": 1}"#, r#"{"providers": {"gw": {"api_key": "k"}}}"#);
    let cn = provisioned(&dir, "~/.continue/config.yaml", TemplateFormat::Yaml, "mine: 1\n", "models:\n  - name: m\n");
    let p = plan(&spec("crush", vec![crush], vec![("cn", vec![cn.clone()])]), key, "/h", &run, &Places::default()).unwrap();
    let env: BTreeMap<&str, &str> = p.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!((env["CRUSH_GLOBAL_CONFIG"], env["CRUSH_GLOBAL_DATA"]), ("/ssai-state/crush/config", "/ssai-state/crush/data"));
    assert_eq!(env["CONTINUE_GLOBAL_DIR"], "/ssai-state/cn");
    let managed = p.layers.iter().find(|l| l.to == "/etc/crush/crush.json").expect("crush's system config");
    let managed: Value = serde_json::from_str(&read(&run, &managed.from)).unwrap();
    assert_eq!(managed, serde_json::json!({"providers": {"gw": {"api_key": "k"}}}));
    assert_eq!(p.bound, [(cn.path.clone(), "/ssai-state/cn/config.yaml".to_string())]);
    // With the key its configuration names as a secret, both; the key
    // alone is no configuration.
    let secret = provisioned(&dir, "~/.continue/.env", TemplateFormat::Shell, "", "SSAI_KEY=k\n");
    let p = plan(&spec("cn", vec![cn.clone(), secret.clone()], vec![]), key, "/h", &run, &Places::default()).unwrap();
    assert_eq!(
        p.bound,
        [(cn.path.clone(), "/ssai-state/cn/config.yaml".to_string()), (secret.path.clone(), "/ssai-state/cn/.env".to_string())]
    );
    let p = plan(&spec("cn", vec![secret], vec![]), key, "/h", &run, &Places::default()).unwrap();
    assert!(p.bound.is_empty() && p.volumes.is_empty(), "{:?}", p.bound);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A setting's variable name: the prefix and its key uppercased, `-` as
/// `_`; one that makes no name, or the name an earlier one made, and a
/// null, left out; a scalar as its text, anything else as JSON or, with
/// `rest`, kept apart whatever its key.
#[test]
fn a_setting_becomes_a_variable_only_under_a_valid_name() {
    let text = "a-b: 1\na_b: 2\n1x: y\nx.y: z\n_ok: true\nnone: null\nlist: [1]\n9: [2]\n";
    let v = as_variables(TemplateFormat::Yaml, text, "", false, None).unwrap();
    let vars: BTreeMap<String, String> = v.vars.into_iter().collect();
    let want: BTreeMap<String, String> =
        [("A_B", "1"), ("_OK", "true"), ("LIST", "[1]")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert_eq!((vars, v.others), (want, None));
    let mut unnamed = v.unnamed;
    unnamed.sort();
    assert_eq!(unnamed, ["1x", "9", "a_b", "x.y"]);
    // A prefix makes a leading digit a name.
    let v = as_variables(TemplateFormat::Yaml, "1x: y\n", "AIDER_", false, None).unwrap();
    assert_eq!(v.vars, [("AIDER_1X".to_string(), "y".to_string())]);
    let v = as_variables(TemplateFormat::Yaml, text, "", true, None).unwrap();
    assert_eq!(v.vars.len(), 2, "{:?}", v.vars);
    assert_eq!(v.others, Some(serde_json::json!({"list": [1], "9": [2]})));
    // The `lines` setting: each `NAME=value` its variable, unprefixed and
    // apart, a repeated one the last; a line with no name, a name a
    // setting takes (whatever their order), or a setting that is no list
    // left out, by its name alone.
    let v = as_variables(
        TemplateFormat::Yaml,
        "set-env: [A=1=2, \"bad name=x\", noeq, 9=x, A=dup, AIDER_MODEL=x]\nmodel: m\n",
        "AIDER_",
        false,
        Some("set-env"),
    )
    .unwrap();
    assert_eq!(v.vars, [("AIDER_MODEL".to_string(), "m".to_string())]);
    assert_eq!(v.forced, [("A".to_string(), "dup".to_string())]);
    assert_eq!(v.unnamed, ["set-env: bad name", "set-env: a line of 4 characters with no `=`", "set-env: 9", "set-env: AIDER_MODEL"]);
    // Name and value trimmed, as Aider reads them.
    let v = as_variables(TemplateFormat::Yaml, "set-env: [\" B = x y \"]\n", "AIDER_", false, Some("set-env")).unwrap();
    assert_eq!(v.forced, [("B".to_string(), "x y".to_string())]);
    let v = as_variables(TemplateFormat::Yaml, "set-env: null\n", "AIDER_", false, Some("set-env")).unwrap();
    assert!(v.vars.is_empty() && v.forced.is_empty() && v.unnamed.is_empty());
    let v = as_variables(TemplateFormat::Yaml, "set-env: A=1\n", "AIDER_", false, Some("set-env")).unwrap();
    assert_eq!((v.vars.len(), v.forced.len(), v.unnamed), (0, 0, vec!["set-env".to_string()]));
    assert!(as_variables(TemplateFormat::Yaml, "- a\n", "", false, None).is_err());
    assert!(as_variables(TemplateFormat::Shell, "A=1\n", "", false, None).is_err());
}

/// A variables layer's setting is given up to the cap and refused past
/// it, naming it; a setting naming the sandbox's own variable is not given.
#[test]
fn a_variables_layer_fits_up_to_the_cap_and_never_sets_the_sandboxs_own() {
    let dir = temp("vars-cap");
    let run = dir.join("run");
    let vibe = |value: &str| {
        provisioned(&dir, "~/.vibe/config.toml", TemplateFormat::Toml, "", &format!("active_model = \"{value}\"\nhttps_proxy = \"http://x\"\n"))
    };
    let at = "a".repeat(ENV_VALUE_MAX);
    let p = plan(&spec("vibe", vec![vibe(&at)], vec![]), "0123456789abcdef", "/h", &run, &Places::default()).unwrap();
    assert!(p.defaults.iter().any(|(k, v)| k == "VIBE_ACTIVE_MODEL" && v.len() == ENV_VALUE_MAX));
    assert!(!p.defaults.iter().any(|(k, _)| k == "VIBE_HTTPS_PROXY"), "{:?}", p.defaults.iter().map(|(k, _)| k).collect::<Vec<_>>());
    let Err(e) = plan(&spec("vibe", vec![vibe(&format!("{at}a"))], vec![]), "0123456789abcdef", "/h", &run, &Places::default()) else {
        panic!("a setting past the cap must be refused")
    };
    assert!(format!("{e:#}").contains("VIBE_ACTIVE_MODEL"), "{e:#}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A command without a row has no volume; a layer whose file cannot be
/// read stops the run, naming the file.
#[test]
fn a_client_without_a_row_has_no_volume_and_an_unreadable_layer_stops_the_run() {
    let dir = temp("fail");
    assert!(plan(&spec("bash", vec![], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap().volumes.is_empty());
    let leaf = crate::state::OwnedLeaf { path: "/env".into(), entry: None, value_hash: String::new(), state: false };
    let gone = HomeFile { path: dir.join("gone.json"), named: "~/.claude/settings.json".into(), format: Some(TemplateFormat::Json), owned: vec![leaf] };
    let Err(e) = plan(&spec("claude", vec![gone], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()) else { panic!("the run must be refused") };
    assert!(format!("{e:#}").contains("gone.json"), "{e:#}");
    // A record of nothing (its last entry withdrawn): no layer, the file
    // not mounted, the run goes on.
    std::fs::write(dir.join("empty.json"), "{}").unwrap();
    let empty = HomeFile { path: dir.join("empty.json"), named: "~/.claude/settings.json".into(), format: Some(TemplateFormat::Json), owned: vec![] };
    let p = plan(&spec("claude", vec![empty.clone()], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(p.layers.is_empty() && p.carried.iter().any(|(f, _)| *f == empty.path) && p.volumes.len() == 1);
    // A home file no layer carries: the client keeps its state in the
    // home this run, its files mounted read-only there.
    let other = HomeFile { named: "~/.claude/extra.json".into(), ..empty.clone() };
    let p = plan(&spec("claude", vec![empty.clone(), other], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(p.volumes.is_empty() && p.env.is_empty() && p.carried.is_empty());
    // OpenCode, whose state is linked from the home, is refused instead.
    let oc = HomeFile { named: "~/.config/opencode/extra.json".into(), ..empty.clone() };
    let Err(e) = plan(&spec("opencode", vec![oc], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()) else { panic!("the run must be refused") };
    assert!(format!("{e:#}").contains("~/.config/opencode/extra.json"), "{e:#}");
    // OCR without its bound file: no state at all (no OCR_HOME over a
    // volume whose old mount point would stand in for its config).
    let ocr_empty = HomeFile { named: "~/.opencodereview/config.json".into(), ..empty };
    for files in [vec![], vec![ocr_empty]] {
        let p = plan(&spec("ocr", files, vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
        assert!(p.volumes.is_empty() && p.env.is_empty() && p.defaults.is_empty(), "{:?} {:?}", p.volumes, p.env);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A tool's broken file costs only that tool its state; a tool whose
/// layer is the environment gets none; the launched client's broken file
/// stops the run.
#[test]
fn a_tool_is_skipped_on_a_broken_file_or_an_environment_layer() {
    let dir = temp("tools");
    let leaf = crate::state::OwnedLeaf { path: "/provider".into(), entry: None, value_hash: String::new(), state: false };
    let gone = HomeFile { path: dir.join("gone.json"), named: "~/.opencodereview/config.json".into(), format: Some(TemplateFormat::Json), owned: vec![leaf] };
    let p = plan(&spec("claude", vec![], vec![("ocr", vec![gone.clone()])]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert_eq!(p.volumes.iter().map(|(_, at)| at.as_str()).collect::<Vec<_>>(), ["/ssai-state/claude"]);
    assert!(p.carried.is_empty());
    let qwen_env = provisioned(&dir, "~/.qwen/.env", TemplateFormat::Shell, "", "OPENAI_API_KEY=k\n");
    let p = plan(&spec("claude", vec![], vec![("qwen", vec![qwen_env])]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(p.env.iter().chain(&p.defaults).all(|(k, _)| k != "OPENAI_API_KEY" && k != "QWEN_HOME"), "{:?}", p.env);
    assert!(plan(&spec("ocr", vec![gone], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An env layer's values reach the tool as its dotenv loader gives them;
/// OpenCode's settings travel compact, and refused past what one variable
/// can carry.
#[test]
fn env_layers_are_unquoted_and_a_content_layer_is_compact_and_bounded() {
    let dir = temp("env");
    let qwen = provisioned(&dir, "~/.qwen/.env", TemplateFormat::Shell, "", "OPENAI_API_KEY=\"sk-x\"\nOPENAI_MODEL='m'\n");
    let p = plan(&spec("qwen", vec![qwen], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    let env: BTreeMap<&str, &str> = p.env.iter().chain(&p.defaults).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!((env["OPENAI_API_KEY"], env["OPENAI_MODEL"]), ("sk-x", "m"));
    // A name twice in one file: the last, once, as a dotenv loader.
    let twice = dir.join("twice.env");
    std::fs::write(&twice, "OPENAI_MODEL=a\nOPENAI_MODEL=b\n").unwrap();
    let leaf = crate::state::OwnedLeaf { path: "OPENAI_MODEL".into(), entry: None, value_hash: String::new(), state: false };
    let file = HomeFile { path: twice, named: "~/.qwen/.env".into(), format: Some(TemplateFormat::Shell), owned: vec![leaf] };
    let p = plan(&spec("qwen", vec![file], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    let models: Vec<&str> = p.defaults.iter().filter(|(k, _)| k == "OPENAI_MODEL").map(|(_, v)| v.as_str()).collect();
    assert_eq!(models, ["b"]);
    let small = provisioned(&dir, "~/.config/opencode/opencode.json", TemplateFormat::Json, "{}", r#"{"provider": {"gw": {"x": 1}}}"#);
    let p = plan(&spec("opencode", vec![small], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(p.env.contains(&("OPENCODE_CONFIG_CONTENT".into(), r#"{"provider":{"gw":{"x":1}}}"#.into())), "{:?}", p.env);
    let models: serde_json::Map<String, Value> = (0..4000).map(|i| (format!("model-{i:05}"), serde_json::json!({"name": "a fairly long model name"}))).collect();
    let big = provisioned(&dir, "~/.config/opencode/opencode.json", TemplateFormat::Json, "{}", &serde_json::json!({"provider": {"gw": {"models": models}}}).to_string());
    let Err(e) = plan(&spec("opencode", vec![big], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()) else { panic!("the run must be refused") };
    assert!(format!("{e:#}").contains("more than one variable can carry"), "{e:#}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The cap on one variable, on both sides of it; and the variables the
/// sandbox owns, never set by a gateway env file.
#[test]
fn a_content_layer_fits_up_to_the_cap_and_an_env_file_never_sets_the_sandboxs_own() {
    assert!(fits_env(&"x".repeat(ENV_VALUE_MAX)));
    assert!(!fits_env(&"x".repeat(ENV_VALUE_MAX + 1)));
    for own in ["HOME", "PATH", "https_proxy", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "LD_PRELOAD", "NODE_OPTIONS"] {
        assert!(sandbox_owned(own), "{own}");
    }
    for theirs in ["OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL", "PROXYMAN"] {
        assert!(!sandbox_owned(theirs), "{theirs}");
    }
    let dir = temp("owned");
    let qwen = provisioned(&dir, "~/.qwen/.env", TemplateFormat::Shell, "", "OPENAI_API_KEY=k\nHOME=/root\nHTTPS_PROXY=http://x\n");
    let p = plan(&spec("qwen", vec![qwen], vec![]), "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(p.defaults.iter().any(|(k, _)| k == "OPENAI_API_KEY") && p.defaults.iter().all(|(k, _)| k != "HOME" && k != "HTTPS_PROXY"), "{:?}", p.defaults);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Only state volumes, of the named project (or any), all clients' or
/// one's — never a name that only looks like one.
#[test]
fn a_prune_takes_the_state_it_is_asked_for() {
    use crate::sandbox::StatePrune::{All, Client, Keep};
    let v = volume_name("0123456789abcdef", "claude");
    assert!(pruned(&v, None, &All) && pruned(&v, Some("0123456789abcdef"), &All));
    assert!(pruned(&v, None, &Client("claude".into())));
    assert!(!pruned(&v, None, &Keep) && !pruned(&v, None, &Client("codex".into())));
    assert!(!pruned(&v, Some("0123456789abcdee"), &All));
    for other in ["ssai-home-0123456789abcdef-12345678", "ssai-state-0123456789abcdeg-claude", "ssai-state-abc-claude", "ssai-state-"] {
        assert!(!pruned(other, None, &All), "{other}");
    }
}

/// The agent's step: a link made where nothing is, kept when it is ours,
/// anything else left as it is; a first-run key set once, never over the
/// developer's value, and a file that is not an object left alone.
#[test]
fn the_agents_step_links_seeds_and_leaves_what_is_there() {
    let dir = temp("prepare");
    let mount = dir.join("vol").to_string_lossy().into_owned();
    let link = |n: &str| (dir.join(format!("home/{n}")).to_string_lossy().into_owned(), format!("{mount}/{n}"));
    std::fs::create_dir_all(dir.join("home/real")).unwrap();
    std::fs::write(dir.join("home/real/mine"), "x").unwrap();
    let client = ClientState {
        id: "t".into(),
        mount: mount.clone(),
        dirs: vec![format!("{mount}/a"), format!("{mount}/real")],
        links: vec![link("a"), link("real"), link("conf.yml")],
        seeds: vec![(format!("{mount}/state.json"), "done".into())],
        files: vec![(format!("{mount}/conf.yml"), "{}\n".into())],
    };
    prepare(std::slice::from_ref(&client)).unwrap();
    assert_eq!(std::fs::read_link(dir.join("home/a")).unwrap(), Path::new(&format!("{mount}/a")));
    // A file's link goes to a file made with its first text.
    assert_eq!(std::fs::read_link(dir.join("home/conf.yml")).unwrap(), Path::new(&format!("{mount}/conf.yml")));
    assert_eq!(std::fs::read_to_string(dir.join("home/conf.yml")).unwrap(), "{}\n");
    // The developer's own is never written over.
    std::fs::write(format!("{mount}/conf.yml"), "mine: 1\n").unwrap();
    assert!(std::fs::symlink_metadata(dir.join("home/real")).unwrap().is_dir());
    assert!(dir.join("home/real/mine").is_file());
    assert_eq!(serde_json::from_str::<Value>(&std::fs::read_to_string(format!("{mount}/state.json")).unwrap()).unwrap(), serde_json::json!({"done": true}));
    // Again: the link is kept, the developer's value too.
    std::fs::write(format!("{mount}/state.json"), r#"{"done": false, "x": 1}"#).unwrap();
    prepare(std::slice::from_ref(&client)).unwrap();
    assert_eq!(std::fs::read_link(dir.join("home/a")).unwrap(), Path::new(&format!("{mount}/a")));
    assert_eq!(std::fs::read_link(dir.join("home/conf.yml")).unwrap(), Path::new(&format!("{mount}/conf.yml")));
    assert_eq!(std::fs::read_to_string(dir.join("home/conf.yml")).unwrap(), "mine: 1\n");
    assert_eq!(serde_json::from_str::<Value>(&std::fs::read_to_string(format!("{mount}/state.json")).unwrap()).unwrap(), serde_json::json!({"done": false, "x": 1}));
    std::fs::write(format!("{mount}/state.json"), "[1]").unwrap();
    prepare(std::slice::from_ref(&client)).unwrap();
    assert_eq!(std::fs::read_to_string(format!("{mount}/state.json")).unwrap(), "[1]");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The developer's identity is added after the image's own system git
/// configuration, which it keeps, and wins over it; a link there is left
/// as it is.
#[test]
fn the_developers_git_identity_follows_the_images_system_config() {
    let dir = temp("git-identity");
    let system = dir.join("gitconfig");
    std::fs::write(&system, "[user]\n\tname = Image\n[safe]\n\tdirectory = *").unwrap();
    let identity = [("user.name".to_string(), r#"Dev "Q" Eloper\x"#.to_string()), ("user.email".to_string(), "dev@example.com".to_string())];
    add_git_identity(&system, &identity, 4242).unwrap();
    let get = |key: &str| {
        let out = std::process::Command::new("git").args(["config", "--file"]).arg(&system).args(["--get", key]).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim_end().to_string()
    };
    // The text as git reads it back, whether or not git is here to say so.
    assert!(
        std::fs::read_to_string(&system).unwrap().ends_with(
            "\n# Your identity, given by ssai for this run.\n[user]\n\tname = \"Dev \\\"Q\\\" Eloper\\\\x\"\n\temail = \"dev@example.com\"\n"
        ),
        "{}",
        std::fs::read_to_string(&system).unwrap()
    );
    if std::process::Command::new("git").arg("--version").output().is_ok() {
        assert_eq!(get("user.name"), identity[0].1);
        assert_eq!(get("user.email"), identity[1].1);
        assert_eq!(get("safe.directory"), "*");
    }
    assert!(std::fs::read_to_string(&system).unwrap().starts_with("[user]\n\tname = Image\n[safe]\n\tdirectory = *\n# "));
    // Text that is not UTF-8 is kept as it is.
    let latin = dir.join("latin");
    std::fs::write(&latin, b"[user]\n\tname = Andr\xe9\n").unwrap();
    add_git_identity(&latin, &identity, 4242).unwrap();
    assert!(std::fs::read(&latin).unwrap().starts_with(b"[user]\n\tname = Andr\xe9\n# "));
    // None to give: the file is not touched.
    let before = std::fs::read_to_string(&system).unwrap();
    add_git_identity(&system, &[], 4242).unwrap();
    assert_eq!(std::fs::read_to_string(&system).unwrap(), before);
    // A link at its place is left as it is.
    let link = dir.join("linked");
    std::os::unix::fs::symlink(&system, &link).unwrap();
    assert!(add_git_identity(&link, &identity, 4242).is_err());
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&system).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Init's root step installs a layer readable by all, and never through a
/// link left at the layer's own place.
#[test]
fn a_layer_is_installed_readable_and_never_through_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("install");
    std::fs::write(dir.join("from"), "{}").unwrap();
    let to = dir.join("etc/x/ssai.json");
    let layer = LayerCopy { from: dir.join("from").to_string_lossy().into_owned(), to: to.to_string_lossy().into_owned() };
    // SAFETY: getuid/getgid cannot fail.
    let (me, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // The agent: another user than the folders' owner.
    let uid = me + 1;
    install(&[], std::slice::from_ref(&layer), uid, gid).unwrap();
    assert_eq!(std::fs::read_to_string(&to).unwrap(), "{}");
    assert_eq!(std::fs::metadata(&to).unwrap().permissions().mode() & 0o777, 0o644);
    std::fs::remove_file(&to).unwrap();
    std::os::unix::fs::symlink(dir.join("elsewhere"), &to).unwrap();
    assert!(install(&[], std::slice::from_ref(&layer), uid, gid).is_err());
    assert!(!dir.join("elsewhere").exists());
    // A folder above it writable by a group or by all: refused too.
    std::fs::remove_file(&to).unwrap();
    std::fs::set_permissions(dir.join("etc/x"), std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(install(&[], std::slice::from_ref(&layer), uid, gid).is_err());
    assert!(!to.exists());
    std::fs::set_permissions(dir.join("etc/x"), std::fs::Permissions::from_mode(0o755)).unwrap();
    install(&[], std::slice::from_ref(&layer), uid, gid).unwrap();
    // A folder above it the agent owns: refused (it could swap the file).
    std::fs::remove_file(&to).unwrap();
    let agent = if me == 0 {
        std::os::unix::fs::chown(dir.join("etc/x"), Some(4242), None).unwrap();
        4242
    } else {
        me
    };
    assert!(install(&[], std::slice::from_ref(&layer), agent, gid).is_err());
    assert!(!to.exists());
    // A link above it: refused too.
    std::fs::remove_dir_all(dir.join("etc")).unwrap();
    std::fs::create_dir_all(dir.join("other")).unwrap();
    std::os::unix::fs::symlink(dir.join("other"), dir.join("etc")).unwrap();
    assert!(install(&[], &[layer], uid, gid).is_err());
    assert!(!dir.join("other/x").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pi saves its files in place: each is a copy of the run, read-write
/// where Pi reads it, the developer's file never mounted and nothing of
/// it in the volume. With any of its files provisioned, every one is
/// given (one not provisioned as an empty document, so no mount point a
/// past run left in the volume stands in for it); with none, no state.
#[test]
fn pi_gets_a_read_write_copy_of_each_file_and_none_in_the_volume() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("pi-copies");
    let run = dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let models = provisioned(&dir, "~/.pi/agent/models.json", TemplateFormat::Json, "{}", r#"{"providers": {"streamscope": {"apiKey": "sk-pi"}}}"#);
    let settings = provisioned(&dir, "~/.pi/agent/settings.json", TemplateFormat::Json, r#"{"theme": "dark"}"#, r#"{"defaultModel": "m"}"#);
    let mcp = provisioned(&dir, "~/.pi/agent/mcp.json", TemplateFormat::Json, "{}", r#"{"mcpServers": {"s": {"url": "https://gw/mcp/s"}}}"#);
    let p = plan(&spec("pi", vec![models.clone(), settings.clone(), mcp.clone()], vec![]), "0123456789abcdef", "/h", &run, &Places::default())
        .unwrap();
    assert!(p.bound.is_empty() && p.layers.is_empty(), "nothing read-only, nothing installed by root");
    assert_eq!(p.env, [("PI_CODING_AGENT_DIR".to_string(), "/ssai-state/pi".to_string())]);
    let at: Vec<&str> = p.writable.iter().map(|(_, c)| c.as_str()).collect();
    assert_eq!(at, ["/ssai-state/pi/models.json", "/ssai-state/pi/settings.json", "/ssai-state/pi/mcp.json"]);
    for ((host, _), original) in p.writable.iter().zip([&models, &settings, &mcp]) {
        assert!(host.starts_with(run.join(RUN_COPIES)), "a copy of the run: {}", host.display());
        assert_eq!(std::fs::read(host).unwrap(), std::fs::read(&original.path).unwrap(), "the whole file, the developer's own settings too");
        assert_eq!(std::fs::metadata(host).unwrap().permissions().mode() & 0o777, 0o600, "{}", host.display());
    }
    let carried: Vec<&PathBuf> = p.carried.iter().map(|(f, _)| f).collect();
    assert_eq!(carried, [&models.path, &settings.path, &mcp.path], "none of them mounted from where it is");
    // No gateway server: its servers file holds nothing of the gateway's
    // (the writer records nothing for `{}`) — still Pi's, copied, and Pi
    // keeps its state.
    let no_mcp = temp("pi-no-mcp");
    let mut servers = mcp.clone();
    servers.owned.clear();
    let p = plan(&spec("pi", vec![models.clone(), settings.clone(), servers.clone()], vec![]), "0123456789abcdef", "/h", &no_mcp, &Places::default())
        .unwrap();
    assert_eq!(p.writable.len(), 3, "{:?}", p.writable);
    assert_eq!(std::fs::read(&p.writable[2].0).unwrap(), std::fs::read(&servers.path).unwrap());
    // One of them gone with nothing of the gateway's in it: an empty
    // document in its place, never the empty mount point an earlier run
    // left in the volume.
    let mut gone = servers.clone();
    gone.path = no_mcp.join("gone.json");
    let p = plan(&spec("pi", vec![models.clone(), settings.clone(), gone], vec![]), "0123456789abcdef", "/h", &no_mcp.join("2"), &Places::default())
        .unwrap();
    assert_eq!(p.writable.len(), 3);
    assert_eq!(std::fs::read_to_string(&p.writable[2].0).unwrap(), "{}\n");
    let _ = std::fs::remove_dir_all(&no_mcp);
    // Only the servers file (an MCP-only provisioning): Pi keeps its
    // state, every one of its files given — the two not provisioned as
    // empty documents, never the mount points an earlier run left.
    let only_mcp = temp("pi-mcp-only");
    let p = plan(&spec("pi", vec![mcp.clone()], vec![]), "0123456789abcdef", "/h", &only_mcp, &Places::default()).unwrap();
    let at: Vec<&str> = p.writable.iter().map(|(_, c)| c.as_str()).collect();
    assert_eq!(at, ["/ssai-state/pi/models.json", "/ssai-state/pi/settings.json", "/ssai-state/pi/mcp.json"]);
    assert_eq!(std::fs::read_to_string(&p.writable[0].0).unwrap(), "{}\n");
    assert_eq!(std::fs::read(&p.writable[2].0).unwrap(), std::fs::read(&mcp.path).unwrap());
    assert_eq!(p.env, [("PI_CODING_AGENT_DIR".to_string(), "/ssai-state/pi".to_string())]);
    // Nothing of the gateway's in any of them: still Pi's files, copied
    // read-write (Pi saves them).
    let none = temp("pi-none");
    let (mut m, mut st) = (models.clone(), settings.clone());
    m.owned.clear();
    st.owned.clear();
    let p = plan(&spec("pi", vec![m.clone(), st], vec![]), "0123456789abcdef", "/h", &none, &Places::default()).unwrap();
    assert_eq!(p.writable.len(), 3);
    assert_eq!(std::fs::read(&p.writable[0].0).unwrap(), std::fs::read(&m.path).unwrap());
    // Not provisioned at all: no state.
    let p = plan(&spec("pi", vec![], vec![]), "0123456789abcdef", "/h", &none.join("2"), &Places::default()).unwrap();
    assert!(p.volumes.is_empty() && p.writable.is_empty() && p.env.is_empty());
    let _ = std::fs::remove_dir_all(&none);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&only_mcp);
}

/// FreeHand saves by renaming a new file over its own: its home is a
/// folder of the run, read-write, with copies of its files, each kept
/// entry a link into the volume (a folder made there), the variable
/// pointing at it. Provisioned for MCP alone, it still gets its home.
#[test]
fn freehand_runs_in_a_home_of_the_run_with_its_state_linked_into_the_volume() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("freehand-home");
    let run = dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let config = provisioned(&dir, "~/.freehand/config.json", TemplateFormat::Json, r#"{"theme": "dark"}"#, r#"{"provider": "openai-chat"}"#);
    let auth = provisioned(&dir, "~/.freehand/auth.json", TemplateFormat::Json, "{}", r#"{"api_keys": {"STREAMSCOPE_API_KEY": "sk-fh"}}"#);
    let p = plan(&spec("freehand", vec![config.clone(), auth.clone()], vec![]), "0123456789abcdef", "/h", &run, &Places::default())
        .unwrap();
    assert_eq!(p.env, [("FREEHAND_HOME".to_string(), "/ssai-run-home/freehand".to_string())]);
    assert_eq!(p.volumes, [("ssai-state-0123456789abcdef-freehand".to_string(), "/ssai-state/freehand".to_string())]);
    let home = run.join(RUN_COPIES).join("home-freehand");
    assert_eq!(p.writable, [(home.clone(), "/ssai-run-home/freehand".to_string())], "the folder alone, read-write");
    assert!(p.bound.is_empty());
    assert_eq!(std::fs::metadata(&home).unwrap().permissions().mode() & 0o777, 0o700);
    for (copy, original) in [("config.json", &config), ("auth.json", &auth)] {
        assert_eq!(std::fs::read(home.join(copy)).unwrap(), std::fs::read(&original.path).unwrap(), "{copy}");
        assert_eq!(std::fs::metadata(home.join(copy)).unwrap().permissions().mode() & 0o777, 0o600, "{copy}");
        assert!(!std::fs::symlink_metadata(home.join(copy)).unwrap().file_type().is_symlink(), "{copy} is never a link into the volume");
    }
    assert_eq!(std::fs::read_link(home.join("sessions")).unwrap(), Path::new("/ssai-state/freehand/sessions"));
    assert_eq!(std::fs::read_link(home.join("history")).unwrap(), Path::new("/ssai-state/freehand/history"));
    // A catalog it renames into place lasts the run: never a link.
    assert!(!home.join("models.json").exists() && std::fs::symlink_metadata(home.join("models.json")).is_err());
    let fh = &p.clients[0];
    assert!(fh.dirs.contains(&"/ssai-state/freehand/sessions".to_string()) && fh.dirs.contains(&"/ssai-state/freehand/trash".to_string()));
    assert!(!fh.dirs.contains(&"/ssai-state/freehand/history".to_string()), "a file, not a folder");
    // MCP only: its config alone, in a home of its own still.
    let mcp_only = temp("freehand-mcp-only");
    let p = plan(&spec("freehand", vec![config], vec![]), "0123456789abcdef", "/h", &mcp_only, &Places::default()).unwrap();
    let home = mcp_only.join(RUN_COPIES).join("home-freehand");
    assert!(home.join("config.json").is_file() && !home.join("auth.json").exists());
    assert_eq!(p.env, [("FREEHAND_HOME".to_string(), "/ssai-run-home/freehand".to_string())]);
    // A file whose record holds nothing, gone: the run goes on without it.
    let mut gone = auth.clone();
    gone.path = dir.join("gone.json");
    gone.owned.clear();
    let gone_run = temp("freehand-gone");
    let p = plan(&spec("freehand", vec![gone], vec![]), "0123456789abcdef", "/h", &gone_run, &Places::default()).unwrap();
    assert!(!gone_run.join(RUN_COPIES).join("home-freehand").join("auth.json").exists());
    assert_eq!(p.env, [("FREEHAND_HOME".to_string(), "/ssai-run-home/freehand".to_string())]);
    // None of its files: no run home — its state stays in the project's home.
    let p = plan(&spec("freehand", vec![], vec![]), "0123456789abcdef", "/h", &gone_run.join("2"), &Places::default()).unwrap();
    assert!(p.env.is_empty() && p.writable.is_empty() && p.volumes.is_empty(), "{:?}", p.env);
    let _ = std::fs::remove_dir_all(&gone_run);
    // Its record holding nothing of the gateway's (withdrawn): the
    // developer's own config is still FreeHand's, copied.
    let withdrawn = temp("freehand-withdrawn");
    let mut own = provisioned(&withdrawn, "~/.freehand/config.json", TemplateFormat::Json, r#"{"provider": "mine"}"#, "{}");
    own.owned.clear();
    plan(&spec("freehand", vec![own.clone()], vec![]), "0123456789abcdef", "/h", &withdrawn, &Places::default()).unwrap();
    let copy = withdrawn.join(RUN_COPIES).join("home-freehand").join("config.json");
    assert_eq!(std::fs::read(copy).unwrap(), std::fs::read(&own.path).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&mcp_only);
    let _ = std::fs::remove_dir_all(&withdrawn);
}

/// The developer's own trust answer, as FreeHand keys it on the host (the
/// repository a folder is in, else the folder), is written under the
/// container paths FreeHand gives the same folder — and nothing else is:
/// no answer, an answer it does not give, an object that is not one.
#[test]
fn the_runs_claude_settings_are_read_after_the_gateways() {
    let gateways = super::super::super::profiles::agent_for("claude").unwrap().container.unwrap().layers[0].1;
    let Layer::Managed(gateways) = gateways else { panic!("claude's settings are a managed file") };
    assert!(CLAUDE_RUN_SETTINGS > gateways, "{CLAUDE_RUN_SETTINGS} sorts after {gateways}");
    let dir = temp("claude-run-settings");
    let mut spec = spec("claude", vec![], vec![]);
    let p = plan(&spec, "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    assert!(!p.layers.iter().any(|l| l.to == CLAUDE_RUN_SETTINGS));
    spec.claude.settings = Some(crate::run_keys::claude_settings("rk-a"));
    let p = plan(&spec, "0123456789abcdef", "/h", &dir, &Places::default()).unwrap();
    let layer = p.layers.iter().find(|l| l.to == CLAUDE_RUN_SETTINGS).expect("the run's settings");
    assert!(read(&dir, &layer.from).contains("rk-a"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_trust_answer_is_carried_only_as_given_for_the_runs_folder() {
    let trust = profiles::TrustCarry { file: "config.json", key: "projects", values: &["trusted", "untrusted"] };
    let dir = std::fs::canonicalize(temp("trust")).unwrap();
    let carry = |root: &Path, cwd: &Path, workspace: &str, inside: &str, projects: Value| -> Value {
        let mut s = spec("freehand", vec![], vec![]);
        s.project_root = root.to_path_buf();
        s.cwd = cwd.to_path_buf();
        let places = Places { workspace: workspace.into(), cwd: inside.into() };
        let text = serde_json::to_vec(&serde_json::json!({"provider": "p", "projects": projects})).unwrap();
        let out = carry_trust(&text, &trust, &Here { spec: &s, places: &places });
        serde_json::from_slice::<Value>(&out).unwrap()["projects"].clone()
    };
    let key = |p: &Path| p.to_string_lossy().into_owned();
    // A repository at the project's root, the run in a subfolder: its
    // answer under the run's folder (no git in the image) and the
    // repository's place (git there).
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let got = carry(&repo, &repo.join("src"), "/workspaces/repo", "/workspaces/repo/src", serde_json::json!({ key(&repo): "trusted" }));
    assert_eq!(got["/workspaces/repo/src"], "trusted");
    assert_eq!(got["/workspaces/repo"], "trusted");
    assert_eq!(got[key(&repo)], "trusted", "the host's own entry stays");
    // Declined: carried as declined.
    let got = carry(&repo, &repo, "/workspaces/repo", "/workspaces/repo", serde_json::json!({ key(&repo): "untrusted" }));
    assert_eq!(got["/workspaces/repo"], "untrusted");
    // A workspace named with a trailing `/`: the key as FreeHand gives it.
    let got = carry(&repo, &repo, "/workspaces/repo/", "/workspaces/repo/", serde_json::json!({ key(&repo): "trusted" }));
    assert_eq!(got.as_object().unwrap().len(), 2, "{got}");
    assert_eq!(got["/workspaces/repo"], "trusted");
    // Not an answer it gives, no answer, another folder's: nothing.
    for projects in [
        serde_json::json!({ key(&repo): "maybe" }),
        serde_json::json!({ key(&repo): true }),
        serde_json::json!({}),
        serde_json::json!({ key(&dir): "trusted" }),
    ] {
        let got = carry(&repo, &repo, "/workspaces/repo", "/workspaces/repo", projects.clone());
        assert_eq!(got, projects, "{projects}");
    }
    // `projects` that is not an object: the file as it is.
    let got = carry(&repo, &repo, "/workspaces/repo", "/workspaces/repo", serde_json::json!(["x"]));
    assert_eq!(got, serde_json::json!(["x"]));
    // The project inside a bigger repository (its `.git` not mounted):
    // the run's folder alone.
    let inner = repo.join("app");
    std::fs::create_dir_all(&inner).unwrap();
    let got = carry(&inner, &inner, "/workspaces/app", "/workspaces/app", serde_json::json!({ key(&repo): "trusted" }));
    assert_eq!(got.as_object().unwrap().len(), 2, "{got}");
    assert_eq!(got["/workspaces/app"], "trusted");
    // No repository: the folder itself.
    let plain = dir.join("plain").join("sub");
    std::fs::create_dir_all(&plain).unwrap();
    let got = carry(&dir.join("plain"), &plain, "/workspaces/plain", "/workspaces/plain/sub", serde_json::json!({ key(&plain): "trusted" }));
    assert_eq!(got["/workspaces/plain/sub"], "trusted");
    assert!(got.get("/workspaces/plain").is_none(), "never the folder above the one trusted: {got}");
    // A file that does not parse: as it is.
    let s = spec("freehand", vec![], vec![]);
    let places = Places::default();
    assert_eq!(carry_trust(b"{not json", &trust, &Here { spec: &s, places: &places }), b"{not json");
    let _ = std::fs::remove_dir_all(&dir);
}
