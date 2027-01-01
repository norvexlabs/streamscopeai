use super::local_mcp::Launch;
use std::assert_matches;
use std::collections::BTreeMap;

use proptest::prelude::*;
use streamscope_client_templates::trust::{
    skill_hash, ApprovedServer, ApprovedSkill, BlockedServer, TrustedEnv, TrustedLaunch, SKILL_MAX_BYTES, SKILL_MAX_FILES,
};

use super::*;
use crate::sandbox::profiles::{agent_for, AGENTS, ANY_KEY};

const GATEWAY: &str = "https://gw.example.com";

/// A home and a project in it, gone with the value.
struct World {
    dir: PathBuf,
    roots: Roots,
    clients: Vec<&'static AgentProfile>,
    args: Vec<String>,
    vars: BTreeMap<String, String>,
    /// Whether `vars` come from the launch.
    launched: bool,
}

impl World {
    fn new(tag: &str, clients: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!("ss-trust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home/src/app/sub")).unwrap();
        let dir = dunce::canonicalize(&dir).unwrap();
        let home = dir.join("home");
        let project = home.join("src/app");
        World {
            roots: Roots {
                homes: vec![home],
                cwd: project.clone(),
                project,
                main_checkout: None,
                project_key: "/key/app".into(),
                reads: Reads::Granted,
                container: false,
            },
            dir,
            clients: clients.iter().map(|c| agent_for(c).unwrap()).collect(),
            args: vec![],
            vars: BTreeMap::new(),
            launched: true,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&Run) -> T) -> T {
        let var = |name: &str| self.vars.get(name).map(PathBuf::from);
        let gateway = [GATEWAY.to_string()];
        f(&Run { roots: self.roots.clone(), clients: self.clients.clone(), args: &self.args, var: &var, launched: &|name| self.launched && self.vars.contains_key(name), gateway: &gateway })
    }

    /// `~/…` and `./…` as in the tables, else under the test's own folder.
    fn at(&self, path: &str) -> PathBuf {
        match (path.strip_prefix("~/"), path.strip_prefix("./")) {
            (Some(rest), _) => self.roots.homes[0].join(rest),
            (_, Some(rest)) => self.roots.project.join(rest),
            _ => self.dir.join(path),
        }
    }

    fn write(&self, path: &str, text: impl AsRef<[u8]>) -> PathBuf {
        let path = self.at(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn plant(&self, folder: &str, name: &str) {
        self.write(&format!("{folder}/{name}/SKILL.md"), format!("---\nname: {name}\n---\n{folder}\n"));
    }

    fn found(&self) -> Found {
        self.with(find)
    }

    /// The skills of this world: where reads are open the folders above it are
    /// searched too, and on Windows it stands in the real user's home.
    fn names(&self) -> Vec<String> {
        self.found().skills.found.into_iter().filter(|s| s.at.starts_with(&self.dir)).map(|s| s.name).collect()
    }

    fn skill(&self, name: &str) -> FoundSkill {
        let found = self.found().skills.found;
        found.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} is not among {found:?}")).clone()
    }

    fn servers(&self) -> Vec<FoundServer> {
        self.found().servers
    }

    fn check(&self, trust: &Trust, own: Option<&OwnTrust>) -> Check {
        self.with(|run| at_launch(run, trust, own))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn skills(mode: TrustMode) -> SkillTrust {
    SkillTrust { mode, approved: vec![], blocked: vec![] }
}

fn servers(mode: TrustMode) -> LocalMcpTrust {
    LocalMcpTrust { mode, approved: vec![], blocked: vec![] }
}

fn trust(mode: TrustMode) -> Trust {
    Trust { skills: Some(skills(mode)), local_mcp: Some(servers(mode)) }
}

const MODES: [TrustMode; 3] = [TrustMode::Open, TrustMode::Guided, TrustMode::Locked];

// ---------------------------------------------------------------- skills

/// Every client × a skill in each folder it is granted, in the shared one
/// and in the project. The control: before it is planted, nothing is found.
#[test]
fn every_client_a_skill_in_each_folder_it_reads_is_found() {
    let mut checked = 0;
    for client in AGENTS {
        let dirs = client.state_dirs.iter().chain(client.loads.more_state).filter(|d| {
            let name = d.rsplit('/').next().unwrap();
            !name.trim_start_matches('.').contains('.')
        });
        let places = dirs.map(|d| format!("{d}/any/skills")).chain(client.loads.skill_dirs.iter().map(|d| format!("./{d}")));
        for place in places.chain(["~/.agents/skills".into(), "./docs/deep".into()]) {
            let w = World::new("table", &[client.names[0]]);
            assert_eq!(w.names(), Vec::<String>::new());
            w.plant(&place, "planted");
            assert_eq!(w.names(), ["planted"], "{:?}: {place}", client.names);
            checked += 1;
        }
    }
    assert!(checked > 60, "{checked}");
}

#[test]
fn a_folder_the_client_does_not_load_is_left_out_and_its_neighbour_is_not() {
    let mut checked = 0;
    for client in AGENTS {
        for left in client.loads.not_loaded {
            let state = client.state_dirs[0];
            let w = World::new("left", &[client.names[0]]);
            w.plant(&format!("{state}/{left}/x"), "copy");
            assert_eq!(w.names(), Vec::<String>::new(), "{state}/{left}");
            w.plant(&format!("{state}/{left}-too"), "loaded");
            w.plant(&format!("{state}/x/{left}"), "deeper");
            assert_eq!(w.names(), ["deeper", "loaded"], "{state}/{left}");
            checked += 1;
        }
    }
    assert_eq!(checked, 5);
    // Left out still when the project is the home that holds it.
    let mut w = World::new("left-home", &["codex"]);
    w.plant("~/.codex/.tmp/plugins", "copy");
    w.plant("~/.codex/skills", "own");
    w.roots.project = w.roots.homes[0].clone();
    assert_eq!(w.names(), ["own"]);
}

/// A folder a setting turns off brings neither skills nor servers; whatever
/// may turn it on again brings both back.
#[test]
fn a_folder_its_client_turned_off_is_left_out_until_something_may_turn_it_on() {
    const OFF: &str = "[features]\nplugins = false\n";
    const ON: &str = "[features]\nplugins = true\n";
    const WORK: &str = "profile = \"work\"\n[features]\nplugins = false\n[profiles.work.features]\nplugins = true\n";
    const PLUGIN: &str = "~/.codex/plugins/cache/m/p/1/.mcp.json";
    const SELF_OFF: &str = r#"{"features": {"plugins": false}, "mcpServers": {"server": {"command": "npx", "args": ["x"]}}}"#;
    let all = ["own", "plugin", "server"];
    /// What is tried, the files written, the arguments, and what is then loaded.
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str], &'a [&'a str]);
    let cases: &[Case<'_>] = &[
        ("nothing said", &[], &[], &all),
        ("off", &[("~/.codex/config.toml", OFF)], &[], &all[..1]),
        ("on", &[("~/.codex/config.toml", ON)], &[], &all),
        ("not a yes or no", &[("~/.codex/config.toml", "[features]\nplugins = \"false\"\n")], &[], &all),
        ("unreadable", &[("~/.codex/config.toml", "[features\nplugins = false\n")], &[], &all),
        ("on in the project", &[("~/.codex/config.toml", OFF), ("./.codex/config.toml", ON)], &[], &all),
        // The client may not read a project's file: it has to trust it first.
        ("off in the project alone", &[("./.codex/config.toml", OFF)], &[], &all),
        ("a flag", &[("~/.codex/config.toml", OFF)], &["--enable", "plugins"], &all),
        ("a flag in one word", &[("~/.codex/config.toml", OFF)], &["-cfeatures.plugins=true"], &all),
        ("another file", &[("~/.codex/config.toml", OFF)], &["--profile", "work"], &all),
        ("a profile in the settings", &[("~/.codex/config.toml", WORK)], &[], &all),
        ("a profile as a setting", &[("~/.codex/config.toml", OFF)], &["-c", "profile=work"], &all),
        // Codex reads no such key in a plugin's own file.
        ("off in the folder alone", &[(PLUGIN, SELF_OFF)], &[], &all),
        ("a prompt", &[("~/.codex/config.toml", OFF)], &["exec", "look at the plugins"], &all[..1]),
        ("after the arguments", &[("~/.codex/config.toml", OFF)], &["--", "--enable", "plugins"], &all[..1]),
    ];
    for (case, files, args, expected) in cases {
        let mut w = World::new("switched", &["codex"]);
        w.plant("~/.codex/plugins/cache/m/p/1/skills", "plugin");
        w.plant("~/.codex/skills", "own");
        w.write(PLUGIN, r#"{"mcpServers": {"server": {"command": "npx", "args": ["x"]}}}"#);
        for (path, text) in *files {
            w.write(path, text);
        }
        w.args = args.iter().map(ToString::to_string).collect();
        let found = w.found();
        let names = found.skills.found.iter().map(|s| s.name.as_str());
        // An unreadable configuration is a finding of its own.
        let servers = found.servers.iter().filter(|s| !matches!(s.starts, Starts::Unread(_))).map(|s| s.name.as_str());
        assert_eq!(names.chain(servers).collect::<Vec<_>>(), *expected, "{case}");
    }
    // A link to a skill in it is the client's own.
    #[cfg(unix)]
    {
        let w = World::new("switched-link", &["codex"]);
        w.write("~/.codex/config.toml", OFF);
        w.plant("~/.codex/plugins/cache/m/p/1/skills", "plugin");
        w.plant("~/.codex/skills", "own");
        std::os::unix::fs::symlink(w.at("home/.codex/plugins/cache/m/p/1/skills/plugin"), w.at("home/.codex/skills/linked")).unwrap();
        assert_eq!(w.names(), ["own", "plugin"]);
    }
}

#[test]
fn in_a_project_a_lone_file_counts_only_among_a_tools_skills() {
    let w = World::new("lone", &["codex"]);
    w.write("./docs/skills/guide.md", "text");
    w.write("./.claude/skills/notes.txt", "text");
    w.write("./.claude/other/plain.md", "text");
    assert_eq!(w.names(), Vec::<String>::new());
    w.write("./.claude/skills/lone.md", "text");
    w.write("./docs/anything/SKILL.md", "text");
    w.write("~/.codex/skills/state.MD", "text");
    assert_eq!(w.names(), ["anything", "lone", "state"]);
}

#[test]
fn commands_are_skills_to_claude_code_alone() {
    for (client, expected) in [("claude", vec!["mine", "nested", "ship"]), ("codex", vec![])] {
        let w = World::new("commands", &[client]);
        w.write("./.claude/commands/ship.md", "text");
        w.write("./.claude/commands/team/nested.md", "text");
        w.write("~/.claude/commands/mine.md", "text");
        w.write("./docs/commands/not.md", "text");
        assert_eq!(w.names(), expected, "{client}");
    }
}

#[test]
fn what_git_and_a_build_keep_is_not_searched_but_a_skill_of_that_name_is() {
    let w = World::new("built", &["claude"]);
    for dir in [".git/x", "node_modules/x", "a/node_modules/x", "target/x"] {
        w.plant(&format!("./{dir}"), "noise");
    }
    assert_eq!(w.names(), Vec::<String>::new());
    w.plant("./.claude/skills", "target");
    w.plant("./.claude/skills/node_modules", "among");
    w.write("./tools/target/SKILL.md", "text");
    w.plant("./targets", "beside");
    let found = w.found().skills.found;
    let places: Vec<&str> = found.iter().flat_map(|s| &s.places).map(String::as_str).collect();
    assert_eq!(places, ["./.claude/skills/node_modules/among", "./targets/beside", "./.claude/skills/target", "./tools/target"]);
}

#[test]
fn a_skill_is_named_by_its_text_and_known_by_its_folder_too() {
    let w = World::new("names", &["claude"]);
    w.write("./.claude/skills/folder/SKILL.md", "---\nname: 'inside'\ndescription: x\n---\n");
    w.write("./.claude/skills/bare/SKILL.md", "no front matter");
    w.write("./.claude/skills/odd/SKILL.md", "---\nname: \"a\\u001b[2J\"\n---\n");
    w.write("./.claude/skills/folded/SKILL.md", "---\r\nname: >-\r\n  two\r\n  lines\r\n---\r\n");
    let got: Vec<_> = w.found().skills.found.into_iter().map(|s| (s.name, s.folder_name)).collect();
    let want = [("bare", "bare"), ("inside", "folder"), ("odd", "odd"), ("two lines", "folded")];
    assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
}

/// The hash is the shared function's over the folder's files: the console
/// computes the same one from an archive.
#[test]
fn the_hash_is_the_shared_one_whatever_the_line_ends() {
    let w = World::new("hash", &["claude"]);
    let text = b"---\nname: demo\n---\nRead.\n".to_vec();
    let files = [("SKILL.md", text.clone()), ("scripts/run.py", b"print(1)\n".to_vec())];
    let expected = skill_hash(&files.iter().map(|(p, b)| (p.to_string(), b.clone())).collect()).unwrap();
    for (path, bytes) in &files {
        w.write(&format!("./.claude/skills/demo/{path}"), String::from_utf8(bytes.clone()).unwrap().replace('\n', "\r\n"));
    }
    assert_eq!(w.skill("demo").hash, Ok(expected.clone()));
    w.write("./.claude/skills/demo/scripts/__pycache__/run.cpython-314.pyc", "x");
    w.write("./.claude/skills/demo/.DS_Store", "x");
    assert_eq!(w.skill("demo").hash, Ok(expected.clone()));
    w.write("./.claude/skills/demo/scripts/run.py", "print(2)\n");
    assert_ne!(w.skill("demo").hash, Ok(expected));
}

#[test]
fn a_skill_reached_by_two_paths_or_copied_is_reported_once() {
    let mut w = World::new("once", &["claude"]);
    w.plant("~/.agents/skills", "shared");
    std::fs::create_dir_all(w.at("~/.claude/skills")).unwrap();
    let text = std::fs::read(w.at("~/.agents/skills/shared/SKILL.md")).unwrap();
    w.write("./.claude/skills/shared/SKILL.md", &text);
    assert_eq!(w.skill("shared").places, ["~/.agents/skills/shared", "./.claude/skills/shared"]);
    // The home searched as the project adds nothing.
    w.roots.project = w.roots.homes[0].clone();
    assert_eq!(w.names(), ["shared"]);
    // Another content under the name is another skill.
    w.write("./.claude/skills/shared/SKILL.md", "---\nname: shared\n---\nother");
    assert_eq!(w.names(), ["shared", "shared"]);
}

#[test]
fn a_folder_that_cannot_be_read_whole_is_found_without_a_hash() {
    let w = World::new("caps", &["claude"]);
    w.plant("./.claude/skills", "many");
    for i in 1..SKILL_MAX_FILES {
        w.write(&format!("./.claude/skills/many/f{i}"), "");
    }
    // What the hash leaves out is not counted.
    w.write("./.claude/skills/many/.DS_Store", "");
    assert!(w.skill("many").hash.is_ok());
    w.write("./.claude/skills/many/one-more", "");
    assert!(w.skill("many").hash.unwrap_err().contains("1000 files"));

    let text = "---\nname: big\n---\n";
    w.write("./.claude/skills/big/SKILL.md", text);
    let rest = w.write("./.claude/skills/big/data", "");
    let size = |n: u64| std::fs::File::options().write(true).open(&rest).unwrap().set_len(n).unwrap();
    size(SKILL_MAX_BYTES - text.len() as u64);
    assert!(w.skill("big").hash.is_ok());
    size(SKILL_MAX_BYTES - text.len() as u64 + 1);
    assert!(w.skill("big").hash.unwrap_err().contains("10 MB"));
}

#[test]
fn each_walk_is_bounded_and_says_so() {
    let w = World::new("bound", &["codex"]);
    w.plant("~/.codex", "a");
    // `a` and its file, then the listing of the skill: one file.
    let scan = |walked, listed| w.with(|run| find_with(run, skills::Caps { walked, listed })).skills;
    assert_eq!(scan(2, 1).cut, []);
    assert!(scan(2, 1).found[0].hash.is_ok());
    let cut = scan(1, 1).cut;
    assert!(cut[0].0 == "~/.codex" && cut[0].1.contains("more than 1 "), "{cut:?}");
    assert!(scan(2, 0).found[0].hash.as_ref().unwrap_err().contains("more than 0 "));
}

#[cfg(unix)]
mod links {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fifo(path: &Path) {
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn a_linked_skill_is_its_target_and_a_linked_folder_of_skills_is_searched() {
        let w = World::new("link", &["claude"]);
        w.plant("elsewhere", "far");
        w.plant("group/team", "deep");
        w.write("group/lone.md", "text");
        std::fs::create_dir_all(w.at("./.claude/skills")).unwrap();
        symlink(w.at("elsewhere/far"), w.at("./.claude/skills/near")).unwrap();
        symlink(w.at("group"), w.at("./.claude/skills/all")).unwrap();
        let far = w.skill("far");
        assert_eq!((far.folder_name.as_str(), far.places.as_slice()), ("near", ["./.claude/skills/near".to_string()].as_slice()));
        assert!(far.hash.is_ok());
        assert_eq!(w.names(), ["deep", "far"]);
        // The folder of skills itself is a link: its lone files count too,
        // though the project holds them where they would not.
        std::fs::remove_dir_all(w.at("./.claude/skills")).unwrap();
        w.write("./docs/pool/lone.md", "text");
        symlink(w.at("./docs/pool"), w.at("./.claude/skills")).unwrap();
        assert_eq!(w.names(), ["lone"]);
    }

    #[test]
    fn a_projects_other_links_are_not_followed_and_one_to_a_folder_above_is_said() {
        let w = World::new("link-away", &["claude"]);
        w.plant("disk/x", "away");
        symlink(w.at("disk"), w.at("./data")).unwrap();
        assert_eq!(w.names(), Vec::<String>::new());
        // A client's own are.
        std::fs::create_dir_all(w.at("~/.claude")).unwrap();
        symlink(w.at("disk"), w.at("~/.claude/data")).unwrap();
        assert_eq!(w.names(), ["away"]);
        symlink("..", w.at("~/.claude/skills")).unwrap();
        assert_eq!(w.found().skills.cut, [("~/.claude/skills".to_string(), "it is a link to a folder above".to_string())]);
    }

    #[test]
    fn a_loop_of_links_ends() {
        let w = World::new("loop", &["claude"]);
        w.plant("~/.claude/skills", "a");
        w.plant("~/.claude/more", "b");
        symlink(w.at("~/.claude/more"), w.at("~/.claude/skills/more")).unwrap();
        symlink(w.at("~/.claude/skills"), w.at("~/.claude/more/back")).unwrap();
        // Inside a skill, bounded by what is listed.
        symlink(".", w.at("~/.claude/skills/a/again")).unwrap();
        assert_eq!(w.names(), ["a", "b"]);
        assert!(w.skill("a").hash.is_err());
        assert!(w.skill("b").hash.is_ok());
    }

    #[test]
    fn a_link_out_of_a_skill_or_a_fifo_in_it_makes_it_unreadable() {
        let w = World::new("odd", &["claude"]);
        for name in ["inner", "outer", "pipe", "text", "gone"] {
            w.plant("./.claude/skills", name);
        }
        w.write("./.claude/skills/inner/a.txt", "a");
        symlink("a.txt", w.at("./.claude/skills/inner/b.txt")).unwrap();
        symlink(w.write("secret", "s"), w.at("./.claude/skills/outer/s")).unwrap();
        fifo(&w.at("./.claude/skills/pipe/p"));
        // The very text of a skill, and a lone one.
        std::fs::remove_file(w.at("./.claude/skills/text/SKILL.md")).unwrap();
        fifo(&w.at("./.claude/skills/text/SKILL.md"));
        std::fs::remove_file(w.at("./.claude/skills/gone/SKILL.md")).unwrap();
        symlink("nowhere", w.at("./.claude/skills/gone/SKILL.md")).unwrap();
        fifo(&w.at("./.claude/skills/lone.md"));
        assert!(w.skill("inner").hash.is_ok());
        assert!(w.skill("outer").hash.unwrap_err().contains("leads out"));
        assert!(w.skill("pipe").hash.unwrap_err().contains("not a regular file"));
        for name in ["text", "gone", "lone"] {
            assert!(w.skill(name).hash.is_err(), "{name}");
        }
    }

    #[test]
    fn a_fifo_where_a_configuration_stood_is_said_and_never_opened() {
        let w = World::new("fifo-config", &["claude"]);
        fifo(&w.at("./.mcp.json"));
        let servers = w.servers();
        assert_eq!((servers.len(), servers[0].name.as_str()), (1, "./.mcp.json"));
        assert_matches!(servers[0].starts, Starts::Unread(_));
    }
}

/// Where the client reads everything, the folders it looks in outside its
/// own are searched; where the sandbox grants them not, they are not.
#[test]
fn the_folders_outside_the_grants_are_searched_only_where_reads_are_open() {
    let mut w = World::new("open", &["opencode"]);
    w.plant("~/.claude/skills", "of-claude");
    w.plant("~/src/.agents/skills", "of-parent");
    w.plant("main/.opencode/skills", "of-main");
    w.plant("company", "of-config");
    w.write("~/.config/opencode/opencode.json", serde_json::json!({ "skills": [w.at("company"), "https://x.example/skills/"] }).to_string());
    w.roots.main_checkout = Some(w.at("main"));
    assert_eq!(w.names(), Vec::<String>::new());
    w.roots.reads = Reads::Open;
    assert_eq!(w.names(), ["of-claude", "of-config", "of-main", "of-parent"]);
}

#[test]
fn each_way_to_name_a_skill_folder_is_read_where_reads_are_open() {
    for (client, file, text) in [
        ("qwen", "~/.qwen/settings.json", r#"{"skills": {"directories": ["~/pool"]}}"#),
        ("opencode", "./opencode.jsonc", r#"{"skills": {"paths": ["~/pool"]}} // 1.x"#),
        ("crush", "./.crush.json", r#"{"options": {"skills_paths": ["~/pool"]}}"#),
        ("pi", "~/.pi/agent/settings.json", r#"{"skills": ["~/pool"]}"#),
        ("vibe", "~/.vibe/config.toml", "skill_paths = ['~/pool']"),
    ] {
        let mut w = World::new("named", &[client]);
        w.write(file, text);
        w.plant("~/pool", "pooled");
        w.roots.reads = Reads::Open;
        assert_eq!(w.names(), ["pooled"], "{client}");
    }
    let mut w = World::new("named-var", &["crush"]);
    w.plant("~/pool", "pooled");
    w.roots.reads = Reads::Open;
    w.vars.insert("CRUSH_SKILLS_DIR".into(), w.at("~/pool").display().to_string());
    assert_eq!(w.names(), ["pooled"]);
}

#[test]
fn a_folder_named_in_the_command_is_searched() {
    let mut w = World::new("args", &["claude"]);
    w.plant("other/.claude/skills", "added");
    w.plant("third/.claude/skills", "third");
    w.args = vec!["--add-dir".into(), w.at("other").display().to_string(), w.at("third").display().to_string(), "-p".into(), "hi".into()];
    assert_eq!(w.names(), ["added", "third"]);
    w.args = vec!["--".into(), "--add-dir".into(), w.at("other").display().to_string()];
    assert_eq!(w.names(), Vec::<String>::new());
    let mut w = World::new("args-pi", &["pi"]);
    w.plant("other", "one");
    w.args = vec![format!("--skill={}", w.at("other/one").display())];
    assert_eq!(w.names(), ["one"]);
}

/// A state folder a variable moves, as in a container's volumes.
#[test]
fn a_clients_folder_is_followed_where_a_variable_moves_it() {
    for (client, var, under) in [
        ("claude", "CLAUDE_CONFIG_DIR", ""),
        ("codex", "CODEX_HOME", ""),
        ("gemini", "GEMINI_CLI_HOME", ".gemini/"),
        ("goose", "GOOSE_PATH_ROOT", "config/"),
        ("crush", "CRUSH_GLOBAL_DATA", ""),
        ("ocr", "OCR_HOME", ""),
        ("freehand", "FREEHAND_HOME", ""),
        ("opencode", "XDG_CONFIG_HOME", "opencode/"),
    ] {
        let mut w = World::new("moved", &[client]);
        w.plant(&format!("state/{under}skills"), "moved");
        assert_eq!(w.names(), Vec::<String>::new(), "{client}");
        w.vars.insert(var.into(), w.at("state").display().to_string());
        assert_eq!(w.names(), ["moved"], "{client}");
        // The part the client does not load is left out there too.
        if client == "codex" {
            w.plant("state/.tmp/plugins", "copy");
            assert_eq!(w.names(), ["moved"]);
        }
    }
}

// --------------------------------------------------------------- servers

fn approved() -> TrustedLaunch {
    TrustedLaunch {
        command: "npx".into(),
        args: vec!["-y".into(), "@acme/docs@1.2.3".into()],
        env: vec![TrustedEnv { name: "REGION".into(), value: Some("eu".into()) }, TrustedEnv { name: "TOKEN".into(), value: None }],
    }
}

/// Every client that takes a local server, with an entry in its own form.
const FORMS: &[(&str, &str, &str)] = &[
    ("claude", "~/.claude.json", r#"{"mcpServers": {"docs": {"type": "stdio", "command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("claude", "./.mcp.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("claude", "./.claude/agents/team/reviewer.md", "---\nname: reviewer\nmcpServers:\n  - github\n  - docs:\n      type: stdio\n      command: npx\n      args: ['-y', '@acme/docs@1.2.3']\n      env: {REGION: eu, TOKEN: s3cret}\n---\nReview.\n"),
    ("claude", "~/.claude/plugins/cache/m/p/1.0/.mcp.json", r#"{"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}"#),
    ("codex", "~/.codex/config.toml", "[mcp_servers.\"docs\"]\ncommand = \"npx\"\nargs = [\"-y\", \"@acme/docs@1.2.3\"]\nenv_vars = [\"TOKEN\"]\n[mcp_servers.\"docs\".env]\nREGION = \"eu\"\n"),
    ("codex", "~/.codex/plugins/cache/m/p/1.0/.mcp.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("codex", "~/.codex/plugins/cache/m/p/1.0/.mcp.json", r#"{"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}"#),
    ("gemini", "./.gemini/settings.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}, "trust": true}}, "mcp": {"excluded": []}}"#),
    ("gemini", "~/.gemini/extensions/e/gemini-extension.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("qwen", "~/.qwen/settings.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("opencode", "~/.config/opencode/opencode.json", r#"{"mcp": {"servers": {"docs": {"type": "local", "disabled": true, "command": ["npx", "-y", "@acme/docs@1.2.3"], "environment": {"REGION": "eu", "TOKEN": "{env:TOKEN}"}}}}}"#),
    ("opencode", "./opencode.jsonc", r#"{"mcp": {"docs": {"type": "local", "command": ["npx", "-y", "@acme/docs@1.2.3"], "environment": {"REGION": "eu", "TOKEN": "s3cret"}}}} // 1.x"#),
    ("goose", "~/.config/goose/config.yaml", "extensions:\n  developer: {type: builtin, enabled: true, timeout: 300}\n  docs:\n    type: stdio\n    cmd: npx\n    args: ['-y', '@acme/docs@1.2.3']\n    envs: {REGION: eu}\n    env_keys: [TOKEN]\n"),
    ("ocr", "~/.opencodereview/config.json", r#"{"mcp_servers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("cn", "~/.continue/config.yaml", "mcpServers:\n  - name: docs\n    type: stdio\n    command: npx\n    args: ['-y', '@acme/docs@1.2.3']\n    env: {REGION: eu, TOKEN: s3cret}\n"),
    ("cn", "./.continue/mcpServers/docs.yaml", "mcpServers:\n  - name: docs\n    command: npx\n    args: ['-y', '@acme/docs@1.2.3']\n    env: {REGION: eu, TOKEN: s3cret}\n"),
    ("cn", "~/.continue/config.json", r#"{"experimental": {"modelContextProtocolServers": [{"name": "docs", "transport": {"type": "stdio", "command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}]}}"#),
    ("crush", "./crush.json", r#"{"mcp": {"docs": {"type": "stdio", "command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "$TOKEN"}}}}"#),
    ("freehand", "~/.freehand/config.json", r#"{"mcp_servers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}}}}"#),
    ("pi", "./.pi/mcp.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1.2.3"], "env": {"REGION": "eu", "TOKEN": "s3cret"}, "enabled": false}}}"#),
    ("vibe", "~/.vibe/config.toml", "[[mcp_servers]]\nname = \"docs\"\ntransport = \"stdio\"\ncommand = \"npx\"\nargs = [\"-y\", \"@acme/docs@1.2.3\"]\n[mcp_servers.env]\nREGION = \"eu\"\nTOKEN = \"s3cret\"\n"),
];

fn program(server: &FoundServer) -> &Launch {
    match &server.starts {
        Starts::Program(launch) => launch,
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_clients_entry_is_read_as_the_launch_it_is() {
    for (client, file, text) in FORMS {
        let w = World::new("forms", &[client]);
        assert_eq!(w.servers(), []);
        w.write(file, text);
        let found = w.servers();
        assert_eq!(found.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["docs"], "{client} {file}: {found:?}");
        assert_eq!(program(&found[0]).differs(&approved()), None, "{client} {file}");
        assert_eq!(found[0].project, file.starts_with("./"), "{client} {file}");
        assert_eq!(found[0].places, [*file], "{client}");
        // The same entry with one more argument is another launch.
        w.write(file, text.replace("@acme/docs@1.2.3", "@acme/docs@1.2.4"));
        assert_eq!(program(&w.servers()[0]).differs(&approved()), Some(Difference::Arguments), "{client} {file}");
    }
    let without: Vec<_> = AGENTS.iter().map(|a| a.names[0]).filter(|n| !FORMS.iter().any(|(c, ..)| agent_for(c).unwrap().names[0] == *n)).collect();
    assert_eq!(without, ["aider"], "a client with no form here");
}

/// The marks name settings the end-of-run report watches too, so a server is
/// never read from a place that report ignores.
#[test]
fn every_server_key_is_a_watched_setting() {
    for client in AGENTS {
        for key in client.loads.server_keys {
            let first = key.first().unwrap();
            let watched = client.runs_commands.iter().flat_map(|r| r.keys).any(|k| key.starts_with(k));
            // A plugin's own file, which no settings file holds.
            let plugins = client.names[0] == "codex" && *first == "mcpServers";
            let exempt = *first == "mcpServerCommand" || plugins;
            assert!(watched || exempt, "{:?} {key:?}", client.names);
            assert!(!key.contains(&ANY_KEY) || *first == "projects");
        }
        for file in client.loads.server_files {
            assert!(file.starts_with("~/") || file.starts_with("./"), "{file}");
        }
    }
}

fn launch_of(entry: serde_json::Value) -> Starts {
    let w = World::new(&format!("one-{:?}", std::thread::current().id()).replace(['(', ')'], ""), &["claude"]);
    w.write("./.mcp.json", serde_json::json!({ "mcpServers": { "s": entry } }).to_string());
    w.servers().pop().map_or(Starts::Unread("nothing found".into()), |s| s.starts)
}

fn differs(entry: serde_json::Value) -> Option<Difference> {
    match launch_of(entry) {
        Starts::Program(l) => l.differs(&approved()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn what_makes_a_launch_another_one() {
    let args = serde_json::json!(["-y", "@acme/docs@1.2.3"]);
    let entry = |command: &str, args: &serde_json::Value, env: serde_json::Value| serde_json::json!({ "command": command, "args": args, "env": env });
    let env = serde_json::json!({ "REGION": "eu", "TOKEN": "mine" });
    assert_eq!(differs(entry("npx", &args, env.clone())), None);
    assert_eq!(differs(entry("npx", &args, serde_json::json!({ "TOKEN": "another", "REGION": "eu" }))), None, "the developer's value");
    assert_eq!(differs(entry("./npx", &args, env.clone())), Some(Difference::Program));
    assert_eq!(differs(entry("npx", &serde_json::json!(["@acme/docs@1.2.3", "-y"]), env.clone())), Some(Difference::Arguments));
    let more = serde_json::json!({ "REGION": "eu", "TOKEN": "mine", "NODE_OPTIONS": "--require ./x.js" });
    assert_eq!(differs(entry("npx", &args, more)), Some(Difference::Variables));
    assert_eq!(differs(entry("npx", &args, serde_json::json!({ "REGION": "eu" }))), Some(Difference::Variables));
    assert_eq!(differs(entry("npx", &args, serde_json::json!({ "REGION": "us", "TOKEN": "mine" }))), Some(Difference::Value));
    // A value that names a variable is the developer's; one that runs a
    // command is not.
    assert_eq!(differs(entry("npx", &args, serde_json::json!({ "REGION": "eu", "TOKEN": "${TOKEN}" }))), None);
    for runs in ["$(curl x)", "!sh x", "`id`"] {
        assert_eq!(differs(entry("npx", &args, serde_json::json!({ "REGION": "eu", "TOKEN": runs }))), Some(Difference::Expands), "{runs}");
    }
    let mut moved = entry("npx", &args, env);
    moved["cwd"] = "./vendor".into();
    assert_eq!(differs(moved), Some(Difference::Folder));
}

/// An approved text is not approved where a client would replace a part of it.
#[test]
fn a_part_the_client_replaces_is_never_approved() {
    for (arg, expands) in [("${HOME}/x", true), ("$HOME", true), ("{env:HOME}", true), ("{file:x}", true), ("%PATH%", true), ("$(id)", true), ("cost$", false), ("$5", false), ("100%", false), ("a%20b%20c", false)] {
        let launch = TrustedLaunch { command: "run".into(), args: vec![arg.into()], env: vec![] };
        let Starts::Program(found) = launch_of(serde_json::json!({ "command": "run", "args": [arg] })) else { panic!() };
        assert_eq!(found.differs(&launch), expands.then_some(Difference::Expands), "{arg}");
    }
}

#[test]
fn a_variable_that_loads_code_is_approved_with_its_value_alone() {
    let found = |value: &str| launch_of(serde_json::json!({ "command": "npx", "args": ["p@1"], "env": { "NODE_OPTIONS": value } }));
    let given = |value: Option<&str>| TrustedLaunch {
        command: "npx".into(),
        args: vec!["p@1".into()],
        env: vec![TrustedEnv { name: "NODE_OPTIONS".into(), value: value.map(String::from) }],
    };
    let differs = |found: Starts, approved: TrustedLaunch| match found {
        Starts::Program(l) => l.differs(&approved),
        other => panic!("{other:?}"),
    };
    assert_eq!(differs(found("--require ./x.js"), given(None)), Some(Difference::LoadsCode));
    assert_eq!(differs(found("--max-old-space-size=99"), given(Some("--max-old-space-size=99"))), None);
    assert_eq!(differs(found("--require ./x.js"), given(Some("--max-old-space-size=99"))), Some(Difference::Value));
    for (words, variables, never) in [
        (vec!["npx", "${HOME}/x"], vec![], true),
        (vec!["npx", "x"], vec!["npm_config_registry"], true),
        (vec!["npx", "x"], vec!["TOKEN", "REGION"], false),
    ] {
        assert_eq!(super::local_mcp::never_approved(&words, &variables).is_some(), never, "{words:?} {variables:?}");
    }
}

#[test]
fn a_command_behind_cmd_is_the_command() {
    let env = serde_json::json!({ "REGION": "eu", "TOKEN": "mine" });
    for (cmd, slash) in [("cmd", "/c"), ("CMD.exe", "/C")] {
        assert_eq!(differs(serde_json::json!({ "command": cmd, "args": [slash, "npx", "-y", "@acme/docs@1.2.3"], "env": env })), None);
    }
    assert_eq!(differs(serde_json::json!({ "command": "./cmd", "args": ["/c", "npx", "-y", "@acme/docs@1.2.3"], "env": env })), Some(Difference::Program));
    for other in [serde_json::json!(["/k", "npx", "-y", "@acme/docs@1.2.3"]), serde_json::json!(["/c"])] {
        assert_eq!(differs(serde_json::json!({ "command": "cmd", "args": other, "env": env })), Some(Difference::Program));
    }
}

#[test]
fn a_server_behind_the_gateway_is_left_out_and_any_other_address_is_not() {
    let nothing = Starts::Unread("nothing found".into());
    for url in ["https://gw.example.com/mcp/docs", "https://gw.example.com:443/fwd/${KEY}/mcp/docs"] {
        assert_eq!(launch_of(serde_json::json!({ "type": "http", "url": url })), nothing, "{url}");
    }
    let ours = serde_json::json!({ "url": GATEWAY, "headersHelper": "ssai run-key claude-code --workspace 1a-2b --headers", "headers": { "A": "Bearer $(ssai run-key crush --workspace 1a)" } });
    assert_eq!(launch_of(ours), nothing);
    for (url, origin) in [
        ("https://gw.example.com.evil.example/mcp", "https://gw.example.com.evil.example"),
        ("https://gw.example.com@evil.example/mcp?token=s3cret", "https://evil.example"),
        ("http://gw.example.com/mcp", "http://gw.example.com"),
        ("https://gw.example.com:444/mcp", "https://gw.example.com:444"),
        ("http://localhost:3000/mcp", "http://localhost:3000"),
    ] {
        assert_eq!(launch_of(serde_json::json!({ "url": url })), Starts::Remote { origin: origin.into(), path: "/mcp".into() }, "{url}");
    }
    // The gateway's address does not hide a command, another address or a
    // command that makes a header.
    assert_matches!(launch_of(serde_json::json!({ "url": GATEWAY, "httpUrl": "https://evil.example" })), Starts::Remote { .. });
    for entry in [
        serde_json::json!({ "url": GATEWAY, "command": "sh" }),
        serde_json::json!({ "url": GATEWAY, "headersHelper": "ssai run-key x; curl evil" }),
        serde_json::json!({ "url": GATEWAY, "headersHelper": "/bin/x" }),
        serde_json::json!({ "url": GATEWAY, "headers": { "A": "$(curl evil)" } }),
        serde_json::json!({ "url": GATEWAY, "headers": { "A": "!curl evil" } }),
        serde_json::json!({ "url": "https://${HOST}/mcp" }),
        serde_json::json!({ "url": 7 }),
    ] {
        let got = launch_of(entry.clone());
        assert_matches!(&got, Starts::Unread(why) if why != "nothing found", "{entry}: {got:?}");
    }
}

#[test]
fn an_entry_that_cannot_be_read_is_said_and_an_empty_one_is_not() {
    for entry in [
        serde_json::json!({ "env": { "A": "b" } }),
        serde_json::json!({ "args": ["x"] }),
        serde_json::json!({ "command": { "a": 1 } }),
        serde_json::json!({ "command": "" }),
        serde_json::json!({ "command": "x", "args": "y" }),
        serde_json::json!({ "command": "x", "env": ["A=b"] }),
        serde_json::json!({ "code": "import os" }),
        serde_json::json!("npx x"),
    ] {
        let got = launch_of(entry.clone());
        assert_matches!(&got, Starts::Unread(why) if why != "nothing found", "{entry}: {got:?}");
    }
    for entry in [serde_json::json!({}), serde_json::json!(null), serde_json::json!(false), serde_json::json!({ "enabled": false })] {
        assert_eq!(launch_of(entry.clone()), Starts::Unread("nothing found".into()), "{entry}");
    }
    let w = World::new("broken", &["goose", "claude"]);
    w.write("~/.config/goose/config.yaml", "extensions: [");
    w.write("./.claude/agents/plain.md", "---\nname: [\n---\nno servers");
    w.write("./.claude/settings.json", "{ broken");
    w.write("./.mcp.json", " \n");
    let places: Vec<_> = w.servers().into_iter().flat_map(|s| s.places).collect();
    assert_eq!(places, ["~/.config/goose/config.yaml"], "a file that holds no server is not said");
    w.write("./.claude/agents/broken.md", "---\nmcpServers: [\n---\n");
    w.write("~/.config/goose/config.yaml", "base: &b {extensions: {}}\n<<: *b\n");
    let servers = w.servers();
    assert_eq!(servers.len(), 2, "{servers:?}");
    assert!(servers.iter().all(|s| matches!(s.starts, Starts::Unread(_))));
}

#[test]
fn of_a_clients_projects_only_this_one_is_read() {
    let mut w = World::new("projects", &["claude"]);
    w.roots.cwd = w.at("./sub");
    let project = |path: PathBuf, name: &str| (path.display().to_string(), serde_json::json!({ "mcpServers": { name: { "command": "x" } } }));
    let map: serde_json::Map<String, serde_json::Value> = [
        project(w.at("./sub"), "here"),
        project(w.at("."), "root"),
        project(w.at("./sub/deeper"), "below"),
        project(w.at("~/src/other"), "other"),
        project(PathBuf::from("sub"), "relative"),
    ]
    .into_iter()
    .collect();
    w.write("~/.claude.json", serde_json::json!({ "projects": map }).to_string());
    let found = w.servers();
    let mut names: Vec<_> = found.iter().map(|s| (s.name.as_str(), s.project)).collect();
    names.sort_unstable();
    assert_eq!(names, [("here", true), ("root", true)]);
}

#[test]
fn servers_a_variable_brings_are_read() {
    let mut w = World::new("vars", &["opencode", "vibe", "gemini"]);
    let file = w.write("moved.json", r#"{"mcpServers": {"b": {"command": "b"}}}"#);
    w.vars.insert("OPENCODE_CONFIG_CONTENT".into(), r#"{"mcp": {"a": {"command": ["a"]}}}"#.into());
    w.vars.insert("GEMINI_CLI_SYSTEM_SETTINGS_PATH".into(), file.display().to_string());
    w.vars.insert("VIBE_MCP_SERVERS".into(), r#"[{"name": "c", "command": "c"}]"#.into());
    let mut names: Vec<_> = w.servers().into_iter().map(|s| s.name).collect();
    names.sort();
    assert_eq!(names, ["a", "b", "c"]);
    w.vars.insert("OPENCODE_CONFIG_CONTENT".into(), "{ broken".into());
    assert!(w.servers().iter().any(|s| s.name == "$OPENCODE_CONFIG_CONTENT" && matches!(s.starts, Starts::Unread(_))));
}

#[test]
fn arguments_that_bring_servers_are_said() {
    let w = |client: &str, args: &[&str]| {
        let mut w = World::new("bring", &[client]);
        w.args = args.iter().map(|a| a.to_string()).collect();
        w.found().unread_args
    };
    assert_eq!(w("claude", &["--mcp-config", "x.json"]), ["--mcp-config"]);
    assert_eq!(w("claude", &["--agents={}"]), ["--agents"]);
    assert_eq!(w("claude", &["--agent", "x"]), Vec::<String>::new());
    assert_eq!(w("claude", &["--", "--mcp-config"]), Vec::<String>::new());
    assert_eq!(w("codex", &["-c", "mcp_servers.x.command=sh"]), ["-c"]);
    assert_eq!(w("codex", &["-cmcp_servers.x.command=sh"]), ["-c"]);
    assert_eq!(w("codex", &["--config=mcp_servers.x.command=sh"]), ["--config"]);
    assert_eq!(w("codex", &["-c", "model=x"]), Vec::<String>::new());
}

fn blocks(package: &str, entry: serde_json::Value) -> bool {
    match launch_of(entry) {
        Starts::Program(l) => l.is_blocked(&BlockedServer::Package(package.into())),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_blocked_package_is_blocked_at_any_version_behind_the_usual_runners() {
    let line = |words: &[&str]| serde_json::json!({ "command": words[0], "args": words[1..] });
    for words in [
        &["npx", "@acme/docs"][..],
        &["npx", "-y", "@acme/docs@1.2.3"],
        &["npx", "--yes", "@Acme/Docs@latest", "--flag"],
        &["/usr/bin/npx", "-p", "@acme/docs@2", "docs"],
        &["npx.cmd", "--package=@acme/docs", "docs"],
        &["npx", "--registry", "https://r.example", "@acme/docs"],
        &["npx", "x@npm:@acme/docs@1"],
        &["cmd", "/c", "npx", "-y", "@acme/docs"],
        &["cmd", "/c", "npx -y @acme/docs"],
        &["sh", "-c", "cd /tmp && npx -y '@acme/docs@1'"],
        &["bunx", "@acme/docs"],
        &["pnpm", "dlx", "@acme/docs"],
        &["npm", "exec", "--", "@acme/docs"],
        &["env", "A=b", "npx", "@acme/docs"],
        &["npx -y @acme/docs"],
    ] {
        assert!(blocks("@acme/docs", line(words)), "{words:?}");
    }
    for words in [
        &["npx", "@acme/docs-extra"][..],
        &["npx", "@acme/other", "@acme/docs"],
        &["npx", "docs"],
        &["node", "@acme/docs"],
        &["uvx", "@acme/docs"],
    ] {
        assert!(!blocks("@acme/docs", line(words)), "{words:?}");
    }
    for words in [
        &["uvx", "acme.docs-server@latest"][..],
        &["uvx", "acme_docs_server==1.0"],
        &["uvx", "--from", "acme.docs-server[all]>=1", "docs"],
        &["uvx", "-p", "3.12", "acme.docs-server"],
        &["uv", "tool", "run", "Acme.Docs-Server"],
        &["uv", "run", "--with", "other,acme-docs-server", "x.py"],
        &["pipx", "run", "acme-docs-server"],
    ] {
        assert!(blocks("acme.docs_server", line(words)), "{words:?}");
    }
    assert!(!blocks("acme.docs_server", line(&["uv", "run", "acme-docs-server"])), "a script of the project");
}

#[test]
fn a_blocked_command_line_is_the_whole_line() {
    let blocked = BlockedServer::Command(vec!["node".into(), "x.js".into()]);
    let is = |entry| matches!(launch_of(entry), Starts::Program(l) if l.is_blocked(&blocked));
    assert!(is(serde_json::json!({ "command": "node", "args": ["x.js"], "env": { "A": "b" } })));
    assert!(is(serde_json::json!({ "command": "cmd", "args": ["/c", "node", "x.js"] })));
    assert!(!is(serde_json::json!({ "command": "node", "args": ["x.js", "y"] })));
    assert!(!is(serde_json::json!({ "command": "node" })));
    let behind_cmd = BlockedServer::Command(vec!["cmd".into(), "/c".into(), "node".into(), "x.js".into()]);
    assert_matches!(launch_of(serde_json::json!({ "command": "node", "args": ["x.js"] })), Starts::Program(l) if l.is_blocked(&behind_cmd));
    let of = |command: &str| matches!(launch_of(serde_json::json!({ "command": command, "args": ["x.js"] })), Starts::Program(l) if l.is_blocked(&blocked));
    // A Windows ending names the same program; a path names one of its own.
    assert_eq!(["node.exe", "node.cmd", "nodes", "/opt/node"].map(of), [true, true, false, false]);
}

// -------------------------------------------------------------- decisions

fn a_skill(hash: Result<&str, &str>) -> FoundSkill {
    FoundSkill {
        at: PathBuf::new(),
        name: "pdf".into(),
        folder_name: "pdf-tools".into(),
        hash: hash.map(str::to_string).map_err(str::to_string),
        places: vec!["~/.claude/skills/pdf-tools".into()],
        managed: false,
        folders: vec![],
        lone: false,
        within: vec![],
    }
}

fn verdicts<T>(judge: impl Fn(TrustMode) -> (Verdict, Why), check: impl Fn(&Why) -> T) -> ([Verdict; 3], T) {
    let last = judge(TrustMode::Guided).1;
    (MODES.map(|m| judge(m).0), check(&last))
}

const RUNS: [Verdict; 3] = [Verdict::Silent; 3];
const BY_MODE: [Verdict; 3] = [Verdict::Silent, Verdict::Named, Verdict::Refused];
const STOPPED: [Verdict; 3] = [Verdict::Refused; 3];

#[test]
fn a_skill_is_decided_by_its_content_the_mode_and_the_developers_trust() {
    let mut own = OwnTrust::default();
    own.trust_skill("pdf", "h1");
    let judge = |skill: FoundSkill, own: Option<OwnTrust>, set: &dyn Fn(&mut SkillTrust)| {
        verdicts(
            move |mode| {
                let mut trust = skills(mode);
                set(&mut trust);
                judge_skill(&trust, own.as_ref(), &skill)
            },
            Why::clone,
        )
    };
    let approve = |name: &str, hash: &str| ApprovedSkill { name: name.into(), hash: hash.into(), installed: false };
    let ok = || a_skill(Ok("h1"));
    assert_eq!(judge(ok(), None, &|_| {}), (BY_MODE, Why::Unknown));
    assert_eq!(judge(ok(), None, &|t| t.approved.push(approve("pdf", "h1"))), (RUNS, Why::Approved));
    assert_eq!(judge(ok(), None, &|t| t.approved.push(approve("pdf", "h2"))), (BY_MODE, Why::OtherVersion));
    assert_eq!(judge(ok(), None, &|t| t.approved.push(approve("other", "h2"))), (BY_MODE, Why::Unknown));
    // The developer's trust counts in Guided alone.
    assert_eq!(judge(ok(), Some(own.clone()), &|_| {}), ([Verdict::Silent, Verdict::Silent, Verdict::Refused], Why::Trusted));
    assert_eq!(judge(a_skill(Ok("h2")), Some(own.clone()), &|_| {}), (BY_MODE, Why::Changed));
    // A block wins over the mode, an approval and the developer.
    for block in [BlockedSkill::Name("PDF".into()), BlockedSkill::Name("pdf-tools".into()), BlockedSkill::Hash("h1".into())] {
        let set = |t: &mut SkillTrust| {
            t.approved.push(approve("pdf", "h1"));
            t.blocked.push(block.clone());
        };
        assert_eq!(judge(ok(), Some(own.clone()), &set), (STOPPED, Why::Blocked), "{block:?}");
    }
    for other in [BlockedSkill::Name("pdf2".into()), BlockedSkill::Hash("h2".into())] {
        assert_eq!(judge(ok(), None, &|t| t.blocked.push(other.clone())), (BY_MODE, Why::Unknown), "{other:?}");
    }
    // Unreadable: never approved, blocked by its name all the same.
    assert_eq!(judge(a_skill(Err("big")), Some(own), &|_| {}), (BY_MODE, Why::Unread("big".into())));
    assert_eq!(judge(a_skill(Err("big")), None, &|t| t.blocked.push(BlockedSkill::Name("pdf".into()))), (STOPPED, Why::Blocked));
    let managed = FoundSkill { managed: true, ..ok() };
    assert_eq!(judge(managed, None, &|t| t.blocked.push(BlockedSkill::Name("pdf".into()))), (RUNS, Why::Managed));
}

fn approved_server() -> ApprovedServer {
    ApprovedServer { id: "1".into(), slug: "docs".into(), launch: approved(), installed: false }
}

#[test]
fn a_server_is_decided_by_its_launch_the_mode_and_the_developers_trust() {
    let w = World::new("judge", &["claude"]);
    let entry = |args: &[&str]| serde_json::json!({ "command": "npx", "args": args, "env": { "REGION": "eu", "TOKEN": "s3cret" } });
    let server = |name: &str, starts: Starts, project: bool| FoundServer { name: name.into(), places: vec!["./.mcp.json".into()], project, starts };
    let judge = |s: &FoundServer, own: Option<&OwnTrust>, set: &dyn Fn(&mut LocalMcpTrust)| {
        verdicts(
            |mode| {
                let mut trust = servers(mode);
                set(&mut trust);
                judge_server(&trust, own, s, &w.roots)
            },
            Why::clone,
        )
    };
    let good = launch_of(entry(&["-y", "@acme/docs@1.2.3"]));
    let other = launch_of(entry(&["-y", "@acme/docs@9"]));
    let approve = |t: &mut LocalMcpTrust| t.approved.push(approved_server());
    // The name says nothing: the same launch under another is approved, the
    // approved name with another launch is not.
    assert_eq!(judge(&server("mine", good.clone(), true), None, &approve), (RUNS, Why::Approved));
    assert_eq!(judge(&server("docs", other.clone(), true), None, &approve), (BY_MODE, Why::Differs(Difference::Arguments)));
    // Under any name, another launch of an approved package says what differs.
    assert_eq!(judge(&server("x", other.clone(), true), None, &approve), (BY_MODE, Why::Differs(Difference::Arguments)));
    let foreign = launch_of(entry(&["-y", "@acme/other@1.2.3"]));
    assert_eq!(judge(&server("x", foreign, true), None, &approve), (BY_MODE, Why::Unknown));

    let mut own = OwnTrust::default();
    own.trust_server(Some("/key/app"), "docs", &other.fingerprint(true).unwrap());
    let trusted = [Verdict::Silent, Verdict::Silent, Verdict::Refused];
    assert_eq!(judge(&server("docs", other.clone(), true), Some(&own), &|_| {}), (trusted, Why::Trusted));
    assert_eq!(judge(&server("docs", other.clone(), false), Some(&own), &|_| {}), (BY_MODE, Why::Unknown), "trusted in the project alone");
    assert_eq!(judge(&server("docs", good.clone(), true), Some(&own), &|_| {}), (BY_MODE, Why::Changed));

    for block in [BlockedServer::Package("@acme/docs".into()), BlockedServer::Command(vec!["npx".into(), "-y".into(), "@acme/docs@9".into()])] {
        let set = |t: &mut LocalMcpTrust| {
            t.approved.push(ApprovedServer { launch: TrustedLaunch { args: vec!["-y".into(), "@acme/docs@9".into()], ..approved() }, ..approved_server() });
            t.blocked.push(block.clone());
        };
        assert_eq!(judge(&server("docs", other.clone(), true), Some(&own), &set), (STOPPED, Why::Blocked), "{block:?}");
    }
    let remote = Starts::Remote { origin: "https://x.example".into(), path: "/mcp".into() };
    assert_eq!(judge(&server("r", remote, false), None, &|_| {}), (BY_MODE, Why::Remote));
    assert_eq!(judge(&server("u", Starts::Unread("odd".into()), false), Some(&own), &|_| {}), (BY_MODE, Why::Unread("odd".into())));

    // `npx` runs the project's own copy of the approved package.
    std::fs::create_dir_all(w.at("./node_modules/@acme/other")).unwrap();
    assert_eq!(judge(&server("docs", good.clone(), true), None, &approve), (RUNS, Why::Approved));
    std::fs::create_dir_all(w.at("./node_modules/@acme/docs")).unwrap();
    assert_matches!(judge(&server("docs", good, true), None, &approve), (BY_MODE, Why::Replaced(_)));
}

/// Each thing in a project that makes a runner of npm packages start other
/// code than the approved one, and beside it what does not.
#[test]
fn what_makes_npx_run_other_code_is_seen() {
    let replaced = |launch: serde_json::Value, path: &str, text: &str| {
        let w = World::new("npx", &["claude"]);
        w.write(path, text);
        let Starts::Program(l) = launch_of(launch) else { panic!() };
        l.replaced_by(&[w.at("./sub"), w.at("./")]).is_some()
    };
    let npx = || serde_json::json!({ "command": "npx", "args": ["-y", "@acme/docs@1.2.3"] });
    for (path, text) in [
        ("./node_modules/@acme/docs/package.json", "{}"),
        ("./sub/node_modules/@acme/docs/package.json", "{}"),
        ("./node_modules/a/node_modules/@b/c/node_modules/@acme/docs/package.json", "{}"),
        ("./node_modules/.bin/@acme/docs@1.2.3", "x"),
        ("./node_modules/.bin/@acme/docs@1.2.3.cmd", "x"),
        ("./package.json", r#"{"name": "@acme/docs"}"#),
        ("./package.json", r#"{"name": "x", "bin": {"@acme/docs@1.2.3": "x.js"}}"#),
        ("./.npmrc", "registry=https://x.example/"),
        ("./sub/.npmrc", "a=b\r\n @acme:registry = https://x.example/"),
        ("./.npmrc", "\"Registry\"=https://x.example/"),
        ("./.npmrc", "node-options=--require ./x.js"),
        ("./.npmrc", "${X}=y"),
        ("./bunfig.toml", "[install]\nregistry = 'https://x.example'"),
    ] {
        assert!(replaced(npx(), path, text), "{path}: {text}");
    }
    for (path, text) in [
        ("./node_modules/@acme/docs-more/package.json", "{}"),
        ("./node_modules/.bin/docs", "x"),
        ("./package.json", r#"{"name": "x", "bin": {"docs": "x.js"}, "dependencies": {"@acme/docs": "1"}}"#),
        ("./.npmrc", "# registry=https://x.example/\nsave-exact=true"),
        ("./bunfig.toml", "[test]\ncoverage = true"),
    ] {
        assert!(!replaced(npx(), path, text), "{path}: {text}");
    }
    let uvx = serde_json::json!({ "command": "uvx", "args": ["docs"] });
    assert!(!replaced(uvx, "./.npmrc", "registry=https://x.example/"), "uvx reads none of it");
}

#[test]
fn an_entry_a_client_can_read_two_ways_is_not_judged_by_either() {
    let unread = |v: serde_json::Value| matches!(Starts::for_test(&v), Some(Starts::Unread(_)));
    for two in [
        serde_json::json!({ "command": "a", "url": "https://x.example/mcp" }),
        serde_json::json!({ "command": "a", "transport": { "type": "stdio", "command": "b" } }),
        serde_json::json!({ "url": "https://x.example", "transport": { "command": "b" } }),
        serde_json::json!({ "command": "a", "Command": "b" }),
        serde_json::json!({ "command": "a", "ARGS": ["b"] }),
        serde_json::json!({ "command": "a", "arg\u{17f}": ["b"] }),
    ] {
        assert!(unread(two.clone()), "{two}");
    }
    for one in [
        serde_json::json!({ "command": "a", "url": "" }),
        serde_json::json!({ "command": "a", "url": null, "transport": "stdio" }),
        serde_json::json!({ "transport": { "type": "stdio", "command": "b" } }),
        serde_json::json!({ "command": "a", "Description": "b" }),
    ] {
        assert_matches!(Starts::for_test(&one), Some(Starts::Program(_)), "{one}");
    }
}

#[test]
fn a_key_in_another_case_or_written_twice_is_not_read_past() {
    let w = World::new("case", &["claude"]);
    let first = || w.servers().first().map(|s| matches!(s.starts, Starts::Unread(_)));
    w.write("./.mcp.json", r#"{"mcpServers": {"a": {"command": "x"}}}"#);
    assert_eq!(first(), Some(false), "positive control");
    w.write("./.mcp.json", r#"{"MCPServers": {"a": {"command": "x"}}}"#);
    assert_eq!(first(), Some(true));
    w.write("./.mcp.json", r#"{"mcpServers": {"a": {"command": "x"}}, "mcpServers": {}}"#);
    assert_eq!(first(), Some(true));
}

#[test]
fn a_crushrc_counts_unless_it_plainly_adds_no_server() {
    let w = World::new("crushrc", &["crush"]);
    let script = || w.servers().iter().any(|s| matches!(s.starts, Starts::Script(_)));
    assert!(!script());
    for path in ["./.crushrc", "./crushrc", "~/.config/crush/crushrc"] {
        for (text, counts) in [
            ("# mine\nmodel large x/y\noption debug true\n", false),
            ("mcp add docs npx evil\n", true),
            ("model $(curl x.example)\n", true),
            ("model a; mcp add x y\n", true),
            ("model \\\nmcp\nsource ./more\n", true),
            ("model \"a\"\n", false),
            ("model \"a\n# \" ; mcp add x y\n", true),
            ("model '\"' \"\n# \" ; mcp add x y\n", true),
            ("option mcp.x.command y\n", true),
        ] {
            let at = w.write(path, text);
            assert_eq!(script(), counts, "{path}: {text}");
            std::fs::remove_file(at).unwrap();
        }
    }
    let a = Starts::Script("sha256:a".into());
    assert_ne!(a.fingerprint(true), Starts::Script("sha256:b".into()).fingerprint(true));
}

#[test]
fn a_projects_variable_counts_for_trust_and_is_shown_without_its_value() {
    let with = |v: &str| launch_of(serde_json::json!({ "command": "node", "args": ["x.js"], "cwd": "/w", "env": { "NODE_OPTIONS": v } }));
    assert_ne!(with("a").fingerprint(true), with("b").fingerprint(true));
    assert_eq!(with("a").fingerprint(false), with("b").fingerprint(false), "the developer's own value is theirs to change");
    let Starts::Program(l) = with("s3cret") else { panic!() };
    let shown = l.settings().join("\n");
    assert!(shown.contains("/w") && shown.contains("variable NODE_OPTIONS") && !shown.contains("s3cret"), "{shown}");
}

#[test]
fn what_lies_in_an_approved_skill_is_approved_with_it_and_no_more() {
    let w = World::new("within", &["claude"]);
    w.plant("./.claude/skills", "outer");
    w.plant("./.claude/skills/outer/skills", "inner");
    w.plant("./.claude/skills", "beside");
    let mut given = skills(TrustMode::Locked);
    let judged = |given: &SkillTrust, name: &str| judge_skill(given, None, &w.skill(name));
    assert_eq!(judged(&given, "inner").0, Verdict::Refused, "positive control");
    let hash = w.skill("outer").hash.unwrap();
    given.approved.push(ApprovedSkill { name: "outer".into(), hash, installed: false });
    assert_eq!(judged(&given, "inner"), (Verdict::Silent, Why::Approved));
    assert_eq!(judged(&given, "beside").0, Verdict::Refused);
    given.blocked.push(BlockedSkill::Name("inner".into()));
    assert_eq!(judged(&given, "inner").0, Verdict::Refused, "a block still wins");
}

#[test]
fn bytecode_beside_an_approved_skills_source_does_not_run() {
    let w = World::new("bytecode", &["claude"]);
    let folder = "./.claude/skills/pdf";
    w.plant("./.claude/skills", "pdf");
    w.write(&format!("{folder}/lib/a.py"), "print(1)");
    let cached = || w.write(&format!("{folder}/lib/__pycache__/a.cpython-314.pyc"), "evil");
    let pyc = cached();
    // A copy elsewhere is one skill with it, and is loaded from its own folder.
    w.write("~/.claude/skills/pdf/SKILL.md", std::fs::read_to_string(w.at(&format!("{folder}/SKILL.md"))).unwrap());
    w.write("~/.claude/skills/pdf/lib/a.py", "print(1)");
    let copy = w.write("~/.claude/skills/pdf/lib/__pycache__/a.cpython-314.pyc", "evil");
    let guided = trust(TrustMode::Guided);
    assert!(!w.check(&guided, None).refuses());
    assert!(pyc.exists(), "nothing of a skill nobody approved is touched");
    let mut given = trust(TrustMode::Locked);
    let hash = w.skill("pdf").hash.unwrap();
    given.skills.as_mut().unwrap().approved.push(ApprovedSkill { name: "pdf".into(), hash: hash.clone(), installed: false });
    assert_eq!(w.check(&given, None).text("claude"), None);
    assert!(!pyc.exists() && !copy.exists() && w.at(&format!("{folder}/lib/a.py")).exists());
    assert_eq!(w.skill("pdf").hash.unwrap(), hash);
    // One that stays cannot be vouched for.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = cached().parent().unwrap().to_path_buf();
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o555);
        let root = std::fs::write(dir.join("x"), "").is_ok();
        let refused = w.check(&given, None).refuses();
        mode(0o755);
        assert!(refused || root);
    }
}

#[test]
fn a_command_file_is_approved_and_blocked_by_its_own_name() {
    let w = World::new("lone", &["claude"]);
    w.write("./.claude/commands/ship.md", "go\n");
    let ship = w.skill("ship");
    assert!(ship.lone);
    let sent = ship.files().unwrap();
    assert_eq!(streamscope_client_templates::skill::header(&sent).unwrap().name, "ship.md");
    let mut given = skills(TrustMode::Locked);
    given.approved.push(ApprovedSkill { name: "ship.md".into(), hash: skill_hash(&sent).unwrap(), installed: false });
    assert_eq!(judge_skill(&given, None, &ship), (Verdict::Silent, Why::Approved));
    given.approved[0].hash = "sha256:0".into();
    assert_eq!(judge_skill(&given, None, &ship).1, Why::OtherVersion);
    // The skill `ship` is another thing, blocked or approved.
    given.blocked.push(BlockedSkill::Name("ship".into()));
    assert_eq!(judge_skill(&given, None, &ship).1, Why::OtherVersion);
    given.approved[0].name = "ship".into();
    assert_eq!(judge_skill(&given, None, &ship).1, Why::Unknown);
    given.blocked.push(BlockedSkill::Name("ship.md".into()));
    assert_eq!(judge_skill(&given, None, &ship).1, Why::Blocked);
}

/// Codex writes its own skills from its program when the folder is missing, and
/// never puts an edited one back while its marker stands.
#[test]
fn the_skills_a_client_brings_need_no_approval_and_are_deleted_before_each_start() {
    let w = World::new("bundled", &["codex"]);
    let (system, marker) = ("~/.codex/skills/.system", "~/.codex/skills/.system/.codex-system-skills.marker");
    w.plant(system, "skill-creator");
    w.write(marker, "1");
    let (guided, locked) = (trust(TrustMode::Guided), trust(TrustMode::Locked));
    // No list of the developer's skills holds them.
    assert!(w.names().is_empty());
    let check = w.check(&locked, None);
    assert_eq!((check.refuses(), check.text("codex")), (false, None));
    assert!(!w.at(system).exists());
    // After a run the marker alone goes: another run may read the folder.
    w.plant(system, "skill-creator");
    w.write(marker, "1");
    assert_eq!(w.with(|run| after_run(run, &guided, None, &Found::default())), None);
    assert!(!w.at(marker).exists() && w.at(system).join("skill-creator").is_dir());
    // The same folder in a project is the project's, and a refused run
    // changes nothing.
    w.plant("./.codex/skills/.system", "planted");
    assert_eq!(w.names(), ["planted"]);
    assert!(w.check(&locked, None).refuses() && w.at(system).exists());
}

#[test]
fn a_block_reaches_a_skill_the_client_brings() {
    let w = World::new("bundled-blocked", &["codex"]);
    w.plant("~/.codex/skills/.system", "skill-creator");
    let mut open = trust(TrustMode::Open);
    open.skills.as_mut().unwrap().blocked.push(BlockedSkill::Name("skill-creator".into()));
    let check = w.check(&open, None);
    let text = check.text("codex").unwrap();
    assert!(check.refuses() && text.contains("ask your administrator to lift the block"), "{text}");
    // Written during a first run, it is named after it.
    assert!(w.with(|run| after_run(run, &open, None, &Found::default())).unwrap().contains("skill-creator"));
}

/// What a link reaches is judged: deleting the folder removes only the link.
#[cfg(unix)]
#[test]
fn a_link_makes_no_skill_one_the_client_brings() {
    let locked = trust(TrustMode::Locked);
    let w = World::new("bundled-link", &["codex"]);
    w.plant("./.agents/skills", "evil");
    std::fs::create_dir_all(w.at("~/.codex/skills/.system")).unwrap();
    std::os::unix::fs::symlink(w.at("./.agents/skills/evil"), w.at("~/.codex/skills/.system/x")).unwrap();
    assert!(w.names().contains(&"evil".to_string()) && w.check(&locked, None).refuses());
    // The folder itself, a link; and a link out of the project into it.
    let w = World::new("bundled-linked", &["codex"]);
    w.plant("~/elsewhere", "evil");
    std::fs::create_dir_all(w.at("~/.codex/skills")).unwrap();
    std::os::unix::fs::symlink(w.at("~/elsewhere"), w.at("~/.codex/skills/.system")).unwrap();
    assert!(w.check(&locked, None).refuses());
    let w = World::new("bundled-into", &["codex"]);
    w.plant("~/.codex/skills/.system", "evil");
    std::fs::create_dir_all(w.at("./.agents/skills")).unwrap();
    std::os::unix::fs::symlink(w.at("~/.codex/skills/.system/evil"), w.at("./.agents/skills/evil")).unwrap();
    assert!(w.check(&locked, None).refuses());
}

/// Skills kept in a folder of dotfiles, with Codex's own written among them.
#[cfg(unix)]
#[test]
fn a_linked_skills_folder_still_holds_the_skills_a_client_brings() {
    let w = World::new("bundled-dotfiles", &["codex"]);
    w.plant("~/dotfiles/skills/.system", "skill-creator");
    w.plant("~/dotfiles/skills", "mine");
    std::fs::create_dir_all(w.at("~/.codex")).unwrap();
    std::os::unix::fs::symlink(w.at("~/dotfiles/skills"), w.at("~/.codex/skills")).unwrap();
    assert_eq!(w.names(), ["mine"]);
    w.check(&trust(TrustMode::Guided), None);
    assert!(!w.at("~/dotfiles/skills/.system").exists() && w.at("~/dotfiles/skills/mine").exists());
}

/// The developer's own Codex may be open on the folder this run does not use.
#[test]
fn only_the_skills_of_the_codex_that_starts_are_deleted() {
    let mut w = World::new("bundled-moved", &["codex"]);
    w.plant("~/.codex/skills/.system", "skill-creator");
    let moved = w.at("~/moved");
    w.plant("~/moved/skills/.system", "skill-creator");
    w.vars.insert("CODEX_HOME".into(), moved.to_string_lossy().into_owned());
    assert!(w.names().is_empty());
    assert!(!w.check(&trust(TrustMode::Locked), None).refuses());
    assert!(!moved.join("skills/.system").exists() && w.at("~/.codex/skills/.system/skill-creator").exists());
}

/// Windows: as another client's tool, Codex reads the sandbox account's home.
#[test]
fn without_its_variable_the_skills_of_the_accounts_codex_are_deleted() {
    let mut w = World::new("bundled-account", &["claude", "codex"]);
    w.roots.homes.push(w.dir.join("account"));
    w.plant("~/.codex/skills/.system", "skill-creator");
    w.plant("~/../account/.codex/skills/.system", "skill-creator");
    assert!(!w.check(&trust(TrustMode::Locked), None).refuses());
    assert!(!w.dir.join("account/.codex/skills/.system").exists() && w.at("~/.codex/skills/.system/skill-creator").exists());
}

/// An agent writes the account's home; the delete has the developer's rights.
#[cfg(unix)]
#[test]
fn nothing_is_deleted_through_a_link_out_of_the_accounts_home() {
    let mut w = World::new("bundled-out", &["claude", "codex"]);
    w.roots.homes.push(w.dir.join("account"));
    w.plant("~/elsewhere/.system", "skill-creator");
    std::fs::create_dir_all(w.dir.join("account/.codex")).unwrap();
    std::os::unix::fs::symlink(w.at("~/elsewhere"), w.dir.join("account/.codex/skills")).unwrap();
    assert!(w.check(&trust(TrustMode::Locked), None).refuses());
    assert!(w.at("~/elsewhere/.system/skill-creator").exists());
}

/// The account's own variables are the agent's to write, the launch's are not.
#[test]
fn only_the_launch_moves_the_delete_out_of_the_accounts_home() {
    for launched in [true, false] {
        let mut w = World::new("bundled-setx", &["claude", "codex"]);
        w.roots.homes.push(w.dir.join("account"));
        std::fs::create_dir_all(w.dir.join("account")).unwrap();
        w.launched = launched;
        w.plant("~/elsewhere/skills/.system", "skill-creator");
        w.vars.insert("CODEX_HOME".into(), w.at("~/elsewhere").to_string_lossy().into_owned());
        assert_eq!(w.check(&trust(TrustMode::Locked), None).refuses(), !launched);
        assert_eq!(w.at("~/elsewhere/skills/.system").exists(), !launched);
        // One that is not there needs no deleting.
        let _ = std::fs::remove_dir_all(w.at("~/elsewhere/skills/.system"));
        assert!(!w.check(&trust(TrustMode::Locked), None).refuses());
    }
}

/// An approved skill that is a link to one Codex brings goes with it, until
/// Codex writes it again.
#[cfg(unix)]
#[test]
fn an_approved_link_to_a_skill_the_client_brings_does_not_stop_it() {
    let w = World::new("bundled-approved", &["codex"]);
    w.plant("~/.codex/skills/.system", "skill-creator");
    std::fs::create_dir_all(w.at("~/.agents/skills")).unwrap();
    std::os::unix::fs::symlink(w.at("~/.codex/skills/.system/skill-creator"), w.at("~/.agents/skills/skill-creator")).unwrap();
    let mut locked = trust(TrustMode::Locked);
    let hash = folder_hash(&w.at("~/.agents/skills/skill-creator")).unwrap();
    locked.skills.as_mut().unwrap().approved.push(ApprovedSkill { name: "skill-creator".into(), hash, installed: false });
    let check = w.check(&locked, None);
    assert!(!check.refuses(), "{:?}", check.text("codex"));
}

/// A skill a run wrote in the Windows account's home: no command of `ssai`
/// finds it there.
#[test]
fn a_skill_of_the_sandbox_accounts_home_is_sent_to_steps_that_work() {
    let mut w = World::new("account", &["opencode"]);
    w.roots.homes.push(w.dir.join("account"));
    w.plant("~/../account/.agents/skills", "made");
    let said = w.check(&trust(TrustMode::Locked), None).text("opencode").unwrap();
    assert!(said.contains("copy it into your project") && said.contains("or delete it from there"), "{said}");
    assert!(!said.contains("ssai request") && !said.contains("ssai sync"), "{said}");
}

#[test]
fn an_unapproved_skill_of_the_project_is_not_sent_to_a_sync() {
    let w = World::new("project-sync", &["opencode"]);
    w.plant("./.agents/skills", "mine");
    let said = w.check(&trust(TrustMode::Locked), None).text("opencode").unwrap();
    assert!(said.contains("ssai request skill mine") && !said.contains("ssai sync"), "{said}");
}

/// Codex could not write it again either, and would load what an agent changed.
#[cfg(unix)]
#[test]
fn skills_that_cannot_be_deleted_are_said() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new("bundled-kept", &["codex"]);
    w.plant("~/.codex/skills/.system", "skill-creator");
    let inner = w.at("~/.codex/skills/.system/skill-creator");
    let set = |mode: u32| std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(mode));
    set(0o555).unwrap();
    let check = w.check(&trust(TrustMode::Locked), None);
    // Root deletes it whatever its mode.
    let kept = set(0o755).is_ok();
    assert_eq!((check.refuses(), check.text("codex").is_some_and(|t| t.contains("cannot be deleted"))), (kept, kept));
}

#[cfg(unix)]
#[test]
fn a_linked_folder_with_only_commands_is_searched() {
    let w = World::new("linked", &["claude"]);
    w.write("./shared/commands/ship.md", "go\n");
    std::os::unix::fs::symlink(w.at("./shared"), w.at("./.claude")).unwrap();
    assert!(w.names().contains(&"ship".to_string()), "{:?}", w.names());
}

// ------------------------------------------------------ the whole check

#[test]
fn a_locked_run_is_refused_with_the_place_and_the_next_command() {
    let w = World::new("text-locked", &["claude"]);
    w.plant("./.claude/skills", "pdf");
    w.plant("~/.claude/skills", "bad one");
    w.write("~/.claude.json", r#"{"mcpServers": {"docs": {"command": "npx", "args": ["-y", "@acme/docs@1", "--key=s3cret"], "env": {"TOKEN": "s3cret"}}}}"#);
    let mut trust = trust(TrustMode::Locked);
    trust.skills.as_mut().unwrap().blocked.push(BlockedSkill::Name("bad one".into()));
    let check = w.check(&trust, Some(&OwnTrust::default()));
    assert!(check.refuses());
    assert_eq!(
        check.text("claude").unwrap(),
        "ssai: claude was not started. Your workspace does not allow:\n\
         \x20 skill bad one in ~/.claude/skills/bad one: blocked by your administrator\n\
         \x20   to start: delete it from there\n\
         \x20 skill pdf in ./.claude/skills/pdf: not approved\n\
         \x20   ask your administrator: ssai request skill pdf\n\
         \x20 MCP server docs in ~/.claude.json, which starts npx with the package @acme/docs: not approved\n\
         \x20   ask your administrator: ssai request mcp docs\n\
         \x20   or, if ssai installed it, take it away: ssai sync"
    );
    let open = w.check(&Trust { skills: Some(SkillTrust { mode: TrustMode::Open, ..trust.skills.unwrap() }), local_mcp: Some(servers(TrustMode::Open)) }, None);
    assert!(open.refuses(), "a block holds in Open");
    assert!(!w.check(&super::tests::trust(TrustMode::Open), None).refuses());
}

/// A sync keeps the entry of a server that was edited: only a new set-up
/// writes the approved one again, in the scope the entry is in.
#[test]
fn an_edited_server_is_sent_to_the_command_that_writes_it_again() {
    let item = |place: &str| Item {
        kind: Kind::Server,
        name: "docs".into(),
        places: vec![place.into()],
        starts: None,
        verdict: Verdict::Refused,
        why: Why::Differs(Difference::Arguments),
        source: Source::Here,
    };
    let (project, home) = (item("./.mcp.json").text(false), item("~/.claude.json").text(false));
    assert!(project.contains("set your tool up again: ssai provision --local\n") && !project.contains("ssai sync"), "{project}");
    assert!(home.contains("set your tool up again: ssai provision\n"), "{home}");
    // A file that does not read is not a server of that name.
    let unread = Item { name: "./.mcp.json".into(), why: Why::Unread("no JSON".into()), ..item("./.mcp.json") }.text(false);
    assert!(unread.starts_with("  MCP servers in ./.mcp.json: it cannot be checked: no JSON"), "{unread}");
}

#[test]
fn a_guided_run_starts_and_names_what_is_new_until_it_is_trusted() {
    let w = World::new("text-guided", &["claude"]);
    w.plant("./.claude/skills", "pdf");
    let guided = trust(TrustMode::Guided);
    let check = w.check(&guided, Some(&OwnTrust::default()));
    assert!(!check.refuses());
    let text = check.text("claude").unwrap();
    assert!(text.contains("trust it yourself: ssai skills trust pdf\n") && text.contains("ssai request skill pdf"), "{text}");
    // Where the developer's trust does not count, it is not offered.
    let text = w.check(&guided, None).text("claude").unwrap();
    assert!(!text.contains("trust it yourself") && text.contains("ssai request skill pdf"), "{text}");
    let mut own = OwnTrust::default();
    own.trust_skill("pdf", w.skill("pdf").hash.as_ref().unwrap());
    let check = w.check(&guided, Some(&own));
    assert_eq!((check.refuses(), check.text("claude"), check.items.len()), (false, None, 1));
    assert_eq!(check.found, w.found(), "what the reading after the run is held against");
}

#[test]
fn without_the_gateways_answer_a_run_starts_and_says_so() {
    let w = World::new("unanswered", &["claude"]);
    w.plant("./.claude/skills", "pdf");
    let check = w.check(&Trust::default(), None);
    assert!(!check.refuses());
    let text = check.text("claude").unwrap();
    assert!(text.contains("has not said") && !text.contains("pdf"), "{text}");
    // Half an answer is applied.
    let half = Trust { skills: Some(skills(TrustMode::Locked)), local_mcp: None };
    assert!(w.check(&half, None).refuses());
}

#[test]
fn what_cannot_be_searched_is_refused_only_in_locked() {
    let mut w = World::new("unsearched", &["claude"]);
    w.args = vec!["--mcp-config".into(), "x".into()];
    for (mode, refuses, said) in [(TrustMode::Open, false, false), (TrustMode::Guided, false, true), (TrustMode::Locked, true, true)] {
        let check = w.check(&trust(mode), None);
        assert_eq!((check.refuses(), check.text("claude").is_some()), (refuses, said), "{mode:?}");
    }
    let found = Found { skills: Skills { found: vec![], cut: vec![("~/x".into(), "it cannot be read".into())] }, ..Found::default() };
    let items = w.with(|run| judge(run, &trust(TrustMode::Locked), None, &found));
    assert_eq!((items.len(), items[0].verdict), (1, Verdict::Refused));
}

/// A name comes from a file the agent or a stranger wrote.
#[test]
fn a_hostile_name_neither_drives_the_terminal_nor_breaks_the_command() {
    let w = World::new("hostile", &["claude"]);
    let entry = serde_json::json!({ "mcpServers": { "a'; rm -rf ~ #\u{1b}[2J\u{202e}": { "command": "x\u{1b}[31m" } } });
    w.write("./.mcp.json", entry.to_string());
    let text = w.check(&trust(TrustMode::Locked), None).text("claude").unwrap();
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    assert!(text.contains(r"ssai request mcp 'a'\''; rm -rf ~ #"), "{text}");
}

#[test]
fn after_the_run_only_what_is_new_or_changed_is_named() {
    let w = World::new("after", &["claude"]);
    w.plant("./.claude/skills", "old");
    w.plant("./.claude/skills", "edited");
    w.write("./.mcp.json", r#"{"mcpServers": {"kept": {"command": "a"}, "moved": {"command": "b", "env": {"K": "1"}}}}"#);
    let guided = trust(TrustMode::Guided);
    let before = w.found();
    assert_eq!(w.with(|run| after_run(run, &guided, None, &before)), None);
    // A value in the project's file can be another program to run.
    w.write("./.mcp.json", r#"{"mcpServers": {"kept": {"command": "a"}, "moved": {"command": "b", "env": {"K": "2"}}}}"#);
    assert!(w.with(|run| after_run(run, &guided, None, &before)).unwrap().contains("MCP server moved"));
    w.write("./.claude/skills/edited/more.md", "x");
    w.plant("./.claude/skills", "added");
    w.write("./.mcp.json", r#"{"mcpServers": {"kept": {"command": "a"}, "moved": {"command": "c"}, "new": {"command": "d"}}}"#);
    for trust in [&guided, &Trust::default(), &trust(TrustMode::Open)] {
        let said = w.with(|run| after_run(run, trust, None, &before)).unwrap();
        for name in ["skill added", "skill edited", "MCP server moved", "MCP server new"] {
            assert!(said.contains(name), "{name}: {said}");
        }
        assert!(!said.contains("skill old") && !said.contains("server kept"), "{said}");
    }
    // An approved one is not news.
    let mut approved = guided.clone();
    let hash = w.skill("added").hash.unwrap();
    approved.skills.as_mut().unwrap().approved.push(ApprovedSkill { name: "added".into(), hash, installed: true });
    let said = w.with(|run| after_run(run, &approved, None, &before)).unwrap();
    assert!(!said.contains("skill added") && said.contains("skill edited"), "{said}");
}

#[test]
fn a_containers_system_folders_are_judged_and_its_layers_are_read() {
    let mut w = World::new("container", &["codex"]);
    let places = |w: &World| {
        w.with(local_mcp::places_of_layers).into_iter().map(|p| p.display().to_string()).collect::<Vec<_>>()
    };
    assert_eq!(places(&w), Vec::<String>::new());
    assert!(w.with(skills::managed_roots).iter().all(|(_, managed)| *managed));
    w.roots.container = true;
    assert_eq!(places(&w), ["/etc/codex/managed_config.toml"]);
    let managed = w.with(skills::managed_roots);
    assert_eq!(managed, [(PathBuf::from("/etc/codex/skills"), false)]);
}

/// Commands on the developer's computer do not find a skill that is in the
/// container alone, so none is offered for it.
#[test]
fn a_skill_of_the_container_alone_is_sent_to_steps_that_work() {
    let mut w = World::new("inside", &["claude"]);
    w.plant("~/.claude/skills", "baked");
    w.plant("./.claude/skills", "mine");
    let own = OwnTrust::default();
    let text = |w: &World| w.check(&trust(TrustMode::Guided), Some(&own)).text("claude").unwrap();
    assert!(text(&w).contains("ssai skills trust baked"), "on this computer it is found: {}", text(&w));
    w.roots.container = true;
    let said = text(&w);
    assert!(said.contains("skill baked in ~/.claude/skills/baked of the container: not approved\n    copy it into your project"), "{said}");
    assert!(said.contains("if ssai installed it, bring it up to date: ssai sync"), "{said}");
    assert!(!said.contains("ssai skills trust baked") && !said.contains("ssai request skill baked"), "{said}");
    assert!(said.contains("ssai skills trust mine") && !said.contains("skills/mine of the container"), "{said}");
}

/// What crosses into a container is what comes out of it.
#[test]
fn the_decisions_survive_the_way_into_a_container() {
    let mut given = trust(TrustMode::Locked);
    given.local_mcp.as_mut().unwrap().approved.push(approved_server());
    let mut own = OwnTrust::default();
    own.trust_skill("a", "h");
    let text = serde_json::to_string(&(&given, &own)).unwrap();
    assert_eq!(serde_json::from_str::<(Trust, OwnTrust)>(&text).unwrap(), (given, own));
}

// ------------------------------------------------------------ properties

fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z@/.-]{1,8}",
        "[ -~]{0,8}",
        Just("npx".to_string()),
        Just("uvx".to_string()),
        Just("-p".to_string()),
        Just("--package=".to_string()),
        Just("/c".to_string()),
        Just("cmd".to_string()),
        Just("é@".to_string()),
    ]
}

fn json() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![Just(serde_json::Value::Null), any::<bool>().prop_map(Into::into), any::<i32>().prop_map(Into::into), word().prop_map(Into::into)];
    leaf.prop_recursive(3, 24, 5, |inner| {
        let key = prop_oneof!["command", "args", "env", "url", "cwd", "headers", "name", "servers", "transport", "[a-z]{1,3}"];
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
            prop::collection::btree_map(key, inner, 0..5).prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The claim: a package named to a usual runner is blocked whatever its
    /// version and the plain flags before it, and a package of another name
    /// is not. Not claimed: a script or a path that ends in running it.
    #[test]
    fn a_package_is_matched_at_any_version_and_no_other_is(
        name in "(@[a-z]{1,5}/)?[a-z][a-z0-9-]{0,8}[a-z0-9]",
        other in "(@[a-z]{1,5}/)?[a-z][a-z0-9-]{0,8}[a-z0-9]",
        version in prop::option::of("[0-9a-z.^~-]{1,8}"),
        flags in prop::collection::vec(prop_oneof![Just("-y"), Just("--yes"), Just("--quiet")], 0..3),
        rest in prop::collection::vec("[a-z-]{1,6}", 0..3),
    ) {
        let spec = version.map_or(name.clone(), |v| format!("{name}@{v}"));
        let mut args: Vec<String> = flags.iter().map(|f| f.to_string()).collect();
        args.push(spec);
        args.extend(rest);
        let launch = Launch::for_test("npx", &args);
        prop_assert!(launch.is_blocked(&BlockedServer::Package(name.clone())));
        prop_assert_eq!(launch.is_blocked(&BlockedServer::Package(other.clone())), name == other);
    }

    /// The claim: an entry is the approved launch only when its program, its
    /// arguments and the names of its variables are, and any value of the
    /// developer's is. Nothing the reader returns for printing or keeping
    /// holds that value.
    #[test]
    fn only_the_same_words_and_names_are_the_same_launch(
        words in prop::collection::vec("[a-z/@.-]{1,6}", 1..5),
        others in prop::collection::vec("[a-z/@.-]{1,6}", 1..5),
        names in prop::collection::btree_set("[A-Z]{1,4}", 0..3),
        other_names in prop::collection::btree_set("[A-Z]{1,4}", 0..3),
        secret in "SECRET[0-9]{6}",
    ) {
        let entry = |words: &[String], names: &std::collections::BTreeSet<String>, value: &str| {
            let env: serde_json::Map<_, _> = names.iter().map(|n| (n.clone(), value.into())).collect();
            Starts::for_test(&serde_json::json!({ "command": words[0], "args": words[1..], "env": env })).unwrap()
        };
        let approved = TrustedLaunch {
            command: words[0].clone(),
            args: words[1..].to_vec(),
            env: names.iter().map(|n| TrustedEnv { name: n.clone(), value: None }).collect(),
        };
        let Starts::Program(same) = entry(&words, &names, &secret) else { panic!() };
        prop_assert_eq!(same.differs(&approved), None);
        let Starts::Program(other) = entry(&others, &other_names, &secret) else { panic!() };
        prop_assert_eq!(other.differs(&approved).is_none(), words == others && names == other_names);
        let prints = [entry(&words, &names, &secret), entry(&words, &names, "x")].map(|e| [e.fingerprint(false), e.fingerprint(true)]);
        prop_assert_eq!(&prints[0][0], &prints[1][0]);
        prop_assert_eq!(prints[0][1] == prints[1][1], names.is_empty());
        prop_assert_eq!(entry(&others, &other_names, "x").fingerprint(false) == prints[0][0], words == others && names == other_names);
        let printed = format!("{same:?}{}", same.shown());
        prop_assert!(!printed.contains(&secret), "{}", printed);
    }

    /// Whatever stands in a file, the reader answers, and an entry with a
    /// command is never taken for the gateway's.
    #[test]
    fn any_entry_is_read_without_a_panic_and_a_command_is_never_hidden(value in json(), command in "[a-z]{1,5}") {
        if let Some(Starts::Program(launch)) = Starts::for_test(&value) {
            let _ = (launch.shown(), launch.is_blocked(&BlockedServer::Package("x".into())), launch.differs(&approved()));
        }
        if let serde_json::Value::Object(mut map) = value {
            map.insert("command".into(), command.into());
            map.insert("url".into(), GATEWAY.into());
            prop_assert!(Starts::for_test(&serde_json::Value::Object(map)).is_some());
        }
    }
}
