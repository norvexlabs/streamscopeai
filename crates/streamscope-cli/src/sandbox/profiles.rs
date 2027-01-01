//! Per-agent + per-toolchain sandbox profiles — the backend-agnostic knowledge of
//! which paths and env each client needs to run confined. One table feeds both
//! backends (the Landlock allowlist on Linux, the Seatbelt profile on macOS).
//!
//! Paths use a leading `~/` for the home dir (expanded at apply time). The
//! lists are intentionally a curated superset: a path that doesn't exist is
//! skipped, so listing a dir a given client never creates is harmless.

/// A client's extra filesystem needs beyond the shared base + project dir.
pub struct AgentProfile {
    /// Match keys: the client's `launch_command` and/or `client_id`.
    pub names: &'static [&'static str],
    /// Config/cache/state dirs the client reads AND writes (`~/`-relative).
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")), allow(dead_code, reason = "no native sandbox backend on this system"))]
    pub state_dirs: &'static [&'static str],
    /// The entries of `state_dirs` right under the home that are folders the
    /// client makes on its first run: `run` makes them before confining it,
    /// which could not (`state_dirs::create_state_dirs`). An entry's name does
    /// not say whether it is a folder or a file.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")), allow(dead_code, reason = "no backend here makes them"))]
    pub home_folders: &'static [&'static str],
    /// Extra env to set for the child (e.g. keyring/home overrides).
    pub env: &'static [(&'static str, &'static str)],
    /// The client is a front end to a separate server process (its "engine")
    /// that runs the tools. Under a sandbox, `run` starts a private engine
    /// inside the same confinement and points the client at it — see
    /// [`EngineSpec`]. `None` for a client that runs its tools in-process.
    pub engine: Option<&'static EngineSpec>,
    /// The client's own web UI, served by its engine: `ssai run <tool> --ui`
    /// starts the engine confined and opens the UI in the browser — see
    /// [`UiSpec`]. `None` for a client with none.
    pub ui: Option<&'static UiSpec>,
    /// Variable naming the directory the client reads as its USER (global)
    /// configuration. For a client provisioned into a project, `run` points it
    /// at the directory holding the provisioned config, so a user-level
    /// setting that outranks the project (OpenCode's global provider policies
    /// and per-agent model pins) cannot send the run to another provider. The
    /// user's own global config is then not read inside `run`. `None` for a
    /// client whose project config already wins.
    pub config_dir_env: Option<&'static str>,
    /// The npm package that installs the client, for the docker tier's agent
    /// layer (`npm install -g <package>` on the project's image). `None`: not
    /// installed by npm, so the project's image must already carry it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub npm_package: Option<&'static str>,
    /// Windows, where the client runs as the sandbox account and the
    /// account's own profile holds its state: each entry points the client
    /// at its configuration among the developer's folders.
    /// Its `var`s are also where a client reads its configuration on every
    /// system when the developer sets one: the end-of-run report reads the
    /// client's settings there ([`super::config_watch`]).
    pub windows_config: &'static [WindowsConfig],
    /// Arguments put before the client's own in every sandbox, on every
    /// system ([`in_sandbox`]).
    pub sandbox_args: &'static [&'static str],
    /// Windows: `(file, key)` — a JSON file in the first `windows_config`
    /// folder whose top-level `key` is set to `true` when absent: the
    /// first-run state the client otherwise asks for interactively.
    #[cfg_attr(not(windows), allow(dead_code, reason = "the Windows column, for the run as the sandbox account"))]
    pub windows_seed: &'static [(&'static str, &'static str)],
    /// Windows: the variable holding an inline JSON configuration whose
    /// `skills.paths` the client adds skill folders from, for a client that
    /// looks for the cross-agent skills store (`~/.agents/skills`) only under
    /// its home — the sandbox account's. The run sets it to the store the
    /// grant gives the account, unless the run sets the variable itself.
    #[cfg_attr(not(windows), allow(dead_code, reason = "the Windows column, for the run as the sandbox account"))]
    pub windows_skills: Option<&'static str>,
    /// The configuration that can make the client run a command the next
    /// time it starts — confined or not: what `run` reports a run changed
    /// ([`super::config_watch`]).
    pub runs_commands: &'static [RunsCommands],
    /// Where the client finds skills and MCP servers, beyond what the rows
    /// above already say: what the check at launch reads ([`super::trust`]).
    pub loads: Loads,
    /// The container sandbox: where the client keeps its state, in a volume
    /// of its own per project ([`ContainerState`]). `None`: its home files
    /// are mounted read-only into a home that is the project's alone.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox is Linux-only"))]
    pub container: Option<&'static ContainerState>,
}

/// Where the container sandbox keeps a client's state — a volume of the
/// project's, mounted at `/ssai-state/<the client's first name>` — and how
/// the gateway's settings reach the client there: through a layer it reads
/// above (or instead of) the developer's own file, never written into the
/// volume.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox is Linux-only"))]
pub struct ContainerState {
    /// `(variable, folder under the volume)`: the variables that move the
    /// client's state into its volume (`""` is the volume's top).
    pub vars: &'static [(&'static str, &'static str)],
    /// `(~/…, folder under the volume)`: home folders linked into the volume,
    /// for a client no variable moves.
    pub links: &'static [(&'static str, &'static str)],
    /// `(~/…, file at the volume's top, its first text)`: home files linked
    /// into the volume, for a client no variable moves; the file is made with
    /// that text when absent (a client may refuse a link to no file).
    pub file_links: &'static [(&'static str, &'static str, &'static str)],
    /// `(~/… as the client's record names the file, layer)`: how each home
    /// file the client is provisioned with reaches it. Every home file of a
    /// seeded template has one (locked by
    /// `every_home_file_of_a_client_with_a_container_row_has_a_layer`).
    pub layers: &'static [(&'static str, Layer)],
    /// `(file under the volume, key)`: a JSON file whose top-level `key` is
    /// set to `true` when absent — the first-run state the client asks for.
    pub seed: &'static [(&'static str, &'static str)],
    /// A client that saves its files by renaming a new one over them: its
    /// state folder is a folder of the run instead ([`RunHome`]).
    pub run_home: Option<RunHome>,
}

/// The state folder of a client that replaces its files by renaming a new
/// one over them (a mounted file cannot be renamed over): a folder of the
/// run, read-write, holding its [`Layer::Copied`] files, every other entry
/// of its state a link into its volume. Gone with the run, the copies with
/// it: what the client saves in them lasts the run, and the gateway key
/// they hold is never in the volume.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox is Linux-only"))]
pub struct RunHome {
    /// The variable naming the client's state folder.
    pub var: &'static str,
    /// `(entry, is a folder)`: the entries of its state that are kept, each
    /// a link to the same name in the volume (a folder made there). Any
    /// other entry the client makes lasts the run: an entry it replaces by a
    /// rename (a cache) must not be one, or the rename would put a file in
    /// the link's place.
    pub kept: &'static [(&'static str, bool)],
    /// The developer's own answer to the client's question whether it
    /// trusts a folder, carried into the copy ([`TrustCarry`]).
    pub trust: Option<TrustCarry>,
}

/// Where a client records whether the developer trusts a folder: a JSON
/// object, keyed by the folder (the repository it is in, else the folder),
/// in one of its copied files. The developer's answer for the run's folder,
/// as the client keys it on the host, is written in the copy under the
/// folder's container paths — only one of `values`, never a guess: with no
/// answer the client asks, and the answer lasts the run.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox is Linux-only"))]
pub struct TrustCarry {
    /// The copied file (its [`Layer::Copied`] path).
    pub file: &'static str,
    /// The object's top-level key.
    pub key: &'static str,
    /// The answers carried.
    pub values: &'static [&'static str],
}

/// How the gateway's part of a provisioned file (its projection,
/// [`crate::writer::project`]) reaches a client in the container.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox is Linux-only"))]
pub enum Layer {
    /// A file the client reads above the developer's own, at this path,
    /// written by init as the container's root (the agent cannot change it).
    Managed(&'static str),
    /// A settings file the client reads above the developer's own wherever
    /// `var` names it: written by init as root under `/etc/ssai-layer`. With
    /// `defaults`, the leaves under those pointers go instead to a file the
    /// client reads BELOW the developer's own, named by the defaults
    /// variable — the model, so a pick the developer saves is kept.
    Settings { var: &'static str, defaults: Option<(&'static str, &'static [&'static str])> },
    /// Its variables, as the client's environment (an env file).
    Env,
    /// Its text, in this variable.
    Content(&'static str),
    /// Each top-level entry, as the variable `prefix` + its key (uppercased,
    /// `-` as `_`): a scalar as its text, anything else as JSON — or, with
    /// `rest`, every entry that is not a scalar goes instead to a file at
    /// that path, written by init as root, in the file's own format. With
    /// `lines`, the setting of that key — a list of `NAME=value` lines, which
    /// the client sets as its environment (Aider's `set-env`) — gives those
    /// variables themselves: as one variable, it would replace the list the
    /// developer's own file holds instead of adding to it.
    Vars { prefix: &'static str, rest: Option<&'static str>, lines: Option<&'static str> },
    /// The provisioned file itself, mounted read-only at this path under the
    /// volume: for a client with no layer above its own file, the gateway's
    /// settings ARE its file (the rest of it the developer's own, kept).
    Bound(&'static str),
    /// As [`Layer::Bound`], for a client that saves the file: a copy of it in
    /// the run, read-write at this path under the volume — or, for a client
    /// with a [`RunHome`], under that folder. What the client saves lasts the
    /// run; the gateway key the file holds is never in the volume.
    Copied(&'static str),
}

/// A configuration file, or folder, whose content can make a client run a
/// command when it next starts: a hook, an MCP server's command, a plugin, a
/// permission to run commands unasked, a folder of hook scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunsCommands {
    /// `~/…`: under the home; `%APPDATA%/…`: under the roaming folder, on
    /// Windows; `./…`: under the project root and the folder the run starts
    /// in (not the folders between). Ending in `/`: a folder, its entries
    /// watched.
    pub path: &'static str,
    /// The settings in the file that do, each a path of keys
    /// ([`ANY_KEY`] standing for every key at its level); none: the whole
    /// file. Read by the file's extension: `.json`/`.jsonc`, `.toml`,
    /// `.yaml`/`.yml`; a `.env` file as its `NAME=value` lines.
    pub keys: &'static [&'static [&'static str]],
}

/// Where a client finds the skills and the MCP servers it loads. Its
/// `state_dirs` and the project are always searched whole for skills; the
/// lists here add what that cannot say.
#[derive(Debug, Clone, Copy)]
pub struct Loads {
    /// Of the settings the [`RunsCommands`] rows name, those that hold MCP
    /// servers (the others are hooks, permissions, …): a map by name or a
    /// list. Under `projects`, [`ANY_KEY`] is this run's project alone.
    pub server_keys: &'static [&'static [&'static str]],
    /// Files beyond those rows that hold servers under the same keys, `*`
    /// standing for any one name; ending in `/`: every file under the folder.
    pub server_files: &'static [&'static str],
    /// Variables that bring servers.
    pub server_vars: &'static [ServerVar],
    /// `(flag, what its value starts with)`: arguments that bring servers or
    /// plugins the check does not read.
    pub unread_args: &'static [(&'static str, &'static str)],
    /// State folders the client keeps on some systems, beside `state_dirs`.
    pub more_state: &'static [&'static str],
    /// `(variable, folder under it, home folder)`: a variable that moves a
    /// home folder, beside those of `windows_config`.
    pub moved: &'static [(&'static str, &'static str, &'static str)],
    /// Folders under a state folder that hold copies the client does not
    /// load (a catalogue's clone, a waste bin). An exclusion, never a list of the
    /// skill folders: a client that changes its layout then costs a notice
    /// too many, not a missed skill.
    pub not_loaded: &'static [&'static str],
    /// Folders it loads only while a setting is on.
    pub switched: &'static [Switched],
    /// The skills the client brings: their folder, a home path, and the marker
    /// file in it. Without the marker, the client writes the folder
    /// whole from its own program as it starts. `ssai` deletes the folder before
    /// each start, so nothing changed there is loaded: its content needs no
    /// approval, and is only compared with the blocks.
    pub own_skills: Option<(&'static str, &'static str)>,
    /// The skill folders it reads, relative to the home and to each folder
    /// above the project: searched where the client can read them there.
    pub skill_dirs: &'static [&'static str],
    /// `.claude/commands/*.md` are skills to it.
    pub commands: bool,
    /// The administrator's skill folders on this computer: never judged.
    pub managed_skills: &'static [&'static str],
    /// Settings that list more skill folders, in the files of the rows above.
    pub skill_path_keys: &'static [&'static [&'static str]],
    /// Variables that name one.
    pub skill_path_vars: &'static [&'static str],
    /// Arguments whose value is one.
    pub skill_args: &'static [&'static str],
    /// Arguments whose value is another project folder it reads.
    pub project_args: &'static [&'static str],
}

/// A folder under a state folder whose skills and servers a client loads only
/// while a setting is on. It is off where the client's own configuration says
/// `false` and nothing else speaks of it: whatever is unclear is searched.
#[derive(Debug, Clone, Copy)]
pub struct Switched {
    pub folder: &'static str,
    /// The setting, a path of keys in the files of the [`RunsCommands`] rows.
    pub key: &'static [&'static str],
    /// Settings that bring others from elsewhere, which may turn it on.
    pub elsewhere: &'static [&'static str],
    /// Arguments that do the same. One that gives the setting itself is known by
    /// the last of `key`, or by its name in `elsewhere`.
    pub args: &'static [&'static str],
}

/// A variable that brings a client MCP servers.
#[derive(Debug, Clone, Copy)]
pub enum ServerVar {
    /// It names a configuration file.
    File(&'static str),
    /// It holds a configuration, as JSON.
    Text(&'static str),
    /// It holds the servers themselves, as JSON.
    Servers(&'static str),
}

/// Nothing beyond the profile's own rows.
pub const NO_LOADS: Loads = Loads {
    server_keys: &[],
    server_files: &[],
    server_vars: &[],
    unread_args: &[],
    more_state: &[],
    moved: &[],
    not_loaded: &[],
    switched: &[],
    own_skills: None,
    skill_dirs: &[],
    commands: false,
    managed_skills: &[],
    skill_path_keys: &[],
    skill_path_vars: &[],
    skill_args: &[],
    project_args: &[],
};

const CLAUDE_LOADS: Loads = Loads {
    server_keys: &[&["mcpServers"], &["projects", ANY_KEY, "mcpServers"]],
    server_files: &[
        "~/.mcp.json",
        // A subagent may bring servers of its own.
        "~/.claude/agents/",
        "./.claude/agents/",
        "~/.claude/plugins/cache/*/*/*/.mcp.json",
        "~/.claude/plugins/cache/*/*/*/.claude-plugin/plugin.json",
        // A skill folder may be a plugin.
        "~/.claude/skills/*/.mcp.json",
        "~/.claude/skills/*/.claude-plugin/plugin.json",
        "./.claude/skills/*/.mcp.json",
        "./.claude/skills/*/.claude-plugin/plugin.json",
    ],
    unread_args: &[("--mcp-config", ""), ("--agents", ""), ("--plugin-dir", ""), ("--plugin-url", "")],
    not_loaded: &["plugins/marketplaces", "skills/.trash"],
    skill_dirs: &[".claude/skills", ".claude/commands"],
    commands: true,
    managed_skills: &[
        "/etc/claude-code/.claude/skills",
        "/Library/Application Support/ClaudeCode/.claude/skills",
        r"C:\Program Files\ClaudeCode\.claude\skills",
    ],
    project_args: &["--add-dir"],
    ..NO_LOADS
};

const CODEX_LOADS: Loads = Loads {
    // The second is a plugin's spelling (`PluginMcpFile`, codex-rs/codex-mcp).
    server_keys: &[&["mcp_servers"], &["mcpServers"]],
    server_files: &["~/.codex/plugins/cache/*/*/*/.mcp.json"],
    unread_args: &[("-c", "mcp_servers"), ("-c", "plugins"), ("--config", "mcp_servers"), ("--config", "plugins")],
    not_loaded: &[".tmp"],
    // `plugins_for_config` (codex-rs/core-plugins) answers no plugin, skills
    // and servers alike, before it reads the folder.
    switched: &[Switched { folder: "plugins", key: &["features", "plugins"], elsewhere: &["profile"], args: &["-p"] }],
    // `install_system_skills` (codex-rs/skills): an edited file is not put
    // back while the marker stands.
    own_skills: Some(("~/.codex/skills/.system", ".codex-system-skills.marker")),
    skill_dirs: &[".agents/skills", ".codex/skills"],
    managed_skills: &["/etc/codex/skills"],
    ..NO_LOADS
};

const GEMINI_LOADS: Loads = Loads {
    server_keys: &[&["mcpServers"], &["mcp", "serverCommand"], &["mcpServerCommand"]],
    server_files: &["~/.gemini/extensions/*/gemini-extension.json", "./.gemini/extensions/*/gemini-extension.json"],
    server_vars: &[ServerVar::File("GEMINI_CLI_SYSTEM_SETTINGS_PATH"), ServerVar::File("GEMINI_CLI_SYSTEM_DEFAULTS_PATH")],
    skill_dirs: &[".gemini/skills", ".agents/skills"],
    ..NO_LOADS
};

const QWEN_LOADS: Loads = Loads {
    server_keys: &[&["mcpServers"], &["mcp", "serverCommand"], &["mcpServerCommand"]],
    server_files: &["./.mcp.json", "~/.qwen/extensions/*/qwen-extension.json", "./.qwen/extensions/*/qwen-extension.json"],
    server_vars: &[ServerVar::File("QWEN_CODE_SYSTEM_SETTINGS_PATH"), ServerVar::File("QWEN_CODE_SYSTEM_DEFAULTS_PATH")],
    unread_args: &[("--mcp-config", "")],
    skill_dirs: &[".qwen/skills", ".agents/skills"],
    skill_path_keys: &[&["skills", "directories"]],
    ..NO_LOADS
};

const OPENCODE_LOADS: Loads = Loads {
    // 2.x keeps them under `servers`, 1.x right under `mcp`.
    server_keys: &[&["mcp", "servers"], &["mcp"]],
    server_files: &["~/.opencode.json", "~/.opencode/opencode.json", "~/.opencode/opencode.jsonc"],
    server_vars: &[ServerVar::File("OPENCODE_CONFIG"), ServerVar::Text("OPENCODE_CONFIG_CONTENT")],
    // Its shells' sessions: on Windows each is a folder only the sandbox
    // account can read, whatever access its parent gives.
    not_loaded: &["pty"],
    skill_dirs: &[".opencode/skill", ".opencode/skills", ".claude/skills", ".agents/skills"],
    skill_path_keys: &[&["skills"], &["skills", "paths"]],
    ..NO_LOADS
};

const GOOSE_LOADS: Loads = Loads {
    server_keys: &[&["extensions"]],
    unread_args: &[("--with-extension", ""), ("--with-streamable-http-extension", ""), ("--recipe", "")],
    more_state: &["~/AppData/Roaming/Block/goose"],
    moved: &[
        ("GOOSE_PATH_ROOT", "config", "~/.config/goose"),
        ("GOOSE_PATH_ROOT", "data", "~/.local/share/goose"),
        ("GOOSE_PATH_ROOT", "state", "~/.local/state/goose"),
    ],
    skill_dirs: &[".goose/skills", ".claude/skills", ".agents/skills", ".config/agents/skills"],
    ..NO_LOADS
};

const OCR_LOADS: Loads =
    Loads { server_keys: &[&["mcp_servers"]], moved: &[("OCR_HOME", "", "~/.opencodereview")], ..NO_LOADS };

const CONTINUE_LOADS: Loads = Loads {
    server_keys: &[&["mcpServers"], &["experimental", "modelContextProtocolServers"]],
    server_files: &["~/.continue/mcpServers/", "./.continue/mcpServers/"],
    unread_args: &[("--mcp", ""), ("--config", "")],
    skill_dirs: &[".continue/skills", ".claude/skills"],
    ..NO_LOADS
};

const CRUSH_LOADS: Loads = Loads {
    server_keys: &[&["mcp"]],
    server_files: &["~/AppData/Local/crush/crush.json", "~/.config/crush/crushrc", "./crushrc", "./.crushrc"],
    more_state: &["~/AppData/Local/crush"],
    moved: &[("CRUSH_GLOBAL_DATA", "", "~/.local/share/crush")],
    skill_dirs: &[".agents/skills", ".crush/skills", ".claude/skills", ".cursor/skills", ".config/agents/skills"],
    skill_path_keys: &[&["options", "skills_paths"], &["options", "global_skills_paths"]],
    skill_path_vars: &["CRUSH_SKILLS_DIR"],
    ..NO_LOADS
};

const FREEHAND_LOADS: Loads =
    Loads { server_keys: &[&["mcp_servers"]], skill_dirs: &[".freehand/skills", ".agents/skills"], ..NO_LOADS };

const PI_LOADS: Loads = Loads {
    server_keys: &[&["mcpServers"]],
    not_loaded: &["install"],
    skill_dirs: &[".pi/skills", ".agents/skills"],
    skill_path_keys: &[&["skills"]],
    skill_args: &["--skill"],
    ..NO_LOADS
};

const VIBE_LOADS: Loads = Loads {
    server_keys: &[&["mcp_servers"]],
    server_files: &["~/.vibe/agents/", "./.vibe/agents/"],
    server_vars: &[ServerVar::Servers("VIBE_MCP_SERVERS")],
    skill_dirs: &[".vibe/skills", ".agents/skills"],
    skill_path_keys: &[&["skill_paths"]],
    ..NO_LOADS
};

/// In a [`RunsCommands`] key path: every key at that level — a client's
/// per-project settings (Claude Code's `~/.claude.json` `projects`), which
/// the agent may write for any project, not only the run's.
pub const ANY_KEY: &str = "*";

/// Pi's `models.json`: a provider's or a model's key and headers, each
/// possibly a `!command`.
const PI_MODELS: &[&[&str]] = &[
    &["providers", ANY_KEY, "apiKey"],
    &["providers", ANY_KEY, "headers"],
    &["providers", ANY_KEY, "models"],
    &["providers", ANY_KEY, "modelOverrides"],
];

/// Pi's settings that run a command or load code: the shell and the prefix of
/// every command, the package, editor and update commands, the packages and
/// extensions it loads, and whether a project's own are loaded unasked.
const PI_SETTINGS: &[&[&str]] = &[
    &["shellPath"],
    &["shellCommandPrefix"],
    &["npmCommand"],
    &["selfUpdateCommand"],
    &["externalEditor"],
    &["packages"],
    &["extensions"],
    &["defaultProjectTrust"],
];

const CLAUDE_SETTINGS: &[&[&str]] = &[
    &["hooks"],
    &["apiKeyHelper"],
    &["statusLine"],
    &["env"],
    &["permissions"],
    &["enabledPlugins"],
    &["extraKnownMarketplaces"],
    &["enableAllProjectMcpServers"],
    &["enabledMcpjsonServers"],
    &["awsAuthRefresh"],
    &["awsCredentialExport"],
    &["otelHeadersHelper"],
    &["fileSuggestion"],
    // Its own sandbox's switches, which let commands run unasked.
    &["sandbox"],
];
const CLAUDE_STATE: &[&[&str]] = &[
    &["mcpServers"],
    &["projects", ANY_KEY, "mcpServers"],
    &["projects", ANY_KEY, "enabledMcpjsonServers"],
    &["projects", ANY_KEY, "allowedTools"],
    // A trusted folder's own hooks and MCP servers run without the prompt.
    &["projects", ANY_KEY, "hasTrustDialogAccepted"],
];
const CODEX_CONFIG: &[&[&str]] = &[
    // A provider's `auth` runs a command.
    &["model_providers"],
    &["mcp_servers"],
    &["notify"],
    &["profile"],
    &["hooks"],
    &["profiles"],
    &["projects"],
    &["approval_policy"],
    &["sandbox_mode"],
    &["shell_environment_policy"],
    &["sandbox_workspace_write"],
];
const GEMINI_SETTINGS: &[&[&str]] = &[
    &["mcpServers"],
    &["mcp"],
    &["hooks"],
    &["tools"],
    // Not all of `security`: signing in writes its `auth`.
    &["security", "folderTrust"],
    &["security", "enablePermanentToolApproval"],
    // The flat keys of the older format, which the client still reads.
    &["toolDiscoveryCommand"],
    &["toolCallCommand"],
    &["allowMCPServers"],
    &["autoAccept"],
    &["coreTools"],
    &["excludeTools"],
];
const OPENCODE_CONFIG: &[&[&str]] = &[
    &["mcp"],
    &["plugin"],
    &["provider"],
    &["formatter"],
    &["lsp"],
    &["permission"],
    &["agent"],
    &["command"],
    // The same, as the 2.x configuration spells them.
    &["plugins"],
    &["providers"],
    &["permissions"],
    &["agents"],
    &["policies"],
    &["experimental"],
];
// `<<`: a YAML merge, which the client applies and which could bring any key.
const AIDER_CONFIG: &[&[&str]] = &[
    &["lint-cmd"],
    &["test-cmd"],
    &["auto-lint"],
    &["auto-test"],
    &["yes-always"],
    // A file of commands run at start, `/run` included; another `.env`.
    &["load"],
    &["env-file"],
    &["<<"],
];
const AIDER_ENV: &[&[&str]] =
    &[
        &["AIDER_LINT_CMD"],
        &["AIDER_TEST_CMD"],
        &["AIDER_AUTO_TEST"],
        &["AIDER_YES_ALWAYS"],
        &["AIDER_AUTO_LINT"],
        &["AIDER_LOAD"],
        &["AIDER_ENV_FILE"],
    ];
const GOOSE_CONFIG: &[&[&str]] = &[&["extensions"], &["GOOSE_MODE"]];
/// `providers`: a key written `$(…)` runs a command.
const CRUSH_CONFIG: &[&[&str]] = &[&["providers"], &["mcp"], &["lsp"], &["permissions"], &["hooks"]];

/// One configuration variable of the Windows column: `var` is set to
/// `value`, and `granted` (relative to it, `""` for the value itself) is the
/// folder created when absent, seeded and granted to the sandbox account —
/// the one the client keeps its state in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsConfig {
    pub var: &'static str,
    /// `~` or `~/…`: the developer's profile; `%APPDATA%/…`: their roaming
    /// folder, wherever Windows keeps it (where provision writes a client
    /// that keeps its config there).
    pub value: &'static str,
    pub granted: &'static str,
    /// The folder at `value` holds what the account must never read or
    /// change, beside what the client needs: `var` names a copy of it
    /// instead ([`ConfigCopy`]), unless the run names another folder.
    #[cfg_attr(not(windows), allow(dead_code, reason = "the Windows column, for the run as the sandbox account"))]
    pub copy: Option<&'static ConfigCopy>,
    /// Folders under the granted one (`/`-separated) the account is denied
    /// reading, listing and changing: secrets of the developer's own
    /// programs kept in the client's folder. Created when absent, so the
    /// deny is in place before anything is written there.
    #[cfg_attr(not(windows), allow(dead_code, reason = "the Windows column, for the run as the sandbox account"))]
    pub withheld: &'static [&'static str],
}

/// The copy a Windows run hands the sandbox account in place of a
/// configuration folder ([`WindowsConfig::copy`]): one per developer, kept
/// among the CLI's own state, refreshed from the folder by a run alone and
/// never copied back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code, reason = "the Windows column, for the run as the sandbox account"))]
pub struct ConfigCopy {
    /// The copy's folder name.
    pub folder: &'static str,
    /// File names never copied, at any depth (`*` stands for any run of
    /// characters; compared without case).
    pub without: &'static [&'static str],
    /// A command that writes the configuration, named when a run changed
    /// the copy.
    pub writer: &'static str,
    /// Top-level names the client writes into its folder itself (installed
    /// dependencies): a refresh keeps them when the developer's folder
    /// lacks them, and a run writing them is no change to report.
    pub generated: &'static [&'static str],
}

/// How to run an engine-backed client confined: a private engine per run,
/// listening on a loopback port the sandbox picks, and the client attached to
/// it. Data only, so any client with the same shape (a `serve` subcommand, a
/// flag naming the server URL, a password in the environment) reuses the
/// launcher unchanged.
///
/// Why not let the client start its own: such clients share one engine per
/// user on a fixed port and spawn it detached. Inside the sandbox that engine
/// either cannot listen or outlives the run; outside it, an engine the user
/// already runs would execute the agent's tools unconfined.
pub struct EngineSpec {
    /// Arguments that start the engine in the foreground. `{port}` is the
    /// loopback port the sandbox picked.
    pub serve: &'static [&'static str],
    /// Arguments inserted into the client's argv to attach it to that engine,
    /// right after the subcommand path that matched in `attach_paths`.
    /// `{port}` as above.
    pub attach: &'static [&'static str],
    /// Flags that ask the client for a private engine of its own, which the
    /// sandbox's engine already is — removed from the argv so they do not
    /// clash with `attach`. A session command no sandbox engine serves is
    /// given them instead when it takes the project's config dir
    /// (`commands::run`), so it starts no shared background server there.
    pub private_flags: &'static [&'static str],
    /// Subcommand paths whose invocation talks to an engine; `&[]` is the bare
    /// invocation (no subcommand, or a first argument that is none of
    /// `subcommands` — the bare invocation's own positional). Any other
    /// subcommand runs confined without an engine.
    pub attach_paths: &'static [&'static [&'static str]],
    /// Every top-level subcommand the client knows, to tell a subcommand from
    /// the bare invocation's positional argument.
    pub subcommands: &'static [&'static str],
    /// Subcommand paths that read or write the client's machine-wide server
    /// state in its user config dir (OpenCode's service config, holding its
    /// background server's password): they keep the account's own config dir,
    /// never a project's. A last element that is a flag (`--service`) matches
    /// that flag anywhere after the path before it.
    pub machine_paths: &'static [&'static [&'static str]],
    /// Flags that may precede the subcommand and take a value as the next
    /// argument, so the value is not read as a subcommand.
    pub value_flags: &'static [&'static str],
    /// Variable carrying the engine's password, set for both processes to a
    /// fresh random value per run, so nothing else on the host can drive it.
    pub secret_env: &'static str,
    /// Readiness probe: `GET <path>` with HTTP Basic auth (`basic_user`, the
    /// secret) must answer 200 before the client starts.
    pub ready_path: &'static str,
    pub basic_user: &'static str,
    /// Extra env for both processes: switches off engine egress the guard
    /// would refuse anyway (catalog refresh, self-update) so it fails nothing.
    pub env: &'static [(&'static str, &'static str)],
    /// The oldest major version that has this engine shape; an older client
    /// is refused under a sandbox, because it would not honour `attach`.
    pub min_major: u32,
    /// What to tell the user who has an older one.
    pub upgrade_hint: &'static str,
}

impl EngineSpec {
    /// Where to insert `attach` in the client argv `args`, or `None` when this
    /// invocation runs without an engine — a subcommand outside
    /// `attach_paths`, or an argv that already names its own server.
    pub fn attach_at(&self, args: &[String]) -> Option<usize> {
        let args = before_dash(args);
        let names_its_own_server = |a: &String| {
            let flag = a.split('=').next().unwrap_or(a);
            self.attach.first().is_some_and(|ours| flag == *ours)
        };
        if args.iter().any(names_its_own_server) {
            return None;
        }
        let first = self.subcommand_at(args);
        let rest = args.get(first..).unwrap_or_default();
        let bare = rest.first().is_none_or(|a| !self.subcommands.contains(&a.as_str()));
        if bare {
            return self.attach_paths.iter().any(|p| p.is_empty()).then_some(0);
        }
        self.attach_paths
            .iter()
            .filter(|p| !p.is_empty() && p.len() <= rest.len() && p.iter().zip(rest).all(|(w, a)| w == a))
            .map(|p| first + p.len())
            .max()
    }

    /// Whether `args` is on one of `machine_paths`.
    pub fn touches_machine_state(&self, args: &[String]) -> bool {
        let args = before_dash(args);
        let rest = args.get(self.subcommand_at(args)..).unwrap_or_default();
        self.machine_paths.iter().any(|p| {
            let (path, flag) = match p.split_last() {
                Some((last, path)) if last.starts_with('-') => (path, Some(*last)),
                _ => (*p, None),
            };
            path.len() <= rest.len()
                && path.iter().zip(rest).all(|(w, a)| w == a)
                && flag.is_none_or(|f| rest[path.len()..].iter().any(|a| a.split('=').next() == Some(f)))
        })
    }

    /// Where the subcommand starts in `args`: past the global flags, one that
    /// takes a value consuming the next argument too.
    fn subcommand_at(&self, args: &[String]) -> usize {
        let mut first = 0;
        while let Some(a) = args.get(first).filter(|a| a.starts_with('-')) {
            first += if !a.contains('=') && self.value_flags.contains(&a.as_str()) { 2 } else { 1 };
        }
        first
    }
}

/// The client's own arguments: those before a `--`.
fn before_dash(args: &[String]) -> &[String] {
    &args[..args.iter().position(|a| a == "--").unwrap_or(args.len())]
}

/// OpenCode 2 (`@opencode/cli`): the TUI, `run` and the other session
/// commands are clients of an engine; `--server` attaches to a given one.
pub const OPENCODE_ENGINE: EngineSpec = EngineSpec {
    serve: &["serve", "--hostname", "127.0.0.1", "--port", "{port}"],
    attach: &["--server", "http://127.0.0.1:{port}"],
    private_flags: &["--standalone"],
    attach_paths: &[
        &[],
        &["run"],
        &["mini"],
        &["models"],
        &["stats"],
        &["api"],
        &["reload"],
        &["session", "list"],
        &["session", "delete"],
        &["session", "export"],
        &["session", "import"],
        &["auth", "list"],
        &["auth", "login"],
        &["auth", "logout"],
        &["auth", "export"],
        &["auth", "import"],
        &["auth", "switch"],
        &["login"],
        &["mcp", "list"],
        &["mcp", "auth"],
        &["mcp", "logout"],
        &["plugin", "list"],
        &["plugin", "inventory"],
        &["debug", "config"],
        &["debug", "agents"],
    ],
    subcommands: &[
        "upgrade", "update", "uninstall", "acp", "api", "debug", "auth", "mcp", "plugin", "models",
        "stats", "mini", "run", "session", "service", "reload", "machine", "pair", "serve", "login", "help",
    ],
    machine_paths: &[
        &["service"],
        &["serve", "--service"],
        &["pair"],
        &["machine"],
        &["debug", "heap-dump"],
        &["uninstall"],
        &["upgrade"],
        &["update"],
    ],
    value_flags: &["--log-level", "--completions", "--session", "-s", "--prompt"],
    secret_env: "OPENCODE_PASSWORD",
    ready_path: "/api/info",
    basic_user: "opencode",
    env: &[("OPENCODE_DISABLE_MODELS_FETCH", "1"), ("OPENCODE_DISABLE_AUTOUPDATE", "1")],
    min_major: 2,
    upgrade_hint: "npm install -g --allow-scripts=@opencode/cli @opencode/cli",
};

/// How `ssai run <tool> --ui` opens a client's web UI. The UI is served by
/// the client's engine ([`EngineSpec`], started as for any run: confined, on
/// a loopback port of its own, behind the run's password), so the UI and
/// everything it drives run confined. Data only, so any client whose engine
/// serves its UI and hands out one-time sign-in codes reuses the launcher.
///
/// The password never leaves ssai and the engine: ssai asks the engine for
/// a one-time code and opens the page that signs the browser in with it.
pub struct UiSpec {
    /// `POST <path>` with the engine's Basic auth answers a JSON object
    /// holding a one-time sign-in code.
    pub pair_path: &'static str,
    /// The member of that object holding the code.
    pub code_field: &'static str,
    /// The page that signs the browser in: `{code}` is the code.
    pub open: &'static str,
}

/// OpenCode 2's web UI: `/api/pair` hands out a code valid once, for a few
/// minutes. `/auth/connect/<code>` sends a browser to the page, which redeems
/// the code for a token it keeps in its own origin's storage (OpenCode 2.6+).
pub const OPENCODE_UI: UiSpec = UiSpec {
    pair_path: "/api/pair",
    code_field: "code",
    open: "/auth/connect/{code}",
};

/// The commands whose client has a web UI (`--ui`), for the refusal of one
/// that has none.
pub fn ui_commands() -> Vec<&'static str> {
    AGENTS.iter().filter(|a| a.ui.is_some() && a.engine.is_some()).filter_map(|a| a.names.first().copied()).collect()
}

/// Folders no grant reaches, a learned one included: Claude Code's native
/// install keeps the program there (`versions/<v>`), which the developer
/// next runs unconfined. Kept out of Claude's `state_dirs` too.
#[cfg_attr(not(any(target_os = "linux", target_os = "freebsd")), allow(dead_code, reason = "read by the Landlock and jail allow-list"))]
pub const NEVER_WRITTEN: &[&str] = &["~/.local/share/claude"];

/// Claude Code: its whole state under `CLAUDE_CONFIG_DIR`, the gateway in a
/// managed-settings drop-in (above every other scope).
const CLAUDE_CONTAINER: ContainerState = ContainerState {
    vars: &[("CLAUDE_CONFIG_DIR", "")],
    links: &[],
    file_links: &[],
    layers: &[("~/.claude/settings.json", Layer::Managed("/etc/claude-code/managed-settings.d/ssai.json"))],
    seed: &[(".claude.json", "hasCompletedOnboarding")],
    run_home: None,
};

/// Codex: `CODEX_HOME`, the gateway in the managed configuration layer.
const CODEX_CONTAINER: ContainerState = ContainerState {
    vars: &[("CODEX_HOME", "")],
    links: &[],
    file_links: &[],
    layers: &[("~/.codex/config.toml", Layer::Managed("/etc/codex/managed_config.toml"))],
    seed: &[],
    run_home: None,
};

/// Gemini CLI: `GEMINI_CLI_HOME` (it keeps `.gemini/` inside); the gateway
/// as system settings, its model as system defaults (below the developer's
/// own, so `/model` sticks); the `.env` as the environment.
const GEMINI_CONTAINER: ContainerState = ContainerState {
    vars: &[("GEMINI_CLI_HOME", "")],
    links: &[],
    file_links: &[],
    layers: &[
        (
            "~/.gemini/settings.json",
            Layer::Settings {
                var: "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
                defaults: Some(("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", &["/model", "/agents"])),
            },
        ),
        ("~/.gemini/.env", Layer::Env),
    ],
    seed: &[],
    run_home: None,
};

/// Qwen Code: `QWEN_HOME`; the `.env` as the environment (the developer's
/// own `model.name` outranks `OPENAI_MODEL`, so `/model` sticks), the
/// settings as system settings.
const QWEN_CONTAINER: ContainerState = ContainerState {
    vars: &[("QWEN_HOME", "")],
    links: &[],
    file_links: &[],
    layers: &[
        ("~/.qwen/.env", Layer::Env),
        ("~/.qwen/settings.json", Layer::Settings { var: "QWEN_CODE_SYSTEM_SETTINGS_PATH", defaults: None }),
    ],
    seed: &[],
    run_home: None,
};

/// OpenCode: no one variable moves its state — its four XDG folders are
/// linked into the volume (never `XDG_*`, which every tool reads); the
/// gateway in `OPENCODE_CONFIG_CONTENT`, above its global and project
/// configs.
const OPENCODE_CONTAINER: ContainerState = ContainerState {
    vars: &[],
    links: &[
        ("~/.config/opencode", "config"),
        ("~/.local/share/opencode", "share"),
        ("~/.local/state/opencode", "state"),
        ("~/.cache/opencode", "cache"),
    ],
    file_links: &[],
    layers: &[("~/.config/opencode/opencode.json", Layer::Content("OPENCODE_CONFIG_CONTENT"))],
    seed: &[],
    run_home: None,
};

/// Open Code Review: `OCR_HOME`. Its config file outranks every variable it
/// reads, so the gateway's settings are that file, mounted read-only.
const OCR_CONTAINER: ContainerState = ContainerState {
    vars: &[("OCR_HOME", "")],
    links: &[],
    file_links: &[],
    layers: &[("~/.opencodereview/config.json", Layer::Bound("config.json"))],
    seed: &[],
    run_home: None,
};

/// Goose: `GOOSE_PATH_ROOT`; the gateway as variables (goose reads a key's
/// uppercased name from the environment before any config file — its
/// `GOOSE_MODEL` over a `providers.<p>.model` the developer's own file holds,
/// measured with goose 1.61 and checked by the docker sandbox smoke), its
/// extensions and providers in its system config, the lowest of its files.
const GOOSE_CONTAINER: ContainerState = ContainerState {
    vars: &[("GOOSE_PATH_ROOT", "")],
    links: &[],
    file_links: &[],
    layers: &[
        ("~/.config/goose/config.yaml", Layer::Vars { prefix: "", rest: Some("/etc/goose/config.yaml"), lines: None }),
        ("~/.config/goose/secrets.yaml", Layer::Vars { prefix: "", rest: None, lines: None }),
    ],
    seed: &[],
    run_home: None,
};

/// Crush: its global config and data folders; the gateway in its system
/// config, the lowest of its files (every file of the developer's outranks
/// it, as natively).
const CRUSH_CONTAINER: ContainerState = ContainerState {
    vars: &[("CRUSH_GLOBAL_CONFIG", "config"), ("CRUSH_GLOBAL_DATA", "data")],
    links: &[],
    file_links: &[],
    layers: &[("~/.config/crush/crush.json", Layer::Managed("/etc/crush/crush.json"))],
    seed: &[],
    run_home: None,
};

/// Continue (`cn`): `CONTINUE_GLOBAL_DIR`. Its config file is the only one
/// it reads, so the gateway's settings are that file, mounted read-only; the
/// key that file names as a secret, in the `.env` mounted beside it.
const CONTINUE_CONTAINER: ContainerState = ContainerState {
    vars: &[("CONTINUE_GLOBAL_DIR", "")],
    links: &[],
    file_links: &[],
    layers: &[("~/.continue/config.yaml", Layer::Bound("config.yaml")), ("~/.continue/.env", Layer::Bound(".env"))],
    seed: &[],
    run_home: None,
};

/// Mistral Vibe: `VIBE_HOME`; the gateway as `VIBE_*` variables (above its
/// config files), the key from the `.env`.
const VIBE_CONTAINER: ContainerState = ContainerState {
    vars: &[("VIBE_HOME", "")],
    links: &[],
    file_links: &[],
    layers: &[("~/.vibe/config.toml", Layer::Vars { prefix: "VIBE_", rest: None, lines: None }), ("~/.vibe/.env", Layer::Env)],
    seed: &[],
    run_home: None,
};

/// FreeHand: its provider only from its own `config.json`, its key from the
/// environment or `auth.json` — no layer sits above them, so the provisioned
/// files are its files. It saves them by renaming a new file over them
/// (its trust in a folder, a model picked, a sign-in): its home is a folder
/// of the run with copies of both, its other state linked into the volume.
/// `models.json` (a catalog cache it renames into place), `web.json` and
/// `web.log` (rotated by a rename), its lock and its id last the run.
const FREEHAND_CONTAINER: ContainerState = ContainerState {
    vars: &[],
    links: &[],
    file_links: &[],
    layers: &[
        ("~/.freehand/config.json", Layer::Copied("config.json")),
        ("~/.freehand/auth.json", Layer::Copied("auth.json")),
    ],
    seed: &[],
    run_home: Some(RunHome {
        var: "FREEHAND_HOME",
        kept: &[
            ("sessions", true),
            // Beside `sessions`: a session is moved between the two.
            ("trash", true),
            ("workspaces", true),
            ("worktrees", true),
            ("trace", true),
            ("mcp", true),
            ("skills", true),
            ("commands", true),
            ("copilot-sdk", true),
            ("history", false),
            ("workbench.sqlite3", false),
            ("AGENTS.md", false),
        ],
        trust: Some(TrustCarry { file: "config.json", key: "projects", values: &["trusted", "untrusted"] }),
    }),
};

/// Pi: `PI_CODING_AGENT_DIR`; its providers only from its own `models.json`
/// and its servers from `mcp.json` — no layer sits above them, so the
/// provisioned files are its files. It saves them in place (a model picked
/// in `settings.json`, a server turned off in `mcp.json`), so each is a copy
/// of the run, read-write; its lock beside each is made in the volume.
const PI_CONTAINER: ContainerState = ContainerState {
    vars: &[("PI_CODING_AGENT_DIR", "")],
    links: &[],
    file_links: &[],
    layers: &[
        ("~/.pi/agent/models.json", Layer::Copied("models.json")),
        ("~/.pi/agent/settings.json", Layer::Copied("settings.json")),
        ("~/.pi/agent/mcp.json", Layer::Copied("mcp.json")),
    ],
    seed: &[],
    run_home: None,
};

/// Aider: no variable moves its state — `~/.aider` and the developer's own
/// `~/.aider.conf.yml` are linked into the volume; the gateway as `AIDER_*`
/// variables (above every `.aider.conf.yml`), its model metadata a file the
/// variable names.
const AIDER_CONTAINER: ContainerState = ContainerState {
    vars: &[],
    links: &[("~/.aider", "aider")],
    // Aider refuses a config file that is no mapping: an empty one included.
    file_links: &[("~/.aider.conf.yml", "aider.conf.yml", "{}\n")],
    layers: &[
        ("~/.aider.conf.yml", Layer::Vars { prefix: "AIDER_", rest: None, lines: Some("set-env") }),
        ("~/.aider.model.metadata.json", Layer::Settings { var: "AIDER_MODEL_METADATA_FILE", defaults: None }),
    ],
    seed: &[],
    run_home: None,
};

/// Built-in per-agent profiles. Derived from the clients Streamscope provisions
/// (`seeds/client_profiles/`) and cross-checked against
/// the per-OS profiles. Network is NOT here — every client's single allowed
/// destination is the gateway proxy origin, supplied at runtime.
pub const AGENTS: &[AgentProfile] = &[
    AgentProfile {
        names: &["claude", "claude-code"],
        state_dirs: &[
            "~/.claude",
            "~/.claude.json",
            "~/.claude.json.lock",
            "~/.config/claude",
            "~/.cache/claude",
            // Not `~/.local/share/claude`: the native install keeps the
            // program there (`versions/<v>`), read + execute only, so the
            // agent cannot replace what the developer next runs unconfined.
            "~/.local/state/claude",
            "~/.mcp.json",
        ],
        home_folders: &["~/.claude"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@anthropic-ai/claude-code"),
        // Under its own folder, Claude Code keeps `.claude.json` there too,
        // apart from the developer's: the onboarding is seeded done.
        // `ide` holds the lock files of the IDE extensions' local servers,
        // each with the token that server takes: the developer's, never the
        // account's.
        windows_config: &[WindowsConfig { var: "CLAUDE_CONFIG_DIR", value: "~/.claude", granted: "", copy: None, withheld: &["ide"] }],
        sandbox_args: &[],
        windows_seed: &[(".claude.json", "hasCompletedOnboarding")],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.claude/settings.json", keys: CLAUDE_SETTINGS },
            RunsCommands { path: "~/.claude.json", keys: CLAUDE_STATE },
            // Where it keeps `.claude.json` under its own folder (Windows).
            RunsCommands { path: "~/.claude/.claude.json", keys: CLAUDE_STATE },
            // What is installed and where from — not the marketplaces' own
            // clones or refresh times, which Claude Code updates itself.
            RunsCommands { path: "~/.claude/plugins/installed_plugins.json", keys: &[] },
            RunsCommands { path: "~/.claude/plugins/known_marketplaces.json", keys: &[&[ANY_KEY, "source"], &[ANY_KEY, "installLocation"]] },
            // The clones plugins are installed and updated from.
            RunsCommands { path: "~/.claude/plugins/marketplaces/", keys: &[] },
            RunsCommands { path: "~/.claude/plugins/cache/", keys: &[] },
            RunsCommands { path: "~/.claude/hooks/", keys: &[] },
            RunsCommands { path: "./.claude/hooks/", keys: &[] },
            RunsCommands { path: "./.claude/settings.json", keys: CLAUDE_SETTINGS },
            RunsCommands { path: "./.claude/settings.local.json", keys: CLAUDE_SETTINGS },
            RunsCommands { path: "./.mcp.json", keys: &[&["mcpServers"]] },
        ],
        loads: CLAUDE_LOADS,
        container: Some(&CLAUDE_CONTAINER),
    },
    AgentProfile {
        names: &["codex"],
        state_dirs: &["~/.codex", "~/.cache/codex"],
        home_folders: &["~/.codex"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@openai/codex"),
        windows_config: &[WindowsConfig { var: "CODEX_HOME", value: "~/.codex", granted: "", copy: None, withheld: &[] }],
        // Codex's own sandbox cannot start inside ours: on Linux it mounts,
        // which ours refuses (a learn run, whose files are open, too); macOS applies no Seatbelt profile inside
        // another; on Windows it needs an administrator. Off, ours confines
        // it. Given with `-c` and never `--sandbox`: Codex joins a background
        // server left running outside, out of reach from here, unless a
        // configuration value is overridden so. Unquoted, so a `.cmd`
        // launcher can carry it.
        sandbox_args: &["-c", "sandbox_mode=danger-full-access"],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.codex/config.toml", keys: CODEX_CONFIG },
            // The commands approved to run unasked ("approve and remember").
            RunsCommands { path: "~/.codex/rules/", keys: &[] },
            RunsCommands { path: "./.codex/config.toml", keys: CODEX_CONFIG },
        ],
        loads: CODEX_LOADS,
        container: Some(&CODEX_CONTAINER),
    },
    AgentProfile {
        names: &["gemini", "gemini-cli"],
        state_dirs: &["~/.gemini", "~/.cache/gemini"],
        home_folders: &["~/.gemini"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@google/gemini-cli"),
        // Gemini CLI takes the variable for the home it keeps `.gemini` in.
        windows_config: &[WindowsConfig { var: "GEMINI_CLI_HOME", value: "~", granted: ".gemini", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.gemini/settings.json", keys: GEMINI_SETTINGS },
            RunsCommands { path: "~/.gemini/extensions/", keys: &[] },
            // A trusted folder's own settings (its MCP servers) are loaded.
            RunsCommands { path: "~/.gemini/trustedFolders.json", keys: &[] },
            RunsCommands { path: "./.gemini/settings.json", keys: GEMINI_SETTINGS },
            RunsCommands { path: "./.gemini/extensions/", keys: &[] },
        ],
        loads: GEMINI_LOADS,
        container: Some(&GEMINI_CONTAINER),
    },
    AgentProfile {
        names: &["qwen", "qwen-code"],
        state_dirs: &["~/.qwen", "~/.cache/qwen"],
        home_folders: &["~/.qwen"],
        env: &[("QWEN_CODE_SUPPRESS_YOLO_WARNING", "1")],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@qwen-code/qwen-code"),
        // Qwen Code takes the variable for its `.qwen` folder itself.
        windows_config: &[WindowsConfig { var: "QWEN_HOME", value: "~/.qwen", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.qwen/settings.json", keys: GEMINI_SETTINGS },
            RunsCommands { path: "~/.qwen/extensions/", keys: &[] },
            RunsCommands { path: "~/.qwen/trustedFolders.json", keys: &[] },
            RunsCommands { path: "./.qwen/settings.json", keys: GEMINI_SETTINGS },
            RunsCommands { path: "./.qwen/extensions/", keys: &[] },
        ],
        loads: QWEN_LOADS,
        container: Some(&QWEN_CONTAINER),
    },
    AgentProfile {
        names: &["opencode"],
        state_dirs: &[
            "~/.opencode",
            "~/.opencode.json",
            "~/.config/opencode",
            "~/.cache/opencode",
            "~/.local/share/opencode",
            "~/.local/share/opentui",
            "~/.local/state/opencode",
        ],
        home_folders: &[],
        env: &[],
        engine: Some(&OPENCODE_ENGINE),
        ui: Some(&OPENCODE_UI),
        config_dir_env: Some("OPENCODE_CONFIG_DIR"),
        npm_package: Some("@opencode/cli"),
        // OpenCode's own variable for its configuration folder, the one
        // provision writes (`~/.config/opencode`): it reaches no program the
        // agent starts, as `XDG_CONFIG_HOME` would. In a project the run sets
        // it to the project's folder instead (`config_dir_env`). Its data,
        // state and cache stay the account's own. The folder also holds the
        // credentials of the developer's own OpenCode background service
        // (`service*.json`), which runs as the developer: the account is
        // handed a copy without them.
        windows_config: &[WindowsConfig {
            var: "OPENCODE_CONFIG_DIR",
            value: "~/.config/opencode",
            granted: "",
            // The background service's files, with their backups, editor
            // swap files and temporary copies (`service.json~`,
            // `.service.json.swp`): each can hold the service's password.
            // What OpenCode installs into the folder itself: the names of its
            // own `.gitignore` there.
            copy: Some(&ConfigCopy {
                folder: "opencode-config",
                without: &["*service*.json*"],
                writer: "opencode mcp add",
                generated: &["node_modules", "package.json", "bun.lock", ".gitignore"],
            }),
            withheld: &[],
        }],
        sandbox_args: &[],
        windows_seed: &[],
        // OpenCode finds `~/.agents/skills` from the account's own home, not
        // from its configuration folder; an inline configuration's skill
        // paths add to the ones its files give (2.x — 1.x, which runs here
        // only for the commands that start no engine, takes them in place).
        windows_skills: Some("OPENCODE_CONFIG_CONTENT"),
        runs_commands: &[
            RunsCommands { path: "~/.config/opencode/opencode.json", keys: OPENCODE_CONFIG },
            RunsCommands { path: "~/.config/opencode/opencode.jsonc", keys: OPENCODE_CONFIG },
            RunsCommands { path: "~/.config/opencode/config.json", keys: OPENCODE_CONFIG },
            RunsCommands { path: "~/.config/opencode/plugin/", keys: &[] },
            RunsCommands { path: "~/.config/opencode/plugins/", keys: &[] },
            RunsCommands { path: "~/.config/opencode/tool/", keys: &[] },
            RunsCommands { path: "~/.config/opencode/tools/", keys: &[] },
            RunsCommands { path: "./opencode.json", keys: OPENCODE_CONFIG },
            RunsCommands { path: "./opencode.jsonc", keys: OPENCODE_CONFIG },
            RunsCommands { path: "./.opencode/opencode.json", keys: OPENCODE_CONFIG },
            RunsCommands { path: "./.opencode/opencode.jsonc", keys: OPENCODE_CONFIG },
            RunsCommands { path: "./.opencode/plugin/", keys: &[] },
            RunsCommands { path: "./.opencode/plugins/", keys: &[] },
            RunsCommands { path: "./.opencode/tool/", keys: &[] },
            RunsCommands { path: "./.opencode/tools/", keys: &[] },
        ],
        loads: OPENCODE_LOADS,
        container: Some(&OPENCODE_CONTAINER),
    },
    AgentProfile {
        names: &["goose"],
        // Goose reads secrets from a file (not the OS keyring) only when this is
        // set — and the file lives under ~/.config/goose, allowed below.
        state_dirs: &[
            "~/.goose",
            "~/.config/goose",
            "~/.cache/goose",
            "~/.local/share/goose",
            "~/.local/state/goose",
        ],
        home_folders: &[],
        env: &[("GOOSE_DISABLE_KEYRING", "true")],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: None,
        // Goose keeps its config, data and state under `<root>/config`,
        // `/data` and `/state`; on Windows the root is `%APPDATA%\Block\goose`.
        windows_config: &[WindowsConfig { var: "GOOSE_PATH_ROOT", value: "%APPDATA%/Block/goose", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.config/goose/config.yaml", keys: GOOSE_CONFIG },
            RunsCommands { path: "~/.config/goose/permission.yaml", keys: &[] },
            // Where it keeps it on Windows (`GOOSE_PATH_ROOT`).
            RunsCommands { path: "%APPDATA%/Block/goose/config/config.yaml", keys: GOOSE_CONFIG },
            RunsCommands { path: "%APPDATA%/Block/goose/config/permission.yaml", keys: &[] },
        ],
        loads: GOOSE_LOADS,
        container: Some(&GOOSE_CONTAINER),
    },
    AgentProfile {
        // Open Code Review keeps its config, sessions and rules under one
        // directory of the home. Its npm launcher checks the registry for a
        // newer release in the background unless told not to.
        names: &["ocr", "open-code-review"],
        state_dirs: &["~/.opencodereview"],
        home_folders: &["~/.opencodereview"],
        env: &[("OCR_NO_UPDATE", "1")],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@alibaba-group/open-code-review"),
        // Open Code Review reads only the home Windows names in `USERPROFILE`:
        // pointed at the developer's profile, `.opencodereview` granted.
        windows_config: &[WindowsConfig { var: "USERPROFILE", value: "~", granted: ".opencodereview", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[RunsCommands {
            path: "~/.opencodereview/config.json",
            keys: &[&["custom_providers"], &["providers"], &["llm"], &["mcp_servers"]],
        }],
        loads: OCR_LOADS,
        container: Some(&OCR_CONTAINER),
    },
    AgentProfile {
        names: &["aider"],
        state_dirs: &["~/.aider", "~/.aider.conf.yml", "~/.aider.model.metadata.json", "~/.aider.model.settings.yml", "~/.config/aider", "~/.cache/aider"],
        home_folders: &["~/.aider"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: None,
        // Aider reads `.aider.conf.yml` in the home Windows names in
        // `USERPROFILE` (the file is granted as a provisioned file) and keeps its
        // caches in `.aider` there.
        windows_config: &[WindowsConfig { var: "USERPROFILE", value: "~", granted: ".aider", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.aider.conf.yml", keys: AIDER_CONFIG },
            RunsCommands { path: "./.aider.conf.yml", keys: AIDER_CONFIG },
            // The same options as variables, read from these `.env` files.
            RunsCommands { path: "~/.env", keys: AIDER_ENV },
            RunsCommands { path: "./.env", keys: AIDER_ENV },
        ],
        loads: NO_LOADS,
        container: Some(&AIDER_CONTAINER),
    },
    AgentProfile {
        // The Continue CLI (`cn`). Its hub call (api.continue.dev) is refused by
        // the guard and is not fatal; its MCP client uses Node's built-in
        // `fetch`, which goes through the guard only on a Node that honours
        // `NODE_USE_ENV_PROXY` (see `sandbox_env_with`).
        names: &["cn", "continue"],
        state_dirs: &["~/.continue", "~/.config/continue", "~/.cache/continue"],
        home_folders: &["~/.continue"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@continuedev/cli"),
        windows_config: &[WindowsConfig { var: "CONTINUE_GLOBAL_DIR", value: "~/.continue", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.continue/config.yaml", keys: &[&["mcpServers"]] },
            RunsCommands { path: "~/.continue/config.json", keys: &[&["experimental", "modelContextProtocolServers"]] },
            RunsCommands { path: "~/.continue/mcpServers/", keys: &[] },
            RunsCommands { path: "~/.continue/permissions.yaml", keys: &[] },
            RunsCommands { path: "./.continue/mcpServers/", keys: &[] },
        ],
        loads: CONTINUE_LOADS,
        container: Some(&CONTINUE_CONTAINER),
    },
    AgentProfile {
        names: &["crush"],
        state_dirs: &["~/.config/crush", "~/.cache/crush", "~/.local/share/crush"],
        home_folders: &[],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@charmland/crush"),
        // Crush's data stays in the account's own `%LOCALAPPDATA%\crush`.
        windows_config: &[WindowsConfig { var: "CRUSH_GLOBAL_CONFIG", value: "~/.config/crush", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.config/crush/crush.json", keys: CRUSH_CONFIG },
            RunsCommands { path: "~/.local/share/crush/crush.json", keys: CRUSH_CONFIG },
            RunsCommands { path: "./crush.json", keys: CRUSH_CONFIG },
            RunsCommands { path: "./.crush.json", keys: CRUSH_CONFIG },
            // Bash that Crush runs when it starts.
            RunsCommands { path: "~/.config/crush/crushrc", keys: &[] },
            RunsCommands { path: "./crushrc", keys: &[] },
            RunsCommands { path: "./.crushrc", keys: &[] },
        ],
        loads: CRUSH_LOADS,
        container: Some(&CRUSH_CONTAINER),
    },
    AgentProfile {
        // FreeHand keeps everything under `FREEHAND_HOME` (`~/.freehand`):
        // config.json, auth.json, sessions, its persistent MCP servers'
        // sockets. It has no project configuration. A uv tool, so a Python
        // tool's grants; it runs natively on Linux and macOS only (Windows
        // through WSL), and the variable is where it reads its config.
        names: &["freehand"],
        state_dirs: &["~/.freehand"],
        home_folders: &["~/.freehand"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: None,
        windows_config: &[WindowsConfig { var: "FREEHAND_HOME", value: "~/.freehand", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            // Its hooks, MCP servers and the environment of every bash command, from this one
            // file (never a repository's). A session's own copy under `sessions/` holds the last
            // too; it is not watched — every run writes there.
            RunsCommands {
                path: "~/.freehand/config.json",
                keys: &[&["hooks"], &["mcp_servers"], &["shell_environment_policy"]],
            },
        ],
        loads: FREEHAND_LOADS,
        container: Some(&FREEHAND_CONTAINER),
    },
    AgentProfile {
        // Pi: its agent folder holds its settings, providers, servers,
        // sessions, the fd and ripgrep it downloads (`bin/`) and, installed by
        // its own installer, the program itself (`install/`, with its Node in
        // `~/.local/share/pi-node`). A project's `.pi/` is read once the
        // developer trusts the project.
        names: &["pi"],
        state_dirs: &["~/.pi/agent"],
        home_folders: &["~/.pi/agent"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: Some("@earendil-works/pi-coding-agent"),
        windows_config: &[WindowsConfig { var: "PI_CODING_AGENT_DIR", value: "~/.pi/agent", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            // A key or header given as `!command` runs it; so does an MCP
            // server's command.
            RunsCommands { path: "~/.pi/agent/models.json", keys: PI_MODELS },
            // A stored credential's key resolves as `apiKey` does.
            RunsCommands { path: "~/.pi/agent/auth.json", keys: &[] },
            // The projects whose own settings and extensions it loads.
            RunsCommands { path: "~/.pi/agent/trust.json", keys: &[] },
            // The packages it loads extensions from, installed by npm or git.
            RunsCommands { path: "~/.pi/agent/npm/", keys: &[] },
            RunsCommands { path: "~/.pi/agent/git/", keys: &[] },
            RunsCommands { path: "./.pi/npm/", keys: &[] },
            RunsCommands { path: "./.pi/git/", keys: &[] },
            RunsCommands { path: "~/.pi/agent/mcp.json", keys: &[&["mcpServers"]] },
            RunsCommands { path: "./.pi/mcp.json", keys: &[&["mcpServers"]] },
            RunsCommands { path: "~/.pi/agent/settings.json", keys: PI_SETTINGS },
            RunsCommands { path: "./.pi/settings.json", keys: PI_SETTINGS },
            RunsCommands { path: "~/.pi/agent/extensions/", keys: &[] },
            RunsCommands { path: "./.pi/extensions/", keys: &[] },
            // The fd and ripgrep it runs, and the program itself.
            RunsCommands { path: "~/.pi/agent/bin/", keys: &[] },
            RunsCommands { path: "~/.pi/agent/install/", keys: &[] },
        ],
        loads: PI_LOADS,
        container: Some(&PI_CONTAINER),
    },
    AgentProfile {
        names: &["vibe"],
        state_dirs: &["~/.vibe", "~/.config/vibe", "~/.cache/vibe"],
        home_folders: &["~/.vibe"],
        env: &[],
        engine: None,
        ui: None,
        config_dir_env: None,
        npm_package: None,
        windows_config: &[WindowsConfig { var: "VIBE_HOME", value: "~/.vibe", granted: "", copy: None, withheld: &[] }],
        sandbox_args: &[],
        windows_seed: &[],
        windows_skills: None,
        runs_commands: &[
            RunsCommands { path: "~/.vibe/config.toml", keys: &[&["mcp_servers"], &["tools"]] },
            RunsCommands { path: "./.vibe/config.toml", keys: &[&["mcp_servers"], &["tools"]] },
        ],
        loads: VIBE_LOADS,
        container: Some(&VIBE_CONTAINER),
    },
];

/// A package manager's cache, written by every tool it runs — an `npx` or
/// `uvx` local MCP server, an agent's own `npx`/`uv run` — whatever runtime
/// the client itself is written in: every child inherits the client's
/// confinement. Granted read + write to every client, and created before
/// confining when one of `tools` is on the run's PATH (Landlock grants only
/// a path that exists; Seatbelt refuses the `mkdir` of an ungranted parent).
/// Only at its default place: a cache a variable moves elsewhere is not
/// followed. The one list of these paths: a toolchain profile never repeats one.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub struct PackageCache {
    pub dir: &'static str,
    pub tools: &'static [&'static str],
}

/// Never a folder holding a credential: `~/.npmrc` and uv's
/// `~/.local/share/uv/credentials` stay out, as does the rest of uv's data
/// folder (the Pythons it installed included). Its `tools` folder, which `uvx`
/// creates on every run, is in — like npm's cache, whose packages a later
/// `npx` runs too.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub const PACKAGE_CACHES: &[PackageCache] = &[
    PackageCache { dir: "~/.npm", tools: &["npm", "npx"] },
    PackageCache { dir: "~/.cache/uv", tools: &["uv", "uvx"] },
    PackageCache { dir: "~/.local/share/uv/tools", tools: &["uv", "uvx"] },
];

/// A language toolchain's dirs, applied on top of the agent profile when the
/// agent's runtime is detected (by the launch command and/or PATH probing).
/// Consumed by the Linux native-sandbox path (Landlock-only); the macOS Seatbelt
/// profile already grants `~/` read via the broader `file-read*` allow and
/// re-denies SECRET_DENY on top, so the per-toolchain dir list isn't needed
/// there.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub struct ToolchainProfile {
    pub names: &'static [&'static str],
    pub dirs: &'static [&'static str],
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub const TOOLCHAINS: &[ToolchainProfile] = &[
    ToolchainProfile {
        names: &["node", "npm", "npx", "yarn", "pnpm", "bun", "deno"],
        // A version manager is granted per installed version, `bin`, `lib`
        // and `share` — what `npm i -g` writes (`lib/node_modules`, the `bin`
        // links, a package's man pages under `share/man`). npm keeps its GLOBAL
        // config in `<version>/etc/npmrc`, which can carry a registry token, so
        // neither the version root nor the manager's tree is granted whole;
        // `~/.npmrc` is left to `SECRET_DENY`. Volta is the exception, granted
        // whole: its shims resolve through its entire tree.
        dirs: &[
            "~/.nvm/versions/node/*/bin",
            "~/.nvm/versions/node/*/lib",
            "~/.nvm/versions/node/*/share",
            "~/.fnm/node-versions/*/installation/bin",
            "~/.fnm/node-versions/*/installation/lib",
            "~/.fnm/node-versions/*/installation/share",
            "~/.local/share/fnm/node-versions/*/installation/bin",
            "~/.local/share/fnm/node-versions/*/installation/lib",
            "~/.local/share/fnm/node-versions/*/installation/share",
            "~/.config/npm",
            "~/.cache/npm",
            "~/.cache/node",
            "~/.node-gyp",
            "~/.cache/node-gyp",
            "~/.pnpm-store",
            "~/.config/pnpm",
            "~/.local/share/pnpm",
            "~/.local/state/pnpm",
            "~/.yarn",
            "~/.config/yarn",
            "~/.cache/yarn",
            "~/.cache/turbo",
            "~/.cache/prisma",
            "~/.volta",
            "~/.bun",
            "~/.deno",
            "~/.cache/deno",
        ],
    },
    ToolchainProfile {
        names: &["python", "python3", "pip", "pip3", "uv", "uvx", "pipx"],
        dirs: &[
            "~/.cache/pip",
            "~/.config/pip",
            "~/.config/uv",
            "~/.local/share/uv",
            "~/.local/state/uv",
            "~/.local/pipx",
            "~/.local/share/pipx",
            "~/.pyenv",
            "~/.virtualenvs",
            "~/.cache/pre-commit",
            "~/.cache/mypy",
            "~/.cache/ruff",
        ],
    },
];

/// Shared read-only allowlist beyond the runtime base — git + SCM CLI config a
/// coding agent commonly needs (NOT credentials; secrets are denied below).
/// Read by the Linux backend when it builds the Landlock ruleset; the macOS
/// Seatbelt profile reads everything else already, and re-allows the entries
/// that lie under a [`SEATBELT_ONLY_DENY`] entry (`~/.ssh`'s config and
/// known hosts), so both systems read the same files there.
#[cfg_attr(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")), allow(dead_code))]
pub const BASE_READ: &[&str] = &[
    "~/.gitconfig",
    "~/.config/git",
    "~/.ssh/config",
    "~/.ssh/known_hosts",
    "~/.config/gh/config.yml", // not the directory: its `hosts.yml` holds the OAuth token
    "~/CLAUDE.md",
    "~/AGENTS.md",
    // The cross-agent skills store: clients link their own skills dir into it
    // (`~/.gemini/skills/<name>` → `~/.agents/skills/<name>`), and Landlock
    // checks the link's target.
    "~/.agents/skills",
];

/// User-installed tool directories every confined client may READ and EXECUTE
/// from, on Linux. A coding agent drives the user's own toolchain — `uv`,
/// `cargo`, a version manager's `node` — and a tool on the PATH under `$HOME` is
/// otherwise refused at `execve` (Bun reports it as `posix_spawn '<tool>'
/// failed`, `EACCES`), even though the same command runs unconfined. The same
/// set the greywall sandbox grants, narrowed where a tree also holds a secret.
/// `bin` directories alone where nothing else is needed beside the binary (so
/// `~/.cargo`'s registry credentials stay out); the whole tree for `~/.rustup`,
/// pyenv, pipx, rbenv and RVM, whose runtimes load their own libraries from it.
/// A Node version manager is granted `bin` + `lib` only — per installed version
/// (`*`, expanded when the policy is built) for nvm and fnm, the active prefix
/// for n: npm keeps its GLOBAL config in `<prefix>/etc/npmrc`, which can carry
/// a registry token — the reason
/// `~/.npmrc` is in `SECRET_DENY`. Volta is not listed: its shims resolve
/// through its whole tree, npm config included. Never writable, and filtered
/// against `SECRET_DENY` like every other grant. macOS needs no list:
/// its Seatbelt profile already allows reads and exec everywhere outside the
/// denied secrets.
/// The Pythons uv installed, which `uvx` prefers to the system's: read and
/// run by every client on Linux (macOS reads them already). Not in
/// [`USER_TOOL_READ`]: a Python client may write the folder above it, so it is
/// granted only where it really is (no link inside the home), like a package
/// cache.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub const UV_PYTHONS: &str = "~/.local/share/uv/python";

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub const USER_TOOL_READ: &[&str] = &[
    "~/.local/bin",
    "~/bin",
    "~/.cargo/bin",
    "~/.rustup",
    "~/go/bin",
    "~/.go",
    "~/.bun/bin",
    "~/.deno/bin",
    "~/.nvm/versions/node/*/bin",
    "~/.nvm/versions/node/*/lib",
    "~/.fnm/node-versions/*/installation/bin",
    "~/.fnm/node-versions/*/installation/lib",
    "~/.local/share/fnm/node-versions/*/installation/bin",
    "~/.local/share/fnm/node-versions/*/installation/lib",
    "~/.n/bin",
    "~/.n/lib",
    // The Node Pi's installer puts beside it (its launcher puts it first on
    // `PATH`).
    "~/.local/share/pi-node",
    "~/.pyenv",
    "~/.local/pipx",
    "~/.rbenv",
    "~/.rvm",
    "/nix",
    "/snap",
];

/// Secrets denied even when a broader allow would expose them. Glob-ish: an
/// entry ending in a non-slash is treated as a path prefix at apply time, and
/// a `*` matches a single directory level — npm keeps the GLOBAL config of a
/// version-managed Node under that version's own directory, so the entry has
/// to name every installed version at once.
#[cfg_attr(all(not(unix), not(test)), expect(dead_code, reason = "only the Unix sandbox backends read it"))]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")), allow(dead_code, reason = "no native sandbox backend on this system"))]
pub const SECRET_DENY: &[&str] = &[
    "~/.ssh/id_",   // private keys (id_rsa, id_ed25519, …) — prefix match
    "~/.gnupg",
    "~/.aws",
    "~/.config/gcloud",
    "~/.netrc",
    "~/.npmrc",     // may carry a registry token; the agent doesn't need it to read deps
    "~/.config/npm/npmrc", // the same file where npm is pointed at XDG (`NPM_CONFIG_USERCONFIG`)
    "~/.yarnrc",    // prefix: `.yarnrc` and `.yarnrc.yml`, whose `npmAuthToken` is a registry token
    "~/.config/pnpm/rc", // pnpm's global config, where `pnpm config set --global` stores a registry token
    "~/.config/configstore", // CLI state store (firebase-tools keeps its refresh token here)
    "~/.config/gh/hosts.yml", // the GitHub CLI's OAuth token; egress is gateway-only, so gh can't use it
    // SSH keys that local VM tools keep outside `~/.ssh`, each opening their
    // machines: OrbStack's, Lima's and Colima's (Lima inside), and Vagrant's
    // insecure key (prefix: the file and the newer `insecure_private_keys/`).
    "~/.orbstack/ssh",
    "~/.lima/_config",
    "~/.colima/_lima/_config",
    "~/.vagrant.d/insecure_private_key",
    // `npm config set --location=global` writes `<node prefix>/etc/npmrc`, which
    // is per installed version under a version manager, and `~/.n/etc/npmrc` for
    // `n` (whose prefix is its root). Linux grants a managed version only its
    // `bin`/`lib`/`share`, so these are its second line; on macOS they are the
    // only one.
    "~/.nvm/versions/node/*/etc/npmrc",
    "~/.fnm/node-versions/*/installation/etc/npmrc",
    "~/.local/share/fnm/node-versions/*/installation/etc/npmrc",
    "~/Library/Application Support/fnm/node-versions/*/installation/etc/npmrc",
    "~/.n/etc/npmrc",
];

/// Secrets denied on macOS only, where Seatbelt's last-match-wins ordering can
/// carve a hole inside an allowed tree.
///
/// Landlock cannot: a grant is allow-only, so an entry here would instead make
/// [`granted_dirs`](super::linux) drop the whole tree that contains it — and
/// each of these sits inside one a tool needs whole. Volta resolves its shims
/// through its entire directory, and a Homebrew prefix holds the `node` binary
/// itself. On Linux the npm config inside those trees stays readable, which is
/// documented in the admin guide.
///
/// `~/.ssh` is here whole: Landlock grants nothing of it but the [`BASE_READ`]
/// entries, while Seatbelt's broad read would leave every key not named `id_*`
/// readable (a `deploy_key`, a `github`). Seatbelt re-allows those
/// [`BASE_READ`] entries after the denies, so the two systems read the same
/// files there. A link at one of those names is checked at its target, which
/// stays denied when it lies in `~/.ssh`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const SEATBELT_ONLY_DENY: &[&str] = &[
    "~/.ssh",
    "~/.volta/tools/image/node/*/etc/npmrc",
    "/opt/homebrew/etc/npmrc",
    "/usr/local/etc/npmrc",
];

/// A deny entry as a POSIX-regex **prefix** pattern for Seatbelt's
/// `(regex #"^…")` clause: every literal character that means something to the
/// regex engine is escaped, and each `*` component matches exactly one path
/// segment (`[^/]+`).
///
/// A `*` cannot be expanded against the filesystem here the way Linux expands
/// a grant — the profile is built once and a version installed afterwards must
/// be covered too — so the wildcard has to survive into the pattern.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn seatbelt_deny_regex(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for (i, segment) in path.split('*').enumerate() {
        if i > 0 {
            out.push_str("[^/]+");
        }
        for c in segment.chars() {
            if matches!(
                c,
                '.' | '[' | ']' | '^' | '$' | '*' | '+' | '?' | '{' | '}' | '|' | '(' | ')' | '\\' | '"'
            ) {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

/// The arguments a sandboxed run starts client `name` with: the profile's
/// ([`AgentProfile::sandbox_args`]), then `args`, the developer's, which win.
pub fn in_sandbox(name: &str, args: Vec<String>) -> Vec<String> {
    let own = agent_for(name).map_or(&[][..], |a| a.sandbox_args);
    own.iter().map(ToString::to_string).chain(args).collect()
}

/// Look up the agent profile for a launch command or client id.
pub fn agent_for(name: &str) -> Option<&'static AgentProfile> {
    AGENTS.iter().find(|p| p.names.contains(&name))
}

/// Every client profile seed, compiled in: the per-client facts the sandbox
/// takes from the profiles themselves rather than restating them here (each
/// client's own direct hosts, [`direct_hosts`]). Compiled in, never read from
/// the gateway, so a tenant administrator cannot change what a run reaches
/// through them. Kept in sync with `seeds/client_profiles/` (a test counts
/// the files).
pub const CLIENT_SEEDS: &[&str] = &[
    include_str!("../../../../seeds/client_profiles/aider.json"),
    include_str!("../../../../seeds/client_profiles/claude-code.json"),
    include_str!("../../../../seeds/client_profiles/claude-desktop.json"),
    include_str!("../../../../seeds/client_profiles/cline.json"),
    include_str!("../../../../seeds/client_profiles/codex.json"),
    include_str!("../../../../seeds/client_profiles/continue.json"),
    include_str!("../../../../seeds/client_profiles/crush.json"),
    include_str!("../../../../seeds/client_profiles/curl-generic.json"),
    include_str!("../../../../seeds/client_profiles/cursor.json"),
    include_str!("../../../../seeds/client_profiles/freehand.json"),
    include_str!("../../../../seeds/client_profiles/pi.json"),
    include_str!("../../../../seeds/client_profiles/gemini-cli.json"),
    include_str!("../../../../seeds/client_profiles/goose.json"),
    include_str!("../../../../seeds/client_profiles/open-code-review.json"),
    include_str!("../../../../seeds/client_profiles/opencode.json"),
    include_str!("../../../../seeds/client_profiles/qwen-code.json"),
    include_str!("../../../../seeds/client_profiles/vibe.json"),
    include_str!("../../../../seeds/client_profiles/zed.json"),
];

/// The `vendor_traffic` of each seed, by the names its client is launched or
/// known by (`launch_command`, `id`). A seed that does not read is skipped —
/// the test below reads every one, so that is never a shipped build.
static SEED_VENDOR_TRAFFIC: std::sync::LazyLock<Vec<(Vec<String>, streamscope_client_templates::VendorTraffic)>> =
    std::sync::LazyLock::new(|| {
        #[derive(serde::Deserialize)]
        struct Seed {
            id: String,
            #[serde(default)]
            launch_command: Option<String>,
            #[serde(default)]
            vendor_traffic: streamscope_client_templates::VendorTraffic,
        }
        CLIENT_SEEDS
            .iter()
            .filter_map(|text| serde_json::from_str::<Seed>(text).ok())
            .filter(|seed| !seed.vendor_traffic.direct_hosts.is_empty())
            .map(|seed| (seed.launch_command.into_iter().chain([seed.id]).collect(), seed.vendor_traffic))
            .collect()
    });

/// The hosts `agent` reaches directly, beside the gateway, as its profile
/// declares them (`vendor_traffic.direct_hosts`, e.g. its sign-in's own
/// renewal): `host:port` destination entries a run of it allows. Empty for a
/// client that declares none.
pub fn direct_hosts(agent: &AgentProfile) -> Vec<String> {
    SEED_VENDOR_TRAFFIC
        .iter()
        .filter(|(names, _)| names.iter().any(|n| agent.names.contains(&n.as_str())))
        .flat_map(|(_, traffic)| traffic.direct_hosts.iter().map(|d| format!("{}:{}", d.host, d.port)))
        .collect()
}


/// The directory `ssai run` hands a client as its user config dir
/// ([`AgentProfile::config_dir_env`]) for a project whose main config is
/// `config`: the directory holding it, when that is a directory of its own
/// inside the project (`<root>/.opencode`). Never the project root itself: a
/// client that read the root as its user-config directory would load the
/// repository's `plugins/`, `agents/`, … as its own (a project on a root-level
/// config gets no override). `project_root` is canonical; `config` is resolved
/// the same way, so a project reached through a symlink still compares equal.
pub fn project_config_dir(config: &std::path::Path, project_root: &std::path::Path) -> Option<std::path::PathBuf> {
    let dir = dunce::canonicalize(config.parent()?).ok()?;
    (dir != project_root && dir.starts_with(project_root)).then_some(dir)
}

/// The files a client keeps in its user config dir that hold a secret of its
/// own, as a git-ignore pattern relative to that dir — OpenCode's service
/// config, `service.json` (`service-<channel>.json` on another channel): its
/// background server's password and remote-access route. Read for a client
/// with a `config_dir_env`, whose project config dir can end up holding them.
pub const CONFIG_DIR_SECRETS: &str = "service*.json";

/// The project config dir `client_id` is handed as its user config dir
/// ([`project_config_dir`] of its main config `config`), when the client takes
/// one (`config_dir_env`): where [`CONFIG_DIR_SECRETS`] can be written.
pub fn secrets_config_dir(client_id: &str, config: &std::path::Path, project_root: &std::path::Path) -> Option<std::path::PathBuf> {
    agent_for(client_id)?.config_dir_env?;
    project_config_dir(config, &dunce::canonicalize(project_root).ok()?)
}

/// The warning for the [`CONFIG_DIR_SECRETS`] files in `client_id`'s project
/// config dir ([`secrets_config_dir`]), `None` when there is none.
pub fn config_dir_secrets_note(client_id: &str, config: &std::path::Path, project_root: &std::path::Path) -> Option<String> {
    config_dir_secrets_warning(&config_dir_secret_files(&secrets_config_dir(client_id, config, project_root)?))
}

/// The files in `dir` matching [`CONFIG_DIR_SECRETS`], sorted. A dir that
/// cannot be read has none.
pub fn config_dir_secret_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("service") && name.ends_with(".json") && e.file_type().is_ok_and(|t| t.is_file())
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// What to tell the developer about `files` ([`config_dir_secret_files`] of a
/// project's config dir): they hold the client's server password, and one a
/// commit carried must be rotated. `None` when there is none.
pub fn config_dir_secrets_warning(files: &[std::path::PathBuf]) -> Option<String> {
    let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    (!names.is_empty()).then(|| {
        format!(
            "{} holds OpenCode's background-server password, which does not belong in a project. ssai never \
             touches it: delete it, and if a commit ever carried it, rotate the password \
             (`opencode service set password`)",
            names.join(", ")
        )
    })
}

/// Toolchain profile for a runtime command name.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn toolchain_for(name: &str) -> Option<&'static ToolchainProfile> {
    TOOLCHAINS.iter().find(|p| p.names.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// A folder under a client's volume, as a row names one: relative,
    /// plain components only.
    fn plain_under(path: &str) -> bool {
        !path.starts_with('/') && std::path::Path::new(path).components().all(|c| matches!(c, std::path::Component::Normal(_)))
    }

    #[test]
    fn the_container_rows_are_well_formed() {
        for agent in AGENTS {
            let Some(row) = agent.container else { continue };
            assert!(
                !row.vars.is_empty() || !row.links.is_empty() || !row.file_links.is_empty() || row.run_home.is_some(),
                "{:?} moves no state",
                agent.names
            );
            for (var, under) in row.vars {
                assert!(!var.is_empty() && var.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_' || ch.is_ascii_digit()), "{var}");
                assert!(under.is_empty() || plain_under(under), "{under}");
            }
            // A file's link goes to the volume's top: nothing makes a folder
            // for it.
            for (_, under, _) in row.file_links {
                assert!(!under.contains('/'), "{under}");
            }
            for (home, under) in row.links.iter().copied().chain(row.file_links.iter().map(|(h, u, _)| (*h, *u))) {
                assert!(home.strip_prefix("~/").is_some_and(plain_under) && plain_under(under), "{home} → {under}");
            }
            for (file, layer) in row.layers {
                assert!(file.strip_prefix("~/").is_some_and(plain_under), "{file}");
                match layer {
                    // In the container's own system folders, never under a
                    // home or the volumes.
                    Layer::Managed(at) => assert!(at.starts_with("/etc/") && !at.contains(".."), "{at}"),
                    Layer::Settings { var, defaults } => {
                        assert!(var.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'), "{var}");
                        for pointer in defaults.iter().flat_map(|(_, p)| p.iter()) {
                            assert!(pointer.starts_with('/') && pointer.len() > 1, "{pointer}");
                        }
                    }
                    Layer::Bound(at) => assert!(plain_under(at), "{at}"),
                    // In a run home, a file of its own folder (the client
                    // renames into the folder it is in).
                    Layer::Copied(at) => assert!(plain_under(at) && (row.run_home.is_none() || !at.contains('/')), "{at}"),
                    Layer::Vars { prefix, rest, lines } => {
                        assert!(lines.is_none_or(|k| !k.is_empty()), "{lines:?}");
                        assert!(prefix.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'), "{prefix}");
                        assert!(rest.is_none_or(|at| at.starts_with("/etc/") && !at.contains("..")), "{rest:?}");
                    }
                    Layer::Env | Layer::Content(_) => {}
                }
            }
            for (file, key) in row.seed {
                assert!(plain_under(file) && !key.is_empty(), "{file}");
            }
            if let Some(home) = row.run_home {
                assert!(home.var.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'), "{}", home.var);
                // The run home is where the variable points: never the volume too.
                assert!(row.vars.iter().all(|(v, _)| *v != home.var), "{}", home.var);
                let copied: Vec<&str> = row.layers.iter().filter_map(|(_, l)| if let Layer::Copied(at) = l { Some(*at) } else { None }).collect();
                assert!(!copied.is_empty(), "a run home holds its copies");
                for (entry, _) in home.kept {
                    // One name, and never a copy: a copy kept would put the key in the volume.
                    assert!(!entry.is_empty() && !entry.contains('/') && entry != &".." && entry != &".", "{entry}");
                    assert!(!copied.contains(entry), "{entry}");
                }
                if let Some(trust) = home.trust {
                    assert!(copied.contains(&trust.file) && !trust.key.is_empty() && !trust.values.is_empty(), "{}", trust.file);
                }
            }
        }
    }

    /// A client's own direct hosts come from its profile seed, each a
    /// destination entry the guard reads: Codex reaches its sign-in's renewal
    /// and nothing else; a client declaring none (Claude Code) gets none.
    /// Every seed reads, so none is skipped.
    #[test]
    fn a_clients_direct_hosts_are_its_profiles() {
        for text in CLIENT_SEEDS {
            serde_json::from_str::<streamscope_client_templates::ClientProfile>(text).expect("a seed reads");
        }
        let codex = agent_for("codex").unwrap();
        assert_eq!(direct_hosts(codex), vec!["auth.openai.com:443".to_string()]);
        streamscope_client_templates::destination::DestinationSet::parse(&direct_hosts(codex)).expect("destination entries");
        assert!(direct_hosts(agent_for("claude").unwrap()).is_empty());
    }

    /// The layers name every home file a client with a row is provisioned
    /// with, its templates' and their companions' alike: a file without one
    /// would reach the container no more, and the client would run without
    /// the gateway's settings.
    #[test]
    fn every_home_file_of_a_client_with_a_container_row_has_a_layer() {
        // Kept in sync with `seeds/client_profiles/` by the count below.
        let on_disk = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seeds/client_profiles");
        if let Ok(dir) = std::fs::read_dir(&on_disk) {
            assert_eq!(dir.filter(|e| e.as_ref().is_ok_and(|e| e.path().extension().is_some_and(|x| x == "json"))).count(), CLIENT_SEEDS.len(), "a seed is missing from CLIENT_SEEDS");
        }
        let mut checked = 0;
        for text in CLIENT_SEEDS {
            let seed: serde_json::Value = serde_json::from_str(text).unwrap();
            let named = |k: &str| seed[k].as_str().and_then(agent_for);
            let Some(agent) = named("launch_command").or_else(|| named("id")) else { continue };
            let Some(row) = agent.container else { continue };
            for t in seed["templates"].as_array().unwrap() {
                let companions = t["companions"].as_array().into_iter().flatten();
                // A text companion is shown, never written.
                let files = std::iter::once(&t["filename"])
                    .chain(companions.filter(|c| c["format"] != "text").map(|c| &c["path"]))
                    .filter_map(serde_json::Value::as_str)
                    .filter(|f| f.starts_with("~/"));
                for file in files {
                    assert!(row.layers.iter().any(|(f, _)| *f == file), "{:?}: {file} has no layer", agent.names);
                    checked += 1;
                }
            }
        }
        assert!(checked >= 6, "the seeds were not read: {checked}");
    }

    #[test]
    fn the_windows_column_is_well_formed() {
        for agent in AGENTS {
            for c in agent.windows_config {
                assert!(!c.var.is_empty() && c.var.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'), "{}", c.var);
                let anchored = c.value == "~" || c.value.starts_with("~/") || c.value.starts_with("%APPDATA%/");
                assert!(anchored && !c.value.contains(".."), "{}", c.value);
                assert!(!c.granted.contains("..") && !c.granted.starts_with('/'), "{}", c.granted);
                // The profile itself is never the granted folder.
                assert!(!(c.value == "~" && c.granted.is_empty()), "{:?}", agent.names);
            }
            // A seed lives in the first configuration folder: none, no seed.
            assert!(agent.windows_seed.is_empty() || !agent.windows_config.is_empty(), "{:?}", agent.names);
            // Every npm client is a `.cmd` launcher, which refuses these.
            for arg in agent.sandbox_args {
                assert!(!arg.contains(['"', '%', '\r', '\n']), "{arg}");
            }
        }
    }

    /// Under the Windows sandbox the client runs as another account, whose
    /// own profile holds none of the developer's configuration: every client
    /// is pointed at the folder `provision` writes it into.
    #[test]
    fn every_client_finds_its_configuration_under_the_windows_sandbox() {
        let unpointed: Vec<_> = AGENTS.iter().filter(|a| a.windows_config.is_empty()).map(|a| a.names[0]).collect();
        assert!(unpointed.is_empty(), "{unpointed:?}");
    }

    /// Codex's own sandbox starts inside none of ours, and the override that
    /// turns it off also keeps it from a background server left outside. What
    /// the developer gives comes after, so theirs wins.
    #[test]
    fn a_sandboxed_codex_runs_without_a_sandbox_of_its_own() {
        let mine = || vec!["exec".to_string(), "hi".to_string()];
        assert_eq!(in_sandbox("codex", mine()), ["-c", "sandbox_mode=danger-full-access", "exec", "hi"]);
        assert_eq!(in_sandbox("claude", mine()), mine());
        assert_eq!(in_sandbox("unknown", mine()), mine());
    }

    /// Every AgentProfile has the `engine` field set explicitly; this lists the
    /// ones that use it, so a new engine-backed client is a visible decision.
    #[test]
    fn only_opencode_is_engine_backed() {
        let engined: Vec<_> = AGENTS.iter().filter(|a| a.engine.is_some()).map(|a| a.names[0]).collect();
        assert_eq!(engined, ["opencode"]);
    }

    /// The bare invocation attaches at the front — with no argument, with a
    /// leading flag, and with its positional (a directory) — and each session
    /// subcommand attaches after its own path.
    #[test]
    fn opencode_attaches_after_the_subcommand_path_that_talks_to_the_engine() {
        let e = &OPENCODE_ENGINE;
        assert_eq!(e.attach_at(&argv(&[])), Some(0));
        assert_eq!(e.attach_at(&argv(&["--continue"])), Some(0));
        assert_eq!(e.attach_at(&argv(&["./src"])), Some(0));
        assert_eq!(e.attach_at(&argv(&["run", "hello", "--model", "p/m"])), Some(1));
        assert_eq!(e.attach_at(&argv(&["session", "list"])), Some(2));
        assert_eq!(e.attach_at(&argv(&["auth", "login", "x"])), Some(2));
        assert_eq!(e.attach_at(&argv(&["login", "x"])), Some(1));
        // Global flags before the subcommand, with and without a value.
        assert_eq!(e.attach_at(&argv(&["--print-logs", "run", "hi"])), Some(2));
        assert_eq!(e.attach_at(&argv(&["--log-level", "debug", "run", "hi"])), Some(3));
        assert_eq!(e.attach_at(&argv(&["--log-level=debug", "session", "list"])), Some(3));
        // A value that happens to be a subcommand name is still a value.
        assert_eq!(e.attach_at(&argv(&["--prompt", "run"])), Some(0));
    }

    /// A subcommand that does not talk to an engine runs without one, and so
    /// does an argv that already chose its own server — never two `--server`s.
    #[test]
    fn opencode_runs_without_an_engine_where_none_is_used() {
        let e = &OPENCODE_ENGINE;
        for args in [
            &["mcp", "add", "x"][..],
            &["upgrade"],
            &["serve", "--port", "1"],
            &["session"],
            &["auth"],
            &["run", "--server", "http://elsewhere"],
            &["run", "--server=http://elsewhere"],
            &["--print-logs", "plugin", "add", "x"],
            &["--log-level", "debug", "upgrade"],
            &["machine", "list"],
            &["service", "status"],
            &["pair"],
        ] {
            assert_eq!(e.attach_at(&argv(args)), None, "{args:?}");
        }
    }

    /// The pattern is a prefix regex whose `*` stops at the path separator, so
    /// one entry names every installed version and nothing below it. Seatbelt
    /// parses this string itself — `sandbox_native_macos.sh` drives the
    /// real `sandbox-exec` with it.
    #[test]
    fn a_wildcard_deny_entry_matches_one_directory_level() {
        assert_eq!(
            seatbelt_deny_regex("/Users/x/.nvm/versions/node/*/etc/npmrc"),
            "/Users/x/\\.nvm/versions/node/[^/]+/etc/npmrc"
        );
    }

    /// Every other character is matched as itself: a `.` in a dotfile name is
    /// not a one-character wildcard, and a filename prefix (`~/.ssh/id_`) stays
    /// a prefix.
    #[test]
    fn a_plain_deny_entry_is_escaped_and_keeps_its_prefix_meaning() {
        assert_eq!(seatbelt_deny_regex("/Users/x/.ssh/id_"), "/Users/x/\\.ssh/id_");
    }

    /// The pattern is embedded in an SBPL string literal, so a quote or
    /// backslash in a path must not close it early.
    #[test]
    fn a_quote_in_a_path_cannot_close_the_pattern() {
        assert_eq!(seatbelt_deny_regex("/tmp/a\"b\\c"), "/tmp/a\\\"b\\\\c");
    }

    /// Both lists are applied to the Seatbelt profile; the Linux grant filter
    /// reads only the first. An entry that would refuse a whole toolchain grant
    /// therefore belongs in the macOS-only list — `~/.volta` is granted whole.
    #[test]
    fn a_seatbelt_only_entry_stays_out_of_the_shared_list() {
        assert!(SECRET_DENY.iter().all(|s| !s.starts_with("~/.volta")));
        assert!(SEATBELT_ONLY_DENY.iter().any(|s| s.starts_with("~/.volta")));
    }
    #[test]
    fn opencodes_service_config_in_a_project_config_dir_is_named_never_touched() {
        let tmp = std::env::temp_dir().join(format!("ss-oc-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let root = dunce::canonicalize(&tmp).unwrap();
        let dir = root.join(".opencode");
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("opencode.json");
        std::fs::write(&config, "{}").unwrap();
        assert_eq!(config_dir_secrets_note("opencode", &config, &root), None, "nothing to name");
        std::fs::write(dir.join("service.json"), "{}").unwrap();
        std::fs::write(dir.join("service-beta.json"), "{}").unwrap();
        std::fs::create_dir(dir.join("service-dir.json")).unwrap();
        assert_eq!(config_dir_secret_files(&dir), vec![dir.join("service-beta.json"), dir.join("service.json")]);
        let note = config_dir_secrets_note("opencode", &config, &root).expect("named");
        assert!(note.contains("service.json") && note.contains("opencode service set password"), "{note}");
        assert!(dir.join("service.json").exists(), "never removed");
        assert_eq!(config_dir_secrets_note("claude", &config, &root), None, "a client with no config dir override");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
