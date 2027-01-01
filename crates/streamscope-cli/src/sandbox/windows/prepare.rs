//! One run's setup for the sandbox account, before its grant: what the
//! client needs changed to run as another account — its configuration
//! folder, its first-run state, its own switches, git's ownership check —
//! and the folders and files the grant then gives the account. It writes no
//! access entry; [`super::run::grant`] does, with what this returns. Pure but
//! for the folders and the seed it writes in the developer's profile, so it
//! is tested on every host.

// Off Windows this module is compiled for its tests only.
#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::config_copy::Copied;
use super::grants::{RunDirs, refused_root};
use crate::sandbox::LaunchSpec;
use crate::sandbox::profiles::{AgentProfile, WindowsConfig};
use crate::sandbox::protect;

/// What the host tells the setup.
pub struct Host<'a> {
    /// The developer's profile folder.
    pub profile: &'a Path,
    /// The developer's roaming folder (`%APPDATA%`), where a column value
    /// anchored there lives; `None` when it is not known.
    pub appdata: Option<&'a Path>,
    /// The developer's own `NODE_EXTRA_CA_CERTS`, when set.
    pub node_ca: Option<&'a Path>,
    /// The folder of the running `ssai`.
    pub own_dir: Option<&'a Path>,
    /// The file the client's command runs as, found as the launch finds it.
    pub program: Option<&'a Path>,
    /// Whether a private folder of the developer's other than the profile
    /// holds `path` — a private root, which no other account reads — so a
    /// tool or file there is granted as one in the profile is.
    pub private: &'a dyn Fn(&Path) -> bool,
    /// The developer's global git identity (`user.name`, `user.email`,
    /// each when set), as their global configuration and its includes give
    /// it in the project.
    pub git_identity: &'a [(&'static str, String)],
    /// The folder the account's global git configuration holding that
    /// identity is placed in; `None`: none is.
    pub git_global: Option<&'a Path>,
    /// The folder the copies of configuration folders are kept in
    /// ([`copies_dir`]); `None`: not known, and a client handed a copy is
    /// refused.
    pub copies: Option<&'a Path>,
}

/// Adjust `spec` for the sandbox account and return what it must be granted:
/// - each configuration variable of `agent`'s Windows column is set to its
///   value among the developer's folders, ahead of the run's own variables,
///   so a `--env` naming another value wins; the entry's folder under that
///   value (created when absent) is the one granted and seeded, its
///   withheld folders (created when absent) denied. An entry kept as a copy
///   names the copy instead, a `--env` naming the developer's folder too
///   ([`config_folder`]): the copy is granted, and refreshed by the run
///   ([`RunDirs::copies`]);
/// - the seed: each `(file, key)` in the first of those folders gets `key`
///   set to `true` when absent;
/// - the column's arguments go before the client's own;
/// - each client the agent may run as a tool gets its folder and files, or
///   its endpoint in its variables ([`reach_tools`]);
/// - git trusts the project root and a linked worktree's common git folder
///   and every repository under the root, a submodule's checkout included
///   (`safe.directory`, appended after any `GIT_CONFIG_COUNT` the run sets);
/// - git commits as the developer: their global identity, handed to the
///   account as its global configuration ([`commit_as_developer`]);
/// - `tools`: the folder of `ssai` and of the client's program (and the
///   folder it resolves to, when another), and the cross-agent skills store
///   when it exists — named to a client that looks for it only under its
///   home in its `windows_skills` variable, unless the run sets that;
///   `files`: the CA files, the git identity file and the files the client
///   was provisioned with (readable by the developer alone,
///   so the grant on their folder misses them). Each only
///   inside the developer's private folders — the profile, a private root
///   (`Host::private`) — which no other account reads: elsewhere what is
///   there is readable by every account already, and only an administrator
///   could grant one — but for a provisioned file in the project, which is
///   the developer's own to grant wherever the project is.
pub fn prepare(spec: &mut LaunchSpec, agent: Option<&AgentProfile>, host: &Host) -> Result<RunDirs> {
    let mut dirs = RunDirs::default();
    if let Some(agent) = agent {
        let mut defaults: Vec<(String, String)> = Vec::new();
        let mut overridden: Vec<(String, String)> = Vec::new();
        for c in agent.windows_config {
            let var = c.var;
            let given = last(&spec.env, var).map(PathBuf::from);
            if let Some(given) = given.as_deref().filter(|g| !g.is_absolute()) {
                bail!("{var}={} must name an absolute folder under the Windows sandbox", given.display());
            }
            let Some(at) = config_folder(c, given.as_deref(), host.profile, host.appdata, host.copies) else {
                if c.copy.is_some() && host.copies.is_none() {
                    bail!("{var}: the sandbox has no folder for its copy of {} on this computer", c.value);
                }
                bail!("{var}: the folder {} is not known on this computer", c.value);
            };
            let named = (var.to_string(), at.value.to_string_lossy().into_owned());
            match &given {
                None => defaults.push(named),
                // A run naming the developer's folder is handed the copy.
                Some(g) if g != &at.value => overridden.push(named),
                Some(_) => {}
            }
            let folder = in_folder(&at.value, c.granted);
            if at.copy_of.is_some() && let Some(why) = copy_refused(&folder, host) {
                bail!("the Windows sandbox refuses {var}: {why}");
            }
            // Refused before anything is created or seeded there, as the
            // grant would refuse it.
            if let Some(why) = refused_root(&folder.to_string_lossy(), &host.profile.to_string_lossy()) {
                bail!("the Windows sandbox refuses the client's folder {}: {why}", folder.display());
            }
            if at.copy_of.is_some() {
                super::config_copy::forget_if_absent(&folder);
            }
            std::fs::create_dir_all(&folder).with_context(|| format!("create {}", folder.display()))?;
            if let (Some(source), Some(table)) = (at.copy_of, c.copy) {
                dirs.copies.push(Copied { source: in_folder(&source, c.granted), copy: folder.clone(), table, tool: false });
            }
            withhold(c, &folder, &mut dirs)?;
            dirs.state.push(folder);
        }
        spec.env.splice(0..0, defaults);
        spec.env.extend(overridden);
        if let Some(first) = dirs.state.first() {
            for (file, key) in agent.windows_seed {
                seed(&first.join(file), key)?;
            }
        }
    }
    let tool_files = reach_tools(spec, host, &mut dirs)?;
    trust_in_git(spec)?;
    commit_as_developer(spec, host, &mut dirs);
    carry_node_ca(spec, host);
    let found = host
        .own_dir
        .map(Path::to_path_buf)
        .into_iter()
        .chain(host.program.into_iter().flat_map(program_dirs))
        .chain(host.program.into_iter().flat_map(|p| tool_environments(p, host)));
    // The cross-agent skills store, read by every client: the skills CLI
    // keeps a skill installed for several clients there once, and links each
    // client's own skills folder entry to it (a junction the grant on that
    // folder does not follow): a client pointed at its own folder among the
    // developer's reaches the store through those entries. Granted as it is
    // on disk, and only when it exists and lies inside the profile.
    let skills = dunce::canonicalize(host.profile.join(SHARED_SKILLS)).ok().filter(|d| d.is_dir());
    let mine = |p: &Path| under(p, host.profile) || (host.private)(p);
    // A client that looks for the store only under its home (the account's)
    // is handed the granted one by name — the launched client, or one it may
    // run as a tool, which inherits the variable; a run that sets the
    // variable keeps its own value. `skills.paths` is the form every OpenCode
    // major reads (2.x also takes a bare list; 1.x refuses one, and its
    // inline paths replace its files' rather than add to them).
    let store = skills.as_deref().filter(|d| mine(d)).and_then(Path::to_str);
    let mut vars: Vec<&'static str> = Vec::new();
    for var in agent.into_iter().chain(spec.tool_clients.iter().map(|t| t.profile)).filter_map(|a| a.windows_skills) {
        if !vars.contains(&var) {
            vars.push(var);
        }
    }
    if let Some(store) = store {
        for var in vars {
            if last(&spec.env, var).is_some() {
                crate::ui::warn(
                    "",
                    format_args!("{var} is set for this run: the skills in {store} are not added to it"),
                );
            } else {
                let inline = serde_json::json!({ "skills": { "paths": [store] } });
                spec.env.insert(0, (var.to_string(), inline.to_string()));
            }
        }
    }
    for dir in found.chain(skills) {
        if mine(&dir) && !dirs.tools.contains(&dir) {
            dirs.tools.push(dir);
        }
    }
    // Each file as it is on disk (a junction or a short name followed), as
    // the profile and the root are.
    let real = |f: &PathBuf| dunce::canonicalize(f).ok().filter(|r| r.is_file());
    let ca = spec.ca_files.iter().filter_map(real).filter(|f| mine(f));
    // A client file is the canonical path the run resolved: one that now
    // resolves elsewhere (a link swapped in since) is not granted.
    let provisioned = spec
        .client_files
        .iter()
        .chain(&tool_files)
        .filter_map(|f| real(f).filter(|r| r == f))
        .filter(|f| mine(f) || under(f, &spec.project_root));
    for file in ca.chain(provisioned) {
        if !dirs.files.contains(&file) {
            dirs.files.push(file);
        }
    }
    Ok(dirs)
}

/// The cross-agent skills store, below the profile; the Linux sandbox reads
/// the same folder (`profiles::BASE_READ`).
const SHARED_SKILLS: &str = ".agents/skills";

/// The client id whose endpoint [`ocr_env`] carries.
const OCR_CLIENT_ID: &str = "open-code-review";

/// The variables Open Code Review reads its endpoint from when it finds no
/// config file; a run that sets any of them is left to its own.
const OCR_ENDPOINT_VARS: [&str; 4] = ["OCR_LLM_URL", "OCR_LLM_TOKEN", "OCR_LLM_MODEL", "OCR_LLM_PROTOCOL"];

/// Reach each client the agent may run as a tool (`spec.tool_clients`), and
/// return its provisioned files for the grant to give the account to read.
/// Where the run points every variable of the tool's Windows column where the
/// tool's own run would (the launched client's column sets `USERPROFILE` to
/// the developer's profile, as the tool's does), the tool reads its own
/// config there: its folder is granted as a state folder, its files as files.
/// Elsewhere the tool would read the sandbox account's profile, and Open Code
/// Review is handed its endpoint in its variables instead ([`ocr_env`]),
/// unless the run sets one; any other tool is named in a warning.
fn reach_tools(spec: &mut LaunchSpec, host: &Host, dirs: &mut RunDirs) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut carried: Vec<(String, String)> = Vec::new();
    let mut handed: Vec<(String, String)> = Vec::new();
    for tool in &spec.tool_clients {
        let column = tool.profile.windows_config;
        // Where the tool's own run would point each variable ([`config_folder`]).
        let shared: Option<Vec<(&WindowsConfig, ConfigFolder)>> = (!column.is_empty())
            .then(|| {
                column
                    .iter()
                    .map(|c| {
                        // The tool's own folder, named as its own run would
                        // be handed it: the developer's folder of an entry
                        // kept as a copy is the copy, as for the client.
                        let run = PathBuf::from(last(&spec.env, c.var)?);
                        let at = config_folder(c, Some(&run), host.profile, host.appdata, host.copies)?;
                        let own = config_folder(c, None, host.profile, host.appdata, host.copies)?;
                        (at.copy_of.is_some() || same_folder(&run, &own.value)).then_some((c, own))
                    })
                    .collect()
            })
            .flatten();
        let shared = shared.map(|entries| {
            let mut copies = Vec::new();
            let folders: Vec<(&WindowsConfig, PathBuf)> = entries
                .into_iter()
                .map(|(c, at)| {
                    let folder = in_folder(&at.value, c.granted);
                    if let (Some(source), Some(table)) = (at.copy_of, c.copy) {
                        super::config_copy::forget_if_absent(&folder);
                        copies.push(Copied { source: in_folder(&source, c.granted), copy: folder.clone(), table, tool: true });
                    }
                    (c, folder)
                })
                .collect::<Vec<_>>();
            (folders, copies)
        });
        if let Some((entries, copies)) = shared {
            let folders: Vec<PathBuf> = entries.iter().map(|(_, f)| f.clone()).collect();
            // A tool the grant would refuse is left out, never the run.
            let profile = host.profile.to_string_lossy();
            if let Some((folder, why)) =
                folders.iter().find_map(|f| refused_root(&f.to_string_lossy(), &profile).map(|why| (f, why)))
            {
                crate::ui::warn(
                    "",
                    format_args!("{} is not given its folder {}: {why}", tool.client_id, folder.display()),
                );
                continue;
            }
            if let Some(why) = copies.iter().find_map(|c| copy_refused(&c.copy, host)) {
                crate::ui::warn("", format_args!("{} is not given its folder: {why}", tool.client_id));
                continue;
            }
            if let Some((folder, e)) = folders.iter().find_map(|f| std::fs::create_dir_all(f).err().map(|e| (f, e))) {
                crate::ui::warn("", format_args!("{} is not given its folder {}: {e}", tool.client_id, folder.display()));
                continue;
            }
            // A tool's withheld folders are withheld as in its own run.
            if let Some((folder, e)) = entries.iter().find_map(|(c, f)| withhold(c, f, dirs).err().map(|e| (f, e))) {
                crate::ui::warn("", format_args!("{} is not given its folder {}: {e:#}", tool.client_id, folder.display()));
                continue;
            }
            for folder in folders {
                if !dirs.state.contains(&folder) {
                    dirs.state.push(folder);
                }
            }
            for copied in copies {
                // The variable the run set to the developer's folder names
                // the copy, as the tool's own run would.
                if let Some((c, _)) = entries.iter().find(|(_, f)| *f == copied.copy) {
                    handed.push((c.var.to_string(), copied.copy.to_string_lossy().into_owned()));
                }
                if !dirs.copies.iter().any(|c| c.copy == copied.copy) {
                    dirs.copies.push(copied);
                }
            }
            files.extend(tool.files.iter().cloned());
            continue;
        }
        if tool.client_id != OCR_CLIENT_ID {
            crate::ui::warn(
                "",
                format_args!("{} is not given its config under the Windows sandbox for this client", tool.client_id),
            );
            continue;
        }
        if OCR_ENDPOINT_VARS.iter().any(|v| last(&spec.env, v).is_some()) {
            continue;
        }
        let Some(config) = tool.files.first() else { continue };
        match std::fs::read(config).map_err(|e| e.to_string()).and_then(|bytes| ocr_env(&bytes, last(&spec.env, crate::run_keys::KEY_VAR))) {
            Ok(env) => carried.extend(env.into_iter().filter(|(k, _)| last(&spec.env, k).is_none())),
            Err(why) => crate::ui::warn(
                "",
                format_args!(
                    "{}: {} is not the config ssai provisioned ({why}) — Open Code Review is not handed its \
                     endpoint under the Windows sandbox",
                    tool.client_id,
                    config.display()
                ),
            ),
        }
    }
    // Ahead of the run's own variables, as a column's defaults are; a copy
    // handed in place of a folder the run named, after them (the last wins).
    spec.env.splice(0..0, carried);
    spec.env.extend(handed);
    Ok(files)
}

/// Open Code Review's endpoint as the variables it reads when it finds no
/// config file, from the config its template writes: the literal `provider`
/// naming an entry of `custom_providers` that holds a string `url`,
/// `api_key`, `model` and `protocol` (and its `models` list) and nothing
/// else; plus `OCR_NO_UPDATE`. Where its key is asked of `ssai run-key`, the
/// run's (`run_key`) is handed over in its place. Any other provider shape —
/// another command producing the key, a preset provider, the legacy `llm` section, a provider setting
/// the variables cannot carry — is refused with why: carried half, the run
/// would use another endpoint than the file names. The file's other
/// top-level settings (its gateway `mcp_servers`) have no variable form and
/// are not carried: the tool reaches the model, not its MCP servers.
fn ocr_env(config: &[u8], run_key: Option<&str>) -> std::result::Result<Vec<(String, String)>, String> {
    use serde_json::Value;
    let doc: Value = serde_json::from_slice(config).map_err(|e| format!("not JSON: {e}"))?;
    let provider = doc.get("provider").and_then(Value::as_str).ok_or("no `provider` names the endpoint")?;
    let Some(entry) = doc.get("custom_providers").and_then(|p| p.get(provider)).and_then(Value::as_object) else {
        return Err(format!("`{provider}` is not one of its `custom_providers`"));
    };
    if let Some(other) = entry.keys().find(|k| !["url", "api_key", "api_key_cmd", "model", "protocol", "models"].contains(&k.as_str())) {
        return Err(format!("its provider sets `{other}`"));
    }
    let field = |name: &str| {
        entry
            .get(name)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("its provider has no `{name}`"))
    };
    let token = match entry.get("api_key_cmd").and_then(Value::as_str) {
        Some(cmd) if cmd == "ssai run-key open-code-review" || cmd.starts_with("ssai run-key open-code-review --workspace ") => {
            run_key.ok_or("it asks this run for its key, and the run has none")?
        }
        Some(_) => return Err("its provider sets `api_key_cmd`".to_string()),
        None => field("api_key")?,
    };
    let (url, model, protocol) = (field("url")?, field("model")?, field("protocol")?);
    if !["anthropic", "openai", "openai-responses"].contains(&protocol) {
        return Err(format!("its provider speaks `{protocol}`"));
    }
    // Its file names a base its reader completes, its variable the address it
    // posts to (unless it already ends with the messages path): carried as
    // the file would resolve it.
    let url = if protocol == "anthropic" { anthropic_messages_url(url) } else { url.to_string() };
    Ok([
        ("OCR_LLM_URL", url.as_str()),
        ("OCR_LLM_TOKEN", token),
        ("OCR_LLM_MODEL", model),
        ("OCR_LLM_PROTOCOL", protocol),
        ("OCR_NO_UPDATE", "1"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect())
}

/// An Anthropic endpoint as Open Code Review completes the one its config
/// file names: a URL ending with the messages path is kept, one ending with
/// `/v1` gets `/messages`, one with `/v1/` inside it is kept, and any other
/// gets `/v1/messages`.
fn anthropic_messages_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    if trimmed.ends_with("/v1/messages") || (trimmed.contains("/v1/") && !trimmed.ends_with("/v1")) {
        url.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

/// `a` and `b` name the same folder, compared without case and either slash,
/// as Windows compares paths.
fn same_folder(a: &Path, b: &Path) -> bool {
    norm(a) == norm(b)
}

/// The developer's `NODE_EXTRA_CA_CERTS` (the Windows advice for a private
/// CA), which the account's own environment lacks, is carried — additive, so
/// it never replaces a store — when the run's variables set none (a
/// `--ca-file` bundle and a gateway bundle each set it), and its file joins
/// the CA files, granted to read like them when inside the profile.
fn carry_node_ca(spec: &mut LaunchSpec, host: &Host) {
    const VAR: &str = "NODE_EXTRA_CA_CERTS";
    if last(&spec.env, VAR).is_some() {
        return;
    }
    let Some(file) = host.node_ca.and_then(|f| dunce::canonicalize(f).ok()).filter(|f| f.is_file()) else {
        return;
    };
    spec.env.push((VAR.to_string(), file.to_string_lossy().into_owned()));
    if !spec.ca_files.contains(&file) {
        spec.ca_files.push(file);
    }
}

/// The last value the run gives the variable `name`; Windows compares names
/// without case.
fn last<'a>(env: &'a [(String, String)], name: &str) -> Option<&'a str> {
    env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// A value of the profile table's Windows column, from the developer's
/// `profile` and `%APPDATA%`: `~` or `~/…` in the profile, `%APPDATA%/…` in
/// the roaming folder (`None` when it is not known).
fn anchored_in(value: &str, profile: &Path, appdata: Option<&Path>) -> Option<PathBuf> {
    if let Some(rest) = value.strip_prefix("%APPDATA%/") {
        return appdata.map(|base| in_folder(base, rest));
    }
    Some(in_folder(profile, value.trim_start_matches('~')))
}

/// The configuration variables of `agent`'s Windows column as a run sets them
/// when it names none ([`prepare`]): each at its value among the developer's
/// folders, or at its copy ([`config_folder`]). Nothing is created, seeded,
/// refreshed or granted — `ssai sandbox exec` reaches what a run of the
/// client granted; a value not known on this computer is left out.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn config_vars(agent: &AgentProfile, profile: &Path, appdata: Option<&Path>, copies: Option<&Path>) -> Vec<(String, String)> {
    agent
        .windows_config
        .iter()
        .filter_map(|c| {
            config_folder(c, None, profile, appdata, copies).map(|at| (c.var.to_string(), at.value.to_string_lossy().into_owned()))
        })
        .collect()
}

/// Where a run points a column entry's variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigFolder {
    /// The variable's value.
    pub value: PathBuf,
    /// `Some`: `value` is the copy of this folder of the developer's.
    pub copy_of: Option<PathBuf>,
}

/// The folder a run points the variable of the column entry `c` at, `given`
/// the run's own value of it: an entry kept as a copy names its copy in
/// `copies` unless `given` names another folder than the developer's;
/// otherwise `given`, else the entry's value among the developer's folders.
/// `None`: the folder is not known on this computer. The one place the
/// copy's path is made: the run ([`prepare`]) and `ssai sandbox exec`
/// ([`config_vars`]) read it here.
pub(crate) fn config_folder(
    c: &WindowsConfig,
    given: Option<&Path>,
    profile: &Path,
    appdata: Option<&Path>,
    copies: Option<&Path>,
) -> Option<ConfigFolder> {
    let own = anchored_in(c.value, profile, appdata);
    // The developer's folder however it is spelled (a junction, a short
    // name): compared by its real path too.
    let real = |p: &Path| dunce::canonicalize(p).ok();
    let is_own = |g: &Path| {
        own.as_deref().is_some_and(|o| {
            same_folder(g, o)
                || match (real(g), real(o)) {
                    (Some(rg), Some(ro)) => same_folder(&rg, &ro),
                    (Some(rg), None) => same_folder(&rg, o),
                    _ => false,
                }
        })
    };
    if let Some(table) = c.copy
        && given.is_none_or(is_own)
    {
        return Some(ConfigFolder { value: copies?.join(table.folder), copy_of: Some(own?) });
    }
    match given {
        Some(g) => Some(ConfigFolder { value: g.to_path_buf(), copy_of: None }),
        None => own.map(|value| ConfigFolder { value, copy_of: None }),
    }
}

/// The folder the copies of configuration folders are kept in: the CLI's
/// own, in the developer's profile ([`crate::state::config_dir`]).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn copies_dir() -> Result<PathBuf> {
    // By its real path, as the profile is spelled: the grant tells a folder
    // in the profile by its path.
    let dir = crate::state::config_dir()?.join("sandbox");
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    dunce::canonicalize(&dir).with_context(|| format!("resolve {}", dir.display()))
}

/// Why the copy `folder` may not be kept where it is, if it may not: outside
/// the developer's private folders the grant writes no `OWNER RIGHTS` entry
/// ([`super::grants::plan`]), so an agent could close what it makes there to
/// the developer, whose next runs would then start from it — and every
/// account may be able to read the gateway key the copy holds.
fn copy_refused(folder: &Path, host: &Host) -> Option<String> {
    if under(folder, host.profile) || (host.private)(folder) {
        return None;
    }
    Some(format!(
        "its copy of your configuration would be kept in {}, outside your profile, where it is not yours alone. \
         First take the sandbox's access back with `ssai sandbox revoke --all`: only the files kept there say what \
         it was given. Then unset XDG_CONFIG_HOME, or set it (or LOCALAPPDATA) to a folder in your profile. ssai keeps \
         all its files in the new place: sign in (`ssai login`) and set up the sandbox (`ssai sandbox setup`) again. \
         Last, delete the old {}: a copy there can hold your gateway key",
        folder.display(),
        folder.parent().unwrap_or(folder).display()
    ))
}

/// Make each of `c`'s withheld folders under `folder` a real folder of the
/// developer's — one that is a link (left by an agent of an earlier run, or
/// made by hand) is replaced, never followed — and add it to the folders
/// the account is denied whole.
fn withhold(c: &WindowsConfig, folder: &Path, dirs: &mut RunDirs) -> Result<()> {
    for w in c.withheld {
        let withheld = in_folder(folder, w);
        if let Ok(meta) = std::fs::symlink_metadata(&withheld)
            && is_reparse_point(&meta)
        {
            // The link itself, never what it leads to.
            std::fs::remove_dir(&withheld)
                .or_else(|_| std::fs::remove_file(&withheld))
                .with_context(|| format!("remove the link {}", withheld.display()))?;
        }
        std::fs::create_dir_all(&withheld).with_context(|| format!("create {}", withheld.display()))?;
        if !dirs.withheld.contains(&withheld) {
            dirs.withheld.push(withheld);
        }
    }
    Ok(())
}

/// Whether `meta` is a link of any kind: on Windows any reparse point.
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// `rel` (`/`-separated) under `base`.
fn in_folder(base: &Path, rel: &str) -> PathBuf {
    rel.split('/').filter(|p| !p.is_empty()).fold(base.to_path_buf(), |at, p| at.join(p))
}

/// Set the top-level `key` of the JSON file at `path` to `true` when absent,
/// creating the file when absent. A file that is not a JSON object is left
/// as it is, with a warning: it is the client's, and the client then asks
/// its first-run questions itself.
fn seed(path: &Path, key: &str) -> Result<()> {
    let mut doc = match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => {
                crate::ui::warn(
                    "",
                    format_args!("{} is not a JSON object: left as it is, without `{key}`", path.display()),
                );
                return Ok(());
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::Map::new(),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    if doc.contains_key(key) {
        return Ok(());
    }
    doc.insert(key.to_string(), serde_json::Value::Bool(true));
    let text = serde_json::to_vec_pretty(&doc).context("encode the client's first-run state")?;
    // Written beside it and renamed over it: a client reading it meanwhile
    // sees the old file or the new one, never half of one.
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".ssai-tmp");
    let tmp = path.with_file_name(name);
    std::fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))
}

/// Git refuses a repository another account owns ("dubious ownership"):
/// trust the project root, every repository under it (`<root>/*`: a
/// submodule's checkout — git 2.46 and later read the wildcard) and a linked
/// worktree's common git folder for this run, through the `GIT_CONFIG_*`
/// variables — no gitconfig is written for it — appended after the entries the run
/// already sets. The trust is the sandbox account's alone, in a project it
/// may write.
fn trust_in_git(spec: &mut LaunchSpec) -> Result<()> {
    let vars = git_trust_vars(&spec.env, &spec.project_root)?;
    spec.env.extend(vars);
    Ok(())
}

/// The `GIT_CONFIG_*` variables trusting the project at `root` as
/// [`trust_in_git`] says, numbered after the `GIT_CONFIG_COUNT` of `env`
/// (the last one there wins, as in the environment).
pub(super) fn git_trust_vars(env: &[(String, String)], root: &Path) -> Result<Vec<(String, String)>> {
    let project = protect::resolve(root);
    let root = git_path(root);
    let trusted: Vec<String> = std::iter::once(root.clone())
        .chain(project.extra_rw.iter().map(|p| git_path(p)))
        .chain(std::iter::once(format!("{}/*", root.trim_end_matches('/'))))
        .collect();
    let start = match last(env, "GIT_CONFIG_COUNT").map(str::trim) {
        None | Some("") => 0,
        Some(n) => n.parse::<usize>().with_context(|| format!("GIT_CONFIG_COUNT={n:?} is not a count"))?,
    };
    let mut out = Vec::with_capacity(trusted.len() * 2 + 1);
    for (i, dir) in trusted.iter().enumerate() {
        out.push((format!("GIT_CONFIG_KEY_{}", start + i), "safe.directory".to_string()));
        out.push((format!("GIT_CONFIG_VALUE_{}", start + i), dir.clone()));
    }
    out.push(("GIT_CONFIG_COUNT".to_string(), (start + trusted.len()).to_string()));
    Ok(out)
}

/// The account's own global git configuration is empty, so git would make
/// its commits' identity from the account's name and the host's, or refuse
/// to commit: the developer's global identity (`Host::git_identity`) is
/// written to a file in `Host::git_global` and handed to the account as its
/// global configuration (`GIT_CONFIG_GLOBAL`), granted to read — an empty
/// one when they have none, so the account's global configuration is a
/// read-only file for every developer. Global, so every repository's own
/// identity is read over it, as on the host. Nothing when the run names its
/// own global configuration.
///
/// The file is named by its text and never rewritten: a run's agent reads
/// git's configuration again on every command, so another run — another
/// project, another identity — must neither change the file it holds nor
/// replace it (and with it the entry granting it). Not essential to the run:
/// a file that cannot be placed is warned of, and the run goes on without it.
fn commit_as_developer(spec: &mut LaunchSpec, host: &Host, dirs: &mut RunDirs) {
    let Some(dir) = host.git_global else { return };
    if last(&spec.env, "GIT_CONFIG_GLOBAL").is_some() {
        return;
    }
    match host.git_identity {
        [] => crate::ui::warn(
            "",
            "your global git configuration sets no user.name or user.email: where the repository sets none either, git makes the agent's identity up from the sandbox account and this computer, or refuses to commit",
        ),
        [(key, _)] => crate::ui::warn(
            "",
            format_args!("your global git configuration sets {key} alone: git makes up the other from the sandbox account and this computer"),
        ),
        _ => {}
    }
    if !(under(dir, host.profile) || (host.private)(dir)) {
        crate::ui::warn(
            "",
            format_args!(
                "{} is outside your profile, where the sandbox account is not granted it: the agent commits under the account's own git identity",
                dir.display()
            ),
        );
        return;
    }
    let placed = place_named(dir, "gitconfig", crate::sandbox::git_identity::config_text(host.git_identity).as_bytes())
        .and_then(|f| dunce::canonicalize(&f).with_context(|| format!("resolve {}", f.display())));
    let real = match placed {
        Ok(file) => file,
        Err(e) => {
            crate::ui::warn("", format_args!("{e:#}: the agent commits under the sandbox account's git identity"));
            return;
        }
    };
    // Only inside the developer's private folders, as every other file of
    // the run is granted.
    if !(under(&real, host.profile) || (host.private)(&real)) {
        crate::ui::warn(
            "",
            format_args!(
                "{} is outside your profile, where the sandbox account is not granted it: the agent commits under the account's own git identity",
                real.display()
            ),
        );
        return;
    }
    spec.env.push(("GIT_CONFIG_GLOBAL".to_string(), real.to_string_lossy().into_owned()));
    if !dirs.files.contains(&real) {
        dirs.files.push(real);
    }
}

/// The file in `dir` named by `bytes` (`<sha>.<ext>`) and holding them,
/// placed when absent: written aside and hard-linked into place, which fails
/// rather than replace a file another run placed first — a replaced file
/// would lose the read entry that run granted on it, while it reads on. One
/// found holding anything else (a write cut short) is refused, never used.
pub(in crate::sandbox) fn place_named(dir: &Path, ext: &str, bytes: &[u8]) -> Result<PathBuf> {
    use sha2::Digest as _;
    let name = hex::encode(&sha2::Sha256::digest(bytes)[..12]);
    let file = dir.join(format!("{name}.{ext}"));
    if !file.is_file() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let part = dir.join(format!("{name}.{}.part", std::process::id()));
        let placed = std::fs::write(&part, bytes).and_then(|()| std::fs::hard_link(&part, &file));
        let _ = std::fs::remove_file(&part);
        if let Err(e) = placed
            && !file.is_file()
        {
            return Err(e).with_context(|| format!("write {}", file.display()));
        }
    }
    let held = std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;
    if held != bytes {
        bail!("{} does not hold what its name says (remove it)", file.display());
    }
    Ok(file)
}

/// A folder as git writes it, which is what `safe.directory` is compared
/// with: forward slashes, no `\\?\` prefix.
fn git_path(p: &Path) -> String {
    let text = p.to_string_lossy();
    let text = match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => text.trim_prefix(r"\\?\").to_string(),
    };
    text.replace('\\', "/")
}

/// The folder of the client's program, and the folder it resolves to when
/// that is another (a link).
fn program_dirs(program: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = program.parent().map(Path::to_path_buf).into_iter().collect();
    if let Some(real) = dunce::canonicalize(program).ok().and_then(|p| p.parent().map(Path::to_path_buf))
        && !out.contains(&real)
    {
        out.push(real);
    }
    out
}

/// The Python environments a launcher in `~/.local/bin` (where uv and pipx
/// put theirs) starts the client from: uv's (`%APPDATA%\uv\tools\<tool>`) and pipx's
/// (`~\pipx\venvs\<tool>`, `~\.local\pipx\venvs\<tool>`) environment
/// whose `Scripts` folder holds a program of the same name, and the Python
/// its `pyvenv.cfg` names as `home` — what the launcher runs, which the
/// program's folder alone does not reach.
fn tool_environments(program: &Path, host: &Host) -> Vec<PathBuf> {
    // Only a launcher in the folder both put theirs in: a program found
    // elsewhere (`python`, a tool's own `Scripts`) names no one environment.
    let launchers = host.profile.join(".local").join("bin");
    let in_launchers = program.parent().is_some_and(|dir| {
        norm(dir) == norm(&launchers)
    });
    let Some(name) = program.file_name().filter(|_| in_launchers) else { return Vec::new() };
    let roots = host
        .appdata
        .map(|a| a.join("uv").join("tools"))
        .into_iter()
        .chain([host.profile.join("pipx").join("venvs"), host.profile.join(".local").join("pipx").join("venvs")]);
    let mut out = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else { continue };
        for env in entries.filter_map(|e| e.ok()).map(|e| e.path()) {
            if !env.join("Scripts").join(name).is_file() {
                continue;
            }
            let home = std::fs::read_to_string(env.join("pyvenv.cfg")).ok().and_then(|cfg| {
                cfg.lines().find_map(|l| {
                    let (k, v) = l.split_once('=')?;
                    (k.trim() == "home").then(|| PathBuf::from(v.trim()))
                })
            });
            out.push(env);
            // As it is on disk (`..`, a junction or a short name followed), as
            // the profile is, so the caller's inside-the-profile check holds;
            // and only a folder holding the interpreter: the file is the
            // developer's, but a `home` naming a broad folder must not widen
            // the grant.
            let home = home.filter(|h| h.is_absolute()).and_then(|h| dunce::canonicalize(h).ok());
            out.extend(home.filter(|h| h.join("python.exe").is_file()));
        }
    }
    out
}

/// `path` is inside the folder `profile`, compared without case and either
/// slash, as Windows compares paths.
/// A path as Windows compares paths: either slash, no trailing one, no case.
fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase()
}

fn under(path: &Path, profile: &Path) -> bool {
    let profile = norm(profile);
    !profile.is_empty() && norm(path).starts_with(&format!("{profile}/"))
}

#[cfg(test)]
#[path = "prepare_tests.rs"]
mod tests;
