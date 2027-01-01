//! What OpenCode's other configs do to a provisioned OpenCode client.
//!
//! OpenCode 2 reads a chain of config documents ([`load_order`]). The earliest
//! loaded with a `provider.use` statement matching a provider decides it, so a
//! user-level `deny` cannot be lifted by a project `allow`, and a repository's
//! root `opencode.json` outranks its `.opencode/` (a V1 `enabled_providers` /
//! `disabled_providers` list, `experimental.policies` and the top-level
//! `policies` load as such statements, in that order). Settings go the other
//! way: the latest-loaded document wins. A per-agent model
//! (`agents.<id>.model`, V1 `agent.<id>.model`, a Markdown agent's `model`)
//! beats the default `model`, which every agent without one of its own runs
//! on. Each sends plain `opencode` to another provider while the provisioned
//! file looks right. In a project, `ssai run opencode` points OpenCode's user
//! config dir at the project's config dir
//! ([`crate::sandbox::profiles::project_config_dir`]), which changes the
//! chain, so each launch is decided on its own. `provision` and `status`
//! judge a global client as launched from home, its launch directory being
//! unknown to them; every `ssai run` judges the one launch it starts
//! ([`at_launch`]), from where it starts — under `--sandbox docker` inside the
//! container, whose home is a volume the host does not read. Every provisioned form pins the built-in agents itself,
//! and denies OpenCode's own hosted provider.
//!
//! This module only reads and reports; it never writes a config.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// OpenCode's own hosted provider. With no credential it serves its zero-cost
/// models under a public key, so they are offered beside the gateway's and a
/// request to one never reaches the gateway. Every provisioned form denies it.
const HOSTED_PROVIDER: &str = "opencode";

/// The file names OpenCode reads in a config directory, in the order it loads them.
const CONFIG_NAMES: [&str; 2] = ["opencode.json", "opencode.jsonc"];

/// The folders of a config dir holding Markdown agents, in the order OpenCode
/// scans them: each group's files sorted together, the first group searched at
/// any depth, the second only at its top.
const AGENT_FOLDERS: [(&[&str], bool); 2] = [(&["agent", "agents"], true), (&["mode", "modes"], false)];

/// How deep an agent folder is searched: a bound on a symlink loop.
const AGENT_DEPTH: usize = 8;

/// Folders an agent search never enters, as OpenCode's scan does not.
const AGENT_SKIPPED: [&str; 5] = ["node_modules", ".git", ".venv", "venv", "__pycache__"];

/// How many entries one config dir's agent search reads at most: the
/// container's init reads a home the agent writes, and a folder holding
/// thousands of files must not keep the run from starting.
const AGENT_ENTRIES: usize = 1_000;

/// The largest config document read: a bigger one is read as missing.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The launch every warning names when there is only one: plain `opencode`.
const PLAIN: &str = "`opencode`";

/// A config document OpenCode loads: a config file, or a Markdown agent named
/// `agent`, read as `{ "agents": { <agent>: <its front matter> } }`.
#[derive(Debug, Clone, PartialEq)]
struct Source {
    path: PathBuf,
    agent: Option<String>,
    /// A config dir whose agent search stopped at [`AGENT_ENTRIES`]: `path`
    /// is the dir, and the agents past the cut are not judged.
    cut: bool,
}

/// A config document OpenCode loads, with its contents.
type Document = (PathBuf, Value);

/// What each launch loads: `plain` (named `single` when it is the only one) and,
/// when `ssai run opencode` loads other documents, `run`.
struct Launches<'a> {
    plain: &'a [Document],
    run: Option<&'a [Document]>,
    single: &'a str,
}

/// The directory OpenCode reads its user config from, in an environment `var`
/// reads: `$OPENCODE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/opencode`, else
/// `<home>/.config/opencode`; a relative value is taken from `cwd`, where
/// OpenCode starts.
pub fn config_dir_in(var: &dyn Fn(&str) -> Option<String>, home: &Path, cwd: &Path) -> PathBuf {
    let var = |k: &str| var(k).filter(|v| !v.is_empty()).map(|v| cwd.join(v));
    var("OPENCODE_CONFIG_DIR")
        .or_else(|| var("XDG_CONFIG_HOME").map(|x| x.join("opencode")))
        .unwrap_or_else(|| home.join(".config").join("opencode"))
}

/// Where [`conflicts`] judges from: the home directory, the working directory
/// and the environment.
struct Host<'a> {
    home: PathBuf,
    cwd: PathBuf,
    var: &'a dyn Fn(&str) -> Option<String>,
}

/// The directory plain `opencode` reads its user config from on `host`
/// ([`config_dir_in`]). An `$OPENCODE_CONFIG_DIR` naming `run_dir` is the one
/// `ssai run` set — this is a shell inside the run — so it is passed over.
fn user_config_dir(host: &Host, run_dir: Option<&Path>) -> PathBuf {
    let var = |k: &str| {
        (host.var)(k)
            .filter(|v| !(k == "OPENCODE_CONFIG_DIR" && run_dir.is_some_and(|r| crate::state::same_file(&host.cwd.join(v), r))))
    };
    config_dir_in(&var, &host.home, &host.cwd)
}

/// The provider key a provisioned OpenCode config registers the gateway under:
/// the `<key>` of its first owned `/providers/<key>/…` path.
pub fn provider_key(owned_paths: &[&str]) -> Option<String> {
    owned_paths.iter().find_map(|p| {
        let rest = p.strip_prefix("/providers/")?;
        let key = rest.split('/').next()?;
        (!key.is_empty()).then(|| key.to_string())
    })
}

/// One thing another OpenCode config does to the provisioned one. `overrides`
/// is set when it takes the provisioned config's effect away (a provider rule
/// that denies the gateway or allows the hosted provider, an agent pinned
/// elsewhere, a default model elsewhere) — what `status` reports in place of
/// `ok`; an unreadable file is reported, not called an override.
pub struct Conflict {
    pub text: String,
    pub overrides: bool,
}

/// Warnings for `provider` from every config document OpenCode loads, each
/// naming its file. Empty when nothing outranks the provisioned config.
/// `provisioned` is the file the provisioning wrote, `project` the canonical
/// root of the project whose record it is (`None` for a global provisioning).
/// In a project an agent the provisioned file pins itself is not reported from
/// a document loaded before it, which it outranks; a global provisioning's own
/// statements are still checked — a deny the user wrote there blocks the
/// provider all the same. A global provisioning's launch directory is unknown:
/// it is read as one under home.
pub fn conflicts(provider: &str, provisioned: Option<&Path>, project: Option<&Path>) -> Vec<Conflict> {
    let Ok(home) = crate::state::home_dir() else { return Vec::new() };
    let cwd = std::env::current_dir().unwrap_or_else(|_| home.clone());
    let var = |k: &str| std::env::var(k).ok();
    conflicts_in(&Host { home, cwd, var: &var }, provider, provisioned, project)
}

/// [`conflicts`] on `host`.
fn conflicts_in(host: &Host, provider: &str, recorded: Option<&Path>, project: Option<&Path>) -> Vec<Conflict> {
    let provisioned = recorded.map(canonical);
    let provisioned = provisioned.as_deref();
    let global = project.is_none();
    // The recorded path, as `ssai run` reads it: a linked config's own folder
    // is not the one the run hands OpenCode.
    let run_dir = recorded
        .zip(project)
        .and_then(|(p, root)| crate::sandbox::profiles::project_config_dir(p, root));
    let user_dir = user_config_dir(host, run_dir.as_deref());
    let start = project.unwrap_or(&host.home);
    let plain_order = load_order(&user_dir, Some(start));
    let run_order = run_dir.as_deref().map(|d| load_order(d, Some(start)));
    let plain = read_documents(&plain_order);
    let run = run_order.as_deref().map(read_documents);
    let launches = Launches { plain: &plain, run: run.as_deref(), single: PLAIN };

    let mut out = Vec::new();
    // OpenCode reads its user config from where `$OPENCODE_CONFIG_DIR` /
    // `$XDG_CONFIG_HOME` point: a global provisioning recorded in another
    // folder is a file it does not load. The recorded path's folder, not the
    // resolved file's: a config linked from a dotfiles repository is still
    // written in the config folder.
    if global
        && let Some(p) = recorded
        && let Some(dir) = p.parent()
        && !crate::state::same_file(dir, &user_dir)
    {
        out.push(Conflict {
            text: format!(
                "OpenCode reads its user config from {}, not {} — set OPENCODE_CONFIG_DIR / XDG_CONFIG_HOME \
                 accordingly, or copy the gateway entries there.",
                user_dir.display(),
                p.display()
            ),
            overrides: true,
        });
    }
    let over = if global { "the provisioned config" } else { "this project's config" };
    let order: Vec<&Source> = plain_order.iter().chain(run_order.iter().flatten()).collect();
    out.extend(judge(&order, provider, provisioned, global, over, &launches));
    out
}

/// [`conflicts`] for the one launch `ssai run` starts, judged where it reads
/// what the client will load: by `ssai run` itself ([`at_launch_here`]), or,
/// under `--sandbox docker`, by `ssai __opencode-check`, which the container's
/// init starts as the agent. `user_dir` is the config dir the client's
/// environment names, `cwd` where it starts, `provisioned` the provisioned
/// config's place there, `global` whether it is a global provisioning, whose
/// own pins are judged too.
pub fn at_launch(provider: &str, provisioned: &Path, global: bool, user_dir: &Path, cwd: &Path) -> Vec<String> {
    judge_launch(provider, provisioned, global, false, user_dir, cwd)
}

/// [`at_launch`] for a provisioned config OpenCode is given inline
/// (`OPENCODE_CONFIG_CONTENT`, the docker sandbox's layer): read from
/// `provisioned`, judged as the document it loads last.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub fn at_launch_inline(provider: &str, provisioned: &Path, global: bool, user_dir: &Path, cwd: &Path) -> Vec<String> {
    judge_launch(provider, provisioned, global, true, user_dir, cwd)
}

fn judge_launch(provider: &str, provisioned: &Path, global: bool, inline: bool, user_dir: &Path, cwd: &Path) -> Vec<String> {
    let provisioned = &canonical(provisioned);
    let mut order = load_order(user_dir, Some(cwd));
    if inline {
        order.push(Source { path: provisioned.clone(), agent: None, cut: false });
    }
    let documents = read_documents(&order);
    let launches = Launches { plain: &documents, run: None, single: "this run" };
    let mut out = Vec::new();
    if !inline && !order.iter().any(|s| s.path.is_file() && canonical(&s.path) == *provisioned) {
        out.push(format!(
            "OpenCode does not load the provisioned config {} in this run: it reads its user config from {} \
             and starts in {} — this run may not use the gateway.",
            provisioned.display(),
            user_dir.display(),
            cwd.display()
        ));
    }
    let order: Vec<&Source> = order.iter().collect();
    out.extend(judge(&order, provider, Some(provisioned), global, "the provisioned config", &launches).into_iter().map(|c| c.text));
    out
}

/// [`at_launch`] for a client `ssai run` starts here, as this user, in `cwd`:
/// `env` holds the variables the run sets over this process's own.
pub fn at_launch_here(launch: &crate::sandbox::OpencodeLaunch, env: &[(String, String)], cwd: &Path) -> Vec<String> {
    let Ok(home) = crate::state::home_dir() else { return Vec::new() };
    let var = |k: &str| env.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()).or_else(|| std::env::var(k).ok());
    let user_dir = config_dir_in(&var, &home, cwd);
    at_launch(&launch.provider, &launch.config, launch.global, &user_dir, cwd)
}

/// The warnings for the documents `order` loads under `launches`: each file's
/// own (once per resolved file; a project's provisioned file's pins are not
/// reported, a global provisioning's are), then what the chain decides.
fn judge(order: &[&Source], provider: &str, provisioned: Option<&Path>, global: bool, over: &str, launches: &Launches) -> Vec<Conflict> {
    let mut out = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for source in order {
        if source.cut {
            let dir = canonical(&source.path);
            if seen.contains(&dir) {
                continue;
            }
            seen.push(dir);
            out.push(Conflict {
                text: format!(
                    "OpenCode's agent folders in {} hold more than {AGENT_ENTRIES} entries, so the agents past them \
                     are not checked here.",
                    source.path.display()
                ),
                overrides: false,
            });
            continue;
        }
        if !source.path.is_file() {
            continue;
        }
        let file = canonical(&source.path);
        if seen.contains(&file) {
            continue;
        }
        let skip = provisioned.filter(|_| !global) == Some(file.as_path());
        out.extend(source_conflicts(source, &file, skip, provider, over, launches));
        seen.push(file);
    }
    let provisioned_config = provisioned.and_then(|p| parsed(launches, p).cloned().or_else(|| read_config(p, None).ok()));
    out.extend(launch_conflicts(provider, provisioned, provisioned_config.as_ref(), launches));
    out
}

/// The contents `launches` read for the resolved file `file`.
fn parsed<'a>(launches: &Launches<'a>, file: &Path) -> Option<&'a Value> {
    launches.plain.iter().chain(launches.run.into_iter().flatten()).find(|(p, _)| p == file).map(|(_, c)| c)
}

/// What one loaded document, at resolved path `file`, does on its own: a
/// config file that does not parse, or agents it pins to another provider
/// under each launch (none when `skip`: the provisioned file, in a project).
fn source_conflicts(source: &Source, file: &Path, skip: bool, provider: &str, over: &str, launches: &Launches) -> Vec<Conflict> {
    let shown = source.path.display();
    let Some(config) = parsed(launches, file) else {
        let too_big = std::fs::metadata(&source.path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES);
        let unreadable = open_unblocked(&source.path).is_err();
        let text = if too_big {
            format!("OpenCode's config {shown} is larger than 1 MiB, so what it decides is not checked here.")
        } else if unreadable {
            format!("OpenCode's config {shown} cannot be read here, so what it decides is not checked.")
        } else {
            format!("OpenCode's config {shown} is not valid JSON — OpenCode may refuse to start.")
        };
        return vec![Conflict { text, overrides: false }];
    };
    if skip {
        return Vec::new();
    }
    // A pin matters to the launches that load its file, each with its own rules.
    let pinned = |documents: &[Document]| pinned_under(config, provider, documents, file);
    pins_warnings(&shown.to_string(), over, launches.single, pinned(launches.plain), launches.run.map(pinned))
        .into_iter()
        .map(|text| Conflict { text, overrides: true })
        .collect()
}

/// What the chain decides as a whole: a deny of the gateway, an allow of the
/// hosted provider the provisioned config denies, a default model elsewhere.
fn launch_conflicts(provider: &str, provisioned: Option<&Path>, provisioned_config: Option<&Value>, launches: &Launches) -> Vec<Conflict> {
    let hosted = provisioned_config.is_some_and(states_hosted_deny).then(|| hosted_allowed(launches));
    gateway_denied(launches, provider)
        .into_iter()
        .chain(hosted.into_iter().flatten())
        .chain(default_model_elsewhere(launches, provider, provisioned))
        .map(|text| Conflict { text, overrides: true })
        .collect()
}

/// The config documents OpenCode loads, in its load order, with `user_dir` as
/// its user config dir and `start` as its working directory: the user config
/// dir, then each directory's own files from the filesystem root down to
/// `start`, then each directory's `.opencode/` in the same order; a config dir
/// (the user's, a `.opencode/`) adds its Markdown agents right after its files.
/// The user config dir is not read a second time through the walk, and
/// `~/.opencode` is loaded only from a directory under home. A machine-wide
/// managed policy and a config passed in the environment are not read here,
/// nor a config below `start`, which only a launch from that directory loads.
fn load_order(user_dir: &Path, start: Option<&Path>) -> Vec<Source> {
    let files = |dir: &Path| CONFIG_NAMES.map(|name| Source { path: dir.join(name), agent: None, cut: false }).to_vec();
    let config_dir = |dir: &Path| {
        let mut out = files(dir);
        out.extend(markdown_agents(dir));
        out
    };
    let mut walked: Vec<&Path> = start.map(|s| s.ancestors().collect()).unwrap_or_default();
    walked.reverse();
    let is_user_dir = |dir: &Path| crate::state::same_file(dir, user_dir);
    let own = walked.iter().filter(|d| !is_user_dir(d)).flat_map(|d| files(d));
    let dot_dirs = walked.iter().map(|d| d.join(".opencode")).filter(|d| !is_user_dir(d));
    config_dir(user_dir).into_iter().chain(own).chain(dot_dirs.flat_map(|d| config_dir(&d))).collect()
}

/// The Markdown agents of config dir `dir`, in OpenCode's order, each named by
/// its path under its folder without `.md` (`agents/review/deep.md` is
/// `review/deep`).
fn markdown_agents(dir: &Path) -> Vec<Source> {
    let mut out = Vec::new();
    let mut walk = Walk { budget: AGENT_ENTRIES, visited: Vec::new(), cut: false };
    for (folders, deep) in AGENT_FOLDERS {
        let mut found = Vec::new();
        for folder in folders {
            find_markdown(&dir.join(folder), if deep { AGENT_DEPTH } else { 0 }, &mut walk, &mut found);
        }
        found.sort_by_cached_key(|p| p.to_string_lossy().into_owned());
        out.extend(found.into_iter().filter_map(|path| {
            let mut parts = path.strip_prefix(dir).ok()?.components();
            parts.next();
            let name = parts.as_path().with_extension("").to_string_lossy().replace('\\', "/");
            Some(Source { path, agent: Some(name), cut: false })
        }));
    }
    if walk.cut {
        out.push(Source { path: dir.to_path_buf(), agent: None, cut: true });
    }
    out
}

/// What one agent search has left to read, and the folders it has read (by
/// resolved path: a link back to one is not read again).
struct Walk {
    budget: usize,
    visited: Vec<PathBuf>,
    /// An entry was left unread when the budget ran out.
    cut: bool,
}

/// Every `.md` file under `dir`, `depth` folders down, each folder read once.
fn find_markdown(dir: &Path, depth: usize, walk: &mut Walk, out: &mut Vec<PathBuf>) {
    let Ok(real) = dunce::canonicalize(dir) else { return };
    if walk.visited.contains(&real) {
        return;
    }
    walk.visited.push(real);
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if walk.budget == 0 {
            walk.cut = true;
            return;
        }
        walk.budget -= 1;
        let path = entry.path();
        if path.is_dir() {
            let skipped = path.file_name().is_some_and(|n| AGENT_SKIPPED.iter().any(|s| n == *s));
            if depth > 0 && !skipped {
                find_markdown(&path, depth - 1, walk, out);
            }
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

/// The sources of `order` that exist and parse, each at its resolved path,
/// with its contents. A file
/// that does not parse is skipped here; [`conflicts`] reports it on its own.
fn read_documents(order: &[Source]) -> Vec<Document> {
    order
        .iter()
        .filter_map(|s| Some((canonical(&s.path), read_config(&s.path, s.agent.as_deref()).ok()?)))
        .collect()
}

/// `path` resolved, so documents compare by `==` (one lookup per document,
/// never one per comparison); as it is when it does not resolve.
pub fn canonical(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// A source's contents: a config file parsed as JSONC; a Markdown agent as
/// `{ "agents": { <agent>: <its front matter> } }`, the front matter empty when
/// the file has none OpenCode reads (it skips such a file).
fn read_config(path: &Path, agent: Option<&str>) -> Result<Value, ()> {
    let Some(name) = agent else {
        let text = read_small(path).ok_or(())?;
        return crate::writer::json::parse_jsonc(&text).map_err(|_| ());
    };
    let front = read_small(path).and_then(|t| front_matter(&t)).unwrap_or_else(|| json!({}));
    Ok(json!({ "agents": { name: front } }))
}

/// A regular file's text, up to [`MAX_CONFIG_BYTES`]: never a FIFO or a device
/// (the container's init reads a home the agent writes, and must not block).
fn read_small(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = open_unblocked(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES).read_to_string(&mut text).ok()?;
    Some(text)
}

/// `path` opened for reading, never waiting: opening a FIFO for reading
/// blocks until a writer comes, and opening a terminal could make it the
/// reader's controlling one — neither with these flags.
fn open_unblocked(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | libc::O_NOCTTY);
    options.open(path)
}

/// A Markdown file's YAML front matter (`---` lines around it, at the top), as
/// an object.
/// The block ends at the first `\n---`, as gray-matter (OpenCode's parser)
/// finds it; YAML that does not parse is read again as OpenCode retries it
/// ([`block_scalar_values`]).
fn front_matter(text: &str) -> Option<Value> {
    let rest = text.strip_prefix("---")?;
    let rest = rest.strip_prefix("\r\n").or_else(|| rest.strip_prefix('\n'))?;
    let end = rest.find("\n---")?;
    let yaml = rest[..end].trim_suffix('\r');
    let parse = |y: &str| yaml_serde::from_str::<Value>(y).ok().filter(Value::is_object);
    parse(yaml).or_else(|| parse(&block_scalar_values(yaml)))
}

/// OpenCode's retry of front matter that does not parse (`ConfigMarkdown.sanitize`
/// in its core package): a top-level `key: value` line whose plain value holds a
/// `:` (or starts with `[`/`{` and goes on after its close) becomes a block
/// scalar, so other agents' unquoted values still load. Keep in step with it.
fn block_scalar_values(yaml: &str) -> String {
    let out: Vec<String> = yaml
        .split('\n')
        .map(|l| l.trim_suffix('\r'))
        .map(|line| {
            let keep = line.to_string();
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() || line.starts_with(char::is_whitespace) {
                return keep;
            }
            let Some((key, value)) = line.split_once(':') else { return keep };
            let key = key.trim_end();
            let is_key = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            let value = value.trim();
            if !is_key || value.is_empty() || matches!(value, ">" | "|") || value.starts_with(['"', '\'']) {
                return keep;
            }
            // `[…] text` / `{…} text`: a flow collection with text after it.
            let tagged = value.starts_with(['[', '{'])
                && value.match_indices([']', '}']).any(|(i, _)| i > 0 && !value[i + 1..].trim_start().is_empty());
            if !value.contains(':') && !tagged {
                return keep;
            }
            format!("{key}: |-\n  {value}")
        })
        .collect();
    out.join("\n")
}

/// What OpenCode decides for `provider` over `documents` in load order, and the
/// file that decided: the earliest-loaded document with a matching statement,
/// where that document's last match wins. `None` when nothing matches, which
/// allows.
fn decide<'a>(documents: &'a [Document], provider: &str) -> Option<(bool, &'a Path)> {
    documents.iter().find_map(|(path, config)| Some((last_decision(config, provider)?, path.as_path())))
}

/// Whether `documents` leave `provider` usable.
fn decided_allowed(documents: &[Document], provider: &str) -> bool {
    decide(documents, provider).is_none_or(|(allowed, _)| allowed)
}

/// A provisioned OpenCode client's gateway provider key and its main config —
/// `None` for any other client, or one whose config registers no gateway provider.
pub fn gateway_of(client: &crate::state::ManagedClient) -> Option<(String, PathBuf)> {
    if client.client_id != "opencode" {
        return None;
    }
    let file = client.files.first()?;
    let owned: Vec<&str> = file.owned.iter().map(|o| o.path.as_str()).collect();
    Some((provider_key(&owned)?, crate::state::expand_tilde(&file.path).ok()?))
}

/// [`conflicts`] for a provisioned client record — empty for any client but
/// OpenCode, or one whose config registers no gateway provider. `project` is
/// the root of the project whose manifest holds the record, `None` for the
/// global one.
pub fn for_managed(client: &crate::state::ManagedClient, project: Option<&Path>) -> Vec<Conflict> {
    let Some((provider, provisioned)) = gateway_of(client) else { return Vec::new() };
    conflicts(&provider, Some(&provisioned), project.map(canonical).as_deref())
}

/// Every agent a config gives a model of its own.
fn pinned_agents(config: &Value) -> Vec<String> {
    ["agents", "agent"]
        .iter()
        .filter_map(|k| config.get(*k).and_then(Value::as_object))
        .flat_map(|m| m.iter().filter(|(_, a)| a.get("model").is_some()).map(|(id, _)| id.clone()))
        .collect()
}

/// The agents `config`, the document at `file` (resolved, as the documents' paths are), takes off `provider` under the
/// launch loading `documents`: nothing if that launch does not load it. An agent
/// a later-loaded document also pins is left out, since the latest-loaded pin
/// wins, and a pin to a provider that launch denies runs on the default model.
fn pinned_under(config: &Value, provider: &str, documents: &[Document], file: &Path) -> Vec<String> {
    let Some(at) = documents.iter().position(|(p, _)| p == file) else {
        return Vec::new();
    };
    let pinned = agents_pinned_elsewhere(config, provider, &|pinned| decided_allowed(documents, pinned));
    if pinned.is_empty() {
        return pinned;
    }
    let later: Vec<String> = documents[at + 1..].iter().flat_map(|(_, later)| pinned_agents(later)).collect();
    pinned.into_iter().filter(|agent| !later.contains(agent)).collect()
}

/// The warnings for a file's pins under each launch, `run` being `Some` when
/// `ssai run opencode` loads other documents than plain `opencode`; `single`
/// names the launch when there is only one, `over` the config they outrank.
fn pins_warnings(file: &str, over: &str, single: &str, plain: Vec<String>, run: Option<Vec<String>>) -> Vec<String> {
    let warning = |agents: &[String], launches: &str, note: &str| {
        format!(
            "OpenCode's config {file} pins agent(s) {} to another provider's model, which outranks {over} — \
             under {launches} they run there{note}.",
            agents.join(", ")
        )
    };
    let Some(run) = run else {
        return if plain.is_empty() { Vec::new() } else { vec![warning(&plain, single, "")] };
    };
    if plain == run {
        return if plain.is_empty() {
            Vec::new()
        } else {
            vec![warning(&plain, "plain `opencode` and `ssai run opencode`", "")]
        };
    }
    let mut out = Vec::new();
    if !plain.is_empty() {
        let note = if run.is_empty() { " (`ssai run opencode` is unaffected)" } else { "" };
        out.push(warning(&plain, "plain `opencode`", note));
    }
    if !run.is_empty() {
        out.push(warning(&run, "`ssai run opencode`", ""));
    }
    out
}

/// Whether a provisioned config carries the hosted-provider deny. An admin can
/// edit it out of the client profile, and then a user's allow takes nothing away.
fn states_hosted_deny(provisioned: &Value) -> bool {
    policy_statements(provisioned).any(|statement| {
        let field = |k: &str| statement.get(k).and_then(Value::as_str);
        field("action") == Some("provider.use")
            && field("resource") == Some(HOSTED_PROVIDER)
            && field("effect") == Some("deny")
    })
}

/// The warnings for a document that decides to allow the hosted provider, which
/// takes the provisioned deny away.
fn hosted_allowed(launches: &Launches) -> Vec<String> {
    let decided_by = |documents: &[Document]| allowed_by(documents, HOSTED_PROVIDER, true);
    launch_warnings(launches, &decided_by, &|file, launches, note| {
        format!(
            "OpenCode's config {file} allows its own hosted provider `{HOSTED_PROVIDER}`, and no config outranking \
             that file denies it — its models are on offer under {launches}, and a request to one bypasses the \
             gateway{note}. To hide it, remove that statement or end that file's last list of provider rules (its \
             `policies` when it has one, else experimental.policies) with: \
             {{ \"action\": \"provider.use\", \"resource\": \"{HOSTED_PROVIDER}\", \"effect\": \"deny\" }}."
        )
    })
}

/// The warnings for a document that decides to deny the gateway's provider.
fn gateway_denied(launches: &Launches, provider: &str) -> Vec<String> {
    let decided_by = |documents: &[Document]| allowed_by(documents, provider, false);
    launch_warnings(launches, &decided_by, &|file, launches, note| {
        format!(
            "OpenCode's config {file} denies provider `{provider}`, and no config outranking that file allows it — \
             {launches} will not use the gateway{note}. To allow it, end that file's last list of provider \
             rules (its `policies` when it has one, else experimental.policies) with: {{ \"action\": \"provider.use\", \
             \"resource\": \"{provider}\", \"effect\": \"allow\" }} — then run `opencode service restart`."
        )
    })
}

/// The file whose decision for `provider` is `effect`, if one decides.
fn allowed_by(documents: &[Document], provider: &str, effect: bool) -> Option<PathBuf> {
    decide(documents, provider).and_then(|(d, file)| (d == effect).then(|| file.to_path_buf()))
}

/// The warnings for a default `model` on another usable provider set by a
/// document loaded after the provisioned one: every agent without a model of
/// its own runs there (the built-in agents keep the pins the provisioning gave
/// them).
fn default_model_elsewhere(launches: &Launches, provider: &str, provisioned: Option<&Path>) -> Vec<String> {
    let decided_by = |documents: &[Document]| {
        let (path, config) = documents.iter().rev().find(|(_, c)| c.get("model").is_some())?;
        let to = model_provider(config.get("model")?)?;
        let ours = provisioned == Some(path.as_path());
        (to != provider && !ours && decided_allowed(documents, &to)).then(|| path.clone())
    };
    launch_warnings(launches, &decided_by, &|file, launches, note| {
        format!(
            "OpenCode's config {file} sets the default `model` to another provider's, and no config loaded after \
             it sets one — under {launches} an agent with no model of its own (one you add without a `model`) \
             runs there{note}. Remove that `model`, or point it at provider `{provider}`."
        )
    })
}

/// One warning per file `decided_by` names for a launch. Each launch is
/// decided on its own, since a file can decide under one and not the other.
/// `warning` gets the file, the launches it reaches, and a note for a launch it
/// leaves alone.
fn launch_warnings(
    launches: &Launches,
    decided_by: &dyn Fn(&[Document]) -> Option<PathBuf>,
    warning: &dyn Fn(String, &str, &str) -> String,
) -> Vec<String> {
    let by_plain = decided_by(launches.plain);
    let by_run = launches.run.and_then(decided_by);
    let shown = |file: &Path| file.display().to_string();
    let mut out = Vec::new();
    if let Some(file) = &by_plain {
        out.push(match (launches.run, &by_run) {
            (None, _) => warning(shown(file), launches.single, ""),
            (Some(_), None) => warning(shown(file), "plain `opencode`", " (`ssai run opencode` is unaffected)"),
            (Some(_), Some(other)) if other == file => {
                warning(shown(file), "plain `opencode` and `ssai run opencode`", "")
            }
            (Some(_), Some(_)) => warning(shown(file), "plain `opencode`", ""),
        });
    }
    if let Some(file) = by_run.filter(|file| by_plain.as_ref() != Some(file)) {
        out.push(warning(shown(&file), "`ssai run opencode`", ""));
    }
    out
}

/// A document's policy statements in the order OpenCode reads them as one
/// sequence: `experimental.policies`, then the top-level `policies`.
fn policy_statements(config: &Value) -> impl Iterator<Item = &Value> {
    let experimental = config.get("experimental").and_then(|e| e.get("policies")).and_then(Value::as_array);
    let native = config.get("policies").and_then(Value::as_array);
    experimental.into_iter().flatten().chain(native.into_iter().flatten())
}

/// What the config's last statement matching `provider` decides, `None` when
/// none matches: V1 lists first (`enabled_providers` = deny `*` + allow each,
/// then `disabled_providers` = deny each), then `experimental.policies`, then
/// the top-level `policies`, each in order.
fn last_decision(config: &Value, provider: &str) -> Option<bool> {
    let mut decision = None;
    if let Some(list) = config.get("enabled_providers").and_then(Value::as_array) {
        decision = Some(list.iter().filter_map(Value::as_str).any(|p| p == provider));
    }
    if let Some(list) = config.get("disabled_providers").and_then(Value::as_array)
        && list.iter().filter_map(Value::as_str).any(|p| p == provider)
    {
        decision = Some(false);
    }
    for statement in policy_statements(config) {
        let action = statement.get("action").and_then(Value::as_str).unwrap_or_default();
        let resource = statement.get("resource").and_then(Value::as_str).unwrap_or_default();
        if !glob_match(action, "provider.use") || !glob_match(resource, provider) {
            continue;
        }
        match statement.get("effect").and_then(Value::as_str) {
            Some("allow") => decision = Some(true),
            Some("deny") => decision = Some(false),
            _ => {}
        }
    }
    decision
}

/// The provider a model selection names: V2 `{providerID, …}` or
/// `"provider/model"`.
fn model_provider(model: &Value) -> Option<String> {
    match model {
        Value::Object(m) => m.get("providerID").and_then(Value::as_str).map(str::to_string),
        Value::String(s) => s.split_once('/').map(|(p, _)| p.to_string()),
        _ => None,
    }
}

/// Agents whose model in this config names a usable provider other than `provider`,
/// sorted. A pin to a provider `allowed` refuses is left out: OpenCode runs that
/// agent on the default model instead. Reads V2 `agents.<id>.model` and V1
/// `agent.<id>.model` ([`model_provider`]).
fn agents_pinned_elsewhere(config: &Value, provider: &str, allowed: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["agents", "agent"] {
        let Some(agents) = config.get(key).and_then(Value::as_object) else { continue };
        for (id, agent) in agents {
            let model_provider = agent.get("model").and_then(model_provider);
            if model_provider.is_some_and(|p| p != provider && allowed(&p)) && !out.contains(id) {
                out.push(id.clone());
            }
        }
    }
    out.sort();
    out
}

/// `*` matches any run of characters; everything else is literal.
fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || text.len() < first.len() + last.len() || !text.ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
#[path = "opencode_global_tests.rs"]
mod tests;
