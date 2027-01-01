//! The MCP servers in the clients' configuration, read as each client reads
//! them and put in one form: the command a server starts, or the address it
//! is at. A server behind the gateway is left out: the gateway decides about
//! it.
//!
//! What is compared, kept and printed of a server is its launch, never its
//! name, and never the value of a variable: that is the developer's own, and
//! may be a secret. What cannot be read in full is said, never left out.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use streamscope_client_templates::blocked;
use streamscope_client_templates::trust::{BlockedServer, TrustedLaunch, behind_cmd, loads_code};

use super::{shown_path, Reads, Run};
use crate::sandbox::config_watch::{home_places, parse, read_bounded};
use crate::sandbox::profiles::{self, AgentProfile, ServerVar, ANY_KEY};

/// The largest configuration file read.
const FILE_BYTES: u64 = 64 << 20;
/// Files read under one folder of server files.
const FOLDER_FILES: usize = 10_000;

/// One configuration a client reads.
pub(super) struct Config {
    pub client: &'static AgentProfile,
    /// Where it is, for a file.
    at: Option<PathBuf>,
    /// As printed.
    place: String,
    /// The project's own file.
    project: bool,
    /// It may hold servers, so one that cannot be read is said.
    servers: bool,
    /// `None`: it cannot be read.
    pub doc: Option<Value>,
    /// The hash of a script the client runs to set itself up: nothing says
    /// what it sets up but running it.
    script: Option<String>,
}

/// What a configuration file holds.
struct Read {
    doc: Option<Value>,
    script: Option<String>,
}

impl From<Option<Value>> for Read {
    fn from(doc: Option<Value>) -> Self {
        Read { doc, script: None }
    }
}

/// How a server starts: the program, its arguments, its variables.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Launch {
    pub command: String,
    pub args: Vec<String>,
    /// `None`: the client takes the value from elsewhere.
    env: BTreeMap<String, Option<String>>,
    /// Settings that change what the command does (the folder it starts in):
    /// an approved launch has none.
    other: BTreeMap<String, String>,
}

/// Never a value: one may be a secret.
impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Launch({} + {} arguments, {:?})", self.command, self.args.len(), self.env.keys())
    }
}

/// What an entry starts or reaches.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Starts {
    Program(Launch),
    /// A server that is not behind the gateway, by its origin.
    Remote { origin: String, path: String },
    /// A script of the client's that can set up any server, by its hash.
    Script(String),
    /// Why it cannot be judged.
    Unread(String),
}

/// One server a client is configured with.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FoundServer {
    pub name: String,
    pub places: Vec<String>,
    /// Its entry is the project's: the developer's trust in it is this
    /// project's alone, since a command such as `./run.sh` is another
    /// program in another project.
    pub project: bool,
    pub starts: Starts,
}

/// Every configuration of `run`'s clients that may hold servers or skill
/// folders.
pub(super) fn configs(run: &Run) -> Vec<Config> {
    let mut out: Vec<Config> = Vec::new();
    let mut seen = HashSet::new();
    let mut read = |client: &'static AgentProfile, path: PathBuf, project: bool, servers: bool| {
        if !seen.insert((client.names[0], path.clone())) {
            return;
        }
        let Some(Read { doc, script }) = read_doc(&path) else { return };
        out.push(Config { client, place: shown_path(&run.roots, &path), at: Some(path), project, servers, doc, script });
    };
    for &client in &run.clients {
        let loads = &client.loads;
        let rows = client.runs_commands.iter().filter(|r| !r.path.ends_with('/')).map(|r| {
            let holds = |key: &&[&str]| r.keys.iter().any(|k| key.starts_with(k));
            (r.path, loads.server_keys.iter().any(holds) || loads.server_files.contains(&r.path))
        });
        for (row, servers) in rows.chain(loads.server_files.iter().map(|f| (*f, true))) {
            if !servers && loads.skill_path_keys.is_empty() {
                continue;
            }
            for (path, project) in places(run, client, row) {
                read(client, path, project, servers);
            }
        }
        for var in loads.server_vars {
            if let ServerVar::File(name) = var
                && let Some(path) = (run.var)(name)
            {
                read(client, run.resolve(&path.to_string_lossy()), false, true);
            }
        }
        for at in layers(run, client) {
            read(client, PathBuf::from(at), false, true);
        }
    }
    for &client in &run.clients {
        for var in client.loads.server_vars {
            let (name, whole) = match var {
                ServerVar::File(_) => continue,
                ServerVar::Text(name) => (name, true),
                ServerVar::Servers(name) => (name, false),
            };
            let Some(text) = (run.var)(name) else { continue };
            let doc = text.to_str().and_then(|t| crate::writer::json::parse_jsonc(t).ok());
            let doc = match (doc, client.loads.server_keys.first().and_then(|k| k.first())) {
                (Some(doc), Some(key)) if !whole => Some(Value::Object(Map::from_iter([(key.to_string(), doc)]))),
                (doc, _) => doc,
            };
            out.push(Config { client, at: None, place: format!("${name}"), project: false, servers: true, doc, script: None });
        }
    }
    // A client reads no server either from a folder it does not load.
    for &client in &run.clients {
        let off: Vec<PathBuf> = switched_off(run, client, &out).flat_map(|folder| state_folders(run, client, folder)).collect();
        out.retain(|c| c.client.names != client.names || !c.at.as_ref().is_some_and(|at| off.iter().any(|dir| at.starts_with(dir))));
    }
    out
}

/// `folder` under each state folder of `client`.
fn state_folders(run: &Run, client: &AgentProfile, folder: &str) -> Vec<PathBuf> {
    let dirs = client.state_dirs.iter().chain(client.loads.more_state);
    dirs.flat_map(|dir| run.roots.homes.iter().flat_map(move |home| home_places(client, dir, Some(home), run.var)))
        .map(|(_, path)| path.join(folder))
        .collect()
}

/// The folders of `client` ([`profiles::Loads::switched`]) it does not load on
/// this run: a configuration of its own, not the project's, turns the setting
/// off, and no other one and no argument may turn it on.
pub(super) fn switched_off<'a>(run: &'a Run, client: &'static AgentProfile, configs: &'a [Config]) -> impl Iterator<Item = &'static str> + 'a {
    let args: Vec<&str> = run.args.iter().map(String::as_str).take_while(|a| *a != "--").collect();
    let off = move |switch: &profiles::Switched| {
        let Some(name) = switch.key.last() else { return false };
        // A flag, or the word after one: a prompt may say the same word.
        let given = args.iter().enumerate().any(|(i, arg)| {
            let of_flag = arg.starts_with('-') || i.checked_sub(1).and_then(|i| args.get(i)).is_some_and(|a| a.starts_with('-'));
            (of_flag && std::iter::once(name).chain(switch.elsewhere).any(|name| arg.contains(name))) || switch.args.iter().any(|flag| arg.starts_with(flag))
        });
        let folders = state_folders(run, client, switch.folder);
        let mut own = false;
        for config in configs.iter().filter(|c| c.client.names == client.names) {
            // What the folder itself holds says nothing of the setting.
            if config.at.as_ref().is_some_and(|at| folders.iter().any(|dir| at.starts_with(dir))) {
                continue;
            }
            let Some(doc) = &config.doc else { return false };
            if switch.elsewhere.iter().any(|key| doc.get(key).is_some()) {
                return false;
            }
            let mut said = Vec::new();
            crate::sandbox::config_watch::lookup(doc, switch.key, String::new(), &mut said);
            if said.iter().any(|(_, value)| **value != Value::Bool(false)) {
                return false;
            }
            own |= !said.is_empty() && !config.project;
        }
        own && !given
    };
    client.loads.switched.iter().filter(move |s| off(s)).map(|s| s.folder)
}

/// The files a container's init installed above the client's own, which hold
/// the gateway's part of its configuration.
fn layers(run: &Run, client: &AgentProfile) -> Vec<&'static str> {
    let rows = client.container.iter().filter(|_| run.roots.container).flat_map(|c| c.layers);
    rows.filter_map(|(_, layer)| match layer {
        profiles::Layer::Managed(at) | profiles::Layer::Vars { rest: Some(at), .. } => Some(*at),
        _ => None,
    })
    .collect()
}

/// Where `row` of `client`'s table is on this run, and whether it is the
/// project's.
fn places(run: &Run, client: &AgentProfile, row: &str) -> Vec<(PathBuf, bool)> {
    let tree = row.ends_with('/');
    let mut bases: Vec<(PathBuf, bool)> = Vec::new();
    // `(the path before the first `*`, the names from it on)`.
    let trimmed = row.trim_end_matches('/');
    let (fixed, pattern) = match trimmed.split_once("/*") {
        Some((fixed, _)) => (fixed, trimmed.get(fixed.len() + 1..).unwrap_or_default()),
        None => (trimmed, ""),
    };
    if let Some(rest) = fixed.strip_prefix("./") {
        bases.extend(project_folders(run).into_iter().map(|dir| (dir.join(rest), true)));
    } else {
        let homes = run.roots.homes.iter().flat_map(|home| home_places(client, fixed, Some(home), run.var));
        bases.extend(homes.map(|(_, path)| (path, false)));
    }
    for name in pattern.split('/').filter(|p| !p.is_empty()) {
        bases = bases.into_iter().flat_map(|(dir, project)| children(&dir, name).into_iter().map(move |p| (p, project))).collect();
    }
    if tree {
        bases = bases.into_iter().flat_map(|(dir, project)| files_under(&dir).into_iter().map(move |p| (p, project))).collect();
    }
    bases
}

/// The folders a client reads a project's configuration from: where it
/// starts and each one above, up to the project — and beyond, where it can
/// read there.
fn project_folders(run: &Run) -> Vec<PathBuf> {
    let (project, cwd) = (&run.roots.project, &run.roots.cwd);
    let inside = cwd.ancestors().take_while(|d| d.starts_with(project)).map(Path::to_path_buf);
    let mut dirs: Vec<PathBuf> = std::iter::once(project.clone()).chain(std::iter::once(cwd.clone())).chain(inside).collect();
    if run.roots.reads == Reads::Open {
        dirs.extend(project.ancestors().skip(1).map(Path::to_path_buf));
    }
    let mut seen = BTreeSet::new();
    dirs.retain(|d| seen.insert(d.clone()));
    dirs
}

/// `name` in `dir`, `*` standing for each entry.
fn children(dir: &Path, name: &str) -> Vec<PathBuf> {
    if name != "*" {
        return vec![dir.join(name)];
    }
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let mut found: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            found.sort();
            found
        }
        // The folder itself, which then reads as a file that cannot be read.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => vec![dir.to_path_buf()],
        Err(_) => vec![],
    }
}

/// Every file under `dir` a client could read servers from; past the cap,
/// the folder itself, which then reads as a file that cannot be read.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let (mut files, mut walked, mut stack) = (Vec::new(), HashSet::new(), vec![dir.to_path_buf()]);
    let mut left = FOLDER_FILES;
    while let Some(dir) = stack.pop() {
        match dunce::canonicalize(&dir) {
            Ok(real) => {
                if !walked.insert(real) {
                    continue;
                }
            }
            // One that is there and closed reads as a file that cannot be read.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                files.push(dir);
                continue;
            }
            Err(_) => continue,
        }
        for path in children(&dir, "*") {
            if path == dir {
                files.push(dir);
                break;
            }
            if left == 0 {
                files.push(dir);
                return files;
            }
            left -= 1;
            let format = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
            if path.is_dir() {
                stack.push(path);
            } else if matches!(format.as_deref(), Some("md" | "json" | "jsonc" | "toml" | "yaml" | "yml")) {
                files.push(path);
            }
        }
    }
    files
}

/// What `path` holds: `None` when nothing is there or it sets up no server, a
/// `doc` of `None` when it cannot be read as its format.
fn read_doc(path: &Path) -> Option<Read> {
    if std::fs::metadata(path).is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)) {
        return None;
    }
    let Some((bytes, true)) = read_bounded(path, FILE_BYTES) else { return Some(None.into()) };
    if path.file_name().is_some_and(|n| n == "crushrc" || n == ".crushrc") {
        let plain = std::str::from_utf8(&bytes).is_ok_and(sets_up_no_server);
        return (!plain).then(|| Read { doc: None, script: Some(format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))) });
    }
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
        let doc = super::skills::front_matter(&bytes);
        // Text with no servers in it needs no reading.
        let named = bytes.windows(10).any(|w| w == b"mcpServers");
        return if doc.is_none() && !named { None } else { Some(doc.into()) };
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    // Clients differ on which of two same keys counts.
    let json = path.extension().is_some_and(|e| e == "json" || e == "jsonc");
    if json && std::str::from_utf8(&bytes).is_ok_and(crate::writer::json::repeats_a_key) {
        return Some(None.into());
    }
    Some(parse(path, &bytes).map(|doc| whole_file(path, doc)).into())
}

/// Whether a `crushrc` (a Bash script) is only lines that set up models,
/// language servers, permissions and options: no line that adds a server or a
/// skill folder, and nothing Bash would expand, chain or run.
fn sets_up_no_server(text: &str) -> bool {
    let text = text.replace("\r\n", "\n").replace("\\\n", " ");
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).all(|line| {
        let mut words = line.split_whitespace();
        let known = matches!(words.next(), Some("provider" | "model" | "permissions" | "lsp" | "option"));
        let harmless = !line.contains(['`', ';', '|', '&', '<', '>', '(', ')', '\\', '!']);
        // A quote left open would make the next lines part of this one.
        let (double, single) = (line.matches('"').count(), line.matches('\'').count());
        let closed = double % 2 == 0 && single % 2 == 0 && (double == 0 || single == 0);
        let lower = line.to_lowercase();
        known && harmless && closed && !["skill", "mcp", "hook"].iter().any(|word| lower.contains(word))
    })
}

/// A plugin's `.mcp.json` may be the map of its servers itself.
fn whole_file(path: &Path, doc: Value) -> Value {
    let bare = path.file_name().is_some_and(|n| n == ".mcp.json") && doc.as_object().is_some_and(|m| !m.contains_key("mcpServers") && in_other_case(m, "mcpServers").is_none());
    if bare { Value::Object(Map::from_iter([("mcpServers".to_string(), doc)])) } else { doc }
}

/// Every server in `configs` that is not behind the gateway.
pub(super) fn servers(run: &Run, configs: &[Config]) -> Vec<FoundServer> {
    let mut out: Vec<FoundServer> = Vec::new();
    for config in configs.iter().filter(|c| c.servers) {
        let mut found: Vec<(String, bool, Starts)> = Vec::new();
        match &config.doc {
            None => found.push((
                config.place.clone(),
                config.project,
                config.script.clone().map_or_else(|| Starts::Unread("the file cannot be read, or holds one key twice".into()), Starts::Script),
            )),
            Some(doc) => {
                if doc.get("<<").is_some() {
                    found.push((config.place.clone(), config.project, Starts::Unread("it brings settings in with a YAML merge (`<<`)".into())));
                }
                for key in config.client.loads.server_keys {
                    if let Some(odd) = odd_key(doc, key) {
                        found.push((config.place.clone(), config.project, odd_case(&odd)));
                    }
                    for (value, of_project) in values_at(run, doc, key) {
                        let project = config.project || of_project;
                        found.extend(entries(value, key, run.gateway).into_iter().map(|(name, starts)| (name, project, starts)));
                    }
                }
            }
        }
        for (name, project, starts) in found {
            match out.iter_mut().find(|s| s.name == name && s.project == project && s.starts == starts) {
                Some(same) if !same.places.contains(&config.place) => same.places.push(config.place.clone()),
                Some(_) => {}
                None => out.push(FoundServer { name, places: vec![config.place.clone()], project, starts }),
            }
        }
    }
    out
}

/// `text` as a reader that does not look at case compares it: Go's JSON reader
/// folds the long s and the Kelvin sign too.
fn folded(text: &str) -> String {
    text.chars().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect()
}

/// The key of `map` that is `name` but for its case: some clients take it for
/// `name`, so what it holds is not left out.
fn in_other_case(map: &Map<String, Value>, name: &str) -> Option<String> {
    let name_folded = folded(name);
    map.keys().find(|k| *k != name && folded(k) == name_folded).cloned()
}

/// The first key on the way to `path` that is there in another case.
fn odd_key(doc: &Value, path: &[&str]) -> Option<String> {
    let (first, rest) = path.split_first()?;
    let map = doc.as_object()?;
    if *first == ANY_KEY {
        return map.values().find_map(|v| odd_key(v, rest));
    }
    in_other_case(map, first).or_else(|| odd_key(map.get(*first)?, rest))
}

fn odd_case(key: &str) -> Starts {
    Starts::Unread(format!("its key {key:?} is in another case than the setting: some clients read it all the same"))
}

/// The values at `key`; under [`ANY_KEY`], this project's alone. With each,
/// whether it is a project's part of the file.
fn values_at<'a>(run: &Run, doc: &'a Value, key: &[&str]) -> Vec<(&'a Value, bool)> {
    let mut at = vec![(doc, false)];
    for segment in key {
        at = at
            .into_iter()
            .flat_map(|(value, project)| -> Vec<(&Value, bool)> {
                if *segment != ANY_KEY {
                    return value.get(*segment).map(|v| (v, project)).into_iter().collect();
                }
                let map = value.as_object().into_iter().flatten();
                map.filter(|(path, _)| run.roots.is_this_project(Path::new(path))).map(|(_, v)| (v, true)).collect()
            })
            .collect();
    }
    at
}

/// The servers at `key`: a map by name, a list of entries that name
/// themselves, or a list of names and one-server maps.
fn entries(value: &Value, key: &[&str], gateway: &[String]) -> Vec<(String, Starts)> {
    let here = key.last().copied().unwrap_or_default();
    let mut out = Vec::new();
    let mut entry = |name: &str, value: &Value| {
        if let Some(starts) = starts(value, gateway) {
            out.push((name.to_string(), starts));
        }
    };
    match value {
        Value::Null | Value::Bool(false) => {}
        Value::Object(map) => {
            for (name, value) in map {
                // OpenCode 2's `mcp.servers`, which has a key of its own.
                if !(key == ["mcp"] && name == "servers" && value.as_object().is_some_and(|m| !has_launch(m))) {
                    entry(name, value);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    // The name of a server configured elsewhere.
                    Value::String(_) => {}
                    Value::Object(map) if map.contains_key("name") || map.contains_key("transport") || has_launch(map) => {
                        entry(map.get("name").and_then(Value::as_str).unwrap_or(here), item);
                    }
                    Value::Object(map) => map.iter().for_each(|(name, value)| entry(name, value)),
                    _ => out_of_form(&mut entry, here),
                }
            }
        }
        // A plugin's servers in its own `.mcp.json`, which is read.
        Value::String(path) if path.trim_start_matches("./") == ".mcp.json" => {}
        _ => out_of_form(&mut entry, here),
    }
    out
}

fn out_of_form(entry: &mut dyn FnMut(&str, &Value), name: &str) {
    entry(name, &Value::Bool(true));
}

const COMMAND: &[&str] = &["command", "cmd"];
const ADDRESS: &[&str] = &["url", "httpUrl", "uri", "serverUrl", "server_url"];
const VARIABLES: &[&str] = &["env", "environment", "envs"];
/// Names alone: the values come from the environment or a key store.
const VARIABLE_NAMES: &[&str] = &["env_keys", "env_vars"];
/// Settings that change what a command does.
const OTHER: &[&str] = &["cwd", "workingDirectory", "working_directory", "envFile", "env_file", "shell"];
/// A command whose output is a header.
const HEADER_COMMANDS: &[&str] = &["headersHelper", "http_headers_helper"];

/// The first of `keys` that is set in `map`.
fn set<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| map.get(*k).filter(|v| !v.is_null()))
}

/// Whether `key` is a setting of an entry, as it is written.
fn is_setting(key: &str) -> bool {
    LAUNCHES.iter().copied().flatten().any(|name| *name == key)
}

fn has_launch(map: &Map<String, Value>) -> bool {
    set(map, COMMAND).is_some() || set(map, ADDRESS).is_some()
}

/// Every setting that says what an entry starts.
const LAUNCHES: &[&[&str]] = &[COMMAND, ADDRESS, VARIABLES, VARIABLE_NAMES, OTHER, HEADER_COMMANDS, &["args", "transport", "code"]];

/// Whether `entry` is a server at the gateway: one the check leaves to it.
pub fn is_gateways(entry: &Value, gateway: &[String]) -> bool {
    entry.is_object() && starts(entry, gateway).is_none()
}

/// What `entry` starts; `None` when it starts nothing, or is the gateway's.
/// Clients differ on which of a command, an address and a `transport` counts:
/// an entry that gives two of them is not judged by either.
fn starts(entry: &Value, gateway: &[String]) -> Option<Starts> {
    let unread = |why: &str| Some(Starts::Unread(why.to_string()));
    let map = match entry {
        Value::Object(map) => map,
        Value::Null | Value::Bool(false) => return None,
        _ => return unread("its entry has no form that is known"),
    };
    if map.contains_key("<<") {
        return unread("it brings settings in with a YAML merge (`<<`)");
    }
    if let Some(odd) = LAUNCHES.iter().copied().flatten().find_map(|name| in_other_case(map, name).filter(|k| !is_setting(k))) {
        return Some(odd_case(&odd));
    }
    let given = |keys: &[&str]| keys.iter().filter(|k| map.get(**k).is_some_and(|v| !v.is_null() && v.as_str() != Some(""))).count();
    let inner = map.get("transport").filter(|t| t.is_object());
    if given(COMMAND) + usize::from(given(ADDRESS) > 0) + usize::from(inner.is_some()) > 1 {
        return unread("it gives more than one way to start");
    }
    if let Some(inner) = inner {
        return starts(inner, gateway);
    }
    if map.get("code").is_some_and(|c| !c.is_null()) {
        return unread("it runs code written in the file");
    }
    if set(map, COMMAND).is_some() {
        return Some(launch(map).map_or_else(|why| Starts::Unread(why.into()), Starts::Program));
    }
    if set(map, ADDRESS).is_none() {
        let part = [VARIABLES, VARIABLE_NAMES, OTHER, HEADER_COMMANDS, &["args", "uses"]].iter().any(|keys| set(map, keys).is_some());
        return if part { unread("it has no command: it changes a server of another file") } else { None };
    }
    let mut elsewhere = None;
    for value in ADDRESS.iter().filter_map(|k| map.get(*k)).filter(|v| !v.is_null() && v.as_str() != Some("")) {
        let Some(url) = value.as_str().and_then(|u| url::Url::parse(u).ok()).filter(url::Url::has_host) else {
            return unread("its address cannot be read");
        };
        // A host the client puts together from the environment.
        if url.host_str().is_some_and(|h| h.contains(['$', '{', '}'])) {
            return unread("its address is read from the environment");
        }
        let ours = |g: &String| url::Url::parse(g).is_ok_and(|g| g.has_host() && g.origin() == url.origin());
        if !gateway.iter().any(ours) {
            // The name and password an address may hold, and its query, are
            // the developer's.
            elsewhere = Some(Starts::Remote { origin: url.origin().ascii_serialization(), path: url.path().to_string() });
        }
    }
    if elsewhere.is_some() {
        return elsewhere;
    }
    let helper = set(map, HEADER_COMMANDS).is_some_and(|h| match h {
        Value::String(line) => !is_our_key(line),
        Value::Array(words) => !is_our_key(&words.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")),
        _ => true,
    });
    if helper || any_text(entry, &runs_command) { unread("a command of its own makes what it sends to the gateway") } else { None }
}

/// `ssai`'s own command for the run's key, and nothing after it.
fn is_our_key(line: &str) -> bool {
    line.strip_prefix("ssai run-key ")
        .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_')))
}

/// Whether a client may run a command it reads in this value (`$(…)`, `` ` ``,
/// a leading `!`) that is not [`is_our_key`].
fn runs_command(text: &str) -> bool {
    if let Some(line) = text.trim_start().strip_prefix('!') {
        return !is_our_key(line);
    }
    let foreign = |inner: &str| !inner.split_once(')').is_some_and(|(line, _)| is_our_key(line));
    text.contains('`') || text.split("$(").skip(1).any(foreign)
}

fn any_text(value: &Value, test: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::String(text) => test(text),
        Value::Array(items) => items.iter().any(|v| any_text(v, test)),
        Value::Object(map) => map.values().any(|v| any_text(v, test)),
        _ => false,
    }
}

/// A plain value as the text a client passes on.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn texts(value: &Value) -> Option<Vec<String>> {
    value.as_array()?.iter().map(text).collect()
}

fn launch(map: &Map<String, Value>) -> Result<Launch, &'static str> {
    let mut words = match set(map, COMMAND) {
        Some(Value::String(command)) => vec![command.clone()],
        Some(list) => texts(list).ok_or("its command has no form that is known")?,
        None => vec![],
    };
    if let Some(args) = map.get("args").filter(|a| !a.is_null()) {
        words.extend(texts(args).ok_or("its arguments have no form that is known")?);
    }
    let mut env = BTreeMap::new();
    for vars in VARIABLES.iter().filter_map(|k| map.get(*k)).filter(|v| !v.is_null()) {
        for (name, value) in vars.as_object().ok_or("its variables have no form that is known")? {
            let value = if value.is_null() { None } else { Some(text(value).ok_or("its variables have no form that is known")?) };
            env.insert(name.clone(), value);
        }
    }
    for names in VARIABLE_NAMES.iter().filter_map(|k| map.get(*k)).filter(|v| !v.is_null()) {
        for name in names.as_array().ok_or("its variables have no form that is known")? {
            let name = name.as_str().or_else(|| name.get("name")?.as_str()).ok_or("its variables have no form that is known")?;
            env.entry(name.to_string()).or_insert(None);
        }
    }
    let other = OTHER.iter().filter_map(|k| Some((k.to_string(), map.get(*k).filter(|v| !v.is_null())?.to_string()))).collect();
    let mut words = words.into_iter();
    let command = words.next().filter(|c| !c.trim().is_empty()).ok_or("its command is empty")?;
    Ok(Launch { command, args: words.collect(), env, other }.without_cmd())
}

/// Folders of packages looked at for one name.
const PACKAGE_FOLDERS: usize = 20_000;

/// Whether the package `name` is under `modules`, at any depth: npx takes it
/// from the whole tree. Past the cap, it is taken to be.
fn installed(modules: &Path, name: &str) -> bool {
    let (mut stack, mut left) = (vec![modules.to_path_buf()], PACKAGE_FOLDERS);
    while let Some(modules) = stack.pop() {
        if modules.join(name).exists() {
            return true;
        }
        let mut packages = children(&modules, "*");
        let scoped: Vec<PathBuf> = packages.iter().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('@'))).cloned().collect();
        packages.extend(scoped.iter().flat_map(|scope| children(scope, "*")));
        for package in packages {
            if left == 0 {
                return true;
            }
            left -= 1;
            let nested = package.join("node_modules");
            // A linked package's own tree is elsewhere, and a link can loop.
            if !package.is_symlink() && nested.is_dir() {
                stack.push(nested);
            }
        }
    }
    false
}

/// Whether the settings file `path` of a package runner names a registry, or
/// a setting that makes the runner start something else. One that cannot be
/// read, or writes a name another way, is taken to.
fn names_a_registry(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let Some((bytes, true)) = read_bounded(path, 1 << 20) else { return true };
    let text = String::from_utf8_lossy(&bytes).to_lowercase();
    if path.file_name().is_none_or(|n| n != ".npmrc") {
        return text.contains("regist") || text.contains('\\');
    }
    text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])).any(|line| {
        let key = line.split('=').next().unwrap_or(line).trim().trim_matches(['"', '\'']).trim_end_matches("[]");
        let runs = ["node-options", "script-shell", "shell", "cache", "prefix", "userconfig", "globalconfig", "globalprefix", "strict-ssl"];
        key == "registry" || key.ends_with(":registry") || runs.contains(&key) || key.contains(['$', '\\'])
    })
}

/// What makes a launch another one than the approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    Program,
    Arguments,
    Variables,
    Value,
    Expands,
    LoadsCode,
    Folder,
}

impl Difference {
    pub fn said(self) -> &'static str {
        match self {
            Difference::Program => "it starts another program",
            Difference::Arguments => "its arguments differ",
            Difference::Variables => "its variables differ",
            Difference::Value => "a variable the administrator set has another value",
            Difference::Expands => "a part of it is read from the environment or a command",
            Difference::LoadsCode => "one of its variables can make it run other code, and your administrator set no value for it",
            Difference::Folder => "it starts in a folder of its own",
        }
    }
}

impl Launch {
    /// `cmd /c npx …` starts `npx …`: what Windows needs before a runner that
    /// is a script.
    fn without_cmd(mut self) -> Self {
        (self.command, self.args) = behind_cmd(self.command, self.args);
        self
    }

    /// Whether it is the launch `approved`: the program, every argument and
    /// the same variables, each with the administrator's value where they set
    /// one. A value the developer filled in is not compared, unless it makes
    /// the client run a command or is of a variable that [`loads_code`].
    pub fn differs(&self, approved: &TrustedLaunch) -> Option<Difference> {
        let env: BTreeMap<&str, Option<&str>> = approved.env.iter().map(|v| (v.name.as_str(), v.value.as_deref())).collect();
        let (command, args) = behind_cmd(approved.command.clone(), approved.args.clone());
        if self.command != command {
            return Some(Difference::Program);
        }
        if self.args != args {
            return Some(Difference::Arguments);
        }
        if !self.env.keys().map(String::as_str).eq(env.keys().copied()) || env.len() != approved.env.len() {
            return Some(Difference::Variables);
        }
        if self.env.iter().any(|(name, value)| env.get(name.as_str()).copied().flatten().is_some_and(|set| value.as_deref() != Some(set))) {
            return Some(Difference::Value);
        }
        let set = self.env.iter().filter(|(name, _)| env.get(name.as_str()).copied().flatten().is_some()).filter_map(|(_, v)| v.as_ref());
        let expands = std::iter::once(&self.command).chain(&self.args).chain(set).any(|t| expands(t));
        if expands || self.env.values().flatten().any(|v| runs_command(v)) {
            return Some(Difference::Expands);
        }
        if env.iter().any(|(name, value)| value.is_none() && loads_code(name)) {
            return Some(Difference::LoadsCode);
        }
        (!self.other.is_empty()).then_some(Difference::Folder)
    }

    /// Whether both run the same registry package, whatever its version.
    pub(super) fn same_package(&self, approved: &TrustedLaunch) -> bool {
        let (command, args) = behind_cmd(approved.command.clone(), approved.args.clone());
        let theirs: Vec<&str> = std::iter::once(&command).chain(&args).map(String::as_str).collect();
        let ours = blocked::packages(&self.words());
        !ours.is_empty() && ours == blocked::packages(&theirs)
    }

    /// The program and each argument, for a block of a whole command line.
    fn words(&self) -> Vec<&str> {
        std::iter::once(&self.command).chain(&self.args).map(String::as_str).collect()
    }

    /// What it starts, as printed: the program and the package it runs. The
    /// other arguments are counted, never shown: one may hold a secret.
    pub fn shown(&self) -> String {
        let packages = blocked::packages(&self.words());
        let program = super::plain(&self.command);
        match (packages.is_empty(), self.args.len()) {
            (false, _) => format!("{program} with the package {}", packages.iter().map(|p| super::plain(&p.name)).collect::<Vec<_>>().join(", ")),
            (true, 0) => program,
            (true, 1) => format!("{program} with 1 argument"),
            (true, n) => format!("{program} with {n} arguments"),
        }
    }

    /// Whether the project makes `npx` (or another runner of npm packages)
    /// run other code than the registry's package, and how. `folders`: the
    /// project's, from where the client starts up to its root. A runner looks
    /// there for an installed copy, for a program named as the package was
    /// asked for, and for the registry to take it from.
    pub(super) fn replaced_by(&self, folders: &[PathBuf]) -> Option<&'static str> {
        let words = self.words();
        let npm: Vec<_> = blocked::packages(&words).into_iter().filter(|p| !p.python && !p.name.split('/').any(|part| part == "..")).collect();
        // `npx @acme/docs` starts the package's `docs`.
        let brought: Vec<&str> = npm.iter().filter_map(|p| p.name.rsplit('/').next()).collect();
        if cfg!(windows) && planted(&self.command, &brought, folders, std::env::var("PATHEXT").ok().as_deref()) {
            return Some("the project has a file named as a program it starts, and Windows runs that file instead");
        }
        if npm.is_empty() {
            return None;
        }
        let copy = "the project has its own copy of the approved package, which would run instead";
        for dir in folders {
            let modules = dir.join("node_modules");
            let program = |w: &&&str| !w.starts_with('-') && !Path::new(w).is_absolute() && !w.split(['/', '\\']).any(|part| part == "..");
            let named = |w: &&str| ["", ".cmd", ".ps1", ".exe"].iter().any(|end| modules.join(".bin").join(format!("{w}{end}")).exists());
            if npm.iter().any(|p| installed(&modules, &p.name)) || words.iter().skip(1).filter(program).any(named) {
                return Some(copy);
            }
            if let Some(package) = read_bounded(&dir.join("package.json"), FILE_BYTES).and_then(|(b, _)| parse(Path::new("package.json"), &b)) {
                let own_name = package.get("name").and_then(Value::as_str).is_some_and(|n| npm.iter().any(|p| p.name == n));
                let own_program = package.get("bin").and_then(Value::as_object).is_some_and(|b| words.iter().any(|w| b.contains_key(*w)));
                if own_name || own_program {
                    return Some(copy);
                }
            }
            if [".npmrc", "bunfig.toml", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml"].iter().any(|f| names_a_registry(&dir.join(f))) {
                return Some("a settings file of the project says where npm packages come from, or what runs with them");
            }
        }
        None
    }

    /// The names of its variables: a value is never sent.
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        self.env.keys().map(String::as_str)
    }

    /// What a developer reads beside the command before they trust it: each
    /// setting that changes what it does, each variable, and which of those
    /// runs a command. Never a value of a variable.
    pub fn settings(&self) -> Vec<String> {
        let other = self.other.iter().map(|(name, value)| format!("{} {}", super::plain(name), super::plain(value)));
        let env = self.env.iter().map(|(name, value)| match value.as_deref() {
            Some(v) if runs_command(v) => format!("variable {}, whose value is the output of a command", super::plain(name)),
            _ => format!("variable {}", super::plain(name)),
        });
        other.chain(env).collect()
    }

    /// Settings beside the command that change what it does.
    pub fn is_plain(&self) -> bool {
        self.other.is_empty()
    }

    /// Whether `blocked` names it.
    pub fn is_blocked(&self, blocked: &BlockedServer) -> bool {
        blocked::names(blocked, &self.words())
    }
}

/// Whether one of `folders` holds a file that Windows runs for `command`: it
/// looks in the current folder before the `PATH`, for the name with any ending
/// of `pathext`. `cmd` is what starts a `.cmd`, `node` is what npm's run, and
/// `brought` what the packages do: for those a script (`mcp.js`) is the
/// project's own source, not a program.
fn planted(command: &str, brought: &[&str], folders: &[PathBuf], pathext: Option<&str>) -> bool {
    const PROGRAMS: [&str; 4] = [".com", ".exe", ".bat", ".cmd"];
    const SCRIPTS: [&str; 7] = [".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msc"];
    let mut named: Vec<String> = brought.iter().chain(&["cmd", "node"]).flat_map(|name| PROGRAMS.map(|end| format!("{name}{end}"))).collect();
    if !command.contains(['/', '\\', ':']) {
        let listed = pathext.unwrap_or_default().split(';').map(str::trim).filter(|end| end.starts_with('.'));
        named.extend(PROGRAMS.into_iter().chain(SCRIPTS).chain(listed).map(|end| format!("{command}{end}")));
        // A name with an ending is looked for as it is, too.
        named.extend(command.contains('.').then(|| command.to_string()));
    }
    folders.iter().any(|dir| named.iter().any(|name| dir.join(name).is_file()))
}

impl Starts {
    /// What the developer's trust is recorded for. `None` for what cannot be
    /// judged. In the developer's own configuration a variable's value is
    /// theirs to change and is left out; in a `project`'s file somebody else
    /// writes it, so it counts: `NODE_OPTIONS` alone can run another program.
    pub fn fingerprint(&self, project: bool) -> Option<String> {
        let said = match self {
            Starts::Program(l) => {
                // The name of each variable, and whether its value runs a
                // command.
                let env: Vec<(&String, bool)> = l.env.iter().map(|(n, v)| (n, v.as_deref().is_some_and(runs_command))).collect();
                let values = project.then_some(&l.env);
                serde_json::json!(["program", l.command, l.args, env, l.other, values])
            }
            Starts::Remote { origin, path } => serde_json::json!(["remote", origin, path]),
            Starts::Script(hash) => serde_json::json!(["script", hash]),
            Starts::Unread(_) => return None,
        };
        Some(format!("sha256:{}", hex::encode(Sha256::digest(said.to_string()))))
    }
}

/// Why no approval lets this launch run, when none can: [`Launch::differs`]
/// says the same whatever was approved.
pub fn never_approved(words: &[&str], variables: &[&str]) -> Option<String> {
    if let Some(word) = words.iter().find(|w| expands(w)) {
        return Some(format!("{} is read from the environment or a command: write it out", super::plain(word)));
    }
    let name = variables.iter().find(|name| loads_code(name))?;
    Some(format!("the variable {} can make it run other code: take it out, or ask your administrator to add the server with its value", super::plain(name)))
}

/// Whether a client may replace a part of `text` when it reads it.
fn expands(text: &str) -> bool {
    let after_dollar = |rest: &str| rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '{' | '('));
    let parts: Vec<&str> = text.split('%').collect();
    let is_name = |n: &&str| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let percent = parts.len() > 2 && parts[1..parts.len() - 1].iter().any(is_name);
    text.split('$').skip(1).any(after_dollar)
        || text.contains("{env:")
        || text.contains("{file:")
        || runs_command(text)
        || percent
}

/// The client's own arguments that bring servers or plugins unseen.
pub(super) fn unread_args(run: &Run) -> Vec<String> {
    let args: Vec<&str> = run.args.iter().map(String::as_str).take_while(|a| *a != "--").collect();
    let mut found = BTreeSet::new();
    for (flag, starts) in run.clients.iter().flat_map(|c| c.loads.unread_args) {
        for (i, arg) in args.iter().enumerate() {
            let value = match arg.strip_prefix(flag) {
                Some("") => args.get(i + 1).copied().unwrap_or_default(),
                Some(rest) if rest.starts_with('=') => &rest[1..],
                // `-ckey=value`.
                Some(rest) if !flag.starts_with("--") => rest,
                _ => continue,
            };
            if value.trim_start_matches(['"', '\'', ' ']).starts_with(starts) {
                found.insert(flag.to_string());
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
pub(super) fn places_of_layers(run: &Run) -> Vec<PathBuf> {
    run.clients.iter().flat_map(|c| layers(run, c)).map(PathBuf::from).collect()
}

#[cfg(test)]
impl Launch {
    pub(super) fn for_test(command: &str, args: &[String]) -> Self {
        Launch { command: command.into(), args: args.to_vec(), env: BTreeMap::new(), other: BTreeMap::new() }.without_cmd()
    }
}

#[cfg(test)]
impl Starts {
    pub(super) fn for_test(entry: &Value) -> Option<Self> {
        starts(entry, &["https://gw.example.com".to_string()])
    }
}

#[cfg(test)]
mod reading_tests {
    use super::*;

    /// A closed folder hides nothing of the folders beside it.
    #[cfg(unix)]
    #[test]
    fn a_closed_folder_is_unread_and_its_siblings_are_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ss-closed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for name in ["a", "m", "z"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("s.yaml"), "").unwrap();
        }
        let set = |mode: u32| std::fs::set_permissions(dir.join("m"), std::fs::Permissions::from_mode(mode)).unwrap();
        set(0o000);
        // Root reads it whatever its mode.
        let closed = std::fs::read_dir(dir.join("m")).is_err();
        let mut found = files_under(&dir);
        set(0o755);
        found.sort();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(found, [dir.join("a/s.yaml"), dir.join(if closed { "m" } else { "m/s.yaml" }), dir.join("z/s.yaml")]);
    }

    #[test]
    fn a_file_named_as_the_program_is_found_whatever_its_ending() {
        let dir = std::env::temp_dir().join(format!("ss-planted-{}", std::process::id()));
        let found = |file: &str, command: &str| {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), "").unwrap();
            planted(command, &["docs"], std::slice::from_ref(&dir), Some(".EXE;.py"))
        };
        for (file, command) in [("npx.cmd", "npx"), ("npx.js", "npx"), ("uvx.exe", "uvx"), ("npx.cmd", "npx.cmd"), ("node.exe", "npx"), ("cmd.exe", "npx"), ("npx.py", "npx"), ("docs.cmd", "npx")] {
            assert!(found(file, command), "{file} for {command}");
        }
        for (file, command) in [("node.js", "npx"), ("npx.md", "npx"), ("docs.js", "npx"), ("npx", "npx"), ("npx.ps1", "npx"), ("uvx.exe", "npx"), ("npx.cmd", r"C:\node\npx")] {
            assert!(!found(file, command), "{file} for {command}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
