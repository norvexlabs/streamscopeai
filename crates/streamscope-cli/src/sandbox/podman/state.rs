//! What a client keeps between docker-sandbox runs — its settings, sessions,
//! memory, plugins — in a volume of the project's per client, mounted at
//! `/ssai-state/<client>`; and the gateway's settings as a layer the client
//! reads above (or instead of) its own file, never written into the volume.
//!
//! Three steps, each where it can run: the launcher plans the volumes and
//! builds each layer from the provisioned files' records ([`plan`]); init, as
//! the container's root, gives the agent each volume's top and installs the
//! layers in the container's own system folders ([`install`]), which the
//! agent cannot change; then `__sandbox-state`, as the agent, makes the
//! folders, links and first-run keys ([`prepare`]).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sandbox::profiles::{self, AgentProfile, Layer, RunHome};
use crate::sandbox::{HomeFile, LaunchSpec};
use streamscope_client_templates::TemplateFormat;

/// Where each client's volume is mounted: `/ssai-state/<client>`.
pub const MOUNT: &str = "/ssai-state";
/// What every state volume's name starts with.
pub const VOLUME_PREFIX: &str = "ssai-state-";
/// The root-owned folder a settings layer is installed in.
const LAYER_DIR: &str = "/etc/ssai-layer";
/// The run dir's folder of layers, before init installs them.
const RUN_LAYERS: &str = "layers";
/// The run dir's folder of copies ([`Layer::Copied`]) and run homes
/// ([`RunHome`]), each mounted read-write where the client reads it.
const RUN_COPIES: &str = "copies";
/// Where a client's run home is mounted: `/ssai-run-home/<client>`.
pub const RUN_HOME_MOUNT: &str = "/ssai-run-home";

/// `ssai-state-<project key>-<client>`.
pub fn volume_name(project_key: &str, client: &str) -> String {
    format!("{VOLUME_PREFIX}{project_key}-{client}")
}

/// Whether the volume `name` is one a prune removes: a state volume of the
/// project keyed `project` (any project's with `None`), all clients' or one
/// client's as `state` says.
pub fn pruned(name: &str, project: Option<&str>, state: &crate::sandbox::StatePrune) -> bool {
    use crate::sandbox::StatePrune;
    let Some(rest) = name.strip_prefix(VOLUME_PREFIX) else { return false };
    // `<16 hex>-<client>`.
    let Some((key, client)) = rest.split_once('-') else { return false };
    if key.len() != 16 || !key.bytes().all(|b| b.is_ascii_hexdigit()) || project.is_some_and(|p| p != key) {
        return false;
    }
    match state {
        StatePrune::Keep => false,
        StatePrune::All => true,
        StatePrune::Client(id) => client == id,
    }
}

/// One client's state, as init and `__sandbox-state` read it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClientState {
    /// The client's first name in its profile row (`claude`).
    pub id: String,
    /// The volume's mount point, `/ssai-state/<client>`.
    pub mount: String,
    /// Folders to create under it.
    pub dirs: Vec<String>,
    /// `(path under the home, folder under the mount)`: the links to make.
    pub links: Vec<(String, String)>,
    /// `(JSON file under the mount, key)`: set to `true` when absent.
    pub seeds: Vec<(String, String)>,
    /// `(file under the mount, text)`: made with that text when absent,
    /// before the links (one of them goes to it).
    pub files: Vec<(String, String)>,
}

/// A layer init installs as the container's root: the file at `from` (in the
/// run dir) copied to `to`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LayerCopy {
    pub from: String,
    pub to: String,
}

/// What a run adds for its clients' state.
#[derive(Default)]
pub struct Planned {
    /// `(volume, mount point)`, mounted after the home volume.
    pub volumes: Vec<(String, String)>,
    /// The clients' variables: their state's place, and their content layers.
    pub env: Vec<(String, String)>,
    /// The variables of their env-file and variables layers: never over one
    /// the image or the project already sets (an env file's values as a
    /// dotenv loader gives them).
    pub defaults: Vec<(String, String)>,
    pub clients: Vec<ClientState>,
    pub layers: Vec<LayerCopy>,
    /// `(file in the run dir, container path)`, mounted read-only after the
    /// volumes.
    pub bound: Vec<(PathBuf, String)>,
    /// `(file or folder in the run dir, container path)`: copies the client
    /// saves, mounted read-write after the volumes ([`Layer::Copied`],
    /// [`RunHome`]). Gone with the run.
    pub writable: Vec<(PathBuf, String)>,
    /// `(provisioned file, its projection's container path)`: each home file
    /// the client's row takes over — never mounted itself; the path is empty
    /// when its record holds nothing of the gateway's.
    pub carried: Vec<(PathBuf, String)>,
    /// The folders above the links, under the home, for init to give the
    /// agent (an image may own them).
    pub home_dirs: Vec<String>,
}

/// The clients a run may start that have a container row: the launched one
/// (`true`) and each tool, with their home files. A tool whose row puts the
/// gateway's settings in the environment is left out — they would reach
/// every process the agent starts, not the tool alone — and has its home
/// files mounted read-only at their place in the home ([`plan`] gives none of
/// a tool whose state is linked).
fn clients(spec: &LaunchSpec) -> Vec<(&'static AgentProfile, &[HomeFile], bool)> {
    let launched = profiles::agent_for(&spec.command).map(|p| (p, spec.home_files.as_slice(), true));
    let in_env = |p: &AgentProfile| p.container.is_some_and(|row| row.layers.iter().any(|(_, l)| matches!(l, Layer::Env | Layer::Content(_) | Layer::Vars { .. })));
    let tools = spec.tool_clients.iter().filter(|t| !in_env(t.profile)).map(|t| (t.profile, t.home_files.as_slice(), false));
    let mut out: Vec<(&'static AgentProfile, &[HomeFile], bool)> = Vec::new();
    for (profile, files, launched) in launched.into_iter().chain(tools) {
        if profile.container.is_some() && !out.iter().any(|(p, _, _)| std::ptr::eq(*p, profile)) {
            out.push((profile, files, launched));
        }
    }
    out
}

/// A variable the sandbox sets itself — the home, the search path, the
/// proxy, the trust stores, what a runtime loads first — which a gateway env
/// file or variables layer never sets in the container (a dotenv loader never
/// overrode one).
fn sandbox_owned(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    matches!(
        n.as_str(),
        "HOME" | "PATH" | "USER" | "SHELL" | "PWD" | "NODE_USE_ENV_PROXY" | "NODE_OPTIONS" | "JAVA_TOOL_OPTIONS" | "_JAVA_OPTIONS"
            | "SSL_CERT_FILE" | "REQUESTS_CA_BUNDLE" | "CURL_CA_BUNDLE" | "NODE_EXTRA_CA_CERTS"
    ) || n.ends_with("_PROXY")
        || n.starts_with("LD_")
}

/// Whether a layer's text fits one environment variable.
fn fits_env(text: &str) -> bool {
    text.len() <= ENV_VALUE_MAX
}

/// The most an environment layer may hold: Linux refuses a single
/// environment string over 128 KiB (`MAX_ARG_STRLEN`) when the agent starts.
const ENV_VALUE_MAX: usize = 120 << 10;

/// Where the run's folders are in the container: the project's root (its
/// workspace) and the folder the run starts in.
#[derive(Debug, Clone, Default)]
pub struct Places {
    pub workspace: String,
    pub cwd: String,
}

/// Plan the state of every client of `spec` that has a container row, for a
/// project keyed `project_key`, an agent whose home is `home`, and a run dir
/// `run` (mounted at [`super::plan::RUN_MOUNT`]), the run's folders at
/// `places` in the container. A layer that cannot be built stops the run: the
/// client would run without the gateway.
pub fn plan(spec: &LaunchSpec, project_key: &str, home: &str, run: &Path, places: &Places) -> Result<Planned> {
    let mut out = Planned::default();
    for (profile, files, launched) in clients(spec) {
        let mut one = Planned::default();
        let at = Here { spec, places };
        match plan_client(profile, files, project_key, home.trim_end_matches('/'), run, &at, &mut one) {
            Ok(()) => out.absorb(one),
            Err(e) if launched => return Err(e),
            // A tool's broken file stops only that tool: its files are
            // mounted read-only in the home, and the run names it.
            Err(e) if !linked(profile) => crate::say!(warn,
                "{} keeps its state in the project's home in this run, its provisioned files mounted read-only — {e:#}",
                profile.names[0]
            ),
            Err(e) => crate::say!(warn, "{} — {e:#}", profile.names[0]),
        }
    }
    // A tool whose state is linked from the home, with no state in this run:
    // its files mounted there would take the place of its links for good, in
    // the project's home. It gets none of them.
    for tool in &spec.tool_clients {
        let id = tool.profile.names[0];
        if linked(tool.profile) && !tool.home_files.is_empty() && !out.clients.iter().any(|c| c.id == id) {
            crate::say!(note,
                "{id} is not given its provisioned settings as a tool in this run — in the container sandbox they \
                 would take the place of the folders it keeps its state in; `ssai run {id}` runs it with them"
            );
            out.carried.extend(tool.home_files.iter().map(|f| (f.path.clone(), String::new())));
        }
    }
    // Beside the gateway's settings and read after them (by name): of one
    // variable in both, this file's value is the one.
    if let Some(settings) = &spec.claude.settings {
        let (_, inside) = write_layer(run, "claude", "run-settings.json", settings)?;
        out.layers.push(LayerCopy { from: inside, to: CLAUDE_RUN_SETTINGS.to_string() });
    }
    Ok(out)
}

/// Where a run's own Claude Code settings go.
const CLAUDE_RUN_SETTINGS: &str = "/etc/claude-code/managed-settings.d/ssai.run.json";

/// Whether the client's row sets `name` itself: a variable moving its state,
/// or one naming a settings layer.
fn row_sets(row: &profiles::ContainerState, name: &str) -> bool {
    row.vars.iter().any(|(v, _)| *v == name) || row.layers.iter().any(|(_, l)| matches!(l, Layer::Settings { var, .. } if *var == name))
}

/// Whether the client's state is linked from the home ([`profiles::ContainerState`]'s
/// `links`, `file_links`).
fn linked(profile: &AgentProfile) -> bool {
    profile.container.is_some_and(|row| !row.links.is_empty() || !row.file_links.is_empty())
}

impl Planned {
    fn absorb(&mut self, other: Planned) {
        self.volumes.extend(other.volumes);
        self.env.extend(other.env);
        self.defaults.extend(other.defaults);
        self.clients.extend(other.clients);
        self.layers.extend(other.layers);
        self.bound.extend(other.bound);
        self.writable.extend(other.writable);
        self.carried.extend(other.carried);
        for dir in other.home_dirs {
            if !self.home_dirs.contains(&dir) {
                self.home_dirs.push(dir);
            }
        }
    }
}

/// The run's folders, on the host and in the container.
struct Here<'a> {
    spec: &'a LaunchSpec,
    places: &'a Places,
}

/// [`plan`] for one client.
fn plan_client(profile: &AgentProfile, files: &[HomeFile], project_key: &str, home: &str, run: &Path, at: &Here<'_>, out: &mut Planned) -> Result<()> {
    let Some(row) = profile.container else { return Ok(()) };
    let id = profile.names[0];
    // Its state would move out of the home, where a home file no layer
    // carries is mounted: the client then keeps its state in the home, its
    // files mounted read-only there.
    if let Some(file) = files.iter().find(|f| !row.layers.iter().any(|(named, _)| *named == f.named)) {
        // A client whose state is LINKED from the home cannot: the file's
        // mount would leave a real folder where its link goes, for good.
        if linked(profile) {
            bail!(
                "{id} is provisioned with {}, which the docker sandbox does not know how to give it — run it with \
                 --sandbox native, or provision it from the template your organisation ships",
                file.named
            );
        }
        crate::say!(note,
            "{id} is provisioned with {}, which the docker sandbox gives only as a read-only file in the home — {id} \
             keeps its state in the project's home in this run",
            file.named
        );
        return Ok(());
    }
    // A client whose gateway settings ARE a file mounted over its volume
    // (`Bound`) gets its state only with that file: without it, the mount
    // point a past run left there would stand in for its configuration. That
    // file is the row's first: one after it (the key Continue's names as a
    // secret) is written only where the configuration asks for it. A
    // client of copied files gets its state with any of them provisioned;
    // every one of its copied files is then given (below), so no mount point
    // a past run left ever stands in for one. Without any, its state stays in
    // the project's home, as for any client not provisioned.
    let bound_missing = row
        .layers
        .iter()
        .find(|(_, layer)| matches!(layer, Layer::Bound(_)))
        .is_some_and(|(named, _)| !files.iter().any(|f| f.named == *named && !f.owned.is_empty()));
    let has_copied = row.layers.iter().any(|(_, layer)| matches!(layer, Layer::Copied(_)));
    let copied_given = row
        .layers
        .iter()
        .any(|(named, layer)| matches!(layer, Layer::Copied(_)) && files.iter().any(|f| f.named == *named));
    if bound_missing || (has_copied && !copied_given) {
        return Ok(());
    }
    let mount = format!("{MOUNT}/{id}");
    let under = |rel: &str| if rel.is_empty() { mount.clone() } else { format!("{mount}/{rel}") };
    out.volumes.push((volume_name(project_key, id), mount.clone()));
    let mut client =
        ClientState { id: id.to_string(), mount: mount.clone(), dirs: Vec::new(), links: Vec::new(), seeds: Vec::new(), files: Vec::new() };
    for (var, rel) in row.vars {
        out.env.push((var.to_string(), under(rel)));
        client.dirs.push(under(rel));
    }
    for (link, rel, first) in row.links.iter().map(|(l, r)| (l, r, None)).chain(row.file_links.iter().map(|(l, r, t)| (l, r, Some(t)))) {
        let Some(rest) = link.strip_prefix("~/") else { bail!("{link} is not under the home") };
        let at = format!("{home}/{rest}");
        let mut parent = Path::new(rest).parent();
        while let Some(p) = parent.filter(|p| !p.as_os_str().is_empty()) {
            let dir = format!("{home}/{}", p.display());
            if !out.home_dirs.contains(&dir) {
                out.home_dirs.push(dir);
            }
            parent = p.parent();
        }
        match first {
            None => client.dirs.push(under(rel)),
            Some(text) => client.files.push((under(rel), text.to_string())),
        }
        client.links.push((at, under(rel)));
    }
    client.seeds = row.seed.iter().map(|(file, key)| (under(file), key.to_string())).collect();
    // A run home: the client's state folder in the run, its kept entries
    // linked into the volume.
    let run_home = match row.run_home {
        Some(rh) => Some(plan_run_home(id, &rh, run, &under, &mut client, out)?),
        None => None,
    };
    for (n, (named, layer)) in row.layers.iter().enumerate() {
        let file = files.iter().find(|f| f.named == *named);
        // The client saves the file: a copy of the whole file in the run,
        // read-write — never in the volume, the key it holds gone with the
        // run. The file is the client's own configuration, copied whatever
        // its record holds (a record of nothing leaves the developer's own
        // settings).
        if let Layer::Copied(rel) = layer {
            let mut text = match file {
                Some(f) if f.path.is_file() => std::fs::read(&f.path).with_context(|| format!("read {}", f.path.display()))?,
                Some(f) if !f.owned.is_empty() => bail!("{} is not there — `ssai sync` writes it again", f.path.display()),
                // Not provisioned, or gone with nothing of the gateway's in
                // it. A run home leaves it out — its folder is new each run.
                _ if run_home.is_some() => {
                    out.carried.extend(file.map(|f| (f.path.clone(), String::new())));
                    continue;
                }
                // A file over the volume: an empty document in its place,
                // never the empty mount point an earlier run left there.
                _ => empty_document(rel).into_bytes(),
            };
            if let Some(trust) = row.run_home.and_then(|rh| rh.trust).filter(|t| t.file == *rel) {
                text = carry_trust(&text, &trust, at);
            }
            let (host, inside) = match &run_home {
                Some((dir, inside)) => (dir.join(rel), format!("{inside}/{rel}")),
                None => {
                    let dir = run.join(RUN_COPIES).join(id);
                    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
                    let name = Path::new(rel).file_name().map_or_else(|| format!("{n}"), |s| s.to_string_lossy().into_owned());
                    (dir.join(format!("{n}-{name}")), under(rel))
                }
            };
            write_private(&host, &text)?;
            if run_home.is_none() {
                out.writable.push((host, inside.clone()));
            }
            out.carried.extend(file.map(|f| (f.path.clone(), inside)));
            continue;
        }
        let Some(file) = file else { continue };
        // A record of nothing (its last gateway entry withdrawn): no layer,
        // and nothing of the file is the gateway's to mount.
        if file.owned.is_empty() {
            out.carried.push((file.path.clone(), String::new()));
            continue;
        }
        // The gateway's settings ARE the client's own file: the whole file,
        // read-only — its other settings (a provider of the developer's own)
        // are the client's too. Bound from where it is, never copied into
        // the volume.
        if let Layer::Bound(at) = layer {
            if !file.path.is_file() {
                bail!("{} is not there — `ssai sync` writes it again", file.path.display());
            }
            if !super::plan::mountable(&file.path.to_string_lossy()) {
                bail!("{} holds a `:` or `,`, which podman cannot mount", file.path.display());
            }
            out.carried.push((file.path.clone(), under(at)));
            out.bound.push((file.path.clone(), under(at)));
            continue;
        }
        let projected = project(file)?;
        let name = Path::new(named).file_name().map_or_else(|| format!("{n}"), |s| s.to_string_lossy().into_owned());
        let (host, inside) = write_layer(run, id, &format!("{n}-{name}"), &projected)?;
        out.carried.push((file.path.clone(), inside.clone()));
        match layer {
            Layer::Managed(to) => out.layers.push(LayerCopy { from: inside, to: to.to_string() }),
            Layer::Settings { var, defaults } => {
                let mut settings: Value = serde_json::from_str(&projected).context("a settings layer is JSON")?;
                let to = format!("{LAYER_DIR}/{id}/{name}");
                if let Some((defaults_var, pointers)) = defaults {
                    let low = split_off(&mut settings, pointers);
                    if low.as_object().is_some_and(|m| !m.is_empty()) {
                        let (_, low_inside) =
                            write_layer(run, id, &format!("{n}-defaults-{name}"), &(serde_json::to_string_pretty(&low)? + "\n"))?;
                        let low_to = format!("{LAYER_DIR}/{id}/defaults-{name}");
                        out.layers.push(LayerCopy { from: low_inside, to: low_to.clone() });
                        out.env.push((defaults_var.to_string(), low_to));
                    }
                    std::fs::write(&host, serde_json::to_string_pretty(&settings)? + "\n")
                        .with_context(|| format!("write {}", host.display()))?;
                }
                out.layers.push(LayerCopy { from: inside, to: to.clone() });
                out.env.push((var.to_string(), to));
            }
            Layer::Env => {
                // Within the file, the last of a name, as a dotenv loader.
                let mut vars: Vec<(String, String)> = Vec::new();
                for (k, v) in crate::writer::envfile::variables(&projected).iter().map(|(k, v)| crate::writer::envfile::as_loaded(k, v)) {
                    vars.retain(|(n, _)| *n != k);
                    vars.push((k, v));
                }
                for (k, v) in vars {
                    if sandbox_owned(&k) {
                        crate::say!(note, "{k} in {} is the sandbox's own — not given to {id}", file.path.display());
                    } else if out.defaults.iter().any(|(n, _)| *n == k) {
                        crate::say!(ssai, "{k} in {} is already given to {id} by another of its files — left out", file.path.display());
                    } else {
                        out.defaults.push((k, v));
                    }
                }
            }
            Layer::Vars { prefix, rest, lines } => {
                let format = file.format.context("a variables layer has a format")?;
                let Variables { vars, others, unnamed, forced } = as_variables(format, &projected, prefix, rest.is_some(), *lines)
                    .with_context(|| format!("read the gateway's settings in {}", file.path.display()))?;
                for key in unnamed {
                    crate::say!(note,
                        "the setting {key:?} in {} makes no variable name, or one another setting already made — \
                         not given to {id}",
                        file.path.display()
                    );
                }
                for (k, v) in vars {
                    if sandbox_owned(&k) {
                        crate::say!(note, "{k} from {} is the sandbox's own — not given to {id}", file.path.display());
                    } else if out.defaults.iter().any(|(n, _)| *n == k) {
                        crate::say!(ssai, "{k} from {} is already given to {id} by another of its files — left out", file.path.display());
                    } else if !fits_env(&v) {
                        bail!(
                            "{k} from {} is {} KiB, more than one variable can carry ({} KiB) — provision fewer models or \
                             MCP servers for this client",
                            file.path.display(),
                            v.len() >> 10,
                            ENV_VALUE_MAX >> 10
                        );
                    } else {
                        out.defaults.push((k, v));
                    }
                }
                // Set over the image's and the project's, as the client sets
                // them itself.
                for (k, v) in forced {
                    if sandbox_owned(&k) {
                        crate::say!(note, "{k} from {} is the sandbox's own — not given to {id}", file.path.display());
                    } else if out.env.iter().chain(&out.defaults).any(|(n, _)| *n == k) || row_sets(row, &k) {
                        crate::say!(ssai, "{k} from {} is already given to {id} by another of its files — left out", file.path.display());
                    } else if !fits_env(&v) {
                        bail!(
                            "{k} from {} is {} KiB, more than one variable can carry ({} KiB) — provision fewer models or \
                             MCP servers for this client",
                            file.path.display(),
                            v.len() >> 10,
                            ENV_VALUE_MAX >> 10
                        );
                    } else {
                        out.env.push((k, v));
                    }
                }
                if let (Some(to), Some(others)) = (rest, others) {
                    let (_, rest_inside) = write_layer(run, id, &format!("{n}-rest-{name}"), &print(format, &others)?)?;
                    out.layers.push(LayerCopy { from: rest_inside, to: to.to_string() });
                }
            }
            Layer::Content(var) => {
                let compact = serde_json::to_string(&serde_json::from_str::<Value>(&projected).context("a content layer is JSON")?)?;
                if !fits_env(&compact) {
                    bail!(
                        "the gateway's settings in {} are {} KiB, more than one variable can carry ({} KiB) — provision \
                         fewer models or MCP servers for this client",
                        file.path.display(),
                        compact.len() >> 10,
                        ENV_VALUE_MAX >> 10
                    );
                }
                out.env.push((var.to_string(), compact));
            }
            Layer::Bound(_) | Layer::Copied(_) => {}
        }
    }
    out.clients.push(client);
    Ok(())
}

/// A variables layer, read.
struct Variables {
    /// `(name, value)`.
    vars: Vec<(String, String)>,
    /// With `rest`: the settings that are not scalars; none when there is none.
    others: Option<Value>,
    /// The keys left out: no variable name, or the name of an earlier one.
    unnamed: Vec<String>,
    /// The `lines` setting's variables: set over the environment's, as the
    /// client sets them itself.
    forced: Vec<(String, String)>,
}

/// A variables layer's projection `text`, read in `format`: each top-level
/// entry as the variable `prefix` + its key (uppercased, `-` as `_`), a
/// scalar as its text; an entry that is not a scalar as JSON, or — with
/// `rest` — kept apart. The setting `lines` (a list of `NAME=value`) gives
/// those variables instead, without the prefix, apart (`forced`), after
/// every other setting's. A key that makes no variable
/// name, or the name an earlier key made, is left out (a line too); a null is
/// left out.
fn as_variables(format: TemplateFormat, text: &str, prefix: &str, rest: bool, lines: Option<&str>) -> Result<Variables> {
    let doc: Value = match format {
        TemplateFormat::Json => serde_json::from_str(text)?,
        TemplateFormat::Toml => ::toml::from_str(text)?,
        TemplateFormat::Yaml if text.trim().is_empty() => Value::Object(serde_json::Map::new()),
        TemplateFormat::Yaml => yaml_serde::from_str(text)?,
        TemplateFormat::Shell | TemplateFormat::Text => bail!("a {format:?} file cannot be read as variables"),
    };
    let Value::Object(entries) = doc else { bail!("it is not a mapping of settings") };
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut others = serde_json::Map::new();
    let mut unnamed = Vec::new();
    let is_name = |name: &str, vars: &[(String, String)]| {
        name.bytes().next().is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
            && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && !vars.iter().any(|(n, _)| n == name)
    };
    let mut line_list = None;
    for (key, value) in entries {
        if lines == Some(key.as_str()) && !value.is_null() {
            line_list = Some((key, value));
            continue;
        }
        let name = format!("{prefix}{}", key.to_ascii_uppercase().replace('-', "_"));
        let valid = is_name(&name, &vars);
        let scalar = match &value {
            Value::Null => continue,
            Value::String(s) => Some(s.clone()),
            Value::Bool(_) | Value::Number(_) => Some(value.to_string()),
            Value::Array(_) | Value::Object(_) => None,
        };
        match scalar {
            None if rest => {
                others.insert(key, value);
            }
            _ if !valid => unnamed.push(key),
            Some(text) => vars.push((name, text)),
            None => vars.push((name, serde_json::to_string(&value)?)),
        }
    }
    // Last: a setting's own variable wins over a line of the same name, as
    // the client applies its lines after reading its settings.
    let mut forced: Vec<(String, String)> = Vec::new();
    if let Some((key, value)) = line_list {
        let Value::Array(items) = value else {
            unnamed.push(key);
            return Ok(Variables { vars, others: (!others.is_empty()).then_some(Value::Object(others)), unnamed, forced });
        };
        for item in items {
            // Name and value trimmed, as Aider reads them.
            match item.as_str().and_then(|line| line.split_once('=')).map(|(n, v)| (n.trim(), v.trim())) {
                // A repeated line: the last one, as the client applies them in order.
                Some((name, v)) if is_name(name, &vars) => {
                    forced.retain(|(n, _)| n != name);
                    forced.push((name.to_string(), v.to_string()));
                }
                // The name alone: the value may be a secret (a line with no
                // name is no more than its length).
                _ => unnamed.push(match item.as_str().map(|l| l.split_once('=')) {
                    Some(Some((name, _))) => format!("{key}: {}", name.trim()),
                    Some(None) => format!("{key}: a line of {} characters with no `=`", item.as_str().map_or(0, |l| l.chars().count())),
                    None => format!("{key}: a line that is not text"),
                }),
            }
        }
    }
    Ok(Variables { vars, others: (!others.is_empty()).then_some(Value::Object(others)), unnamed, forced })
}

/// `value` written in `format`.
fn print(format: TemplateFormat, value: &Value) -> Result<String> {
    Ok(match format {
        TemplateFormat::Json => serde_json::to_string_pretty(value)? + "\n",
        TemplateFormat::Toml => ::toml::to_string(value)?,
        TemplateFormat::Yaml => yaml_serde::to_string(value)?,
        TemplateFormat::Shell | TemplateFormat::Text => bail!("a {format:?} file cannot hold settings"),
    })
}

/// The gateway's part of `file`, from its record.
fn project(file: &HomeFile) -> Result<String> {
    let shown = file.path.display();
    let format = file.format.with_context(|| format!("{shown} is in a format this ssai does not read — run `ssai update`"))?;
    let text = std::fs::read_to_string(&file.path)
        .with_context(|| format!("read {shown}, which holds the client's gateway settings — run `ssai sync` to write it again"))?;
    crate::writer::project(format, &text, &file.owned)
        .with_context(|| format!("read the gateway's settings in {shown} — fix the file or run `ssai sync`"))
}

/// A client's run home: its folder in the run (made private, mounted
/// read-write at `/ssai-run-home/<client>`, named by the row's variable),
/// each kept entry a link to the same name in the volume — a folder made
/// there. Returns the folder and its container path.
fn plan_run_home(
    id: &str,
    rh: &RunHome,
    run: &Path,
    under: &dyn Fn(&str) -> String,
    client: &mut ClientState,
    out: &mut Planned,
) -> Result<(PathBuf, String)> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = run.join(RUN_COPIES);
    std::fs::create_dir_all(&parent).with_context(|| format!("create {}", parent.display()))?;
    let dir = parent.join(format!("home-{id}"));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).with_context(|| format!("create {}", dir.display()))?;
    for (entry, is_dir) in rh.kept {
        // Its target is a container path: dangling here, there in the run.
        std::os::unix::fs::symlink(under(entry), dir.join(entry)).with_context(|| format!("link {entry}"))?;
        if *is_dir {
            client.dirs.push(under(entry));
        }
    }
    let inside = format!("{RUN_HOME_MOUNT}/{id}");
    out.env.push((rh.var.to_string(), inside.clone()));
    out.writable.push((dir.clone(), inside.clone()));
    Ok((dir, inside))
}

/// `text`, a client's copied file, with the developer's trust answer for the
/// run's folder ([`profiles::TrustCarry`]) written under the folder's
/// container paths. The client keys a folder by the repository it is in
/// (its top: the first folder up holding `.git`), else the folder itself. On
/// the host that key gives the answer; in the container the same folder is
/// the run's folder (the client's key when the image has no git, or the
/// repository is above the project and not mounted) or, for a repository in
/// the project, its place under the workspace. Only an answer among the
/// carried values is written; anything else (no answer, a file or an object
/// that does not parse) leaves `text` as it is, and the client asks. A file
/// it writes holds the same document, its keys in sorted order.
fn carry_trust(text: &[u8], trust: &profiles::TrustCarry, at: &Here<'_>) -> Vec<u8> {
    let Ok(mut doc) = serde_json::from_slice::<Value>(text) else { return text.to_vec() };
    let Ok(cwd) = std::fs::canonicalize(&at.spec.cwd) else { return text.to_vec() };
    let host_key = cwd.ancestors().find(|d| d.join(".git").exists()).unwrap_or(&cwd).to_path_buf();
    let answer = doc
        .get(trust.key)
        .and_then(Value::as_object)
        .and_then(|m| m.get(host_key.to_str()?))
        .and_then(Value::as_str)
        .filter(|v| trust.values.contains(v))
        .map(str::to_string);
    let Some(answer) = answer else { return text.to_vec() };
    // Both keys as FreeHand gives them: without a trailing `/`.
    let mut keys = vec![at.places.cwd.trim_end_matches('/').to_string()];
    if let Ok(root) = std::fs::canonicalize(&at.spec.project_root)
        && let Ok(rel) = host_key.strip_prefix(&root)
    {
        let workspace = at.places.workspace.trim_end_matches('/');
        keys.push(if rel.as_os_str().is_empty() { workspace.to_string() } else { format!("{workspace}/{}", rel.display()) });
    }
    let Some(map) = doc.get_mut(trust.key).and_then(Value::as_object_mut) else { return text.to_vec() };
    for k in keys {
        map.insert(k, Value::String(answer.clone()));
    }
    serde_json::to_vec_pretty(&doc).map(|mut v| {
        v.push(b'\n');
        v
    }).unwrap_or_else(|_| text.to_vec())
}

/// A document holding nothing, in the format the file's name gives: what a
/// client reads as an absent file.
fn empty_document(file: &str) -> String {
    if file.ends_with(".json") { "{}\n".to_string() } else { String::new() }
}

/// `bytes` written to `path`, readable by its owner alone: it holds a key.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes).with_context(|| format!("write {}", path.display()))
}

/// Write a layer into the run dir: its path there, and in the container.
fn write_layer(run: &Path, client: &str, name: &str, text: &str) -> Result<(PathBuf, String)> {
    let dir = run.join(RUN_LAYERS).join(client);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let host = dir.join(name);
    std::fs::write(&host, text).with_context(|| format!("write {}", host.display()))?;
    Ok((host, format!("{}/{RUN_LAYERS}/{client}/{name}", super::plan::RUN_MOUNT)))
}

/// Move the members at `pointers` (JSON pointers) out of `doc` into a new
/// object, at the same places.
fn split_off(doc: &mut Value, pointers: &[&str]) -> Value {
    let mut low = Value::Object(serde_json::Map::new());
    for pointer in pointers {
        let Some((parent, last)) = pointer.rsplit_once('/') else { continue };
        let last = last.replace("~1", "/").replace("~0", "~");
        let holder = if parent.is_empty() { Some(&mut *doc) } else { doc.pointer_mut(parent) };
        let Some(value) = holder.and_then(Value::as_object_mut).and_then(|m| m.remove(&last)) else { continue };
        let mut at = Some(&mut low);
        for token in parent.split('/').skip(1).map(|t| t.replace("~1", "/").replace("~0", "~")) {
            at = at.and_then(Value::as_object_mut).map(|m| m.entry(token).or_insert_with(|| Value::Object(serde_json::Map::new())));
        }
        if let Some(map) = at.and_then(Value::as_object_mut) {
            map.insert(last, value);
        }
    }
    low
}

/// Init's root step, before anything runs as the agent: each volume's top
/// the agent's (a fresh volume's is the container root's, which a keep-id
/// agent cannot write — its top only, never a walk), and each layer copied
/// into a folder of the container's own, root's, readable by all.
pub fn install(clients: &[ClientState], layers: &[LayerCopy], uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for client in clients {
        let m = std::fs::symlink_metadata(&client.mount).with_context(|| format!("the state volume {} is not mounted", client.mount))?;
        if m.is_dir() && m.uid() != uid {
            std::os::unix::fs::lchown(&client.mount, Some(uid), Some(gid))
                .with_context(|| format!("give {} to the agent user", client.mount))?;
        }
    }
    for layer in layers {
        let text = std::fs::read(&layer.from).with_context(|| format!("read {}", layer.from))?;
        let to = Path::new(&layer.to);
        if install_file(to, &text, uid)? {
            crate::say!(ssai, "the image's {} is replaced by the gateway's settings in this run", layer.to);
        }
    }
    Ok(())
}

/// The developer's `identity` added last to the image's system git
/// configuration — `/etc/gitconfig`, which a distribution's git and GitPython
/// (Aider) read, and `/usr/local/etc/gitconfig` when the image has a git
/// built under `/usr/local` — its text kept, so the identity wins over the
/// image's own; one set in the home or the repository still wins, as
/// natively. Fixed paths, written as root (the agent cannot change them); no
/// program is run and no path is taken from the environment. Not essential
/// to the run: what fails is named, and the run goes on.
pub fn install_git_identity(identity: &[(String, String)], env: &[(String, String)], uid: u32) -> Result<()> {
    if identity.is_empty() {
        return Ok(());
    }
    // Read only to name it: git told to read another system file, or none.
    for name in ["GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM"] {
        let set = env.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.clone()).or_else(|| std::env::var(name).ok());
        if set.is_some_and(|v| !v.is_empty()) {
            crate::say!(note, "{name} is set in this sandbox, so the agent's git may not read your identity from its system configuration");
        }
    }
    let mut files = vec![Path::new("/etc/gitconfig")];
    if ["/usr/local/bin/git", "/usr/local/libexec/git-core"].iter().any(|p| std::fs::symlink_metadata(p).is_ok()) {
        files.push(Path::new("/usr/local/etc/gitconfig"));
    }
    for file in files {
        if let Err(e) = add_git_identity(file, identity, uid) {
            crate::say!(warn, "the agent's git is not given your identity — {e:#}");
        }
    }
    Ok(())
}

fn add_git_identity(system: &Path, identity: &[(String, String)], uid: u32) -> Result<()> {
    let shown = system.display();
    if identity.is_empty() {
        return Ok(());
    }
    let mut text = match std::fs::symlink_metadata(system) {
        Ok(m) if m.is_file() => std::fs::read(system).with_context(|| format!("read the image's {shown}"))?,
        Ok(_) => bail!("the image's {shown} is not a plain file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("read the image's {shown}")),
    };
    if !text.is_empty() && !text.ends_with(b"\n") {
        text.push(b'\n');
    }
    text.extend_from_slice(b"# Your identity, given by ssai for this run.\n");
    text.extend_from_slice(crate::sandbox::git_identity::config_text(identity).as_bytes());
    install_file(system, &text, uid).map(|_| ())
}

/// Write `text` at `to` as root, readable by all: never through a link at or
/// above it, nor into a folder the agent owns or others may write. A new file
/// is renamed over the one the image left (which keeps its owner and its
/// other names, a hard link, when written in place), so a failed write leaves
/// that one as it was. `true`: the image had one there.
fn install_file(to: &Path, text: &[u8], uid: u32) -> Result<bool> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    let shown = to.display();
    // Never through a link the image left above it, nor into a folder the
    // agent owns (it could swap the file): the file is root's.
    for above in to.ancestors().skip(1) {
        let Ok(m) = std::fs::symlink_metadata(above) else { continue };
        if m.file_type().is_symlink() {
            bail!("{} is a link in the image — the sandbox does not install {shown} through it", above.display());
        }
        if uid != 0 && m.uid() == uid {
            bail!("{} is the agent user's in the image — the sandbox does not install {shown} in it", above.display());
        }
        // Writable by a group or by all, without the sticky bit: the agent
        // may be among them.
        if m.is_dir() && m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
            bail!("{} is writable by others in the image — the sandbox does not install {shown} in it", above.display());
        }
    }
    let replaced = match std::fs::symlink_metadata(to) {
        Ok(m) if m.is_file() => true,
        Ok(_) => bail!("{shown} is not a plain file in the image — the sandbox does not install over it"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("read {shown}")),
    };
    let (Some(parent), Some(name)) = (to.parent(), to.file_name()) else { bail!("{shown} names no file") };
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(parent).with_context(|| format!("create {}", parent.display()))?;
    let mut suffix = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut suffix);
    let tmp = parent.join(format!(".{}.ssai-{}", name.to_string_lossy(), hex::encode(suffix)));
    let written = (|| {
        // Never through a link at the new file's place.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("write {shown}"))?;
        std::io::Write::write_all(&mut f, text).with_context(|| format!("write {shown}"))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, to).with_context(|| format!("install {shown}"))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map(|()| replaced)
}

/// `__sandbox-state`, as the agent: each client's folders in its volume, the
/// links from its home into it, and its first-run keys. A home entry that is
/// already something else is left as it is and named: what is in it is the
/// project's (an image's, or an earlier run's), not the volume's.
pub fn prepare(clients: &[ClientState]) -> Result<()> {
    for client in clients {
        prepare_one(client)?;
    }
    Ok(())
}

fn prepare_one(client: &ClientState) -> Result<()> {
    // What is in the volume is reset alone; what is in the home with the
    // project's home.
    let in_volume = || {
        format!(
            "{id}'s state in this project could not be prepared — `ssai sandbox prune --project --state --client {id}` \
             starts it afresh (and removes nothing else)",
            id = client.id
        )
    };
    let in_home = || {
        format!(
            "{id}'s folders in this project's home could not be linked to its state — `ssai sandbox prune --project` \
             starts the home afresh (with the project's image and engine cache)",
            id = client.id
        )
    };
    prepare_volume(client).with_context(in_volume)?;
    prepare_links(client).with_context(in_home)?;
    for (file, key) in &client.seeds {
        seed(Path::new(file), key).with_context(in_volume)?;
    }
    Ok(())
}

fn prepare_volume(client: &ClientState) -> Result<()> {
    for dir in &client.dirs {
        std::fs::create_dir_all(dir).with_context(|| format!("create {dir}"))?;
    }
    for (file, text) in &client.files {
        if std::fs::symlink_metadata(file).is_ok() {
            continue;
        }
        // Whole or not at all: written aside, then linked into place, never
        // over one there — another run of the project may make it meanwhile.
        let mut suffix = [0u8; 8];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut suffix);
        let tmp = format!("{file}.ssai-{}", hex::encode(suffix));
        let made = std::fs::write(&tmp, text.as_bytes()).with_context(|| format!("write {file}")).and_then(|()| {
            match std::fs::hard_link(&tmp, file) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e).with_context(|| format!("create {file}")),
                _ => Ok(()),
            }
        });
        let _ = std::fs::remove_file(&tmp);
        made?;
    }
    Ok(())
}

fn prepare_links(client: &ClientState) -> Result<()> {
    for (at, target) in &client.links {
        let at = Path::new(at);
        match std::fs::symlink_metadata(at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = at.parent() {
                    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
                }
                // Another run of the project may make the same link meanwhile.
                match std::os::unix::fs::symlink(target, at) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && std::fs::read_link(at).is_ok_and(|t| t == Path::new(target)) => {}
                    Err(e) => return Err(e).with_context(|| format!("link {} to {target}", at.display())),
                }
            }
            Err(e) => return Err(e).with_context(|| format!("read {}", at.display())),
            Ok(m) if m.file_type().is_symlink() && std::fs::read_link(at).is_ok_and(|t| t == Path::new(target)) => {}
            Ok(_) => crate::say!(note,
                "{} is not kept between runs: it is already in this project's home (`ssai sandbox prune --project` \
                 removes that home, with the project's image and engine cache)",
                at.display()
            ),
        }
    }
    Ok(())
}

/// Set `key` to `true` in the JSON object `file` when absent; create the
/// file when there is none. One that is not a JSON object is left alone.
fn seed(file: &Path, key: &str) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // None there: created whole, never over one another run made meanwhile.
    let fresh = serde_json::to_string_pretty(&serde_json::json!({ key: true }))? + "\n";
    match std::fs::OpenOptions::new().write(true).create_new(true).open(file) {
        Ok(mut f) => return std::io::Write::write_all(&mut f, fresh.as_bytes()).with_context(|| format!("write {}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("write {}", file.display())),
    }
    let mut doc = match std::fs::read_to_string(file) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(map)) => map,
            _ => {
                crate::say!(warn, "{} is not a JSON object — {key} is not set in it", file.display());
                return Ok(());
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::Map::new(),
        Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
    };
    if doc.contains_key(key) {
        return Ok(());
    }
    doc.insert(key.to_string(), Value::Bool(true));
    // Whole or not at all: the tool, or another run of the project, may be
    // writing it. A name of its own, never a pid (each container has pid 1…).
    let mut suffix = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut suffix);
    let tmp = file.with_extension(format!("ssai-{}", hex::encode(suffix)));
    // The file's own mode, kept (Claude's holds its account at 0600).
    let mode = std::fs::metadata(file).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, (serde_json::to_string_pretty(&Value::Object(doc)).unwrap_or_default() + "\n").as_bytes()))
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)))
        .and_then(|()| std::fs::rename(&tmp, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("write {}", file.display()))
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
