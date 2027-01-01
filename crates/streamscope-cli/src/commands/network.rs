//! Sandbox network profiles on the developer's machine: their own profiles
//! (`network.json`, in the config directory no run is granted), the choice a
//! run makes among them, and `ssai network list | show | check`.
//!
//! `network.json` is keyed by gateway — the origin (`https://gw.example`),
//! or `origin#slug` for one organisation of a gateway that serves several —
//! because the groups and presets a profile names are that gateway's:
//!
//! ```json
//! { "https://gw.example": {
//!     "default": "dev",
//!     "profiles": { "dev": { "extends": "workspace", "allow": ["my-box.example.org"] } } } }
//! ```
//!
//! A run picks, first that applies: `--network <name>`, then the project's
//! `sandbox.json` `network`, then the file's `default`, then the workspace
//! profile. A name is `gateway`, `workspace` (or `policy`), a local profile,
//! a preset no local profile shadows, or one of the project's own profiles,
//! `project:<name>` (`.streamscopeai/network.json`). The project's choice
//! other than `gateway`, and a project profile however named, is applied only
//! while it is no wider than the developer approved it (`ssai network trust`,
//! `ssai run --trust-network`; [`super::project_network`]).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use streamscope_client_templates::destination::{Destination, Mode, NameDecision, Policy};
use streamscope_client_templates::network_profile::{
    check_name, Catalog, Kind, Origin, Part, ProfileDocument, ProfileError, Resolved, Verdict, GATEWAY, PROJECT_PREFIX, RESERVED,
    WORKSPACE,
};

use super::project_network::{self, Approval, Project, Standing};
use crate::api::ClientAccess;

/// The file's name, in the config directory.
pub const FILE: &str = "network.json";

/// One gateway's entry in `network.json`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayProfiles {
    /// The profile a run picks when nothing else names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileDocument>,
}

/// `network.json`'s path.
pub fn path() -> Result<PathBuf> {
    Ok(crate::state::config_dir()?.join(FILE))
}

/// The entry for the gateway `host_key` (`origin#slug`) in the file's text:
/// the one keyed by it, else by its origin. A file that does not read is an
/// error naming it.
fn entry_in(text: &str, host_key: &str, shown: &std::path::Path) -> Result<Option<GatewayProfiles>> {
    let mut file: BTreeMap<String, GatewayProfiles> =
        serde_json::from_str(text).with_context(|| format!("read {}", shown.display()))?;
    let origin = host_key.split('#').next().unwrap_or(host_key);
    Ok(file.remove(host_key).or_else(|| file.remove(origin)))
}

/// The developer's profiles for the gateway `host_key`; none without a file.
pub fn load_for(host_key: &str) -> Result<Option<GatewayProfiles>> {
    let path = path()?;
    match std::fs::read_to_string(&path) {
        Ok(text) => entry_in(&text, host_key, &path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// The developer's profiles for `host_key`, as a choice naming `explicit`
/// reads them. A file that does not read refuses only a choice that reads
/// it: one naming `gateway`, `workspace` or a project profile does not (a
/// warning says the file was not read), nor does any choice while the
/// administrator turns local profiles off.
pub fn load_for_choice(access: &ClientAccess, host_key: &str, explicit: Option<&str>) -> Result<Option<GatewayProfiles>> {
    match load_for(host_key) {
        Ok(local) => Ok(local),
        Err(_) if !access.sandbox.settings.local_profiles => Ok(None),
        Err(e) if explicit.is_some_and(|n| RESERVED.contains(&n) || n.starts_with(PROJECT_PREFIX)) => {
            crate::ui::warn("", format_args!("{e:#} — not read"));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// What named the profile a run uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `--network`.
    Flag,
    /// The project's `sandbox.json`.
    SandboxFile,
    /// `network.json`'s `default`.
    Default,
    /// Nothing named one: the workspace profile.
    Workspace,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::Flag => "--network",
            Source::SandboxFile => "the project's sandbox.json",
            Source::Default => "your default",
            Source::Workspace => "the workspace's",
        }
    }
}

/// The profile a run uses, what named it, and the lines to warn with.
pub struct Choice {
    pub resolved: Resolved,
    pub source: Source,
    pub warnings: Vec<String>,
}

impl Choice {
    /// The guard's policy, the gateway aside.
    pub fn policy(&self) -> Policy {
        self.resolved.policy()
    }

    /// The banner's name for it: `network profile 'dev' (local, inherits the
    /// workspace's; your default)`.
    pub fn label(&self) -> String {
        describe(&self.resolved, Some(self.source))
    }
}

/// How `resolved` is named in a line: its name, its kind, whether it
/// inherits, and (`source`) what named it.
fn describe(resolved: &Resolved, source: Option<Source>) -> String {
    let base = match resolved.kind {
        Kind::Gateway => "the gateway-only network profile".to_string(),
        Kind::Workspace => "the workspace network profile".to_string(),
        kind => format!(
            "network profile '{}' ({}, {})",
            resolved.address(),
            kind.as_str(),
            if resolved.inherits() { "inherits" } else { "standalone" }
        ),
    };
    match source {
        Some(s) if s != Source::Workspace => format!("{base}, from {}", s.label()),
        _ => base,
    }
}

/// The developer's profiles a run may pick: those whose name is a handle and
/// not reserved; each other one is left out, said in `warnings`.
fn usable_locals(local: &GatewayProfiles, warnings: &mut Vec<String>) -> BTreeMap<String, ProfileDocument> {
    local
        .profiles
        .iter()
        .filter(|(name, _)| match check_name(name) {
            Ok(()) => true,
            Err(e) => {
                warnings.push(format!("ignoring your network profile in {FILE}: {e}"));
                false
            }
        })
        .map(|(name, doc)| (name.clone(), doc.clone()))
        .collect()
}

/// The profiles a run may name besides the administrator's: the developer's
/// (`local`) and the project's, only while the administrator allows local
/// profiles; the presets; and why the project's file did not read.
struct Parts {
    presets: BTreeMap<String, ProfileDocument>,
    locals: BTreeMap<String, ProfileDocument>,
    projects: BTreeMap<String, ProfileDocument>,
    project_error: Option<String>,
}

impl Parts {
    fn new(access: &ClientAccess, local: Option<&GatewayProfiles>, project: Option<&Project>, warnings: &mut Vec<String>) -> Parts {
        let allowed = access.sandbox.settings.local_profiles;
        let presets = access.sandbox.presets.iter().map(|p| (p.name.clone(), p.document.clone())).collect();
        let locals = match local {
            Some(l) if allowed => usable_locals(l, warnings),
            _ => BTreeMap::new(),
        };
        let (projects, project_error) = match project.map(|p| &p.profiles) {
            Some(Ok(profiles)) if allowed => (profiles.clone(), None),
            Some(Err(e)) if allowed => (BTreeMap::new(), Some(e.clone())),
            _ => (BTreeMap::new(), None),
        };
        Parts { presets, locals, projects, project_error }
    }

    fn catalog<'a>(&'a self, access: &'a ClientAccess) -> Catalog<'a> {
        Catalog {
            groups: &access.sandbox.groups,
            workspace: &access.sandbox.workspace,
            presets: &self.presets,
            locals: &self.locals,
            projects: &self.projects,
        }
    }
}

/// Resolve `name`, which `source` names explicitly: one that does not
/// resolve refuses, saying why — a name only the developer's or the
/// project's file holds while the administrator turns those off, or the
/// project's file that does not read.
fn resolve_named(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    parts: &Parts,
    name: &str,
    source: Source,
) -> Result<Resolved> {
    let allowed = access.sandbox.settings.local_profiles;
    parts.catalog(access).resolve(name).map_err(|e| {
        let not_found = matches!(e, ProfileError::NotFound { .. });
        let is_project = name.starts_with(PROJECT_PREFIX);
        if not_found && is_project && !allowed {
            anyhow::anyhow!(
                "{} names '{name}', a project network profile, and your administrator turns local and project profiles off for this workspace. \
                 To ask that it is offered: ssai request network-profile {}",
                source.label(),
                crate::sandbox::trust::plain(name)
            )
        } else if not_found && is_project && let Some(why) = &parts.project_error {
            anyhow::anyhow!("{} names '{name}': {why}", source.label())
        } else if not_found && !allowed && local.is_some_and(|l| l.profiles.contains_key(name)) {
            anyhow::anyhow!(
                "{} names '{name}', a local network profile, and your administrator turns them off for this workspace. \
                 To ask that it is offered: ssai request network-profile {}",
                source.label(),
                crate::sandbox::trust::plain(name)
            )
        } else {
            anyhow::anyhow!("{}: {e}", source.label())
        }
    })
}

/// Choose the profile a run uses (see the module doc). `flag` and the
/// project's `sandbox.json` choice are explicit: one that does not resolve
/// refuses the run, and so does the project's choice (other than `gateway`)
/// or a project profile wider than approved (a narrower one runs, said). A `default` naming
/// what was withdrawn (an unknown profile, base or group) falls back to the
/// gateway alone, with a warning; any other error in it refuses the run.
/// With local profiles off, the developer's file is not read (one warning),
/// and a name only it or the project's file holds is refused, saying why.
pub fn choose(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    flag: Option<&str>,
    project: Option<&Project>,
) -> Result<Choice> {
    let mut warnings = Vec::new();
    let allowed = access.sandbox.settings.local_profiles;
    if !allowed && local.is_some_and(|l| !l.profiles.is_empty() || l.default.is_some()) {
        warnings.push(format!(
            "your administrator turns local network profiles off for this workspace: {FILE} is not read"
        ));
    }
    let parts = Parts::new(access, local, project, &mut warnings);
    let catalog = parts.catalog(access);
    let in_file = project.and_then(|p| p.named.as_deref());
    let (resolved, source) = if let Some(name) = flag {
        let r = resolve_named(access, local, &parts, name, Source::Flag)?;
        // The flag is the developer's; a project profile's content is the
        // repository's, so it is approved like the project's own choice.
        if r.kind == Kind::Project
            && let Some(p) = project
        {
            warnings.extend(p.require_approval(&r, Source::Flag.label())?);
        }
        (r, Source::Flag)
    } else if let (Some(name), Some(p)) = (in_file, project) {
        let r = resolve_named(access, local, &parts, name, Source::SandboxFile)?;
        // A project file — one a cloned repository ships, or the agent
        // writes on a tier that leaves `.streamscopeai/` writable — may
        // always narrow to `gateway`; anything else no wider than you
        // approved it.
        if r.kind != Kind::Gateway {
            warnings.extend(p.require_approval(&r, "the project's sandbox.json")?);
        }
        (r, Source::SandboxFile)
    } else if let Some(name) = local.filter(|_| allowed).and_then(|l| l.default.as_deref()) {
        match catalog.resolve(name) {
            // A project profile's content is the repository's, whoever names
            // it: approved like the project's own choice.
            Ok(r) if r.kind == Kind::Project => {
                if let Some(p) = project {
                    warnings.extend(p.require_approval(&r, Source::Default.label())?);
                }
                (r, Source::Default)
            }
            Ok(r) => (r, Source::Default),
            // What the default names was withdrawn (a preset or a group the
            // administrator removed): the gateway alone, the narrowest — the
            // workspace's could be wider than what the default chose — said
            // aloud. Anything else refuses: a block this build cannot read
            // left out would allow what it blocks.
            Err(e @ (ProfileError::NotFound { .. } | ProfileError::UnknownBase { .. } | ProfileError::UnknownGroup { .. })) => {
                warnings.push(format!(
                    "your default network profile does not apply ({e}) — the gateway alone, until you fix it or name one with --network"
                ));
                (catalog.resolve(GATEWAY)?, Source::Default)
            }
            Err(e) => bail!("{}: {e}", Source::Default.label()),
        }
    } else {
        (catalog.resolve(WORKSPACE)?, Source::Workspace)
    };
    for s in &resolved.skipped {
        warnings.push(format!("ignoring the allowed destination {:?} of {} ({})", s.entry, s.origin, s.error));
    }
    Ok(Choice { resolved, source, warnings })
}

/// What the profile `name` allows and the workspace's does not, for a request
/// to the administrator.
pub fn beyond_the_workspace(access: &ClientAccess, host_key: &str, name: &str) -> Result<Vec<String>> {
    let local = load_for_choice(access, host_key, Some(name))?;
    let project = if name.starts_with(PROJECT_PREFIX) { Some(project_here_without_choice(host_key)?) } else { None };
    beyond(access, local.as_ref(), project.as_ref(), name)
}

/// The name of the chosen profile, as a run selects it, and what it opens
/// beyond the workspace's: what only it allows, and what the workspace blocks
/// and it does not. `None` unless it is one of the developer's own or of the
/// project, and the administrator is shown those.
pub fn to_report(access: &ClientAccess, choice: &Choice) -> Option<(String, Vec<String>)> {
    if !access.sandbox.settings.own_profiles_shown || !matches!(choice.resolved.kind, Kind::Local | Kind::Project) {
        return None;
    }
    let mut unread = Vec::new();
    let workspace = Parts::new(access, None, None, &mut unread).catalog(access).resolve(WORKSPACE).ok()?.policy();
    let opens = choice.policy().opens_beyond(&workspace);
    (!opens.is_empty()).then(|| (choice.resolved.address(), opens))
}

fn beyond(access: &ClientAccess, local: Option<&GatewayProfiles>, project: Option<&Project>, name: &str) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let parts = Parts::new(access, local, project, &mut warnings);
    for w in &warnings {
        crate::ui::warn("", format_args!("{w}"));
    }
    let of = |n: &str| Ok::<_, anyhow::Error>(resolve_named(access, local, &parts, n, Source::Flag)?.policy());
    let entries = of(name)?.allows_beyond(&of(WORKSPACE)?);
    if entries.is_empty() {
        bail!("'{name}' allows nothing the workspace's network profile does not");
    }
    Ok(entries)
}

/// The profile `name` as its file has it, to offer to the whole workspace, and
/// the name it is asked under. Read whether or not own profiles may be used: a
/// developer who may not use theirs asks for it. One that builds on another
/// profile of the developer's is refused, for nobody else has that one.
pub fn to_share(access: &ClientAccess, host_key: &str, name: &str) -> Result<(String, ProfileDocument)> {
    let (profiles, file) = match name.strip_prefix(PROJECT_PREFIX) {
        Some(_) => {
            let project = project_here_without_choice(host_key)?;
            (project.profiles.map_err(anyhow::Error::msg)?, "this project")
        }
        None => (load_for(host_key)?.map(|l| l.profiles).unwrap_or_default(), FILE),
    };
    shareable(access, &profiles, name).with_context(|| format!("the profile {name:?} of {file} cannot be asked for"))
}

fn shareable(access: &ClientAccess, own: &BTreeMap<String, ProfileDocument>, name: &str) -> Result<(String, ProfileDocument)> {
    let short = name.strip_prefix(PROJECT_PREFIX).unwrap_or(name);
    let document = own.get(short).context("there is none of this name")?;
    if let Some(base) = &document.extends
        && !RESERVED.contains(&base.as_str())
        && !access.sandbox.presets.iter().any(|p| p.name == *base)
    {
        bail!("it builds on {base:?}, which your workspace does not offer: write what that one allows in this one");
    }
    Ok((short.to_string(), document.clone()))
}

/// What `ssai network trust` approves: the profile `name` names (the one the
/// project's `sandbox.json` names when `None`), resolved, with what was
/// approved before. `Ok(None)`: the gateway alone, which needs no approval.
fn to_trust(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    project: &Project,
    name: Option<&str>,
) -> Result<Option<(Resolved, Approval, Option<Approval>)>> {
    let name = match name.or(project.named.as_deref()) {
        Some(n) => n,
        None => bail!(
            "the project's {} names no network profile — name the one to approve: `ssai network trust project:<name>`",
            crate::sandbox::DOCKER_SANDBOX_FILE
        ),
    };
    let mut warnings = Vec::new();
    let parts = Parts::new(access, local, Some(project), &mut warnings);
    let source = if project.named.as_deref() == Some(name) { Source::SandboxFile } else { Source::Flag };
    let resolved = resolve_named(access, local, &parts, name, source)?;
    if resolved.kind == Kind::Gateway {
        return Ok(None);
    }
    let before = project.approvals.as_ref().ok().and_then(|a| a.get(&resolved.address()).cloned());
    let now = Approval::of(&resolved);
    Ok(Some((resolved, now, before)))
}

/// How an approval is consented to.
#[derive(Debug, Clone, Copy)]
enum Consent<'a> {
    /// `ssai network trust`: `--digest` naming the policy as it resolves now,
    /// or a yes at a terminal.
    Asked { digest: Option<&'a str> },
    /// `ssai run --trust-network`: the flag is the consent.
    Given,
}

/// Approve `target` ([`to_trust`]) for `project` on the gateway `host_key`,
/// as `consent` allows: print what is approved — all of it, or what changed
/// since the last approval — and its digest, then record it in `trust`
/// ([`project_network::record`]; refused from inside a sandboxed run, which
/// cannot write there) and keep it in `project` for the rest of the command.
fn approve(
    trust: &std::path::Path,
    host_key: &str,
    project: &mut Project,
    target: (Resolved, Approval, Option<Approval>),
    consent: Consent<'_>,
) -> Result<()> {
    let (resolved, now, before) = target;
    let address = resolved.address();
    if project_network::standing(before.as_ref(), &now) == project_network::Standing::Same {
        println!("'{address}' is approved for {}, as it resolves now.", project.key);
        return Ok(());
    }
    print!("{}", show_text(&resolved, None));
    // A record that does not hold counts as none: the whole policy is shown.
    match before.as_ref().filter(|b| b.holds()) {
        Some(b) => print!("Since you approved it:\n{}", project_network::diff(b, &now)),
        None => print!("Not approved yet; it allows:\n{}", project_network::listing(&now)),
    }
    println!("digest: {}", now.digest);
    match consent {
        Consent::Given => {}
        Consent::Asked { digest: Some(d) } if d == now.digest => {}
        Consent::Asked { digest: Some(d) } => bail!(
            "'{address}' no longer resolves to {d} (it is {} now, above) — read it, then approve what you read",
            now.digest
        ),
        Consent::Asked { digest: None } => {
            use std::io::IsTerminal;
            if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
                bail!(
                    "not at a terminal: approve with `--digest`, naming the digest `ssai network show {address}` printed for \
                     what you read"
                );
            }
            if !super::session::confirm_no(&format!("Approve '{address}' for {}?", project.key))? {
                bail!("not approved");
            }
        }
    }
    project_network::record(trust, host_key, &project.key, &address, now.clone())?;
    if let Ok(approvals) = project.approvals.as_mut() {
        approvals.insert(address.clone(), now);
    } else {
        project.approvals = Ok(BTreeMap::from([(address.clone(), now)]));
    }
    println!(
        "Approved '{address}' for {} on {host_key} (recorded in {}). A run asks again if it allows more.",
        project.key,
        trust.display()
    );
    Ok(())
}

/// `ssai run --trust-network`: approve what the run would need approved —
/// the project profile `--network` names, else the project's own choice —
/// before it chooses. Nothing to approve (the gateway, a choice that needs
/// none) is said.
pub fn trust_for_run(
    trust: &std::path::Path,
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    project: &mut Project,
    flag: Option<&str>,
    host_key: &str,
) -> Result<()> {
    // The profile the run would pick that needs it: the flag's, else the
    // project's choice, else your default — each only where it names a
    // profile a run approves (any profile, for the project's choice).
    let name = match flag {
        Some(n) if n.starts_with(PROJECT_PREFIX) => Some(n),
        Some(_) => None,
        None => project.named.as_deref().or_else(|| {
            local
                .filter(|_| access.sandbox.settings.local_profiles)
                .and_then(|l| l.default.as_deref())
                .filter(|n| n.starts_with(PROJECT_PREFIX))
        }),
    };
    let target = match name {
        Some(n) => to_trust(access, local, project, Some(n))?,
        None => None,
    };
    match target {
        Some(target) => approve(trust, host_key, project, target, Consent::Given),
        None => {
            crate::ui::note("", format_args!("--trust-network: this run's network profile needs no approval"));
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// `ssai network`
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum NetworkCommand {
    /// The network profiles a run may use here: the workspace's, the
    /// administrator's presets, yours (`network.json`), the one a run picks
    /// marked ★.
    List {
        /// Gateway, when several are provisioned (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// The destination lists your administrator defines, to name in your own
    /// profiles (`allow_lists`, `block_lists`): their entries, and which of
    /// the workspace profile and the presets allow or block each.
    Lists {
        /// Gateway, when several are provisioned (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// What a profile allows and blocks, by group.
    Show {
        /// The profile (default: the one a run picks).
        name: Option<String>,
        /// The profile the project's sandbox.json names, and whether you
        /// approved it as it resolves now.
        #[arg(long, conflicts_with = "name")]
        project: bool,
        #[arg(long)]
        host: Option<String>,
    },
    /// Approve the network profile the project's sandbox.json names (or the
    /// one named), as it resolves now, for this project folder in every
    /// worktree of its repository: a run applies a project's choice wider
    /// than the gateway, or one of its own profiles, only once approved, and
    /// asks again whenever it allows more than you approved.
    Trust {
        /// The profile (default: the one the project's sandbox.json names).
        name: Option<String>,
        /// The digest of the policy you read (`ssai network show` and a
        /// refused run print it): approved only if it still resolves to it.
        /// Required off a terminal; at one, you are asked instead.
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        host: Option<String>,
    },
    /// The sandbox's verdict on a destination, without a run, and what
    /// decided it.
    Check {
        /// `host[:port]` (port 443 when absent).
        destination: String,
        /// The profile (default: the one a run picks).
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        host: Option<String>,
    },
}

/// The project here — the folder a run would confine to — as the gateway
/// `host_key` reads it.
fn project_here(host_key: &str) -> Result<Project> {
    Project::load(&super::run::sandbox_root(None)?, host_key, true)
}

/// The project here for a command that does not read the project's own
/// choice: its profiles and approvals, never its `sandbox.json`.
fn project_here_without_choice(host_key: &str) -> Result<Project> {
    Project::load(&super::run::sandbox_root(None)?, host_key, false)
}

/// [`project_here`] for a listing: a `sandbox.json` that does not read is
/// said, and the rest read without its choice.
fn project_here_or_default(host_key: &str) -> Project {
    project_here(host_key).or_else(|e| {
        crate::ui::warn("", format_args!("{e:#} — the project's choice is not read"));
        project_here_without_choice(host_key)
    }).unwrap_or_else(|e| {
        crate::ui::warn("", format_args!("{e:#}"));
        Project::default()
    })
}

pub async fn run(command: NetworkCommand) -> Result<()> {
    // What a run here applies, or may be given: none starts in a folder that
    // cannot be a project. `lists` reads the workspace's alone.
    if !matches!(command, NetworkCommand::Lists { .. }) {
        crate::places::check(&super::run::sandbox_root(None)?)?;
    }
    match command {
        NetworkCommand::List { host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let local = load_for_choice(&access, &host_key, None)?;
            let project = project_here_or_default(&host_key);
            // A choice that refuses the run still leaves the list to read:
            // what it offers is what the developer needs to fix it.
            let picked = match choose(&access, local.as_ref(), None, Some(&project)) {
                Ok(picked) => picked,
                Err(e) => {
                    crate::ui::warn("", format_args!("{e:#} — a run refuses until it is fixed"));
                    choose(&access, None, Some(WORKSPACE), None)?
                }
            };
            for w in &picked.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            print!("{}", list_text(&access, local.as_ref(), Some(&project), &picked));
            Ok(())
        }
        NetworkCommand::Lists { host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            // A file that does not read only loses the note on what it replaces.
            let local = load_for_choice(&access, &host_key, None).unwrap_or_else(|e| {
                crate::ui::warn("", format_args!("{e:#} — not read"));
                None
            });
            print!("{}", lists_text(&access, local.as_ref()));
            Ok(())
        }
        NetworkCommand::Show { name: _, project: true, host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let project = project_here(&host_key)?;
            let local = load_for_choice(&access, &host_key, project.named.as_deref())?;
            let Some(name) = project.named.as_deref() else {
                println!(
                    "The project's {} names no network profile: a run picks --network, your default, or the workspace's.",
                    crate::sandbox::DOCKER_SANDBOX_FILE
                );
                return Ok(());
            };
            print!("{}", show_named_text(&access, local.as_ref(), &project, name, Source::SandboxFile)?);
            Ok(())
        }
        NetworkCommand::Show { name: Some(name), project: false, host } => {
            // A profile named is shown whether or not a run would apply it:
            // what a project profile allows is read before it is approved.
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let project = project_here_without_choice(&host_key)?;
            let local = load_for_choice(&access, &host_key, Some(&name))?;
            print!("{}", show_named_text(&access, local.as_ref(), &project, &name, Source::Flag)?);
            Ok(())
        }
        NetworkCommand::Show { name: None, project: false, host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let project = project_here(&host_key)?;
            let local = load_for_choice(&access, &host_key, project.named.as_deref())?;
            let choice = choose(&access, local.as_ref(), None, Some(&project))?;
            for w in &choice.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            print!("{}", show_text(&choice.resolved, Some(choice.source)));
            Ok(())
        }
        NetworkCommand::Trust { name, digest, host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            // A profile named is approved without the project's own choice read.
            let mut project = if name.is_some() { project_here_without_choice(&host_key)? } else { project_here(&host_key)? };
            let local = load_for_choice(&access, &host_key, name.as_deref().or(project.named.as_deref()))?;
            let Some(target) = to_trust(&access, local.as_ref(), &project, name.as_deref())? else {
                println!("The gateway-only network profile needs no approval.");
                return Ok(());
            };
            approve(&project_network::trust_path()?, &host_key, &mut project, target, Consent::Asked { digest: digest.as_deref() })
        }
        NetworkCommand::Check { destination, network, host } => {
            let (host_key, access, gateways) = super::run::access_for_host(host.as_deref()).await?;
            // With `--network`, the project's choice is not read.
            let project = if network.is_some() { project_here_without_choice(&host_key)? } else { project_here(&host_key)? };
            let local = load_for_choice(&access, &host_key, network.as_deref().or(project.named.as_deref()))?;
            let choice = match network.as_deref() {
                // A profile named is checked whether or not a run would apply
                // it, as `show` reads it: what an unapproved project profile
                // allows is read before it is approved.
                Some(named) => {
                    let mut warnings = Vec::new();
                    let resolved = {
                        let parts = Parts::new(&access, local.as_ref(), Some(&project), &mut warnings);
                        resolve_named(&access, local.as_ref(), &parts, named, Source::Flag)?
                    };
                    if resolved.kind == Kind::Project
                        && let Err(e) = project.require_approval(&resolved, Source::Flag.label())
                    {
                        warnings.push(format!("a run refuses it: {e:#}"));
                    }
                    warnings.extend(resolved.skipped.iter().map(|s| format!("ignoring the allowed destination {:?} of {} ({})", s.entry, s.origin, s.error)));
                    Choice { resolved, source: Source::Flag, warnings }
                }
                None => choose(&access, local.as_ref(), None, Some(&project))?,
            };
            for w in &choice.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            let (name, port) = split_destination(&destination)?;
            println!("{} — {}", destination, choice.label());
            let verdicts = check(&choice.resolved, &gateways, &name, port, lookup).await?;
            let mut any = false;
            for (what, verdict) in &verdicts {
                any |= verdict.starts_with("allowed");
                println!("  {what}: {verdict}");
            }
            if !any {
                if let Some(entry) = to_ask(&verdicts, &access, &gateways, &name, port, lookup).await {
                    println!("  ask your administrator: ssai request network {entry}");
                }
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

/// `ssai network show <name>` and `show --project` (`source` says which):
/// what the profile allows and blocks and, where a run applies it only once
/// approved — the project's choice other than `gateway`, a project profile —
/// whether it is, as it resolves now, or what changed since.
fn show_named_text(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    project: &Project,
    name: &str,
    source: Source,
) -> Result<String> {
    let mut warnings = Vec::new();
    let parts = Parts::new(access, local, Some(project), &mut warnings);
    let resolved = resolve_named(access, local, &parts, name, source)?;
    warnings.extend(resolved.skipped.iter().map(|s| format!("ignoring the allowed destination {:?} of {} ({})", s.entry, s.origin, s.error)));
    for w in &warnings {
        crate::ui::warn("", format_args!("{w}"));
    }
    // Named on the command line, it is shown as itself; `--project`, as the
    // project's choice.
    let mut out = show_text(&resolved, (source == Source::SandboxFile).then_some(source));
    let asks = match source {
        Source::SandboxFile => resolved.kind != Kind::Gateway,
        _ => resolved.kind == Kind::Project,
    };
    if !asks {
        return Ok(out);
    }
    let now = Approval::of(&resolved);
    let approved = project.approval_of(&resolved);
    let address = resolved.address();
    let trust = format!("`ssai network trust {address} --digest {}`", now.digest);
    out.push_str(&match project_network::standing(approved, &now) {
        Standing::Same => format!("Approved for {}, as it resolves now: a run applies it.\n", project.key),
        Standing::Narrower => format!(
            "Narrower than you approved it for {}: a run applies it.\n{}",
            project.key,
            project_network::diff(approved.unwrap_or(&now), &now)
        ),
        Standing::Wider => format!(
            "Allows more than you approved for {} — a run refuses it until {trust}:\n{}",
            project.key,
            project_network::diff(approved.unwrap_or(&now), &now)
        ),
        Standing::Never => format!("Not approved for {} — a run refuses it until {trust}.\n", project.key),
    });
    out.push_str(&format!("digest: {}\n", now.digest));
    Ok(out)
}

/// How long `ssai network check` waits for a name to resolve.
const RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The addresses `name` resolves to.
async fn lookup(name: String, port: u16) -> Result<Vec<IpAddr>> {
    tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((name.as_str(), port)))
        .await
        .with_context(|| format!("resolve {name}: no answer in {}s", RESOLVE_TIMEOUT.as_secs()))?
        .with_context(|| format!("resolve {name}"))
        .map(|addrs| addrs.map(|a| a.ip()).collect())
}

/// What to ask the administrator for, to have the refused `name:port` opened.
/// `None` where an approval would not open it: a block refuses it, under the
/// profile checked (`verdicts`) or the workspace's, which an approval adds to;
/// no entry opens it; or the workspace's profile reaches it already, and this
/// run chose another.
async fn to_ask<F, Fut>(
    verdicts: &[(String, String)],
    access: &ClientAccess,
    gateways: &[String],
    name: &str,
    port: u16,
    resolve: F,
) -> Option<String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<IpAddr>>>,
{
    let unlisted = |v: &[(String, String)]| v.iter().all(|(_, verdict)| verdict == NOT_ALLOWED);
    if verdicts.is_empty() || !unlisted(verdicts) {
        return None;
    }
    let workspace = choose(access, None, Some(WORKSPACE), None).ok()?.resolved;
    // A name that does not resolve here is asked for by its name.
    if let Ok(v) = check(&workspace, gateways, name, port, resolve).await
        && !unlisted(&v)
    {
        return None;
    }
    let host = if name.contains(':') { format!("[{name}]") } else { name.to_string() };
    let entry = if port == 443 { host } else { format!("{host}:{port}") };
    Destination::parse(&entry).is_ok().then_some(entry)
}

/// The guard's verdict on `name:port` under `resolved`, as `(what, verdict)`
/// lines: the gateway (one of `gateways`' origins) is always reached; a name
/// a block names, or one nothing could allow by its address, is decided
/// without resolving it, as the guard does; any other name, per address it
/// resolves to.
async fn check<F, Fut>(resolved: &Resolved, gateways: &[String], name: &str, port: u16, resolve: F) -> Result<Vec<(String, String)>>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<IpAddr>>>,
{
    let bare = |h: &str| h.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    let is_gateway = gateways.iter().filter_map(|o| url::Url::parse(o).ok()).any(|u| {
        u.host_str().is_some_and(|h| bare(h) == name) && u.port_or_known_default() == Some(port)
    });
    if is_gateway {
        return Ok(vec![(name.to_string(), "allowed: the gateway".to_string())]);
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(vec![(ip.to_string(), verdict_text(&resolved.explain(None, ip, port)))]);
    }
    let policy = resolved.policy();
    match policy.by_name(name, port) {
        NameDecision::Blocked => {
            let by = resolved.block.iter().find(|p| p.set.matches_name(name, port, Mode::Block)).map(|p| &p.origin);
            let text = by.map_or_else(|| "refused: blocked".to_string(), |o| verdict_text(&Verdict::Blocked(o)));
            return Ok(vec![(name.to_string(), text)]);
        }
        NameDecision::Undecided if !policy.allows_by_address() => {
            return Ok(vec![(name.to_string(), verdict_text(&Verdict::NotAllowed))]);
        }
        _ => {}
    }
    let addrs = resolve(name.to_string(), port).await?;
    Ok(addrs.into_iter().map(|ip| (ip.to_string(), verdict_text(&resolved.explain(Some(name), ip, port)))).collect())
}

/// `host[:port]`, a bracketed IPv6 address with a port, or a bare address.
fn split_destination(s: &str) -> Result<(String, u16)> {
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').context("an IPv6 address opens `[` and closes `]`")?;
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':').with_context(|| format!("{t:?} after `]`: write `[address]:port`"))?),
        };
        (h.to_string(), port)
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').context("checked above")?;
        (h.to_string(), Some(p))
    } else {
        (s.to_string(), None)
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).with_context(|| format!("{p:?} is not a port"))?,
        None => 443,
    };
    if host.is_empty() {
        bail!("name a host");
    }
    Ok((host.trim_end_matches('.').to_ascii_lowercase(), port))
}

/// [`Verdict::NotAllowed`], the one refusal an entry undoes.
const NOT_ALLOWED: &str = "refused: nothing allows it";

fn verdict_text(v: &Verdict<'_>) -> String {
    match v {
        Verdict::Permitted(Some(by)) => format!("allowed by {by}"),
        Verdict::Permitted(None) => "allowed".to_string(),
        Verdict::Blocked(by) => format!("refused: blocked by {by}"),
        Verdict::NotAllowed => NOT_ALLOWED.to_string(),
        Verdict::Metadata => "refused: the cloud metadata address, which no entry opens".to_string(),
        Verdict::LocalAddress => {
            "refused: a local address, which an allowed name never reaches — allow the address itself".to_string()
        }
    }
}

fn list_text(access: &ClientAccess, local: Option<&GatewayProfiles>, project: Option<&Project>, picked: &Choice) -> String {
    let mut out = String::new();
    let star = |kind: Kind, name: &str| if picked.resolved.kind == kind && picked.resolved.name == name { "★" } else { " " };
    out.push_str(&format!("{} {GATEWAY:<24} the gateway only\n", star(Kind::Gateway, GATEWAY)));
    out.push_str(&format!("{} {WORKSPACE:<24} the workspace's, set by your administrator\n", star(Kind::Workspace, WORKSPACE)));
    let shadowed = |name: &str| access.sandbox.settings.local_profiles && local.is_some_and(|l| l.profiles.contains_key(name));
    for p in &access.sandbox.presets {
        let note = if shadowed(&p.name) { " (shadowed by yours)" } else { "" };
        let what = p.document.description.as_deref().unwrap_or("");
        out.push_str(&format!("{} {:<24} preset{note}  {what}\n", star(Kind::Preset, &p.name), p.name));
    }
    match local {
        Some(l) if access.sandbox.settings.local_profiles => {
            for (name, doc) in l.profiles.iter().filter(|(name, _)| check_name(name).is_ok()) {
                let what = doc.description.as_deref().unwrap_or("");
                out.push_str(&format!("{} {name:<24} yours  {what}\n", star(Kind::Local, name)));
            }
        }
        _ => {}
    }
    if let Some(p) = project.filter(|_| access.sandbox.settings.local_profiles) {
        let mut warnings = Vec::new();
        let parts = Parts::new(access, local, Some(p), &mut warnings);
        let catalog = parts.catalog(access);
        for (name, doc) in &parts.projects {
            let address = format!("{PROJECT_PREFIX}{name}");
            let state = match catalog.resolve(&address) {
                Ok(r) => match project_network::standing(p.approval_of(&r), &Approval::of(&r)) {
                    Standing::Same => "project, approved",
                    Standing::Narrower => "project, narrower than approved",
                    Standing::Wider => "project, wider than approved",
                    Standing::Never => "project, not approved",
                },
                Err(_) => "project, does not resolve",
            };
            let what = doc.description.as_deref().unwrap_or("");
            out.push_str(&format!("{} {address:<24} {state}  {what}\n", star(Kind::Project, name)));
        }
        if let Some(why) = &parts.project_error {
            out.push_str(&format!("  the project's profiles do not read: {why}\n"));
        }
    }
    let state = if access.sandbox.settings.local_profiles { "allowed" } else { "turned off by your administrator" };
    out.push_str(&format!("\nYour profiles ({}) and the project's ({}): {state}. A run picks {}.\n", FILE, project_network::FILE, picked.label()));
    if access.sandbox.settings.local_profiles {
        out.push_str(
            "One of yours builds on the workspace, a preset or another of yours with \"extends\": \"<name>\"; `ssai network lists` names the lists it may add.\n",
        );
    }
    out
}

/// `ssai network lists`: every destination list, and which of the workspace
/// profile and the administrator's presets name it once resolved — inherited
/// lists included, a list both allowed and blocked shown blocked. It says what
/// a profile names, not a run's verdict on each entry (another block can
/// cover an allowed list's host): `ssai network check` gives that. A preset
/// one of the developer's own profiles replaces is named so.
fn lists_text(access: &ClientAccess, local: Option<&GatewayProfiles>) -> String {
    let sandbox = &access.sandbox;
    let mut out = if sandbox.groups.is_empty() {
        "Your administrator defines no destination list.\n".to_string()
    } else {
        let mut warnings = Vec::new();
        let parts = Parts::new(access, None, None, &mut warnings);
        let catalog = parts.catalog(access);
        // A preset one of the developer's own profiles replaces does not apply
        // to their runs: it gets no use line, and a note below.
        let replaced: Vec<&str> = sandbox
            .presets
            .iter()
            .map(|p| p.name.as_str())
            .filter(|n| {
                sandbox.settings.local_profiles
                    && local.is_some_and(|l| l.profiles.contains_key(*n))
                    && check_name(n).is_ok()
            })
            .collect();
        let names = std::iter::once(WORKSPACE)
            .chain(sandbox.presets.iter().map(|p| p.name.as_str()))
            .filter(|n| !replaced.contains(n));
        let resolved: Vec<(&str, Option<Resolved>)> = names.map(|n| (n, catalog.resolve(n).ok())).collect();
        let names_group = |parts: &[Part], handle: &str| {
            parts.iter().any(|p| matches!(&p.origin, Origin::Group { handle: h, .. } if h == handle))
        };
        let mut out = String::from(if sandbox.settings.local_profiles {
            "Destination lists — name one by its handle in a profile's allow_lists or block_lists; \
             under each, the profiles that allow or block it (`ssai network check <host>` gives a run's verdict):\n"
        } else {
            "Destination lists — under each, the profiles that allow or block it \
             (`ssai network check <host>` gives a run's verdict):\n"
        });
        for g in &sandbox.groups {
            out.push_str(&format!("\n  {:<24} {}", g.handle, g.name));
            if !g.description.is_empty() {
                out.push_str(&format!(" — {}", g.description));
            }
            out.push('\n');
            let entries = if g.entries.is_empty() { "(no entry)".to_string() } else { g.entries.join(", ") };
            out.push_str(&format!("  {:<24} {entries}\n", ""));
            let mut used = Vec::new();
            for (who, r) in &resolved {
                let Some(r) = r else { continue };
                if names_group(&r.block, &g.handle) {
                    used.push(format!("blocked by {who}"));
                } else if names_group(&r.allow, &g.handle) {
                    used.push(format!("allowed by {who}"));
                }
            }
            if !used.is_empty() {
                out.push_str(&format!("  {:<24} {}\n", "", used.join(", ")));
            }
        }
        for (who, r) in &resolved {
            if r.is_some() {
                continue;
            }
            if *who == WORKSPACE {
                out.push_str("\nThe workspace profile does not resolve: `ssai network show workspace` says why.\n");
            } else {
                out.push_str(&format!("\nThe preset {who} does not resolve.\n"));
            }
        }
        for name in replaced {
            out.push_str(&format!(
                "\nYour own {name} replaces the preset of that name for you, so it is left out above: `ssai network show {name}` shows yours.\n"
            ));
        }
        out
    };
    if !sandbox.settings.local_profiles {
        out.push_str("\nYour own profiles are turned off by your administrator.\n");
    }
    out
}

fn show_text(resolved: &Resolved, source: Option<Source>) -> String {
    let mut out = format!("{}\n", describe(resolved, source));
    if resolved.chain.len() > 1 {
        let chain: Vec<&str> = resolved.chain.iter().map(|(_, n)| n.as_str()).collect();
        out.push_str(&format!("  extends: {}\n", chain.join(" → ")));
    }
    for (title, parts) in [("allows", &resolved.allow), ("blocks", &resolved.block)] {
        if parts.is_empty() {
            continue;
        }
        out.push_str(&format!("  {title}:\n"));
        for p in parts {
            let label = match &p.origin {
                Origin::Group { handle, name } => format!("{name} ({handle})"),
                own @ Origin::Own { .. } => own.to_string(),
            };
            out.push_str(&format!("    {label}: {}\n", p.set.canonical().join(", ")));
        }
    }
    if resolved.allow.is_empty() {
        out.push_str("  allows nothing but the gateway\n");
    }
    out
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
