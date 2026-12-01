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
//! A run picks, first that applies: `--network <name>`, then (docker sandbox
//! only) the project's `sandbox.json` `network` (`gateway` alone), then the file's `default`,
//! then the workspace profile. A name is `gateway`, `workspace` (or
//! `policy`), a local profile, or a preset no local profile shadows.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use streamscope_client_templates::destination::{Mode, NameDecision, Policy};
use streamscope_client_templates::network_profile::{
    check_name, Catalog, Kind, Origin, Part, ProfileDocument, ProfileError, Resolved, Verdict, GATEWAY, RESERVED, WORKSPACE,
};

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
/// it: one naming `gateway` or `workspace` does not (a warning says the file
/// was not read), nor does any choice while the administrator turns local
/// profiles off.
pub fn load_for_choice(access: &ClientAccess, host_key: &str, explicit: Option<&str>) -> Result<Option<GatewayProfiles>> {
    match load_for(host_key) {
        Ok(local) => Ok(local),
        Err(_) if !access.sandbox.settings.local_profiles => Ok(None),
        Err(e) if explicit.is_some_and(|n| RESERVED.contains(&n)) => {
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
            resolved.name,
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

/// The catalog `access` and the developer's profiles (`local`) make; the
/// local ones only when the administrator allows them.
fn catalog_parts(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    warnings: &mut Vec<String>,
) -> (BTreeMap<String, ProfileDocument>, BTreeMap<String, ProfileDocument>) {
    let presets = access.sandbox.presets.iter().map(|p| (p.name.clone(), p.document.clone())).collect();
    let locals = match local {
        Some(l) if access.sandbox.settings.local_profiles => usable_locals(l, warnings),
        _ => BTreeMap::new(),
    };
    (presets, locals)
}

/// Choose the profile a run uses (see the module doc). `flag` and
/// `sandbox_file` are explicit: one that does not resolve refuses the run. A
/// `default` naming what was withdrawn (an unknown profile, base or group)
/// falls back to the gateway alone, with a warning; any other error in it
/// refuses the run. With local profiles off, the file is not read (one warning) and
/// a name only it holds is refused, saying why.
pub fn choose(
    access: &ClientAccess,
    local: Option<&GatewayProfiles>,
    flag: Option<&str>,
    sandbox_file: Option<&str>,
) -> Result<Choice> {
    let mut warnings = Vec::new();
    let allowed = access.sandbox.settings.local_profiles;
    if !allowed && local.is_some_and(|l| !l.profiles.is_empty() || l.default.is_some()) {
        warnings.push(format!(
            "your administrator turns local network profiles off for this workspace: {FILE} is not read"
        ));
    }
    let (presets, locals) = catalog_parts(access, local, &mut warnings);
    let catalog = Catalog {
        groups: &access.sandbox.groups,
        workspace: &access.sandbox.workspace,
        presets: &presets,
        locals: &locals,
    };
    let explicit = |name: &str, source: Source| -> Result<Resolved> {
        catalog.resolve(name).map_err(|e| {
            let local_only = !allowed && local.is_some_and(|l| l.profiles.contains_key(name));
            if local_only && matches!(e, ProfileError::NotFound { .. }) {
                anyhow::anyhow!(
                    "{} names '{name}', a local network profile, and your administrator turns them off for this workspace",
                    source.label()
                )
            } else {
                anyhow::anyhow!("{}: {e}", source.label())
            }
        })
    };
    let (resolved, source) = if let Some(name) = flag {
        (explicit(name, Source::Flag)?, Source::Flag)
    } else if let Some(name) = sandbox_file {
        let r = explicit(name, Source::SandboxFile)?;
        // A project file — one a cloned repository ships, or the agent
        // writes on a tier that leaves `.streamscopeai/` writable — only
        // narrows, so it names `gateway`, the narrowest profile there is: any
        // other could be wider than your choice. Another is picked by
        // `--network` or your default.
        if r.kind != Kind::Gateway {
            bail!(
                "{} names '{name}': a project file names only `gateway` — pick another profile with `--network` or your default",
                Source::SandboxFile.label()
            );
        }
        (r, Source::SandboxFile)
    } else if let Some(name) = local.filter(|_| allowed).and_then(|l| l.default.as_deref()) {
        match catalog.resolve(name) {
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

pub async fn run(command: NetworkCommand) -> Result<()> {
    match command {
        NetworkCommand::List { host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let local = load_for_choice(&access, &host_key, None)?;
            // A default that refuses the run still leaves the list to read:
            // what it offers is what the developer needs to fix it.
            let picked = match choose(&access, local.as_ref(), None, None) {
                Ok(picked) => picked,
                Err(e) => {
                    crate::ui::warn("", format_args!("{e:#} — a run refuses until it is fixed"));
                    choose(&access, None, Some(WORKSPACE), None)?
                }
            };
            for w in &picked.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            print!("{}", list_text(&access, local.as_ref(), &picked));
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
        NetworkCommand::Show { name, host } => {
            let (host_key, access, _) = super::run::access_for_host(host.as_deref()).await?;
            let local = load_for_choice(&access, &host_key, name.as_deref())?;
            let choice = choose(&access, local.as_ref(), name.as_deref(), None)?;
            for w in &choice.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            print!("{}", show_text(&choice.resolved));
            Ok(())
        }
        NetworkCommand::Check { destination, network, host } => {
            let (host_key, access, gateways) = super::run::access_for_host(host.as_deref()).await?;
            let local = load_for_choice(&access, &host_key, network.as_deref())?;
            let choice = choose(&access, local.as_ref(), network.as_deref(), None)?;
            for w in &choice.warnings {
                crate::ui::warn("", format_args!("{w}"));
            }
            let (name, port) = split_destination(&destination)?;
            println!("{} — {}", destination, choice.label());
            let verdicts = check(&choice.resolved, &gateways, &name, port, |n, p| async move {
                tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((n.as_str(), p)))
                    .await
                    .with_context(|| format!("resolve {n}: no answer in {}s", RESOLVE_TIMEOUT.as_secs()))?
                    .with_context(|| format!("resolve {n}"))
                    .map(|addrs| addrs.map(|a| a.ip()).collect())
            })
            .await?;
            let mut any = false;
            for (what, verdict) in &verdicts {
                any |= verdict.starts_with("allowed");
                println!("  {what}: {verdict}");
            }
            if !any {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

/// How long `ssai network check` waits for a name to resolve.
const RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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

fn verdict_text(v: &Verdict<'_>) -> String {
    match v {
        Verdict::Permitted(Some(by)) => format!("allowed by {by}"),
        Verdict::Permitted(None) => "allowed".to_string(),
        Verdict::Blocked(by) => format!("refused: blocked by {by}"),
        Verdict::NotAllowed => "refused: nothing allows it".to_string(),
        Verdict::Metadata => "refused: the cloud metadata address, which no entry opens".to_string(),
        Verdict::LocalAddress => {
            "refused: a local address, which an allowed name never reaches — allow the address itself".to_string()
        }
    }
}

fn list_text(access: &ClientAccess, local: Option<&GatewayProfiles>, picked: &Choice) -> String {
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
    let state = if access.sandbox.settings.local_profiles { "allowed" } else { "turned off by your administrator" };
    out.push_str(&format!("\nYour profiles ({}): {state}. A run picks {}.\n", FILE, picked.label()));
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
        let (presets, locals) = catalog_parts(access, None, &mut warnings);
        let catalog = Catalog { groups: &sandbox.groups, workspace: &sandbox.workspace, presets: &presets, locals: &locals };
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

fn show_text(resolved: &Resolved) -> String {
    let mut out = format!("{}\n", describe(resolved, None));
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
                own => own.to_string(),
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
mod tests {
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
            clients: vec!["claude-code".into()],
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

    #[test]
    fn a_run_picks_the_flag_then_the_sandbox_file_then_the_default_then_the_workspace() {
        let a = access(true);
        let m = mine();
        let pick = |flag, file| choose(&a, Some(&m), flag, file).unwrap();
        let c = pick(Some("solo"), Some("gateway"));
        assert_eq!((c.resolved.name.as_str(), c.source), ("solo", Source::Flag));
        let c = pick(None, Some("gateway"));
        assert_eq!((c.resolved.kind, c.source), (Kind::Gateway, Source::SandboxFile), "over your default");
        // A project file only narrows: the workspace's, a preset, one of
        // yours could each be wider than your choice.
        for wider in ["workspace", "policy", "corp-dev", "dev", "solo"] {
            let err = choose(&a, Some(&m), None, Some(wider)).err().expect("a project file never names a wider one").to_string();
            assert!(err.contains("names only `gateway`"), "{wider}: {err}");
        }
        assert_eq!(pick(Some("corp-dev"), None).resolved.kind, Kind::Preset, "--network still picks a preset");
        let c = pick(None, None);
        assert_eq!((c.resolved.name.as_str(), c.source), ("dev", Source::Default));
        let c = choose(&a, None, None, None).unwrap();
        assert_eq!((c.resolved.kind, c.source), (Kind::Workspace, Source::Workspace));
        assert_eq!(pick(Some("gateway"), None).resolved.kind, Kind::Gateway);
        assert_eq!(pick(Some("policy"), None).resolved.kind, Kind::Workspace, "policy is the workspace's");
    }

    #[test]
    fn an_explicit_name_that_does_not_resolve_refuses_and_a_default_falls_back() {
        let a = access(true);
        let m = mine();
        assert!(choose(&a, Some(&m), Some("nope"), None).is_err());
        assert!(choose(&a, Some(&m), None, Some("nope")).is_err());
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
        let listed = list_text(&a, Some(&m), &c);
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
}
