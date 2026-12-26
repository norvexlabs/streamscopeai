//! Sandbox backend for `ssai run` — launch a provisioned agent CLI
//! confined to the project (filesystem) with network egress allowed only to the
//! gateway proxy and the destinations the tenant's lists allow for the
//! workspace. One enforcing backend: `native`, the always-on,
//! zero-prerequisite in-process path (Landlock + seccomp + a loopback egress
//! guard). Fail-closed.

mod config_watch;
pub mod git_identity;
pub mod doctor;
pub mod guard;
pub mod profiles;
mod pinned;
pub mod protect;
pub mod trust;

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod allowlist;
#[cfg(any(target_os = "freebsd", all(test, target_os = "linux")))]
pub mod freebsd;
#[cfg(target_os = "linux")]
mod interposer;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
mod podman;
pub mod refused;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod relay;
pub mod forward;
// Windows confines by the account, whose temp folder is its own.
#[cfg(not(windows))]
mod scratch;
#[cfg(any(windows, test))]
pub mod windows;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
mod state_dirs;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rand::Rng;
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};

/// What the user asked for via `--sandbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxChoice {
    Auto,
    Native,
    Off,
    Learn,
    /// A rootless Podman container (Linux). `auto` chooses it only for a
    /// project the developer already ran in it ([`resolve_choice`]).
    Docker,
}

impl SandboxChoice {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "native" => Ok(Self::Native),
            "off" | "none" => Ok(Self::Off),
            "learn" => Ok(Self::Learn),
            "docker" => Ok(Self::Docker),
            other => bail!("unknown --sandbox {other:?} — use auto|native|docker|off|learn"),
        }
    }
}

/// The resolved backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Native,
    Off,
    /// A one-shot observation pass (Linux only): the client runs with egress still
    /// pinned to the gateway and secrets still denied, but the filesystem is NOT
    /// Landlock-restricted — instead every file it opens is recorded, and the
    /// non-secret `$HOME` paths it touched are merged into the user's global
    /// sandbox profile so the next confined run allows them. Not an enforcing
    /// sandbox — a debugging aid to teach the profile what a client needs.
    ///
    /// Constructed only under `cfg(linux)` — `select_tier` refuses `--sandbox
    /// learn` elsewhere — so off Linux it is a variant nothing can reach.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Learn,
    /// The client in a rootless Podman container: the project mounted, no
    /// network but the guard's socket. Constructed only under `cfg(linux)`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Docker,
}

/// A project's sandbox file, relative to its root: the container sandbox's
/// configuration, and for every tier the network profile a run uses
/// (`crate::commands::project_network`).
pub const DOCKER_SANDBOX_FILE: &str = ".streamscopeai/sandbox.json";

/// What a `sandbox.json` (`text`) that does not read is told when it holds a
/// sandbox's keys at the top: the same keys in the form that holds them.
pub fn flat_sandbox_hint(text: &str) -> Option<String> {
    let flat = serde_json::from_str::<serde_json::Value>(text)
        .is_ok_and(|v| v.as_object().is_some_and(|o| !o.contains_key("sandboxes") && (o.contains_key("image") || o.contains_key("devcontainer"))));
    flat.then(|| format!(r#"{DOCKER_SANDBOX_FILE} holds named sandboxes: {{"sandboxes": {{"default": {}}}}}"#, text.trim()))
}

/// Everything needed to launch one confined client.
pub struct LaunchSpec {
    pub command: String,
    /// The ports the run forwards ([`forward`]): `--forward` and the
    /// project's `sandbox.json`.
    pub forward: Vec<forward::Forward>,
    pub args: Vec<String>,
    /// The project root (the `.streamscopeai/` ancestor) — confined read-write.
    pub project_root: PathBuf,
    /// Where to launch the client (the invocation cwd; always under the root).
    pub cwd: PathBuf,
    /// Gateway proxy origins (`scheme://host[:port]`) — always reachable.
    pub proxy_origins: Vec<String>,
    /// What else the client may reach: the chosen network profile's policy
    /// (empty for a learn run, which [`launch`] pins to the gateway whatever
    /// it is handed).
    pub destinations: streamscope_client_templates::destination::Policy,
    /// The banner's name for that profile.
    pub network_label: String,
    /// The developer's own profile in use (`network.json`), by name: what
    /// the sandbox refused is then suggested as entries to add to it.
    pub local_profile: Option<String>,
    /// What the skills and MCP servers the client would load are held against
    /// before it starts ([`trust`]); `None` for a run with no gateway answer
    /// to hold them against.
    pub rules: Option<trust::Rules>,
    /// The workspace's default container image, for a project without a
    /// `sandbox.json` (read by the container tier, Linux only).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub default_image: Option<streamscope_client_templates::sandbox_image::DefaultImage>,
    /// Extra env for the client (CA vars, per-agent quirks, user `-e`). The
    /// proxy vars are added by the native launcher once the guard port is known.
    pub env: Vec<(String, String)>,
    /// CA files to expose read-only inside the sandbox. Read by the Linux
    /// backend, which adds them to the Landlock ruleset, and on Windows, which
    /// grants them to the sandbox account; macOS confines through Seatbelt and
    /// reaches its CA through the env vars in `env` instead.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ca_files: Vec<PathBuf>,
    /// A combined trust bundle (`--ca-file`) for the launch to write and point
    /// every trust-store variable at ([`point_at_ca_bundle`]): beside the
    /// run's scratch dir when confined — outside every run's grant, so no
    /// other confined run can add a CA to it — else a private temp file.
    pub ca_bundle: Option<Vec<u8>>,
    /// A home-scoped client's provisioned files, under the developer's home:
    /// the docker tier gives the client what the gateway wrote in each
    /// ([`profiles::ContainerState`]), or, for a client without a container
    /// row, mounts each read-only at its place under the container's home.
    /// The native tiers reach them where they are.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub home_files: Vec<HomeFile>,
    /// Every file the client was provisioned with, in the project or the
    /// home. Windows grants the sandbox account each one to read: they are
    /// written readable by the developer alone (they hold the gateway key),
    /// so the account's grant on their folder does not reach them.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub client_files: Vec<PathBuf>,
    /// Windows: make the private root of a project outside the profile (the
    /// folder under the drive's root it sits in) the developer's alone
    /// without asking (`--private-root`).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub private_root: bool,
    /// An OpenCode client's gateway provider key and provisioned main config,
    /// for the launch to be judged ([`crate::opencode_global::at_launch`]): by
    /// `ssai run` itself, or under the docker tier by the agent in the
    /// container, since the host cannot read the container's home.
    pub opencode: Option<OpencodeLaunch>,
    /// The other clients of the launched client's global record (manifest and
    /// workspace) whose template is `usable_as_tool`: the agent may run each
    /// as a tool, so the run reaches its config as it reaches the launched
    /// client's.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code, reason = "no native sandbox backend on this system"))]
    pub tool_clients: Vec<ToolClient>,
    /// The run's keys, where its workspace asks for a sandboxed run.
    pub run_keys: Option<std::sync::Arc<crate::run_keys::RunKeys>>,
    /// The MCP servers OpenCode is given above its file for this run, sending
    /// the run's key ([`crate::run_keys::opencode_override`]). Put into the
    /// run's environment by [`give_opencode_servers`] once everything else that
    /// writes that variable has.
    pub opencode_servers: Option<serde_json::Value>,
    /// The settings Claude Code is given above its files for this run: its MCP
    /// servers then send the run's key where it does not run their header
    /// command (a folder not trusted yet) or where they have none (a server
    /// added by `claude mcp add`). Holds the key: a private file, never an
    /// argument.
    #[cfg_attr(windows, allow(dead_code, reason = "the sandbox account reads no file of the developer's"))]
    pub claude_settings: Option<String>,
}

/// Add the run's OpenCode servers to `env`: into the configuration it already
/// carries, else as one of their own.
pub fn give_opencode_servers(servers: Option<&serde_json::Value>, env: &mut Vec<(String, String)>) {
    let Some(over) = servers else { return };
    let var = crate::run_keys::OPENCODE_INLINE;
    match env.iter_mut().rev().find(|(k, _)| k == var) {
        Some((_, held)) => *held = crate::run_keys::with_servers(held, over),
        None => env.push((var.to_string(), over.to_string())),
    }
}

/// A provisioned file under the developer's home, with its record.
#[derive(Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct HomeFile {
    /// On disk, canonical.
    pub path: PathBuf,
    /// As its record names it (`~/.claude/settings.json`): what a profile
    /// row's layer is found by.
    pub named: String,
    /// Its format, `None` for one this ssai cannot read.
    pub format: Option<streamscope_client_templates::TemplateFormat>,
    /// What the gateway wrote in it.
    pub owned: Vec<crate::state::OwnedLeaf>,
}

/// A client the launched agent may run as a tool ([`LaunchSpec::tool_clients`]).
pub struct ToolClient {
    /// Its client id (`open-code-review`).
    pub client_id: String,
    /// Whether it was provisioned on a sign-in pass-through: only then does
    /// the run let it reach its sign-in's renewal host directly.
    pub sign_in: bool,
    /// Its profile row: the state directories granted beside the launched
    /// client's, and its Windows column.
    pub profile: &'static profiles::AgentProfile,
    /// Every file it was provisioned with (a global record's: under the
    /// home), granted on Windows as `LaunchSpec::client_files` are.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub files: Vec<PathBuf>,
    /// The same files with their records, for the docker tier, as
    /// `LaunchSpec::home_files`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub home_files: Vec<HomeFile>,
}

/// What an OpenCode client was provisioned with, for its launch to be judged.
pub struct OpencodeLaunch {
    /// The provider key its config registers the gateway under.
    pub provider: String,
    /// Its main config, canonical.
    pub config: PathBuf,
    /// A global provisioning (the home's config), whose own pins are judged too.
    pub global: bool,
}

/// The trust-store variables a combined bundle answers: the three that
/// REPLACE the store (why the bundle is complete), and Node's additive one.
pub(crate) const CA_BUNDLE_VARS: [&str; 4] = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];

/// Point every [`CA_BUNDLE_VARS`] entry at the bundle written to `path`, and
/// grant it read-only. Prepended, so a user's own `-e` for one of them still wins.
fn point_at_ca_bundle(spec: &mut LaunchSpec, path: &Path) {
    let value = path.to_string_lossy().into_owned();
    spec.env.splice(0..0, CA_BUNDLE_VARS.iter().map(|k| (k.to_string(), value.clone())));
    spec.ca_files.push(path.to_path_buf());
}

/// An unconfined run's combined trust bundle: a private temp file — a random
/// name, created exclusively, 0600 — removed when dropped. No confined run
/// shares an unconfined one's lifetime.
struct TempCaBundle(PathBuf);

impl TempCaBundle {
    fn write_in(dir: &Path, pem: &[u8]) -> Result<Self> {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let path = dir.join(format!("streamscope-ca-{}.pem", hex::encode(suffix)));
        let mut file = crate::state::create_new_private_file(&path).context("create the combined CA bundle")?;
        // Ours from here: a failed write removes it.
        let bundle = Self(path);
        std::io::Write::write_all(&mut file, pem)
            .with_context(|| format!("write combined CA {}", bundle.0.display()))?;
        Ok(bundle)
    }
}

impl Drop for TempCaBundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}


/// The filesystem + network policy the native trampoline applies to itself.
/// Serialized to the re-exec child so it can confine a single-threaded process
/// (avoids the fork-with-threads hazard of `pre_exec` in the tokio parent).
/// Linux-only: macOS confines through Seatbelt (`/usr/bin/sandbox-exec`)
/// without a trampoline, so the policy struct doesn't apply there.
#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Loopback TCP ports the client may connect to: the guard's, plus the
    /// engine's for an engine-backed client.
    pub net_connect: Vec<u16>,
    pub fs_rw: Vec<PathBuf>,
    pub fs_ro: Vec<PathBuf>,
    /// Path prefixes denied even when a broader allow would cover them. In learn
    /// mode these are the secret prefixes the observer refuses to record.
    pub fs_deny: Vec<PathBuf>,
    /// Learn mode (`Some`): don't Landlock-restrict the filesystem; instead record
    /// every non-secret `$HOME` path the client opens to this file, one per line
    /// (`w` or `r`, whether it was written, then the path), for the parent to fold into the global sandbox profile. `None` = enforce.
    #[serde(default)]
    pub learn_record: Option<PathBuf>,
}

/// Who chose a run's sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceFrom {
    /// `ssai run --sandbox <tier>`, `auto` included.
    Flag,
    /// The developer's stored default (`ssai sandbox default native|docker`).
    Default,
    /// Neither, or a stored `auto`.
    Auto,
}

/// What `auto` reads of this computer, the project and its workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoFacts {
    /// The docker sandbox runs here (Linux).
    pub linux: bool,
    /// The project's sandbox.json names an `image` or a `devcontainer`.
    pub declares_container: bool,
    /// The project has a docker record on this computer: a docker run or
    /// `ssai sandbox prepare` happened here — the developer's consent to a
    /// first pull or build, which runs before any guard.
    pub docker_record: bool,
    /// The workspace allows the docker sandbox (unknown counts as allowed,
    /// as it does for `--sandbox docker`).
    pub docker_tier: bool,
}

/// Why `auto` chose as it did for a project that declares a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoWhy {
    /// The docker sandbox: everything it needs holds.
    Container,
    /// Native: the workspace turns the docker sandbox off.
    WorkspaceOff,
    /// Native: the project never ran in the docker sandbox here.
    NotPrepared,
    /// Native: rootless Podman is not usable (why).
    NoPodman(String),
}

impl AutoWhy {
    /// The line a run prints, `client` the tool it starts.
    pub fn line(&self, client: &str) -> String {
        match self {
            Self::Container => "docker sandbox — the project declares a container (sandbox.json)".to_string(),
            Self::WorkspaceOff => "the project declares a container, and your administrator turns the docker sandbox \
                                   off for this workspace — the native sandbox runs"
                .to_string(),
            Self::NotPrepared => {
                format!("the project declares a container — run `ssai sandbox prepare {client}` once to use it")
            }
            Self::NoPodman(why) => {
                format!("the project declares a container, and rootless Podman is not usable here ({why}) — the native sandbox runs")
            }
        }
    }
}

/// A run's sandbox choice, who made it, and `auto`'s reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Never `Auto` resolved to docker: `Auto` stands for the native sandbox
    /// `auto` picked, which [`select_tier`] refuses with `auto`'s advice.
    pub choice: SandboxChoice,
    pub from: ChoiceFrom,
    pub why: Option<AutoWhy>,
}

/// The run's sandbox, first that applies: `flag` (`--sandbox`), the stored
/// default, `auto`. `auto` picks docker only on Linux, for a project that
/// declares a container, already has a docker record here, in a workspace
/// allowing the docker tier, with rootless Podman usable; native otherwise.
/// `facts` is read only for `auto`, `podman` (the costly probe) only when
/// every other condition holds. A stored docker is never second-guessed: it
/// refuses where it cannot run, as `--sandbox docker` does. The workspace's
/// rules on the result (`require_sandbox`, `docker_tier`) are the caller's.
pub fn resolve_choice(
    flag: Option<SandboxChoice>,
    stored: Option<crate::state::DefaultSandbox>,
    facts: impl FnOnce() -> Result<AutoFacts>,
    podman: impl FnOnce() -> std::result::Result<(), String>,
) -> Result<Resolved> {
    use crate::state::DefaultSandbox;
    let from = match (flag, stored) {
        (Some(SandboxChoice::Auto), _) => ChoiceFrom::Flag,
        (Some(choice), _) => return Ok(Resolved { choice, from: ChoiceFrom::Flag, why: None }),
        (None, Some(DefaultSandbox::Native)) => {
            return Ok(Resolved { choice: SandboxChoice::Native, from: ChoiceFrom::Default, why: None });
        }
        (None, Some(DefaultSandbox::Docker)) => {
            return Ok(Resolved { choice: SandboxChoice::Docker, from: ChoiceFrom::Default, why: None });
        }
        (None, Some(DefaultSandbox::Auto) | None) => ChoiceFrom::Auto,
    };
    let facts = facts()?;
    let native = |why| Ok(Resolved { choice: SandboxChoice::Auto, from, why });
    if !facts.linux || !facts.declares_container {
        return native(None);
    }
    if !facts.docker_tier {
        return native(Some(AutoWhy::WorkspaceOff));
    }
    if !facts.docker_record {
        return native(Some(AutoWhy::NotPrepared));
    }
    if let Err(why) = podman() {
        return native(Some(AutoWhy::NoPodman(why)));
    }
    Ok(Resolved { choice: SandboxChoice::Docker, from, why: Some(AutoWhy::Container) })
}

/// Whether the project at `root` has a docker record on this computer.
#[cfg(target_os = "linux")]
pub fn docker_record(root: &Path) -> Result<bool> {
    podman::has_record(root)
}

/// Whether rootless Podman is usable for the docker sandbox here, and if not,
/// why.
#[cfg(target_os = "linux")]
pub fn podman_usable() -> std::result::Result<(), String> {
    podman::preflight::run(false, false).map(|_| ()).map_err(|e| format!("{e:#}"))
}

/// Resolve the backend for the requested choice, probing host capabilities and
/// failing closed when the requested (or any) confinement isn't available.
pub fn select_tier(choice: SandboxChoice) -> Result<Tier> {
    match choice {
        SandboxChoice::Off => Ok(Tier::Off),
        SandboxChoice::Learn => {
            // Learn observes at the syscall layer (seccomp user-notification on
            // `openat`), which the native Linux backend provides; there is no
            // equivalent on the macOS Seatbelt backend yet.
            #[cfg(target_os = "linux")]
            {
                ensure_native_supported()?;
                Ok(Tier::Learn)
            }
            #[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
            {
                bail!(
                    "--sandbox learn is only supported on Linux — run the confined client with \
                     --sandbox native and add any missing path with `-e KEY=/abs/path`"
                )
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")))]
            {
                bail!("--sandbox learn is only supported on Linux — this system has no sandbox: use --sandbox off")
            }
        }
        SandboxChoice::Native => {
            ensure_native_supported()?;
            Ok(Tier::Native)
        }
        // The container's own preflight (podman, rootless, user namespaces)
        // runs at launch, where it can name each missing piece.
        SandboxChoice::Docker => {
            #[cfg(target_os = "linux")]
            {
                Ok(Tier::Docker)
            }
            #[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
            {
                bail!("--sandbox docker runs on Linux only — on this host use --sandbox native")
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")))]
            {
                bail!("--sandbox docker runs on Linux only — this system has no sandbox: use --sandbox off")
            }
        }
        SandboxChoice::Auto => {
            match native_probe() {
                Ok(()) => Ok(Tier::Native),
                Err(reason) => bail!(
                    "no usable sandbox on this host — the native sandbox isn't available ({reason}). \
                     Run on a host with native-sandbox support, or re-run with --sandbox off to \
                     launch unconfined."
                ),
            }
        }
    }
}

/// Whether the native sandbox can be enforced on this host, and if not, why:
/// a short parenthetical naming what is missing, so a developer on the wrong
/// platform (or without the Windows setup) gets actionable advice.
fn native_probe() -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if linux::confinement_supported() {
            Ok(())
        } else {
            Err("Linux native confinement needs Landlock filesystem+network confinement — typically \
                 kernel ≥6.7 with the LSM enabled and not blocked by container/seccomp policy"
                .into())
        }
    }
    #[cfg(target_os = "macos")]
    {
        if macos::confinement_supported() {
            Ok(())
        } else {
            Err("macOS native confinement needs `/usr/bin/sandbox-exec` (Seatbelt), which is normally \
                 shipped by Apple"
                .into())
        }
    }
    #[cfg(windows)]
    {
        windows::setup::probe().map(drop)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::probe()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")))]
    {
        Err("the native sandbox is implemented on Linux, macOS, Windows and FreeBSD only".into())
    }
}

fn ensure_native_supported() -> Result<()> {
    native_probe()
        .map_err(|reason| anyhow::anyhow!("--sandbox native requested but this host can't enforce it ({reason})"))
}

/// Parse the proxy origins into `(host, port)` CONNECT targets for the guard.
pub fn allow_targets(origins: &[String]) -> Result<Vec<(String, u16)>> {
    let mut out = Vec::new();
    for o in origins {
        let url = url::Url::parse(o).map_err(|e| anyhow::anyhow!("bad proxy origin {o:?}: {e}"))?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("proxy origin {o:?} has no host"))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        out.push((host, port));
    }
    if out.is_empty() {
        bail!("no gateway proxy origin recorded — re-run `ssai provision` (or `sync`)");
    }
    Ok(out)
}

/// One startup line naming the active sandbox and what it enforces. Printed for
/// every mode before the client takes over the terminal, so the operator always
/// knows which confinement is live (and, for `off`, that there is none).
fn print_sandbox_banner(spec: &LaunchSpec, tier: Tier) {
    match tier {
        Tier::Off => crate::ui::warn(
            "",
            format_args!("no sandbox — {} can read and change all your files and reach any address", spec.command),
        ),
        Tier::Native => {
            crate::ui::ssai(format_args!(
                "sandbox on — {} can change files only in {} and reach only {}{}",
                spec.command,
                spec.project_root.display(),
                spec.proxy_origins.join(", "),
                destinations_note(spec),
            ));
            // Landlock grants a tree whole: nothing inside the project can be
            // held read-only (`protect`), which the other backends do — said
            // on every run, as what the user must check afterwards.
            if cfg!(target_os = "linux") {
                crate::ui::note(
                    "",
                    "the tool can also change the project's git hooks and settings (.git/hooks, .git/config — \
                     in a linked worktree, its main repository's too) and .streamscopeai/; look at them before \
                     running git or ssai there outside the sandbox (`--sandbox docker` keeps them read-only)",
                );
            }
        }
        Tier::Learn => crate::ui::warn(
            "",
            format_args!(
                "learning mode — {} can read and change all your files (it still reaches only {}); the \
                 paths it opens are recorded for your sandbox profile",
                spec.command,
                spec.proxy_origins.join(", "),
            ),
        ),
        // Printed by the container launch, once it knows the image.
        Tier::Docker => {}
    }
}

/// At the end of a run: what the sandbox refused is said, and kept for
/// `ssai request network --last`.
fn report_refused(spec: &LaunchSpec, refused: &[guard::Refused]) {
    refused::record(spec, refused);
    if let Some(line) = refused_note(spec, refused) {
        crate::ui::warn("", line);
    }
}

/// The end-of-run line naming what the sandbox refused (`host:port` each),
/// and what to do. With one of the developer's own profiles: the entries
/// nothing allowed, to add to its `allow` or to ask for; an allowed name that resolved only
/// to a local address, whose address must be allowed instead; a block's
/// refusal said apart — no allow undoes a block, and `ssai network check`
/// names which one. Otherwise: another profile or the administrator.
fn refused_note(spec: &LaunchSpec, refused: &[guard::Refused]) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    use guard::RefusedWhy;
    let quoted = |why: RefusedWhy| {
        refused.iter().filter(|r| r.why == why).map(|r| format!("{:?}", r.dest)).collect::<Vec<_>>()
    };
    let what = match &spec.local_profile {
        Some(name) => {
            let (open, local, blocked) =
                (quoted(RefusedWhy::Unlisted), quoted(RefusedWhy::LocalOnly), quoted(RefusedWhy::Blocked));
            let mut parts = Vec::new();
            if !open.is_empty() {
                parts.push(format!(
                    "to reach {}, add {} to the `allow` of your profile '{name}' in {}, or ask your administrator: ssai \
                     request network --last",
                    open.join(", "),
                    if open.len() == 1 { "it" } else { "them" },
                    crate::commands::network::FILE
                ));
            }
            if !local.is_empty() {
                parts.push(format!(
                    "{} resolved to a local address, which a name never reaches: allow that address itself in your \
                     profile '{name}' (`ssai network check <host>` names it)",
                    local.join(", ")
                ));
            }
            if !blocked.is_empty() {
                parts.push(format!(
                    "a block refused {} — an allow does not undo it (`ssai network check <host>` names the block; the cloud metadata address is never reached)",
                    blocked.join(", ")
                ));
            }
            parts.join("; ")
        }
        None => {
            let local = quoted(RefusedWhy::LocalOnly);
            let them = if refused.len() == 1 { "it" } else { "them" };
            let mut what = format!(
                "use a network profile that allows {them} (`ssai network list`), or ask your administrator{}",
                if refused::to_ask(refused).is_empty() { "" } else { ": ssai request network --last" }
            );
            if !local.is_empty() {
                what.push_str(&format!(
                    "; {} resolved to a local address, which a name never reaches: only an entry for that address \
                     opens it (`ssai network check <host>` names it)",
                    local.join(", ")
                ));
            }
            what
        }
    };
    let all = refused.iter().map(|r| r.dest.as_str()).collect::<Vec<_>>().join(", ");
    Some(format!("the sandbox blocked network access to {all} — {what}"))
}

/// The hosts the launched client and each of its tool clients reach
/// directly, as their profiles declare (their sign-in's own renewal):
/// `host:port` destination entries. `ssai run` adds them to the run's allowed
/// destinations; a block in the network profile still refuses one.
pub fn own_destinations(command: &str, sign_in: bool, tools: &[ToolClient]) -> Vec<String> {
    let mut own: Vec<String> = Vec::new();
    let launched = profiles::agent_for(command).filter(|_| sign_in);
    for agent in launched.into_iter().chain(tools.iter().filter(|t| t.sign_in).map(|t| t.profile)) {
        for host in profiles::direct_hosts(agent) {
            if !own.contains(&host) {
                own.push(host);
            }
        }
    }
    own
}

/// The banner's account of what the run reaches besides the gateway: the
/// client's own direct hosts ([`own_destinations`], in the allowed set), and
/// the network profile when it allows anything more. Empty when the gateway
/// alone is reached.
fn destinations_note(spec: &LaunchSpec) -> String {
    // The hosts a client may declare, named only where the run allows them
    // (a client provisioned on a sign-in pass-through).
    let allowed = spec.destinations.allow.canonical();
    let own: Vec<String> =
        own_destinations(&spec.command, true, &spec.tool_clients).into_iter().filter(|h| allowed.contains(h)).collect();
    let mut note = String::new();
    if !own.is_empty() {
        note.push_str(&format!(", {} (the client's own sign-in)", own.join(", ")));
    }
    if spec.destinations.allow.len() > own.len() {
        note.push_str(&format!(" and what {} allows", spec.network_label));
    }
    note
}

/// Makes `cmd` look for a program on the `PATH` alone (Windows).
const PATH_ALONE: &str = "NoDefaultCurrentDirectoryInExePath";

/// Launch `spec` under the resolved `tier`. Returns the client's exit code.
/// `verbose` surfaces the egress guard's per-connection denial lines; they stay
/// silent by default so they can't corrupt the client's TUI.
/// `ui`: serve the client's web UI instead of starting the client
/// ([`profiles::UiSpec`]; [`ui_refusal`] said it can).
pub async fn launch(mut spec: LaunchSpec, tier: Tier, verbose: bool, ui: bool) -> Result<i32> {
    print_sandbox_banner(&spec, tier);
    // `cmd` looks for a program in the current folder first, so a project's
    // `docs.cmd` would run in place of the `docs` an approved package brings.
    // With this variable it looks on the `PATH` alone. The run's own value
    // stands; the developer's reaches the client only without a sandbox.
    if cfg!(windows) && !matches!(tier, Tier::Docker) && !spec.env.iter().any(|(k, _)| k.eq_ignore_ascii_case(PATH_ALONE)) {
        spec.env.push((PATH_ALONE.into(), "1".into()));
    }
    // What the run changes that makes a client run a command when it next
    // starts: the project's settings on every sandbox, the home's too where
    // the run reaches it. Read before anything starts.
    let watch = match tier {
        Tier::Off => None,
        Tier::Docker => Some(config_watch::Watch::for_run(&spec, false)),
        Tier::Native | Tier::Learn => Some(config_watch::Watch::for_run(&spec, true)),
    };
    // Blocking reads (a folder's entries, a large file): off the runtime's
    // worker, as the other blocking steps of a launch are.
    let read = |w: &config_watch::Watch| tokio::task::block_in_place(|| w.snapshot());
    let before = watch.as_ref().map(read);
    // The skills and MCP servers the client would load. Under the container
    // its init has it read inside, as the agent; the Windows sandbox reads it
    // once the account's configuration copies are filled.
    let here = match tier {
        Tier::Docker => None,
        Tier::Native | Tier::Learn if cfg!(windows) => None,
        _ => tokio::task::block_in_place(|| trust::Here::check(&spec, &spec.args, tier, None))?,
    };
    let result = launch_tier(spec, tier, verbose, ui).await;
    if let Some(here) = &here {
        tokio::task::block_in_place(|| here.after());
    }
    if let (Some(watch), Some(before)) = (&watch, &before)
        && let Some(note) = config_watch::Watch::report(before, &read(watch))
    {
        eprintln!("{note}");
    }
    result
}

async fn launch_tier(mut spec: LaunchSpec, tier: Tier, verbose: bool, ui: bool) -> Result<i32> {
    if ui {
        ui_refusal(&spec.command, &spec.args, tier)?;
    }
    // A sandbox on this computer's own loopback has nothing to forward; the
    // FreeBSD jail and the container forward in their launch.
    match tier {
        Tier::Off | Tier::Learn => forward::shared_loopback_note(&spec.forward),
        Tier::Native if !cfg!(target_os = "freebsd") => forward::shared_loopback_note(&spec.forward),
        Tier::Native | Tier::Docker => {}
    }
    match tier {
        Tier::Off => {
            let bundle = match spec.ca_bundle.take() {
                Some(pem) => Some(TempCaBundle::write_in(&std::env::temp_dir(), &pem)?),
                None => None,
            };
            if let Some(b) = &bundle {
                point_at_ca_bundle(&mut spec, &b.0);
            }
            spawn_unconfined(&spec).await
        }
        Tier::Native => launch_confined(spec, verbose, false, ui).await,
        // A learn run leaves the filesystem open: its egress is the gateway
        // alone, as its banner says, whatever destinations it was handed.
        Tier::Learn => {
            spec.destinations = Default::default();
            launch_confined(spec, verbose, true, ui).await
        }
        #[cfg(target_os = "linux")]
        Tier::Docker => podman::launch(spec, verbose, ui).await,
        #[cfg(not(target_os = "linux"))]
        Tier::Docker => bail!("--sandbox docker runs on Linux only"),
    }
}

/// `ssai __jaild`: the FreeBSD sandbox daemon.
pub fn jail_daemon() -> Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        freebsd::daemon::main()
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        bail!("__jaild runs on FreeBSD only")
    }
}

/// `ssai __jail-exec <run> -- <command>`: one process of a FreeBSD run.
pub fn jail_exec(run: &str, command: &[String]) -> Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        freebsd::exec::main(run, command)
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = (run, command);
        bail!("__jail-exec runs on FreeBSD only")
    }
}

/// `ssai __jail-relay <guard socket> <port> [--forward <port>]…`, in a
/// FreeBSD run's jail.
pub fn jail_relay(guard: &Path, port: u16, forward: &[u16]) -> Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        freebsd::relay_main(guard, port, forward)
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = (guard, port, forward);
        bail!("__jail-relay runs on FreeBSD only")
    }
}

/// `ssai __sandbox-init <start file>`: a docker-sandbox container's PID 1.
pub fn podman_init(start_file: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::init::main(start_file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = start_file;
        bail!("__sandbox-init runs only in a Linux container")
    }
}

/// Whether this process was started as `runc`: the docker sandbox engine's
/// `runc`, a link to this binary inside the container.
pub fn started_as_runc() -> bool {
    cfg!(target_os = "linux")
        && std::env::args_os().next().is_some_and(|a| Path::new(&a).file_name().is_some_and(|n| n == "runc"))
}

/// The docker sandbox engine's `runc` ([`started_as_runc`]), with runc's own
/// arguments, which are not the CLI's to parse.
pub fn podman_runc() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::trust::runc_main(&std::env::args_os().skip(1).collect::<Vec<_>>())
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("runc runs only in a Linux container")
    }
}

/// `__trust-check`: hold what the agent would load against what the workspace
/// trusts, as the agent, before it starts.
pub fn podman_trust(start_file: &Path, after: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::init::trust_step(start_file, after)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (start_file, after);
        bail!("__trust-check runs only in a Linux container")
    }
}

/// `__sandbox-state`: prepare, as the agent, the tools' state volumes the
/// start file names.
pub fn podman_state(start_file: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::init::state_step(start_file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = start_file;
        bail!("__sandbox-state runs only in a Linux container")
    }
}

/// `ssai __opencode-check --provider <key> --config <path> [--global] [--inline]`:
/// run by a docker-sandbox container's init as the agent user, in the
/// agent's working directory and environment, so it reads only what the
/// agent can. With `--inline`, `config` is the layer OpenCode is given in
/// `OPENCODE_CONFIG_CONTENT`: judged as the document it loads last, never as
/// a file it must find.
pub fn opencode_check(provider: &str, config: &Path, global: bool, inline: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let cwd = std::env::current_dir().context("read the working directory")?;
        let home = std::env::var_os("HOME").map(PathBuf::from).context("HOME is not set")?;
        let user_dir = crate::opencode_global::config_dir_in(&|k| std::env::var(k).ok(), &home, &cwd);
        let judge = if inline { crate::opencode_global::at_launch_inline } else { crate::opencode_global::at_launch };
        for warning in judge(provider, config, global, &user_dir, &cwd) {
            crate::say!(warn, "{warning}");
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (provider, config, global, inline);
        bail!("__opencode-check runs only in a Linux container")
    }
}

/// `ssai __sandbox-sweep <root> [--container-root-uid <id>] [--container-root-gid <id>]`,
/// under `podman unshare`.
pub fn podman_sweep(root: &Path, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::sweep::main(root, podman::sweep::Root { uid, gid })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, uid, gid);
        bail!("__sandbox-sweep runs only on Linux")
    }
}

/// `ssai sandbox prepare`: (re)build the project's docker-sandbox images for
/// the client launched as `command` (`default_image`: the workspace's, for a
/// project without a `sandbox.json`).
pub fn podman_prepare(
    root: &Path,
    command: &str,
    default_image: Option<&streamscope_client_templates::sandbox_image::DefaultImage>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::prepare_project(root, command, default_image)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, command, default_image);
        bail!("the docker sandbox runs on Linux only")
    }
}

/// `ssai sandbox exec <client>` on Linux: `argv` as the client's agent in its
/// docker sandbox (see `podman::exec`); the command's exit code.
#[cfg(target_os = "linux")]
pub fn podman_exec(
    root: &Path,
    cwd: &Path,
    command: &str,
    default_image: Option<&streamscope_client_templates::sandbox_image::DefaultImage>,
    argv: Vec<String>,
) -> Result<i32> {
    podman::exec(root, cwd, command, default_image, argv)
}

/// Which of the tools' state volumes a prune removes: none (the default),
/// all, or one client's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatePrune {
    Keep,
    All,
    /// By the client's first name in its profile row (`claude`).
    Client(String),
}

/// `ssai sandbox prune`: remove every docker-sandbox volume and image, or
/// (`project`) one project's — the tools' state as `state` says.
pub fn podman_prune(project: Option<&Path>, state: StatePrune) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        match project {
            Some(root) => podman::prune_project(root, &state),
            None => podman::prune(&state),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (project, state);
        bail!("the docker sandbox runs on Linux only")
    }
}

/// `ssai sandbox prune [--project] --home / --engine`: the agents' homes, the
/// engines' caches, or both — one project's or every project's — and nothing
/// else.
pub fn podman_prune_volumes(project: Option<&Path>, home: bool, engine: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        podman::prune_volumes(project, home, engine)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (project, home, engine);
        bail!("the docker sandbox runs on Linux only")
    }
}

/// `ssai sandbox status`: the native sandbox on this host and what it keeps
/// between runs (on Windows the projects its account was granted; elsewhere
/// nothing), then, on Linux, the docker sandbox's images and volumes per
/// project. Reads only.
pub fn status(verbose: bool) -> Result<()> {
    println!("Native sandbox (`--sandbox native`):");
    #[cfg(windows)]
    windows::setup::status(verbose)?;
    #[cfg(not(windows))]
    {
        let _ = verbose;
        match native_probe() {
            Ok(()) => println!("Ready on this host; it keeps nothing between runs"),
            Err(reason) => println!("Not available: {reason}"),
        }
    }
    #[cfg(target_os = "linux")]
    {
        println!();
        println!("Docker sandbox (`--sandbox docker`):");
        // Without podman there is nothing to list, and nothing to report as
        // a failure: a run says what it needs.
        if crate::program::find_on("podman", None, None).is_none() {
            println!("podman is not installed: nothing is kept");
        } else {
            podman::status()?;
        }
    }
    Ok(())
}

async fn spawn_unconfined(spec: &LaunchSpec) -> Result<i32> {
    // On Windows the program is resolved as the shell would, on the PATH and
    // PATHEXT the client is given (`-e PATH=…` picks the binary): an npm-installed client
    // is a `.cmd`, which a bare name given to the OS never reaches. Elsewhere
    // the OS searches the child's PATH itself.
    #[cfg(windows)]
    let program = {
        let child = |name: &str| spec.env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
        crate::program::find_on(&spec.command, child("PATH").map(std::ffi::OsStr::new), child("PATHEXT"))
            .unwrap_or_else(|| PathBuf::from(&spec.command))
    };
    #[cfg(not(windows))]
    let program = PathBuf::from(&spec.command);
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&spec.args).current_dir(&spec.cwd).env("PWD", &spec.cwd);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    // While the client runs, Ctrl-C is its own: this process takes no default
    // action on it (exiting would leave a `.cmd` client's "Terminate batch
    // job?" prompt on a terminal nothing waits on any more).
    #[cfg(windows)]
    let _ctrl_c = tokio::signal::windows::ctrl_c().ok();
    let status = cmd.status().await.map_err(|e| {
        // A `.cmd` launcher runs through cmd.exe, which cannot be given a line
        // break inside an argument: Rust refuses one (it escapes `"` and `%`).
        let batch = std::path::Path::new(&program)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"));
        let line_break = spec.args.iter().any(|a| a.contains(['\r', '\n']));
        if cfg!(windows) && batch && line_break && e.kind() == std::io::ErrorKind::InvalidInput {
            anyhow::anyhow!(
                "{e} — {} is a `.cmd` launcher, which cannot be given an argument holding a line break; \
                 pass that text some other way (a file, the tool's own prompt)",
                spec.command
            )
        } else {
            anyhow::Error::new(e).context(format!("start {}", spec.command))
        }
    })?;
    Ok(status.code().unwrap_or(1))
}

/// The client's env under a sandbox: `spec.env` plus the proxy vars that
/// funnel it through the guard. Node's built-in `fetch` ignores `HTTPS_PROXY`
/// without `NODE_USE_ENV_PROXY=1`, which Node honours from 22.21 and 24.0: on
/// an older Node that `fetch` connects directly, and the sandbox refuses the
/// connection. Loopback is exempt (`NO_PROXY`): a client that talks
/// to a local helper over HTTP — an engine-backed client to its engine — would
/// otherwise send that traffic to the guard, which refuses it. A loopback name
/// a gateway origin uses is NOT exempt — that gateway is reached through the
/// guard like any other.
///
/// `inherited` reads a value the child would inherit from this process (and
/// git's `core.sshCommand`): the JVM options are the user's own, extended; an
/// ssh setting of the user's own is left as it is.
fn sandbox_env(spec: &LaunchSpec, guard_port: u16, inherited: &dyn Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let exe = std::env::current_exe().ok().map(|e| e.to_string_lossy().into_owned());
    sandbox_env_with(spec, ("127.0.0.1", guard_port), exe.as_deref(), inherited)
}

/// [`sandbox_env`] with the `ssai` binary the client's git runs for SSH
/// named: its path as the client sees it.
fn sandbox_env_with(
    spec: &LaunchSpec,
    (guard_host, guard_port): (&str, u16),
    exe: Option<&str>,
    inherited: &dyn Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    // `PWD` names the launch directory, as a shell would set it: a client that
    // takes its working directory from `$PWD` (OpenCode does, before `cwd()`)
    // would otherwise work in whatever directory `ssai` was started
    // from, outside the confinement root.
    let mut env = vec![("PWD".to_string(), spec.cwd.to_string_lossy().into_owned())];
    env.extend(spec.env.iter().cloned());
    let proxy = format!("http://{guard_host}:{guard_port}");
    for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        env.push((k.to_string(), proxy.clone()));
    }
    env.push(("NODE_USE_ENV_PROXY".to_string(), "1".to_string()));
    let gateway_hosts: Vec<String> = spec
        .proxy_origins
        .iter()
        .filter_map(|o| url::Url::parse(o).ok()?.host_str().map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase()))
        .collect();
    let exempt: Vec<&str> = LOOPBACK_NAMES.iter().copied().filter(|n| !gateway_hosts.iter().any(|h| h == n)).collect();
    let own = |key: &str| -> Option<String> {
        spec.env.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone()).or_else(|| inherited(key))
    };
    // The JVM reads proxy system properties, not the variables; appended to
    // the user's own options. Its exemptions are the `NO_PROXY` loopback ones
    // (its default exempts every loopback name, a gateway's too).
    let java_proxy = format!(
        "-Dhttps.proxyHost={guard_host} -Dhttps.proxyPort={guard_port} -Dhttp.proxyHost={guard_host} \
         -Dhttp.proxyPort={guard_port} -Dhttp.nonProxyHosts={}",
        exempt.iter().map(|n| if n.contains(':') { format!("[{n}]") } else { n.to_string() }).collect::<Vec<_>>().join("|")
    );
    let java = match own("JAVA_TOOL_OPTIONS").filter(|v| !v.is_empty()) {
        Some(own) => format!("{own} {java_proxy}"),
        None => java_proxy,
    };
    env.push(("JAVA_TOOL_OPTIONS".to_string(), java));
    // `ssh` reads neither: git over SSH goes through the guard by
    // `ssai __connect` — unless the user has an ssh command of their own
    // (`GIT_SSH_COMMAND`, `GIT_SSH`, git's `core.sshCommand`), which is theirs
    // to route (`-o ProxyCommand="ssai __connect %h %p"`): rewriting it would
    // change what it does.
    let user_ssh = ["GIT_SSH_COMMAND", "GIT_SSH", GIT_CORE_SSH_COMMAND].iter().any(|k| own(k).is_some_and(|v| !v.is_empty()));
    if !user_ssh
        && let Some(exe) = exe
        && let Some(command) = git_ssh_command(exe)
    {
        env.push(("GIT_SSH_COMMAND".to_string(), command));
    }
    let user_no_proxy =
        spec.env.iter().rev().find(|(k, _)| k == "NO_PROXY" || k == "no_proxy").map(|(_, v)| v.as_str());
    let no_proxy = user_no_proxy
        .filter(|v| !v.is_empty())
        .into_iter()
        .chain(exempt)
        .collect::<Vec<_>>()
        .join(",");
    if !no_proxy.is_empty() {
        for k in ["NO_PROXY", "no_proxy"] {
            env.push((k.to_string(), no_proxy.clone()));
        }
    }
    env
}

/// `GIT_SSH_COMMAND` taking `ssh` through the guard by `ssai __connect`. The
/// value is read by two shells — git's, then ssh's for the ProxyCommand — and
/// ssh expands `%` tokens in it, so the path is single-quoted inside a
/// double-quoted argument; a path holding a quote, `$`, `\\`, a backtick or
/// `%` gets none (`None`). On Windows the path is written with forward
/// slashes, which Git for Windows' shell and ssh read as the same path.
fn git_ssh_command(exe: &str) -> Option<String> {
    git_ssh_command_on(exe, cfg!(windows))
}

fn git_ssh_command_on(exe: &str, windows: bool) -> Option<String> {
    let exe = if windows { exe.replace('\\', "/") } else { exe.to_string() };
    if exe.chars().any(|c| matches!(c, '\'' | '"' | '$' | '\\' | '`' | '%') || c.is_control()) {
        return None;
    }
    Some(format!("ssh -o ProxyCommand=\"'{exe}' __connect %h %p\""))
}

/// The key [`inherited_value`] answers git's `core.sshCommand` under.
const GIT_CORE_SSH_COMMAND: &str = "git:core.sshCommand";

/// What the child inherits for `key` from this process; for
/// [`GIT_CORE_SSH_COMMAND`], git's `core.sshCommand` in `cwd`.
fn inherited_value(cwd: &Path, key: &str) -> Option<String> {
    if key == GIT_CORE_SSH_COMMAND {
        return git_core_ssh_command(cwd);
    }
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// git's `core.sshCommand` in `cwd`, if set.
fn git_core_ssh_command(cwd: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--get", "core.sshCommand"])
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let v = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// The loopback names `NO_PROXY` exempts.
const LOOPBACK_NAMES: &[&str] = &["127.0.0.1", "localhost", "::1"];

/// Exempt the engine's own address from the proxy when `127.0.0.1` as a whole
/// is not (a gateway uses it): the engine is attached as `127.0.0.1:<port>`,
/// and a port-qualified entry leaves the gateway going through the guard. A
/// runtime that ignores port-qualified entries sends the engine traffic to the
/// guard, which refuses it — the run then fails visibly.
fn exempt_engine_from_proxy(env: &mut Vec<(String, String)>, port: u16) {
    let current = env
        .iter()
        .rev()
        .find(|(k, _)| k == "NO_PROXY")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if current.split(',').any(|e| e.trim() == "127.0.0.1") {
        return;
    }
    let entry = format!("127.0.0.1:{port}");
    let value = if current.is_empty() { entry } else { format!("{current},{entry}") };
    for k in ["NO_PROXY", "no_proxy"] {
        env.push((k.to_string(), value.clone()));
    }
}

/// A command confined by this platform's backend, and the process it
/// starts: tokio's on Linux and macOS, the sandbox account's launcher on
/// Windows (the same calls).
#[cfg(not(windows))]
type ConfinedCommand = tokio::process::Command;
#[cfg(not(windows))]
type ConfinedChild = tokio::process::Child;
#[cfg(windows)]
type ConfinedCommand = windows::launch::Command;
#[cfg(windows)]
type ConfinedChild = windows::launch::Child;

/// "No stream" for a [`ConfinedCommand`].
#[cfg(not(windows))]
fn null_io() -> std::process::Stdio {
    std::process::Stdio::null()
}
#[cfg(windows)]
fn null_io() -> windows::launch::Io {
    windows::launch::Io::Null
}

/// What a confined process of this run is granted beyond the policy built
/// from its spec: connect to these loopback ports (the guard's, plus an
/// engine's), the run's scratch dir (see [`scratch`]), and the project's own
/// grants and holds ([`protect`]). No `Debug`: on Windows it carries the
/// account's password.
#[derive(Clone)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code, reason = "no native sandbox backend on this system"))]
struct RunGrants {
    connect: Vec<u16>,
    #[cfg(not(windows))]
    scratch: PathBuf,
    project: protect::ProjectGrants,
    /// Windows: the account the run signs in as.
    #[cfg(windows)]
    account: std::sync::Arc<windows::launch::Account>,
    /// Windows: the copies of configuration folders the run grants, each
    /// with what it held as the client started.
    #[cfg(windows)]
    copies: Vec<(windows::config_copy::Copied, Option<windows::config_copy::Fingerprint>)>,
    /// FreeBSD: the run whose jail its processes start in.
    #[cfg(target_os = "freebsd")]
    run: String,
}

/// A private engine for one run of an engine-backed client (see
/// [`profiles::EngineSpec`]): the port it listens on, its password, and where
/// the client's argv takes the attach arguments.
struct EnginePlan {
    spec: &'static profiles::EngineSpec,
    port: u16,
    secret: String,
    attach_at: usize,
    /// FreeBSD: how the readiness probe reaches the engine — through the
    /// jail relay ([`freebsd::link`]): it listens on the jail's own loopback,
    /// which the host cannot reach.
    #[cfg(target_os = "freebsd")]
    probe: Option<forward::Connector>,
}

/// How a readiness probe reaches the engine when not on this computer's
/// loopback: FreeBSD's jail relay; nothing elsewhere.
#[cfg(target_os = "freebsd")]
type ProbeVia = forward::Connector;
#[cfg(not(target_os = "freebsd"))]
type ProbeVia = !;

impl EnginePlan {
    /// `Some` when `spec`'s client has an engine and this invocation uses it.
    fn for_launch(spec: &LaunchSpec) -> Result<Option<Self>> {
        let Some(engine) = profiles::agent_for(&spec.command).and_then(|a| a.engine) else {
            return Ok(None);
        };
        let Some(attach_at) = engine.attach_at(&spec.args) else {
            return Ok(None);
        };
        Self::new(engine, attach_at, |p| spec.forward.iter().any(|f| f.port == p)).map(Some)
    }

    /// The engine that serves `spec`'s client's web UI (`--ui`), whatever
    /// the arguments: a client without one is refused ([`ui_refusal`]).
    /// `reserved`: the ports the sandbox's own plumbing holds where the engine
    /// listens.
    fn for_ui(spec: &LaunchSpec, reserved: &[u16]) -> Result<Self> {
        let Some(engine) = profiles::agent_for(&spec.command).filter(|a| a.ui.is_some()).and_then(|a| a.engine) else {
            bail!("{} has no web UI ssai can open", spec.command);
        };
        Self::new(engine, 0, |p| reserved.contains(&p) || spec.forward.iter().any(|f| f.port == p))
    }

    /// `taken`: the ports the engine's never is — the run's forwarded ones
    /// (where the sandbox forwards, a forwarded port is reachable from this
    /// computer's loopback, which the engine's is only with `--ui`), and what
    /// the sandbox itself holds.
    fn new(spec: &'static profiles::EngineSpec, attach_at: usize, taken: impl Fn(u16) -> bool) -> Result<Self> {
        // A free loopback port, released for the engine to take. A process that
        // takes it first makes the engine fail to start, which is reported;
        // the readiness probe refuses to attach to anything that is not this
        // engine (see `wait_ready`). The listener is held while the next is
        // picked, so a taken port is never picked twice.
        let mut held = Vec::new();
        let port = loop {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).context("pick a loopback port for the engine")?;
            let port = listener.local_addr().context("pick a loopback port for the engine")?.port();
            if !taken(port) {
                break port;
            }
            held.push(listener);
        };
        drop(held);
        let mut bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut bytes);
        Ok(Self {
            spec,
            port,
            secret: hex::encode(bytes),
            attach_at,
            #[cfg(target_os = "freebsd")]
            probe: None,
        })
    }

    /// How the readiness probe connects instead of the loopback port.
    fn probe_via(&self) -> Option<&ProbeVia> {
        #[cfg(target_os = "freebsd")]
        {
            self.probe.as_ref()
        }
        #[cfg(not(target_os = "freebsd"))]
        {
            None
        }
    }

    fn fill(&self, args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.replace("{port}", &self.port.to_string())).collect()
    }

    fn serve_args(&self) -> Vec<String> {
        self.fill(self.spec.serve)
    }

    /// The client argv attached to this engine: `attach` at `attach_at`, and
    /// every `private_flags` entry dropped (the sandbox's engine is already
    /// private to the run).
    fn client_args(&self, args: &[String]) -> Vec<String> {
        // `attach_at` is computed on the args before any `--`, which are the
        // client's own options; what follows `--` is passed through untouched.
        let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
        let mut out = args[..end].to_vec();
        out.splice(self.attach_at..self.attach_at, self.fill(self.spec.attach));
        out.retain(|a| !self.spec.private_flags.contains(&a.split('=').next().unwrap_or(a)));
        out.extend_from_slice(&args[end..]);
        out
    }

    /// Env both processes get: the password. (The engine's egress switches
    /// are set for every sandboxed launch of the client, engine or not.)
    fn env(&self) -> Vec<(String, String)> {
        vec![(self.spec.secret_env.to_string(), self.secret.clone())]
    }

    /// Wait until the engine answers its readiness probe, or fail when `child`
    /// exits or — for an engine started directly (`Starting::Here`) — it does
    /// not answer in time, with the tail of its log. A container has no limit:
    /// the project's own setup commands run before the engine does. Ready means 401 without a password, then 200 with
    /// this run's: a server that took the port first and answers anyone (an
    /// OpenCode engine of the user's, started without a password) is never
    /// attached to — the agent's tools would run in it, outside the sandbox —
    /// and is asked before the password is sent. A process deliberately racing
    /// for the port is out of this guard's scope.
    async fn wait_ready(&self, child: &mut ConfinedChild, starting: Starting<'_>) -> Result<()> {
        use base64::Engine as _;
        let auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", self.spec.basic_user, self.secret));
        let request = |authorization: &str| {
            format!(
                "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{authorization}Connection: close\r\n\r\n",
                self.spec.ready_path, self.port
            )
        };
        let with_secret = request(&format!("Authorization: Basic {auth}\r\n"));
        let without = request("");
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut deadline = Some(tokio::time::Instant::now() + ENGINE_READY_TIMEOUT);
        loop {
            if let Some(status) = child.try_wait()? {
                match starting {
                    Starting::Here { log } => {
                        bail!("the sandboxed engine exited before it was ready ({status}){}", log_tail(log))
                    }
                    #[cfg(target_os = "linux")]
                    Starting::Container { .. } => {
                        bail!("the container ended before the web UI was ready ({status}) — see its messages above")
                    }
                }
            }
            match probe_status(self.port, self.probe_via(), &without).await {
                // Up and asking for a password: ours only if it takes this run's.
                Some(401) => match probe_status(self.port, self.probe_via(), &with_secret).await {
                    Some(200) => return Ok(()),
                    // Our engine still starting answers something else; only
                    // a refusal of this run's password marks another server.
                    Some(status @ (401 | 403)) => bail!(
                        "the server on 127.0.0.1:{} refuses this run's engine password (HTTP \
                         {status}) — another password-protected server holds the port; refusing \
                         to attach to it",
                        self.port
                    ),
                    _ => {}
                },
                None => {}
                Some(_) => bail!(
                    "something other than the sandboxed engine answers on 127.0.0.1:{} without a \
                     password — refusing to attach to it{}",
                    self.port,
                    starting.old_client_hint(self.spec.min_major)
                ),
            }
            if deadline.is_some_and(|at| tokio::time::Instant::now() >= at) {
                match starting {
                    Starting::Here { log } => bail!(
                        "the sandboxed engine did not answer within {}s{}",
                        ENGINE_READY_TIMEOUT.as_secs(),
                        log_tail(log)
                    ),
                    // Said once.
                    #[cfg(target_os = "linux")]
                    Starting::Container { command } => {
                        deadline = None;
                        crate::say!(note, "{command}'s web UI is still starting in its container — Ctrl-C stops it");
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

/// What [`EnginePlan::wait_ready`] waits on.
#[derive(Clone, Copy)]
enum Starting<'a> {
    /// The engine, a child of this process writing to `log`.
    Here { log: &'a Path },
    /// The container that starts `command`'s engine once the project's setup
    /// is done; its output is the terminal's.
    #[cfg(target_os = "linux")]
    Container { command: &'a str },
}

impl Starting<'_> {
    /// What else a server asking for no password may be: a container's client
    /// is not asked for its version, and one older than the engine's shape
    /// does not know the password's variable.
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn old_client_hint(self, min_major: u32) -> String {
        match self {
            Self::Here { .. } => String::new(),
            #[cfg(target_os = "linux")]
            Self::Container { command } => format!(
                " — a {command} older than version {min_major} in the container's image does this too: \
                 `ssai sandbox prepare {command}` installs the latest"
            ),
        }
    }
}

/// Why `ssai run <command> --ui` cannot run under `tier`, if it cannot:
/// the client has no web UI ssai can open, the run passes the client
/// arguments (the engine is the run, there is no client to pass them to),
/// or the engine would run unconfined (`off`) or have what it opens recorded
/// (`learn`). (A FreeBSD jail's loopback and a container's are their own: the
/// run forwards the engine's port to this computer's.)
pub fn ui_refusal(command: &str, args: &[String], tier: Tier) -> Result<()> {
    if !profiles::agent_for(command).is_some_and(|a| a.ui.is_some() && a.engine.is_some()) {
        bail!(
            "{command} has no web UI ssai can open — `--ui` works with {}",
            profiles::ui_commands().join(", ")
        );
    }
    if !args.is_empty() {
        bail!("`--ui` opens {command}'s web UI and starts no {command} command — drop the arguments after `--`");
    }
    match tier {
        Tier::Off => bail!("`--ui` runs {command}'s web UI in the sandbox, and `--sandbox off` runs without one — drop one of them"),
        // The UI opens every project OpenCode knows: what a learn pass
        // records there would widen the sandbox to them.
        Tier::Learn => bail!("`--ui` does not run with `--sandbox learn` — use `--sandbox native`"),
        Tier::Native | Tier::Docker => Ok(()),
    }
}

/// How long ssai waits for the engine's one-time sign-in code.
const UI_PAIR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The run of `--ui`: ask the ready engine for a one-time sign-in code, open
/// the page that trades it for a session in the browser (the link is printed
/// too), then wait until `stop` (the user's Ctrl-C, a SIGTERM) or the engine
/// exits. A stop is a clean end (0), and so is an engine ended by the
/// user's own signal — a terminal's Ctrl-C reaches it too, and may end it
/// before this process reads its own copy; an engine that exits otherwise
/// gives its own status. The password is on no command line: here, in the
/// environment of the engine and what it runs, and for a container in the
/// run's private start file, beside the gateway key. The
/// browser gets the code alone, which the engine takes once — through the
/// opener's command line, which other users of the computer may read.
async fn serve_ui(
    command: &str,
    plan: &EnginePlan,
    child: &mut ConfinedChild,
    stop: impl std::future::Future<Output = &'static str>,
) -> std::io::Result<std::process::ExitStatus> {
    let Some(ui) = profiles::agent_for(command).and_then(|a| a.ui) else {
        return Err(std::io::Error::other(format!("{command} has no web UI ssai can open")));
    };
    let base = format!("http://127.0.0.1:{}", plan.port);
    let code = pair_code(plan, ui, &base).await.map_err(|e| std::io::Error::other(format!("{e:#}")))?;
    let link = format!("{base}{}", ui.open.replace("{code}", &code));
    let opened = crate::oauth::open_browser(&link);
    crate::ui::ssai(format_args!(
        "{command}'s web UI runs in the sandbox at {base}{} — stop it with Ctrl-C",
        if opened { ", opened in your browser" } else { "" }
    ));
    // The link signs in one browser, once: printed either way, for the
    // browser the opener did not reach.
    let open_it = if opened { "to sign in another browser, open" } else { "open this link in your browser to sign in:" };
    crate::ui::note("", format_args!("{open_it} {link} (it works once, within a few minutes)"));
    tokio::pin!(stop);
    tokio::select! {
        status = child.wait() => status.map(|s| if interrupted_by_user(&s) { clean_exit() } else { s }),
        sig = &mut stop => {
            crate::say!(detail, "{sig}: stopping {command}'s web UI");
            Ok(clean_exit())
        }
    }
}

/// The run of `--ui` in a container: start `podman` (its argv runs the engine,
/// `plan`'s port forwarded), wait until the engine is ready, then
/// [`serve_ui`]. The container is asked to stop on every way out and waited
/// for, never killed: a podman killed leaves its container running, and an
/// engine inside needs its time to close its cache. Init bounds the wait for
/// what it runs (`init::UI_STOP`).
#[cfg(target_os = "linux")]
async fn serve_container_ui(
    command: &str,
    plan: &EnginePlan,
    podman: &mut tokio::process::Command,
    signals: &mut RunSignals,
) -> Result<std::process::ExitStatus> {
    signals.take_quit()?;
    let mut podman = StopOnDrop(podman.stdin(null_io()).spawn().context("run podman")?);
    let child = &mut podman.0;
    let ready = tokio::select! {
        biased;
        sig = signals.next() => Err(anyhow::anyhow!("interrupted by {sig} while {command}'s web UI was starting")),
        ready = plan.wait_ready(child, Starting::Container { command }) => ready,
    };
    let served = match ready {
        Ok(()) => serve_ui(command, plan, child, signals.next()).await.map_err(Into::into),
        Err(e) => Err(e),
    };
    while let Ok(None) = child.try_wait() {
        if let Some(pid) = child.id() {
            // SAFETY: kill(2) on our own unreaped child.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
        // Asked again: a signal that reaches the container before its init
        // takes signals is lost.
        let _ = tokio::time::timeout(CONTAINER_STOP_AGAIN, pass_signals(child, signals)).await;
    }
    served
}

/// A podman asked to stop its container when dropped unfinished (a panic: a
/// line printed to a terminal that is gone) — never killed, which would leave
/// the container running.
#[cfg(target_os = "linux")]
struct StopOnDrop(tokio::process::Child);

#[cfg(target_os = "linux")]
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        // `None` once reaped.
        if let Some(pid) = self.0.id() {
            // SAFETY: kill(2) on our own unreaped child.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
    }
}

/// How long a container asked to stop is waited for before it is asked again.
#[cfg(target_os = "linux")]
const CONTAINER_STOP_AGAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Listen on this computer's loopback `port` for `command`'s web UI, passed to
/// the sandbox's own by `connect`. The port was picked free a moment ago, so
/// one taken since refuses the run — the page and its sign-in code must reach
/// no other server.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn forward_ui_port(command: &str, port: u16, connect: forward::Connector) -> Result<forward::HostForwards> {
    let ui_port = [forward::Forward { port, from: forward::ForwardFrom::Flag }];
    forward::HostForwards::start(&ui_port, connect).await.map_err(|_| {
        anyhow::anyhow!("cannot listen on 127.0.0.1:{port} for {command}'s web UI: another program took the port since ssai chose it — run again")
    })
}

/// A clean exit status, for a run the user ended.
fn clean_exit() -> std::process::ExitStatus {
    #[cfg(unix)]
    use std::os::unix::process::ExitStatusExt;
    #[cfg(windows)]
    use std::os::windows::process::ExitStatusExt;
    std::process::ExitStatus::from_raw(0)
}

/// A one-time sign-in code from the engine (`ui.pair_path`, Basic auth with
/// the run's password), read from the member `ui.code_field` of its answer.
async fn pair_code(plan: &EnginePlan, ui: &profiles::UiSpec, base: &str) -> Result<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(UI_PAIR_TIMEOUT)
        .build()
        .context("build the client that asks the engine for a sign-in code")?;
    let resp = client
        .post(format!("{base}{}", ui.pair_path))
        .basic_auth(plan.spec.basic_user, Some(&plan.secret))
        .json(&serde_json::json!({}))
        .send()
        .await
        .context("ask the sandboxed engine for a sign-in code")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("the sandboxed engine refused a sign-in code (HTTP {status})");
    }
    let body: serde_json::Value =
        resp.json().await.context("read the sandboxed engine's sign-in code")?;
    code_of(&body, ui.code_field)
}

/// The sign-in code in `body`'s member `field`: URL-safe characters only,
/// since it is put in the path of the link the browser opens.
fn code_of(body: &serde_json::Value, field: &str) -> Result<String> {
    let code = body.get(field).and_then(|c| c.as_str()).unwrap_or_default();
    if code.is_empty() || code.len() > 256 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b)) {
        bail!("the sandboxed engine's answer holds no sign-in code in `{field}`");
    }
    Ok(code.to_string())
}

const ENGINE_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// One readiness probe: the HTTP status `request` gets on loopback `port`
/// (on FreeBSD, through the jail relay `via`, which reaches that port on the
/// jail's loopback), `None` when nothing answers in time.
async fn probe_status(port: u16, via: Option<&ProbeVia>, request: &str) -> Option<u16> {
    let attempt = async {
        match via {
            #[cfg(target_os = "freebsd")]
            Some(connect) => {
                let connect = connect.clone();
                let stream = tokio::task::spawn_blocking(move || connect(port)).await.ok()?.ok()?;
                stream.set_nonblocking(true).ok()?;
                exchange(tokio::net::UnixStream::from_std(stream).ok()?, request).await
            }
            #[cfg(not(target_os = "freebsd"))]
            Some(never) => match *never {},
            None => exchange(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?, request).await,
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt).await.ok().flatten()
}

/// Send `request` on `stream` and read the status line of the answer.
async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut stream: S, request: &str) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    {
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut head = Vec::with_capacity(32);
        let mut buf = [0u8; 32];
        while head.len() < 12 {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
        }
        status_of(&head)
    }
}

/// The status code of an HTTP/1.x status line (`HTTP/1.1 200 OK`).
fn status_of(head: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(head.get(..12)?).ok()?;
    let (version, code) = line.split_once(' ')?;
    version.starts_with("HTTP/1.").then(|| code.trim().parse().ok()).flatten()
}

/// The last lines of the engine log, formatted to follow an error message.
fn log_tail(log: &std::path::Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let tail = lines[lines.len().saturating_sub(20)..].join("\n");
    if tail.is_empty() {
        format!(" — its log ({}) is empty", log.display())
    } else {
        format!(" — last lines of {}:\n{tail}", log.display())
    }
}

/// Stop the engine: SIGTERM, then SIGKILL if it is still up after a grace
/// period. On Linux the child may be the trampoline's connect() supervisor,
/// which passes the SIGTERM on to the engine and exits after it (a learn pass
/// writes its record then).
async fn stop_engine(child: &mut ConfinedChild) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: plain kill(2) on a child we spawned and have not reaped.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await.is_ok() {
            return;
        }
    }
    let _ = child.kill().await;
}

/// The confined launch, native or learn. An engine-backed client gets a private
/// engine first, confined by the same rules, with the client attached to it;
/// both are stopped and reaped before this returns. On Linux, anything else the
/// run started that outlives the client (a daemon an agent's shell tool spawned)
/// is reaped too.
///
/// With `ui`, the engine is the run: no client starts, the browser is signed
/// in to the engine's web UI ([`serve_ui`]), and the run lasts until the
/// user stops it or the engine exits.
async fn launch_confined(mut spec: LaunchSpec, verbose: bool, learn: bool, ui: bool) -> Result<i32> {
    #[cfg(windows)]
    let own_args = spec.args.clone();
    // Once per launch, before any of its confined commands (client, probe,
    // engine) builds a policy that grants them.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    state_dirs::prepare_state_dirs(&spec)?;
    // A client that downloads ripgrep or fd on first use (OpenCode, Pi) is
    // given the pinned ones, last on its `PATH` and granted read and execute:
    // its own download needs a host the network profile may not allow. Best
    // effort: a tool that could not be fetched is named and left out.
    let (tool_dirs, missing) = tokio::task::block_in_place(|| pinned::ensure_native_tools(&spec.command));
    for e in &missing {
        crate::say!(warn, "{} runs without the sandbox's {e:#}", spec.command);
    }
    // FreeBSD: a helper killed in raw mode must not leave the terminal so.
    #[cfg(target_os = "freebsd")]
    let _terminal = freebsd::TerminalGuard::save();
    // Windows: the sandbox account, checked; the run adjusted for it; the
    // account granted this project and what the client needs.
    #[cfg(windows)]
    let (account_sid, owner_sid, account, project, copies) = {
        let ready = windows::setup::probe().map_err(anyhow::Error::msg)?;
        // Written before `prepare`, which grants the account every CA file.
        if let Some(pem) = spec.ca_bundle.take() {
            let path = windows::run::shared_ca_bundle(&pem)?;
            point_at_ca_bundle(&mut spec, &path);
        }
        let mut dirs = windows::run::prepare(&mut spec)?;
        dirs.tools.extend(tool_dirs.iter().cloned());
        // It may ask at the terminal and wait on another run's record lock
        // (a whole project's first grant): off the runtime's workers.
        let project = tokio::task::block_in_place(|| windows::run::grant(&spec, &ready.record.account_sid, &dirs))?;
        let account = windows::launch::Account {
            name: ready.record.account,
            sid: ready.record.account_sid.clone(),
            password: ready.password,
        };
        (ready.record.account_sid, ready.record.owner_sid, std::sync::Arc::new(account), project, dirs.copies)
    };
    // After `prepare`, which names the skills store in the same variable.
    give_opencode_servers(spec.opencode_servers.take().as_ref(), &mut spec.env);
    // Windows: what the account left running or scheduled (a run killed
    // before its own cleanup) is ended before this one starts — only when no
    // other run of the developer's is live, since it ends every process of
    // the account.
    #[cfg(windows)]
    let hold = {
        let (hold, alone) = windows::leftovers::RunHold::open(&windows::leftovers::run_lock()?)
            .context("open the sandbox's run lock")?;
        // The copies are refreshed only once no process of the account is
        // left: alone, and the cleanup ended everything.
        let clean = alone && windows::leftovers::end(account.clone(), account_sid.clone(), "before the run").await;
        // Alone, the copies are refreshed while the lock is held exclusively
        // (no process of the account reads them); not alone, the lock is
        // first held shared — waiting out a run refreshing them — and only
        // then is whether each is filled read.
        if alone {
            tokio::task::block_in_place(|| windows_refresh_copies(&copies, true, clean))?;
        }
        tokio::task::block_in_place(|| hold.share(alone)).context("hold the sandbox's run lock")?;
        if !alone {
            tokio::task::block_in_place(|| windows_refresh_copies(&copies, false, false))?;
        }
        hold
    };
    // Read once the copies hold what the client starts with: its skills and
    // MCP servers, in the developer's folders and the account's.
    #[cfg(windows)]
    let here = tokio::task::block_in_place(|| {
        // What stays closed is judged unread, as the workspace's mode says.
        if let Err(e) = windows::launch::open_account_home(&account, &owner_sid) {
            crate::say!(warn, "what the sandbox account keeps is not all readable to you: {e}");
        }
        let home = windows::launch::account_home(&account).context("find the sandbox account's home folder")?;
        let env = windows::launch::account_defaults(&account).context("read the sandbox account's environment")?;
        trust::Here::check(&spec, &own_args, if learn { Tier::Learn } else { Tier::Native }, Some((home, env)))
    })?;
    // What each copy holds as the client starts, to tell at the end
    // whether the run changed it.
    #[cfg(windows)]
    let copies: Vec<(windows::config_copy::Copied, Option<windows::config_copy::Fingerprint>)> = tokio::task::block_in_place(|| {
        copies.into_iter().map(|c| {
            let print = windows::config_copy::fingerprint(&c.copy, c.table.generated);
            (c, print)
        }).collect()
    });
    // The run's private temp dir, shared by all its confined commands and
    // removed when this function returns, however it returns. Windows needs
    // none: the account's own temp folder is no one else's.
    #[cfg(not(windows))]
    let scratch = scratch::ScratchDir::create()?;
    #[cfg(not(windows))]
    if let Some(pem) = spec.ca_bundle.take() {
        let path = scratch.write_ca_bundle(&pem)?;
        point_at_ca_bundle(&mut spec, &path);
    }
    // Windows has no such file (the account reads none of the developer's):
    // there a folder is trusted once, and the header command then runs.
    #[cfg(not(windows))]
    if let Some(settings) = spec.claude_settings.take() {
        let path = scratch.path().join("claude-settings.json");
        let mut file = crate::state::create_new_private_file(&path).context("create the run's Claude Code settings")?;
        std::io::Write::write_all(&mut file, settings.as_bytes()).context("write the run's Claude Code settings")?;
        spec.args.splice(0..0, ["--settings".to_string(), path.to_string_lossy().into_owned()]);
    }
    let egress = guard::EgressPolicy {
        gateway: allow_targets(&spec.proxy_origins)?,
        destinations: spec.destinations.clone(),
        run_keys: spec.run_keys.clone(),
    };
    #[cfg(not(any(windows, target_os = "freebsd")))]
    let guard = guard::start(egress, verbose).await?;
    // FreeBSD: the jail reaches the guard's socket through the relay in it.
    #[cfg(target_os = "freebsd")]
    let guard_socket = scratch.path().join("g.sock");
    #[cfg(target_os = "freebsd")]
    // SAFETY: geteuid cannot fail.
    let guard = guard::start_unix(egress, verbose, &guard_socket, guard::Admit { uid: unsafe { libc::geteuid() }, ranges: Vec::new() })
        .await?;
    // Windows: only the sandbox account's processes may use the guard.
    #[cfg(windows)]
    let guard = guard::start_for_account(egress, verbose, account_sid.clone()).await?;
    #[cfg(target_os = "freebsd")]
    let guard_port = freebsd::RELAY_PORT;
    #[cfg(not(target_os = "freebsd"))]
    let guard_port = guard.port;
    // This process must outlive the client to stop the engine and whatever
    // else the run left behind, so until the client exits it takes SIGINT /
    // SIGTERM / SIGHUP instead of dying of them (`wait_client`). SIGTERM and
    // SIGHUP are passed on to the client; SIGINT is not — the terminal's
    // Ctrl-C reaches the client itself, and a second copy reads as "quit" to
    // clients that cancel a turn on the first.
    #[cfg(unix)]
    let mut signals = RunSignals::take()?;
    let mut env = sandbox_env(&spec, guard_port, &|k| inherited_value(&spec.cwd, k));
    // A client's config asks `ssai run-key` by name: this very program, found
    // whatever folder it was started from.
    let own_dir = spec.run_keys.as_ref().and_then(|_| std::env::current_exe().ok()?.parent().map(std::path::Path::to_path_buf));
    for dir in tool_dirs.iter().chain(&own_dir) {
        let given = env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| std::ffi::OsString::from(v));
        let path = pinned::path_with_last(given.or_else(|| std::env::var_os("PATH")).as_deref(), dir)?;
        env.push(("PATH".to_string(), path.to_string_lossy().into_owned()));
    }
    // (On Windows, resolved and prepared by the grant above.)
    #[cfg(not(windows))]
    let project = {
        let project = protect::resolve(&spec.project_root);
        // Landlock holds nothing inside the project: the empty folders that
        // `prepare` makes to be held would serve no purpose on Linux.
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        project.prepare().context("prepare the project's protected git folders")?;
        project
    };
    // FreeBSD: the run's jail, held until the run ends.
    #[cfg(target_os = "freebsd")]
    let jail = {
        let project = &project;
        tokio::task::block_in_place(|| freebsd::Jail::open(&spec, scratch.path(), project))?
    };
    let mut grants = RunGrants {
        connect: vec![guard_port],
        #[cfg(target_os = "freebsd")]
        run: jail.run.clone(),
        #[cfg(not(windows))]
        scratch: scratch.path().to_path_buf(),
        project,
        #[cfg(windows)]
        account,
        #[cfg(windows)]
        copies,
    };

    #[cfg(target_os = "linux")]
    linux::become_child_subreaper();

    // An engine-backed client's egress switches apply to every sandboxed
    // invocation, including those that run without an engine: whatever runs
    // the client's code here would otherwise attempt fetches the guard refuses.
    if let Some(engine) = profiles::agent_for(&spec.command).and_then(|a| a.engine) {
        env.extend(engine.env.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    }
    // Every learn record of this run, removed whichever way the run ends; on
    // a normal end they are folded into the profile first.
    let mut records = LearnRecords::default();
    #[cfg_attr(not(target_os = "freebsd"), allow(unused_mut))]
    let mut engine = if ui { Some(EnginePlan::for_ui(&spec, &[])?) } else { EnginePlan::for_launch(&spec)? };
    let mut client_args = spec.args.clone();
    if let Some(plan) = &engine {
        env.extend(plan.env());
        // The UI's engine is reached from outside (the browser, ssai): no
        // client runs inside, so nothing confined is granted its port — on
        // Linux and macOS the agent's own commands cannot reach the server
        // that runs them. (Windows does not hold loopback: there they can,
        // with the password they inherit from the engine, as in any run
        // with an engine; so can they in a FreeBSD jail, whose loopback the
        // engine shares with them.)
        if !ui {
            grants.connect.push(plan.port);
            exempt_engine_from_proxy(&mut env, plan.port);
            client_args = plan.client_args(&spec.args);
        }
    }

    // Every temp variable names the scratch dir the policy grants (read,
    // write, execute), so a runtime that extracts a native library and loads
    // it — Bun, for OpenCode's TUI — never writes outside the grant. Last, so
    // nothing appended to `env` above can override it.
    #[cfg(not(windows))]
    scratch.pin_env(&mut env);

    // FreeBSD: the relay in the jail — the client's way to the guard, and
    // the host's to the engine (its readiness probe) and to every forwarded
    // port — then the host's listeners of the forwards, before anything else
    // runs. Both are held until the run ends, whichever way it ends.
    #[cfg(target_os = "freebsd")]
    let (relay, forwards) = {
        // The jail's relay to the guard listens on its loopback: a forward
        // of that port would hand the host's loopback the run's egress.
        forward::refuse_reserved(&spec.forward, &[(freebsd::RELAY_PORT, "its relay to the egress guard")], "the FreeBSD sandbox")?;
        let ports = JailPorts::of(&spec.forward, engine.as_ref().map(|p| p.port), ui);
        let (link, channel) = match ports.relayed.is_empty() {
            true => (None, None),
            false => {
                let (link, channel) = freebsd::link::Link::pair().context("make the channel to the sandbox's relay")?;
                (Some(std::sync::Arc::new(link)), Some(channel))
            }
        };
        let relay = start_jail_relay(&spec, &grants, &guard_socket, &ports.relayed, channel).await?;
        let connect: Option<forward::Connector> =
            link.map(|link| std::sync::Arc::new(move |port: u16| link.connect(port)) as forward::Connector);
        if let (Some(plan), Some(connect)) = (engine.as_mut(), &connect) {
            plan.probe = Some(connect.clone());
        }
        let mut forwards = Vec::new();
        if let Some(connect) = &connect {
            forwards.push(forward::HostForwards::start(&spec.forward, connect.clone()).await?);
            // `--ui`: the browser opens the engine's port on this computer's
            // loopback.
            if let Some(port) = ports.ui {
                forwards.push(forward_ui_port(&spec.command, port, connect.clone()).await?);
            }
        }
        forward::forwarding_note(&spec.forward);
        (relay, forwards)
    };

    // Everything that can fail is built before the engine starts, so once it
    // runs every path below reaches the teardown.
    let mut client = match ui {
        true => None,
        false => Some(confined_command(&spec, &grants, records.next(learn, "client"), &client_args, &env)?),
    };
    let mut engine_child = None;
    if let Some(plan) = &engine {
        let probe =
            confined_command(&spec, &grants, records.next(learn, "version"), &["--version".to_string()], &env)?;
        let (log, file) = private_log_file()?;
        let mut cmd = confined_command(&spec, &grants, records.next(learn, "engine"), &plan.serve_args(), &env)?;
        cmd.stdin(null_io())
            .stdout(file.try_clone()?)
            .stderr(file)
            .kill_on_drop(true);
        let mut child = cmd.spawn().with_context(|| format!("start the {} engine", spec.command))?;
        // The version check runs while the engine starts, so it costs no
        // time; an engine started for a client it refuses is stopped.
        let starting = async {
            let version = check_client_version(&spec.command, plan.spec, probe);
            let ready = plan.wait_ready(&mut child, Starting::Here { log: &log });
            tokio::pin!(version, ready);
            tokio::select! {
                // A refusal ends the wait at once.
                v = &mut version => {
                    v?;
                    ready.await
                }
                // An engine that fails may be an old client's: its version
                // refusal says why better than the readiness error does.
                r = &mut ready => {
                    let v = version.await;
                    v.and(r)
                }
            }
        };
        #[cfg(unix)]
        let ready = tokio::select! {
            // A Ctrl-C reaches the engine too; name the signal, not the
            // engine's death of it.
            biased;
            sig = signals.next() => Err(anyhow::anyhow!("interrupted by {sig} while the engine was starting")),
            ready = starting => ready,
        };
        #[cfg(not(unix))]
        let ready = starting.await;
        if let Err(e) = ready {
            #[cfg(unix)]
            signals.restore_defaults();
            stop_engine(&mut child).await;
            reap_leftovers().await;
            #[cfg(windows)]
            windows_after_run(&spec, &grants, &account_sid, &owner_sid, &hold).await;
            // The log stays only where the error points the user at it — and,
            // like a failed run's, only among the newest few kept.
            if !format!("{e:#}").contains(&log.display().to_string()) {
                let _ = std::fs::remove_file(&log);
            } else {
                prune_own_kept_logs(&log);
            }
            return Err(e);
        }
        crate::say!(detail,
            "{} engine confined on 127.0.0.1:{} (log: {})",
            spec.command,
            plan.port,
            log.display()
        );
        engine_child = Some((child, log));
    }

    let status = match (&mut client, &engine, engine_child.as_mut()) {
        #[cfg(unix)]
        (Some(client), _, _) => wait_client(client, &mut signals).await,
        #[cfg(not(unix))]
        (Some(client), _, _) => client.status().await,
        (None, Some(plan), Some((child, _))) => {
            #[cfg(unix)]
            let stop = signals.next();
            #[cfg(not(unix))]
            let stop = async {
                let _ = tokio::signal::ctrl_c().await;
                "Ctrl-C"
            };
            serve_ui(&spec.command, plan, child, stop).await
        }
        // `ui` always has an engine started (`EnginePlan::for_ui`).
        (None, _, _) => Err(std::io::Error::other("no engine to serve the UI")),
    };
    // From here a signal ends this process as it would without a sandbox: a
    // user who interrupts the teardown gets their terminal back at once.
    // Dropping the streams is not enough — tokio keeps its handlers for the
    // life of the process — so the default actions are put back.
    #[cfg(unix)]
    signals.restore_defaults();

    if let Some((mut child, log)) = engine_child {
        stop_engine(&mut child).await;
        // The engine log is the only record of why a run failed (a refused
        // provider, a hung boot, a crash), so it outlives a client that FAILED;
        // a clean run, or one the user stopped (`interrupted_by_user`), removes
        // it. It holds session content, so only the newest few kept logs stay.
        let failed = match &status {
            Err(_) => true,
            Ok(s) => !s.success() && !interrupted_by_user(s),
        };
        if failed {
            crate::say!(note, "the {} engine log is kept: {}", spec.command, log.display());
            prune_own_kept_logs(&log);
        } else {
            let _ = std::fs::remove_file(log);
        }
    }
    reap_leftovers().await;
    #[cfg(windows)]
    windows_after_run(&spec, &grants, &account_sid, &owner_sid, &hold).await;
    #[cfg(windows)]
    if let Some(here) = &here {
        tokio::task::block_in_place(|| here.after());
    }
    #[cfg(target_os = "linux")]
    records.apply(&spec, &scratch);
    // FreeBSD: the jail goes, every process left in it with it.
    #[cfg(target_os = "freebsd")]
    {
        drop(forwards);
        drop(relay);
        if let Err(e) = tokio::task::block_in_place(|| jail.close()) {
            crate::say!(warn, "{e:#}");
        }
    }

    // Once the client has the terminal back: what the sandbox refused.
    report_refused(&spec, &guard.refused());

    Ok(status?.code().unwrap_or(1))
}

/// Windows, once the run's processes are gone, and only when no other run of
/// the developer's is live: what the account left running or scheduled is
/// ended, then what the agent created or replaced is the developer's again
/// (a run killed before this, or one that ended beside another, leaves its
/// files to the sweep of the next run that ends alone).
#[cfg(windows)]
async fn windows_after_run(
    spec: &LaunchSpec,
    grants: &RunGrants,
    account_sid: &str,
    owner_sid: &str,
    hold: &windows::leftovers::RunHold,
) {
    // A copy is never copied back: what the run changed in it is said.
    for (copied, before) in &grants.copies {
        let after = tokio::task::block_in_place(|| windows::config_copy::fingerprint(&copied.copy, copied.table.generated));
        if windows::config_copy::changed(before, &after) {
            crate::say!(
                note,
                "changes made in a sandboxed run to {}'s configuration (`{}`, …) are not kept — to keep them, \
                 run `ssai provision` or edit the files in {} (the run changed its copy, {})",
                spec.command,
                copied.table.writer,
                copied.source.display(),
                copied.copy.display()
            );
        }
    }
    // While another run is live its agent is still writing: both wait for
    // the last run to end.
    if !hold.last() {
        return;
    }
    windows::leftovers::end(grants.account.clone(), account_sid.to_string(), "after the run").await;
    tokio::task::block_in_place(|| {
        for dir in std::iter::once(&spec.project_root).chain(&grants.project.extra_rw) {
            if let Err(e) = windows::sweep::reown_reporting(dir, account_sid, owner_sid) {
                crate::ui::warn("", format_args!("could not give the project's files back to you: {e:#}"));
            }
        }
    });
}

/// Refresh each of `copies` from the developer's folder when `clean` — the
/// run is `alone` and no process of the account is left
/// ([`windows::config_copy::refresh`]): only then can nothing change the copy
/// under the refresh, which writes and deletes by path, as the developer.
/// Whether a copy is filled is read here, under the run lock. A run that
/// cannot refresh uses each filled copy as it is (said, when it is alone);
/// it is refused on a copy not filled, as it is when a refresh leaves one
/// not filled: the client would start without its configuration.
#[cfg(windows)]
fn windows_refresh_copies(copies: &[windows::config_copy::Copied], alone: bool, clean: bool) -> Result<()> {
    use windows::config_copy::{filled, mark_filled, refresh};
    if !clean {
        for c in copies {
            // A tool's copy not filled leaves the tool without its
            // configuration, never the run: it is said, and the run goes on.
            if c.tool && !filled(&c.copy) {
                crate::ui::warn(
                    "",
                    format_args!(
                        "the tool's copy of {} is not made yet (a run started while no other sandboxed run is open \
                         makes it) — the tool starts without its configuration this run",
                        c.source.display()
                    ),
                );
                continue;
            }
            if filled(&c.copy) {
                if alone {
                    crate::ui::warn(
                        "",
                        format_args!(
                            "the sandbox's copy of {} is not updated this run: the account's leftovers named above \
                             still run",
                            c.source.display()
                        ),
                    );
                }
                continue;
            }
            if alone {
                bail!(
                    "the sandbox's copy of {} cannot be made while the sandbox account's leftovers (named above) \
                     still run — sign out of Windows and back in, then run again",
                    c.source.display()
                );
            }
            bail!(
                "the sandbox's copy of {} is made by a run started while no other sandboxed run is open — close \
                 the others, then run again",
                c.source.display()
            );
        }
        return Ok(());
    }
    for c in copies {
        let mut why = None;
        match refresh(&c.source, &c.copy, c.table.without, c.table.generated) {
            Ok(done) => {
                if !done.links.is_empty() {
                    crate::say!(
                        note,
                        "links in {} are not followed into the sandbox's copy: {}",
                        c.source.display(),
                        done.links.iter().map(|l| l.display().to_string()).collect::<Vec<_>>().join(", ")
                    );
                }
                if done.failed.is_empty() {
                    if let Err(e) = mark_filled(&c.copy) {
                        why = Some(format!("its mark could not be written: {e}"));
                    }
                } else {
                    why = Some(done.failed.iter().map(|(p, e)| format!("{} ({e})", p.display())).collect::<Vec<_>>().join(", "));
                }
            }
            Err(e) => why = Some(e.to_string()),
        }
        let Some(why) = why else { continue };
        // A copy filled before keeps serving; one never filled cannot (a
        // tool's leaves the tool without its configuration, never the run).
        if !filled(&c.copy) && !c.tool {
            bail!(
                "the sandbox's copy of {} could not be made: {why} — the client would start without its \
                 configuration; fix what is named, then run again",
                c.source.display()
            );
        }
        crate::ui::warn(
            "",
            format_args!("the sandbox's copy of {} is not fully up to date ({why}) — the run uses it as it is", c.source.display()),
        );
    }
    Ok(())
}

/// Whether a client's exit was the user stopping it — Ctrl-C (exit 130, or
/// SIGINT), SIGTERM or SIGHUP — rather than a failure. A crash signal (SIGSEGV,
/// SIGABRT, an OOM kill) is a failure, and keeps the log.
fn interrupted_by_user(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    let signalled = {
        use std::os::unix::process::ExitStatusExt;
        matches!(status.signal(), Some(libc::SIGINT | libc::SIGTERM | libc::SIGHUP))
    };
    #[cfg(not(unix))]
    let signalled = false;
    signalled || status.code() == Some(130)
}

/// How many failed runs' engine logs are kept.
const KEPT_ENGINE_LOGS: usize = 3;
/// How long a log whose run still looks alive is spared from pruning.
const LIVE_LOG_GRACE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Prune the kept logs beside `log` — only in this user's own log directory,
/// never a shared temp dir a fallback log landed in.
fn prune_own_kept_logs(log: &Path) {
    if let (Some(dir), Ok(own)) = (log.parent(), engine_log_dir())
        && dir == own
    {
        prune_kept_engine_logs(dir, KEPT_ENGINE_LOGS);
    }
}

/// Remove all but the `keep` newest `streamscope-engine-*.log` files in `dir`,
/// never the log of a `ssai run` still running (its pid is in the name:
/// `streamscope-engine-<pid>-<suffix>.log`), however old its last write.
fn prune_kept_engine_logs(dir: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("streamscope-engine-") && name.ends_with(".log")
        })
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.file_name(), e.path())))
        // A live run's log is spared — but only while recent: a pid is reused,
        // and an unrelated process must not shield an old log forever.
        .filter(|(modified, name, _)| {
            let recent = modified.elapsed().is_ok_and(|age| age < LIVE_LOG_GRACE);
            !(recent && log_owner_alive(&name.to_string_lossy()))
        })
        .map(|(modified, _, path)| (modified, path))
        .collect();
    logs.sort_by_key(|l| std::cmp::Reverse(l.0));
    for (_, old) in logs.into_iter().skip(keep) {
        let _ = std::fs::remove_file(old);
    }
}

/// Whether process `pid` (above 0) exists: one `kill` may not signal (EPERM) is alive.
#[cfg(unix)]
pub(crate) fn pid_alive(pid: i32) -> bool {
    // 0 and below name a process group, or every process: never one process.
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks that the pid exists; nothing is sent.
    unsafe { libc::kill(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

/// Whether the `ssai run` that named an engine log is still running.
fn log_owner_alive(name: &str) -> bool {
    let Some(pid) = name
        .strip_prefix("streamscope-engine-")
        .and_then(|rest| rest.split('-').next())
        .and_then(|p| p.parse::<i32>().ok())
    else {
        return false;
    };
    // This process's own log is the one just kept: it counts toward the cap.
    if u32::try_from(pid).is_ok_and(|p| p == std::process::id()) {
        return false;
    }
    #[cfg(unix)]
    {
        pid_alive(pid)
    }
    #[cfg(not(unix))]
    {
        // Engine logs come from confined runs, which only Unix has.
        let _ = pid;
        false
    }
}

/// The learn records of one run (one per confined process). Dropping removes
/// the files, so an early error leaves no list of `$HOME` paths behind.
#[derive(Default)]
struct LearnRecords(Vec<PathBuf>);

impl LearnRecords {
    /// A fresh record for `role` when this is a learn pass, else `None`.
    fn next(&mut self, learn: bool, role: &str) -> Option<PathBuf> {
        let record = learn.then(|| learn_record_path(role))?;
        self.0.push(record.clone());
        Some(record)
    }

    /// Fold what was observed into the global profile, dropping anything
    /// already allowed by the built-in policy. Never fatal — a learn pass that
    /// can't persist still ran the client.
    #[cfg(target_os = "linux")]
    fn apply(&self, spec: &LaunchSpec, scratch: &scratch::ScratchDir) {
        for record in &self.0 {
            if let Err(e) = linux::apply_learned(spec, scratch, record) {
                crate::say!(warn, "could not add what learning mode recorded to your sandbox profile: {e}");
            }
        }
    }
}

impl Drop for LearnRecords {
    fn drop(&mut self) {
        for record in &self.0 {
            let _ = std::fs::remove_file(record);
        }
    }
}

/// The signals the run parent takes instead of dying of them. One the run
/// inherited as ignored (`nohup`) stays ignored and is not taken.
#[cfg(unix)]
struct RunSignals {
    interrupt: Option<tokio::signal::unix::Signal>,
    terminate: Option<tokio::signal::unix::Signal>,
    hangup: Option<tokio::signal::unix::Signal>,
    /// Ctrl-\, taken by [`Self::take_quit`] alone.
    quit: Option<tokio::signal::unix::Signal>,
    taken: Vec<libc::c_int>,
}

#[cfg(unix)]
impl RunSignals {
    fn take() -> Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        let mut taken = Vec::new();
        let mut one = |sig: libc::c_int, kind: SignalKind, name: &str| -> Result<_> {
            if inherited_as_ignored(sig) {
                return Ok(None);
            }
            let stream = signal(kind).with_context(|| format!("take {name} for the run"))?;
            taken.push(sig);
            Ok(Some(stream))
        };
        let interrupt = one(libc::SIGINT, SignalKind::interrupt(), "SIGINT")?;
        let terminate = one(libc::SIGTERM, SignalKind::terminate(), "SIGTERM")?;
        let hangup = one(libc::SIGHUP, SignalKind::hangup(), "SIGHUP")?;
        Ok(Self { interrupt, terminate, hangup, quit: None, taken })
    }

    /// Take SIGQUIT too, for a run whose terminal stays in its normal mode
    /// while a container runs: a Ctrl-\ that ended this process alone would
    /// leave the container running.
    #[cfg(target_os = "linux")]
    fn take_quit(&mut self) -> Result<()> {
        use tokio::signal::unix::{signal, SignalKind};
        if !inherited_as_ignored(libc::SIGQUIT) {
            self.quit = Some(signal(SignalKind::quit()).context("take SIGQUIT for the run")?);
            self.taken.push(libc::SIGQUIT);
        }
        Ok(())
    }

    /// Hand the signals taken back to their default action — tokio never
    /// removes a handler it installed, and a signal not ignored on entry had
    /// its default one. Idempotent.
    fn restore_defaults(&mut self) {
        for sig in self.taken.drain(..) {
            // SAFETY: resets a disposition; no handler state is shared.
            unsafe { libc::signal(sig, libc::SIG_DFL) };
        }
    }

    /// The next signal taken to arrive, by name — for a wait with no client
    /// yet to pass it to, which it ends.
    async fn next(&mut self) -> &'static str {
        tokio::select! {
            Some(_) = recv(&mut self.interrupt) => "SIGINT",
            Some(_) = recv(&mut self.terminate) => "SIGTERM",
            Some(_) = recv(&mut self.hangup) => "SIGHUP",
            Some(_) = recv(&mut self.quit) => "SIGQUIT",
        }
    }
}

/// The next delivery on `signal`; pending forever for a signal not taken.
#[cfg(unix)]
async fn recv(signal: &mut Option<tokio::signal::unix::Signal>) -> Option<()> {
    match signal {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

/// Whether `sig` reached this process ignored (`nohup`, `trap '' HUP`).
#[cfg(unix)]
fn inherited_as_ignored(sig: libc::c_int) -> bool {
    // SAFETY: a null new action only reads the current disposition.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Run the client to its exit. A SIGTERM or SIGHUP sent to this process is
/// passed on to the client (a second copy of either still means stop), SIGINT
/// is only kept from ending this process, and the wait goes on, so the
/// teardown after it still runs.
#[cfg(unix)]
async fn wait_client(
    client: &mut tokio::process::Command,
    signals: &mut RunSignals,
) -> std::io::Result<std::process::ExitStatus> {
    pass_signals(&mut client.spawn()?, signals).await
}

/// [`wait_client`], for a child already started.
#[cfg(unix)]
async fn pass_signals(
    child: &mut tokio::process::Child,
    signals: &mut RunSignals,
) -> std::io::Result<std::process::ExitStatus> {
    loop {
        let sig = tokio::select! {
            status = child.wait() => return status,
            Some(_) = recv(&mut signals.interrupt) => continue,
            Some(_) = recv(&mut signals.terminate) => libc::SIGTERM,
            Some(_) = recv(&mut signals.hangup) => libc::SIGHUP,
        };
        if let Some(pid) = child.id() {
            // SAFETY: kill(2) on our own unreaped child.
            unsafe { libc::kill(pid as libc::pid_t, sig) };
        }
    }
}

/// This user's own directory for engine logs, `<cache>/engine-logs`
/// ([`crate::state::cache_dir`], mode 0700): the user's own, so no other user
/// can create or own it, and on disk rather than a RAM-backed temp dir. The
/// CLI opens each log itself and hands the engine the open file, so the
/// sandbox grants nothing for it.
fn engine_log_dir() -> Result<PathBuf> {
    let dir = crate::state::cache_dir()?.join("engine-logs");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    Ok(dir)
}

/// A fresh engine log only this user can read (it holds tool output and
/// session content): a random name, created exclusively, mode 0600.
fn private_log_file() -> Result<(PathBuf, std::fs::File)> {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    // A HOME that cannot hold the directory (read-only, a CI runner) falls back
    // to the temp dir: the file is still random, exclusive and 0600; kept logs
    // there are not pruned (`prune_own_kept_logs` works only in our own dir).
    let dir = engine_log_dir().unwrap_or_else(|_| std::env::temp_dir());
    let log = dir.join(format!("streamscope-engine-{}-{}.log", std::process::id(), hex::encode(suffix)));
    let file = crate::state::create_new_private_file(&log)?;
    Ok((log, file))
}

/// Where a learn pass's confined process records the paths it opens — one file
/// per process, read back by the parent after exit. Private per-pid files under
/// the temp dir.
fn learn_record_path(role: &str) -> PathBuf {
    let record = std::env::temp_dir()
        .join(format!("streamscope-learn-{}-{role}.paths", std::process::id()));
    let _ = std::fs::remove_file(&record);
    record
}

/// Kill and reap whatever the run left behind (Linux: every orphan reparented
/// to this process as its child subreaper), off the async runtime's threads —
/// it sleeps and waits. A no-op elsewhere.
async fn reap_leftovers() {
    #[cfg(target_os = "linux")]
    let _ = tokio::task::spawn_blocking(linux::reap_orphans).await;
}

/// The ports of a FreeBSD run the jail relay connects the host to: the
/// forwarded ones and the engine's (its readiness probe). Of those, the host
/// listens on its own loopback for the forwarded ones and — only with
/// `--ui` — the engine's: otherwise nothing but ssai reaches the engine.
#[cfg(any(target_os = "freebsd", test))]
#[derive(Debug, PartialEq)]
struct JailPorts {
    relayed: Vec<u16>,
    /// The engine's port, when the host listens on it for the browser.
    ui: Option<u16>,
}

#[cfg(any(target_os = "freebsd", test))]
impl JailPorts {
    fn of(forward: &[forward::Forward], engine: Option<u16>, ui: bool) -> Self {
        let mut relayed: Vec<u16> = forward.iter().map(|f| f.port).collect();
        if let Some(port) = engine
            && !relayed.contains(&port)
        {
            relayed.push(port);
        }
        Self { relayed, ui: engine.filter(|_| ui) }
    }
}

/// FreeBSD: start `ssai __jail-relay` in the run's jail — the jail's loopback
/// `RELAY_PORT` to the guard's socket, and with `forward` ports, the host's
/// connections to them from `channel` (its stdin; [`freebsd::link`]) — and
/// wait until it listens. Killed when dropped.
#[cfg(target_os = "freebsd")]
async fn start_jail_relay(
    spec: &LaunchSpec,
    grants: &RunGrants,
    guard_socket: &Path,
    forward: &[u16],
    channel: Option<std::os::fd::OwnedFd>,
) -> Result<tokio::process::Child> {
    use tokio::io::AsyncBufReadExt;
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).context("locate ssai")?;
    let args = freebsd::relay_args(guard_socket, freebsd::RELAY_PORT, forward);
    let mut cmd = freebsd::command(&grants.run, &exe.to_string_lossy(), &args, &spec.cwd, &[])?;
    let stdin = match channel {
        Some(fd) => std::process::Stdio::from(fd),
        None => std::process::Stdio::null(),
    };
    // Its own process group: a Ctrl-C at the terminal, sent to the
    // foreground group, must not end the client's only way out.
    cmd.stdin(stdin).stdout(std::process::Stdio::piped()).kill_on_drop(true).process_group(0);
    let mut child = cmd.spawn().context("start the sandbox's relay")?;
    let stdout = child.stdout.take().context("the relay's output")?;
    let mut line = String::new();
    let mut stdout = tokio::io::BufReader::new(stdout);
    let read = stdout.read_line(&mut line);
    match tokio::time::timeout(std::time::Duration::from_secs(15), read).await {
        Ok(Ok(_)) if line.trim() == "ready" => Ok(child),
        _ => bail!("the sandbox's relay did not start"),
    }
}

/// The command that runs `args` of `spec.command` under the sandbox, with
/// `env` and the run's `grants`. `record` makes it a learn pass that records the
/// paths it opens there (Linux).
fn confined_command(
    spec: &LaunchSpec,
    grants: &RunGrants,
    record: Option<PathBuf>,
    args: &[String],
    env: &[(String, String)],
) -> Result<ConfinedCommand> {
    #[cfg(target_os = "linux")]
    {
        let mut policy = linux::build_policy(spec, &grants.scratch)?;
        // A linked worktree's git dirs, outside the project. Landlock cannot
        // hold anything inside a granted tree, so `grants.project.protected`
        // stays writable here: the banner names it.
        policy.fs_rw.extend(grants.project.extra_rw.iter().cloned());
        policy.net_connect = grants.connect.clone();
        policy.learn_record = record;
        let json = serde_json::to_string(&policy)?;
        let exe = std::env::current_exe().map_err(|e| anyhow::anyhow!("locate self: {e}"))?;
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("__run-confined")
            .arg(json)
            .arg("--")
            .arg(&spec.command)
            .args(args)
            .current_dir(&spec.cwd);
        for (k, v) in env {
            cmd.env(k, v);
        }
        Ok(cmd)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = record;
        macos::command(spec, &grants.connect, &grants.scratch, &grants.project, args, env)
    }
    #[cfg(windows)]
    {
        // Windows confines by the account, its access entries and its
        // firewall rule, all set before the launch: nothing per command.
        let _ = record;
        let mut cmd = windows::launch::Command::new(grants.account.clone(), &spec.command);
        cmd.args(args.iter().cloned()).current_dir(&spec.cwd);
        for (k, v) in env {
            cmd.env(k, v);
        }
        Ok(cmd)
    }
    #[cfg(target_os = "freebsd")]
    {
        let _ = record;
        freebsd::command(&grants.run, &spec.command, args, &spec.cwd, env)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd")))]
    {
        let _ = (spec, grants, record, args, env);
        bail!("the native sandbox is only implemented on Linux, macOS, Windows and FreeBSD")
    }
}

/// Refuse an engine-backed client older than its engine shape: it would
/// ignore the attach arguments and start (or reuse) an engine of its own,
/// which the sandbox refuses or does not confine. `probe` runs
/// `<client> --version` (confined, like everything the run starts). A version
/// that cannot be read is let through — the launch then fails visibly if the
/// shape is wrong.
async fn check_client_version(
    command: &str,
    engine: &profiles::EngineSpec,
    mut probe: ConfinedCommand,
) -> Result<()> {
    let probe = probe
        .stdin(null_io())
        .stderr(null_io())
        .kill_on_drop(true)
        .output();
    let Ok(Ok(out)) = tokio::time::timeout(std::time::Duration::from_secs(10), probe).await else {
        return Ok(());
    };
    match major_version(&String::from_utf8_lossy(&out.stdout)) {
        // Major 0 is a development build's placeholder, not a release.
        Some(major) if major > 0 && major < engine.min_major => bail!(
            "`{command}` {major}.x can't run under the sandbox — `ssai run` needs version {}+ \
             (upgrade: {}), or pass --sandbox off to launch it unconfined",
            engine.min_major,
            engine.upgrade_hint,
        ),
        _ => Ok(()),
    }
}

/// The major version in a `--version` line: the integer before the first `.`
/// of the first token that looks like `N.N…` (`2.0.25`, `opencode 1.18.3`).
fn major_version(output: &str) -> Option<u32> {
    output
        .split(|c: char| c.is_whitespace() || c == 'v')
        .find_map(|tok| {
            let (major, rest) = tok.split_once('.')?;
            rest.starts_with(|c: char| c.is_ascii_digit()).then(|| major.parse().ok()).flatten()
        })
}

/// Trampoline entrypoint (Linux): confine this process to `policy_json`, then
/// `execvp` the client. A fresh, effectively single-threaded process, so
/// applying Landlock+seccomp here is fork-safe. Never returns on success.
#[cfg(target_os = "linux")]
pub fn exec_confined(policy_json: &str, command: &str, args: &[String]) -> Result<()> {
    let policy: SandboxPolicy = serde_json::from_str(policy_json)
        .map_err(|e| anyhow::anyhow!("internal: bad sandbox policy: {e}"))?;
    linux::apply_and_exec(&policy, command, args)
}

#[cfg(not(target_os = "linux"))]
pub fn exec_confined(_policy_json: &str, _command: &str, _args: &[String]) -> Result<()> {
    bail!("the confined trampoline is Linux-only")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_parsing() {
        assert_eq!(SandboxChoice::parse("auto").unwrap(), SandboxChoice::Auto);
        assert_eq!(SandboxChoice::parse("NATIVE").unwrap(), SandboxChoice::Native);
        assert_eq!(SandboxChoice::parse("learn").unwrap(), SandboxChoice::Learn);
        assert_eq!(SandboxChoice::parse("off").unwrap(), SandboxChoice::Off);
        assert_eq!(SandboxChoice::parse("Docker").unwrap(), SandboxChoice::Docker);
        assert!(SandboxChoice::parse("podman").is_err());
        assert!(SandboxChoice::parse("tier0").is_err());
        assert!(SandboxChoice::parse("bogus").is_err());
        assert!(SandboxChoice::parse("greywall").is_err());
    }

    /// The run's sandbox, as a table: flag / stored default / auto ×
    /// declares-container × docker record × podman × the workspace's docker
    /// tier × OS — both sides of each of `auto`'s conditions, and which
    /// inputs each row reads.
    #[test]
    fn the_runs_sandbox_resolves_flag_then_default_then_auto() {
        use crate::state::DefaultSandbox as D;
        use SandboxChoice as C;
        let all = AutoFacts { linux: true, declares_container: true, docker_record: true, docker_tier: true };
        let no_podman = || Err::<(), String>("podman is not installed".into());
        struct Row {
            flag: Option<C>,
            stored: Option<D>,
            facts: AutoFacts,
            podman: bool,
            want: (C, ChoiceFrom, Option<AutoWhy>),
            reads_facts: bool,
            probes_podman: bool,
        }
        let row = |flag, stored, facts, podman, want, reads_facts, probes_podman| Row {
            flag,
            stored,
            facts,
            podman,
            want,
            reads_facts,
            probes_podman,
        };
        let rows = [
            // The flag wins over the default, and is never second-guessed.
            row(Some(C::Native), Some(D::Docker), all, true, (C::Native, ChoiceFrom::Flag, None), false, false),
            row(Some(C::Off), Some(D::Native), all, true, (C::Off, ChoiceFrom::Flag, None), false, false),
            row(Some(C::Learn), None, all, true, (C::Learn, ChoiceFrom::Flag, None), false, false),
            row(Some(C::Docker), None, AutoFacts { linux: false, ..all }, false, (C::Docker, ChoiceFrom::Flag, None), false, false),
            // `--sandbox auto` runs auto, even over a stored default.
            row(Some(C::Auto), Some(D::Native), all, true, (C::Docker, ChoiceFrom::Flag, Some(AutoWhy::Container)), true, true),
            // The stored default, then: docker kept where it cannot run (it refuses later).
            row(None, Some(D::Docker), AutoFacts { linux: false, ..all }, false, (C::Docker, ChoiceFrom::Default, None), false, false),
            row(None, Some(D::Docker), AutoFacts { docker_tier: false, ..all }, false, (C::Docker, ChoiceFrom::Default, None), false, false),
            row(None, Some(D::Native), all, true, (C::Native, ChoiceFrom::Default, None), false, false),
            // A stored auto is auto.
            row(None, Some(D::Auto), all, true, (C::Docker, ChoiceFrom::Auto, Some(AutoWhy::Container)), true, true),
            // Auto: docker when everything holds…
            row(None, None, all, true, (C::Docker, ChoiceFrom::Auto, Some(AutoWhy::Container)), true, true),
            // …and native when any one does not.
            row(None, None, AutoFacts { linux: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, None), true, false),
            row(None, None, AutoFacts { declares_container: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, None), true, false),
            row(None, None, AutoFacts { docker_tier: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::WorkspaceOff)), true, false),
            row(None, None, AutoFacts { docker_record: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::NotPrepared)), true, false),
            row(None, None, all, false, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::NoPodman("podman is not installed".into()))), true, true),
            // No container: nothing else matters, and no reason is given.
            row(None, None, AutoFacts { declares_container: false, docker_record: false, docker_tier: false, linux: true }, false, (C::Auto, ChoiceFrom::Auto, None), true, false),
        ];
        for (i, r) in rows.into_iter().enumerate() {
            let (read, probed) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
            let got = resolve_choice(
                r.flag,
                r.stored,
                || {
                    read.set(true);
                    Ok(r.facts)
                },
                || {
                    probed.set(true);
                    if r.podman { Ok(()) } else { no_podman() }
                },
            )
            .unwrap();
            assert_eq!((got.choice, got.from, got.why), r.want, "row {i}");
            assert_eq!((read.get(), probed.get()), (r.reads_facts, r.probes_podman), "row {i}: what it read");
        }
        // Facts that cannot be read stop an auto run, never a named one.
        let broken = || Err(anyhow::anyhow!("sandbox.json does not read"));
        assert!(resolve_choice(None, None, broken, || Ok(())).is_err());
        assert!(resolve_choice(None, Some(D::Native), broken, || Ok(())).is_ok());
        assert!(resolve_choice(Some(C::Off), None, broken, || Ok(())).is_ok());
    }

    #[test]
    fn autos_lines_name_the_reason_and_the_way_to_the_docker_sandbox() {
        assert_eq!(AutoWhy::Container.line("claude"), "docker sandbox — the project declares a container (sandbox.json)");
        assert_eq!(
            AutoWhy::NotPrepared.line("claude"),
            "the project declares a container — run `ssai sandbox prepare claude` once to use it"
        );
        assert!(AutoWhy::NoPodman("not installed".into()).line("claude").contains("(not installed)"));
        assert!(AutoWhy::WorkspaceOff.line("claude").contains("administrator"));
    }

    fn spec_env(env: &[(&str, &str)]) -> LaunchSpec {
        LaunchSpec {
            run_keys: None,
            opencode_servers: None,
            claude_settings: None,
            forward: Vec::new(),
            command: "opencode".into(),
            args: vec![],
            project_root: PathBuf::from("/p"),
            cwd: PathBuf::from("/p"),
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
        }
    }

    /// `--ui` is offered for a client whose profile declares a web UI
    /// served by its engine (OpenCode), and refused, naming those, for one
    /// that declares none; refused too with client arguments, and without a
    /// sandbox or in a learn run.
    #[test]
    fn the_ui_runs_only_for_a_client_with_one_without_arguments_in_a_sandbox() {
        assert_eq!(profiles::ui_commands(), vec!["opencode"]);
        let none: &[String] = &[];
        assert!(ui_refusal("opencode", none, Tier::Native).is_ok());
        assert!(ui_refusal("opencode", none, Tier::Docker).is_ok());
        assert!(ui_refusal("opencode", none, Tier::Learn).is_err());
        let refused = |command: &str, args: &[String], tier| format!("{:#}", ui_refusal(command, args, tier).unwrap_err());
        let no_ui = refused("claude", none, Tier::Native);
        assert!(no_ui.contains("claude has no web UI") && no_ui.contains("works with opencode"), "{no_ui}");
        assert!(refused("not-a-client", none, Tier::Native).contains("works with opencode"));
        assert!(refused("opencode", &["run".to_string()], Tier::Native).contains("drop the arguments"));
        assert!(refused("opencode", none, Tier::Off).contains("--sandbox off"));
        assert!(refused("claude", none, Tier::Docker).contains("claude has no web UI"));
    }

    /// FreeBSD: the relay connects the host to every forwarded port and to
    /// the engine's, once each; the host listens on the engine's port only
    /// with `--ui` — without it, nothing but ssai's probe reaches the engine.
    #[test]
    fn the_jails_engine_port_is_relayed_always_and_on_the_hosts_loopback_only_with_the_ui() {
        use forward::{Forward, ForwardFrom};
        let fw = [Forward { port: 5173, from: ForwardFrom::Flag }, Forward { port: 8000, from: ForwardFrom::Project }];
        assert_eq!(JailPorts::of(&fw, Some(41000), false), JailPorts { relayed: vec![5173, 8000, 41000], ui: None });
        assert_eq!(JailPorts::of(&fw, Some(41000), true), JailPorts { relayed: vec![5173, 8000, 41000], ui: Some(41000) });
        assert_eq!(JailPorts::of(&fw, None, false), JailPorts { relayed: vec![5173, 8000], ui: None });
        assert_eq!(JailPorts::of(&[], None, true), JailPorts { relayed: vec![], ui: None });
        assert_eq!(JailPorts::of(&[], Some(41000), false), JailPorts { relayed: vec![41000], ui: None });
    }

    /// The UI's engine is started whatever the (empty) arguments, as
    /// `serve` on its own port, and its password is never on its command
    /// line: it travels in the environment alone.
    #[test]
    fn the_uis_engine_serves_on_its_port_with_the_password_in_the_environment_only() {
        let spec = spec_env(&[]);
        assert!(EnginePlan::for_launch(&LaunchSpec { args: vec!["upgrade".into()], ..spec_env(&[]) }).unwrap().is_none());
        let plan = EnginePlan::for_ui(&LaunchSpec { args: vec!["upgrade".into()], ..spec_env(&[]) }, &[]).unwrap();
        let args = plan.serve_args();
        assert_eq!(args.first().map(String::as_str), Some("serve"));
        assert!(args.contains(&plan.port.to_string()));
        assert!(!args.iter().any(|a| a.contains(&plan.secret)));
        assert_eq!(plan.env(), vec![("OPENCODE_PASSWORD".to_string(), plan.secret.clone())]);
        let claude = LaunchSpec { command: "claude".into(), ..spec };
        assert!(EnginePlan::for_ui(&claude, &[]).is_err());
    }

    /// The engine's port is never one the run already uses — a forwarded one,
    /// or one the sandbox's plumbing holds: the next free one is taken.
    #[test]
    fn the_engines_port_is_never_one_the_run_uses() {
        let first = std::cell::Cell::new(None);
        let asked = std::cell::Cell::new(0);
        let engine = profiles::agent_for("opencode").and_then(|a| a.engine).unwrap();
        let plan = EnginePlan::new(engine, 0, |p| {
            asked.set(asked.get() + 1);
            first.get().is_none() && { first.set(Some(p)); true }
        })
        .unwrap();
        assert_eq!(asked.get(), 2);
        assert_ne!(Some(plan.port), first.get());
    }

    /// A web UI whose port another program took meanwhile is refused: its
    /// link would open that program's page, with the sign-in code.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[tokio::test]
    async fn a_web_ui_whose_port_was_taken_meanwhile_is_refused() {
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let connect: forward::Connector = std::sync::Arc::new(|_| Err(std::io::Error::other("unused")));
        let e = forward_ui_port("opencode", port, connect.clone()).await.err().expect("the port is taken").to_string();
        assert!(e.contains(&format!("127.0.0.1:{port} for opencode's web UI")), "{e}");
        // The control: a free port is taken. Other tests bind ports at the same
        // time and may win any one just freed, so a lost one is picked again.
        let mut listens = false;
        for _ in 0..20 {
            let free = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
            listens = forward_ui_port("opencode", free, connect.clone()).await.is_ok();
            if listens {
                break;
            }
        }
        assert!(listens, "no free port was accepted");
    }

    /// A container's server: one that asks for no password is not ours, and
    /// may be an OpenCode older than the password (said); a container that
    /// ends first ends the wait, pointing at its own output.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_containers_web_ui_is_ours_only_when_it_asks_for_the_password() {
        let starting = Starting::Container { command: "opencode" };
        let run = |script: &str| {
            tokio::process::Command::new("sh").args(["-c", script]).kill_on_drop(true).spawn().unwrap()
        };
        let mut plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
        let (port, _served) = fake_engine("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        plan.port = port;
        let e = format!("{:#}", plan.wait_ready(&mut run("sleep 30"), starting).await.unwrap_err());
        assert!(e.contains("without a password") && e.contains("ssai sandbox prepare opencode"), "{e}");

        let plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
        let e = format!("{:#}", plan.wait_ready(&mut run("exit 3"), starting).await.unwrap_err());
        assert!(e.contains("the container ended before the web UI was ready") && e.contains('3'), "{e}");
    }

    /// A sign-in code goes into the link's path: one that is missing, empty,
    /// too long or holds a character that would change the link is refused.
    #[test]
    fn a_sign_in_code_is_taken_only_when_it_is_safe_in_a_link() {
        let code = |v: serde_json::Value| code_of(&v, "code");
        assert_eq!(code(serde_json::json!({"code": "Ab3-_.~x", "expires_in": 300})).unwrap(), "Ab3-_.~x");
        assert!(code(serde_json::json!({"code": "a".repeat(256)})).is_ok());
        assert!(code(serde_json::json!({"code": "a".repeat(257)})).is_err());
        for bad in [serde_json::json!({}), serde_json::json!({"code": ""}), serde_json::json!({"code": 42}),
                    serde_json::json!({"code": "a/../b"}), serde_json::json!({"code": "a?x=1"}),
                    serde_json::json!({"code": "a b"}), serde_json::json!({"other": "abc"})] {
            assert!(code(bad.clone()).is_err(), "{bad}");
        }
    }

    /// One answer from a fake engine on loopback: the request it got, and
    /// what it answered.
    async fn fake_engine(answer: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            // The head, then the body its Content-Length announces.
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if got.len() >= end + 4 + len || n == 0 {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            sock.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8_lossy_owned(got)
        });
        (port, served)
    }

    /// ssai asks the engine for a code with the run's password, as a POST
    /// to the profile's path; an engine that refuses gives no code.
    #[tokio::test]
    async fn the_sign_in_code_is_asked_with_the_runs_password_and_a_refusal_gives_none() {
        use base64::Engine as _;
        let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"code\":\"k9Qx\",\"expires_in\":300}";
        let (port, served) = fake_engine(ok).await;
        let mut plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
        plan.port = port;
        let base = format!("http://127.0.0.1:{port}");
        assert_eq!(pair_code(&plan, &profiles::OPENCODE_UI, &base).await.unwrap(), "k9Qx");
        let request = served.await.unwrap();
        assert!(request.starts_with("POST /api/pair HTTP/1.1\r\n"), "{request}");
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("opencode:{}", plan.secret));
        assert!(request.to_ascii_lowercase().contains(&format!("authorization: basic {}", auth.to_ascii_lowercase())), "{request}");

        let refused = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (port, _served) = fake_engine(refused).await;
        plan.port = port;
        let e = pair_code(&plan, &profiles::OPENCODE_UI, &format!("http://127.0.0.1:{port}")).await.unwrap_err();
        assert!(format!("{e:#}").contains("refused a sign-in code (HTTP 401"), "{e:#}");
    }

    fn last<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
        env.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn a_ca_bundle_answers_every_trust_store_variable_unless_the_user_set_one() {
        let mut spec = LaunchSpec {
            run_keys: None,
            opencode_servers: None,
            claude_settings: None,
            forward: Vec::new(),
            command: "claude".into(),
            args: vec![],
            project_root: PathBuf::from("/p"),
            cwd: PathBuf::from("/p"),
            proxy_origins: vec![],
            destinations: Default::default(),
            network_label: String::new(),
            local_profile: None,
            rules: None,
            default_image: None,
            env: vec![("SSL_CERT_FILE".into(), "/mine.pem".into())],
            ca_files: vec![],
            ca_bundle: None,
            home_files: vec![],
            client_files: vec![],
            private_root: false,
            opencode: None,
            tool_clients: Vec::new(),
        };
        point_at_ca_bundle(&mut spec, Path::new("/root/run.pem"));
        // `Command::env` keeps the last value of a key.
        let last = |k: &str| spec.env.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        for k in ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"] {
            assert_eq!(last(k).as_deref(), Some("/root/run.pem"), "{k}");
        }
        assert_eq!(last("SSL_CERT_FILE").as_deref(), Some("/mine.pem"), "a user's -e was overridden");
        assert_eq!(spec.ca_files, [PathBuf::from("/root/run.pem")]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unconfined_runs_ca_bundle_is_private_and_removed_with_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ss-temp-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = TempCaBundle::write_in(&dir, b"PEM").unwrap();
        assert_eq!(std::fs::read(&b.0).unwrap(), b"PEM");
        assert_eq!(std::fs::metadata(&b.0).unwrap().permissions().mode() & 0o777, 0o600);
        let path = b.0.clone();
        drop(b);
        assert!(!path.exists(), "the bundle outlived the run");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every client is pointed at the guard and keeps loopback off it; a
    /// `NO_PROXY` the user passed is extended, never replaced.
    #[test]
    fn the_sandbox_env_proxies_through_the_guard_except_loopback() {
        let env = sandbox_env(&spec_env(&[]), 4242, &|_| None);
        assert_eq!(last(&env, "HTTPS_PROXY"), Some("http://127.0.0.1:4242"));
        assert_eq!(last(&env, "NODE_USE_ENV_PROXY"), Some("1"));
        assert_eq!(last(&env, "NO_PROXY"), Some("127.0.0.1,localhost,::1"));
        assert_eq!(last(&env, "no_proxy"), Some("127.0.0.1,localhost,::1"));
        assert_eq!(last(&env, "PWD"), Some("/p"), "PWD names the launch directory");
        let env = sandbox_env(&spec_env(&[("NO_PROXY", "corp.example")]), 4242, &|_| None);
        assert_eq!(last(&env, "NO_PROXY"), Some("corp.example,127.0.0.1,localhost,::1"));
        // A gateway on a loopback name is reached through the guard: that name
        // is not exempt, the others still are.
        let mut spec = spec_env(&[]);
        spec.proxy_origins = vec!["https://localhost:8443".into()];
        assert_eq!(last(&sandbox_env(&spec, 4242, &|_| None), "NO_PROXY"), Some("127.0.0.1,::1"));
        spec.proxy_origins = vec!["https://[::1]:8443".into(), "https://gw.example".into()];
        assert_eq!(last(&sandbox_env(&spec, 4242, &|_| None), "NO_PROXY"), Some("127.0.0.1,localhost"));
        // A gateway on 127.0.0.1 keeps that name proxied; the engine's own
        // address is exempted by port.
        spec.proxy_origins = vec!["http://127.0.0.1:8080".into()];
        let mut env = sandbox_env(&spec, 4242, &|_| None);
        assert_eq!(last(&env, "NO_PROXY"), Some("localhost,::1"));
        exempt_engine_from_proxy(&mut env, 5555);
        assert_eq!(last(&env, "NO_PROXY"), Some("localhost,::1,127.0.0.1:5555"));
        assert_eq!(last(&env, "no_proxy"), Some("localhost,::1,127.0.0.1:5555"));
        // Already exempt as a whole: nothing added.
        let mut env = sandbox_env(&spec_env(&[]), 4242, &|_| None);
        exempt_engine_from_proxy(&mut env, 5555);
        assert_eq!(last(&env, "NO_PROXY"), Some("127.0.0.1,localhost,::1"));
        // The user's lowercase variable is read as theirs.
        let env = sandbox_env(&spec_env(&[("no_proxy", "corp.example")]), 4242, &|_| None);
        assert_eq!(last(&env, "NO_PROXY"), Some("corp.example,127.0.0.1,localhost,::1"));
    }

    /// The JVM is pointed at the guard through its properties, after the
    /// user's own options (passed or inherited); `ssh` goes through
    /// `ssai __connect` unless the user has an ssh command of their own, which
    /// is left as it is.
    #[test]
    fn java_and_ssh_are_pointed_at_the_guard_too() {
        let none = |_: &str| None;
        let env = sandbox_env(&spec_env(&[]), 4242, &none);
        let java = last(&env, "JAVA_TOOL_OPTIONS").unwrap();
        assert!(java.starts_with("-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=4242 "), "{java}");
        assert!(java.contains("-Dhttp.proxyPort=4242"), "{java}");
        assert!(java.ends_with("-Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]"), "{java}");
        let env = sandbox_env(&spec_env(&[("JAVA_TOOL_OPTIONS", "-Xmx1g")]), 4242, &none);
        assert!(last(&env, "JAVA_TOOL_OPTIONS").unwrap().starts_with("-Xmx1g -Dhttps.proxyHost="));
        let inherited = sandbox_env(&spec_env(&[]), 4242, &|k: &str| {
            (k == "JAVA_TOOL_OPTIONS").then(|| "-Djavax.net.ssl.trustStore=/corp.jks".to_string())
        });
        assert!(last(&inherited, "JAVA_TOOL_OPTIONS").unwrap().starts_with("-Djavax.net.ssl.trustStore=/corp.jks -D"));

        // The running test binary's path names the command (on Windows with
        // forward slashes).
        {
            let ssh = last(&env, "GIT_SSH_COMMAND").unwrap().to_string();
            assert!(ssh.starts_with("ssh -o ProxyCommand=\"'") && ssh.ends_with("' __connect %h %p\""), "{ssh}");
        }
        assert_eq!(
            git_ssh_command("/opt/my tools/ssai").as_deref(),
            Some("ssh -o ProxyCommand=\"'/opt/my tools/ssai' __connect %h %p\""),
            "a space is quoted"
        );
        for bad in ["/o'q/ssai", "/a\"b/ssai", "/$HOME/ssai", "/a`b`/ssai", "/100%/ssai"] {
            assert_eq!(git_ssh_command(bad), None, "{bad}");
        }
        // A Windows path is routed, written with forward slashes; elsewhere a
        // backslash still gets none.
        assert_eq!(
            git_ssh_command_on(r"C:\Users\me\ssai\ssai.exe", true).as_deref(),
            Some("ssh -o ProxyCommand=\"'C:/Users/me/ssai/ssai.exe' __connect %h %p\"")
        );
        assert_eq!(git_ssh_command_on(r"C:\Users\me\ssai.exe", false), None);
        // The user's own ssh setting, passed or inherited, is left as it is.
        let passed = sandbox_env(&spec_env(&[("GIT_SSH_COMMAND", "ssh -i key")]), 4242, &none);
        assert_eq!(last(&passed, "GIT_SSH_COMMAND"), Some("ssh -i key"));
        let passed_program = sandbox_env(&spec_env(&[("GIT_SSH", "/opt/my tools/plink")]), 4242, &none);
        assert_eq!(last(&passed_program, "GIT_SSH_COMMAND"), None);
        for key in ["GIT_SSH_COMMAND", "GIT_SSH", GIT_CORE_SSH_COMMAND] {
            let theirs = sandbox_env(&spec_env(&[]), 4242, &|k: &str| (k == key).then(|| "ssh -J bastion".to_string()));
            assert_eq!(last(&theirs, "GIT_SSH_COMMAND"), None, "{key}");
        }
    }

    #[test]
    fn the_banner_names_the_network_profile_only_when_it_allows_something() {
        use streamscope_client_templates::destination::{DestinationSet, Policy};
        let mut spec = spec_env(&[]);
        spec.network_label = "network profile 'dev' (local, inherits)".into();
        spec.destinations = Policy { allow: DestinationSet::default(), block: DestinationSet::parse(&["c.lan"]).unwrap() };
        assert_eq!(destinations_note(&spec), "", "blocks alone reach nothing more than the gateway");
        spec.destinations.allow = DestinationSet::parse(&["a.lan"]).unwrap();
        assert_eq!(destinations_note(&spec), " and what network profile 'dev' (local, inherits) allows");
    }

    /// A client declaring a direct host has it named apart from the network
    /// profile: alone, the profile is not said to allow anything; with more
    /// allowed, both are named.
    #[test]
    fn the_banner_names_the_clients_own_hosts_apart_from_the_profile() {
        use streamscope_client_templates::destination::{DestinationSet, Policy};
        let mut spec = spec_env(&[]);
        spec.command = "codex".into();
        spec.network_label = "the gateway-only network profile".into();
        let own = own_destinations(&spec.command, true, &[]);
        assert_eq!(own, vec!["auth.openai.com:443".to_string()]);
        // A client not provisioned on a sign-in pass-through declares none.
        assert!(own_destinations(&spec.command, false, &[]).is_empty());
        spec.destinations = Policy { allow: DestinationSet::parse(&own).unwrap(), block: DestinationSet::default() };
        assert_eq!(destinations_note(&spec), ", auth.openai.com:443 (the client's own sign-in)");
        spec.network_label = "the workspace network profile".into();
        spec.destinations.allow.extend(DestinationSet::parse(&["a.lan"]).unwrap());
        assert_eq!(
            destinations_note(&spec),
            ", auth.openai.com:443 (the client's own sign-in) and what the workspace network profile allows"
        );
    }

    #[test]
    fn the_refused_line_suggests_the_entries_to_add_to_ones_own_profile() {
        let mut spec = spec_env(&[]);
        assert_eq!(refused_note(&spec, &[]), None, "nothing refused, nothing said");
        use guard::RefusedWhy::{Blocked, LocalOnly, Unlisted};
        let at = |dest: &str, why| guard::Refused { dest: dest.into(), why };
        let refused = vec![at("github.com:22", Unlisted), at("[2001:db8::1]:443", Unlisted), at("pastebin.com:443", Blocked)];
        let line = refused_note(&spec, &refused).unwrap();
        assert!(line.contains("ssai network list") && !line.contains("network.json"), "{line}");
        assert!(line.contains("a network profile that allows them "), "several destinations: {line}");
        let line = refused_note(&spec, &[at("github.com:22", Unlisted)]).unwrap();
        assert!(line.contains("a network profile that allows it "), "one destination: {line}");
        spec.local_profile = Some("dev".into());
        let line = refused_note(&spec, &refused).unwrap();
        assert!(line.contains(r#"to reach "github.com:22", "[2001:db8::1]:443", add them to the `allow` of your profile 'dev' in network.json"#), "{line}");
        assert!(line.contains(r#"a block refused "pastebin.com:443" — an allow does not undo it"#), "{line}");
        let line = refused_note(&spec, &[at("github.com:22", Unlisted)]).unwrap();
        assert!(line.contains(r#"to reach "github.com:22", add it to the `allow`"#), "{line}");
        assert!(line.contains("or ask your administrator: ssai request network --last"), "{line}");
        let line = refused_note(&spec, &[at("pastebin.com:443", Blocked)]).unwrap();
        assert!(!line.contains("add it") && !line.contains("ssai request"), "a block alone suggests no allow: {line}");
        let line = refused_note(&spec, &[at("dev.example:8080", LocalOnly)]).unwrap();
        assert!(line.contains(r#""dev.example:8080" resolved to a local address"#) && line.contains("allow that address itself"), "{line}");
        assert!(!line.contains("add it to the `allow`") && !line.contains("ssai request"), "the name would change nothing: {line}");
        spec.local_profile = None;
        let line = refused_note(&spec, &[at("dev.example:8080", LocalOnly)]).unwrap();
        assert!(line.contains(r#""dev.example:8080" resolved to a local address"#) && line.contains("only an entry for that address"), "the workspace's or a preset's: {line}");
    }

    /// The engine plan puts the attach arguments where the profile says, with
    /// the picked port, and hands both processes the same fresh password.
    #[test]
    fn an_engine_plan_attaches_the_client_to_its_own_port() {
        let mut spec = spec_env(&[]);
        spec.args = vec!["run".into(), "hi".into()];
        let plan = EnginePlan::for_launch(&spec).unwrap().expect("opencode run uses its engine");
        let url = format!("http://127.0.0.1:{}", plan.port);
        assert_eq!(plan.client_args(&spec.args), ["run", "--server", url.as_str(), "hi"]);
        // Asking for a private engine gets this one: the flag would clash with `--server`.
        let standalone = ["run".to_string(), "--standalone".into(), "hi".into()];
        assert_eq!(plan.client_args(&standalone), ["run", "--server", url.as_str(), "hi"]);
        // After `--` an argument is the client's message, never a flag of ours.
        let valued = ["run".to_string(), "--standalone=true".into(), "hi".into()];
        assert_eq!(plan.client_args(&valued), ["run", "--server", url.as_str(), "hi"]);
        let quoted = ["run".to_string(), "--".into(), "--standalone".into()];
        assert_eq!(plan.client_args(&quoted), ["run", "--server", url.as_str(), "--", "--standalone"]);
        assert_eq!(
            plan.serve_args(),
            ["serve", "--hostname", "127.0.0.1", "--port", plan.port.to_string().as_str()]
        );
        assert_eq!(plan.env(), [("OPENCODE_PASSWORD".to_string(), plan.secret.clone())]);
        assert_eq!(plan.secret.len(), 48);
        let other = EnginePlan::for_launch(&spec).unwrap().unwrap();
        assert_ne!(plan.secret, other.secret, "the password is fresh per run");

        // A plain client, and an engine client's engine-less subcommand: no plan.
        spec.command = "claude".into();
        assert!(EnginePlan::for_launch(&spec).unwrap().is_none());
        spec.command = "opencode".into();
        spec.args = vec!["mcp".into(), "add".into(), "x".into()];
        assert!(EnginePlan::for_launch(&spec).unwrap().is_none());
    }

    #[test]
    fn the_status_is_read_from_an_http_status_line() {
        assert_eq!(status_of(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(status_of(b"HTTP/1.0 401 Unauthorized"), Some(401));
        assert_eq!(status_of(b"HTTP/1.1 20"), None, "a truncated line is no answer");
        assert_eq!(status_of(b"SSH-2.0-OpenSSH"), None);
    }

    #[test]
    fn the_major_version_is_read_from_a_version_line() {
        assert_eq!(major_version("2.0.25\n"), Some(2));
        assert_eq!(major_version("1.18.35"), Some(1));
        assert_eq!(major_version("opencode v1.2.3"), Some(1));
        assert_eq!(major_version("opencode 10.0.0-beta"), Some(10));
        assert_eq!(major_version("dev build"), None);
        assert_eq!(major_version(""), None);
    }

    #[test]
    fn allow_targets_default_ports_and_empty() {
        let t = allow_targets(&["https://gw.acme.io".to_string()]).unwrap();
        assert_eq!(t, vec![("gw.acme.io".to_string(), 443)]);
        let t = allow_targets(&["http://localhost:8081".to_string()]).unwrap();
        assert_eq!(t, vec![("localhost".to_string(), 8081)]);
        assert!(allow_targets(&[]).is_err());
    }
}

#[cfg(all(test, unix))]
mod engine_log_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_crash_keeps_the_log_and_a_users_stop_does_not() {
        use std::os::unix::process::ExitStatusExt;
        let signalled = |sig: i32| std::process::ExitStatus::from_raw(sig);
        let exited = |code: i32| std::process::ExitStatus::from_raw(code << 8);
        assert!(interrupted_by_user(&signalled(libc::SIGINT)));
        assert!(interrupted_by_user(&signalled(libc::SIGTERM)));
        assert!(interrupted_by_user(&exited(130)));
        assert!(!interrupted_by_user(&signalled(libc::SIGSEGV)));
        assert!(!interrupted_by_user(&signalled(libc::SIGKILL)));
        assert!(!interrupted_by_user(&exited(1)));
    }

    /// A pid that always names a running process.
    const ALWAYS_ALIVE: u32 = 1;

    #[test]
    fn only_the_newest_kept_engine_logs_stay_and_other_files_are_untouched() {
        let dir = std::env::temp_dir().join(format!("ss-enginelogs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = std::time::SystemTime::now() - std::time::Duration::from_secs(1000);
        for i in 0..5u64 {
            let p = dir.join(format!("streamscope-engine-{i}.log"));
            let f = std::fs::File::create(&p).unwrap();
            f.set_modified(base + std::time::Duration::from_secs(i * 10)).unwrap();
        }
        std::fs::write(dir.join("unrelated.log"), "x").unwrap();
        // The oldest of all, but its run is still going (pid 1 always exists;
        // this process's own log is the one just kept and counts).
        let live = dir.join(format!("streamscope-engine-{ALWAYS_ALIVE}-live.log"));
        std::fs::File::create(&live).unwrap().set_modified(base - std::time::Duration::from_secs(500)).unwrap();
        // A live pid on a log two days old is a reused pid, not that run: pruned.
        let stale = dir.join(format!("streamscope-engine-{ALWAYS_ALIVE}-stale.log"));
        std::fs::File::create(&stale)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 3600))
            .unwrap();
        prune_kept_engine_logs(&dir, 3);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want = vec![
            "streamscope-engine-2.log".to_string(),
            "streamscope-engine-3.log".to_string(),
            "streamscope-engine-4.log".to_string(),
            format!("streamscope-engine-{ALWAYS_ALIVE}-live.log"),
            "unrelated.log".to_string(),
        ];
        want.sort();
        assert_eq!(left, want);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
