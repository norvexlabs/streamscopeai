//! `ssai run <client>` — launch a provisioned agent CLI confined to the
//! project, with network egress allowed only to the gateway proxy. Requires the
//! current directory to be a provisioned project (`.streamscopeai/`).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;

use crate::api::{ClientAccess, Requirement};
use crate::sandbox::{self, LaunchSpec, SandboxChoice};
use crate::state::{
    gateway_bundle_file, gateway_ca_file, resolve_scope, ManagedClient, Manifest,
    ManifestScope, Paths, WorkspaceManifest,
};
use streamscope_client_templates::destination::Policy;
use streamscope_client_templates::network_profile::GATEWAY;

/// How long a recorded "no sandbox asked for" is taken as it is by the key
/// command, which a client may run for each request ([`enforced_now`]).
const ACCESS_MAX_AGE_MINUTES: i64 = 60;
/// How long that question may take: a gateway that does not answer leaves the
/// run on its record.
const ACCESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Args)]
pub struct RunArgs {
    /// The client to launch — its id (e.g. `claude-code`) or launch command
    /// (e.g. `claude`), as provisioned in this project.
    pub client: String,
    /// Gateway to use when several are provisioned in this project (origin or origin#slug).
    #[arg(long)]
    pub host: Option<String>,
    /// Sandbox backend: auto, native (in-process), docker (a rootless
    /// Podman container, Linux), learn, off. Without it: your default (`ssai
    /// sandbox default`), else auto — on Linux the docker sandbox for a
    /// project whose sandbox.json declares a container and that already ran
    /// in it here, the native sandbox otherwise.
    #[arg(long)]
    pub sandbox: Option<String>,
    /// The network profile: what the sandbox may reach besides the gateway —
    /// `workspace` (the workspace's), `gateway` (the gateway only), one of
    /// your administrator's presets, one of your own (`network.json`) or one
    /// of the project's (`project:<name>`, once approved);
    /// `ssai network list` shows them. Wins over the project's sandbox.json
    /// `network` and your default. A learn run reaches the
    /// gateway alone.
    #[arg(long)]
    pub network: Option<String>,
    /// Approve the network profile the project chooses (its sandbox.json
    /// `network`, or the `project:` profile `--network` names) as it resolves
    /// now, printing what changed, then run — as `ssai network trust` would.
    #[arg(long)]
    pub trust_network: bool,
    /// Extra CA file to trust inside the sandbox (added read-only; preferred for
    /// the CA env vars). Repeatable.
    #[arg(long = "ca-file")]
    pub ca_file: Vec<PathBuf>,
    /// Extra environment for the client, `KEY=VALUE` (repeatable). A path-valued
    /// entry is also exposed read-only inside the sandbox.
    #[arg(long = "env", short = 'e')]
    pub env: Vec<String>,
    /// Windows: make the folder the project needs private to you, as
    /// your profile is, without asking — for a project outside your profile
    /// the folder it sits in under the drive's root (`C:\work` for
    /// `C:\work\app`, once for every project under it), else a project folder
    /// every account may write. Without it, ssai asks at a terminal and stops
    /// elsewhere.
    #[arg(long)]
    pub private_root: bool,
    /// Open a server the sandbox runs (a dev server, an app preview) in your
    /// browser at http://127.0.0.1:<port> while the run lasts: the same
    /// port on this computer reaches the port in the sandbox. Repeat it, or
    /// list several (`--forward 5173,8000`); adds to the project's
    /// sandbox.json `forward`.
    #[arg(long, value_name = "PORT", value_delimiter = ',')]
    pub forward: Vec<u16>,
    /// Open the client's web UI instead of its terminal: its server runs in
    /// the sandbox, your browser is signed in to it, and Ctrl-C stops it
    /// (OpenCode).
    #[arg(long)]
    pub ui: bool,
    /// Arguments forwarded verbatim to the client (everything after `--`).
    #[arg(last = true)]
    pub client_args: Vec<String>,
}

pub async fn run(args: RunArgs) -> Result<()> {
    let flag = args.sandbox.as_deref().map(SandboxChoice::parse).transpose()?;

    // Resolve which client to launch, its egress allowlist, and the directory
    // to confine read-write. Looks in the project manifest first, then the
    // global one — so a home-scoped client provisioned globally (the CLI tells
    // you to "provision it globally instead") is runnable from any project.
    let mut resolved = resolve_client(&args.client, args.host.as_deref())?;
    let host_key = resolved.host_key.clone();

    // What the administrator offers this workspace: the client must be one of
    // its clients, `--sandbox off` may be refused, and the sandbox reaches
    // the attached destination lists beside the gateway (a learn run the
    // gateway alone). Unknown (never
    // recorded, gateway unreachable): the gateway alone.
    let source = resolved.access_source(args.host.as_deref());
    let access = current_access(&source).await?;
    if let Some(a) = &access
        && !a.clients.contains(&resolved.client_id)
    {
        bail!(
            "{0} is disabled by your administrator — it is not offered to this workspace. To ask for it: ssai request client {0}",
            resolved.client_id
        );
    }
    // The sandbox: `--sandbox`, else the stored default (read only then: a
    // file that does not read stops no run naming its sandbox), else `auto`.
    let stored = match flag {
        Some(_) => None,
        None => crate::state::SettingsFile::load_at(&crate::state::SettingsFile::path()?)?.sandbox,
    };
    let docker_tier = access.as_ref().is_none_or(|a| a.sandbox.settings.docker_tier);
    // A run naming its network profile (`--network`) gets past a project
    // file that does not read, as it always has: such a file then gives it
    // no forward and no container.
    let lenient = args.network.is_some();
    // Read once, by `auto` (when it decides) or for the forwards below.
    let mut keys: Option<super::project_network::ProjectSandbox> = None;
    let picked = sandbox::resolve_choice(
        flag,
        stored,
        || {
            let read = project_keys(&resolved.confine_root, lenient)?;
            let facts = auto_facts(&resolved.confine_root, &read, docker_tier);
            keys = Some(read);
            facts
        },
        podman_usable,
    )?;
    let choice = picked.choice;
    // `learn` leaves the filesystem unconfined, so a required sandbox refuses
    // it with `off`.
    // A system with no sandbox backend can meet neither requirement: say so
    // rather than point at a mode it does not have.
    let has_sandbox = cfg!(any(target_os = "linux", target_os = "macos", windows, target_os = "freebsd"));
    if access.as_ref().is_some_and(|a| a.sandbox.settings.require_sandbox) {
        if !has_sandbox {
            bail!(
                "your administrator requires the sandbox for this workspace, and this system has none (the \
                 sandbox runs on Linux, macOS, Windows and FreeBSD) — `ssai run` cannot launch a tool here"
            );
        }
        if matches!(choice, SandboxChoice::Off | SandboxChoice::Learn) {
            bail!(
                "your administrator requires the sandbox for this workspace — run without `--sandbox off` or \
                 `--sandbox learn`"
            );
        }
    }
    // `auto` picks docker only where the workspace allows it: this refuses a
    // docker the developer named (`--sandbox` or the stored default).
    if choice == SandboxChoice::Docker && !docker_tier {
        if !has_sandbox {
            bail!("your administrator does not allow the docker sandbox for this workspace, and this system has no other sandbox — use `--sandbox off`");
        }
        if picked.from == sandbox::ChoiceFrom::Default {
            bail!(
                "your default sandbox is docker, and your administrator does not allow it for this workspace — \
                 run with `--sandbox native`, or change your default: ssai sandbox default auto"
            );
        }
        bail!(
            "your administrator does not allow the docker sandbox for this workspace — run with \
             `--sandbox native`"
        );
    }
    // Only a run that applies a network profile reads one: `--sandbox off`
    // applies none, and a learn run reaches the gateway alone, so a block
    // entry this build cannot read refuses neither.
    if args.trust_network && matches!(choice, SandboxChoice::Off | SandboxChoice::Learn) {
        bail!("`--trust-network` approves the network profile a sandboxed run uses, and this run applies none — drop it");
    }
    if args.network.is_some() && choice == SandboxChoice::Off {
        bail!("`--network` picks the sandbox's network profile, and `--sandbox off` runs without one — drop one of them");
    }
    if choice == SandboxChoice::Learn && args.network.as_deref().is_some_and(|n| n != GATEWAY) {
        bail!(
            "a learn run reaches the gateway alone (its filesystem is left open), so `--network` cannot \
             widen it — drop `--network`"
        );
    }
    let mut own_profile = None;
    let (mut destinations, network_label, local_profile) = run_destinations(choice, || {
        // Every tier reads the project's sandbox.json for a name, once —
        // unless `--network` names the profile, which a broken file then
        // does not refuse.
        let mut project = super::project_network::Project::load(&resolved.confine_root, &resolved.host_key, args.network.is_none())?;
        let in_file = project.named.clone();
        let Some(access) = &access else {
            // Unknown: the gateway alone. A name other than `gateway` cannot
            // be honoured, and a run is never made on another than it named.
            let named = args.network.as_deref().map(|n| ("--network", n)).or(in_file.as_deref().map(|n| ("the project's sandbox.json", n)));
            if args.trust_network {
                bail!("`--trust-network` approves a network profile, and what this workspace offers is unknown (never recorded, and the gateway did not answer) — run `ssai sync`");
            }
            if let Some((source, name)) = named.filter(|(_, n)| *n != GATEWAY) {
                bail!("{source} names '{name}', and what this workspace offers is unknown (never recorded, and the gateway did not answer) — run `ssai sync`, or use `--network gateway`");
            }
            return Ok((Policy::default(), "nothing else: what this workspace offers is unknown".to_string(), None));
        };
        let named = args.network.as_deref().or(in_file.as_deref());
        let local = super::network::load_for_choice(access, &resolved.host_key, named)?;
        if args.trust_network {
            super::network::trust_for_run(&super::project_network::trust_path()?, access, local.as_ref(), &mut project, args.network.as_deref(), &resolved.host_key)?;
        }
        let choice = super::network::choose(access, local.as_ref(), args.network.as_deref(), Some(&project))?;
        for w in &choice.warnings {
            crate::ui::warn("", format_args!("{w}"));
        }
        own_profile = super::network::to_report(access, &choice);
        let local = (choice.resolved.kind == streamscope_client_templates::network_profile::Kind::Local)
            .then(|| choice.resolved.name.clone());
        Ok((choice.policy(), choice.label(), local))
    })?;

    let command = resolved.command;
    let proxy_origins = resolved.proxy_origins;
    let project_root = resolved.confine_root;

    let tier = match sandbox::select_tier(choice) {
        Err(e) if picked.from == sandbox::ChoiceFrom::Default => {
            return Err(e.context(format!(
                "your default sandbox is {} — `ssai sandbox default` changes it",
                stored.map_or("auto", crate::state::DefaultSandbox::name)
            )));
        }
        tier => tier?,
    };
    match &picked.why {
        Some(why @ sandbox::AutoWhy::Container) => crate::ui::ssai(format_args!("{}", why.line(&resolved.client_id))),
        Some(why) => crate::ui::note("", why.line(&resolved.client_id)),
        None => {}
    }
    if args.ui {
        sandbox::ui_refusal(&command, &args.client_args, tier)?;
    }

    // For a client whose user config outranks a project's, the project config
    // dir as its user config dir, for the invocations a server of the run's
    // own serves. First in the list, so the CA, profile and `--env` entries
    // below win over it.
    let mut env: Vec<(String, String)> = Vec::new();
    let (config_dir, client_args) =
        project_config_launch(&command, &args.client_args, tier, args.ui, resolved.project_config_dir.as_deref());
    env.extend(config_dir);
    if let Some(dir) = &resolved.project_config_dir
        && sandbox::profiles::agent_for(&command).is_some_and(|a| a.config_dir_env.is_some())
        && let Some(note) =
            sandbox::profiles::config_dir_secrets_warning(&sandbox::profiles::config_dir_secret_files(dir))
    {
        crate::ui::warn("", format_args!("{note}"));
    }

    // CA trust + env. `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`
    // REPLACE the trust store, so they must point at a COMPLETE bundle (system +
    // gateway [+ any --ca-file]); `NODE_EXTRA_CA_CERTS` is additive.
    let mut ca_files: Vec<PathBuf> = Vec::new();
    let bundle = gateway_bundle_file();
    let gw_ca = gateway_ca_file();

    // With `--ca-file`, a complete replace-store bundle: the gateway bundle
    // (already system+gateway) or the system store, then each --ca-file, so
    // adding a CA never drops system/gateway trust. The launch writes it where
    // no other run can change it and points every trust-store variable at it
    // (`sandbox::launch`). Without, the gateway bundle is the store.
    let ca_bundle = if args.ca_file.is_empty() {
        None
    } else {
        Some(combined_ca_pem(bundle.as_deref(), &args.ca_file)?)
    };
    if ca_bundle.is_none() {
        if let Some(store) = &bundle {
            ca_files.push(store.clone());
            for k in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"] {
                env.push((k.to_string(), store.to_string_lossy().into_owned()));
            }
        }
        // Node reads ONE additive file: the complete store, else the
        // gateway-only chain.
        if let Some(node_ca) = bundle.as_ref().or(gw_ca.as_ref()) {
            env.push(("NODE_EXTRA_CA_CERTS".to_string(), node_ca.to_string_lossy().into_owned()));
        }
    }
    if let Some(ca) = &gw_ca {
        ca_files.push(ca.clone());
    }
    ca_files.extend(args.ca_file.iter().cloned());
    // A container starts with an environment of its own, so none of these is in it.
    if ca_bundle.is_none() && tier != sandbox::Tier::Docker {
        ca_files.extend(super::own_trust::own_trust_files(&env, &|k| std::env::var(k).ok()));
    }

    // The clients the agent may run as tools, among those the workspace is
    // still offered; a flagged one this ssai has no profile row for is named.
    let offered = |id: &str| access.as_ref().is_none_or(|a| a.clients.iter().any(|c| c == id));
    for id in resolved.unknown_tools.iter().filter(|id| offered(id)) {
        crate::ui::warn("", format_args!(
            "{id} may be run as a tool, but this ssai does not know where it keeps its state — the \
             sandbox does not give it its config (ssai update may)"
        ));
    }
    let tool_clients: Vec<sandbox::ToolClient> =
        std::mem::take(&mut resolved.tool_clients).into_iter().filter(|t| offered(&t.client_id)).collect();

    // What the launched client and its tools reach directly, as their
    // profiles declare (a sign-in's own renewal), beside the profile's
    // destinations — on a run that applies a profile: a learn run reaches the
    // gateway alone, and `off` applies nothing. A block still refuses one.
    if !matches!(choice, SandboxChoice::Off | SandboxChoice::Learn) {
        let own = sandbox::own_destinations(&command, resolved.sign_in, &tool_clients);
        let own = streamscope_client_templates::destination::DestinationSet::parse(&own)
            .map_err(|e| anyhow::anyhow!("the client's own direct hosts do not read as destinations: {e}"))?;
        destinations.allow.extend(own);
    }

    // Per-agent env quirks (keyring/warning toggles): the launched client's,
    // then each tool's, which the agent's child process inherits.
    let agents = sandbox::profiles::agent_for(&command).into_iter().chain(tool_clients.iter().map(|t| t.profile));
    for agent in agents {
        for (k, v) in agent.env {
            env.push((k.to_string(), v.to_string()));
        }
    }

    // User-supplied env; a path value is also exposed read-only.
    for kv in &args.env {
        let (k, v) = kv
            .split_once('=')
            .with_context(|| format!("--env wants KEY=VALUE, got {kv:?}"))?;
        let p = PathBuf::from(v);
        if p.is_absolute() && p.exists() {
            ca_files.push(p.clone());
        }
        env.push((k.to_string(), v.to_string()));
    }

    // Seatbelt matches `(subpath …)` against the canonical resolved path
    // (`/private/var/folders/…`, not `/var/folders/…`); Landlock-net likewise
    // resolves before matching. Canonicalize cwd so a `cd` through a symlinked
    // directory before `ssai run` doesn't silently misenforce.
    let cwd = cwd_or_friendly_error().and_then(resolve_real_root)?;
    // The ports the run forwards: `--forward`, then the project's.
    for &port in &args.forward {
        sandbox::forward::check_port(port, "--forward")?;
    }
    let project_forward = match tier {
        // Neither has anything to forward (the computer's own loopback),
        // and neither reads the project's file: a learn run never has.
        sandbox::Tier::Off | sandbox::Tier::Learn => Vec::new(),
        _ => match keys.take() {
            Some(read) => read.forward,
            None => project_keys(&project_root, lenient)?.forward,
        },
    };
    let forward = sandbox::forward::merge([
        (sandbox::forward::ForwardFrom::Flag, args.forward.clone()),
        (sandbox::forward::ForwardFrom::Project, project_forward),
    ]);
    sandbox::forward::check_count(&forward)?;
    let parent = resolved.run_key_parent.as_ref().filter(|k| k.own).map(|k| k.plaintext.clone());
    let own_key = parent.is_some();
    let spec_command = command.clone();
    let opencode_config = resolved.opencode_config.take();
    // By program, as the launched client is: an administrator's own profile of
    // a tool has an id of its own.
    let readers: Vec<KeyReader> = std::iter::once(KeyReader { agent: &command, files: &resolved.client_files })
        .filter(|_| own_key)
        .chain(tool_clients.iter().map(|t| KeyReader { agent: t.profile.names[0], files: &t.files }))
        .collect();
    let mut notices = Vec::new();
    let run_keys =
        run_keys(resolved.run_key_parent.take(), &command, &readers, &host_key, access.as_ref(), tier, &mut env, &mut notices).await?;
    for notice in &notices {
        crate::ui::warn("", notice);
    }
    let opencode_servers = match (opencode_config, parent) {
        (Some(path), Some(parent)) if run_keys.as_ref().is_some_and(|k| k.minted()) => {
            let read = std::fs::read_to_string(&path).map_err(anyhow::Error::from);
            read.and_then(|config| crate::run_keys::opencode_override(&config, &parent)).unwrap_or_else(|e| {
                crate::ui::warn("", format_args!(
                    "{} does not read ({e:#}) — its MCP servers keep the key written there, not this run's",
                    path.display()
                ));
                None
            })
        }
        _ => None,
    };
    // OpenCode reads one such variable: what the developer exported goes on.
    if opencode_servers.is_some()
        && !env.iter().any(|(k, _)| k == crate::run_keys::OPENCODE_INLINE)
        && let Ok(theirs) = std::env::var(crate::run_keys::OPENCODE_INLINE)
        && !theirs.is_empty()
        && tier == sandbox::Tier::Native
    {
        env.push((crate::run_keys::OPENCODE_INLINE.to_string(), theirs));
    }
    // `--settings` is the developer's when they pass one: Claude Code reads one.
    let claude_settings = match &run_keys {
        Some(keys) if cfg!(not(windows)) && keys.minted() && own_key && crate::run_keys::agent(&spec_command) == "claude" && !client_args.iter().any(|a| a.starts_with("--settings")) => {
            match keys.for_variable().await {
                Ok(key) => Some(crate::run_keys::claude_settings(&key)),
                Err(e) => {
                    crate::ui::warn("", format_args!("Claude Code's MCP servers keep the key its settings hold ({e:#})"));
                    None
                }
            }
        }
        _ => None,
    };
    // What the client would load is held against what the workspace trusts, as
    // the gateway last answered. A trust file that does not read counts for
    // nothing, and says so.
    let workspace = resolved.workspace_id.map(|id| (host_key.clone(), id));
    let elsewhere = workspace.as_ref().map(|(gateway, id)| super::installed_skills::approved_elsewhere(gateway, *id)).unwrap_or_default();
    let rules = sandbox::trust::Rules {
        trust: sandbox::trust::Trust {
            skills: access.as_ref().map(|a| {
                let mut skills = a.skills.clone();
                skills.approved.extend(elsewhere);
                skills
            }),
            local_mcp: access.as_ref().map(|a| a.local_mcp.clone()),
        },
        own: sandbox::trust::store::path()
            .and_then(|p| sandbox::trust::store::read(&p))
            .map(|own| own.for_project(&super::project_network::project_key(&project_root)))
            .inspect_err(|e| crate::ui::warn("", format_args!("what you trusted yourself is not counted: {e:#}")))
            .ok(),
        gateway: gateway_origins(&host_key, &proxy_origins),
        workspace,
    };
    let spec = LaunchSpec {
        claude: sandbox::claude_run::ClaudeRun { settings: claude_settings, servers: resolved.run_mcp },
        run_keys,
        opencode_servers,
        forward,
        command,
        args: match tier {
            sandbox::Tier::Off => client_args,
            _ => sandbox::profiles::in_sandbox(&spec_command, client_args),
        },
        project_root,
        cwd,
        proxy_origins,
        destinations,
        network_label,
        local_profile,
        rules: Some(rules),
        default_image: access.as_ref().and_then(|a| a.sandbox.settings.default_image.clone()),
        env,
        ca_files,
        ca_bundle,
        home_files: resolved.home_files,
        client_files: resolved.client_files,
        private_root: args.private_root,
        opencode: resolved.opencode,
        tool_clients,
    };

    // What OpenCode loads in the launch this run starts, judged from where it
    // starts. Under the docker tier the container's init has it judged inside;
    // the Windows sandbox starts the client as an account with a home of its
    // own, which `ssai run` does not judge.
    let judged_here = match tier {
        sandbox::Tier::Docker => false,
        sandbox::Tier::Native | sandbox::Tier::Learn => !cfg!(windows),
        sandbox::Tier::Off => true,
    };
    if judged_here && let Some(launch) = &spec.opencode {
        for warning in crate::opencode_global::at_launch_here(launch, &spec.env, &spec.cwd) {
            crate::say!(warn, "{warning}");
        }
    }

    // Last before the tool starts, and said to the gateway beside it: the tool
    // waits for neither.
    let told = access.as_ref().map(|a| super::request::tell(&a.requests)).unwrap_or_default();
    let own = own_profile
        .zip(source.workspace_id)
        .and_then(|((name, opens), workspace_id)| {
            super::own_profile::changed(super::own_profile::OwnProfile { host_key: source.host_key.clone(), workspace_id, name, opens })
        })
        // No session: the gateway did not answer, so there is nobody to tell.
        .filter(|_| source.session.get().is_some());
    if let Some(own) = &own {
        crate::ui::note("", super::own_profile::told(own));
    }
    let marked = source.session.into_inner().filter(|_| !told.is_empty() || own.is_some()).map(|api| {
        tokio::spawn(async move {
            if !told.is_empty() {
                super::request::mark_seen(&api, &told).await;
            }
            match &own {
                Some(own) => super::own_profile::report(&api, own).await,
                None => Ok(()),
            }
        })
    });

    let launched = sandbox::launch(spec, tier, crate::ui::verbose(), args.ui).await;
    // Done long ago, but for a tool that stopped at once; bounded by itself.
    if let Some(marked) = marked
        && let Ok(Err(e)) = marked.await
    {
        crate::ui::warn("", format_args!("your administrator could not be told of your network profile ({e:#}) — the next run tells it again"));
    }
    // A docker sandbox `auto` picked that refuses (its image changed since
    // the last prepare, say) says how it was picked and the way past it.
    let code = match launched {
        Err(e) if picked.from == sandbox::ChoiceFrom::Auto && tier == sandbox::Tier::Docker => {
            return Err(e.context(
                "the docker sandbox was picked because the project declares a container and ran in it here — \
                 `--sandbox native` runs without it",
            ));
        }
        launched => launched?,
    };
    // Again: a tool that takes the whole screen covered them at its start.
    for notice in &notices {
        crate::ui::warn("", notice);
    }
    // After the tool has exited: until then the sandbox runs this very file.
    daily_update_check(&host_key).await;
    std::process::exit(code);
}

/// Every origin of the gateway: where its API is, and where its models and
/// MCP servers are.
pub(crate) fn gateway_origins(host_key: &str, proxy_origins: &[String]) -> Vec<String> {
    let own = host_key.split('#').next().unwrap_or(host_key).to_string();
    std::iter::once(own).chain(proxy_origins.iter().cloned()).collect()
}

/// The gateway (`sk-`) key a client's config embeds: what a run key stands in
/// for.
#[derive(Clone)]
struct ParentKey {
    /// The workspace and the key's id; `None` where no workspace is recorded,
    /// and the key can have no run key.
    named: Option<(uuid::Uuid, uuid::Uuid)>,
    plaintext: String,
    /// The launched client's own. Not, where it runs on the developer's own
    /// provider key and only a tool it may start holds a gateway key: the
    /// client's variables are then left alone.
    own: bool,
    /// Whether the client's models come from the gateway, not only its MCP
    /// servers.
    models: bool,
}

impl ParentKey {
    fn of(ws: &crate::state::WorkspaceManifest, client: &ManagedClient) -> Option<Self> {
        // A client written with an out-of-band key (`STREAMSCOPE_GATEWAY_KEY`)
        // records no id. `external_key_sha256` says nothing of this client: it
        // is the workspace's, set by whichever tool was written last.
        let key = ws.keys.get(&client.key_id?).filter(|k| !k.forward_auth)?;
        let named = ws.workspace_id.map(|w| (w, key.id));
        Some(Self { named, plaintext: key.plaintext.clone(), own: true, models: client.provider_id.is_some() })
    }

    /// The key a run of `client` stands in for: the client's, else that of a
    /// tool it may start (`tools`, by client id), which asks the run for it.
    fn of_run(ws: &crate::state::WorkspaceManifest, client: &ManagedClient, tools: &[sandbox::ToolClient]) -> Option<Self> {
        Self::of(ws, client).or_else(|| {
            ws.clients
                .iter()
                .filter(|c| tools.iter().any(|t| t.client_id == c.client_id))
                .find_map(|c| Self::of(ws, c))
                .map(|key| Self { own: false, ..key })
        })
    }
}

/// The key of `client`'s config, for `ssai run-key` outside a run. Refused
/// here too where the workspace enforces: a client may retry a refusal of the
/// gateway's for minutes before it says anything, and it shows this one at once.
pub(crate) async fn key_outside_a_run(client: &str, workspace: Option<uuid::Uuid>) -> Result<String> {
    let mut scopes = vec![resolve_scope(None, false, false)?];
    if !matches!(scopes[0], ManifestScope::Global) {
        scopes.push(ManifestScope::Global);
    } else if let Some(left) = crate::places::still_keyed_in_home() {
        // Last: tools set up again globally are on their new key.
        scopes.push(left.scope);
    }
    // One provisioned on a pass-through key holds none to give: the config
    // that asks is another scope's.
    let (mut found, mut keyless) = (None, false);
    for scope in scopes {
        let manifest = Manifest::load_whoever_wrote(&Paths::for_scope(&scope)?)?;
        found = manifest
            .hosts
            .iter()
            .filter(|(_, ws)| workspace.is_none() || ws.workspace_id == workspace)
            .find_map(|(host_key, ws)| {
                let named = clients_named(&ws.clients, client);
                keyless |= !named.is_empty();
                let key = named.into_iter().find_map(|c| ParentKey::of(ws, c))?;
                let source = AccessSource {
                    host_key: host_key.clone(),
                    workspace_id: ws.workspace_id,
                    named: None,
                    session: Default::default(),
                };
                Some((key, source))
            });
        if found.is_some() {
            break;
        }
    }
    let (key, source) = found.with_context(|| {
        if keyless {
            format!("{client} holds no gateway key — run: ssai sync")
        } else {
            format!("{client} isn't provisioned here any more, so ssai holds no key for it — run: ssai provision")
        }
    })?;
    if enforced_now(&source).await {
        bail!("your administrator only accepts requests from the sandbox: start this tool with `ssai run {client}`");
    }
    Ok(key.plaintext)
}

/// Whether the workspace refuses a request from outside the sandbox. Asked of
/// the gateway unless a fresh record says the mode is off, since a client may
/// ask for its key at every request: an enforcement started since is then the
/// gateway's to tell, which refuses the request itself. Where it cannot be asked, the record
/// decides while it is fresh, then the gateway does, on the request itself.
async fn enforced_now(source: &AccessSource) -> bool {
    let fresh = source
        .recorded()
        .filter(|r| record_is_fresh(r.fetched_at, chrono::Utc::now()))
        .map(|r| r.access.sandbox.settings.requirement);
    if fresh == Some(Requirement::Off) {
        return false;
    }
    // Not recorded: a client may run several of these at once.
    let now = ask_access(source).await.ok().map(|a| a.sandbox.settings.requirement);
    now.or(fresh) == Some(Requirement::Enforce)
}

/// The clients `name` stands for in a config's key command: the one of that
/// id, then those of the same program, whose profile an administrator made
/// from that one.
fn clients_named<'a>(clients: &'a [ManagedClient], name: &str) -> Vec<&'a ManagedClient> {
    let agent = crate::run_keys::agent(name);
    let same_program =
        |c: &&ManagedClient| !agent.is_empty() && c.launch_command.as_deref().is_some_and(|l| crate::run_keys::agent(l) == agent);
    let by_id = clients.iter().filter(|c| c.client_id == name);
    by_id.chain(clients.iter().filter(|c| c.client_id != name).filter(same_program)).collect()
}

/// A client of the run whose config holds a gateway key: its program, and the
/// files it was provisioned with.
struct KeyReader<'a> {
    agent: &'a str,
    files: &'a [PathBuf],
}

impl KeyReader<'_> {
    /// Whether the client's models are asked with the run's key: its config
    /// asks `ssai run-key` or reads the key's variable, or it reads a variable
    /// that wins over the config. A config written before run keys has none of
    /// these and sends the key it holds. (`SSAI_MCP_AUTH`, Codex's, is for its
    /// MCP servers alone.)
    fn sends_the_run_key(&self) -> bool {
        !crate::run_keys::model_variables(self.agent, "").is_empty()
            || self.names(crate::run_keys::COMMAND)
            || self.names(crate::run_keys::KEY_VAR)
    }

    /// Whether one of its files names `word`.
    fn names(&self, word: &str) -> bool {
        self.files.iter().any(|f| std::fs::read_to_string(f).is_ok_and(|text| text.contains(word)))
    }
}

/// The run's keys, where the workspace asks for a sandboxed run; the variables
/// a client without a key command reads are added to `env`.
///
/// Under `observe` a run that cannot have one starts all the same, on the key
/// in the client's config, and its requests are marked. Under `enforce` the
/// gateway would refuse every one of them, so the run stops here. `notices`
/// receives what the developer must know of the run's requests.
#[expect(clippy::too_many_arguments)]
async fn run_keys(
    parent: Option<ParentKey>,
    command: &str,
    readers: &[KeyReader<'_>],
    host_key: &str,
    access: Option<&ClientAccess>,
    tier: sandbox::Tier,
    env: &mut Vec<(String, String)>,
    notices: &mut Vec<String>,
) -> Result<Option<std::sync::Arc<crate::run_keys::RunKeys>>> {
    let requirement = access.map_or(Requirement::Off, |a| a.sandbox.settings.requirement);
    let sandbox = match tier {
        sandbox::Tier::Native => "native",
        sandbox::Tier::Docker => "docker",
        // Not a sandbox: such a run has no sandbox to state.
        sandbox::Tier::Off | sandbox::Tier::Learn => return Ok(None),
    };
    let Some(parent) = parent else { return Ok(None) };
    let workspace = parent.named.map(|(w, _)| w);
    // The run goes on with the key its client's config stands for, given only
    // where a config asks for it: one written while the workspace enforced may
    // hold no key beside it, and any other run is as it is without run keys —
    // the developer's lasting key is not in its environment.
    let on_parent = |env: &mut Vec<(String, String)>| {
        let asked: Vec<_> = readers
            .iter()
            .flat_map(|r| {
                let vars = crate::run_keys::gateway_variables(r.agent, &parent.plaintext);
                // One that asks for the key is in use either way: a tool beside it
                // may take the variable where it cannot ask.
                vars.into_iter().filter(|(name, _)| r.names(name) || r.names(crate::run_keys::COMMAND))
            })
            .collect();
        if requirement == Requirement::Off && asked.is_empty() && !readers.iter().any(|r| r.names(crate::run_keys::COMMAND)) {
            return Ok(None);
        }
        before_the_runs_own(env, asked);
        let keys = crate::run_keys::RunKeys::parent(parent.plaintext.clone(), workspace);
        env.push((crate::run_keys::IN_RUN.to_string(), keys.secret().to_string()));
        Ok(Some(keys))
    };
    // A CI job runs as a service account, which is never asked.
    let ci = std::env::var("STREAMSCOPE_AK").is_ok_and(|v| !v.is_empty());
    let Some((workspace_id, key_id)) = parent.named.filter(|_| requirement != Requirement::Off && !ci) else {
        return on_parent(env);
    };
    let identity = crate::run_keys::RunIdentity {
        host_key: host_key.to_string(),
        workspace_id,
        key_id,
        run_id: uuid::Uuid::new_v4(),
        sandbox,
    };
    let started = async {
        let keys = match crate::run_keys::RunKeys::start(identity.clone()).await {
            Err(e) if needs_sign_in(&e) && crate::ui::styled_prompts() => {
                crate::ui::ssai(format_args!("this workspace asks you to sign in again"));
                // Nothing is refused while it only observes, so nothing waits
                // on the sign-in either.
                if requirement == Requirement::Observe {
                    if !super::session::confirm("Sign in now? (No: start the tool without)")? {
                        return Err(e);
                    }
                    tokio::time::timeout(SIGN_IN_WAIT, sign_in_again(host_key)).await.context("the sign-in was not completed")??;
                } else {
                    sign_in_again(host_key).await?;
                }
                crate::run_keys::RunKeys::start(identity).await?
            }
            started => started?,
        };
        let variables = |key: &str| -> Vec<(String, String)> {
            let mut vars: Vec<_> = readers.iter().flat_map(|r| crate::run_keys::gateway_variables(r.agent, key)).collect();
            if parent.own && parent.models {
                vars.extend(crate::run_keys::model_variables(command, key));
            }
            vars
        };
        // Asked only for a client that reads one.
        if !variables("").is_empty() {
            let key = keys.for_variable().await?;
            before_the_runs_own(env, variables(&key));
        }
        env.push((crate::run_keys::IN_RUN.to_string(), keys.secret().to_string()));
        anyhow::Ok(keys)
    }
    .await;
    match started {
        Ok(keys) => {
            if parent.own && parent.models && !readers.first().is_none_or(KeyReader::sends_the_run_key) {
                notices.push(format!(
                    "{command}'s configuration is from before this workspace asked for a sandboxed run: its requests are \
                     {}. Set it up again: ssai sync",
                    marked_or_refused(requirement)
                ));
            }
            Ok(Some(keys))
        }
        // The client itself would be refused every request. One on the
        // developer's own provider key is not: only its tool is.
        Err(e) if requirement == Requirement::Enforce && parent.own => {
            Err(e.context("this workspace only accepts requests from a sandboxed run, and this run could not get its key"))
        }
        Err(e) => {
            let whose = if parent.own { "its requests" } else { "the requests of the tools it starts" };
            notices.push(format!("this run has no key of its own ({e:#}): {whose} are {}", marked_or_refused(requirement)));
            on_parent(env)
        }
    }
}

/// What becomes of a request without a run's key, for a sentence to end on.
fn marked_or_refused(requirement: Requirement) -> &'static str {
    match requirement {
        Requirement::Enforce => "refused by the gateway",
        _ => "recorded without a confirmed sandbox",
    }
}

/// Put `vars` before everything the run already sets: of two values the last
/// wins, so an `-e` of the developer's keeps the one it names.
fn before_the_runs_own(env: &mut Vec<(String, String)>, vars: Vec<(String, String)>) {
    env.splice(0..0, vars);
}

/// Whether signing in again is what gets a run its key.
fn needs_sign_in(e: &anyhow::Error) -> bool {
    e.downcast_ref::<crate::AuthRequired>().is_some() || crate::api::error_code(e) == Some("sign_in_too_old")
}

/// How long a run waits for a sign-in it can do without.
const SIGN_IN_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

/// Sign in again to the gateway `host_key` names. Told on stderr: stdout is
/// the tool's.
async fn sign_in_again(host_key: &str) -> Result<()> {
    let hosts = crate::state::HostsFile::load()?;
    // No entry after a logout: the key itself names the gateway.
    let device = hosts.hosts.get(host_key).and_then(|e| e.device_name.clone());
    super::login::sign_in(Some(portal_of(host_key)?), false, false, device, super::login::Tell::Stderr, super::login::Account::TheSame)
        .await
        .context("the sign-in did not complete")
}

/// The portal a host key (`origin#slug`) names.
fn portal_of(host_key: &str) -> Result<String> {
    let (origin, slug) = host_key.rsplit_once('#').with_context(|| format!("not a gateway: {host_key}"))?;
    Ok(format!("{origin}/portal/t/{slug}"))
}

/// The new-version check `sync` makes once a day (the notice, or the update
/// where the administrator's profile says so), made once the tool has
/// exited, so a member who only runs tools stays current too; the next run
/// starts the new build. Signed in only, for the exact login the tool was
/// provisioned with (a CI job keeps its CLI current through `sync` and
/// `provision`), and only when nothing checked that day. The attempt is
/// recorded before anything is asked — a session refresh included — so an
/// unreachable gateway delays at most one run's exit; an attempt that failed
/// counts as the day's check, and the next day tries again. Once the session
/// is open the check is bounded by [`UPDATE_CHECK_TIMEOUT`]; the session opens
/// outside it (a token rotation cut short would end the sign-in), so a stalled
/// gateway can hold the exit for the refresh's own request timeout on top. A gateway
/// refusing this CLI is left to the next `sync` or `provision`, as at launch.
/// Best effort: never fails the run.
async fn daily_update_check(host_key: &str) {
    if std::env::var("STREAMSCOPE_AK").is_ok_and(|v| !v.is_empty()) {
        return;
    }
    let Some(origin) = crate::state::HostsFile::load().ok().and_then(|h| h.hosts.get(host_key).map(|e| e.api_origin.clone()))
    else {
        return;
    };
    let stamps = crate::state::UpdateCheckFile::load();
    if super::update::checked_today(&stamps, &origin, host_key) {
        return;
    }
    // An attempt that cannot be recorded is not made: it would be made again
    // on every run.
    if super::update::save_own(&stamps, &origin, host_key, false, Some(chrono::Utc::now())).is_err() {
        return;
    }
    crate::ui::detail("", "checking for a newer ssai…");
    let Ok(session) = super::session::open(Some(host_key)).await else { return };
    // The login may have gone since (a logout elsewhere): never another one's.
    if session.key != host_key {
        return;
    }
    // A refusal (the only error) is left as it is.
    let _ = tokio::time::timeout(UPDATE_CHECK_TIMEOUT, super::sync::update_notice(&session.api, &session.key, false, true)).await;
}

/// How long the check after a run may keep the terminal: an update's download
/// included.
const UPDATE_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

/// A resolved client to launch: the binary, its egress allowlist, the
/// directory confined read-write, and what its provisioned config hands it.
struct ResolvedClient {
    /// The gateway key its config embeds. `None`: a pass-through key, or none.
    run_key_parent: Option<ParentKey>,
    /// An OpenCode client's provisioned main config, whatever it registers.
    opencode_config: Option<PathBuf>,
    client_id: String,
    command: String,
    proxy_origins: Vec<String>,
    /// The gateway (`origin#slug`) and workspace the client is provisioned
    /// for.
    host_key: String,
    workspace_id: Option<uuid::Uuid>,
    /// The project root inside a provisioned project, else the current dir.
    confine_root: PathBuf,
    /// The directory holding the client's main config, when the client was
    /// provisioned into this project.
    project_config_dir: Option<PathBuf>,
    /// An OpenCode client's gateway, for its launch to be judged: by `ssai run`
    /// itself, or under the docker tier by the agent in the container.
    opencode: Option<sandbox::OpencodeLaunch>,
    /// A globally provisioned client's files (under the home), with their
    /// records.
    home_files: Vec<sandbox::HomeFile>,
    /// Every file the client was provisioned with, either scope.
    client_files: Vec<PathBuf>,
    /// The clients of the same global manifest and workspace it may run as tools.
    tool_clients: Vec<sandbox::ToolClient>,
    /// Those of them this ssai has no profile row for, by client id.
    unknown_tools: Vec<String>,
    /// Whether it was provisioned on a sign-in pass-through
    /// ([`ManagedClient::sign_in`]).
    sign_in: bool,
    /// The gateway's MCP servers the run gives it ([`ManagedClient::run_mcp`]).
    run_mcp: streamscope_client_templates::run_mcp::Servers,
}

/// Resolve `client` against the project manifest first, then the GLOBAL manifest.
///
/// Home-scoped clients (codex, goose, …) have no project-local config form, so
/// `provision --local` skips them unless they are named, and they are then
/// written globally — they only ever appear in the global manifest. Falling
/// back to it here is what makes `ssai run` work for them. A
/// project-provisioned client keeps the project as its confinement root; a
/// global one confines to the current directory — never the home folder
/// ([`crate::places::check`]).
fn resolve_client(client: &str, host: Option<&str>) -> Result<ResolvedClient> {
    let scope = resolve_scope(None, false, false)?;
    // Both manifest scopes feed `confine_root` into the sandbox's `(subpath …)`
    // / Landlock allowlist, which match on the resolved real path — see
    // `resolve_real_root`. Apply to BOTH project (local) and global (home)
    // modes so a manifest `root` recorded through a symlink, or a cwd reached
    // via one, lands on the same canonical path the kernel sees.
    let confine_root = match &scope {
        ManifestScope::Project(root) => resolve_real_root(root.clone())
            .with_context(|| format!(
                "the project root `{}` no longer resolves on disk — re-cd into the project from its \
                 current location, or run `ssai provision --local` to re-record it",
                root.display(),
            ))?,
        ManifestScope::Global => cwd_or_friendly_error().and_then(resolve_real_root)?,
    };
    // Before any sandbox is chosen or any gateway asked: no sandbox, and no
    // run without one, has the home folder as its project.
    crate::places::check(&confine_root)?;

    // Project manifest first (when inside a provisioned project), then global
    // — read only when the project does not resolve the client, so a global
    // record this version cannot read stops only a run that needs it.
    let mut scopes: Vec<(bool, ManifestScope)> = Vec::new();
    if matches!(scope, ManifestScope::Project(_)) {
        scopes.push((true, scope.clone()));
    }
    scopes.push((false, ManifestScope::Global));
    let mut manifests: Vec<(bool, crate::state::Manifest)> = Vec::new();

    let mut provisioned: Vec<String> = Vec::new();
    for (is_project, manifest_scope) in scopes {
        manifests.push((is_project, crate::state::Manifest::load(&Paths::for_scope(&manifest_scope)?)?));
        let (is_project, manifest) = manifests.last().expect("just pushed");
        provisioned.extend(provisioned_ids(manifest, host));
        let Some((host_key, ws, managed)) = select_client(manifest, host, client)? else {
            continue;
        };
        let Some(command) = managed.launch_command.clone() else {
            bail!(
                "{0} is an editor or a desktop app, which `ssai run` cannot start: open it as usual. It then works \
                 outside the sandbox — if your workspace asks for the sandbox, the gateway refuses it. `ssai status` \
                 lists the tools set up on this machine",
                managed.client_id
            );
        };
        if ws.proxy_origins.is_empty() {
            bail!(
                "{} has no gateway proxy origin recorded — re-run: ssai sync",
                managed.client_id
            );
        }
        let project_config_dir = if *is_project {
            config_dir_of(managed, &confine_root)
        } else {
            None
        };
        let files = provisioned_files(managed, is_project.then_some(confine_root.as_path()));
        let (tool_clients, unknown_tools) = tool_clients_of(ws, managed, *is_project);
        return Ok(ResolvedClient {
            run_key_parent: ParentKey::of_run(ws, managed, &tool_clients),
            opencode_config: (crate::run_keys::agent(managed.launch_command.as_deref().unwrap_or_default()) == "opencode")
                .then(|| crate::state::expand_tilde(&managed.files.first()?.path).ok())
                .flatten(),
            sign_in: managed.sign_in,
            // A project's record is a file its tools may write: never read from it.
            run_mcp: if *is_project { Default::default() } else { super::given_mcp::for_run(managed, ws, host_key) },
            client_id: managed.client_id.clone(),
            command,
            proxy_origins: ws.proxy_origins.clone(),
            host_key: host_key.clone(),
            workspace_id: ws.workspace_id,
            confine_root,
            project_config_dir,
            opencode: crate::opencode_global::gateway_of(managed).map(|(provider, config)| sandbox::OpencodeLaunch {
                provider,
                config: crate::opencode_global::canonical(&config),
                global: !*is_project,
            }),
            // A global client's config lives under the home, which the
            // docker tier does not mount: it mounts these files instead.
            home_files: if *is_project { Vec::new() } else { home_files_of(managed) },
            client_files: files,
            tool_clients,
            unknown_tools,
        });
    }
    // A `--host` naming no provisioned gateway at all is the thing to fix.
    if let Some(sel) = host
        && manifests.iter().all(|(_, m)| host_entries(m, Some(sel)).is_empty())
    {
        bail!("no provisioned gateway matches --host {sel:?} — `ssai status` lists them");
    }
    bail!(
        "{client:?} isn't provisioned here (checked this project and your global config) — \
         provisioned: {}.\n\
         Provision it first: ssai provision [--local] --client {client}",
        if provisioned.is_empty() { "none".to_string() } else { provisioned.join(", ") }
    )
}

/// The project's `sandbox.json` keys every tier reads. A file that does not
/// read refuses the run, unless the run names its network profile
/// (`lenient`, `--network`): it then reads as no forward and no container,
/// said once — as `--network` has always got a run past the file.
fn project_keys(root: &Path, lenient: bool) -> Result<super::project_network::ProjectSandbox> {
    match super::project_network::project_sandbox(root) {
        Err(e) if lenient => {
            crate::say!(warn, "{e:#} — this run names its network profile, so it reads no `forward` and no container from the file");
            Ok(Default::default())
        }
        read => read,
    }
}

/// What `auto` reads for a run confined to `root`, its project's file read
/// as `keys`, in a workspace whose `docker_tier` is `docker_tier`. Off Linux
/// nothing is read: the docker sandbox does not run there.
pub(crate) fn auto_facts(
    root: &Path,
    keys: &super::project_network::ProjectSandbox,
    docker_tier: bool,
) -> Result<sandbox::AutoFacts> {
    #[cfg(target_os = "linux")]
    {
        let declares_container = keys.declares_container;
        Ok(sandbox::AutoFacts {
            linux: true,
            declares_container,
            docker_record: declares_container && sandbox::docker_record(root)?,
            docker_tier,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, keys);
        Ok(sandbox::AutoFacts { linux: false, declares_container: false, docker_record: false, docker_tier })
    }
}

/// Whether rootless Podman is usable here, for `auto`.
pub(crate) fn podman_usable() -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        sandbox::podman_usable()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("the docker sandbox runs on Linux only".to_string())
    }
}

/// What `ssai sandbox prepare` prepares for `client`, resolved as `run`
/// resolves it (`host` as `--host`): the root the run confines to, the
/// launch command, and the default image the client's workspace sets — used
/// when the root's `sandbox.json` names no image, or there is none.
pub(crate) async fn sandbox_target(
    client: &str,
    host: Option<&str>,
) -> Result<(PathBuf, String, Option<streamscope_client_templates::sandbox_image::DefaultImage>)> {
    let resolved = resolve_client(client, host)?;
    let default_image = current_access(&resolved.access_source(host)).await?.and_then(|a| a.sandbox.settings.default_image);
    Ok((resolved.confine_root.clone(), resolved.command.clone(), default_image))
}

/// The gateway and workspace whose offer a run asks for.
struct AccessSource {
    host_key: String,
    workspace_id: Option<uuid::Uuid>,
    /// The command's `--host`, when given.
    named: Option<String>,
    /// The session the gateway answered on, once it was asked: what is told
    /// it after that opens none, which could rotate the sign-in.
    session: std::sync::OnceLock<crate::api::ApiClient>,
}

impl AccessSource {
    /// What it was last answered to offer.
    fn recorded(&self) -> Option<crate::state::ClientAccessRecord> {
        crate::state::recorded_access(&self.host_key, self.workspace_id?)
    }
}

impl ResolvedClient {
    fn access_source(&self, host: Option<&str>) -> AccessSource {
        AccessSource {
            host_key: self.host_key.clone(),
            workspace_id: self.workspace_id,
            named: host.map(String::from),
            session: Default::default(),
        }
    }
}

/// What the client's workspace offers, asked of the gateway each time and
/// recorded: an administrator may have changed it a moment ago, and a run on
/// the old answer would be marked, or refused, for all it lasts. The record
/// when the gateway cannot be asked, with a warning. `None`: never recorded
/// and not answered. An error only for a gateway that answered that this CLI
/// is too old for it: such a CLI may not know a requirement the workspace now
/// has, so it updates before it runs anything.
async fn current_access(resolved: &AccessSource) -> Result<Option<ClientAccess>> {
    match refresh_access(resolved).await {
        Ok(access) => Ok(Some(access)),
        Err(e) if e.chain().any(|c| c.is::<crate::UpgradeRequired>()) => Err(e),
        Err(e) => {
            let recorded = resolved.recorded();
            match &recorded {
                Some(r) => crate::ui::warn("", format_args!(
                    "could not ask the gateway what this workspace offers ({e:#}) — using the answer of {}",
                    r.fetched_at.format("%Y-%m-%d %H:%M UTC")
                )),
                None => crate::ui::warn("", format_args!(
                    "could not ask the gateway what this workspace offers ({e:#}) — the sandbox reaches the \
                     gateway only"
                )),
            }
            Ok(recorded.map(|r| r.access))
        }
    }
}

/// True when a record fetched at `fetched_at` is younger than
/// [`ACCESS_MAX_AGE_MINUTES`]. A time ahead of the clock is never fresh: it
/// would never age.
fn record_is_fresh(fetched_at: chrono::DateTime<chrono::Utc>, now: chrono::DateTime<chrono::Utc>) -> bool {
    let age = now - fetched_at;
    age >= chrono::Duration::zero() && age < chrono::Duration::minutes(ACCESS_MAX_AGE_MINUTES)
}

/// The first of the job's URLs that is at the origin of the manifest's
/// gateway `host_key` (`origin#slug`).
fn named_by_the_job(host_key: &str, urls: [Option<String>; 2]) -> Option<String> {
    let (recorded, _) = host_key.rsplit_once('#')?;
    urls.into_iter().flatten().find(|url| crate::oauth::parse_portal_url(url).is_ok_and(|(origin, _)| origin == recorded))
}

/// The workspace, and a session on its gateway.
async fn open_api(resolved: &AccessSource) -> Result<(uuid::Uuid, crate::api::ApiClient)> {
    let workspace_id = resolved.workspace_id.context("no workspace is recorded — re-run: ssai sync")?;
    // An automation key goes to the gateway the job names, never to one that
    // only a project's file names; and by the job's own URL, whose tenant part
    // is what finds the API where it is on another host.
    let selector = if crate::state::in_ci() {
        named_by_the_job(&resolved.host_key, [std::env::var("STREAMSCOPE_URL").ok(), resolved.named.clone()]).with_context(|| {
            format!(
                "neither STREAMSCOPE_URL nor --host is a URL of {}, the gateway recorded here, so STREAMSCOPE_AK is not sent there",
                resolved.host_key
            )
        })?
    } else {
        resolved.host_key.clone()
    };
    let session = super::session::open(Some(&selector)).await?;
    Ok((workspace_id, session.api))
}

/// Ask the gateway what the workspace offers.
async fn ask_access(resolved: &AccessSource) -> Result<ClientAccess> {
    // The session opens outside the timeout: it may rotate the refresh token,
    // and an answer dropped after the rotation would retire the login.
    let (workspace_id, api) = open_api(resolved).await?;
    let access = tokio::time::timeout(ACCESS_TIMEOUT, api.client_access(workspace_id)).await.context("the gateway did not answer")??;
    let _ = resolved.session.set(api);
    Ok(access)
}

/// [`ask_access`], and record the answer.
async fn refresh_access(resolved: &AccessSource) -> Result<ClientAccess> {
    let access = ask_access(resolved).await?;
    if let Some(workspace) = resolved.workspace_id
        && let Err(e) = crate::state::record_access(&resolved.host_key, workspace, access.clone())
    {
        crate::ui::warn("", format_args!("what this workspace offers could not be recorded ({e:#}) — this run uses the gateway's answer"));
    }
    Ok(access)
}

/// The destinations a run may reach, and the banner's name for them: none
/// applied off the sandbox; the gateway alone for a learn run — its
/// filesystem is left open, so its egress stays pinned to the gateway, as its
/// banner says; the chosen network profile otherwise. `chosen` reads it, and
/// is called only for a run that applies it.
fn run_destinations(
    choice: SandboxChoice,
    chosen: impl FnOnce() -> Result<Chosen>,
) -> Result<Chosen> {
    Ok(match choice {
        SandboxChoice::Off => (Policy::default(), String::new(), None),
        SandboxChoice::Learn => (Policy::default(), "the gateway-only network profile".to_string(), None),
        _ => chosen()?,
    })
}

/// A run's network profile: its policy, the banner's name for it, and its
/// name when it is one of the developer's own.
type Chosen = (Policy, String, Option<String>);

/// The gateway (`--host`, when several are provisioned) and what its
/// workspace offers, for `ssai network`: from the project's manifest, else
/// the global one; asked again when the record is stale, as `ssai run` does.
/// With them, the gateway's origins a run always reaches.
pub(crate) async fn access_for_host(host: Option<&str>) -> Result<(String, ClientAccess, Vec<String>)> {
    let (source, access, origins, _) = source_for_host(host).await?;
    Ok((source.host_key, access, origins))
}

/// The workspace a command speaks for, found as [`access_for_host`] does.
pub(crate) struct WorkspaceTarget {
    source: AccessSource,
    pub host_key: String,
    pub workspace_id: uuid::Uuid,
    /// The record of set-up tools that names it.
    pub manifest: PathBuf,
    pub access: ClientAccess,
    pub proxy_origins: Vec<String>,
}

/// What the workspace offers now, for a command that shows it or changes what
/// the developer has of it: the gateway is asked each time.
pub(crate) async fn workspace_target(host: Option<&str>) -> Result<WorkspaceTarget> {
    let (source, access, proxy_origins, manifest) = source_for_host(host).await?;
    let workspace_id = source.workspace_id.context("no workspace is recorded — re-run: ssai sync")?;
    Ok(WorkspaceTarget { host_key: source.host_key.clone(), source, workspace_id, manifest, access, proxy_origins })
}

impl WorkspaceTarget {
    pub(crate) async fn open(&self) -> Result<crate::api::ApiClient> {
        Ok(open_api(&self.source).await?.1)
    }
}

async fn source_for_host(host: Option<&str>) -> Result<(AccessSource, ClientAccess, Vec<String>, PathBuf)> {
    let scope = resolve_scope(None, false, false)?;
    let mut scopes = Vec::new();
    if matches!(scope, ManifestScope::Project(_)) {
        scopes.push(scope);
    }
    scopes.push(ManifestScope::Global);
    for manifest_scope in scopes {
        let paths = Paths::for_scope(&manifest_scope)?;
        let manifest = Manifest::load(&paths)?;
        let entries = host_entries(&manifest, host);
        let (host_key, ws) = match entries.as_slice() {
            [] => continue,
            [one] => *one,
            several => bail!(
                "several gateways are provisioned here — pick one with --host: {}",
                several.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")
            ),
        };
        let source = AccessSource {
            host_key: host_key.clone(),
            workspace_id: ws.workspace_id,
            named: host.map(String::from),
            session: Default::default(),
        };
        let access = current_access(&source).await?.context(
            "what this workspace offers is not recorded, and the gateway did not answer — run: ssai sync",
        )?;
        return Ok((source, access, ws.proxy_origins.clone(), paths.manifest()));
    }
    bail!("no provisioned gateway here{} — `ssai status` lists them", host.map(|h| format!(" matches --host {h:?}")).unwrap_or_default())
}

/// The files `managed` was provisioned with, as canonical paths on disk (a
/// file not there yet as written): a record's `~/…` expanded as every reader
/// of it expands it. A project's record (`project_root`, canonical) keeps only
/// files inside the project: a project's manifest can come with the
/// repository, and a sandbox grants these files to the client.
fn provisioned_files(managed: &ManagedClient, project_root: Option<&Path>) -> Vec<PathBuf> {
    managed
        .files
        .iter()
        .filter_map(|f| {
            let path = crate::state::expand_tilde(&f.path).ok()?;
            let Some(root) = project_root else { return Some(dunce::canonicalize(&path).unwrap_or(path)) };
            let real = dunce::canonicalize(&path).ok()?;
            (real != root && real.starts_with(root)).then_some(real)
        })
        .collect()
}

/// A global record's files with what each holds of the gateway's, at their
/// canonical place on disk (a file not there yet as written).
fn home_files_of(managed: &ManagedClient) -> Vec<sandbox::HomeFile> {
    managed
        .files
        .iter()
        .filter_map(|f| {
            let path = crate::state::expand_tilde(&f.path).ok()?;
            Some(sandbox::HomeFile {
                path: dunce::canonicalize(&path).unwrap_or(path),
                named: f.path.clone(),
                format: crate::commands::provision::recorded_format(&f.format).map(|(format, _)| format),
                owned: f.owned.clone(),
            })
        })
        .collect()
}

/// The clients of `ws` — the launched client's own manifest and workspace,
/// never the other manifest, which may name another gateway or workspace —
/// other than `launched` whose template is `usable_as_tool`, each with the
/// files it was provisioned with; and, by client id, those flagged that the
/// sandbox has no profile row for (the run names them; nothing reaches
/// them). None from a project's record (`in_project`): it can come with the
/// project's sources, and a tool's grant is its profile row's state
/// folders, wherever its files are.
fn tool_clients_of(ws: &WorkspaceManifest, launched: &ManagedClient, in_project: bool) -> (Vec<sandbox::ToolClient>, Vec<String>) {
    let (mut tools, mut unknown) = (Vec::new(), Vec::new());
    if in_project {
        return (tools, unknown);
    }
    for c in ws.clients.iter().filter(|c| c.usable_as_tool && c.client_id != launched.client_id) {
        let profile = c
            .launch_command
            .as_deref()
            .and_then(sandbox::profiles::agent_for)
            .or_else(|| sandbox::profiles::agent_for(&c.client_id));
        match profile {
            Some(profile) => tools.push(sandbox::ToolClient {
                client_id: c.client_id.clone(),
                sign_in: c.sign_in,
                profile,
                files: provisioned_files(c, None),
                home_files: home_files_of(c),
            }),
            None => unknown.push(c.client_id.clone()),
        }
    }
    (tools, unknown)
}

/// The project config dir `dir` as the user config dir of `command args`
/// (its `config_dir_env`), and the client args to launch with.
///
/// OpenCode keeps its service config — the background server's password —
/// in its user config dir, so no invocation that has the project's dir may
/// start or reach its background server:
/// - one that manages that server (the engine's `machine_paths`: `service`,
///   `serve --service`, `pair`, `machine`, …) keeps the account's own dir;
/// - a command a server answers (the engine's `attach_paths`) is attached to
///   the sandbox's engine (native and learn tiers), else given
///   `--standalone`, OpenCode's private server for that one command, which
///   reads and writes no service config (`--sandbox off`, `docker`). With
///   `ui` the sandbox's engine is the run, on every tier: no argument;
/// - any other (`acp`, which starts a private server of its own, `plugin
///   add`, `mcp add`, a plain `serve`, one naming its own server) has the
///   project's dir, so what it writes is what the sessions read.
fn project_config_launch(
    command: &str,
    args: &[String],
    tier: sandbox::Tier,
    ui: bool,
    dir: Option<&Path>,
) -> (Option<(String, String)>, Vec<String>) {
    let agent = sandbox::profiles::agent_for(command);
    let (Some(dir), Some(var)) = (dir, agent.and_then(|a| a.config_dir_env)) else {
        return (None, args.to_vec());
    };
    let env = Some((var.to_string(), dir.to_string_lossy().into_owned()));
    let Some(engine) = agent.and_then(|a| a.engine) else {
        return (env, args.to_vec());
    };
    if engine.touches_machine_state(args) {
        return (None, args.to_vec());
    }
    let Some(at) = engine.attach_at(args) else {
        return (env, args.to_vec());
    };
    let mut args = args.to_vec();
    let served_by_the_sandbox = ui || matches!(tier, sandbox::Tier::Native | sandbox::Tier::Learn);
    let private = |a: &String| engine.private_flags.contains(&a.split('=').next().unwrap_or(a));
    let before_dash = &args[..args.iter().position(|a| a == "--").unwrap_or(args.len())];
    if !served_by_the_sandbox && !before_dash.iter().any(private) {
        args.splice(at..at, engine.private_flags.iter().map(|f| f.to_string()));
    }
    (env, args)
}

/// The user config dir `run` hands `managed` in the project at `project_root`
/// ([`sandbox::profiles::project_config_dir`] of its main config).
fn config_dir_of(managed: &ManagedClient, project_root: &Path) -> Option<PathBuf> {
    sandbox::profiles::project_config_dir(Path::new(&managed.files.first()?.path), project_root)
}

/// Resolve `p` to its canonical real path. Load-bearing on macOS: Seatbelt's
/// `(subpath …)` matches the resolved path (`/private/var/folders/…`, not the
/// `/var/folders/…` alias), so a project under `/tmp` or a symlinked checkout
/// would silently misenforce without this. Free win on Linux: Landlock
/// likewise resolves before matching.
fn resolve_real_root(p: PathBuf) -> Result<PathBuf> {
    let p_ref: &Path = &p;
    dunce::canonicalize(p_ref)
        .with_context(|| format!("resolve real path for {}", p.display()))
}

/// The folder `ssai run` confines a sandboxed client to, from `dir` (the
/// current folder when `None`): the provisioned project it is in, else the
/// folder itself (a client provisioned globally confines to where it runs) —
/// spelled real, as the run's root is. `ssai sandbox revoke`, `doctor` and
/// `ssai network` name a project by it.
pub(crate) fn sandbox_root(dir: Option<&Path>) -> Result<PathBuf> {
    root_of_scope(resolve_scope(dir, false, false)?, cwd_or_friendly_error)
}

/// [`sandbox_root`] for the scope `scope`, the current folder from `cwd`. A
/// folder no longer on disk (a project deleted or moved since its grant) is
/// named as recorded, absolute, so its grant can still be taken back.
fn root_of_scope(scope: ManifestScope, cwd: impl FnOnce() -> Result<PathBuf>) -> Result<PathBuf> {
    let folder = match scope {
        ManifestScope::Project(root) => root,
        ManifestScope::Global => cwd()?,
    };
    match resolve_real_root(folder.clone()) {
        Ok(real) => Ok(real),
        Err(_) => Ok(std::path::absolute(&folder)?),
    }
}

/// The current folder, real (a link or a short name followed), as a run
/// starts its client there: where `ssai sandbox exec` starts its command.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn current_folder() -> Result<PathBuf> {
    std::env::current_dir()
        .context("the current folder can't be read — `cd` into a real folder")
        .and_then(resolve_real_root)
}

/// Read the current working directory, attaching the same actionable hint the
/// resolve-real-root call sites use. `std::env::current_dir()` fails when the
/// shell's cwd has been deleted/renamed underneath the process — surface that
/// as the same recoverable error a stale canonicalize produces, not a bare
/// `No such file or directory`.
fn cwd_or_friendly_error() -> Result<PathBuf> {
    std::env::current_dir().context(
        "the current directory can't be read — `cd` into a real path, or pass `--sandbox off` to launch unconfined",
    )
}

/// A COMPLETE trust bundle — (the gateway bundle, or the system store) + each
/// `--ca-file` — so adding a CA augments rather than replaces system/gateway
/// trust (the `SSL_CERT_FILE` footgun).
fn combined_ca_pem(base: Option<&std::path::Path>, extra: &[PathBuf]) -> Result<Vec<u8>> {
    let mut pem = Vec::new();
    // Without a base the bundle would hold the --ca-file roots alone, and every
    // variable pointed at it would drop all other trust: refuse instead.
    let base_pem = match base {
        Some(bp) => std::fs::read(bp).with_context(|| format!("read CA base {}", bp.display()))?,
        None => system_ca_pem()?.context(
            "--ca-file adds to a certificate bundle, and this machine has none the clients read (no system \
             CA bundle, no gateway bundle) — pass the roots another way, e.g. -e NODE_EXTRA_CA_CERTS=<file>",
        )?,
    };
    pem.extend(base_pem);
    pem.push(b'\n');
    for f in extra {
        pem.extend(std::fs::read(f).with_context(|| format!("read --ca-file {}", f.display()))?);
        pem.push(b'\n');
    }
    Ok(pem)
}

/// The OS trust store as PEM: the bundle file, by convention across distros
/// and the BSDs (`None` when there is none); on Windows, the user's and machine's root
/// stores, written out.
#[cfg(not(windows))]
pub(crate) fn system_ca_pem() -> Result<Option<Vec<u8>>> {
    let Some(file) = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/usr/local/share/certs/ca-root-nss.crt",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file()) else {
        return Ok(None);
    };
    Ok(Some(std::fs::read(&file).with_context(|| format!("read CA base {}", file.display()))?))
}

#[cfg(windows)]
pub(crate) fn system_ca_pem() -> Result<Option<Vec<u8>>> {
    use base64::Engine;
    let found = rustls_native_certs::load_native_certs();
    if found.certs.is_empty() {
        return Ok(None);
    }
    let mut pem = String::new();
    for cert in &found.certs {
        let b64 = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    Ok(Some(pem.into_bytes()))
}

/// The provisioned gateways of `manifest` that `--host` (when given) names.
fn host_entries<'a>(
    manifest: &'a crate::state::Manifest,
    host: Option<&str>,
) -> Vec<(&'a String, &'a WorkspaceManifest)> {
    manifest
        .hosts
        .iter()
        .filter(|(_, w)| !w.clients.is_empty())
        .filter(|(k, _)| host.is_none_or(|sel| k.as_str() == sel || k.split('#').next() == Some(sel)))
        .collect()
}

/// Every client id provisioned in `manifest` under the gateways `--host` names.
fn provisioned_ids(manifest: &crate::state::Manifest, host: Option<&str>) -> Vec<String> {
    host_entries(manifest, host)
        .iter()
        .flat_map(|(_, ws)| ws.clients.iter().map(|c| c.client_id.clone()))
        .collect()
}

/// Find `client` (its id or launch command) among the gateways of `manifest`
/// that `--host` names. `Ok(None)` when none of them provisions it, so the
/// caller can look in the next manifest. Provisioned for several, it is an
/// error naming them — never a guess, and never a fall-through to another
/// manifest that would report the client as not provisioned at all.
fn select_client<'a>(
    manifest: &'a crate::state::Manifest,
    host: Option<&str>,
    client: &str,
) -> Result<Option<(&'a String, &'a WorkspaceManifest, &'a ManagedClient)>> {
    let found: Vec<(&String, &WorkspaceManifest, &ManagedClient)> = host_entries(manifest, host)
        .into_iter()
        .filter_map(|(k, ws)| {
            ws.clients
                .iter()
                .find(|c| c.client_id == client || c.launch_command.as_deref() == Some(client))
                .map(|c| (k, ws, c))
        })
        .collect();
    match found.as_slice() {
        [] => Ok(None),
        [(k, ws, c)] => Ok(Some((*k, *ws, *c))),
        several => bail!(
            "{client:?} is provisioned for several gateways here — pick one with --host{}: {}",
            if host.is_some() { " origin#slug" } else { "" },
            several.iter().map(|(k, _, _)| k.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_automation_key_goes_to_the_gateway_the_job_names_alone() {
        let named = |env: Option<&str>, host: Option<&str>| {
            named_by_the_job("https://ai.example.com#acme", [env.map(String::from), host.map(String::from)])
        };
        let (portal, bare) = ("https://ai.example.com/portal/t/acme", "https://ai.example.com");
        assert_eq!(named(Some(portal), Some(bare)).as_deref(), Some(portal), "the URL that names the tenant");
        assert_eq!(named(None, Some(bare)).as_deref(), Some(bare));
        assert_eq!(named(Some("https://other.example"), Some(bare)).as_deref(), Some(bare));
        for other in ["https://evil.example", "https://ai.example.com.evil.example", "http://ai.example.com", "https://ai.example.com:8443", "acme", ""] {
            assert_eq!(named(Some(other), Some(other)), None, "{other}");
        }
        assert_eq!(named(None, None), None);
    }

    #[test]
    fn a_variable_the_developer_sets_wins_over_the_runs_key() {
        let mut env = vec![("OPENAI_API_KEY".to_string(), "mine".to_string())];
        before_the_runs_own(&mut env, crate::run_keys::model_variables("goose", "rk-run"));
        let last = env.iter().rev().find(|(k, _)| k == "OPENAI_API_KEY").map(|(_, v)| v.as_str());
        assert_eq!(last, Some("mine"));
        let mut none = Vec::new();
        before_the_runs_own(&mut none, crate::run_keys::model_variables("goose", "rk-run"));
        assert_eq!(none, [("OPENAI_API_KEY".to_string(), "rk-run".to_string())]);
    }
    /// With the mode off a run is as it is without run keys: the lasting key
    /// is in no variable and nothing answers for it — unless a config, written
    /// while the workspace asked, still names one of them.
    #[tokio::test]
    async fn a_run_nobody_asked_about_is_not_given_the_lasting_key() {
        let dir = std::env::temp_dir().join(format!("ssai-run-key-readers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = async |agent: &str, config: &str| {
            let file = dir.join(format!("{agent}-{}", config.len()));
            std::fs::write(&file, config).unwrap();
            let files = [file];
            let parent = ParentKey { named: None, plaintext: "sk-lasting".into(), own: true, models: true };
            let mut env = Vec::new();
            let readers = [KeyReader { agent, files: &files }];
            let keys = run_keys(Some(parent), agent, &readers, "https://gw.test#t", None, sandbox::Tier::Native, &mut env, &mut Vec::new()).await;
            (keys.unwrap().is_some(), env.into_iter().map(|(k, _)| k).collect::<Vec<_>>())
        };
        assert_eq!(run("codex", "key = \"sk-lasting\"").await, (false, vec![]));
        assert_eq!(run("opencode", "{}").await, (false, vec![]));
        let in_run = crate::run_keys::IN_RUN.to_string();
        assert_eq!(run("codex", "env = \"SSAI_MCP_AUTH\"").await, (true, vec!["SSAI_MCP_AUTH".into(), in_run.clone()]));
        assert_eq!(run("claude", "\"apiKeyHelper\": \"ssai run-key claude-code\"").await, (true, vec![in_run]));
        // Windows hands open-code-review its endpoint from the variable.
        let review = run("ocr", "\"api_key_cmd\": \"ssai run-key open-code-review\"").await;
        assert_eq!(review, (true, vec![crate::run_keys::KEY_VAR.into(), crate::run_keys::IN_RUN.into()]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A config from before run keys sends the key it holds: said for it, and
    /// for no client that gets the run's key some way.
    #[test]
    fn a_config_that_ignores_the_runs_key_is_known() {
        let dir = std::env::temp_dir().join(format!("ssai-old-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sends = |agent: &str, config: &str| {
            let files = [dir.join(agent)];
            std::fs::write(&files[0], config).unwrap();
            KeyReader { agent, files: &files }.sends_the_run_key()
        };
        assert!(!sends("opencode", r#"{"options":{"apiKey":"sk-lasting"}}"#));
        assert!(sends("opencode", r#"{"env":["SSAI_KEY"],"options":{"apiKey":"sk-lasting"}}"#));
        assert!(!sends("claude", r#"{"env":{"ANTHROPIC_AUTH_TOKEN":"sk-lasting"}}"#));
        assert!(sends("claude", r#"{"apiKeyHelper":"ssai run-key claude-code"}"#));
        // The variable of its MCP servers says nothing of its models.
        assert!(!sends("codex", r#"env = "SSAI_MCP_AUTH""#));
        // Its own variable wins over the file.
        assert!(sends("goose", "api_key: sk-lasting"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A config's key command names the shipped id: it finds that client
    /// first, then an administrator's own profile of the same program, and no
    /// other program's.
    #[test]
    fn a_key_command_finds_the_clients_of_its_program() {
        let made = |id: &str, launch: &str| -> ManagedClient {
            let mut c = client(id);
            c["launch_command"] = launch.into();
            serde_json::from_value(c).unwrap()
        };
        let clients = [made("codex", "codex"), made("claude-finance", "claude"), made("claude-code", "claude")];
        let ids = |name: &str| clients_named(&clients, name).iter().map(|c| c.client_id.clone()).collect::<Vec<_>>();
        assert_eq!(ids("claude-code"), ["claude-code", "claude-finance"]);
        assert_eq!(ids("codex"), ["codex"]);
        assert!(ids("nothing").is_empty());
    }

    /// Another tool of the workspace written with an out-of-band key takes
    /// nothing from this one: its key still has a run key. The other has none.
    #[test]
    fn a_tool_on_an_out_of_band_key_leaves_the_others_their_run_key() {
        let (id, workspace) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        let mut own = client("claude-code");
        own["key_id"] = id.to_string().into();
        let mut w = ws(vec![own, client("opencode")]);
        w["workspace_id"] = workspace.to_string().into();
        w["external_key_sha256"] = "digest".into();
        w["keys"][id.to_string()] = serde_json::json!({ "id": id, "name": "k", "plaintext": "sk-x", "forward_auth": false });
        let w: crate::state::WorkspaceManifest = serde_json::from_value(w).unwrap();
        assert_eq!(ParentKey::of(&w, &w.clients[0]).unwrap().named, Some((workspace, id)));
        assert!(ParentKey::of(&w, &w.clients[1]).is_none());
    }

    #[test]
    fn the_portal_is_known_without_a_login() {
        assert_eq!(portal_of("https://ai.example.com#acme").unwrap(), "https://ai.example.com/portal/t/acme");
        assert!(portal_of("https://ai.example.com").is_err());
    }

    /// A learn run leaves the filesystem open, so its egress is the gateway
    /// alone whatever the workspace allows, and it reads no profile, so an
    /// unreadable block does not refuse it; a native run uses the chosen
    /// profile (the positive control); off applies none.
    #[test]
    fn a_learn_run_reaches_the_gateway_alone() {
        let wide = || {
            Ok((Policy { allow: streamscope_client_templates::destination::DestinationSet::parse(&["@internet"]).unwrap(), ..Policy::default() }, "wide".to_string(), None))
        };
        let unreadable = || -> Result<Chosen> { Err(anyhow::anyhow!("a block entry this build cannot read")) };
        assert!(run_destinations(SandboxChoice::Learn, wide).unwrap().0.is_empty());
        assert!(run_destinations(SandboxChoice::Learn, unreadable).unwrap().0.is_empty());
        assert!(!run_destinations(SandboxChoice::Native, wide).unwrap().0.is_empty());
        assert!(run_destinations(SandboxChoice::Native, unreadable).is_err(), "a run applying a profile reads it");
        assert_eq!(run_destinations(SandboxChoice::Off, wide).unwrap().0, Policy::default());
    }

    fn manifest(json: serde_json::Value) -> crate::state::Manifest {
        serde_json::from_value(json).unwrap()
    }

    fn client(id: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": id, "template_index": 0, "mode": "gateway", "provider_id": null, "key_id": null,
            "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {}, "files": [],
            "last_provisioned": "2026-10-09T12:00:00Z", "launch_command": id
        })
    }

    fn ws(clients: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({ "keys": {}, "group_etags": {}, "proxy_origins": [], "clients": clients })
    }

    fn with_files(paths: &[&str]) -> ManagedClient {
        let mut c = client("codex");
        c["files"] = paths
            .iter()
            .map(|p| serde_json::json!({ "path": p, "format": "toml", "owned": [], "file_hash": "" }))
            .collect();
        serde_json::from_value(c).unwrap()
    }

    /// A global record names its files `~/…`: each is the file under the
    /// home, as provision wrote it — what the docker tier mounts and the
    /// Windows sandbox grants.
    #[test]
    fn a_global_records_files_are_found_under_the_home() {
        let home = crate::state::home_dir().unwrap();
        let files = provisioned_files(&with_files(&["~/.codex/config.toml"]), None);
        let want = home.join(".codex").join("config.toml");
        assert_eq!(files, vec![dunce::canonicalize(&want).unwrap_or(want)]);
    }

    /// A project's manifest can come with the repository: it names files of
    /// that project alone, never one elsewhere — the project's own (positive
    /// control) is kept.
    #[test]
    fn a_projects_record_names_only_files_inside_the_project() {
        let base = std::env::temp_dir().join(format!("ssai-run-files-{}", std::process::id()));
        let root = base.join("proj");
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        let root = dunce::canonicalize(&root).unwrap();
        let own = root.join(".claude").join("settings.json");
        let outside = dunce::canonicalize(&base).unwrap().join("secret");
        std::fs::write(&own, "{}").unwrap();
        std::fs::write(&outside, "x").unwrap();
        let named = [own.to_str().unwrap(), outside.to_str().unwrap(), "~/.ssh/id_ed25519", root.to_str().unwrap()];
        assert_eq!(provisioned_files(&with_files(&named), Some(&root)), vec![own]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A client recorded with its template's `usable_as_tool`.
    fn tool(id: &str, launch: &str, usable: bool) -> serde_json::Value {
        let mut c = client(id);
        c["launch_command"] = launch.into();
        c["usable_as_tool"] = usable.into();
        c["files"] = serde_json::json!([{ "path": "~/.opencodereview/config.json", "format": "json", "owned": [], "file_hash": "" }]);
        c
    }

    fn ids(tools: &[sandbox::ToolClient]) -> Vec<&str> {
        tools.iter().map(|t| t.client_id.as_str()).collect()
    }

    /// The tools a run reaches are the flagged clients of the launched
    /// client's own gateway and workspace, with their profile row and files:
    /// not one of another gateway's, not an unflagged one, not the launched
    /// client itself, not one this ssai has no profile row for.
    #[test]
    fn a_run_reaches_only_the_flagged_clients_of_its_own_workspace() {
        let m = manifest(serde_json::json!({ "hosts": {
            "https://a.example#t1": ws(vec![
                client("opencode"),
                tool("open-code-review", "ocr", true),
                tool("unknown-tool", "unknown-tool", true),
                tool("codex", "codex", false),
            ]),
            "https://b.example#t2": ws(vec![client("claude"), tool("open-code-review", "ocr", true)]),
            "https://c.example#t3": ws(vec![client("claude"), tool("open-code-review", "ocr", false)]),
        }}));
        let (_, ws_a, opencode) = select_client(&m, Some("https://a.example#t1"), "opencode").unwrap().unwrap();
        let (tools, unknown) = tool_clients_of(ws_a, opencode, false);
        // Flagged, with no profile row: named, never reached.
        assert_eq!(unknown, ["unknown-tool"]);
        assert_eq!(ids(&tools), ["open-code-review"]);
        assert!(std::ptr::eq(tools[0].profile, sandbox::profiles::agent_for("ocr").unwrap()));
        let home = crate::state::home_dir().unwrap();
        let config = home.join(".opencodereview").join("config.json");
        assert_eq!(tools[0].files, vec![dunce::canonicalize(&config).unwrap_or(config)]);
        // A project's record, which can come with its sources, names no tool.
        let (tools, unknown) = tool_clients_of(ws_a, opencode, true);
        assert!(tools.is_empty() && unknown.is_empty());
        // The launched client itself is never its own tool.
        let (_, _, ocr) = select_client(&m, Some("https://a.example#t1"), "ocr").unwrap().unwrap();
        assert!(tool_clients_of(ws_a, ocr, false).0.is_empty());
        // Another gateway's flagged client reaches only its own gateway's run.
        let (_, ws_b, claude) = select_client(&m, Some("https://b.example#t2"), "claude").unwrap().unwrap();
        assert_eq!(ids(&tool_clients_of(ws_b, claude, false).0), ["open-code-review"]);
        let (_, ws_c, claude) = select_client(&m, Some("https://c.example#t3"), "claude").unwrap().unwrap();
        assert!(tool_clients_of(ws_c, claude, false).0.is_empty());
    }

    /// A record written before the flag existed reads it off.
    #[test]
    fn a_record_without_the_flag_is_not_a_tool() {
        let old: ManagedClient = serde_json::from_value(client("open-code-review")).unwrap();
        assert!(!old.usable_as_tool);
        let new: ManagedClient = serde_json::from_value(tool("open-code-review", "ocr", true)).unwrap();
        assert!(new.usable_as_tool);
    }

    fn two_gateways() -> crate::state::Manifest {
        manifest(serde_json::json!({ "hosts": {
            "https://a.example#t1": ws(vec![client("opencode"), client("claude")]),
            "https://b.example#t2": ws(vec![client("opencode")]),
        }}))
    }

    #[test]
    fn a_ca_bundle_keeps_the_base_trust_and_adds_each_ca_file() {
        let dir = std::env::temp_dir().join(format!("ss-run-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (base, extra) = (dir.join("base.pem"), dir.join("extra.pem"));
        std::fs::write(&base, "BASE").unwrap();
        std::fs::write(&extra, "EXTRA").unwrap();
        let pem = String::from_utf8(combined_ca_pem(Some(&base), &[extra]).unwrap()).unwrap();
        assert!(pem.contains("BASE") && pem.contains("EXTRA"), "{pem}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_global_provision_names_the_current_folder_and_a_gone_one_as_recorded() {
        let here = std::env::temp_dir().join(format!("ssai-root-here-{}", std::process::id()));
        std::fs::create_dir_all(&here).unwrap();
        // Provisioned globally: the folder `run` confines to, the current one,
        // which a revoke with no folder names.
        let got = root_of_scope(ManifestScope::Global, || Ok(here.clone())).unwrap();
        assert_eq!(got, resolve_real_root(here.clone()).unwrap());
        // A project gone from disk is still named, absolute, as recorded.
        let gone = here.join("gone");
        assert_eq!(root_of_scope(ManifestScope::Project(gone.clone()), || unreachable!()).unwrap(), gone);
        let _ = std::fs::remove_dir_all(&here);
    }

    #[test]
    fn the_config_dir_is_never_the_project_root() {
        let managed = |path: &str| -> ManagedClient {
            serde_json::from_value(serde_json::json!({
                "client_id": "opencode", "template_index": 0, "last_provisioned": "2026-10-09T12:00:00Z",
                "mode": "gateway", "provider_id": null, "key_id": null, "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {},
                "launch_command": null,
                "files": [{ "path": path, "format": "json", "owned": [], "file_hash": "" }]
            }))
            .unwrap()
        };
        let base = std::env::temp_dir().join(format!("ss-cfgdir-{}", std::process::id()));
        let root = base.join("proj");
        std::fs::create_dir_all(root.join(".opencode")).unwrap();
        std::fs::create_dir_all(base.join("elsewhere")).unwrap();
        let root = dunce::canonicalize(&root).unwrap();
        let at = |rel: &str| managed(&root.join(rel).to_string_lossy());
        assert_eq!(config_dir_of(&at(".opencode/opencode.json"), &root), Some(root.join(".opencode")));
        // A root-level config gets no override.
        assert_eq!(config_dir_of(&at("opencode.json"), &root), None);
        let outside = managed(&base.join("elsewhere/opencode.json").to_string_lossy());
        assert_eq!(config_dir_of(&outside, &root), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_client_on_two_gateways_is_an_error_naming_them_not_a_fall_through() {
        let m = two_gateways();
        let err = select_client(&m, None, "opencode").unwrap_err().to_string();
        assert!(err.contains("several gateways"), "{err}");
        assert!(err.contains("https://a.example#t1") && err.contains("https://b.example#t2"), "{err}");
    }

    #[test]
    fn a_client_on_one_of_two_gateways_needs_no_host() {
        let m = two_gateways();
        let (_, _, c) = select_client(&m, None, "claude").unwrap().expect("claude is provisioned");
        assert_eq!(c.client_id, "claude");
    }

    #[test]
    fn host_picks_one_gateway_by_key_or_origin() {
        let m = two_gateways();
        let by_key = select_client(&m, Some("https://b.example#t2"), "opencode").unwrap();
        assert!(by_key.is_some());
        let by_origin = select_client(&m, Some("https://a.example"), "opencode").unwrap();
        assert!(by_origin.is_some());
    }

    #[test]
    fn a_client_absent_from_the_manifest_lets_the_caller_look_further() {
        let m = two_gateways();
        assert!(select_client(&m, None, "goose").unwrap().is_none());
        assert!(select_client(&m, Some("https://b.example"), "claude").unwrap().is_none());
        let empty = manifest(serde_json::json!({ "hosts": {} }));
        assert!(select_client(&empty, None, "opencode").unwrap().is_none());
    }

    /// On Windows `--ca-file` adds to the Windows root store, written out as
    /// PEM — never to nothing.
    #[cfg(windows)]
    #[test]
    fn the_windows_root_store_is_the_base_a_ca_file_adds_to() {
        let pem = String::from_utf8(system_ca_pem().unwrap().expect("a Windows machine has roots")).unwrap();
        assert!(pem.matches("-----BEGIN CERTIFICATE-----").count() > 5, "{} bytes", pem.len());
        assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----").count(), pem.matches("-----END CERTIFICATE-----").count());
    }
    #[test]
    fn opencode_takes_the_projects_config_dir_only_where_a_server_of_the_run_serves_it() {
        use sandbox::Tier;
        let dir = Path::new("/p/.opencode");
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let launch = |args: &[&str], tier| project_config_launch("opencode", &a(args), tier, false, Some(dir));
        let var = Some(("OPENCODE_CONFIG_DIR".to_string(), "/p/.opencode".to_string()));
        // Attached to the sandbox's engine: the override, the args as given.
        assert_eq!(launch(&[], Tier::Native), (var.clone(), a(&[])));
        assert_eq!(launch(&["run", "hi"], Tier::Learn), (var.clone(), a(&["run", "hi"])));
        // No engine of the run's: a private server for the command.
        assert_eq!(launch(&[], Tier::Off), (var.clone(), a(&["--standalone"])));
        assert_eq!(launch(&["run", "hi"], Tier::Docker), (var.clone(), a(&["run", "--standalone", "hi"])));
        assert_eq!(launch(&["--standalone"], Tier::Off), (var.clone(), a(&["--standalone"])));
        // `--ui` in a container: the run is the sandbox's own engine, so no
        // argument is added (`ui_refusal` refuses any).
        assert_eq!(launch(&[], Tier::Docker), (var.clone(), a(&["--standalone"])));
        assert_eq!(project_config_launch("opencode", &[], Tier::Docker, true, Some(dir)), (var.clone(), vec![]));
        assert_eq!(launch(&["--", "--standalone"], Tier::Off).1, a(&["--standalone", "--", "--standalone"]));
        assert_eq!(launch(&["mcp", "list"], Tier::Off), (var.clone(), a(&["mcp", "list", "--standalone"])));
        // What manages OpenCode's background server: the account's own dir.
        for args in [
            &["serve", "--service"][..],
            &["serve", "--port", "1", "--service"],
            &["service", "set", "port", "1"],
            &["pair"],
            &["machine", "list"],
            &["--print-logs", "debug", "heap-dump"],
            &["upgrade"],
        ] {
            for tier in [Tier::Native, Tier::Off, Tier::Docker] {
                assert_eq!(launch(args, tier), (None, a(args)), "{args:?} {tier:?}");
            }
        }
        // Anything else keeps the project's dir, as given: what it writes is
        // what the sessions read.
        for args in [&["acp"][..], &["plugin", "add", "x"], &["mcp", "add", "x"], &["serve", "--port", "1"], &["--server", "http://h:1"]] {
            assert_eq!(launch(args, Tier::Off), (var.clone(), a(args)), "{args:?}");
        }
        // No project config dir, or a client without the override: unchanged.
        assert_eq!(project_config_launch("opencode", &a(&[]), Tier::Off, false, None), (None, a(&[])));
        assert_eq!(project_config_launch("claude", &a(&["-p"]), Tier::Off, false, Some(dir)), (None, a(&["-p"])));
    }
}
