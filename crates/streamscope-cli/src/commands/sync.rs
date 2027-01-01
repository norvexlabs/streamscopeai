//! `ssai sync [--watch]` — converge the provisioned tool configs with
//! the gateway, in every place that applies here (the project's tools, then
//! the global ones — [`crate::places`]): re-pull a bundle per manifest group (mode × provider), no-op
//! when nothing changed (per-group etag), re-render + structured-merge when
//! templates/placeholders moved, and re-mint + rewrite a group when its
//! gateway key was revoked.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use anyhow::{bail, Context, Result};
use clap::Args;

use crate::api::{BundleRequest, BundleSelection, KeySpec};
use super::provision::{Group, KeyChoice, WithdrawReason};
use crate::places::{self, Place};
use crate::state::{
    expand_tilde, sha256_hex, HostKey, HostsFile, ManagedClient, Manifest, ManifestKey, ManifestScope,
    ToolKey, ToolKeys, UpdateCheckFile,
};
use crate::PartialWrite;

use super::provision::{
    external_gateway_key, group_plans, parse_ttl, prune_unused_keys, provision_one,
    record_group, resolve_bundle_plaintext, ClientPlan, Mode, WriteMode,
};
use super::session::{self, confirm, ActiveSession};

#[derive(Args)]
pub struct SyncArgs {
    /// Keep running, re-syncing every interval.
    #[arg(long)]
    pub watch: bool,
    /// Watch interval, e.g. 5m, 30s, 1h (default: 5m, with jitter).
    #[arg(long)]
    pub interval: Option<String>,
    /// How long a replacement key lives, e.g. 2h, 7d (CI default: 2h).
    #[arg(long)]
    pub key_ttl: Option<String>,
    /// Don't ask — create a replacement key without confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Sync only these client(s) this run (repeatable); the rest of the
    /// managed set is left as-is. Mutually exclusive with --skip.
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Sync everything except these client(s) this run (repeatable).
    /// Mutually exclusive with --client.
    #[arg(long = "skip")]
    pub skip: Vec<String>,
    /// Sync only the tools of this gateway (origin or origin#slug). By default
    /// each tool is synced with the gateway it was set up for.
    #[arg(long)]
    pub host: Option<String>,
}

pub async fn run(args: SyncArgs) -> Result<()> {
    if !args.watch {
        return sync_once(&args).await;
    }

    let interval = args
        .interval
        .as_deref()
        .map(parse_ttl)
        .transpose()
        .context("--interval")?
        .unwrap_or_else(|| chrono::Duration::minutes(5));
    let base_secs = interval.num_seconds().max(5) as u64;

    loop {
        match sync_once(&args).await {
            Ok(()) => {}
            // A dead session won't heal by looping — surface exit code 2 so a
            // supervisor can react (re-login / rotate the ak- key).
            Err(e) if e.downcast_ref::<crate::AuthRequired>().is_some() => return Err(e),
            // Nor will a CLI the gateway no longer serves: it must be updated.
            Err(e) if refused(&e) => return Err(e),
            // The user answered a prompt with Esc / Ctrl-C: they meant to stop.
            // Earlier passes may have written; only this one wrote nothing.
            Err(e) if e.downcast_ref::<crate::Cancelled>().is_some() => {
                anyhow::bail!("watch stopped — cancelled before this pass wrote anything (earlier passes' changes stay)")
            }
            Err(e) => crate::ui::warn("", format_args!("sync failed, trying again later: {e:#}")),
        }
        // ±10% jitter so a fleet of watchers provisioned at the same moment
        // doesn't thunder against the gateway in lockstep.
        let jitter = {
            use rand::RngExt;
            rand::rng().random_range(0.9..1.1)
        };
        let sleep_secs = (base_secs as f64 * jitter).max(1.0);
        tokio::time::sleep(std::time::Duration::from_secs_f64(sleep_secs)).await;
    }
}

async fn sync_once(args: &SyncArgs) -> Result<()> {
    if !args.clients.is_empty() && !args.skip.is_empty() {
        bail!("--client and --skip can't be combined");
    }
    // Before the gateway is asked for anything: no commit may pick up the
    // tokens and keys the run records.
    crate::state::keep_global_state_out_of_git()?;

    // ----- Sign-ins -----
    // A gateway the command or the environment names, or a CI job's, is the
    // one gateway of the run: its key is sent nowhere else. Otherwise each
    // place is synced with the login of its own gateway.
    let ci = crate::state::in_ci();
    let named = ci || args.host.is_some() || env_set("STREAMSCOPE_URL");
    let logins: Vec<HostKey> = if named { Vec::new() } else { HostsFile::load()?.hosts.into_keys().collect() };
    let mut sessions: Vec<ActiveSession> = Vec::new();
    // With no login at all, this is what says how to log in.
    if named || logins.is_empty() {
        open_session(&mut sessions, args.host.as_deref()).await?;
    }
    let only = sessions.first().map(|s| s.key.clone());

    // ----- The places with tools: this project's, and the global ones -----
    let mut failed: Vec<(String, anyhow::Error)> = Vec::new();
    let mut found: Vec<Found> = Vec::new();
    let mut empty: Vec<String> = Vec::new();
    // A key given to the command (an operator's, a CI job's) is for the project
    // it is run in, where that one has tools: the global tools are a person's.
    // They are no part of such a run, whatever becomes of them, but for what
    // their workspace took back. Whose key a global tool is on is not looked
    // at: the record cannot tell for each tool.
    let operators = env_set("STREAMSCOPE_GATEWAY_KEY");
    let mut aside: Option<Found> = None;
    let here = places::here()?;
    // Whether the project has tools of its own, of any gateway; one whose record
    // does not read may.
    let mut project_has_tools = false;
    for place in here {
        let is_project = matches!(place.scope, ManifestScope::Project(_));
        // The project comes first.
        let not_ours = !is_project && project_has_tools && (operators || ci);
        let read = crate::state::keep_project_state_out_of_git(&place.paths).and_then(|()| Manifest::load(&place.paths));
        let manifest = match read {
            Ok(manifest) => manifest,
            Err(e) if not_ours => {
                crate::ui::warn("", format_args!("{}: {UNCHECKED} ({e:#})", place.label()));
                continue;
            }
            Err(e) => {
                project_has_tools |= is_project;
                failed.push((place.label(), e));
                continue;
            }
        };
        project_has_tools |= is_project && manifest.hosts.keys().any(|key| places::has_tools(&manifest, key));
        let login = match &only {
            Some(key) => places::entry_of(&manifest, key)
                .filter(|entry| places::has_tools(&manifest, entry))
                .map(|entry| Ok((key.clone(), entry.clone()))),
            None => manifest
                .hosts
                .keys()
                .any(|key| places::has_tools(&manifest, key))
                .then(|| places::login_of(&manifest, &logins)),
        };
        let Some(login) = login else {
            if !not_ours {
                empty.push(place.label());
            }
            continue;
        };
        let tools: BTreeSet<String> = manifest
            .hosts
            .iter()
            .filter(|(key, _)| login.as_ref().map_or(true, |(_, entry)| entry == *key))
            .flat_map(|(_, ws)| ws.clients.iter().map(|c| c.client_id.clone()))
            .collect();
        let this = Found { place, manifest, login, tools };
        if not_ours {
            aside = Some(this);
        } else {
            found.push(this);
        }
    }
    let wanted =
        |tool: &String| if args.clients.is_empty() { !args.skip.contains(tool) } else { args.clients.contains(tool) };
    // One name for the run in every place, so `restore` undoes it whole.
    let run_stamp = crate::state::new_run_stamp("");
    let mut withdrew = false;
    if let Some(global) = aside {
        let label = global.place.label();
        crate::ui::note("", format_args!(
            "{label}: left as is — with {} set, a sync in a project is for the project's tools",
            if operators { "STREAMSCOPE_GATEWAY_KEY" } else { "STREAMSCOPE_AK" },
        ));
        match only_withdraw(&mut sessions, global, wanted, &run_stamp).await {
            Ok(mut taken) => {
                withdrew = taken.changed;
                if let Some(e) = taken.unfinished() {
                    failed.push((label, e));
                }
            }
            // A refusal included: the project's own gateway, if it is the one, says it again below.
            Err(e) => crate::ui::warn("", format_args!("{label}: {UNCHECKED} ({e:#})")),
        }
    }
    if found.is_empty() {
        places::conclude(failed.len(), failed)?;
        if sessions.is_empty() {
            open_session(&mut sessions, None).await?;
        }
        let gateway = sessions.first().map(|s| s.key.as_str()).unwrap_or_default();
        bail!("nothing provisioned for {gateway} yet — run: ssai provision");
    }
    for label in &empty {
        crate::ui::note("", format_args!(
            "{label}: no tool is set up{} — nothing to sync there",
            only.as_deref().map(|key| format!(" for {key}")).unwrap_or_default()
        ));
    }

    // ----- Client filter (this run only — the managed set is unchanged) -----
    let known: BTreeSet<&str> = found.iter().flat_map(|f| f.tools.iter().map(String::as_str)).collect();
    if let Some(unknown) = args.clients.iter().chain(&args.skip).find(|c| !known.contains(c.as_str())) {
        // It may be a tool of the place that could not be read.
        places::conclude(failed.len(), failed)?;
        let at = match found.as_slice() {
            [Found { login: Ok((_, entry)), .. }] => format!("for {entry}"),
            _ => "here".to_string(),
        };
        bail!("{unknown:?} isn't provisioned {at} — provisioned: {}", known.into_iter().collect::<Vec<_>>().join(", "));
    }
    found.retain(|f| f.tools.iter().any(wanted));
    if found.is_empty() {
        bail!("--skip leaves nothing to sync");
    }

    // ----- Every place settled before any file is written -----
    // A value that does not read ends the run, but only once every place's
    // withdrawals are done ([`settle`]).
    let external = external_gateway_key();
    let ttl = args
        .key_ttl
        .as_deref()
        .map(parse_ttl)
        .transpose()
        .context("--key-ttl");
    let (external, ttl, misread) = match (external, ttl) {
        (Ok(external), Ok(ttl)) => (external, ttl, None),
        (Err(e), _) | (_, Err(e)) => (None, None, Some(e)),
    };
    let ttl = ttl.or_else(|| ci.then(|| chrono::Duration::hours(2)));
    // The device's per-tool keys: only a run that may reuse or record one reads
    // them (a CI runner may have no writable HOME).
    let device_keys = external.is_none() && misread.is_none() && !ci;
    let mut keys = Keys {
        external,
        expires_at: ttl.map(|t| chrono::Utc::now() + t),
        own_ttl: args.key_ttl.is_some(),
        device_keys,
        device: if device_keys { ToolKeys::load_or_warn() } else { ToolKeys::default() },
        minted: ToolKeys::default(),
    };
    let mut settled: Vec<Settled> = Vec::new();
    let mut pass = Pass { misread: misread.is_some(), withdrew };
    let several = found.len() > 1;
    let lead = found.first().map(|f| f.place.label());
    // A gateway that refuses this CLI as too old stops its own place at once,
    // and is the run's answer once the other place is done. A watch goes on for
    // the first place where only the other one is refused.
    let mut too_old: Option<anyhow::Error> = None;
    let ends_the_run = |label: &String, e: &anyhow::Error| refused(e) && !(args.watch && Some(label) != lead.as_ref());
    for Found { place, manifest, login, tools } in found {
        let label = place.label();
        let (login, entry_key) = match login {
            Ok(login) => login,
            Err(e) => {
                failed.push((label, e));
                continue;
            }
        };
        let open = sessions.iter().position(|s| s.key == login);
        let session = match open {
            Some(open) => open,
            None => match open_session(&mut sessions, Some(&login)).await {
                Ok(opened) => opened,
                Err(e) if ends_the_run(&label, &e) => {
                    too_old = Some(e);
                    continue;
                }
                Err(e) => {
                    failed.push((label, e));
                    continue;
                }
            },
        };
        let selected: HashSet<String> = tools.into_iter().filter(|t| wanted(t)).collect();
        // Beside a project's, global tools on an operator's key are left aside.
        let beside = several && matches!(place.scope, ManifestScope::Global);
        let found = Chosen { place, manifest, entry_key, selected, beside };
        match settle(&sessions[session], session, found, &keys, &mut pass, &run_stamp).await {
            Ok(s) => settled.extend(s),
            Err(e) if ends_the_run(&label, &e) => too_old = Some(e),
            Err(e) => failed.push((label, e)),
        }
    }
    let total = failed.len() + settled.len();
    let stop = match misread {
        Some(e) => Err(e),
        None => ask_for_new_keys(&settled, args.yes || ci, pass.withdrew),
    };
    if let Err(e) = stop {
        places::say(&failed);
        // Said, never returned: that would update this CLI and run the command
        // again for someone who just stopped it.
        if let Some(refusal) = too_old {
            crate::ui::error("", format_args!("{refusal:#}"));
        }
        return Err(e);
    }

    for s in settled {
        let label = s.place.label();
        if total > 1 {
            println!("{label}:");
        }
        let session = &sessions[s.session];
        let gateway = s.entry_key.clone();
        let workspaces: BTreeSet<uuid::Uuid> = s.workspaces.values().copied().collect();
        // Before a key is created: the answer to the question above, or another
        // sync, may have left time for a record this one would write over.
        // Held until this place's record is saved.
        let held = match s.manifest.hold(&s.place.paths) {
            Ok(held) => held,
            Err(e) => {
                failed.push((label, e));
                continue;
            }
        };
        let skills_of = s.place.paths.manifest();
        let wrote = write(s, session, &mut keys, &run_stamp).await;
        drop(held);
        // The tools' own files failing leaves the skills to be brought up to
        // date all the same.
        if !wrote.as_ref().is_err_and(refused) {
            for workspace in workspaces {
                let setup = super::installed_skills::SetUp { gateway: &gateway, workspace, manifests: vec![skills_of.clone()] };
                let delivered = match session.api.client_access(workspace).await {
                    Ok(access) => {
                        let told = super::request::tell(&access.requests);
                        super::request::mark_seen(&session.api, &told).await;
                        super::installed_skills::deliver_trusted(&session.api, &setup, &access.skills).await
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = delivered {
                    failed.push((format!("{label}: skills"), e));
                }
            }
        }
        match wrote {
            Ok(()) => {}
            Err(e) if ends_the_run(&label, &e) => too_old = Some(e),
            Err(e) => failed.push((label, e)),
        }
    }
    if let Some(e) = too_old {
        places::say(&failed);
        return Err(e);
    }
    // A watch goes on without its global tools, never without its project: a
    // sign-in to renew there ends it, whatever was done for the others.
    if args.watch
        && let Some(i) = failed.iter().position(|(label, e)| Some(label) == lead.as_ref() && e.is::<crate::AuthRequired>())
    {
        let (label, e) = failed.remove(i);
        places::say(&failed);
        return Err(e.context(label));
    }
    let failed = if args.watch { places::of_a_watch(lead.as_deref(), failed) } else { failed };
    places::conclude(total, failed)
}

/// Whether the variable `name` is set, and not to nothing.
fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| !v.is_empty())
}

const OPERATORS_KEY_NEEDED: &str = "set up with STREAMSCOPE_GATEWAY_KEY — run `ssai sync` with it set, outside any project \
     (or `ssai provision --global` without it, to mint a gateway key)";

/// What is said of global tools that are no part of a run, where they could not
/// be looked at.
const UNCHECKED: &str = "could not check for local MCP servers your administrator took back";

/// Withdraw the local MCP servers the tools of `found` may no longer have, and
/// nothing else. No gateway is asked when they have none.
async fn only_withdraw(
    sessions: &mut Vec<ActiveSession>,
    found: Found,
    wanted: impl Fn(&String) -> bool,
    run_stamp: &str,
) -> Result<Withdrawn> {
    let Found { place, mut manifest, login, tools } = found;
    let selected: HashSet<String> = tools.into_iter().filter(|t| wanted(t)).collect();
    let has_local = manifest
        .hosts
        .values()
        .flat_map(|ws| &ws.clients)
        .any(|c| selected.contains(&c.client_id) && !c.mcp_local_servers.is_empty());
    if !has_local {
        return Ok(Withdrawn::default());
    }
    let (login, entry_key) = login?;
    let session = match sessions.iter().position(|s| s.key == login) {
        Some(open) => open,
        None => open_session(sessions, Some(&login)).await?,
    };
    Ok(take_back(&sessions[session], &place, &mut manifest, &entry_key, &selected, run_stamp).await?.withdrawn)
}

/// Sign in to `selector`'s gateway ([`session::open`]) and make its daily
/// new-version check; its place in `sessions`.
async fn open_session(sessions: &mut Vec<ActiveSession>, selector: Option<&str>) -> Result<usize> {
    let session = session::open(selector).await?;
    update_notice(&session.api, &session.key, session.ci, false).await?;
    sessions.push(session);
    Ok(sessions.len() - 1)
}

/// A place with tools, as its manifest records them.
struct Found {
    place: Place,
    manifest: Manifest,
    /// The login that syncs it and its gateway as the manifest spells it, or
    /// why there is none.
    login: Result<(HostKey, HostKey)>,
    /// The tools of that gateway; of every gateway when there is no login.
    tools: BTreeSet<String>,
}

/// A place this run syncs.
struct Chosen {
    place: Place,
    manifest: Manifest,
    entry_key: HostKey,
    selected: HashSet<String>,
    /// Tools on an operator's key that was not given are left aside with a
    /// note, and the others synced; otherwise that is an error.
    beside: bool,
}

/// What the places of one run have in common while they are settled.
struct Pass {
    /// A key or a lifetime given to the run does not read: only withdraw.
    misread: bool,
    /// A place's files were changed by a withdrawal, whatever became of it.
    withdrew: bool,
}

/// The keys of one run, shared by its places.
struct Keys {
    /// `STREAMSCOPE_GATEWAY_KEY`.
    external: Option<String>,
    /// When a key created by this run expires.
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `--key-ttl` was given: a tool gets a key of this run's, never the
    /// device's, which would ignore it.
    own_ttl: bool,
    /// Whether this run reuses and records the device's keys.
    device_keys: bool,
    device: ToolKeys,
    /// The keys created by this run, under any policy: a tool set up in both
    /// places gets one.
    minted: ToolKeys,
}

type Templates = BTreeMap<String, Vec<streamscope_client_templates::ClientProfileTemplate>>;

/// One place's sync, decided: what is left is to write it.
struct Settled {
    /// The manifest as the run found it: what a restore brings back.
    manifest_before: Manifest,
    place: Place,
    /// The place of its sign-in among the run's.
    session: usize,
    manifest: Manifest,
    entry_key: HostKey,
    /// The workspace of each tool this run syncs.
    workspaces: BTreeMap<String, uuid::Uuid>,
    selected: HashSet<String>,
    local_slugs: BTreeMap<uuid::Uuid, String>,
    withdrawn: Withdrawn,
    plans: Vec<ClientPlan>,
    recorded_templates: Templates,
    groups: Vec<Group>,
    choices: HashMap<String, KeyChoice>,
    /// The names and ids of the keys that no longer work.
    dead: Vec<(String, uuid::Uuid)>,
    /// The tools that leave a key they share, each with that key's name.
    splitting: Vec<String>,
    /// The hash of the operator's key that tools left aside are on: the record
    /// of the others may not drop it.
    keep_operators: Option<String>,
}

/// One place once what its workspace took back is out of its files.
struct TakenBack {
    /// The manifest as the run found it.
    manifest_before: Manifest,
    /// The workspace of each tool this run syncs.
    workspaces: BTreeMap<String, uuid::Uuid>,
    /// The slugs of the local MCP servers, by id.
    local_slugs: BTreeMap<uuid::Uuid, String>,
    plans: Vec<ClientPlan>,
    recorded_templates: Templates,
    withdrawn: Withdrawn,
}

/// What one workspace offers its tools now.
struct Offers {
    /// Its local MCP servers, slug by id; `None` when they could not be read.
    local: Option<BTreeMap<uuid::Uuid, String>>,
    /// Those it installs for everyone.
    installed: Vec<uuid::Uuid>,
    /// The gateway's MCP servers; `None` when they could not be read.
    gateway: Option<BTreeSet<uuid::Uuid>>,
    /// Those it gives to everyone.
    given: Vec<uuid::Uuid>,
}

impl Offers {
    /// A server an administrator revoked, disabled or deleted is dropped from
    /// each synced client's selection before any bundle is asked for: the
    /// gateway refuses a bundle naming one. A list that cannot be read leaves
    /// what is offered UNKNOWN: the recorded servers are kept, nothing is
    /// withdrawn, and the sync goes on. The ones the workspace installs, or
    /// gives, for everyone join every selection. `has_local`: a tool of it has
    /// a local server, so an unread list is worth saying.
    async fn read(api: &crate::api::ApiClient, workspace: uuid::Uuid, has_local: bool) -> Result<Self> {
        let (local, installed) = match api.mcp_local_servers(workspace).await {
            Ok(list) => {
                let installed = list.iter().filter(|s| s.installed).map(|s| s.id).collect();
                (Some(list.into_iter().map(|s| (s.id, s.slug)).collect()), installed)
            }
            Err(e) if refused(&e) => return Err(e),
            Err(e) => {
                if has_local {
                    crate::ui::warn(
                        "",
                        format_args!(
                            "the local MCP servers of this workspace could not be read ({e:#}) — keeping the ones your tools have"
                        ),
                    );
                }
                (None, Vec::new())
            }
        };
        let (gateway, given) = match api.mcp_virtual_servers(workspace).await {
            Ok(list) => {
                let given = list.iter().filter(|s| s.installed).map(|s| s.id).collect();
                (Some(list.into_iter().map(|s| s.id).collect()), given)
            }
            Err(e) if refused(&e) => return Err(e),
            Err(_) => (None, Vec::new()),
        };
        Ok(Self { local, installed, gateway, given })
    }
}

/// Withdraw at once each local MCP server the selected tools of a place may no
/// longer have, and say what each tool is left with.
async fn take_back(
    session: &ActiveSession,
    place: &Place,
    manifest: &mut Manifest,
    entry_key: &HostKey,
    selected: &HashSet<String>,
    run_stamp: &str,
) -> Result<TakenBack> {
    let manifest_before = manifest.clone();
    let api = &session.api;
    let ws = manifest
        .hosts
        .get(entry_key)
        .cloned()
        .with_context(|| format!("nothing provisioned for {entry_key} yet — run: ssai provision"))?;
    let mut workspaces: BTreeMap<String, uuid::Uuid> = BTreeMap::new();
    for c in ws.clients.iter().filter(|c| selected.contains(&c.client_id)) {
        let of = c.workspace_id.with_context(|| {
            format!("no workspace is recorded for {} — run: ssai provision --client {}", c.client_id, c.client_id)
        })?;
        workspaces.insert(c.client_id.clone(), of);
    }

    // ----- What each tool's workspace offers now -----
    let mut offers: BTreeMap<uuid::Uuid, Offers> = BTreeMap::new();
    for of in workspaces.values() {
        if !offers.contains_key(of) {
            let has_local =
                ws.clients.iter().any(|c| workspaces.get(&c.client_id) == Some(of) && !c.mcp_local_servers.is_empty());
            offers.insert(*of, Offers::read(api, *of, has_local).await?);
        }
    }
    let offers_to = |client_id: &str| workspaces.get(client_id).and_then(|of| offers.get(of));
    let kept_local: BTreeMap<String, Vec<uuid::Uuid>> = ws
        .clients
        .iter()
        .flat_map(|c| {
            let offered = offers_to(&c.client_id).and_then(|o| o.local.as_ref());
            super::provision::split_offered_local(std::slice::from_ref(c), selected, offered)
        })
        .collect();
    // Slugs by id, for the lines and the record: what is offered, and what
    // was recorded.
    let mut local_slugs: BTreeMap<uuid::Uuid, String> =
        offers.values().filter_map(|o| o.local.clone()).flatten().collect();
    local_slugs.extend(ws.clients.iter().flat_map(|c| c.mcp_local_servers.iter().map(|s| (s.id, s.slug.clone()))));

    // ----- Reconstruct the provision-time groups (mode × provider) -----
    let mut plans: Vec<ClientPlan> = ws
        .clients
        .iter()
        .map(|c| ClientPlan {
            client_id: c.client_id.clone(),
            template_index: c.template_index,
            mode: Mode::from_manifest(&c.mode),
            provider_id: c.provider_id,
            mcp_server_ids: c.mcp_server_ids.clone(),
            mcp_local_server_ids: kept_local.get(&c.client_id).cloned().unwrap_or_default(),
            mcp_off_ids: c.mcp_off_server_ids.clone(),
        })
        .collect();

    for plan in plans.iter_mut().filter(|p| selected.contains(&p.client_id)) {
        let gone = super::provision::drop_not_offered(plan, offers_to(&plan.client_id).and_then(|o| o.gateway.as_ref()));
        if gone > 0 {
            println!("{}: {gone} MCP server(s) are no longer offered to this workspace — left out", plan.client_id);
        }
    }

    // ----- The synced clients' templates -----
    // Read once per run for a synced client that has a local server or is to
    // have one (does its setup write one?) or has no server and no provider at all (is it
    // a setup of MCP servers only, with nothing to write?). One whose
    // template cannot be read keeps its selection, and its bundle answers.
    let mut recorded_templates: Templates = BTreeMap::new();
    for c in &ws.clients {
        let (Some(of), Some(offer)) = (workspaces.get(&c.client_id), offers_to(&c.client_id)) else { continue };
        if offer.installed.is_empty()
            && offer.given.is_empty()
            && c.mcp_local_servers.is_empty()
            && !(c.mcp_server_ids.is_empty() && c.provider_id.is_none())
        {
            continue;
        }
        let profile = match api.client_profile(&c.client_id, *of).await {
            Err(e) if refused(&e) => return Err(e),
            read => read.ok(),
        };
        if let Some(profile) = profile
            && let Some(template) = profile.templates.get(c.template_index)
        {
            if let Some(plan) = plans.iter_mut().find(|p| p.client_id == c.client_id) {
                super::provision::add_given(&mut plan.mcp_server_ids, &offer.given, template);
            }
            recorded_templates.insert(c.client_id.clone(), profile.templates);
        }
    }

    // ----- Local MCP servers that left a client's selection -----
    // The rule `provision` applies, through the same function: a local server
    // goes only to a template with a form for one. Each server that left — no
    // longer offered, or its client's setup no longer writing local servers —
    // is withdrawn now.
    let mut withdrawals = Vec::new();
    for plan in plans.iter_mut().filter(|p| selected.contains(&p.client_id)) {
        let asked = plan.mcp_local_server_ids.len();
        let offer = offers_to(&plan.client_id);
        let offered_ids: Option<BTreeSet<uuid::Uuid>> =
            offer.and_then(|o| o.local.as_ref()).map(|o| o.keys().copied().collect());
        if recorded_templates.contains_key(&plan.client_id) {
            super::provision::add_installed(plan, offer.map_or(&[], |o| &o.installed));
            super::provision::keep_local_where_writable(std::slice::from_mut(plan), &local_slugs, |id| {
                recorded_templates.get(id).map(Vec::as_slice)
            });
        }
        let lost_form = plan.mcp_local_server_ids.len() < asked;
        let Some(client) = ws.clients.iter().find(|c| c.client_id == plan.client_id) else {
            continue;
        };
        let gone = super::provision::local_withdrawals(
            &client.mcp_local_servers,
            &plan.mcp_local_server_ids,
            offered_ids.as_ref(),
            lost_form,
        );
        withdrawals.push((plan.client_id.clone(), gone));
    }
    let withdrawn = withdraw(place, manifest, &manifest_before, entry_key, &withdrawals, run_stamp);
    Ok(TakenBack { manifest_before, workspaces, local_slugs, plans, recorded_templates, withdrawn })
}

/// Decide one place's sync. Changes nothing but what [`take_back`] withdraws.
/// `None` when that is all this run may do.
///
/// INVARIANT: the withdrawal comes before everything that can end the run (a
/// key that is missing, refused or not agreed to). The server is a command that
/// runs on this computer, and an administrator took it back.
async fn settle(
    session: &ActiveSession,
    session_index: usize,
    chosen: Chosen,
    keys: &Keys,
    pass: &mut Pass,
    run_stamp: &str,
) -> Result<Option<Settled>> {
    let Chosen { place, mut manifest, entry_key, mut selected, beside } = chosen;
    let external = keys.external.as_deref();
    let api = &session.api;
    let TakenBack { manifest_before, mut workspaces, local_slugs, plans, recorded_templates, mut withdrawn } =
        take_back(session, &place, &mut manifest, &entry_key, &selected, run_stamp).await?;
    pass.withdrew |= withdrawn.changed;
    // With a record that cannot be saved, a key would be created and lost.
    if (pass.misread || withdrawn.unsaved.is_some())
        && let Some(e) = withdrawn.unfinished()
    {
        return Err(e);
    }
    if pass.misread {
        return Ok(None);
    }
    // The record as it now stands.
    let ws = manifest
        .hosts
        .get(&entry_key)
        .cloned()
        .with_context(|| format!("nothing provisioned for {entry_key} yet — run: ssai provision"))?;
    let groups = group_plans(&plans);

    // ----- Key strategy (mirrors provision's precedence, per group) -----
    // The last run used an out-of-band key but the env var is gone now: no key
    // of ours — the tool's own or the device's — stands in for the operator's,
    // for the tools that run wrote (recorded with no key of ours). A tool with
    // its own key syncs as usual.
    if external.is_none() && ws.external_key_sha256.is_some() {
        let on_it: BTreeSet<&str> = ws
            .clients
            .iter()
            .filter(|c| selected.contains(&c.client_id) && c.key_id.is_none())
            .map(|c| c.client_id.as_str())
            .collect();
        if beside && !on_it.is_empty() {
            crate::ui::note("", format_args!(
                "{}: {} left as is — {OPERATORS_KEY_NEEDED}",
                place.label(),
                on_it.iter().copied().collect::<Vec<_>>().join(", ")
            ));
            selected.retain(|tool| !on_it.contains(tool.as_str()));
            if selected.is_empty() {
                return withdrawn.unfinished().map_or(Ok(None), Err);
            }
        } else if !on_it.is_empty() && matches!(place.scope, ManifestScope::Global) {
            // In a project the key would go to the project's tools.
            bail!("these tools were {OPERATORS_KEY_NEEDED}");
        } else if !on_it.is_empty() {
            bail!(
                "the last provision used STREAMSCOPE_GATEWAY_KEY — set it again \
                 (or re-run ssai provision to mint a gateway key)"
            );
        }
    }
    // The keys that work now, by workspace. One whose keys cannot be read (left,
    // or deleted) fails its own tools, and the others are synced.
    let mut live_keys: BTreeMap<uuid::Uuid, Vec<crate::api::QuickstartKey>> = BTreeMap::new();
    if external.is_none()
        && (!ws.keys.is_empty() || keys.device.hosts.get(&session.key).is_some_and(|l| !l.is_empty()))
    {
        for of in workspaces.values().copied().collect::<BTreeSet<_>>() {
            match api.quickstart_keys(of).await {
                Ok(list) => {
                    live_keys.insert(of, list);
                }
                Err(e) if refused(&e) => return Err(e),
                Err(e) => {
                    let of_it: Vec<String> = workspaces.iter().filter(|(_, w)| **w == of).map(|(c, _)| c.clone()).collect();
                    // Every tool of the place: the answer is the place's.
                    if of_it.len() == workspaces.len() {
                        return Err(e);
                    }
                    crate::ui::error("", format_args!("{}: {e:#}", of_it.join(", ")));
                    for tool in of_it {
                        workspaces.remove(&tool);
                        selected.remove(&tool);
                        withdrawn.failed.push(tool);
                    }
                }
            }
        }
    }
    // The tools this run leaves out may be on that key too, and their next sync
    // must still know it.
    let keep_operators = ws
        .external_key_sha256
        .clone()
        .filter(|_| external.is_none() && ws.clients.iter().any(|c| c.key_id.is_none() && !selected.contains(&c.client_id)));
    let synced = |group: &Group| {
        group.indices.iter().any(|&i| selected.contains(&plans[i].client_id)) && !idle(group, &plans, &recorded_templates)
    };
    if external.is_some() && super::provision::distinct_key_scopes(groups.iter().filter(|g| synced(g))) > 1 {
        bail!(
            "STREAMSCOPE_GATEWAY_KEY can't serve mixed BYOK/gateway clients — \
             sync them in separate runs, or re-run ssai provision"
        );
    }
    let is_live = |of: uuid::Uuid, id: uuid::Uuid, fa: bool| {
        live_keys.get(&of).is_some_and(|lk| lk.iter().any(|k| k.id == id && k.forward_auth == fa))
    };
    let mut choices: HashMap<String, KeyChoice> = HashMap::new();
    let mut dead: Vec<(String, uuid::Uuid)> = Vec::new();
    let mut splitting: Vec<String> = Vec::new();
    if external.is_none() {
        for group in groups.iter().filter(|g| synced(g)) {
            let Some(&workspace_id) = workspaces.get(&group.client_id) else { continue };
            let forward_auth = matches!(group.mode, Mode::Byok);
            let device = keys
                .device
                .find(&session.key, workspace_id, &group.client_id, group.mode.as_str(), group.provider_id)
                .filter(|k| !keys.own_ttl && is_live(workspace_id, k.id, forward_auth))
                .cloned();
            let choice = super::provision::choose_key(&ws, group, |id| is_live(workspace_id, id, forward_auth), device);
            // Each tool replaces its own key, so a filtered run is fine: a tool
            // left out keeps the dead key until its own sync replaces it.
            if let KeyChoice::Mint { replaces: Some(old), old_live: false, .. } = &choice {
                dead.push((old.name.clone(), old.id));
            }
            // A live key that is not the tool's own (shared with another tool,
            // or of the wrong kind for its mode): it gets its own, which rewrites
            // its config as much as a dead key's replacement does.
            if let KeyChoice::Mint { replaces: Some(old), old_live: true, .. } = &choice {
                splitting.push(format!("{} (off \"{}\")", group.client_id, old.name));
            }
            choices.insert(group.signature(), choice);
        }
    }
    Ok(Some(Settled {
        manifest_before,
        place,
        session: session_index,
        manifest,
        entry_key,
        workspaces,
        selected,
        local_slugs,
        withdrawn,
        plans,
        recorded_templates,
        groups,
        choices,
        dead,
        splitting,
        keep_operators,
    }))
}

/// Whether a client on a setup of MCP servers only, left with none, has
/// nothing to write: it is left alone — no key settled, no config asked for.
fn idle(group: &Group, plans: &[ClientPlan], templates: &Templates) -> bool {
    let kind = group
        .indices
        .first()
        .and_then(|&i| templates.get(&plans[i].client_id).and_then(|t| t.get(plans[i].template_index)).map(|t| t.kind));
    super::provision::nothing_to_write(kind, group)
}

/// What [`withdraw`] did in one place.
#[derive(Default)]
struct Withdrawn {
    changed: bool,
    /// The clients whose files could not be changed: failed, whatever follows.
    failed: Vec<String>,
    /// Why the record of the changed files could not be saved.
    unsaved: Option<anyhow::Error>,
}

impl Withdrawn {
    /// What was to be withdrawn and is not, or is not recorded.
    fn unfinished(&mut self) -> Option<anyhow::Error> {
        let failed = (!self.failed.is_empty())
            .then(|| anyhow::anyhow!("taking a local MCP server out of {} failed", self.failed.join(", ")));
        match (self.unsaved.take(), failed) {
            (Some(e), Some(failed)) => Some(e.context(failed)),
            (e, failed) => e.or(failed),
        }
    }
}

/// Take the local MCP servers that left each client's selection out of its
/// files — each server's own entry, nothing else — and save the record at once.
fn withdraw(
    place: &Place,
    manifest: &mut Manifest,
    before: &Manifest,
    entry_key: &str,
    gone_from: &[(String, Vec<(uuid::Uuid, WithdrawReason)>)],
    run_stamp: &str,
) -> Withdrawn {
    let others = manifest.files_of_other_hosts(entry_key);
    let mut out = Withdrawn::default();
    // Each synced client is listed, most with nothing to take back.
    if gone_from.iter().all(|(_, gone)| gone.is_empty()) {
        return out;
    }
    // Held until the record is saved.
    let _held = match before.hold(&place.paths) {
        Ok(held) => held,
        Err(e) => {
            out.unsaved = Some(e);
            return out;
        }
    };
    for (client_id, gone) in gone_from {
        let Some(client) = manifest
            .hosts
            .get_mut(entry_key)
            .and_then(|entry| entry.clients.iter_mut().find(|c| &c.client_id == client_id))
        else {
            continue;
        };
        match super::provision::withdraw_local_servers(client, gone, &others, run_stamp, &place.paths, false) {
            Ok(changed) => out.changed |= changed,
            Err(e) => {
                crate::ui::error("", format_args!("{client_id}: {e:#}"));
                out.failed.push(client_id.clone());
            }
        }
    }
    if out.changed {
        if let Err(e) = crate::state::backup_manifest_into_run(&place.paths, run_stamp, before) {
            crate::ui::warn("  ", format_args!("the record of what ssai manages was not backed up with this run ({e:#}) — `ssai restore` cannot bring it back"));
        }
        out.unsaved = manifest.save(&place.paths).context("the record of what ssai manages could not be saved").err();
    }
    out
}

/// Say which tools get a new key, in every place, and ask once. Asked before
/// anything is written, so a no changes nothing.
fn ask_for_new_keys(settled: &[Settled], yes: bool, withdrew: bool) -> Result<()> {
    let mut dead: Vec<String> = Vec::new();
    for (name, _) in settled.iter().flat_map(|s| &s.dead) {
        let name = format!("\"{name}\"");
        if !dead.contains(&name) {
            dead.push(name);
        }
    }
    let splitting: BTreeSet<&str> = settled.iter().flat_map(|s| s.splitting.iter().map(String::as_str)).collect();
    if !dead.is_empty() {
        println!(
            "Gateway key(s) {} no longer work (revoked or expired) — each tool using one gets a new key, \
             written into its config.",
            dead.join(", ")
        );
    }
    if !splitting.is_empty() {
        println!(
            "These tools share a gateway key with another tool; each gets a key of its own, written into its config: {}.",
            splitting.iter().copied().collect::<Vec<_>>().join(", ")
        );
    }
    if dead.is_empty() && splitting.is_empty() {
        return Ok(());
    }
    if !yes && !confirm("Create the new key(s)?")? {
        if withdrew {
            bail!("aborted — no key was created; only the MCP servers named above were taken out of your tools");
        }
        bail!("aborted — nothing was changed");
    }
    // Tools this filtered run leaves out keep the dead key until their own sync.
    let left_out: BTreeSet<&str> = settled
        .iter()
        .flat_map(|s| {
            s.manifest.hosts.get(&s.entry_key).into_iter().flat_map(|ws| &ws.clients).filter(move |c| {
                !s.selected.contains(&c.client_id) && c.key_id.is_some_and(|id| s.dead.iter().any(|(_, dead)| *dead == id))
            })
        })
        .map(|c| c.client_id.as_str())
        .collect();
    if !left_out.is_empty() {
        println!(
            "  {} also use a key that no longer works and are not in this run — run `ssai sync` for them too.",
            left_out.into_iter().collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

/// Write one place's sync, as [`settle`] decided it.
async fn write(settled: Settled, session: &ActiveSession, keys: &mut Keys, run_stamp: &str) -> Result<()> {
    let Settled {
        manifest_before,
        place: Place { paths, .. },
        mut manifest,
        entry_key,
        workspaces,
        selected,
        local_slugs,
        withdrawn,
        plans,
        recorded_templates,
        groups,
        mut choices,
        keep_operators,
        ..
    } = settled;
    let api = &session.api;
    // Whether this manifest is a project's: its clients with a project form
    // are written at their project-local path.
    let in_project = paths.project_root().is_some();
    let others = manifest.files_of_other_hosts(&entry_key);
    // The record as it now stands is what the writes below merge against.
    let ws = manifest.hosts.get(&entry_key).cloned().unwrap_or_default();
    let partial = selected.len() < ws.clients.len();
    // Each client's sign-in flag and the MCP servers `ssai run` gives it, as the
    // gateway answered this run, applied to the record at the end
    // ([`crate::state::ManagedClient::sign_in`], `run_mcp`).
    let mut seen: Vec<(String, Option<bool>, streamscope_client_templates::run_mcp::Servers)> = Vec::new();
    let records = crate::state::FileRecords { ws: &ws, others: &others };
    let external_sha = keys.external.as_deref().map(|k| sha256_hex(k.as_bytes()));

    // ----- Per-group bundle + render -----
    let write_mode = WriteMode { dry_run: false, print: false, verbose: false };
    // A client whose withdrawal failed is a failed client, whatever follows.
    let mut failures: Vec<String> = withdrawn.failed;
    // Written project configs (holding a key) that could not be git-ignored.
    let mut unignored: Vec<String> = Vec::new();
    let mut wrote_total = 0usize;
    let mut total_selected = 0usize;
    let mut any_change = withdrawn.changed;
    // Refresh the egress allowlist (`ssai run`) from this run's base URLs.
    let mut proxy_origins: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // What each workspace offers, as its last bundle answered.
    let mut client_access: BTreeMap<uuid::Uuid, crate::api::ClientAccess> = BTreeMap::new();
    // Clients the administrator no longer offers: left as they are.
    let mut disabled: Vec<String> = Vec::new();
    // A floor refusal ends the loop; what is written is still recorded below.
    let mut refusal: Option<anyhow::Error> = None;

    for group in &groups {
        let forward_auth = matches!(group.mode, Mode::Byok);
        let group_sig = group.signature();
        let group_clients: Vec<&ClientPlan> = group.indices.iter().map(|&i| &plans[i]).collect();
        let selected_here: Vec<&ClientPlan> = group_clients
            .iter()
            .copied()
            .filter(|p| selected.contains(&p.client_id))
            .collect();
        if selected_here.is_empty() {
            continue;
        }
        total_selected += selected_here.len();
        if idle(group, &plans, &recorded_templates) {
            println!("{}", super::provision::nothing_to_write_line(&group.client_id));
            seen.push((group.client_id.clone(), None, Default::default()));
            continue;
        }

        let workspace_id = *workspaces
            .get(&group.client_id)
            .with_context(|| format!("no workspace was settled for {}", group.client_id))?;

        // Key for this group.
        let mut reused_plaintext: Option<String> = None;
        // The configs must be rewritten with another key (a replacement or the
        // device's), whatever the gateway-side etag says.
        let mut key_changed = false;
        // Minted by this run — the only key `sync` records as the tool's
        // device key: one it kept may be a `provision --key-name`/`--key-ttl`
        // key, which is not the tool's to share.
        let mut minted = false;
        let key_spec = if let Some(ext) = &keys.external {
            Some(KeySpec::external(ext.starts_with("vk-")))
        } else {
            let choice = choices
                .remove(&group_sig)
                .ok_or_else(|| anyhow::anyhow!("no key was settled for {}", group.client_id))?;
            // The key this command created for the tool in the place before
            // this one serves it here too: a tool has one key per workspace.
            let choice = match choice {
                KeyChoice::Mint { replaces, old_live, had_key: true } => {
                    match keys.minted.find(&session.key, workspace_id, &group.client_id, group.mode.as_str(), group.provider_id) {
                        Some(key) => KeyChoice::Device { key: key.clone(), replaces },
                        None => KeyChoice::Mint { replaces, old_live, had_key: true },
                    }
                }
                settled => settled,
            };
            match choice {
                KeyChoice::Own(k) => {
                    reused_plaintext = Some(k.plaintext);
                    Some(KeySpec::reuse(k.id, forward_auth))
                }
                KeyChoice::Device { key, replaces } => {
                    crate::ui::note(
                        "",
                        format_args!(
                            "{}: now uses its key \"{}\" from this device{}",
                            group.client_id,
                            key.name,
                            replaces.map(|r| format!(" in place of \"{}\"", r.name)).unwrap_or_default()
                        ),
                    );
                    key_changed = true;
                    reused_plaintext = Some(key.plaintext);
                    Some(KeySpec::reuse(key.id, forward_auth))
                }
                KeyChoice::Mint { replaces, old_live, had_key } => {
                    minted = true;
                    // A replacement (a dead key was confirmed for the whole run
                    // above; a live one is shared with another tool, which keeps
                    // it) or a dangling record: the fresh key must reach the
                    // config, whatever the etag says.
                    if had_key {
                        if replaces.is_some() && old_live {
                            crate::ui::note("", format_args!("{} gets a gateway key of its own", group.client_id));
                        }
                        key_changed = true;
                    }
                    // A fresh key for the tool: a dead or shared one's
                    // replacement (above), or — nothing recorded, spec-OAuth
                    // MCP-only — one the server mints only if a template embeds
                    // a key, honouring the same TTL rules.
                    Some(KeySpec::mint(None, Some(super::provision::key_prefix(session.ci, group)), keys.expires_at, forward_auth))
                }
            }
        };

        // Send the WHOLE group (so the etag matches provision time); write only
        // the selected subset.
        let bundle = api
            .provision_bundle(&BundleRequest {
                // Not for a key `ssai run-key` could not look up.
                run_keys: keys.external.is_none(),
                workspace_id,
                clients: group_clients
                    .iter()
                    .map(|p| BundleSelection {
                        client_id: p.client_id.clone(),
                        template_index: p.template_index,
                    })
                    .collect(),
                key: key_spec,
                llm_provider_id: group.provider_id,
                mcp_servers: group.mcp_selections(),
                mcp_local_servers: group.mcp_local_selections(),
            })
            .await;
        // One group's bundle is one gateway call, and a refusal is about that
        // group's clients — a client whose profile or MCP servers no longer
        // render must not take the others' convergence with it.
        let bundle = match bundle {
            Ok(mut b) => {
                crate::gateway_address::settle(&mut b, keys.external.is_some() || crate::run_keys::ci_job());
                b
            }
            Err(e) if crate::api::error_code(&e) == Some(crate::api::CLIENT_DISABLED) => {
                disabled.extend(selected_here.iter().map(|p| p.client_id.clone()));
                continue;
            }
            // A floor refusal is about the CLI, not the group: every later
            // call is refused too, and the refusal is what updates the CLI.
            Err(e) if refused(&e) => {
                refusal = Some(e);
                break;
            }
            Err(e) => {
                let names: Vec<String> =
                    selected_here.iter().map(|p| p.client_id.clone()).collect();
                crate::ui::error("", format_args!("{}: {e:#}", names.join(", ")));
                failures.extend(names);
                continue;
            }
        };

        client_access.insert(workspace_id, bundle.client_access.clone());
        let plaintext = resolve_bundle_plaintext(
            &bundle,
            reused_plaintext,
            keys.external.as_deref(),
            "re-run ssai provision to converge",
        )?;

        // A key this run minted becomes the tool's key for every project (see
        // `ToolKeys`); a CI or out-of-band key is not ours to hand on, and one
        // minted under `--key-ttl` expires on every project that would reuse it.
        if minted
            && let (Some(k), Some(plain)) = (&bundle.key, &plaintext)
        {
            keys.minted.record(
                &session.key,
                ToolKey {
                    workspace_id,
                    client_id: group.client_id.clone(),
                    mode: group.mode.as_str().to_string(),
                    provider_id: group.provider_id,
                    key: ManifestKey {
                        id: k.id,
                        name: k.name.clone(),
                        plaintext: plain.clone(),
                        forward_auth: k.forward_auth,
                    },
                },
            );
            if keys.device_keys && !keys.own_ttl {
                super::provision::record_device_key(&mut keys.device, &session.key, workspace_id, group, k, plain);
            }
        }

        // No-op detection for this group.
        let unchanged = ws.group_etags.get(&group_sig).map(String::as_str)
            == Some(crate::gateway_address::etag(&bundle).as_ref())
            && (ws.external_key_sha256 == external_sha || keep_operators.is_some())
            && !key_changed;
        // Whether each client is on a sign-in pass-through is read from this
        // answer whatever else changed: a record written before the field
        // existed, by an older ssai, must not keep `ssai run` from reaching the
        // sign-in's renewal host just because the bundle did not move.
        for cb in &bundle.clients {
            let sign_in = matches!(cb.placeholders.get("sign_in"), Some(streamscope_client_templates::Value::Bool(true)));
            seen.push((cb.client_id.clone(), Some(sign_in), super::given_mcp::servers(cb, in_project)?));
        }
        let mut to_write: Vec<&ClientPlan> = selected_here.clone();
        if unchanged {
            // Even unchanged gateway-side, a provisioned file that vanished
            // locally is re-written — sync's contract is convergence.
            to_write.retain(|p| {
                ws.clients
                    .iter()
                    .find(|c| c.client_id == p.client_id)
                    .map(|c| {
                        c.files
                            .iter()
                            .any(|f| !expand_tilde(&f.path).map(|p| p.exists()).unwrap_or(true))
                    })
                    .unwrap_or(false)
            });
            if to_write.is_empty() {
                continue;
            }
            println!(
                "Config file(s) of {} are missing on this machine — writing them again.",
                to_write
                    .iter()
                    .map(|p| p.client_id.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        any_change = true;

        let write_set: std::collections::HashSet<&str> =
            to_write.iter().map(|p| p.client_id.as_str()).collect();
        let key_id = bundle.key.as_ref().map(|k| k.id);
        let mut managed: Vec<ManagedClient> = Vec::new();
        let mut group_failed = false;
        for cb in &bundle.clients {
            if let Some(origin) = super::provision::proxy_origin_of(cb) {
                proxy_origins.insert(origin);
            }
            if !write_set.contains(cb.client_id.as_str()) {
                continue;
            }
            match provision_one(cb, plaintext.as_deref(), &write_mode, run_stamp, &records, &paths, &mut unignored) {
                Ok(Some(mut m)) => {
                    m.mode = group.mode.as_str().to_string();
                    m.provider_id = group.provider_id;
                    m.key_id = key_id;
                    m.workspace_id = Some(workspace_id);
                    m.mcp_server_ids = group.mcp_server_ids.clone();
                    m.mcp_off_server_ids = group.mcp_off_ids.clone();
                    m.mcp_local_servers = super::provision::managed_local(
                        &group.mcp_local_server_ids,
                        &local_slugs,
                        std::mem::take(&mut m.mcp_local_servers),
                    );
                    m.mcp_local_commands = super::provision::local_commands_written(cb, in_project);
                    // The developer sees a launch an administrator added or
                    // changed, as it is applied.
                    let before = ws.clients.iter().find(|c| c.client_id == cb.client_id).map(|c| &c.mcp_local_commands);
                    for line in super::provision::changed_local_command_lines(before, &m.mcp_local_commands) {
                        println!("{}: {line}", cb.client_id);
                    }
                    managed.push(m);
                    wrote_total += 1;
                }
                Ok(None) => {}
                Err(e) => {
                    crate::ui::error("", format_args!("{}: {e:#}", cb.client_id));
                    failures.push(cb.client_id.clone());
                    group_failed = true;
                }
            }
            super::provision::print_mcp_warnings(cb, in_project);
        }

        // Record this group. The etag stamps only on a full, clean write of THIS
        // group (one tool) — a failure in it must keep the next sync
        // re-converging it. A filtered run that wrote the group whole stamps it;
        // an unrelated group's failure must not freeze a clean group's etag, so
        // gate on this group, not global state.
        let stamp_etag = !group_failed && write_set.len() == group_clients.len();
        let entry = manifest.hosts.entry(entry_key.clone()).or_default();
        record_group(
            entry,
            bundle.key.as_ref(),
            &crate::gateway_address::etag(&bundle),
            plaintext.as_deref(),
            keys.external.as_deref(),
            &group_sig,
            stamp_etag,
            managed,
        );
    }

    {
        let entry = manifest.hosts.entry(entry_key.clone()).or_default();
        for (client_id, sign_in, run_mcp) in seen {
            if let Some(c) = entry.clients.iter_mut().find(|c| c.client_id == client_id) {
                c.sign_in = sign_in.unwrap_or(c.sign_in);
                c.run_mcp = run_mcp;
            }
        }
        if !proxy_origins.is_empty() {
            entry.proxy_origins = proxy_origins.into_iter().collect();
        }
        for (workspace_id, access) in client_access {
            super::provision::record_access(&entry_key, workspace_id, access);
        }
        if keep_operators.is_some() {
            entry.external_key_sha256 = keep_operators;
        }
        super::provision::prune_unused_etags(entry);
        // Only prune orphaned keys after a clean run — a failed group records a
        // (possibly re-minted) key whose client wasn't written, and pruning it
        // here would strand it.
        // A refused run did not reach every group either.
        if failures.is_empty() && refusal.is_none() {
            super::provision::note_unused_keys(&prune_unused_keys(entry));
        }
        // Best effort: the configs are written, and the manifest recording them
        // (with the keys they hold) must be saved even if its backup copy fails.
        if let Err(e) = crate::state::backup_manifest_into_run(&paths, run_stamp, &manifest_before) {
            crate::ui::warn("  ", format_args!("the record of what ssai manages was not backed up with this run ({e:#}) — `ssai restore` cannot bring it back"));
        }
        manifest.save(&paths)?;
    }
    if let Some(e) = refusal {
        return Err(e);
    }

    if !disabled.is_empty() {
        crate::ui::warn("", format_args!(
            "{} {} disabled by your administrator — not offered to this workspace; their files are left as \
             they are (`ssai forget` stops ssai managing them)",
            disabled.join(", "),
            if disabled.len() == 1 { "is" } else { "are" },
        ));
    }
    if !failures.is_empty() {
        if failures.len() < total_selected {
            bail!(PartialWrite(format!(
                "{} of {} tools failed: {}",
                failures.len(),
                total_selected,
                failures.join(", ")
            )));
        }
        bail!("sync failed for: {}", failures.join(", "));
    }
    super::provision::unignored_failure(&unignored)?;
    if !any_change {
        crate::ui::success_out("", "Up to date — nothing to change.");
    } else if partial {
        crate::ui::success_out("", format_args!("Synced {wrote_total} of {} tool(s).", ws.clients.len()));
    } else {
        crate::ui::success_out("", format_args!("Synced {wrote_total} tool(s)."));
    }
    Ok(())
}

/// Whether `e` is the gateway refusing this CLI as too old: it ends the pass,
/// never one tool's failure, so the refusal reaches its update handling.
fn refused(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<crate::UpgradeRequired>())
}

/// The new-version check, at most once a day per organisation — a `--watch`
/// would otherwise ask on every pass: the notice, or the update itself where
/// the administrator's profile says so ([`super::update::keep_current`]). A
/// switch last read off is read again on every pass — one `/auth/me`, the
/// price of a switch turned on applying at once rather than a day later; one
/// read on needs no second look that day.
/// `attempted`: the caller recorded today's attempt itself (`ssai run`), so
/// the stamp it wrote does not count as a check made.
/// Best effort, never fails the sync — but a floor refusal of its `/auth/me`
/// is returned: it is the pass's answer, before anything else can fail.
pub(crate) async fn update_notice(
    api: &crate::api::ApiClient,
    session_key: &str,
    ci: bool,
    attempted: bool,
) -> Result<()> {
    let origin = api.origin.as_str();
    let mut stamps = UpdateCheckFile::load();
    let now = chrono::Utc::now();
    let checked_today = !attempted && super::update::checked_today(&stamps, origin, session_key);
    let remembered = super::update::remembered_switch(&stamps, origin, session_key);
    if !reads_switch(checked_today, remembered) {
        return Ok(());
    }
    // A refused CLI is updated by the refusal itself; a switch that cannot be
    // read otherwise is the one last read.
    let auto = match api.me().await {
        Ok(me) => me.cli_auto_update,
        Err(e) if refused(&e) => return Err(e),
        Err(_) => remembered,
    };
    if !checks(checked_today, auto) {
        return Ok(());
    }
    let checked = super::update::keep_current(origin, &api.portal, session_key, auto, &mut stamps).await.then_some(now);
    let _ = super::update::save_own(&stamps, origin, session_key, ci, checked);
    Ok(())
}

/// Whether a sync pass reads the switch: on its first check of the day, and
/// on every pass while the switch was last read off.
fn reads_switch(checked_today: bool, remembered: bool) -> bool {
    !checked_today || !remembered
}

/// Whether a pass that read the switch `auto` makes the check: its first of
/// the day, or a switch turned on since.
fn checks(checked_today: bool, auto: bool) -> bool {
    !checked_today || auto
}

#[cfg(test)]
mod update_check_tests {
    use super::{checks, reads_switch};

    /// Whether a pass checks, given today's stamp, the switch last read and
    /// the switch read now (when it reads it).
    fn pass(checked_today: bool, remembered: bool, now: bool) -> bool {
        reads_switch(checked_today, remembered) && checks(checked_today, now)
    }

    #[test]
    fn the_check_is_daily_unless_the_switch_was_just_turned_on() {
        // Not checked today: the switch is read and the check made, whatever it says.
        assert!(reads_switch(false, true) && reads_switch(false, false));
        assert!(pass(false, false, false) && pass(false, true, true) && pass(false, true, false));
        // Checked today with the switch on: not even read.
        assert!(!reads_switch(true, true));
        assert!(!pass(true, true, true));
        // Checked today with it off: read on every pass, checked once it is on.
        assert!(reads_switch(true, false));
        assert!(pass(true, false, true));
        assert!(!pass(true, false, false));
    }
}

#[cfg(test)]
mod key_choice_tests {
    use super::*;
    use std::assert_matches;
    use crate::commands::provision::choose_key;
    use crate::state::WorkspaceManifest;

    const A: &str = "aaaaaaaa-0000-0000-0000-000000000001";
    const B: &str = "bbbbbbbb-0000-0000-0000-000000000002";

    fn key(id: &str) -> ManifestKey {
        serde_json::from_value(serde_json::json!({
            "id": id, "name": format!("k-{}", &id[..4]), "plaintext": "sk-x", "forward_auth": false
        }))
        .unwrap()
    }

    /// `opencode` and `claude-code` both recorded on key `opencode_key`
    /// (`claude_key` for the second when given).
    fn ws(opencode_key: &str, claude_key: &str) -> WorkspaceManifest {
        let client = |id: &str, k: &str| serde_json::json!({
            "client_id": id, "template_index": 0, "last_provisioned": "2026-10-09T12:00:00Z",
            "mode": "gateway", "provider_id": null, "key_id": k, "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {}, "files": [],
            "launch_command": null
        });
        let mut keys = serde_json::Map::new();
        for k in [opencode_key, claude_key] {
            keys.insert(k.to_string(), serde_json::to_value(key(k)).unwrap());
        }
        serde_json::from_value(serde_json::json!({
            "clients": [client("opencode", opencode_key), client("claude-code", claude_key)],
            "keys": keys, "group_etags": {}, "proxy_origins": []
        }))
        .unwrap()
    }

    fn opencode() -> Group {
        Group {
            client_id: "opencode".into(),
            mode: Mode::Gateway,
            provider_id: None,
            mcp_server_ids: vec![],
            mcp_local_server_ids: vec![],
            mcp_off_ids: Vec::new(),
            indices: vec![0],
        }
    }

    #[test]
    fn the_tools_own_live_key_is_kept() {
        let c = choose_key(&ws(A, B), &opencode(), |_| true, Some(key(B)));
        assert_matches!(c, KeyChoice::Own(k) if k.id.to_string() == A);
    }

    #[test]
    fn a_shared_key_gives_way_to_the_devices_key_for_the_tool() {
        let c = choose_key(&ws(A, A), &opencode(), |_| true, Some(key(B)));
        assert_matches!(c, KeyChoice::Device { key, replaces: Some(r) } if key.id.to_string() == B && r.id.to_string() == A);
    }

    #[test]
    fn a_shared_key_without_a_device_key_is_replaced_by_a_mint_that_knows_it_was_live() {
        let c = choose_key(&ws(A, A), &opencode(), |_| true, None);
        assert_matches!(c, KeyChoice::Mint { replaces: Some(_), old_live: true, .. });
        let dead = choose_key(&ws(A, A), &opencode(), |_| false, None);
        assert_matches!(dead, KeyChoice::Mint { replaces: Some(_), old_live: false, .. });
    }

    #[test]
    fn a_tool_new_to_the_manifest_takes_the_devices_key() {
        let mut w = ws(A, B);
        w.clients.retain(|c| c.client_id != "opencode");
        let c = choose_key(&w, &opencode(), |_| true, Some(key(B)));
        assert_matches!(c, KeyChoice::Device { replaces: None, .. });
    }

    #[test]
    fn a_dangling_record_mints_and_rewrites() {
        let mut w = ws(A, B);
        w.keys.remove(&A.parse().unwrap());
        let c = choose_key(&w, &opencode(), |_| true, None);
        assert_matches!(c, KeyChoice::Mint { replaces: None, had_key: true, .. });
    }

    #[test]
    fn a_tool_recorded_without_a_key_ignores_the_device_key() {
        let mut w = ws(A, B);
        w.clients[0].key_id = None;
        let c = choose_key(&w, &opencode(), |_| true, Some(key(B)));
        assert_matches!(c, KeyChoice::Mint { replaces: None, had_key: false, .. });
    }

    #[test]
    fn a_dead_own_key_takes_the_devices_live_one() {
        let c = choose_key(&ws(A, B), &opencode(), |id| id.to_string() == B, Some(key(B)));
        assert_matches!(c, KeyChoice::Device { .. });
    }
}
