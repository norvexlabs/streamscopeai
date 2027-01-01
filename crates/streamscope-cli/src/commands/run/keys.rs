//! The keys a run is given in place of those its tools are configured with.

use super::*;

/// What names a key to the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) workspace: uuid::Uuid,
    pub(super) key: uuid::Uuid,
}

/// The gateway (`sk-`) key a client's config embeds: what a run key stands in
/// for.
#[derive(Clone)]
pub(super) struct ParentKey {
    /// The client's workspace and the key's id; `None` where none is recorded,
    /// and the key can have no run key.
    pub(super) named: Option<Named>,
    pub(super) plaintext: String,
    /// The launched client's own. Not, where it runs on the developer's own
    /// provider key and only a tool it may start holds a gateway key: the
    /// client's variables are then left alone.
    pub(super) own: bool,
    /// Whether the client's models come from the gateway, not only its MCP
    /// servers.
    pub(super) models: bool,
}

impl ParentKey {
    pub(super) fn of(ws: &crate::state::WorkspaceManifest, client: &ManagedClient) -> Option<Self> {
        // A client written with an out-of-band key (`STREAMSCOPE_GATEWAY_KEY`)
        // records no id. `external_key_sha256` says nothing of this client: it
        // is the workspace's, set by whichever tool was written last.
        let key = ws.keys.get(&client.key_id?).filter(|k| !k.forward_auth)?;
        let named = client.workspace_id.map(|workspace| Named { workspace, key: key.id });
        Some(Self { named, plaintext: key.plaintext.clone(), own: true, models: client.provider_id.is_some() })
    }

    /// The key a run of `client` stands in for: the client's, else that of a
    /// tool it may start (`tools`, by client id), which asks the run for it.
    pub(super) fn of_run(ws: &crate::state::WorkspaceManifest, client: &ManagedClient, tools: &[sandbox::ToolClient]) -> Option<Self> {
        Self::of(ws, client).or_else(|| {
            ws.clients
                .iter()
                .filter(|c| tools.iter().any(|t| t.client_id == c.client_id))
                .find_map(|c| Self::of(ws, c))
                .map(|key| Self { own: false, ..key })
        })
    }
}

/// A pass-through key a run's client, or a tool it may run, is configured with.
pub(super) struct PassKey {
    /// As [`ParentKey::named`].
    pub(super) named: Option<Named>,
    pub(super) plaintext: String,
    /// The gateway's own address, where the files hold the sandbox's
    /// ([`crate::gateway_address`]).
    pub(super) origin: Option<String>,
    /// The launched client's.
    pub(super) own: bool,
}

impl PassKey {
    pub(super) fn of_run(ws: &crate::state::WorkspaceManifest, client: &ManagedClient, tools: &[sandbox::ToolClient]) -> Vec<Self> {
        let tools = ws.clients.iter().filter(|c| tools.iter().any(|t| t.client_id == c.client_id));
        let mut out: Vec<Self> = Vec::new();
        for (c, own) in std::iter::once((client, true)).chain(tools.map(|c| (c, false))) {
            let Some(key) = c.key_id.and_then(|id| ws.keys.get(&id)).filter(|k| k.forward_auth) else { continue };
            // Two tools on one key: the launched client's is the one asked for first.
            if !out.iter().any(|k| k.plaintext == key.plaintext && (k.origin.is_some() || c.gateway_origin.is_none())) {
                out.push(Self {
                    named: c.workspace_id.map(|workspace| Named { workspace, key: key.id }),
                    plaintext: key.plaintext.clone(),
                    origin: c.gateway_origin.clone(),
                    own,
                });
            }
        }
        out
    }
}

/// What every key of a run is asked with.
pub(super) struct Asked<'a> {
    pub(super) host_key: &'a str,
    pub(super) requirement: Requirement,
    pub(super) tier: sandbox::Tier,
    pub(super) run_id: uuid::Uuid,
}

impl Asked<'_> {
    /// The sandbox as the gateway names it. `None`: the run has none to state.
    pub(super) fn sandbox(&self) -> Option<&'static str> {
        match self.tier {
            sandbox::Tier::Native => Some("native"),
            sandbox::Tier::Docker => Some("docker"),
            sandbox::Tier::Off | sandbox::Tier::Learn => None,
        }
    }

    /// What a run key standing in for `named` is asked with; `None` where none
    /// is asked for. A CI job runs as a service account, which never is.
    pub(super) fn identity(&self, named: Option<Named>) -> Option<crate::run_keys::RunIdentity> {
        let named = named.filter(|_| self.requirement != Requirement::Off && !crate::run_keys::ci_job())?;
        Some(crate::run_keys::RunIdentity {
            host_key: self.host_key.to_string(),
            workspace_id: named.workspace,
            key_id: named.key,
            run_id: self.run_id,
            sandbox: self.sandbox()?,
        })
    }

    /// The run's first key, after a new sign-in where the workspace asks for one.
    pub(super) async fn start(&self, identity: crate::run_keys::RunIdentity) -> Result<std::sync::Arc<crate::run_keys::RunKeys>> {
        match crate::run_keys::RunKeys::start(identity.clone()).await {
            Err(e) if needs_sign_in(&e) && crate::ui::styled_prompts() => {
                crate::ui::ssai(format_args!("this workspace asks you to sign in again"));
                // Nothing is refused while it only observes, so nothing waits
                // on the sign-in either.
                if self.requirement == Requirement::Observe {
                    if !crate::commands::session::confirm("Sign in now? (No: start the tool without)")? {
                        return Err(e);
                    }
                    tokio::time::timeout(SIGN_IN_WAIT, sign_in_again(self.host_key)).await.context("the sign-in was not completed")??;
                } else {
                    sign_in_again(self.host_key).await?;
                }
                crate::run_keys::RunKeys::start(identity).await
            }
            started => started,
        }
    }
}

/// The run's pass-through keys, for the guard to exchange. The files of a
/// client whose workspace accepts only sandboxed runs lead to the guard, so it
/// has to know their keys whatever the workspace asks by now.
pub(super) async fn passes(
    keys: Vec<PassKey>,
    command: &str,
    asked: &Asked<'_>,
    roots: &[PathBuf],
    notices: &mut Vec<String>,
) -> Result<Vec<sandbox::pass::Pass>> {
    let mut out = Vec::new();
    for key in keys {
        let Some(origin) = key.origin else {
            if key.own && asked.requirement == Requirement::Enforce && !crate::run_keys::ci_job() {
                notices.push(format!(
                    "{command}'s configuration is from before this workspace asked for a sandboxed run: its requests are \
                     {}. Set it up again: ssai sync",
                    marked_or_refused(asked.requirement)
                ));
            }
            continue;
        };
        if asked.tier == sandbox::Tier::Off {
            if key.own {
                notices.push(format!(
                    "{command} was set up for a workspace that accepts only sandboxed runs: without a sandbox it does not \
                     reach the gateway"
                ));
            }
            continue;
        }
        let parent = || crate::run_keys::RunKeys::parent(key.plaintext.clone(), key.named.map(|n| n.workspace));
        let keys = match asked.identity(key.named) {
            None => parent(),
            Some(identity) if !key.own => crate::run_keys::RunKeys::later(identity),
            Some(identity) => match asked.start(identity).await {
                Ok(keys) => keys,
                Err(e) if asked.requirement == Requirement::Enforce => return Err(e.context(NO_RUN_KEY)),
                Err(e) => {
                    notices.push(format!("this run has no key of its own ({e:#}): its requests are {}", marked_or_refused(asked.requirement)));
                    parent()
                }
            },
        };
        let portal = asked.host_key.split('#').next().unwrap_or(asked.host_key);
        let http = sandbox::pass::http_to(&origin, portal, roots)?;
        out.push(sandbox::pass::Pass { written: key.plaintext, origin, keys, http });
    }
    Ok(out)
}

/// Said of a run that cannot start where the gateway would refuse all of it.
pub(super) const NO_RUN_KEY: &str = "this workspace only accepts requests from a sandboxed run, and this run could not get its key";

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
            .find_map(|(host_key, ws)| {
                let mut named = clients_named(&ws.clients, client);
                named.retain(|c| workspace.is_none() || c.workspace_id == workspace);
                keyless |= !named.is_empty();
                let (key, of) = named.into_iter().find_map(|c| Some((ParentKey::of(ws, c)?, c)))?;
                let source = AccessSource {
                    host_key: host_key.clone(),
                    workspace_id: of.workspace_id,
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
pub(super) async fn enforced_now(source: &AccessSource) -> bool {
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
pub(super) fn clients_named<'a>(clients: &'a [ManagedClient], name: &str) -> Vec<&'a ManagedClient> {
    let agent = crate::run_keys::agent(name);
    let same_program =
        |c: &&ManagedClient| !agent.is_empty() && c.launch_command.as_deref().is_some_and(|l| crate::run_keys::agent(l) == agent);
    let by_id = clients.iter().filter(|c| c.client_id == name);
    by_id.chain(clients.iter().filter(|c| c.client_id != name).filter(same_program)).collect()
}

/// A client of the run whose config holds a gateway key: its program, and the
/// files it was provisioned with.
pub(super) struct KeyReader<'a> {
    pub(super) agent: &'a str,
    pub(super) files: &'a [PathBuf],
}

impl KeyReader<'_> {
    /// Whether the client's models are asked with the run's key: its config
    /// asks `ssai run-key` or reads the key's variable, or it reads a variable
    /// that wins over the config. A config written before run keys has none of
    /// these and sends the key it holds. (`SSAI_MCP_AUTH`, Codex's, is for its
    /// MCP servers alone.)
    pub(super) fn sends_the_run_key(&self) -> bool {
        !crate::run_keys::model_variables(self.agent, "").is_empty()
            || self.names(crate::run_keys::COMMAND)
            || self.names(crate::run_keys::KEY_VAR)
    }

    /// Whether one of its files names `word`.
    pub(super) fn names(&self, word: &str) -> bool {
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
pub(super) async fn run_keys(
    parent: Option<ParentKey>,
    command: &str,
    readers: &[KeyReader<'_>],
    asked: &Asked<'_>,
    env: &mut Vec<(String, String)>,
    notices: &mut Vec<String>,
) -> Result<Option<std::sync::Arc<crate::run_keys::RunKeys>>> {
    let requirement = asked.requirement;
    if asked.sandbox().is_none() {
        return Ok(None);
    }
    let Some(parent) = parent else { return Ok(None) };
    let workspace = parent.named.map(|n| n.workspace);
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
    let Some(identity) = asked.identity(parent.named) else {
        return on_parent(env);
    };
    let started = async {
        let keys = asked.start(identity).await?;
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
            Err(e.context(NO_RUN_KEY))
        }
        Err(e) => {
            let whose = if parent.own { "its requests" } else { "the requests of the tools it starts" };
            notices.push(format!("this run has no key of its own ({e:#}): {whose} are {}", marked_or_refused(requirement)));
            on_parent(env)
        }
    }
}

/// What becomes of a request without a run's key, for a sentence to end on.
pub(super) fn marked_or_refused(requirement: Requirement) -> &'static str {
    match requirement {
        Requirement::Enforce => "refused by the gateway",
        _ => "recorded without a confirmed sandbox",
    }
}

/// Put `vars` before everything the run already sets: of two values the last
/// wins, so an `-e` of the developer's keeps the one it names.
pub(super) fn before_the_runs_own(env: &mut Vec<(String, String)>, vars: Vec<(String, String)>) {
    env.splice(0..0, vars);
}

/// Whether signing in again is what gets a run its key.
pub(super) fn needs_sign_in(e: &anyhow::Error) -> bool {
    e.downcast_ref::<crate::AuthRequired>().is_some() || crate::api::error_code(e) == Some("sign_in_too_old")
}

/// How long a run waits for a sign-in it can do without.
pub(super) const SIGN_IN_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

/// Sign in again to the gateway `host_key` names. Told on stderr: stdout is
/// the tool's.
pub(super) async fn sign_in_again(host_key: &str) -> Result<()> {
    let hosts = crate::state::HostsFile::load()?;
    // No entry after a logout: the key itself names the gateway.
    let device = hosts.hosts.get(host_key).and_then(|e| e.device_name.clone());
    crate::commands::login::sign_in(Some(portal_of(host_key)?), false, false, device, crate::commands::login::Tell::Stderr, crate::commands::login::Account::TheSame)
        .await
        .context("the sign-in did not complete")
}
