//! What each launcher does with the check: on this machine, for the Windows
//! sandbox account, and inside a container as the agent.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{after_run, at_launch, local_mcp, Found, FoundServer, OwnTrust, Reads, Roots, Run, Trust};
use crate::sandbox::{profiles, protect, LaunchSpec, Tier};

/// What a run is held against, read once before it starts.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    pub trust: Trust,
    /// `None`: what the developer trusted does not count (a folder of
    /// projects, or a trust file that does not read).
    pub own: Option<OwnTrust>,
    /// Every origin of the gateway.
    pub gateway: Vec<String>,
    /// The gateway's record and the workspace the run is for: a container is
    /// given that workspace's skills alone.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub workspace: Option<(String, uuid::Uuid)>,
}

/// The check of a run on this machine, kept until the run ends.
pub struct Here {
    /// `own` left out where it does not count.
    rules: Rules,
    roots: Roots,
    clients: Vec<&'static profiles::AgentProfile>,
    args: Vec<String>,
    env: Vec<(String, String)>,
    /// The environment of the Windows sandbox account, where one runs the client.
    account: Option<Vec<(String, String)>>,
    before: Found,
}

/// The value of `name` for the client: what the launch gives it last, else
/// what it inherits. `account`: the Windows sandbox account's own environment,
/// which a client there inherits in place of the developer's.
///
/// An inherited `USERPROFILE` is a home the check reads already: as a client's
/// variable it would hide the ones after it (`OCR_HOME`).
pub(super) fn value(env: &[(String, String)], account: Option<&[(String, String)]>, name: &str) -> Option<PathBuf> {
    let same = |k: &str| same_name(k, name);
    let last = |vars: &[(String, String)]| vars.iter().rev().find(|(k, _)| same(k)).map(|(_, v)| std::ffi::OsString::from(v));
    let inherited = || if same("USERPROFILE") { None } else { account.map_or_else(|| std::env::var_os(name), last) };
    last(env).or_else(inherited).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn same_name(a: &str, b: &str) -> bool {
    if cfg!(windows) { a.eq_ignore_ascii_case(b) } else { a == b }
}

fn clients_of(spec: &LaunchSpec) -> Vec<&'static profiles::AgentProfile> {
    profiles::agent_for(&spec.command).into_iter().chain(spec.tool_clients.iter().map(|t| t.profile)).collect()
}

impl Here {
    /// Read and judge what `spec`'s clients would load, and print it.
    /// `Err`: the client must not start. `args`: the developer's own, before
    /// a launcher adds any. `account`: the Windows sandbox account's home,
    /// read beside the developer's own, and its environment.
    pub fn check(spec: &LaunchSpec, args: &[String], tier: Tier, account: Option<(PathBuf, Vec<(String, String)>)>) -> Result<Option<Here>> {
        let Some(mut here) = Here::of(spec, args, tier, account)? else { return Ok(None) };
        let check = here.with(|run| at_launch(run, &here.rules.trust, here.rules.own.as_ref()));
        if let Some(text) = check.text(&spec.command) {
            eprintln!("{text}");
        }
        if check.refuses() {
            return Err(Refused.into());
        }
        here.before = check.found;
        Ok(Some(here))
    }

    /// The MCP servers `spec`'s clients have here that are not the gateway's,
    /// read from the developer's own home and project.
    pub fn own_servers(spec: &LaunchSpec) -> Result<Vec<FoundServer>> {
        let here = Here::of(spec, &spec.args, Tier::Native, None)?;
        Ok(here.map(|h| h.with(|run| local_mcp::servers(run, &local_mcp::configs(run)))).unwrap_or_default())
    }

    fn of(spec: &LaunchSpec, args: &[String], tier: Tier, account: Option<(PathBuf, Vec<(String, String)>)>) -> Result<Option<Here>> {
        let Some(mut rules) = spec.rules.clone() else { return Ok(None) };
        let sandboxed = tier == Tier::Native;
        let home = crate::state::home_dir().context("find the home folder")?;
        // What the developer trusts is for a sandboxed run of one project.
        if !sandboxed || dunce::canonicalize(&home).is_ok_and(|h| h == spec.project_root) {
            rules.own = None;
        }
        let (homes, account) = account.unzip();
        Ok(Some(Here {
            account,
            rules,
            roots: Roots {
                homes: std::iter::once(home).chain(homes).collect(),
                project: spec.project_root.clone(),
                cwd: spec.cwd.clone(),
                main_checkout: protect::resolve(&spec.project_root).stat_only.into_iter().next(),
                project_key: crate::commands::project_network::project_key(&spec.project_root),
                reads: if sandboxed && !cfg!(target_os = "macos") { Reads::Granted } else { Reads::Open },
                container: false,
            },
            clients: clients_of(spec),
            args: args.to_vec(),
            env: spec.env.clone(),
            before: Found::default(),
        }))
    }

    /// Say what is new or changed once the client has ended.
    pub fn after(&self) {
        if let Some(text) = self.with(|run| after_run(run, &self.rules.trust, self.rules.own.as_ref(), &self.before)) {
            eprintln!("{text}");
        }
    }

    fn with<T>(&self, ask: impl FnOnce(&Run) -> T) -> T {
        ask(&Run {
            roots: self.roots.clone(),
            clients: self.clients.clone(),
            args: &self.args,
            var: &|name| value(&self.env, self.account.as_deref(), name),
            launched: &|name| self.env.iter().any(|(k, v)| same_name(k, name) && !v.is_empty()),
            gateway: &self.rules.gateway,
        })
    }
}

/// The client was not started, and the check said why.
#[derive(Debug)]
pub struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not started: see above")
    }
}

impl std::error::Error for Refused {}

/// What the check inside a container is given, in a file of the run's.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InContainer {
    trust: Trust,
    own: Option<OwnTrust>,
    gateway: Vec<String>,
    project_key: String,
    command: String,
    /// By program name.
    clients: Vec<String>,
    args: Vec<String>,
    project: PathBuf,
    cwd: PathBuf,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl InContainer {
    /// `project` and `cwd`: where they are in the container.
    pub fn of(spec: &LaunchSpec, project: &str, cwd: &str) -> Option<InContainer> {
        let rules = spec.rules.as_ref()?;
        Some(InContainer {
            trust: rules.trust.clone(),
            own: rules.own.clone(),
            gateway: rules.gateway.clone(),
            project_key: crate::commands::project_network::project_key(&spec.project_root),
            command: spec.command.clone(),
            clients: clients_of(spec).iter().map(|a| a.names[0].to_string()).collect(),
            args: spec.args.clone(),
            project: project.into(),
            cwd: cwd.into(),
        })
    }

    /// `ssai __trust-check`, run as the agent with its environment: print
    /// what was found, for the developer, and give it for [`Self::after`];
    /// `None` when the client must not start.
    pub fn before(&self) -> Result<Option<Found>> {
        let check = self.with(|run| at_launch(run, &self.trust, self.own.as_ref()))?;
        if let Some(text) = check.text(&self.command) {
            eprintln!("{text}");
        }
        Ok((!check.refuses()).then_some(check.found))
    }

    /// Say what is new or changed since `before`, once the client has ended.
    pub fn after(&self, before: &Found) -> Result<()> {
        if let Some(text) = self.with(|run| after_run(run, &self.trust, self.own.as_ref(), before))? {
            eprintln!("{text}");
        }
        Ok(())
    }

    fn with<T>(&self, ask: impl FnOnce(&Run) -> T) -> Result<T> {
        Ok(ask(&Run {
            roots: Roots {
                homes: vec![crate::state::home_dir().context("find the home folder")?],
                project: self.project.clone(),
                cwd: self.cwd.clone(),
                main_checkout: None,
                project_key: self.project_key.clone(),
                reads: Reads::Open,
                container: true,
            },
            clients: self.clients.iter().filter_map(|n| profiles::agent_for(n)).collect(),
            args: &self.args,
            var: &|name| value(&[], None, name),
            launched: &|_| false,
            gateway: &self.gateway,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_of_the_account_inherits_the_accounts_variables() {
        let of = |k: &str, v: &str| [(k.to_string(), v.to_string())];
        let (env, account) = (of("CODEX_HOME", "/run/codex"), of("XDG_CONFIG_HOME", "/account/cfg"));
        let get = |name| value(&env, Some(&account), name);
        assert_eq!((get("CODEX_HOME"), get("XDG_CONFIG_HOME")), (Some("/run/codex".into()), Some("/account/cfg".into())));
        // `PATH` stands for a variable the developer has.
        assert!(value(&env, None, "PATH").is_some() && get("PATH").is_none());
        let home = of("USERPROFILE", "/account");
        assert_eq!((value(&[], Some(&home), "USERPROFILE"), value(&home, None, "USERPROFILE")), (None, Some("/account".into())));
    }
}
