//! `ssai __sandbox-init` — PID 1 of a docker-tier container. Plain std, no
//! async runtime: a runtime's own child reaper would race the `waitpid(-1)`
//! a PID 1 must run.
//!
//! In order: take every signal it handles (blocked, then read in one loop —
//! PID 1 has no default action for a signal it does not handle); start the
//! relay (`127.0.0.1:<port>` → the guard's socket — the container's only
//! way out); listen on each forwarded port's socket in the socket dir (the
//! host's way to a server on the container's loopback); with an engine inside, route every connection to the guard
//! (`routing.rs`) and listen on the routing stub's address too (the proxy
//! the variables name, which the engine's containers reach), give the engine
//! its own cgroup and start `dockerd`; for a compose-based devcontainer, start its
//! side services in that engine (as the agent) and wait until each is ready;
//! run the project's lifecycle commands as the image's user (the
//! create ones only when this home has not run them on this image); start
//! the agent as that user; then reap every child
//! until the agent exits, and exit with its status, written to the exit file
//! first (podman's own failures share exit codes 125–127 with the agent's).
//!
//! Init stays the container's root — the engine and the cgroup tree need it;
//! only the agent drops to its user. Signals: SIGTERM and SIGHUP are passed
//! to the agent (podman's conmon holds the terminal, which never hangs up on
//! its own). On a terminal, Ctrl-C and SIGWINCH reach the agent from the
//! terminal itself (passing them on would deliver them twice); without one,
//! podman hands SIGINT to init, which passes it on.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::config::Step;
use crate::sandbox::relay::relay;

/// What init starts, written by the launcher to the run dir.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Start {
    /// The agent's argv; `argv[0]` is looked up on the agent's `PATH`.
    pub argv: Vec<String>,
    /// Laid over the image's environment (init's own), last entry winning.
    pub env: Vec<(String, String)>,
    /// Where the project is mounted: where the lifecycle commands run.
    pub workspace: String,
    /// Run before the agent when the home has no marker for `create_key`,
    /// which they write once they all succeed.
    pub create_steps: Vec<Step>,
    /// Run before the agent on every run, after the create ones.
    pub start_steps: Vec<Step>,
    /// What the create commands are run for: the base image and the commands.
    pub create_key: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// Directories under `home` that the runtime created to mount a file
    /// into (as root, inside the home volume): the agent's own, like the
    /// home's top, or the client cannot write beside its config.
    pub home_dirs: Vec<String>,
    pub cwd: String,
    /// The guard's socket, and the loopback port the relay listens on.
    pub guard_socket: String,
    pub relay_port: u16,
    /// The forwarded ports: for each, a socket in the socket dir
    /// ([`super::plan::forward_socket`]) passed to the port on the
    /// container's loopback, made before the lifecycle commands run.
    pub forward: Vec<u16>,
    /// Start an engine (`dockerd`) inside.
    pub engine: bool,
    /// Where the agent's exit status is written.
    pub exit_file: String,
    /// A terminal is attached.
    pub tty: bool,
    /// The agent is a client's web UI server (`--ui`): the variables it alone
    /// is given (its password) — not in a lifecycle command's environment;
    /// the agent's user can read this file. Such a run has no terminal, so
    /// what it waits on is asked to stop once, and killed when still up
    /// [`UI_STOP`] later.
    pub ui: Option<Vec<(String, String)>>,
    /// An OpenCode agent's gateway, for init to judge what OpenCode loads here.
    pub opencode: Option<OpencodeCheck>,
    /// What the skills and MCP servers the agent would load are held against,
    /// read by `__trust-check` as the agent.
    pub trust: Option<crate::sandbox::trust::InContainer>,
    /// The gateway's MCP servers for a Claude Code agent, added to `argv` once
    /// that check read what the agent has here.
    pub claude_servers: streamscope_client_templates::run_mcp::Servers,
    /// A compose-based devcontainer's side services, started in the engine
    /// before the lifecycle commands.
    pub compose: Option<ComposeUp>,
    /// Each client's state volume ([`super::state`]): its top given to the
    /// agent, then prepared as the agent by `__sandbox-state`.
    pub state: Vec<super::state::ClientState>,
    /// The layers installed as the container's root before the agent runs.
    pub layers: Vec<super::state::LayerCopy>,
    /// The developer's git identity (`user.name`, `user.email`), added to the
    /// image's system git configuration as root.
    pub git_identity: Vec<(String, String)>,
    /// The run's CAs the layer did not bake (in the run dir): installed by
    /// init into the container's store, which the engine and the containers
    /// it creates then trust ([`super::trust::install_run_extras`]).
    pub ca_extra: Option<String>,
}

/// What init starts in the engine for a compose-based devcontainer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComposeUp {
    /// `docker compose … config --format json <services>`: what compose
    /// resolves for them, read before anything starts.
    pub config_argv: Vec<String>,
    /// `docker compose … up --detach <services>`, run as the agent in the
    /// workspace.
    pub argv: Vec<String>,
    /// The primary service: the sandbox itself, never started in the engine.
    pub primary: String,
    /// The compose project the services run as (its containers' label).
    pub project: String,
    /// The services waited on: each running (healthy, with a healthcheck) or
    /// done (exited 0) before the lifecycle commands.
    pub services: Vec<String>,
    /// Of them, those the primary waits on to finish: ready only once exited 0.
    pub must_exit: Vec<String>,
    /// Names at the sandbox's own loopback — the primary, and the service on
    /// the sandbox's network — written to its /etc/hosts, which the engine's
    /// containers do not read.
    pub hosts: Vec<String>,
    /// Every service name, which the DNS stub asks the engine for.
    pub lookup: Vec<String>,
}

/// What an OpenCode agent was provisioned with: the gateway's provider key and
/// the main config's place in the container.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpencodeCheck {
    pub provider: String,
    pub config: String,
    /// A global provisioning: the config's own pins are judged too.
    pub global: bool,
    /// `config` is the layer OpenCode is given inline
    /// (`OPENCODE_CONFIG_CONTENT`): judged as the document it loads last.
    pub inline: bool,
}

/// How long the engine may take to answer on its socket.
const ENGINE_READY: std::time::Duration = std::time::Duration::from_secs(30);
const ENGINE_LOG: &str = "/tmp/ssai-dockerd.log";
/// How long the engine has to stop its containers before it is killed: its
/// cache (`/var/lib/docker`) is a volume the next run starts from.
const ENGINE_STOP: std::time::Duration = std::time::Duration::from_secs(20);
/// How long a web UI's server, or a command before it, has to exit once asked
/// to, as the server has natively: OpenCode's waits on its open terminals far
/// longer than a Ctrl-C should take, and a shell delays its trap until the
/// command it runs ends.
const UI_STOP: std::time::Duration = std::time::Duration::from_secs(3);

/// Run init with the start file at `path`. Returns only on failure; on
/// success the process exits with the agent's status.
pub fn main(path: &Path) -> Result<()> {
    if std::process::id() != 1 {
        bail!("__sandbox-init runs only as a container's init");
    }
    let mut start: Start = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
        .context("read the start file")?;
    let signals = SignalSet::take(start.tty, start.ui.as_ref().map(|_| UI_STOP))?;
    // The run's extra CAs, in the container's own store; only when no bundle
    // file of it holds them do the store-replacing variables name the run's
    // bundle, for the agent and the engine alike.
    let mut ca_fallback = false;
    if let Some(extra) = &start.ca_extra
        && super::trust::install_run_extras(Path::new(extra))
    {
        ca_fallback = true;
        let vars = super::trust::replacing_ca_vars(&start.env, &|k| std::env::var(k).ok(), super::trust::RUN_CA);
        start.env.extend(vars);
    }
    relay(std::net::Ipv4Addr::LOCALHOST, start.relay_port, start.guard_socket.clone())?;
    start_forwards(Path::new(super::plan::SOCK_MOUNT), &start.forward, start.uid, start.gid)?;
    if start.engine {
        let services = start
            .compose
            .as_ref()
            .map(|c| super::routing::Services {
                socket: super::engine::SOCKET.to_string(),
                project: c.project.clone(),
                names: c.lookup.iter().map(|n| n.to_ascii_lowercase()).collect(),
            });
        super::routing::start(&start.guard_socket, services)?;
        // The proxy the variables name with an engine inside: the engine's
        // containers reach this address, never the container's loopback.
        relay(super::routing::STUB, start.relay_port, start.guard_socket.clone())?;
    }
    let mut engine = if start.engine { Some(start_engine(&start, ca_fallback)?) } else { None };
    // An engine that started is stopped on every way out: its cache is a
    // volume the next run starts from.
    let (agent, found) = match prepare_home(&start)
        .and_then(|()| super::state::install(&start.state, &start.layers, start.uid, start.gid))
        .and_then(|()| super::state::install_git_identity(&start.git_identity, &start.env, start.uid))
        .and_then(|()| prepare_state(&start, path, &signals, &mut engine))
        .and_then(|()| {
            if Path::new(&start.cwd).is_dir() { Ok(()) } else { bail!("the working directory {} is not in the sandbox", start.cwd) }
        })
        .and_then(|()| match &start.compose {
            Some(up) => compose_up(&start, up, &signals, &mut engine),
            None => Ok(()),
        })
        .and_then(|()| lifecycle(&start, &signals, &mut engine))
        .map(|()| report_opencode(&start, &signals, &mut engine))
        .and_then(|()| check_trust(&start, path, &signals, &mut engine))
        .and_then(|found| {
            if signals.stop_pending(&mut engine) { bail!("the run was stopped before the agent started") } else { Ok(found) }
        })
        .and_then(|mut found| {
            let argv = given_argv(&start.argv, &start.claude_servers, found.as_mut())?;
            Ok((spawn_agent(&start, &argv)?, found))
        })
    {
        Ok(started) => started,
        Err(e) => {
            if let Some(engine) = engine {
                stop(engine);
            }
            return Err(e);
        }
    };
    let code = signals.wait_for(agent, &mut engine);
    if let Some(found) = found {
        check_trust_after(&start, path, found, &signals, &mut engine);
    }
    if let Some(engine) = engine {
        stop(engine);
    }
    // The exit file is what tells the agent's status from podman's own.
    write_exit(&start.exit_file, code);
    std::process::exit(code);
}

/// Each forwarded port's far end: a socket in `dir` passed to the port on
/// the container's loopback ([`crate::sandbox::relay::reverse`]), given to
/// the agent's `uid:gid` — under keep-id that is the developer, whose
/// connection a socket the container's root made (a subordinate id's, mode
/// 0700) would refuse. Runs before the agent or any lifecycle command does,
/// so the path chowned is the socket just made; the chown never follows a
/// link all the same.
fn start_forwards(dir: &Path, ports: &[u16], uid: u32, gid: u32) -> Result<()> {
    for &port in ports {
        let path = dir.join(super::plan::forward_socket(port));
        crate::sandbox::relay::reverse(&path, port).with_context(|| format!("forward port {port}"))?;
        std::os::unix::fs::lchown(&path, Some(uid), Some(gid))
            .with_context(|| format!("give {} to the agent", path.display()))?;
    }
    Ok(())
}

/// `__sandbox-state` as the agent: its clients' folders, links and first-run
/// keys in their volumes ([`super::state::prepare`]). Its failure stops the
/// run: the client would start without its state.
fn prepare_state(start: &Start, path: &Path, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<()> {
    if start.state.is_empty() {
        return Ok(());
    }
    let argv = [super::plan::INIT_BINARY.to_string(), "__sandbox-state".into(), path.to_string_lossy().into_owned()];
    if signals.stop_pending(engine) {
        bail!("the run was stopped before the agent started");
    }
    // In `/`: it needs no project folder, and a missing one is named by the
    // check after it.
    let mut cmd = agent_command(start, &argv, "/")?;
    cmd.stdin(std::process::Stdio::null());
    let child = cmd.spawn().map_err(|e| spawn_error(e, &argv[0], "/"))?;
    let code = signals.wait_for(child.id() as libc::pid_t, engine);
    if signals.stopping.get() {
        bail!("the run was stopped while the tools' state was prepared — the agent was not started");
    }
    if code != 0 {
        bail!("the tools' state could not be prepared (exit {code}) — the agent was not started");
    }
    Ok(())
}

/// `__sandbox-state`: the start file's clients prepared, as the agent.
pub fn state_step(path: &Path) -> Result<()> {
    let start: Start = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
        .context("read the start file")?;
    super::state::prepare(&start.state)
}

/// Print what OpenCode's configs in the container do to the provisioned one —
/// read after the lifecycle commands that may write a config, by
/// `__opencode-check` started as the agent (its user, groups, environment and
/// working directory): init is root, and never reads a file the agent placed.
/// A stop while it runs is passed to it, as to a lifecycle command.
fn report_opencode(start: &Start, signals: &SignalSet, engine: &mut Option<libc::pid_t>) {
    let Some(check) = &start.opencode else { return };
    let mut argv = vec![
        super::plan::INIT_BINARY.to_string(),
        "__opencode-check".into(),
        format!("--provider={}", check.provider),
        format!("--config={}", check.config),
    ];
    if check.inline {
        argv.push("--inline".into());
    }
    if check.global {
        argv.push("--global".into());
    }
    let child = agent_command(start, &argv, &start.cwd).and_then(|mut cmd| {
        cmd.stdin(std::process::Stdio::null());
        cmd.spawn().context("start the check")
    });
    match child {
        Ok(child) => {
            signals.wait_for(child.id() as libc::pid_t, engine);
        }
        Err(e) => crate::say!(warn, "OpenCode's configs in the sandbox were not checked: {e:#}"),
    }
}

/// Hold the skills and MCP servers the agent would load against what the
/// workspace trusts: after the lifecycle commands, which may add some, and as
/// the agent, whose files init never reads. A check that did not run refuses
/// the start, as a refusal does. Gives what it found, for [`check_trust_after`]:
/// in memory of init's, so the agent never holds it.
fn check_trust(start: &Start, path: &Path, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<Option<std::fs::File>> {
    if start.trust.is_none() {
        return Ok(None);
    }
    // SAFETY: a constant, NUL-ended name; the descriptor is owned by the file alone.
    let found = unsafe {
        let fd = libc::memfd_create(c"ssai-found".as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("keep what the check finds");
        }
        <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd)
    };
    let mut cmd = trust_command(start, path, false)?;
    cmd.stdin(std::process::Stdio::null()).stdout(found.try_clone().context("keep what the check finds")?);
    let child = cmd.spawn().context("start the check of the skills and MCP servers")?;
    match signals.wait_for(child.id() as libc::pid_t, engine) {
        0 => Ok(Some(found)),
        _ => bail!("the agent was not started"),
    }
}

/// The agent's `argv` with the gateway's `servers`, less those it has a server
/// of its own for: what `found`, the check's answer, says.
fn given_argv(argv: &[String], servers: &streamscope_client_templates::run_mcp::Servers, found: Option<&mut std::fs::File>) -> Result<Vec<String>> {
    use std::io::Seek as _;
    if servers.is_empty() {
        return Ok(argv.to_vec());
    }
    let own = match found {
        Some(file) => {
            file.rewind().context("read what the check found")?;
            serde_json::from_reader::<_, crate::sandbox::trust::Found>(&*file).context("read what the check found")?.servers
        }
        None => Vec::new(),
    };
    Ok(crate::sandbox::claude_run::give_in_container(argv, servers, &own))
}

/// Once the agent has ended, name the skills and MCP servers that are new or
/// changed since `found` was read. It decides nothing: one that fails is said.
fn check_trust_after(start: &Start, path: &Path, mut found: std::fs::File, signals: &SignalSet, engine: &mut Option<libc::pid_t>) {
    use std::io::Seek as _;
    let child = found.rewind().context("read what was there before").and_then(|()| {
        let mut cmd = trust_command(start, path, true)?;
        cmd.stdin(found);
        cmd.spawn().context("start the check")
    });
    if !child.is_ok_and(|child| signals.wait_for(child.id() as libc::pid_t, engine) == 0) {
        crate::say!(warn, "the skills and MCP servers added in this run were not looked for: they are checked at the next start");
    }
}

fn trust_command(start: &Start, path: &Path, after: bool) -> Result<std::process::Command> {
    let mut argv = vec![super::plan::INIT_BINARY.to_string(), "__trust-check".into(), path.to_string_lossy().into_owned()];
    if after {
        argv.push("--after".into());
    }
    agent_command(start, &argv, &start.cwd)
}

/// `__trust-check`: the check itself, from the start file. Before the agent
/// starts, what it found goes to stdout; `after` it, that comes on stdin.
pub fn trust_step(path: &Path, after: bool) -> Result<()> {
    let start: Start = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
        .context("read the start file")?;
    let Some(trust) = &start.trust else { return Ok(()) };
    if after {
        return trust.after(&serde_json::from_reader(std::io::stdin().lock()).context("read what was there before")?);
    }
    match trust.before()? {
        Some(found) => serde_json::to_writer(std::io::stdout().lock(), &found).context("keep what was found"),
        None => std::process::exit(1),
    }
}

/// Write the exit code to `path`, a file in a directory the agent can write:
/// never through a symlink it put there, never blocking on a FIFO (an open
/// with no reader fails at once), only into a regular file.
fn write_exit(path: &str, code: i32) {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return;
    };
    if f.metadata().is_ok_and(|m| m.is_file()) {
        let _ = f.write_all(code.to_string().as_bytes());
    }
}

/// The signals init handles, blocked in every thread it starts.
struct SignalSet {
    set: libc::sigset_t,
    tty: bool,
    /// How long what is waited on has to exit after the first stop passed to
    /// it, before it alone is killed; `None`: as long as it takes. With one,
    /// SIGTERM alone is a stop ([`Self::take`]), and only the first is passed
    /// on: OpenCode takes a second signal as "quit now".
    grace: Option<std::time::Duration>,
    /// A stop (SIGTERM, SIGHUP, SIGINT) arrived: no lifecycle command after
    /// it, nor the agent, is started.
    stopping: std::cell::Cell<bool>,
}

impl SignalSet {
    fn take(tty: bool, grace: Option<std::time::Duration>) -> Result<Self> {
        // SAFETY: plain sigset manipulation on a local; the mask is set before
        // any thread starts, so every thread inherits it.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGCHLD, libc::SIGTERM] {
                libc::sigaddset(&mut set, sig);
            }
            // With a `grace` the one stop is ssai's SIGTERM, which it sends
            // for every signal it takes. The others are podman's copies of
            // the terminal's, passed on even where ssai ignores them
            // (`nohup`): left out of the set, the kernel drops them for PID 1.
            if grace.is_none() {
                libc::sigaddset(&mut set, libc::SIGHUP);
                libc::sigaddset(&mut set, libc::SIGINT);
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                bail!("block init's signals");
            }
            Ok(Self { set, tty, grace, stopping: std::cell::Cell::new(false) })
        }
    }

    /// Whether a stop arrived and waits, unread: one that came while no
    /// command ran (the engine starting, between two commands) would
    /// otherwise reach only the next one, after it started. An exited
    /// child read here is reaped.
    fn stop_pending(&self, engine: &mut Option<libc::pid_t>) -> bool {
        let none = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        loop {
            // SAFETY: sigtimedwait on the blocked set, a zero timeout.
            match unsafe { libc::sigtimedwait(&self.set, std::ptr::null_mut(), &none) } {
                libc::SIGCHLD => {
                    let _ = reap(0, engine);
                }
                sig if sig > 0 => self.stopping.set(true),
                _ => return self.stopping.get(),
            }
        }
    }

    /// Reap children and pass signals on until `agent` exits; its status as
    /// an exit code (a signal `n` = `128 + n`), the agent killed when a stop
    /// passed to it outlasts `grace`. `engine` is cleared when the engine is
    /// reaped first.
    fn wait_for(&self, agent: libc::pid_t, engine: &mut Option<libc::pid_t>) -> i32 {
        let mut grace = self.grace;
        let mut kill_at: Option<std::time::Instant> = None;
        loop {
            let sig = match kill_at {
                None => {
                    let mut sig: libc::c_int = 0;
                    // SAFETY: sigwait on a set of blocked signals.
                    if unsafe { libc::sigwait(&self.set, &mut sig) } != 0 {
                        continue;
                    }
                    sig
                }
                Some(at) => {
                    let left = at.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        kill_at = None;
                        // SAFETY: kill(2) on the agent, our child, not yet reaped.
                        unsafe { libc::kill(agent, libc::SIGKILL) };
                        continue;
                    }
                    let left = libc::timespec { tv_sec: left.as_secs() as _, tv_nsec: left.subsec_nanos() as _ };
                    // SAFETY: sigtimedwait on a set of blocked signals.
                    let sig = unsafe { libc::sigtimedwait(&self.set, std::ptr::null_mut(), &left) };
                    if sig <= 0 {
                        continue;
                    }
                    sig
                }
            };
            if sig != libc::SIGCHLD {
                self.stopping.set(true);
                if self.grace.is_some() {
                    let Some(grace) = grace.take() else { continue };
                    kill_at = Some(std::time::Instant::now() + grace);
                }
            }
            match sig {
                libc::SIGCHLD => {
                    if let Some(code) = reap(agent, engine) {
                        return code;
                    }
                }
                // On a terminal Ctrl-C reaches the agent's foreground group
                // from the terminal itself: a second copy would read as
                // "quit now". A hang-up does not (conmon keeps the terminal
                // open), so SIGHUP is always passed on.
                libc::SIGINT if self.tty => {}
                // SAFETY: kill(2) on the agent, our child.
                other => unsafe {
                    libc::kill(agent, other);
                },
            }
        }
    }
}

/// Reap every exited child; the agent's exit code once it is among them. The
/// engine exiting before the agent is said, and `engine` cleared.
fn reap(agent: libc::pid_t, engine: &mut Option<libc::pid_t>) -> Option<i32> {
    let mut found = None;
    loop {
        let mut status = 0;
        // SAFETY: waitpid on any child, non-blocking.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            return found;
        }
        if Some(pid) == *engine {
            *engine = None;
            crate::say!(warn, "the sandbox's docker engine stopped (status {status}) — its log is {ENGINE_LOG} in the container");
        }
        if pid == agent {
            found = Some(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            });
        }
    }
}

/// Start `dockerd` in its own cgroup and its own process group (a Ctrl-C at
/// the agent's terminal, sent to the foreground group, must not stop it),
/// reaching registries through the routing like everything else, its socket
/// the agent group's; wait until it answers. No ip6tables: the sandbox has no
/// IPv6 route, and an image's legacy ip6tables may lack the filter table a
/// dual-stack network (kind's) would be refused for.
fn start_engine(start: &Start, ca_fallback: bool) -> Result<libc::pid_t> {
    delegate_cgroups();
    let log = std::fs::File::create(ENGINE_LOG).context("create the engine log")?;
    let mut cmd = std::process::Command::new("dockerd");
    trust_for_engine(&mut cmd, ca_fallback);
    let child = cmd
        .process_group(0)
        .arg(format!("--group={}", start.gid))
        .arg("--ip6tables=false")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .with_context(|| {
            format!(
                "start dockerd — the sandbox's image has no Docker Engine: run `ssai sandbox prepare {}` to add \
                 one, or install it in the image",
                start.argv.first().map(String::as_str).unwrap_or("<client>")
            )
        })?;
    let pid = child.id() as libc::pid_t;
    let deadline = std::time::Instant::now() + ENGINE_READY;
    while UnixStream::connect(super::engine::SOCKET).is_err() {
        let mut status = 0;
        // SAFETY: a non-blocking wait on our own child.
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid {
            bail!("dockerd stopped as it started (status {status}) — its log is {ENGINE_LOG} in the container");
        }
        if std::time::Instant::now() >= deadline {
            stop(pid);
            bail!("dockerd did not answer within {}s (its log: {ENGINE_LOG})", ENGINE_READY.as_secs());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(pid)
}

/// The engine trusts the container's store, the run's extra CAs installed
/// in it (with [`super::trust::RUN_CA`] as its `SSL_CERT_FILE` only when they
/// could not be: `ca_fallback`); and every container it creates — a `docker
/// run`, a compose service, a Testcontainers container, a kind node — gets
/// the CAs the sandbox added written into its root by the `runc` it finds
/// first on its `PATH`: a link to this binary ([`super::trust::runc_main`]),
/// which then runs the real one. A build's steps are not given them. Best
/// effort: a link that cannot be made leaves the engine as it is, said.
fn trust_for_engine(cmd: &mut std::process::Command, ca_fallback: bool) {
    use super::trust;
    if ca_fallback {
        cmd.env("SSL_CERT_FILE", trust::RUN_CA);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let link = Path::new(trust::RUNC_DIR).join("runc");
    let linked = std::fs::create_dir_all(trust::RUNC_DIR)
        .and_then(|()| match std::fs::remove_file(&link) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        })
        .and_then(|()| std::os::unix::fs::symlink(super::plan::INIT_BINARY, &link));
    match linked.ok().and_then(|()| std::env::join_paths(std::iter::once(PathBuf::from(trust::RUNC_DIR)).chain(std::env::split_paths(&path))).ok()) {
        Some(p) => {
            cmd.env("PATH", p);
        }
        None => crate::say!(warn, "containers started inside the sandbox will not trust your machine's certificate authorities (its runc could not be wrapped)"),
    }
}

/// Move init into a child cgroup and enable every controller for the tree
/// below it — a cgroup with processes cannot delegate (cgroup v2's no
/// internal processes rule), and an inner engine's containers need the
/// controllers. Best effort: without it the engine runs with fewer limits.
fn delegate_cgroups() {
    let root = Path::new("/sys/fs/cgroup");
    let init = root.join("init");
    if std::fs::create_dir_all(&init).is_err() || std::fs::write(init.join("cgroup.procs"), "0").is_err() {
        return;
    }
    let Ok(controllers) = std::fs::read_to_string(root.join("cgroup.controllers")) else { return };
    let enable: Vec<String> = controllers.split_whitespace().map(|c| format!("+{c}")).collect();
    let _ = std::fs::write(root.join("cgroup.subtree_control"), enable.join(" "));
}

/// SIGTERM, then SIGKILL after a grace period; reaped by the signal loop or
/// by the namespace's end.
fn stop(pid: libc::pid_t) {
    // SAFETY: kill(2) on our own child.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = std::time::Instant::now() + ENGINE_STOP;
    while std::time::Instant::now() < deadline {
        let mut status = 0;
        // SAFETY: non-blocking wait on our own child.
        // Reaped now (`pid`), or not ours to wait on any more (-1: ECHILD);
        // 0 is still running.
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } != 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // SAFETY: as above.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// The groups of the user `uid` (primary `gid` first) from an image's
/// `/etc/passwd` and `/etc/group`: the primary, then every group naming the
/// user as a member. A uid the passwd does not list has its primary only.
fn groups_of(passwd: &str, group: &str, uid: u32, gid: u32) -> Vec<libc::gid_t> {
    let mut out = vec![gid];
    let name = passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[2].parse() == Ok(uid)).then(|| f[0].to_string())
    });
    let Some(name) = name else { return out };
    for l in group.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4
            && let Ok(g) = f[2].parse::<u32>()
            && f[3].split(',').any(|m| m.trim() == name)
            && !out.contains(&g)
        {
            out.push(g);
        }
    }
    out
}

/// Every directory from `home` down to `dir` is a real one, none a symlink:
/// one the agent left in its home volume on an earlier run would lead init's
/// chown elsewhere.
fn real_dirs_down(home: &str, dir: &str) -> bool {
    let Ok(rel) = Path::new(dir).strip_prefix(home) else { return false };
    let mut at = PathBuf::from(home);
    let real = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    real(&at)
        && rel.components().all(|c| {
            at.push(c);
            matches!(c, std::path::Component::Normal(_)) && real(&at)
        })
}

/// The agent's home, and the directories the runtime created in it, the
/// agent's own.
fn prepare_home(start: &Start) -> Result<()> {
    // A home volume the image had no directory for starts as root's: the
    // agent's own from here (its top only — what the image put below is the
    // image's).
    std::fs::create_dir_all(&start.home).with_context(|| format!("create {}", start.home))?;
    for dir in std::iter::once(&start.home).chain(&start.home_dirs) {
        if !real_dirs_down(&start.home, dir) {
            continue;
        }
        if let Ok(m) = std::fs::symlink_metadata(dir)
            && m.is_dir()
            && std::os::unix::fs::MetadataExt::uid(&m) != start.uid
        {
            std::os::unix::fs::lchown(dir, Some(start.uid), Some(start.gid))
                .with_context(|| format!("give {dir} to the agent user"))?;
        }
    }
    Ok(())
}

/// The marker a home holds once the create commands ran for `key`.
fn create_marker(home: &str, key: &str) -> (String, String) {
    let dir = format!("{}/.ssai", home.trim_end_matches('/'));
    let file = format!("{dir}/create-{key}");
    (dir, file)
}

/// Run the lifecycle commands, one after another, as the agent in the
/// workspace, each to its end. The create commands run when the home has no
/// marker for `create_key`, written once they all succeeded, under a lock on
/// the workspace (two runs on one project would otherwise install into it at
/// once); the start commands after them, unlocked, so one that never ends
/// holds only its own run. A command that fails stops the run before the
/// agent starts.
fn lifecycle(start: &Start, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<()> {
    let (dir, marker) = create_marker(&start.home, &start.create_key);
    let created = || std::fs::symlink_metadata(&marker).is_ok();
    if !start.create_steps.is_empty() && !created() {
        let lock = std::fs::File::open(&start.workspace).with_context(|| format!("open {}", start.workspace))?;
        lock_workspace(&lock, signals, engine)?;
        // Another run on this home may have run them while this one waited.
        if !created() {
            for step in &start.create_steps {
                run_step(start, step, signals, engine)?;
            }
            // Unrecorded, they run again next time: a home the agent broke
            // (`~/.ssai` made a file) costs time, never the run.
            if let Err(e) = write_marker(start, &dir, &marker) {
                crate::say!(warn, "could not record that the create commands ran ({e:#}) — they run again next time");
            }
        }
    }
    for step in &start.start_steps {
        run_step(start, step, signals, engine)?;
    }
    Ok(())
}

/// Take `lock` (the workspace) exclusively, waiting for another run's create
/// commands; SIGTERM, SIGHUP or SIGINT (Ctrl-C) while waiting stops the run.
fn lock_workspace(lock: &std::fs::File, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(lock);
    let mut said = false;
    loop {
        // SAFETY: flock(2) on a descriptor we own.
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        // A filesystem without flock (some NFS and FUSE mounts): unlocked.
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
            crate::say!(warn, "the project's folder cannot be locked ({err}) — its create commands run unlocked");
            return Ok(());
        }
        if !said {
            crate::say!(ssai, "waiting for another sandbox run's create commands on this project");
            said = true;
        }
        let wait = libc::timespec { tv_sec: 0, tv_nsec: 200_000_000 };
        // SAFETY: sigtimedwait on the blocked set, a local timeout.
        match unsafe { libc::sigtimedwait(&signals.set, std::ptr::null_mut(), &wait) } {
            libc::SIGCHLD => {
                let _ = reap(0, engine);
            }
            libc::SIGTERM | libc::SIGHUP | libc::SIGINT => bail!("stopped while waiting for the workspace"),
            _ => {}
        }
    }
}

/// How long a compose-based devcontainer's services may take to be ready once
/// `up` has pulled, built and started them (their healthchecks passing, what
/// the primary waits on finishing). `up` itself is not timed: a pull or build
/// takes what it takes, and a stop ends it.
const COMPOSE_READY: std::time::Duration = std::time::Duration::from_secs(600);
/// How many of a failed service's last log lines the run shows.
const LOG_TAIL: u32 = 20;

/// Start the side services (`up.argv`, as the agent: a lifecycle command of
/// its own), then wait for each to be ready — bounded, and ended by a stop
/// like a lifecycle command. `up --wait` is not used: it fails a one-shot
/// service (a migration) that exits 0. First, compose's own resolution of the
/// side services (`config`, under the very environment `up` gets) must not
/// hold the primary: starting them would start it inside the engine. Both
/// steps start from an empty environment — its `PATH`, the agent's home, the
/// engine's socket — so they read the same files the same way, and talk to the
/// sandbox's own engine, which the wait reads, whatever `DOCKER_HOST` or a
/// Docker context the agent's environment names.
fn compose_up(start: &Start, up: &ComposeUp, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<()> {
    use super::engine::{self, Readiness};
    if !up.hosts.is_empty() {
        // Appended in place: podman mounts the file, a rename would not reach it;
        // on a line of its own, whether or not the file ends with one.
        let ends_a_line = std::fs::read("/etc/hosts").map(|b| b.last().is_none_or(|c| *c == b'\n')).unwrap_or(true);
        let mut hosts = std::fs::OpenOptions::new().append(true).open("/etc/hosts").context("open /etc/hosts")?;
        let lead = if ends_a_line { "" } else { "\n" };
        writeln!(hosts, "{lead}127.0.0.1\t{}", up.hosts.join(" ")).context("name the devcontainer's services in /etc/hosts")?;
    }
    let step = Step { hook: "dockerComposeFile".into(), argv: up.argv.clone() };
    let path = start
        .env
        .iter()
        .rev()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    let own_engine = |cmd: &mut std::process::Command| {
        cmd.env_clear()
            .env("PATH", &path)
            .env("HOME", &start.home)
            .env("PWD", &start.workspace)
            .env("DOCKER_HOST", format!("unix://{}", engine::SOCKET));
    };
    let config_step = Step { hook: "dockerComposeFile (config)".into(), argv: up.config_argv.clone() };
    let resolved = capture_step(start, &config_step, signals, engine, &own_engine)?;
    let resolved: serde_json::Value =
        serde_json::from_slice(&resolved).context("read what compose resolved for the devcontainer's services")?;
    match super::compose::starting_the_primary(&resolved, &up.primary)? {
        None => {}
        Some(by) if by == up.primary => bail!(
            "starting the devcontainer's services would start `{by}`, the service the sandbox is, inside its engine — \
             compose starts it with them"
        ),
        Some(by) => bail!(
            "starting the devcontainer's services would start `{p}`, the service the sandbox is, inside its engine — `{by}` \
             depends on it (its `depends_on`, `links`, `volumes_from` or a `service:{p}` namespace); take it out of \
             that service",
            p = up.primary
        ),
    }
    let filter = serde_json::json!({ "label": [format!("com.docker.compose.project={}", up.project)] }).to_string();
    let list_path = format!("/containers/json?all=1&filters={}", engine::encode(&filter));
    let tail_of = |id: &str| {
        engine::log_tail(engine::SOCKET, id, LOG_TAIL)
            .map(|t| if t.trim().is_empty() { String::new() } else { format!(" — its last lines:\n{t}") })
            .unwrap_or_default()
    };
    // `up` fails on its own when a service another waits on fails: what
    // failed is named, as the wait below names it — only a container this `up`
    // created or started (a container an earlier run left, untouched, is no
    // cause), told by its id and start time, read before.
    let started_at = |id: &str| {
        engine::get(engine::SOCKET, &format!("/containers/{id}/json")).ok().and_then(|i| i["State"]["StartedAt"].as_str().map(str::to_string))
    };
    let before: Vec<(String, Option<String>)> = engine::get(engine::SOCKET, &list_path)
        .ok()
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|c| c["Id"].as_str().filter(|id| engine::container_id(id)).map(|id| (id.to_string(), started_at(id))))
        .collect();
    if let Err(e) = run_step_with(start, &step, signals, engine, &own_engine) {
        let failed: Vec<String> = engine::get(engine::SOCKET, &list_path)
            .ok()
            .and_then(|l| l.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter(|c| c["Labels"]["com.docker.compose.oneoff"].as_str() != Some("True"))
            .filter_map(|c| Some((c["Labels"]["com.docker.compose.service"].as_str()?.to_string(), c["Id"].as_str()?.to_string())))
            .filter(|(svc, _)| resolved.get("services").and_then(|s| s.get(svc.as_str())).is_some())
            .filter(|(_, id)| engine::container_id(id))
            .filter(|(_, id)| before.iter().find(|(b, _)| b == id).is_none_or(|(_, at)| *at != started_at(id)))
            .filter_map(|(svc, id)| match engine::get(engine::SOCKET, &format!("/containers/{id}/json")).map(|i| engine::readiness(&i, false)) {
                Ok(Readiness::Failed(what)) => Some(format!("service `{svc}` {what}{}", tail_of(&id))),
                _ => None,
            })
            .collect();
        return Err(if failed.is_empty() { e } else { e.context(failed.join("\n")) });
    }
    let deadline = std::time::Instant::now() + COMPOSE_READY;
    let mut said = false;
    // A ready service counts once it has stayed the same run across
    // `engine::SETTLE` (`engine::Settling`); one the primary waits on to
    // finish (`must_exit`) counts at once when it is done.
    let mut settling = engine::Settling::default();
    loop {
        if signals.stop_pending(engine) {
            bail!("the run was stopped while the devcontainer's services started — the agent was not started");
        }
        if engine.is_none() {
            bail!("the sandbox's docker engine stopped while the devcontainer's services started (its log: {ENGINE_LOG})");
        }
        // The engine busy (extracting a large image) or a container gone
        // between the list and its inspect: asked again, until the deadline.
        let list = match engine::get(engine::SOCKET, &list_path) {
            Ok(list) => list,
            Err(e) => serde_json::json!({ "busy": format!("{e:#}") }),
        };
        let mut pending: Vec<String> = list.get("busy").and_then(|b| b.as_str()).map(|b| format!("the engine ({b})")).into_iter().collect();
        let mut unsettled: Vec<String> = Vec::new();
        for svc in &up.services {
            // A `compose run` container is not the service's: one left from an
            // earlier run (it outlives the run, with the engine's volume) never
            // decides this one. A service with no container (scaled to 0) has
            // nothing to wait for.
            let ids: Vec<&str> = list
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| c["Labels"]["com.docker.compose.service"].as_str() == Some(svc.as_str()))
                .filter(|c| c["Labels"]["com.docker.compose.oneoff"].as_str() != Some("True"))
                .filter_map(|c| c["Id"].as_str())
                .collect();
            let must_exit = up.must_exit.contains(svc);
            for id in ids {
                if !engine::container_id(id) {
                    bail!("the engine named a container {id:?}, which is not an id");
                }
                let Ok(inspect) = engine::get(engine::SOCKET, &format!("/containers/{id}/json")) else {
                    pending.push(format!("{svc} (not answered)"));
                    continue;
                };
                match engine::readiness(&inspect, must_exit) {
                    Readiness::Ready if must_exit => {}
                    Readiness::Ready => {
                        if !settling.settled(id, &inspect, std::time::Instant::now()) {
                            unsettled.push(format!("{svc} (just started)"));
                        }
                    }
                    Readiness::Pending(what) => {
                        settling.forget(id);
                        pending.push(format!("{svc} ({what})"));
                    }
                    Readiness::Failed(what) => {
                        bail!("the devcontainer's service `{svc}` {what} — the agent was not started{}", tail_of(id))
                    }
                }
            }
        }
        if pending.is_empty() && unsettled.is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "the devcontainer's services were not ready within {}s: {} — the agent was not started",
                COMPOSE_READY.as_secs(),
                pending.iter().chain(&unsettled).cloned().collect::<Vec<_>>().join(", ")
            );
        }
        // Settling alone is a few seconds: said only for a service still starting.
        if !said && !pending.is_empty() {
            crate::say!(ssai, "waiting for the devcontainer's services: {}", pending.join(", "));
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// One lifecycle command, as the agent in the workspace, waited on through
/// the signal loop (a signal reaches it as it would the agent).
fn run_step(start: &Start, step: &Step, signals: &SignalSet, engine: &mut Option<libc::pid_t>) -> Result<()> {
    run_step_with(start, step, signals, engine, &|_| {})
}

/// The most a captured step's output may hold.
const CAPTURE_CAP: u64 = 16 << 20;

/// [`run_step_with`], its standard output captured (read while it runs, so a
/// large one never blocks it), at most [`CAPTURE_CAP`].
fn capture_step(
    start: &Start,
    step: &Step,
    signals: &SignalSet,
    engine: &mut Option<libc::pid_t>,
    adjust: &dyn Fn(&mut std::process::Command),
) -> Result<Vec<u8>> {
    if signals.stop_pending(engine) {
        bail!("the run was stopped before the devcontainer's `{}` — the agent was not started", step.hook);
    }
    let mut cmd = agent_command(start, &step.argv, &start.workspace)?;
    adjust(&mut cmd);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| spawn_error(e, &step.argv[0], &start.workspace))?;
    let out = child.stdout.take().context("the step's output")?;
    // Past the cap the rest is drained, never left in the pipe: the step
    // would block writing it, and the run with it.
    let reader = std::thread::spawn(move || {
        let mut out = out;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(std::io::Read::by_ref(&mut out), CAPTURE_CAP + 1), &mut buf)?;
        std::io::copy(&mut out, &mut std::io::sink())?;
        Ok::<_, std::io::Error>(buf)
    });
    let code = signals.wait_for(child.id() as libc::pid_t, engine);
    let captured = reader.join().map_err(|_| anyhow::anyhow!("the step's output reader stopped"))??;
    if signals.stopping.get() {
        bail!("the run was stopped during the devcontainer's `{}` — the agent was not started", step.hook);
    }
    if code != 0 {
        bail!("the devcontainer's `{}` failed (exit {code}) — the agent was not started", step.hook);
    }
    if captured.len() as u64 > CAPTURE_CAP {
        bail!("the devcontainer's `{}` wrote more than {CAPTURE_CAP} bytes", step.hook);
    }
    Ok(captured)
}

/// [`run_step`], its command adjusted by `adjust` before it starts.
fn run_step_with(
    start: &Start,
    step: &Step,
    signals: &SignalSet,
    engine: &mut Option<libc::pid_t>,
    adjust: &dyn Fn(&mut std::process::Command),
) -> Result<()> {
    if signals.stop_pending(engine) {
        bail!("the run was stopped before the devcontainer's `{}` — the agent was not started", step.hook);
    }
    crate::say!(ssai, "running {} in the sandbox", step.hook);
    let mut cmd = agent_command(start, &step.argv, &start.workspace)?;
    adjust(&mut cmd);
    cmd.stdin(std::process::Stdio::null());
    let child = cmd.spawn().map_err(|e| spawn_error(e, &step.argv[0], &start.workspace))?;
    let code = signals.wait_for(child.id() as libc::pid_t, engine);
    // A stop passed on to the command is the run's too, whatever it exited with.
    if signals.stopping.get() {
        bail!("the run was stopped during the devcontainer's `{}` — the agent was not started", step.hook);
    }
    if code != 0 {
        bail!("the devcontainer's `{}` failed (exit {code}) — the agent was not started", step.hook);
    }
    Ok(())
}

/// The marker, created as the agent's: never through a symlink the agent
/// left in its home (a process a lifecycle command left running may still
/// change it), so the directory is held open, refusing a symlink, and the
/// file created in it.
fn write_marker(start: &Start, dir: &str, marker: &str) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let held = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .with_context(|| format!("{dir} is not a directory"))?;
    std::os::unix::fs::fchown(&held, Some(start.uid), Some(start.gid))?;
    let name = Path::new(marker).file_name().context("the marker has no name")?;
    let name = std::ffi::CString::new(name.as_encoded_bytes()).context("the marker's name holds a NUL")?;
    // SAFETY: openat(2) on a directory we hold, a valid C name.
    let fd = unsafe {
        libc::openat(held.as_raw_fd(), name.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o644)
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("create the marker");
    }
    // SAFETY: a descriptor openat just returned, owned from here.
    let file = unsafe { OwnedFd::from_raw_fd(fd) };
    std::os::unix::fs::fchown(&file, Some(start.uid), Some(start.gid))?;
    Ok(())
}

fn spawn_error(e: std::io::Error, program: &str, cwd: &str) -> anyhow::Error {
    match e.kind() {
        std::io::ErrorKind::NotFound => anyhow::anyhow!(
            "`{program}`, or the interpreter its first line names, is not in the sandbox's image — add it to the \
             image (its Dockerfile or devcontainer.json)"
        ),
        std::io::ErrorKind::PermissionDenied => anyhow::anyhow!(
            "the agent user cannot enter {cwd} or run `{program}` — check their owner and mode in the project"
        ),
        _ => anyhow::Error::new(e).context(format!("start {program} in the sandbox")),
    }
}

/// Start the agent as `uid:gid`, with the groups its image gives it, in
/// `cwd` (entered as the agent, so one it cannot enter fails here), with the
/// image's environment overlaid by the start file's.
fn spawn_agent(start: &Start, argv: &[String]) -> Result<libc::pid_t> {
    let mut cmd = agent_command(start, argv, &start.cwd)?;
    cmd.envs(start.ui.iter().flatten().map(|(k, v)| (k, v)));
    let child = cmd.spawn().map_err(|e| spawn_error(e, &argv[0], &start.cwd))?;
    Ok(child.id() as libc::pid_t)
}

/// `argv` as the agent user, in `cwd`, with the agent's environment.
fn agent_command(start: &Start, argv: &[String], cwd: &str) -> Result<std::process::Command> {
    let Some((program, args)) = argv.split_first() else { bail!("the start file names an empty command") };
    let mut cmd = std::process::Command::new(program);
    cmd.args(args).env("HOME", &start.home);
    for (k, v) in &start.env {
        cmd.env(k, v);
    }
    // Where it starts, as a shell would say it.
    cmd.env("PWD", cwd);
    let cwd = std::ffi::CString::new(cwd.as_bytes()).context("the working directory holds a NUL")?;
    let (uid, gid) = (start.uid, start.gid);
    // The agent user's groups as the image lists them, read before the fork.
    let read = |f: &str| std::fs::read_to_string(f).unwrap_or_default();
    let groups = groups_of(&read("/etc/passwd"), &read("/etc/group"), uid, gid);
    // SAFETY: only async-signal-safe syscalls between fork and exec, on data
    // prepared before it. The ids are dropped here, after std's own setup.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(groups.len(), groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
                || libc::chdir(cwd.as_ptr()) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_file_round_trips() {
        let s = Start {
            argv: vec!["claude".into()],
            env: vec![("HTTPS_PROXY".into(), "http://127.0.0.1:3128".into())],
            workspace: "/workspaces/app".into(),
            create_steps: vec![Step { hook: "postCreateCommand".into(), argv: vec!["/bin/sh".into(), "-c".into(), "npm ci".into()] }],
            start_steps: vec![],
            create_key: "0123456789ab".into(),
            uid: 1000,
            gid: 1000,
            home: "/home/vscode".into(),
            home_dirs: vec!["/home/vscode/.codex".into()],
            cwd: "/workspaces/app".into(),
            guard_socket: "/run/ssai-sock/guard.sock".into(),
            relay_port: 3128,
            forward: vec![5173, 8000],
            engine: false,
            exit_file: "/run/ssai-sock/exit".into(),
            tty: true,
            ui: Some(vec![("OPENCODE_PASSWORD".into(), "p".into())]),
            opencode: None,
            trust: None,
            claude_servers: Default::default(),
            compose: Some(ComposeUp {
                config_argv: vec!["/opt/ssai-agent/compose/docker-compose".into(), "config".into()],
                argv: vec!["/opt/ssai-agent/compose/docker-compose".into(), "up".into()],
                primary: "app".into(),
                project: "ssai-devcontainer".into(),
                services: vec!["db".into()],
                must_exit: vec!["migrate".into()],
                hosts: vec!["app".into(), "db".into()],
                lookup: vec!["app".into(), "db".into(), "redis".into()],
            }),
            state: vec![super::super::state::ClientState {
                id: "opencode".into(),
                mount: "/ssai-state/opencode".into(),
                dirs: vec!["/ssai-state/opencode/config".into()],
                links: vec![("/home/vscode/.config/opencode".into(), "/ssai-state/opencode/config".into())],
                seeds: vec![],
                files: vec![],
            }],
            layers: vec![super::super::state::LayerCopy { from: "/run/ssai/layers/claude/0-settings.json".into(), to: "/etc/claude-code/managed-settings.d/ssai.json".into() }],
            git_identity: vec![("user.name".into(), "Dev".into())],
            ca_extra: Some("/run/ssai/ca-extra.pem".into()),
        };
        let back: Start = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }

    /// The check's answer is read from its start, wherever its writer left it.
    #[test]
    fn the_agent_is_given_the_gateways_servers_but_those_it_has_its_own_for() {
        use crate::sandbox::trust::{Found, FoundServer, Starts};
        let argv = ["claude", "-p", "hi"].map(String::from);
        let servers: streamscope_client_templates::run_mcp::Servers =
            ["fs", "web"].iter().map(|n| (n.to_string(), serde_json::json!({"type": "http", "url": format!("https://gw.example.com/mcp/{n}")}))).collect();
        let mine = FoundServer { name: "web".into(), places: vec![".mcp.json".into()], project: true, starts: Starts::Unread("test".into()) };
        let path = std::env::temp_dir().join(format!("ssai-found-{}-{}", std::process::id(), rand::random::<u32>()));
        let mut file = std::fs::File::options().read(true).write(true).create_new(true).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        serde_json::to_writer(&mut file, &Found { servers: vec![mine], ..Default::default() }).unwrap();

        let given = given_argv(&argv, &servers, Some(&mut file)).unwrap();
        assert_eq!((given.len(), &given[0], &given[2..]), (4, &argv[0], &argv[1..]));
        assert!(given[1].starts_with("--mcp-config=") && given[1].contains("/mcp/fs") && !given[1].contains("/mcp/web"), "{}", given[1]);
        assert!(given_argv(&argv, &servers, None).unwrap()[1].contains("/mcp/web"));
        assert_eq!(given_argv(&argv, &Default::default(), Some(&mut file)).unwrap(), argv);
    }

    /// Each forward's socket is made in the dir, owned as asked (here the
    /// test's own ids, the one chown a test may do), and reaches the port.
    #[test]
    fn each_forward_gets_its_socket_reaching_the_port() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("ssai-init-forward-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in server.incoming().flatten() {
                let _ = c.write_all(b"hi");
            }
        });
        // SAFETY: getuid/getgid cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        start_forwards(&dir, &[port], uid, gid).unwrap();
        let sock = dir.join(format!("f-{port}.sock"));
        let meta = std::fs::symlink_metadata(&sock).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()));
        assert_eq!((std::os::unix::fs::MetadataExt::uid(&meta), std::os::unix::fs::MetadataExt::gid(&meta)), (uid, gid));
        let mut c = UnixStream::connect(&sock).unwrap();
        let mut back = [0u8; 2];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hi");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_refuses_to_run_outside_a_container() {
        // The test process is never PID 1.
        assert!(main(Path::new("/nonexistent")).is_err());
    }

    #[test]
    fn the_exit_code_is_written_only_into_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("ssai-write-exit-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("exit");
        std::fs::write(&f, "").unwrap();
        write_exit(&f.to_string_lossy(), 7);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "7");
        // Through a symlink: the target is untouched.
        let target = dir.join("target");
        std::fs::write(&target, "kept").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link")).unwrap();
        write_exit(&dir.join("link").to_string_lossy(), 3);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        // A FIFO with no reader: returns at once instead of blocking.
        let fifo = std::ffi::CString::new(dir.join("fifo").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid C path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        write_exit(&dir.join("fifo").to_string_lossy(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn the_create_marker_is_never_written_through_a_symlink_nor_over_a_file() {
        let home = std::env::temp_dir().join(format!("ssai-marker-{}-{}", std::process::id(), rand::random::<u32>()));
        let elsewhere = home.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let h = home.to_string_lossy().into_owned();
        // SAFETY: getuid/getgid cannot fail; the test chowns to its own ids.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let start = Start {
            argv: vec!["a".into()],
            env: vec![],
            workspace: h.clone(),
            create_steps: vec![],
            start_steps: vec![],
            create_key: "k".into(),
            uid,
            gid,
            home: h.clone(),
            home_dirs: vec![],
            cwd: h.clone(),
            guard_socket: String::new(),
            relay_port: 0,
            forward: vec![],
            engine: false,
            exit_file: String::new(),
            tty: false,
            ui: None,
            opencode: None,
            trust: None,
            claude_servers: Default::default(),
            compose: None,
            state: vec![],
            layers: vec![],
            git_identity: vec![],
            ca_extra: None,
        };
        let (dir, marker) = create_marker(&h, "k");
        // `~/.ssai` a symlink the agent left: refused, its target untouched.
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        assert!(write_marker(&start, &dir, &marker).is_err());
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing written through the symlink");
        // A real directory: the marker is made (the positive control), and never made twice.
        std::fs::remove_file(&dir).unwrap();
        write_marker(&start, &dir, &marker).unwrap();
        assert!(std::fs::symlink_metadata(&marker).unwrap().is_file());
        assert!(write_marker(&start, &dir, &marker).is_err(), "an existing marker is not opened again");
        // The marker itself a symlink: not followed.
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("planted"), &marker).unwrap();
        assert!(write_marker(&start, &dir, &marker).is_err());
        assert!(!elsewhere.join("planted").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_home_dir_under_a_symlink_is_not_given_to_the_agent() {
        let home = std::env::temp_dir().join(format!("ssai-home-dirs-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(home.join(".config/goose")).unwrap();
        std::fs::create_dir_all(home.join("elsewhere/goose")).unwrap();
        std::os::unix::fs::symlink(home.join("elsewhere"), home.join(".cfg")).unwrap();
        let h = home.to_string_lossy().into_owned();
        assert!(real_dirs_down(&h, &format!("{h}/.config/goose")));
        assert!(real_dirs_down(&h, &h), "the home itself");
        assert!(!real_dirs_down(&h, &format!("{h}/.cfg/goose")), "through a symlinked parent");
        assert!(!real_dirs_down(&h, &format!("{h}/.config/missing")));
        assert!(!real_dirs_down(&h, "/etc"), "outside the home");
        let _ = std::fs::remove_dir_all(&home);
    }


    #[test]
    fn the_agent_keeps_the_groups_its_image_gives_it() {
        let passwd = "root:x:0:0::/root:/bin/sh\nvscode:x:1000:1000::/home/vscode:/bin/bash\n";
        let group = "root:x:0:\nwheel:x:10:alice,vscode\nsudo:x:27:vscode\nvscode:x:1000:\ndocker:x:999:alice\n";
        assert_eq!(groups_of(passwd, group, 1000, 1000), [1000, 10, 27]);
        // Its primary named as a member too: listed once.
        assert_eq!(groups_of(passwd, "vscode:x:1000:vscode\n", 1000, 1000), [1000]);
        // A uid the image does not list: the primary alone.
        assert_eq!(groups_of(passwd, group, 4242, 4242), [4242]);
        assert_eq!(groups_of("", "", 1000, 1000), [1000]);
    }
}
