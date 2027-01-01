//! `ssai` — client provisioning CLI.
//!
//! Logs into a Streamscope gateway (OAuth 2.1 loopback-PKCE against the
//! gateway's CLI OAuth surface, or a portal `ak-` automation key in CI),
//! pulls a provisioning bundle, renders the client-config templates locally
//! with the shared `streamscope-client-templates` engine, and
//! structured-merges the result into each AI client's live config file —
//! preserving every key the user already has there.
//!
//! Exit codes: 0 success · 1 generic failure · 2 authentication required
//! (run `ssai login`) · 3 partial write (some files written, see
//! stderr) · 4 the gateway no longer serves this version (run `ssai update`).

/// The standard `print!`, but for a reader that has gone ([`output`]).
/// Declared before the modules: they then all use these.
macro_rules! print {
    ($($t:tt)*) => { $crate::output::stdout(format_args!($($t)*)) };
}
macro_rules! println {
    () => { $crate::output::stdout(format_args!("\n")) };
    ($($t:tt)*) => { $crate::output::stdout(format_args!("{}\n", format_args!($($t)*))) };
}
macro_rules! eprintln {
    () => { $crate::output::stderr(format_args!("\n")) };
    ($($t:tt)*) => { $crate::output::stderr(format_args!("{}\n", format_args!($($t)*))) };
}

mod api;
mod commands;
mod oauth;
mod opencode_global;
mod output;
mod places;
mod program;
mod progress;
mod run_keys;
mod sandbox;
mod state;
mod ui;
#[cfg(windows)]
mod win_acl;
mod writer;

use clap::{Parser, Subcommand};

/// Authentication-required failures map to exit code 2 so scripts can
/// distinguish "re-login" from hard errors.
#[derive(Debug)]
pub struct AuthRequired(pub String);

impl std::fmt::Display for AuthRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for AuthRequired {}

/// Partial-write failures map to exit code 3.
#[derive(Debug)]
pub struct PartialWrite(pub String);

impl std::fmt::Display for PartialWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for PartialWrite {}

/// The gateway at `origin` refused this CLI as older than its CLI API serves
/// (400 `cli_upgrade_required`); `message` is the gateway's, naming the fix.
/// Maps to exit code 4.
#[derive(Debug, Clone)]
pub struct UpgradeRequired {
    pub origin: String,
    /// The address the user gave for that gateway.
    pub portal: String,
    pub message: String,
}

impl std::fmt::Display for UpgradeRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for UpgradeRequired {}

/// Context on a refusal whose update was already tried or is already
/// installed: its own line says what to do, so `finish` adds no update hint.
#[derive(Debug)]
struct UpdateTried(String);

impl std::fmt::Display for UpdateTried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for UpdateTried {}

/// What a refusal leads to (see [`update_when_refused`]).
#[derive(Debug, PartialEq, Eq)]
enum OnRefusal {
    /// Leave the refusal as it is: exit 4 with the update line.
    Exit,
    /// Ask at the terminal, then update and run again on a yes.
    Ask,
    /// Update and run again, unasked.
    Update,
}

/// What [`on_refusal`] decides from.
#[derive(Clone, Copy)]
struct Refused {
    /// `ssai update` can install from the refusing gateway.
    possible: bool,
    /// That gateway is one this CLI already works with.
    known: bool,
    /// It serves a build newer than this one. This is what ends the loop: a re-run
    /// the gateway still refuses is that build, and nothing newer is served.
    newer: bool,
    /// The gateway's profile said the CLI updates itself.
    auto: bool,
    /// Someone is at the terminal.
    attended: bool,
}

/// The one decision behind [`update_when_refused`]: nothing unless the update is
/// `possible`, from a `known` gateway, to a `newer` build; then unasked where the
/// profile said so, asked where someone is there to answer.
fn on_refusal(Refused { possible, known, newer, auto, attended }: Refused) -> OnRefusal {
    if !possible || !known || !newer {
        OnRefusal::Exit
    } else if auto {
        OnRefusal::Update
    } else if attended {
        OnRefusal::Ask
    } else {
        OnRefusal::Exit
    }
}

/// The user cancelled a prompt (Esc / Ctrl-C). Every prompt runs before its
/// command writes a tool config, mints a key or replaces a file, so that pass
/// did none of those; `sync --watch` stops on it instead of retrying.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cancelled")
    }
}
impl std::error::Error for Cancelled {}

/// Application version, extracted from `CHANGELOG.md` at compile time by
/// `build.rs` — the same source of truth the gateway reports, so `update`
/// compares like against like.
pub const VERSION: &str = env!("STREAMSCOPE_VERSION");

#[derive(Parser)]
#[command(
    name = "ssai",
    about = "Provision AI coding tools against your Streamscope gateway",
    version = VERSION,
    // The licence and the offer of the source, on the help screen. `--version`
    // stays the bare version: the installer and `update` read its last word.
    after_help = concat!(
        "Streamscope AI is free software under the GNU Affero General Public License v3.0.\n",
        "Source: ",
        env!("CARGO_PKG_REPOSITORY"),
        "\n`ssai licenses` prints the licences of the software it bundles."
    )
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Show more: the details behind each step, a tool's full setup notes
    /// (`provision`), the network guard's refusals while a tool runs (`run`),
    /// every path a sandbox report found (`sandbox status`, `sandbox doctor`).
    #[arg(long, short = 'v', global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to a gateway (opens your browser). Pass any URL of your
    /// organization's portal — e.g. the Quickstart page you're looking at — or
    /// leave it out to be asked for it.
    Login {
        /// Portal URL, e.g. https://gw.example.com/portal/t/acme
        portal_url: Option<String>,
        /// Don't open a browser — print the authorize URL instead.
        #[arg(long)]
        no_browser: bool,
        /// Log in with a device code you enter on the portal from any other
        /// machine (for SSH sessions; also the automatic fallback when no
        /// local browser can open).
        #[arg(long)]
        device: bool,
        /// Device label shown on the consent page and in token listings
        /// (defaults to this machine's hostname).
        #[arg(long)]
        device_name: Option<String>,
    },
    /// Set up your AI tools to use the gateway: writes each tool's config
    /// with a gateway key (your other settings in it are kept).
    Provision(commands::provision::ProvisionArgs),
    /// Bring your tools' configs up to date with the gateway: the ones of the
    /// project you are in and your global ones (nothing changes when nothing
    /// changed; a revoked or expired key is replaced).
    Sync(commands::sync::SyncArgs),
    /// Update ssai to the version the gateway offers (checksum-verified).
    Update {
        /// Gateway to update from (origin or any portal URL).
        #[arg(long)]
        host: Option<String>,
        /// Don't ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Show what you are signed in to and the state of your tools' configs, in
    /// the project you are in and global.
    Status {
        /// Gateway to inspect when logged into several (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// Stop managing tools: `sync` no longer changes their configs (the files
    /// are left as they are). A tool set up in the project you are in is
    /// forgotten there first, otherwise in your global setup.
    Forget {
        /// The tool(s) to forget, e.g. claude-code.
        #[arg(required = true)]
        clients: Vec<String>,
        /// Gateway to forget them for when several are provisioned.
        #[arg(long)]
        host: Option<String>,
    },
    /// Put your tools' configs back as they were before a provision or sync
    /// (the most recent by default; `--list` shows them).
    Restore(commands::restore::RestoreArgs),
    /// Print this program's licence notice and the licences of the
    /// third-party software it bundles.
    Licenses,
    /// Sign this machine out of the gateway (your tools' keys keep working).
    Logout {
        /// Gateway to log out of when logged into several (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// Start a provisioned tool in the sandbox: it can change files only in
    /// the project and reach only the gateway (and what your network profile
    /// allows). Run it in a project folder: your home folder is refused.
    Run(commands::run::RunArgs),
    /// The sandbox's network profiles: list them, show what one allows, check
    /// a destination against one.
    #[command(subcommand)]
    Network(commands::network::NetworkCommand),
    /// What you have in your workspace, what you do there on your own, and what
    /// you ask your administrator for.
    Access {
        /// Gateway, when several are provisioned (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// Ask your administrator for what you do not have, and see the
    /// answers. Alone, it lists your requests.
    #[command(args_conflicts_with_subcommands = true)]
    Request {
        #[command(subcommand)]
        command: Option<commands::request::RequestCommand>,
        /// Gateway, when several are provisioned (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// The skills your clients can load here: how each stands in your
    /// workspace, and the ones you trust yourself.
    Skills {
        #[command(subcommand)]
        command: Option<commands::trusted::SkillsCommand>,
    },
    /// The local MCP servers your clients are set up with here: how each
    /// stands in your workspace, and the ones you trust yourself.
    Mcp {
        #[command(subcommand)]
        command: Option<commands::trusted::McpCommand>,
    },
    /// Set up the Windows sandbox account; manage the docker sandbox's images
    /// and volumes (`ssai run --sandbox docker`).
    #[command(subcommand)]
    Sandbox(commands::sandbox::SandboxCommand),
    /// PID 1 of a docker-sandbox container. Not for direct use.
    #[command(name = "__sandbox-init", hide = true)]
    SandboxInit { start_file: std::path::PathBuf },
    /// Inside a docker-sandbox container, as the agent user: prepare the
    /// tools' state volumes the start file names. Not for direct use.
    #[command(name = "__sandbox-state", hide = true)]
    SandboxState { start_file: std::path::PathBuf },
    /// Inside a docker-sandbox container, as the agent user: hold the skills
    /// and MCP servers the agent would load against what the workspace
    /// trusts. Not for direct use.
    #[command(name = "__trust-check", hide = true)]
    TrustCheck {
        start_file: std::path::PathBuf,
        /// The agent has ended: what was there before comes on stdin.
        #[arg(long)]
        after: bool,
    },
    /// Inside a docker-sandbox container, as the agent user: print what
    /// OpenCode's configs there do to the provisioned one. Not for direct use.
    #[command(name = "__opencode-check", hide = true)]
    OpencodeCheck {
        /// The gateway's provider key.
        #[arg(long)]
        provider: String,
        /// The provisioned config's place in the container.
        #[arg(long)]
        config: std::path::PathBuf,
        /// A global provisioning: the config's own pins are judged too.
        #[arg(long)]
        global: bool,
        /// The config is given inline (`OPENCODE_CONFIG_CONTENT`): judged as
        /// the document OpenCode loads last.
        #[arg(long)]
        inline: bool,
    },
    /// Give back to the developer the files a docker-sandbox container wrote
    /// under `root` (run under `podman unshare`). Not for direct use.
    #[command(name = "__sandbox-sweep", hide = true)]
    SandboxSweep {
        root: std::path::PathBuf,
        /// The container's root uid and gid, as ids of the `podman unshare`
        /// namespace; each absent when it is the developer's.
        #[arg(long)]
        container_root_uid: Option<u32>,
        #[arg(long)]
        container_root_gid: Option<u32>,
    },
    /// The elevated half of `ssai sandbox setup` on Windows: do the request
    /// in `request` and answer beside it. Not for direct use.
    #[command(name = "__sandbox-setup", hide = true)]
    SandboxSetup { request: std::path::PathBuf },
    /// Windows: the process a sandboxed run starts as the sandbox account,
    /// which starts the client (`<mode>`: `console:<cols>x<rows>` or `pipes`),
    /// or, in mode `cleanup`, ends what the account left. Not for direct use.
    #[command(name = "__sandbox-host", hide = true)]
    SandboxHost {
        mode: String,
        /// The client program (an absolute path) + args, after `--`.
        #[arg(last = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Print the key a tool sends to the gateway. Your tools' configs run it;
    /// you do not need to.
    #[command(name = "run-key", hide = true)]
    RunKey {
        /// The tool, e.g. claude-code.
        client: String,
        /// The workspace the config is for: a tool may hold several gateways'.
        #[arg(long)]
        workspace: Option<uuid::Uuid>,
        /// Print the value of an `Authorization` header: `Bearer <key>`.
        #[arg(long, conflicts_with = "headers")]
        header: bool,
        /// Print the request headers as a JSON object.
        #[arg(long)]
        headers: bool,
    },
    /// Tunnel stdin/stdout to `host:port` through the sandbox guard — the
    /// `ssh` ProxyCommand inside `ssai run`.
    #[command(name = "__connect", hide = true)]
    Connect { host: String, port: u16 },
    /// FreeBSD: the sandbox daemon, as root (started by its rc.d script).
    /// Not for direct use.
    #[command(name = "__jaild", hide = true)]
    Jaild,
    /// FreeBSD: run a command in a sandboxed run's jail (one process of the
    /// run). Not for direct use.
    #[command(name = "__jail-exec", hide = true)]
    JailExec {
        run: String,
        /// The command + args, after `--`.
        #[arg(last = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// FreeBSD, in a run's jail: pass the jail's loopback port to the egress
    /// guard's socket, and the host's connections to the `--forward` ports
    /// (an engine's, forwarded ones) from its stdin. Not for direct use.
    #[command(name = "__jail-relay", hide = true)]
    JailRelay {
        guard: std::path::PathBuf,
        port: u16,
        #[arg(long, value_name = "PORT")]
        forward: Vec<u16>,
    },
    /// Internal re-exec trampoline: confine this process to the serialized
    /// policy, then exec the client. Not for direct use.
    #[command(name = "__run-confined", hide = true)]
    RunConfined {
        /// Serialized `SandboxPolicy` (JSON).
        policy: String,
        /// The client command + args (everything after `--`).
        #[arg(last = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

fn main() {
    // Before any update can rename a build over the running file.
    let _ = commands::update::exe_path();
    // Before parsing: `--version` and `--help` exit inside the parser.
    #[cfg(windows)]
    commands::update::remove_replaced_exe();
    // The docker sandbox engine's `runc` (a link to this binary): runc's
    // arguments are not the CLI's to parse.
    if sandbox::started_as_runc() {
        finish(sandbox::podman_runc());
    }
    let cli = Cli::parse();
    ui::set_verbose(cli.verbose);

    // The confined re-exec trampoline forks a seccomp supervisor (the connect()
    // address interposer), so it MUST run while the process is single-threaded.
    // Handle it here, before the tokio runtime spins up worker threads —
    // forking a multithreaded process and then allocating in the child is the
    // classic fork-with-threads hazard.
    if let Command::RunConfined { policy, command } = &cli.command {
        let result = match command.split_first() {
            Some((cmd, rest)) => sandbox::exec_confined(policy, cmd, rest),
            None => Err(anyhow::Error::msg("__run-confined: no command given")),
        };
        finish(result);
    }
    // A container's init reaps every child with `waitpid(-1)`, which a
    // runtime's own reaper would race; the sweep needs none. The jail daemon
    // and its helpers fork: they run before any thread exists.
    match &cli.command {
        Command::Jaild => finish(sandbox::jail_daemon()),
        Command::JailExec { run, command } => finish(sandbox::jail_exec(run, command)),
        Command::JailRelay { guard, port, forward } => finish(sandbox::jail_relay(guard, *port, forward)),
        Command::SandboxInit { start_file } => finish(sandbox::podman_init(start_file)),
        Command::SandboxState { start_file } => finish(sandbox::podman_state(start_file)),
        Command::TrustCheck { start_file, after } => finish(sandbox::podman_trust(start_file, *after)),
        Command::SandboxSweep { root, container_root_uid, container_root_gid } => {
            finish(sandbox::podman_sweep(root, *container_root_uid, *container_root_gid))
        }
        Command::OpencodeCheck { provider, config, global, inline } => {
            finish(sandbox::opencode_check(provider, config, *global, *inline))
        }
        #[cfg(windows)]
        Command::SandboxSetup { request } => finish(sandbox::windows::setup::helper(request)),
        #[cfg(not(windows))]
        Command::SandboxSetup { .. } => finish(Err(anyhow::Error::msg("__sandbox-setup runs on Windows only"))),
        // The cleanup mode: as the account, end what it left (its one
        // argument is the account's SID, checked against its own).
        #[cfg(windows)]
        Command::SandboxHost { mode, command } if mode == "cleanup" => match command.as_slice() {
            [sid] => match sandbox::windows::leftovers::host_main(sid) {
                Ok(code) => std::process::exit(code),
                Err(e) => finish(Err(e)),
            },
            _ => finish(Err(anyhow::Error::msg("__sandbox-host cleanup: give the account's SID"))),
        },
        #[cfg(windows)]
        Command::SandboxHost { mode, command } => match command.split_first() {
            Some((program, args)) => match sandbox::windows::host::main(mode, program, args) {
                Ok(code) => std::process::exit(code),
                Err(e) => finish(Err(e)),
            },
            None => finish(Err(anyhow::Error::msg("__sandbox-host: no command given"))),
        },
        #[cfg(not(windows))]
        Command::SandboxHost { .. } => finish(Err(anyhow::Error::msg("__sandbox-host runs on Windows only"))),
        _ => {}
    }

    // The refusal's update runs on the command's own runtime (the HTTP client's
    // pooled connections belong to it); the re-run, after it ends.
    // A watch is unattended in a terminal too: a prompt would stop it, unseen.
    let watching = matches!(&cli.command, Command::Sync(args) if args.watch);
    let outcome = on_cli_runtime(move || async move { update_when_refused(dispatch(cli.command).await, watching).await });
    match outcome {
        Ok(Some(exe)) => finish(run_again(&exe).map(|never| match never {})),
        Ok(None) => finish(Ok(())),
        Err(e) => finish(Err(e)),
    }
}

/// When the gateway refused this CLI as too old ([`UpgradeRequired`]): update
/// it — unasked where that gateway's Portal & clients profile last said the
/// CLI updates itself, otherwise only when someone at the terminal says yes —
/// then answer the binary to run the same command again with ([`run_again`],
/// once this runtime has ended). Only from a gateway this CLI already works
/// with ([`on_refusal`]). Anything else returns `result`'s error unchanged
/// (`None` for success); a failed update returns the refusal with the failure
/// as its context.
async fn update_when_refused(result: anyhow::Result<()>, watching: bool) -> anyhow::Result<Option<std::path::PathBuf>> {
    use commands::update;
    use std::io::IsTerminal;
    let e = match result {
        Ok(()) => return Ok(None),
        Err(e) => e,
    };
    let Some(UpgradeRequired { origin, portal, message }) = e.chain().find_map(|c| c.downcast_ref::<UpgradeRequired>()).cloned()
    else {
        return Err(e);
    };
    // stdout too: the plain prompt writes its question there.
    let attended = !watching
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
        // A CI session is one `session::open` would open: a non-empty key.
        && std::env::var("STREAMSCOPE_AK").map_or(true, |v| v.is_empty());
    let possible = update::self_update_possible(&origin);
    let known = update::is_known_gateway(&origin);
    // A build this process already installed (a `sync --watch`'s daily check)
    // is run as it is; otherwise asked only of a gateway the update could come from.
    let installed = update::installed_newer();
    let newer = possible && known && (installed || update::serves_newer(&origin, &portal).await);
    match on_refusal(Refused { possible, known, newer, auto: update::auto_update_remembered(&origin), attended }) {
        // A build this process installed needs no update, only a new start.
        OnRefusal::Exit if installed => {
            return Err(e.context(UpdateTried(format!(
                "ssai v{} is already installed — run the command again",
                update::installed_version()
            ))));
        }
        OnRefusal::Exit => return Err(e),
        // Unasked: the gateway's own line says why the binary is replaced.
        OnRefusal::Update => ui::note("", format_args!("{origin}: {message}")),
        OnRefusal::Ask => {
            let question = format!("This ssai is older than {origin} supports. Update it now and run the command again?");
            if !matches!(commands::session::confirm(&question), Ok(true)) {
                return Err(e);
            }
        }
    }
    let exe = match update::exe_path() {
        Ok(exe) => exe,
        Err(err) => return Err(e.context(format!("cannot resolve the running executable's path to update it: {err}"))),
    };
    // A failed update keeps the refusal (exit 4, its update line) and says why.
    if !installed
        && let Err(err) = update::run(&origin, &portal, true, true).await
    {
        return Err(e.context(UpdateTried(format!("the update failed: {err:#}"))));
    }
    Ok(Some(exe))
}

/// Run this command's arguments again with the binary at `exe`, the one just
/// installed: on Unix in this process's place (`exec`, so a supervisor's
/// signal reaches it), elsewhere as a child whose exit code this process
/// exits with. Returns only when the binary cannot be started.
fn run_again(exe: &std::path::Path) -> anyhow::Result<!> {
    // What the refused run printed without a newline is not lost with its image.
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let mut cmd = std::process::Command::new(exe);
    cmd.args(std::env::args_os().skip(1));
    let cannot = |err: std::io::Error| anyhow::anyhow!("updated, but cannot run the command again ({err}) — run it again yourself");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cannot(cmd.exec()))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(cannot)?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Run the future `make` returns on the CLI's runtime, on [`on_cli_thread`].
fn on_cli_runtime<T, F>(make: impl FnOnce() -> F + Send + 'static) -> anyhow::Result<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    on_cli_thread(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| anyhow::anyhow!("cannot start the CLI's runtime: {e}"))?;
        let result = runtime.block_on(make());
        // Not dropped: a drop waits for every blocking task, a name lookup
        // left running after its timeout included, before the CLI can exit.
        runtime.shutdown_background();
        result
    })
}

/// The stack of the thread the CLI's work runs on.
const CLI_THREAD_STACK: usize = 8 << 20;

/// Run `work` on a thread of [`CLI_THREAD_STACK`]. The template parser checks
/// the stack it has left before each rule and refuses below 64 KiB; on a
/// static musl build the main thread's stack reads as only the part mapped so
/// far (about 128 KiB), so a render deep in a command failed at random. A
/// thread made here reads its whole stack on every platform. The commands
/// `main` handles before it (they fork while single-threaded) never reach the
/// template parser.
fn on_cli_thread<T: Send + 'static>(work: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> anyhow::Result<T> {
    std::thread::Builder::new()
        .name("ssai".into())
        .stack_size(CLI_THREAD_STACK)
        .spawn(work)
        .map_err(|e| anyhow::anyhow!("cannot start the CLI's thread: {e}"))?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Run an async subcommand. `RunConfined`, `SandboxInit`, `SandboxState`, `TrustCheck`, `SandboxSweep`,
/// `OpencodeCheck`, `SandboxSetup`, `SandboxHost`, `Jaild`, `JailExec` and `JailRelay` are handled in `main` before
/// the runtime starts, so they never reach here.
async fn dispatch(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Login {
            portal_url,
            no_browser,
            device,
            device_name,
        } => commands::login::run(portal_url, no_browser, device, device_name).await,
        Command::Provision(args) => commands::provision::run(args).await,
        Command::Sync(args) => commands::sync::run(args).await,
        Command::Update { host, yes } => match commands::update::gateway_of(host.as_deref()) {
            Ok((origin, portal)) => commands::update::run(&origin, &portal, yes, false).await,
            Err(e) => Err(e),
        },
        Command::Status { host } => commands::status::run(host.as_deref()).await,
        Command::Forget { clients, host } => commands::forget::run(&clients, host.as_deref()).await,
        Command::Restore(args) => commands::restore::run(args).await,
        Command::Logout { host } => commands::logout::run(host.as_deref()).await,
        Command::Licenses => {
            println!(
                "ssai {VERSION}, part of Streamscope AI: free software under the GNU Affero General \
                 Public License v3.0. Source: {}\n\n{}",
                env!("CARGO_PKG_REPOSITORY"),
                include_str!(concat!(env!("OUT_DIR"), "/THIRD_PARTY_LICENSES"))
            );
            Ok(())
        }
        Command::Run(args) => commands::run::run(args).await,
        Command::RunKey { client, workspace, header, headers } => {
            let form = match (header, headers) {
                (true, _) => run_keys::Form::Header,
                (_, true) => run_keys::Form::Headers,
                _ => run_keys::Form::Key,
            };
            run_keys::print_key(&client, workspace, form).await
        }
        Command::Network(command) => commands::network::run(command).await,
        Command::Access { host } => commands::access::run(host).await,
        Command::Request { command, host } => commands::request::run(command, host).await,
        Command::Skills { command } => commands::trusted::skills(command).await,
        Command::Mcp { command } => commands::trusted::mcp(command).await,
        Command::Sandbox(command) => commands::sandbox::run(command).await,
        Command::Connect { host, port } => sandbox::guard::connect_through(&host, port).await,
        Command::RunConfined { .. }
        | Command::Jaild
        | Command::JailExec { .. }
        | Command::JailRelay { .. }
        | Command::SandboxInit { .. }
        | Command::SandboxState { .. }
        | Command::TrustCheck { .. }
        | Command::SandboxSweep { .. }
        | Command::OpencodeCheck { .. }
        | Command::SandboxSetup { .. }
        | Command::SandboxHost { .. } => {
            unreachable!("handled in main before the runtime starts")
        }
    }
}

/// Print any error and exit with the matching code (0 success · 1 generic ·
/// 2 auth required · 3 partial write · 4 this CLI must be updated). Never
/// returns.
fn finish(result: anyhow::Result<()>) -> ! {
    if let Err(e) = result {
        match api::guidance(&e) {
            // What to do first, in plain words; the full cause after it.
            Some(simple) => {
                eprintln!("{} {simple}", ui::error_mark());
                ui::details(&e);
            }
            None => eprintln!("{} {e:#}", ui::error_mark()),
        }
        let refused = e.chain().find_map(|c| c.downcast_ref::<UpgradeRequired>());
        if let Some(refused) = refused
            && !e.chain().any(|c| c.is::<UpdateTried>())
        {
            ui::note("", commands::update::update_hint(&refused.origin, &refused.portal));
        }
        // A refusal before a partial write: the run's failures are the refusal's.
        let code = if e.downcast_ref::<AuthRequired>().is_some() {
            2
        } else if refused.is_some() {
            4
        } else if e.downcast_ref::<PartialWrite>().is_some() {
            3
        } else {
            1
        };
        std::process::exit(code);
    }
    if let Some(lost) = output::finish() {
        eprintln!("{} the output could not be written: {lost}", ui::error_mark());
        std::process::exit(1);
    }
    std::process::exit(0);
}

#[cfg(test)]
mod refusal_decision_tests {
    use super::{on_refusal, OnRefusal, Refused};

    #[test]
    fn a_refusal_updates_only_from_a_known_gateway_serving_a_newer_build_it_can_install_from() {
        let all = Refused { possible: true, known: true, newer: true, auto: true, attended: true };
        assert_eq!(on_refusal(all), OnRefusal::Update);
        assert_eq!(on_refusal(Refused { attended: false, ..all }), OnRefusal::Update);
        assert_eq!(on_refusal(Refused { auto: false, ..all }), OnRefusal::Ask);
        assert_eq!(on_refusal(Refused { auto: false, attended: false, ..all }), OnRefusal::Exit);
        // Each guard alone stops it, switch on and someone at the terminal.
        assert_eq!(on_refusal(Refused { possible: false, ..all }), OnRefusal::Exit);
        assert_eq!(on_refusal(Refused { known: false, ..all }), OnRefusal::Exit);
        assert_eq!(on_refusal(Refused { newer: false, ..all }), OnRefusal::Exit);
    }
}

#[cfg(test)]
mod cli_thread_tests {
    /// A command's work sees the stack the CLI's thread was given, far above the
    /// 64 KiB it refuses below.
    #[test]
    fn the_cli_thread_shows_the_parser_its_whole_stack() {
        let left = super::on_cli_runtime(|| async { Ok(stacker::remaining_stack()) }).unwrap().expect("stack bounds known");
        assert!(left > super::CLI_THREAD_STACK / 2, "{left} bytes left of {}", super::CLI_THREAD_STACK);
    }
}
