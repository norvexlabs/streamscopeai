//! `ssai sandbox` — the Windows sandbox account and its grants, the FreeBSD jail daemon
//! (`ssai run --sandbox native` there), and the docker sandbox's images and volumes
//! (`ssai run --sandbox docker`).

use anyhow::{bail, Result};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum SandboxCommand {
    /// Windows: create the sandbox account the native sandbox runs clients as,
    /// and the firewall rule that confines its network to loopback — once per
    /// computer and user, as an administrator (one prompt). FreeBSD: install
    /// the daemon that builds each run's jail — once per machine, as root
    /// (`sudo`). Re-run to repair, or after an update.
    Setup {
        /// Only check that the sandbox is set up and sound; change nothing.
        #[arg(long)]
        check: bool,
    },
    /// Windows: take the sandbox account's access back from this project (or
    /// `dir`'s, or every project's with `--all`). The next sandboxed run
    /// grants it again.
    Revoke {
        /// The project folder (default: the project of the current folder).
        dir: Option<std::path::PathBuf>,
        /// Every project the sandbox account was granted.
        #[arg(long, conflicts_with = "dir")]
        all: bool,
    },
    /// Windows: take back every grant, then remove the sandbox account, its
    /// profile and its firewall rule. FreeBSD: remove the jail daemon (as root).
    Uninstall,
    /// Check what the sandbox needs on this computer and in this project (or
    /// `dir`'s, or every project the sandbox was granted with `--all`), and
    /// report what would keep the agent out of a file it should reach. Changes
    /// nothing unless `--fix`. Exits 1 when it finds a problem.
    Doctor {
        /// The project folder (default: the project of the current folder, as
        /// `ssai run` confines to).
        dir: Option<std::path::PathBuf>,
        /// Every project the sandbox account was granted.
        #[arg(long, conflicts_with = "dir")]
        all: bool,
        /// Repair what was found, after listing it and asking.
        #[arg(long)]
        fix: bool,
        /// With `--fix`: repair without asking (read the report first).
        #[arg(long, requires = "fix")]
        yes: bool,
    },
    /// (Re)build this project's image and the agent layer for `client` — after
    /// a change to the image, its Dockerfile's context, or to pick up the
    /// client's latest release. A first `ssai run --sandbox docker` prepares
    /// them on its own.
    Prepare {
        /// The client — its id or launch command (e.g. `claude`), as
        /// provisioned here.
        client: String,
        /// The gateway, when several are provisioned (origin or origin#slug),
        /// as for `ssai run`.
        #[arg(long)]
        host: Option<String>,
    },
    /// Run one command as the sandbox runs a client, to look at or tidy what
    /// it keeps there (its sessions, its database, its logs), in the current
    /// folder as a run starts there. Windows: as the sandbox account, git
    /// trusting the project (in the account's profile when no project
    /// granted to it holds the folder), with `--client`'s variables. Linux: as `--client`'s agent in this
    /// project's docker sandbox — its image, home and the tools' state, with
    /// no network. Exits with the command's code. Elsewhere the native
    /// sandbox runs clients as you: their files are yours to reach directly.
    Exec {
        /// The client — its id or launch command (e.g. `opencode`) — whose
        /// run the command is started as. Linux (docker sandbox, required):
        /// as provisioned here, whose agent runs the command, with every
        /// client's state where a run finds it. Windows: optional, the
        /// variables a run of it is given (where it keeps its files).
        #[arg(long)]
        client: Option<String>,
        /// The gateway, when several are provisioned (origin or origin#slug),
        /// as for `ssai run`.
        #[arg(long, requires = "client")]
        host: Option<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, allow_hyphen_values = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// The sandbox `ssai run` uses when `--sandbox` names none, stored for
    /// this computer: auto (on Linux the docker sandbox for a project whose
    /// sandbox.json declares a container and that already ran in it here, the
    /// native sandbox otherwise), native or docker. Without a value: shows
    /// yours, and which sandbox a run in this folder uses and why. Running
    /// without a sandbox stays a choice made per run (`--sandbox off`).
    Default {
        /// auto, native or docker.
        #[arg(value_enum)]
        tier: Option<crate::state::DefaultSandbox>,
    },
    /// Whether the native sandbox is ready on this computer and what it keeps
    /// between runs (on Windows, every project its account was granted), and
    /// on Linux the docker sandbox's images and volumes, per project, with
    /// their sizes.
    Status,
    /// Remove every docker-sandbox image and volume of yours (the agents'
    /// homes and the engines' caches go with them), or with `--project` one
    /// project's only. What the tools keep between runs (settings, sessions)
    /// stays unless `--state`. `--home` / `--engine` remove only the agents'
    /// homes / the engines' caches, and keep the images.
    Prune {
        /// Only this project's: the one at or above DIR (default: the current
        /// folder), else that folder itself.
        #[arg(long, value_name = "DIR", num_args = 0..=1)]
        project: Option<Option<std::path::PathBuf>>,
        /// Also remove the tools' state: their settings, sessions and
        /// history kept between runs.
        #[arg(long)]
        state: bool,
        /// With `--state`: remove this client's state alone (e.g. `claude`) —
        /// no image, home or engine cache, and no other client's state.
        #[arg(long, requires = "state")]
        client: Option<String>,
        /// Remove only the agents' homes (recreated by the next run, the
        /// provisioned files and git identity given again): no image, engine
        /// cache or tool state. Combines with `--engine`.
        #[arg(long, conflicts_with_all = ["state", "client"])]
        home: bool,
        /// Remove only the engines' caches — the inner Docker's images,
        /// containers and volumes: no image, home or tool state. Combines
        /// with `--home`.
        #[arg(long, conflicts_with_all = ["state", "client"])]
        engine: bool,
    },
}

pub async fn run(command: SandboxCommand) -> Result<()> {
    match command {
        SandboxCommand::Prepare { client, host } => {
            if !cfg!(target_os = "linux") {
                bail!("the docker sandbox runs on Linux only");
            }
            // The root, the client and the default image `run` would use.
            let (root, command, default_image) = super::run::sandbox_target(&client, host.as_deref()).await?;
            tokio::task::spawn_blocking(move || crate::sandbox::podman_prepare(&root, &command, default_image.as_ref())).await?
        }
        SandboxCommand::Exec { client, host, command } => {
            let code = exec(client, host, command).await?;
            std::process::exit(code);
        }
        SandboxCommand::Default { tier } => tokio::task::spawn_blocking(move || default(tier)).await?,
        SandboxCommand::Status => tokio::task::spawn_blocking(|| crate::sandbox::status(crate::ui::verbose())).await?,
        SandboxCommand::Prune { project, state, client, home, engine } => {
            let state = match (state, client) {
                (false, _) => crate::sandbox::StatePrune::Keep,
                (true, None) => crate::sandbox::StatePrune::All,
                (true, Some(name)) => match crate::sandbox::profiles::agent_for(&name).filter(|a| a.container.is_some()) {
                    Some(agent) => crate::sandbox::StatePrune::Client(agent.names[0].to_string()),
                    None => bail!("{name} keeps no state of its own in the docker sandbox — name a client such as `claude`"),
                },
            };
            let Some(dir) = project else {
                if home || engine {
                    return tokio::task::spawn_blocking(move || crate::sandbox::podman_prune_volumes(None, home, engine)).await?;
                }
                return tokio::task::spawn_blocking(move || crate::sandbox::podman_prune(None, state)).await?;
            };
            // The root a run there confines to: the provisioned project at or
            // above the folder (DIR, else this one), else the folder itself
            // (a home-scoped client's run).
            let start = dunce::canonicalize(match dir {
                Some(dir) => dir,
                None => std::env::current_dir()?,
            })?;
            let root = crate::places::project_at_or_above(&start).unwrap_or(start);
            if home || engine {
                return tokio::task::spawn_blocking(move || crate::sandbox::podman_prune_volumes(Some(&root), home, engine)).await?;
            }
            tokio::task::spawn_blocking(move || crate::sandbox::podman_prune(Some(&root), state)).await?
        }
        #[cfg(windows)]
        SandboxCommand::Setup { check } => {
            use crate::sandbox::windows::setup;
            tokio::task::spawn_blocking(move || if check { setup::check() } else { setup::setup() }).await?
        }
        #[cfg(windows)]
        SandboxCommand::Revoke { dir, all } => {
            let root = if all { None } else { Some(super::run::sandbox_root(dir.as_deref())?) };
            tokio::task::spawn_blocking(move || crate::sandbox::windows::setup::revoke(root.as_deref())).await?
        }
        #[cfg(windows)]
        SandboxCommand::Doctor { dir, all, fix, yes } => {
            let target = if all {
                crate::sandbox::doctor::Target::All
            } else {
                crate::sandbox::doctor::Target::Project(super::run::sandbox_root(dir.as_deref())?)
            };
            let options = crate::sandbox::doctor::Options { fix, yes, verbose: crate::ui::verbose() };
            tokio::task::spawn_blocking(move || crate::sandbox::windows::doctor::run(target, options)).await?
        }
        #[cfg(not(windows))]
        SandboxCommand::Doctor { .. } => {
            println!("{}", crate::sandbox::doctor::NOTHING_TO_CHECK);
            Ok(())
        }
        #[cfg(windows)]
        SandboxCommand::Uninstall => tokio::task::spawn_blocking(crate::sandbox::windows::setup::uninstall).await?,
        #[cfg(target_os = "freebsd")]
        SandboxCommand::Setup { check } => {
            use crate::sandbox::freebsd::setup;
            tokio::task::spawn_blocking(move || if check { setup::check() } else { setup::setup() }).await?
        }
        #[cfg(target_os = "freebsd")]
        SandboxCommand::Revoke { .. } => crate::sandbox::freebsd::setup::revoke(),
        #[cfg(target_os = "freebsd")]
        SandboxCommand::Uninstall => tokio::task::spawn_blocking(crate::sandbox::freebsd::setup::uninstall).await?,
        #[cfg(not(any(windows, target_os = "freebsd")))]
        SandboxCommand::Setup { .. } | SandboxCommand::Revoke { .. } | SandboxCommand::Uninstall => bail!(
            "this command is for Windows and FreeBSD only — on Linux and macOS the native sandbox needs no setup"
        ),
    }
}

/// `ssai sandbox default [tier]`: store `tier`, or show the stored default and
/// what a run in the current folder picks — with the workspace's docker rule
/// left unasked (it needs the tool's gateway), as said.
fn default(tier: Option<crate::state::DefaultSandbox>) -> Result<()> {
    use crate::sandbox::SandboxChoice;
    use crate::state::{DefaultSandbox, SettingsFile};
    let path = SettingsFile::path()?;
    if let Some(tier) = tier {
        if tier == DefaultSandbox::Docker && !cfg!(target_os = "linux") {
            bail!("the docker sandbox runs on Linux only — on this computer choose auto or native");
        }
        SettingsFile::store_sandbox_at(&path, tier)?;
        crate::ui::ssai(format_args!(
            "your default sandbox is {} — `ssai run` uses it unless `--sandbox` names another",
            tier.name()
        ));
        return Ok(());
    }
    let stored = SettingsFile::load_at(&path)?.sandbox;
    match stored {
        Some(tier) => println!("Your default sandbox: {} ({})", tier.name(), path.display()),
        None => println!("Your default sandbox: auto (none stored)"),
    }
    let root = super::run::sandbox_root(None)?;
    if let Err(e) = crate::places::check(&root) {
        println!("No tool runs in this folder: {e:#}.");
        return Ok(());
    }
    let picked = crate::sandbox::resolve_choice(
        None,
        stored,
        || super::run::auto_facts(&root, &super::project_network::project_sandbox(&root)?, true),
        super::run::podman_usable,
    )?;
    let tier = match picked.choice {
        SandboxChoice::Docker => "the docker sandbox",
        _ => "the native sandbox",
    };
    println!("A run in {} uses {tier}", root.display());
    if let Err(e) = crate::sandbox::select_tier(picked.choice) {
        println!("  — and is refused on this computer: {e:#}");
    }
    match &picked.why {
        Some(why) => println!("  {}", why.line("<tool>")),
        None if picked.from == crate::sandbox::ChoiceFrom::Default => println!("  — your default"),
        None if cfg!(target_os = "linux") => println!("  — the project declares no container (sandbox.json)"),
        None => {}
    }
    if picked.choice == SandboxChoice::Docker {
        println!("  unless your administrator turns the docker sandbox off for the tool's workspace (not asked here)");
    }
    Ok(())
}

/// `ssai sandbox exec` on this platform; the command's exit code.
#[cfg(windows)]
async fn exec(client: Option<String>, host: Option<String>, command: Vec<String>) -> Result<i32> {
    use anyhow::Context as _;
    // One account runs every client: a client named only gives the command
    // the variables a run of it is given (its folders among yours).
    if host.is_some() {
        bail!("on Windows the sandbox account runs every client — leave out --host");
    }
    let agent = match client {
        Some(name) => Some(
            crate::sandbox::profiles::agent_for(&name)
                .with_context(|| format!("{name} is not a client the sandbox knows — name one such as `opencode`"))?,
        ),
        None => None,
    };
    crate::sandbox::windows::exec::exec(command, super::run::current_folder()?, agent).await
}

/// `ssai sandbox exec` on this platform; the command's exit code.
#[cfg(target_os = "linux")]
async fn exec(client: Option<String>, host: Option<String>, command: Vec<String>) -> Result<i32> {
    let Some(client) = client else {
        bail!("name the client whose docker sandbox runs the command: --client <client> (e.g. `opencode`)");
    };
    let (root, launch, default_image) = super::run::sandbox_target(&client, host.as_deref()).await?;
    let cwd = super::run::current_folder()?;
    tokio::task::spawn_blocking(move || crate::sandbox::podman_exec(&root, &cwd, &launch, default_image.as_ref(), command)).await?
}

/// `ssai sandbox exec` on this platform; the command's exit code.
#[cfg(not(any(windows, target_os = "linux")))]
async fn exec(_client: Option<String>, _host: Option<String>, _command: Vec<String>) -> Result<i32> {
    bail!(
        "the sandbox here runs clients as you — their files are yours to reach directly; `ssai sandbox exec` is for \
         the Windows sandbox and the docker sandbox"
    )
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: super::SandboxCommand,
    }

    #[test]
    fn exec_takes_the_command_after_the_separator_verbatim() {
        let cli = Cli::try_parse_from(["ssai", "exec", "--client", "opencode", "--", "rm", "-f", "--", "a b"]).expect("parses");
        let super::SandboxCommand::Exec { client, host, command } = cli.command else { panic!("not exec") };
        assert_eq!(client.as_deref(), Some("opencode"));
        assert_eq!(host, None);
        assert_eq!(command, ["rm", "-f", "--", "a b"]);
    }

    #[test]
    fn exec_needs_a_command_and_host_needs_a_client() {
        assert!(Cli::try_parse_from(["ssai", "exec", "--client", "opencode"]).is_err());
        assert!(Cli::try_parse_from(["ssai", "exec", "--client", "opencode", "--"]).is_err());
        assert!(Cli::try_parse_from(["ssai", "exec", "--host", "h", "--", "ls"]).is_err());
        assert!(Cli::try_parse_from(["ssai", "exec", "--", "ls"]).is_ok());
    }
}
