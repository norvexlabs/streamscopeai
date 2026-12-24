//! `--sandbox docker` — the client in a rootless Podman container
//! (`--userns=keep-id`): the project mounted at its workspace path, no network
//! but the guard's unix socket, the image and its user the project's own
//! (`.streamscopeai/sandbox.json`). Linux only; refused on a rootful podman.
//!
//! A run, in order: read the project's configuration; preflight the host;
//! remove a killed run's container, then sweep the project its run dir names
//! and remove that dir; prepare the images (network open, no key); start the
//! guard on the run's socket; run the container — its init relays the guard
//! and starts the agent; then sweep the project and remove the run's files.

pub mod compose;
pub mod config;
mod engine;
mod images;
pub mod init;
mod plan;
mod prepare;
pub mod preflight;
mod routing;
pub mod state;
pub mod sweep;
pub mod trust;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rand::Rng;
use sha2::{Digest, Sha256};

use super::forward::{self, Forward};
use super::{guard, LaunchSpec};

/// The loopback port the container's relay listens on.
const RELAY_PORT: u16 = 3128;

/// Node's additive trust variable: the one a docker run may set for the
/// host's store without dropping the image's own roots.
const NODE_CA_VAR: &str = "NODE_EXTRA_CA_CERTS";
/// The compose overlay's name in the run dir.
const COMPOSE_OVERLAY: &str = "compose-overlay.json";

/// The host's system store, in the run dir.
const HOST_CA_FILE: &str = "host-ca.pem";
/// The run's CAs the host store lacks, in the run dir.
const CA_EXTRA_FILE: &str = "ca-extra.pem";

/// Launch `spec` in a container; the client's exit code. With `ui`, the
/// container runs the server of the client's web UI instead, and the browser
/// is signed in to it.
pub async fn launch(spec: LaunchSpec, verbose: bool, ui: bool) -> Result<i32> {
    let root = spec.project_root.clone();
    let config = read_config(&root, spec.default_image.as_ref())?;
    for note in &config.notes {
        crate::say!(note, "{note}");
    }
    run_forwards(&spec.forward)?;
    let facts = {
        let (docker, cpus) = (config.docker, config.limits.cpus.is_some());
        tokio::task::spawn_blocking(move || preflight::run(docker, cpus)).await??
    };
    let exe = std::env::current_exe().context("locate ssai")?;
    if !plan::mountable(&root.to_string_lossy()) {
        bail!("{} holds a `:` or `,`, which podman cannot mount — move it to a plain path", root.display());
    }
    if remove_stale_containers().await {
        remove_stale_runs(&exe).await;
    }
    // An engine's cache is one volume per project: two engines on it at
    // once would corrupt it.
    if config.docker && records_root().is_ok_and(|r| live_engine_on(&r, &boot_id(), &root)) {
        bail!("another `--sandbox docker` run is live on this project, and its engine's cache cannot be shared — end it first");
    }
    let prepared = {
        let (root, config, command) = (root.clone(), config.clone(), spec.command.clone());
        let npm = super::profiles::agent_for(&spec.command).and_then(|a| a.npm_package);
        tokio::task::spawn_blocking(move || prepare::prepare(&root, &config, &command, npm, false)).await??
    };
    crate::ui::ssai(format_args!(
        "docker sandbox on — {} runs in {}, sees the project at {} and reaches only {}{}",
        spec.command,
        config.source_name(),
        workspace(&config, &root),
        spec.proxy_origins.join(", "),
        super::destinations_note(&spec),
    ));
    forward::forwarding_note(&spec.forward);
    crate::ui::detail("", format_args!("rootless podman {}", facts.version));

    let container_root = prepared.container_root;
    let mut run = RunDir::create(&root, container_root, config.docker)?;
    // Again, now that this run's record is there: two engine runs that
    // started together each see the other, and both stop.
    if config.docker && records_root().is_ok_and(|r| live_engine_on(&r, &boot_id(), &root)) {
        bail!("another `--sandbox docker` run is live on this project, and its engine's cache cannot be shared — end it first");
    }
    // Until the project is swept: an unwind (a line printed to a terminal that
    // is gone) leaves the record, and the next run sweeps.
    run.keep = true;
    let result = run_container(&spec, &config, &prepared, &facts, &exe, &run, verbose, ui).await;
    // Only a container that started can have written as root. A sweep that
    // failed keeps the run dir, so the next run (its owner gone) sweeps again.
    run.keep = if run.started.get() {
        // Another live run on the project is still writing there: this
        // record waits, and a later run sweeps once none is.
        let live = records_root().is_ok_and(|r| live_run_on(&r, &boot_id(), &root));
        if live {
            crate::say!(note,
                "another `--sandbox docker` run is live on (part of) this project — files this run's container \
                 wrote as root are given back when no run is left on it"
            );
        }
        live || !sweep_project(&exe, &root, container_root).await
    } else {
        false
    };
    drop(run);
    result
}

/// The project's `sandbox.json`; without one — or with one naming no image
/// (only a network profile) — the workspace's default image (`default_image`),
/// said; without either, refused naming the file.
fn read_config(
    root: &Path,
    default_image: Option<&streamscope_client_templates::sandbox_image::DefaultImage>,
) -> Result<config::DockerConfig> {
    let file = root.join(config::SANDBOX_FILE);
    let resolved = match std::fs::read_to_string(&file) {
        Ok(text) => config::resolve(root, &text, &|p| read_in_project(root, p))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
    };
    if let Some(config) = resolved {
        return Ok(config);
    }
    let present = file.exists();
    let Some(default) = default_image else {
        bail!(
            "--sandbox docker needs {} naming the image, or a default image your administrator sets on the workspace — e.g. {} or {}",
            file.display(),
            config::example(r#"{"image": "mcr.microsoft.com/devcontainers/base:ubuntu-24.04"}"#),
            config::example(r#"{"devcontainer": ".devcontainer/devcontainer.json"}"#)
        );
    };
    let mut config = config::from_profile_default(default)?;
    config.notes.push(format!(
        "{} {} — the image is your organisation's default for this workspace, {}",
        if present { "no image in" } else { "no" },
        if present { config::SANDBOX_FILE.to_string() } else { format!("{} here", config::SANDBOX_FILE) },
        default.image
    ));
    Ok(config)
}

/// `names` added to every proxy exemption the run's environment holds:
/// `NO_PROXY` / `no_proxy` (comma-separated) and the JVM's
/// `-Dhttp.nonProxyHosts` in `JAVA_TOOL_OPTIONS` (`|`-separated) — a client
/// reading either reaches them directly, never through the guard.
fn exempt_from_proxy(env: &mut Vec<(String, String)>, names: &[&str]) {
    // None named yet (every loopback name is the gateway's): the names alone.
    if !names.is_empty() && !env.iter().any(|(k, _)| k == "NO_PROXY" || k == "no_proxy") {
        for k in ["NO_PROXY", "no_proxy"] {
            env.push((k.to_string(), names.join(",")));
        }
    }
    for (k, v) in env.iter_mut() {
        match k.as_str() {
            "NO_PROXY" | "no_proxy" => {
                for name in names {
                    if !v.split(',').any(|e| e.trim() == *name) {
                        v.push(',');
                        v.push_str(name);
                    }
                }
            }
            "JAVA_TOOL_OPTIONS" => {
                *v = v
                    .split(' ')
                    .map(|t| match t.strip_prefix("-Dhttp.nonProxyHosts=") {
                        Some(list) => {
                            let mut list = list.to_string();
                            for name in names {
                                if !list.split('|').any(|e| e == *name) {
                                    list.push('|');
                                    list.push_str(name);
                                }
                            }
                            format!("-Dhttp.nonProxyHosts={list}")
                        }
                        None => t.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            _ => {}
        }
    }
}

/// The largest configuration file read (a `devcontainer.json`, a compose
/// file, a `.env`).
const CONFIG_FILE_CAP: u64 = 4 << 20;

/// `path`, a file the project's configuration names, read only when it is
/// inside the project through every symlink: its values reach the container
/// (a `.env` linked to a credentials file of the home would hand it over). A
/// missing file is the `NotFound` it is.
fn read_in_project(root: &Path, path: &Path) -> Result<String> {
    let real = path.canonicalize()?;
    let root_real = root.canonicalize().with_context(|| format!("resolve {}", root.display()))?;
    if !real.starts_with(&root_real) {
        bail!(
            "{} leads outside the project (to {}) — the sandbox reads its configuration from the project only",
            path.display(),
            real.display()
        );
    }
    // A FIFO or a device would block the open, or never end.
    if !std::fs::metadata(&real)?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(std::fs::File::open(&real)?, CONFIG_FILE_CAP + 1), &mut text)
        .with_context(|| format!("read {}", path.display()))?;
    if text.len() as u64 > CONFIG_FILE_CAP {
        bail!("{} is larger than any configuration file the sandbox reads ({CONFIG_FILE_CAP} bytes)", path.display());
    }
    Ok(text)
}

impl config::DockerConfig {
    /// The image as the banner names it.
    fn source_name(&self) -> String {
        match (&self.source, &self.devcontainer) {
            (config::ImageSource::Image(r), _) => r.clone(),
            (config::ImageSource::Build { .. }, Some(dc)) => format!("built from {}", dc.display()),
            (config::ImageSource::Build { dockerfile, .. }, None) => format!("built from {}", dockerfile.display()),
        }
    }
}

/// The project's path in the container.
fn workspace(config: &config::DockerConfig, root: &Path) -> String {
    config.workspace_folder.clone().unwrap_or_else(|| root.to_string_lossy().into_owned())
}

/// Where in the container `cwd` is, the project at `root` mounted at
/// `workspace`: the same place under it; the workspace itself for a folder
/// outside the project. A run's client and `ssai sandbox exec`'s command
/// start there alike — a tool keying what it keeps by the folder (sessions
/// per project) finds in one what it kept in the other.
fn container_cwd(workspace: &str, root: &Path, cwd: &Path) -> String {
    match cwd.strip_prefix(root) {
        Ok(rel) if rel.as_os_str().is_empty() => workspace.to_string(),
        Ok(rel) => format!("{}/{}", workspace.trim_end_matches('/'), rel.display()),
        Err(_) => workspace.to_string(),
    }
}

/// A run's private files, removed when dropped. Its record — the run dir
/// (read-only in the container), and the project, container root and owner
/// a later run reads when this one was killed before its sweep — lives under
/// the cache dir, which outlives a logout and a reboot. Its socket dir (the
/// guard's socket, the exit file) lives under the runtime dir when there is
/// one, for the short path a unix socket needs, and is named in the record.
struct RunDir {
    base: PathBuf,
    run: PathBuf,
    sock: PathBuf,
    /// The container was started.
    started: std::cell::Cell<bool>,
    /// Left for the next run to sweep and remove.
    keep: bool,
}

/// What a run's record holds beside its `run` dir. The owner ([`owner`]) is
/// written last: a record without it is a run starting now.
const PROJECT_FILE: &str = "project";
const OWNER_FILE: &str = "owner";
/// The container's root as the sweep sees it ([`sweep::Root::record`]).
const CONTAINER_ROOT_FILE: &str = "container-root";
/// The socket dir's path.
const SOCK_FILE: &str = "sock";
/// Present when the run has an engine inside (its cache volume in use).
const ENGINE_FILE: &str = "engine";

/// This run's owner, as a run's record and its container record it: `<pid>:<boot
/// id>:<host>`. The boot id makes a record or container left by an earlier
/// boot stale whatever process holds its pid now; the host keeps another
/// machine's record (a shared home) out of this one's judgement.
fn owner() -> String {
    format!("{}:{}:{}", std::process::id(), boot_id(), host_name())
}

/// This machine's name: a home shared between machines (NFS) holds other
/// machines' records, which only their own machine can judge.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().replace(':', "_")).unwrap_or_default()
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Whether the run `owner` names is still running: this boot, its pid
/// alive (a pid `kill` may not signal, EPERM, is alive). An owner that does
/// not parse is a dead one's. With no boot id to compare (`boot` empty), the
/// pid alone decides — never a live run removed.
fn owner_alive(owner: &str, boot: &str) -> bool {
    let mut parts = owner.trim().splitn(3, ':');
    let (Some(pid), Some(owner_boot)) = (parts.next(), parts.next()) else { return false };
    // Another machine's run (another host, another boot): alive for all this
    // one can tell. This boot's is judged here, whatever the host is called now.
    if parts.next().is_some_and(|host| host != host_name()) && owner_boot != boot {
        return true;
    }
    let Ok(pid) = pid.parse::<i32>() else { return false };
    if !(boot.is_empty() || owner_boot == boot) {
        return false;
    }
    super::pid_alive(pid)
}

/// The longest path a unix socket binds (`sun_path`, less its NUL).
const MAX_SOCKET_PATH: usize = 107;

/// Ports the container's own plumbing listens on, never forwarded: the relay
/// to the guard, the routing listener (with an engine inside) and DNS (the
/// routing stub's).
const RESERVED_PORTS: [(u16, &str); 3] =
    [(RELAY_PORT, "its relay to the egress guard"), (routing::LISTEN_PORT, "its connection routing"), (53, "its DNS")];

/// Refuse a forward of a port the container's own plumbing holds, named with
/// where it was asked for. The forwards come from `--forward` and the
/// project's `sandbox.json` alone — never from a file the agent can edit
/// in the container (a devcontainer's `forwardPorts` is noted, not taken).
fn run_forwards(forwards: &[Forward]) -> Result<()> {
    forward::refuse_reserved(forwards, &RESERVED_PORTS, "the docker sandbox")
}

/// The host's connector to the run's forward sockets in `sock_dir`. The
/// directory is the agent's to write: it can replace `f-<port>.sock` with a
/// symlink to a socket of the developer's (podman's, the session bus) or with
/// anything else. So a socket is never connected to by its path: it is
/// opened under the directory's descriptor without following a link, must
/// be a socket, and is connected to through that descriptor
/// (`/proc/self/fd/<n>`) — the inode checked is the one connected to. A
/// peer-uid check would not do: the developer's own sockets run as the uid
/// the guard admits.
fn forward_connector(sock_dir: &Path) -> Result<forward::Connector> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(sock_dir)
        .with_context(|| format!("open {}", sock_dir.display()))?;
    let dir = std::sync::Arc::new(std::os::fd::OwnedFd::from(dir));
    Ok(std::sync::Arc::new(move |port| connect_forward(&dir, port)))
}

/// Connect to the forward socket of `port` under `dir` ([`forward_connector`]).
fn connect_forward(dir: &std::os::fd::OwnedFd, port: u16) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(plan::forward_socket(port)).map_err(std::io::Error::other)?;
    // SAFETY: openat on a live directory descriptor and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned here alone; closed on drop.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    // SAFETY: an all-zero `stat` is a valid value of the plain C struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a live descriptor into that buffer.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the forward's socket was replaced by something else"));
    }
    std::os::unix::net::UnixStream::connect(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// Refuse a socket dir in which a socket the run binds or connects to by
/// path would not fit `sun_path`: the guard's, and the longest forward's
/// (`f-65535.sock`).
fn check_socket_paths(sock: &Path) -> Result<()> {
    for name in ["guard.sock".to_string(), plan::forward_socket(u16::MAX)] {
        let socket = sock.join(name);
        if socket.as_os_str().len() > MAX_SOCKET_PATH {
            bail!(
                "the sandbox's socket path {} is longer than a unix socket allows — set XDG_RUNTIME_DIR \
                 (or XDG_CACHE_HOME) to a shorter directory",
                socket.display()
            );
        }
    }
    Ok(())
}

/// Where runs' records live.
fn records_root() -> Result<PathBuf> {
    Ok(crate::state::cache_dir()?.join("sandbox-runs"))
}

/// Where runs' socket dirs live: the user's runtime dir (short, private)
/// when there is one, else the cache dir.
fn sockets_root() -> Result<PathBuf> {
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_absolute() && d.is_dir()) {
        Some(dir) => Ok(dir.join("streamscopeai").join("sandbox-sockets")),
        None => Ok(crate::state::cache_dir()?.join("sandbox-sockets")),
    }
}

impl RunDir {
    fn create(project: &Path, container_root: sweep::Root, engine: bool) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut suffix = [0u8; 6];
        rand::rng().fill_bytes(&mut suffix);
        let name = format!("{}-{}", std::process::id(), hex::encode(suffix));
        let (base, sock) = (records_root()?.join(&name), sockets_root()?.join(&name));
        check_socket_paths(&sock)?;
        for parent in [base.parent(), sock.parent()].into_iter().flatten() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        std::fs::DirBuilder::new().mode(0o700).create(&base).with_context(|| format!("create {}", base.display()))?;
        let dir = Self { run: base.join("run"), sock, base, started: Default::default(), keep: false };
        std::fs::write(dir.base.join(PROJECT_FILE), project.as_os_str().as_encoded_bytes())
            .context("record the run's project")?;
        std::fs::write(dir.base.join(CONTAINER_ROOT_FILE), container_root.record())
            .context("record the run's container root")?;
        std::fs::write(dir.base.join(SOCK_FILE), dir.sock.as_os_str().as_encoded_bytes())
            .context("record the run's socket dir")?;
        if engine {
            std::fs::write(dir.base.join(ENGINE_FILE), "").context("record the run's engine")?;
        }
        std::fs::write(dir.base.join(OWNER_FILE), owner()).context("record the run's owner")?;
        // Private to the developer: the container reaches the two it mounts
        // through its root's capabilities over the developer's files (and the
        // agent, under keep-id, is the developer).
        for d in [&dir.run, &dir.sock] {
            std::fs::DirBuilder::new().mode(0o700).create(d).with_context(|| format!("create {}", d.display()))?;
        }
        std::fs::set_permissions(&dir.base, std::fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if self.keep {
            // Kept for a later sweep, a record needs its project, owner,
            // container root and socket dir — never the start file, which holds
            // the gateway key, nor the CA bundle.
            remove_run_dirs(&[&self.run]);
        } else {
            remove_run_dirs(&[&self.sock, &self.base]);
        }
    }
}

/// Remove a run's socket dir and record. What the container's root made in
/// the socket dir (a directory only it can open) is not the developer's to
/// delete, but is under `podman unshare`.
fn remove_run_dirs(dirs: &[&Path]) {
    for dir in dirs {
        if dir.exists() && std::fs::remove_dir_all(dir).is_err() {
            let _ = std::process::Command::new("podman")
                .args(["unshare", "rm", "-rf", "--"])
                .arg(dir)
                .stdin(std::process::Stdio::null())
                .status();
        }
    }
}

/// `path` with the folder of the container's `ssai` added last.
fn path_with_ssai(path: &str) -> String {
    let dir = Path::new(plan::INIT_BINARY).parent().map(|d| d.to_string_lossy()).unwrap_or_default();
    if path.split(':').any(|d| d == dir) { path.to_string() } else { format!("{path}:{dir}") }
}

#[expect(clippy::too_many_arguments)]
async fn run_container(
    spec: &LaunchSpec,
    config: &config::DockerConfig,
    prepared: &prepare::Prepared,
    facts: &preflight::HostFacts,
    exe: &Path,
    run: &RunDir,
    verbose: bool,
    ui: bool,
) -> Result<i32> {
    let root = &spec.project_root;
    let workspace = workspace(config, root);
    let cwd = container_cwd(&workspace, root, &spec.cwd);
    let home = prepared.user.home.clone();
    check_mount_paths(&workspace, &home)?;
    let key = project_key(root);
    let planned = state::plan(spec, &key, &home, &run.run, &state::Places { workspace: workspace.clone(), cwd: cwd.clone() })?;
    if verbose {
        for (volume, at) in &planned.volumes {
            crate::say!(detail, "kept between this project's runs: {at} (volume {volume})");
        }
        let own = super::profiles::agent_for(&spec.command).map(|a| format!("{}/{}", state::MOUNT, a.names[0]));
        if own.as_ref().is_some_and(|own| !planned.volumes.iter().any(|(_, at)| at == own)) {
            crate::say!(detail,
                "{} keeps its state in this project's home (volume {}), its settings mounted read-only",
                spec.command,
                home_volume(&key, &spec.command)
            );
        }
    }
    let FileMounts { mounts: mut files, rebased, mut home_dirs } =
        file_mounts(spec, &home, crate::state::home_dir().ok().as_deref(), &planned.carried)?;
    for dir in &planned.home_dirs {
        if !home_dirs.contains(dir) {
            home_dirs.push(dir.clone());
        }
    }
    // The skills `ssai` wrote are in this computer's home, which the container
    // does not have.
    let given_by = spec.rules.as_ref().and_then(|r| r.workspace.as_ref());
    let skills = given_by.map(|(gateway, id)| crate::commands::installed_skills::copies(gateway, *id, &run.run.join("copies").join("skills")));
    for (name, from) in skills.into_iter().flatten() {
        files.extend(skill_mounts(&from, &name, &home));
        for dir in [".agents", ".agents/skills"] {
            let at = format!("{}/{dir}", home.trim_end_matches('/'));
            if !home_dirs.contains(&at) {
                home_dirs.push(at);
            }
        }
    }
    // What is mounted read-only is a copy in the run dir, never the original:
    // with an engine the container is privileged, and its root could remount
    // a bind read-write and change the developer's file — the `ssai` binary
    // above all, which the developer runs next, unconfined.
    // The run's dirs (the copies among them) are mounted too.
    for dir in [&run.run, &run.sock] {
        if !plan::mountable(&dir.to_string_lossy()) {
            bail!(
                "{} holds a `:` or `,`, which podman cannot mount — set XDG_CACHE_HOME (and XDG_RUNTIME_DIR) to a plain path",
                dir.display()
            );
        }
    }
    // Only a privileged container (an engine inside) can remount; without
    // one the originals are mounted as they are.
    let binary = if config.docker { copy_into(&run.run, exe, "ssai", Some(0o755))? } else { exe.to_path_buf() };
    if !plan::mountable(&binary.to_string_lossy()) {
        bail!("{} holds a `:` or `,`, which podman cannot mount — move `ssai` to a plain path", binary.display());
    }
    // Where each file is in the container, by its original path: the copies
    // below replace the paths the mounts read from.
    let mounted: Vec<(PathBuf, String)> = files.clone();
    // After the state volumes: a layer the client reads in its volume.
    files.extend(planned.bound.iter().cloned());
    for (i, (from, _)) in files.iter_mut().enumerate() {
        if config.docker && from.is_file() {
            *from = copy_into(&run.run, from, &format!("file-{i}"), None)?;
        }
    }

    // The guard, on the run's socket.
    let socket = run.sock.join("guard.sock");
    // SAFETY: getuid(2) cannot fail.
    let admit = guard::Admit { uid: unsafe { libc::getuid() }, ranges: facts.uid_ranges.clone() };
    let egress = guard::EgressPolicy {
        gateway: super::allow_targets(&spec.proxy_origins)?,
        destinations: spec.destinations.clone(),
        run_keys: spec.run_keys.clone(),
    };
    let guard = guard::start_unix(egress, verbose, &socket, admit).await?;
    // The host's end of each forward, listening before the container starts
    // (a `--forward` port that cannot be had refuses the run here); closed
    // when this function returns, on every path.
    let connect = forward_connector(&run.sock)?;
    let _host_forwards = forward::HostForwards::start(&spec.forward, connect.clone()).await?;
    // `--ui`: the agent is the client's server, its port forwarded beside
    // the run's own and named by the page's link alone.
    let ui = match ui {
        true => Some(super::EnginePlan::for_ui(spec, &RESERVED_PORTS.map(|(p, _)| p))?),
        false => None,
    };
    let _ui_forward = match &ui {
        Some(plan) => Some(super::forward_ui_port(&spec.command, plan.port, connect).await?),
        None => None,
    };

    // The agent's environment: the native one, its paths rebased onto the
    // container's.
    // What the agent inherits is the image's environment, not this process's;
    // git's `core.sshCommand` is the project's, read on the host.
    // The project's `containerEnv` lies over it, then its `remoteEnv`;
    // `${containerEnv:NAME}` reads the container's own: the image's, then
    // `containerEnv`. The home is the sandbox's (the agent's config and the
    // create marker live there).
    let lookup = |over: &[(String, String)], key: &str| {
        over.iter().rev().chain(prepared.env.iter().rev()).find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    // A `PATH` of the project's that drops a folder the layer installs in
    // keeps it where the layer puts it: the client first, or it would not be
    // found; the pinned tools last, so the project's own win.
    let agent_bin = format!("{}/bin", prepare::AGENT_PREFIX);
    let image_path = lookup(&[], "PATH");
    let carried = |dir: &str| image_path.as_deref().is_some_and(|p| p.split(':').any(|d| d == dir));
    let (client_dir, tools_dir) =
        (carried(&agent_bin).then_some(agent_bin.as_str()), carried(prepare::TOOLS_BIN).then_some(prepare::TOOLS_BIN));
    let keep_tool = |env: &mut Vec<(String, String)>| {
        if let Some(path) = lookup(env, "PATH") {
            let kept = prepare::layer_path(&path, client_dir, tools_dir);
            if kept != path {
                env.push(("PATH".into(), kept));
            }
        }
    };
    let mut container: Vec<(String, String)> = Vec::new();
    for (k, v) in prepared.lifecycle.container_env.iter().filter(|(k, _)| k != "HOME") {
        // `${containerEnv:…}` here reads the image's: `containerEnv` cannot name itself.
        let v = config::fill_container_env(v, &|name| lookup(&[], name));
        container.push((k.clone(), v));
    }
    keep_tool(&mut container);
    let container_env = |name: &str| lookup(&container, name);
    let mut user_env = container.clone();
    for (k, v) in prepared.lifecycle.remote_env.iter().filter(|(k, _)| k != "HOME") {
        user_env.push((k.clone(), config::fill_container_env(v, &container_env)));
    }
    keep_tool(&mut user_env);
    // A client whose state is linked from the home's default folders loses
    // it to an image or a devcontainer that moves them.
    let h = home.trim_end_matches('/');
    for (var, default) in [("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"), ("XDG_STATE_HOME", ".local/state"), ("XDG_CACHE_HOME", ".cache")] {
        let under = format!("{h}/{default}/");
        let linked: Vec<&str> =
            planned.clients.iter().filter(|c| c.links.iter().any(|(at, _)| at.starts_with(&under))).map(|c| c.id.as_str()).collect();
        if linked.is_empty() {
            continue;
        }
        // The run's own `-e` wins over the image's and the project's.
        let set = spec.env.iter().rev().find(|(k, _)| k == var).map(|(_, v)| v.clone()).or_else(|| lookup(&user_env, var));
        if let Some(v) = set.filter(|v| !v.is_empty() && v.trim_end_matches('/') != format!("{h}/{default}")) {
            crate::say!(detail,
                "{var} is {v} in this sandbox, so {} keeps what it writes there — not in its state volume \
                 (inside the home it lasts the project's runs, elsewhere only this run)",
                linked.join(", ")
            );
        }
    }
    let inherited = |key: &str| {
        if key == super::GIT_CORE_SSH_COMMAND {
            return super::git_core_ssh_command(root);
        }
        lookup(&user_env, key).filter(|v| !v.is_empty())
    };
    // With an engine inside, the proxy is the relay on the routing stub's
    // address (`routing.rs`), which the engine's containers reach too: a tool
    // that copies the variable into a container (kind) hands it a working
    // proxy, never `127.0.0.1`, the container's own loopback.
    let relay_host = if config.docker { routing::STUB.to_string() } else { "127.0.0.1".to_string() };
    let mut env = super::sandbox_env_with(spec, (&relay_host, RELAY_PORT), Some(plan::INIT_BINARY), &inherited);
    for (_, v) in env.iter_mut() {
        if let Some(to) = host_to_container(&rebased, &[], root, &workspace, v) {
            *v = to;
        }
    }
    // The clients' state and content layers: first, so a `-e` of the run's
    // wins; their env-file and variables layers' variables only where
    // neither the image nor the project sets one, as a dotenv loader gives
    // them.
    let defaults = planned
        .defaults
        .iter()
        .filter(|(k, _)| lookup(&user_env, k).is_none() && !planned.env.iter().any(|(own, _)| own == k))
        .cloned();
    env.splice(0..0, planned.env.iter().cloned().chain(defaults));
    super::give_opencode_servers(spec.opencode_servers.as_ref(), &mut env);
    // A client's config asks `ssai run-key` by name: the binary the container
    // is given, last on the path the agent has.
    let path = env.iter().rev().find(|(k, _)| k == "PATH").map(|(_, v)| v.clone()).or_else(|| lookup(&user_env, "PATH"));
    if let (Some(_), Some(path)) = (&spec.run_keys, path) {
        env.push(("PATH".into(), path_with_ssai(&path)));
    }
    // A compose service is reached directly, by its name (the stub answers it
    // with its own address): a client honouring the proxy variables would
    // otherwise send `http://api:8080` to the guard, never to the service.
    if let Some(c) = &config.compose
        && !c.side.is_empty()
    {
        let names: Vec<&str> =
            c.names.iter().chain(std::iter::once(&c.service).filter(|n| compose::local_name(n))).map(String::as_str).collect();
        exempt_from_proxy(&mut env, &names);
    }
    // A config the container does not have is reported by init as one OpenCode
    // does not load there. One a layer carries rides `OPENCODE_CONFIG_CONTENT`:
    // judged from its projection in the run dir, as the document OpenCode
    // loads last.
    let opencode = spec.opencode.as_ref().map(|launch| {
        let layer = planned.carried.iter().find(|(f, at)| *f == launch.config && !at.is_empty()).map(|(_, at)| at.clone());
        let shown = launch.config.to_string_lossy().into_owned();
        let inline = layer.is_some();
        let config = layer.or_else(|| host_to_container(&rebased, &mounted, root, &workspace, &shown)).unwrap_or(shown);
        init::OpencodeCheck { provider: launch.provider.clone(), config, global: launch.global, inline }
    });
    // The layer baked this machine's store into the image's own. What the
    // run's CAs (`--ca-file`, a captured gateway CA) add to it — their
    // certificates the image's store lacks — init installs there too, for the
    // agent, the engine and the containers it creates.
    let host_store = crate::commands::run::system_ca_pem().ok().flatten();
    // Only the CA sources — the `--ca-file` bundle, the gateway's bundle and
    // its CA — never a path a `-e` names (a client certificate is no CA).
    let mut run_cas: Vec<u8> = spec.ca_bundle.clone().unwrap_or_default();
    for file in [crate::state::gateway_bundle_file(), crate::state::gateway_ca_file()].into_iter().flatten() {
        if let Some(pem) = trust::read_pem_capped(&file) {
            run_cas.push(b'\n');
            run_cas.extend_from_slice(&pem);
        }
    }
    // Every run CA, each once: init keeps those the image's own store lacks
    // (what the layer baked is read there, never guessed from this machine).
    let extras = trust::run_extras(&run_cas, None);
    let ca_extra = if extras.is_empty() {
        None
    } else {
        std::fs::write(run.run.join(CA_EXTRA_FILE), &extras).context("write the run's CAs")?;
        Some(format!("{}/{CA_EXTRA_FILE}", plan::RUN_MOUNT))
    };
    // A `--ca-file` bundle (complete: the gateway's or the host's store and
    // each file): in the run dir, every trust-store variable on it, as the
    // gateway's bundle is without the flag — a client reading its own roots
    // (Python's certifi) trusts it only so — first, so a user's own `-e`
    // still wins.
    if let Some(pem) = &spec.ca_bundle {
        std::fs::write(run.run.join("ca.pem"), pem).context("write the combined CA bundle")?;
        let at = format!("{}/ca.pem", plan::RUN_MOUNT);
        env.splice(0..0, crate::sandbox::CA_BUNDLE_VARS.iter().map(|k| (k.to_string(), at.clone())));
    }
    // Node's one extra-CA file, when neither the run (no gateway bundle was
    // captured, no `--ca-file`, no `-e`) nor the image or the project names
    // one: the host's system store, so a gateway whose root the host trusts
    // is trusted inside — the image holds only its own public roots. Node
    // reads ONE such file, so an image's own is left as it is. Only Node's
    // additive variable: the replacing ones would drop the image's roots.
    // Best effort: a host with no readable store runs without it.
    if !env.iter().any(|(k, _)| k == NODE_CA_VAR)
        && lookup(&user_env, NODE_CA_VAR).is_none_or(|v| v.is_empty())
        && let Some(pem) = host_store.as_ref().filter(|p| !p.is_empty())
    {
        match std::fs::write(run.run.join(HOST_CA_FILE), pem) {
            Ok(()) => env.insert(0, (NODE_CA_VAR.to_string(), format!("{}/{HOST_CA_FILE}", plan::RUN_MOUNT))),
            Err(e) => crate::say!(warn, "the host's certificate store is not given to the sandbox ({e})"),
        }
    }
    if let Some(engine) = super::profiles::agent_for(&spec.command).and_then(|a| a.engine) {
        env.extend(engine.env.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    }

    // The lifecycle commands, their `${containerEnv:…}` filled in like the
    // variables'.
    let steps = |steps: &[config::Step]| -> Vec<config::Step> {
        steps
            .iter()
            .map(|s| config::Step {
                hook: s.hook.clone(),
                argv: s.argv.iter().map(|a| config::fill_container_env(a, &container_env)).collect(),
            })
            .collect()
    };
    let create_steps = steps(&prepared.lifecycle.create);
    let start_steps = steps(&prepared.lifecycle.start);
    let create_key = {
        let mut h = Sha256::new();
        h.update(prepared.base.as_bytes());
        h.update(serde_json::to_vec(&create_steps)?);
        // What they run with — the environment, the user, the workspace: a
        // change runs them again.
        h.update(serde_json::to_vec(&(&user_env, prepared.user.uid, prepared.user.gid, &workspace))?);
        hex::encode(&h.finalize()[..12])
    };
    // Laid over the image's environment, last entry winning: the sandbox's
    // own variables (the proxy, the client's) over the project's.
    let env: Vec<(String, String)> = user_env.iter().cloned().chain(env).collect();

    // A compose-based devcontainer: its side services, started by init in the
    // engine; the overlay (the service sharing the primary's network, on the
    // sandbox's own) in the run dir, after the project's files.
    let compose = match &config.compose {
        None => None,
        Some(c) => {
            // A service named as the gateway's host would take that name from
            // the agent: exempt from the proxy, answered by the engine.
            let gateway_hosts: Vec<String> = spec
                .proxy_origins
                .iter()
                .filter_map(|o| url::Url::parse(o).ok()?.host_str().map(str::to_ascii_lowercase))
                .collect();
            if !c.side.is_empty()
                && let Some(name) =
                    c.names.iter().chain(std::iter::once(&c.service)).find(|n| gateway_hosts.contains(&n.to_ascii_lowercase()))
            {
                bail!("the devcontainer's service `{name}` is named as the gateway's host — rename the service");
            }
            let overlay = format!("{}/{COMPOSE_OVERLAY}", plan::RUN_MOUNT);
            match c.up_argv(prepare::COMPOSE_BIN, root, &workspace, &overlay) {
                // No side service: nothing to start, and an `up` naming none
                // would start the primary inside the engine.
                None => None,
                Some((config_argv, argv)) => {
                    std::fs::write(run.run.join(COMPOSE_OVERLAY), serde_json::to_vec_pretty(&c.overlay())?)
                        .context("write the compose overlay")?;
                    Some(init::ComposeUp {
                        config_argv,
                        argv,
                        primary: c.service.clone(),
                        project: compose::PROJECT_NAME.to_string(),
                        services: c.side.clone(),
                        must_exit: c.must_exit.clone(),
                        // The primary (the sandbox itself) and the service on
                        // its network are at loopback.
                        hosts: std::iter::once(&c.service).chain(&c.host_mode).filter(|n| compose::local_name(n)).cloned().collect(),
                        lookup: c.names.iter().chain(std::iter::once(&c.service).filter(|n| compose::local_name(n))).cloned().collect(),
                    })
                }
            }
        }
    };

    // A web UI's server reads no terminal: a Ctrl-C is this process's alone
    // ([`super::serve_container_ui`]).
    let tty = ui.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let exit_file = run.sock.join("exit");
    // Two `git` processes: off the runtime's threads.
    let git_identity = {
        let root = spec.project_root.clone();
        tokio::task::spawn_blocking(move || crate::sandbox::git_identity::developer(&root)).await.unwrap_or_default()
    };
    let git_identity: Vec<(String, String)> = git_identity.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let start = init::Start {
        argv: agent_argv(spec, ui.as_ref()),
        env,
        workspace: workspace.clone(),
        create_steps,
        start_steps,
        create_key,
        uid: prepared.user.uid,
        gid: prepared.user.gid,
        home: home.clone(),
        home_dirs,
        cwd: cwd.clone(),
        guard_socket: format!("{}/guard.sock", plan::SOCK_MOUNT),
        relay_port: RELAY_PORT,
        forward: spec.forward.iter().map(|f| f.port).chain(ui.as_ref().map(|p| p.port)).collect(),
        engine: config.docker,
        exit_file: format!("{}/exit", plan::SOCK_MOUNT),
        tty,
        ui: ui.as_ref().map(super::EnginePlan::env),
        opencode,
        trust: crate::sandbox::trust::InContainer::of(spec, &workspace, &cwd),
        compose,
        state: planned.clients.clone(),
        layers: planned.layers.clone(),
        // The agent's commits carry the developer's identity, as natively.
        git_identity,
        ca_extra,
    };
    let start_file = run.run.join(plan::START_FILE);
    {
        let mut f = crate::state::create_new_private_file(&start_file)?;
        std::io::Write::write_all(&mut f, serde_json::to_string(&start)?.as_bytes())?;
    }
    std::fs::write(&exit_file, b"")?;
    // Both stay the developer's: the container's root reads the start file
    // and writes the exit file through its capabilities over the developer's
    // (mapped) files. That is also the boundary: the container's root can read
    // whatever of the developer's the container is given, so the run dir holds
    // only what this run hands the agent anyway.

    // The project's grants and holds: git's hooks and config read-only, its
    // git dirs unrenamable, a linked worktree's git dirs reachable.
    let grants = crate::sandbox::protect::resolve(root);
    grants.prepare().context("prepare the project's protected git folders")?;
    let project_mounts = plan::project_mounts(&grants, root, &workspace).context(
        "a git folder of this project has a `:` or `,` in its path, which podman cannot mount — use --sandbox native",
    )?;

    let mut suffix = [0u8; 4];
    rand::rng().fill_bytes(&mut suffix);
    let facts = plan::RunFacts {
        image: prepared.image.clone(),
        name: format!("ssai-{}-{}", std::process::id(), hex::encode(suffix)),
        owner: owner(),
        uid: prepared.user.uid,
        gid: prepared.user.gid,
        project: root.clone(),
        workspace,
        cwd,
        binary,
        run_dir: run.run.clone(),
        sock_dir: run.sock.clone(),
        files,
        writable: planned.writable.clone(),
        home_volume: home_volume(&key, &spec.command),
        home,
        state_volumes: planned.volumes.clone(),
        engine_volume: config.docker.then(|| engine_volume(&key)),
        limits: config.limits.clone(),
        tty,
        project_mounts,
    };
    let mut cmd = tokio::process::Command::new("podman");
    cmd.args(plan::run_argv(&facts));
    let mut signals = super::RunSignals::take()?;
    run.started.set(true);
    let status = match &ui {
        None => super::wait_client(&mut cmd, &mut signals).await.context("run podman"),
        Some(plan) => super::serve_container_ui(&spec.command, plan, &mut cmd, &mut signals).await,
    };
    signals.restore_defaults();

    super::report_refused(spec, &guard.refused());
    let status = status?;
    if ui.is_some() && ended_by_the_user(&status) {
        return Ok(0);
    }
    let written = read_exit(&exit_file);
    // Podman killed by a signal `n` reads as 128 + n, as the agent's would.
    let code = status.code().unwrap_or_else(|| 128 + std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(0));
    match written {
        Some(agent) => Ok(agent),
        None if (125..=127).contains(&code) => bail!("podman could not run the sandbox (exit {code}) — see its message above"),
        None => Ok(code),
    }
}

/// What the container runs: the client with its arguments, or with `ui` the
/// server of its web UI.
fn agent_argv(spec: &LaunchSpec, ui: Option<&super::EnginePlan>) -> Vec<String> {
    let args = ui.map_or_else(|| spec.args.clone(), super::EnginePlan::serve_args);
    std::iter::once(spec.command.clone()).chain(args).collect()
}

/// Whether a web UI's run ended because the user stopped it: cleanly, or —
/// the signal reached the container before this process read its own copy —
/// by SIGHUP, SIGINT or SIGTERM, as podman reports them.
fn ended_by_the_user(status: &std::process::ExitStatus) -> bool {
    matches!(status.code(), Some(0 | 129 | 130 | 143))
}

/// The agent's exit code, from the file init wrote in the socket dir — which
/// the agent can write too: never through a symlink, never a FIFO's endless
/// read, a few bytes at most.
fn read_exit(path: &Path) -> Option<i32> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    f.take(16).read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// The single files the container is given read-only.
#[derive(Default)]
struct FileMounts {
    /// `(host path, container path)`.
    mounts: Vec<(PathBuf, String)>,
    /// `(host path, container path)` for every env value to rewrite.
    rebased: Vec<(String, String)>,
    /// The directories under the container's home that hold a mounted file,
    /// for init to give the agent user.
    home_dirs: Vec<String>,
}

/// Where the skill `name`, copied to `from`, is mounted: the shared skills
/// folder, and the one Claude Code reads for the whole machine, which its
/// state volume cannot hide.
fn skill_mounts(from: &Path, name: &str, home: &str) -> [(PathBuf, String); 2] {
    [
        (from.to_path_buf(), format!("{}/.agents/skills/{name}", home.trim_end_matches('/'))),
        (from.to_path_buf(), format!("/etc/claude-code/.claude/skills/{name}")),
    ]
}

/// Every file (or directory) the run's CA list names — its CA bundles and
/// the paths `-e KEY=/path` names — at a path of its own; and a home-scoped
/// client's provisioned files, and those of each client it may run as a tool,
/// at their place under the container's home, whose folders the agent is
/// given (a tool writes its state beside its config).
fn file_mounts(spec: &LaunchSpec, home: &str, host_home: Option<&Path>, carried: &[(PathBuf, String)]) -> Result<FileMounts> {
    let mut out = FileMounts::default();
    let FileMounts { mounts, rebased, home_dirs } = &mut out;
    for (i, file) in spec.ca_files.iter().enumerate() {
        let shown = file.to_string_lossy().into_owned();
        // The env names it: left out, the value would name a path the
        // container does not have.
        // Anything that exists mounts (a file, a directory, `/dev/null`).
        if std::fs::metadata(file).is_err() {
            bail!("{shown} does not exist — the sandbox cannot give it to the client");
        }
        if !plan::mountable(&shown) {
            bail!("{shown} holds a `:` or `,`, which podman cannot mount");
        }
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let to = format!("/run/ssai-files/{i}-{name}");
        mounts.push((file.clone(), to.clone()));
        rebased.push((shown, to));
    }
    let home = home.trim_end_matches('/');
    // A file a layer carries ([`state`]) is not mounted: the client reads
    // the gateway's part of it there.
    let tool_files = spec.tool_clients.iter().flat_map(|t| &t.home_files);
    let files = spec.home_files.iter().chain(tool_files).map(|f| &f.path).filter(|p| !carried.iter().any(|(c, _)| c == *p));
    for file in files {
        let rel = host_home.and_then(|h| file.strip_prefix(h).ok());
        // Plain components only: a `..` would place the mount, and the
        // directories init gives the agent, outside the home.
        let plain = |rel: &Path| rel.components().all(|c| matches!(c, std::path::Component::Normal(_)));
        let Some(rel) = rel.filter(|r| plain(r) && file.is_file() && plan::mountable(&file.to_string_lossy())) else {
            crate::say!(warn,
                "{} is not given to the sandbox (not a plain file under your home) — the client runs \
                 without it",
                file.display()
            );
            continue;
        };
        mounts.push((file.clone(), format!("{home}/{}", rel.display())));
        let mut dir = PathBuf::new();
        for part in rel.parent().into_iter().flat_map(Path::components) {
            dir.push(part);
            let at = format!("{home}/{}", dir.display());
            if !home_dirs.contains(&at) {
                home_dirs.push(at);
            }
        }
    }
    Ok(out)
}

/// Where host path `host` is in the container: a value `rebased` names, a
/// file `mounts` mounts, or a path under the project `root`, under the
/// `workspace`. `None` for anything else.
fn host_to_container(rebased: &[(String, String)], mounts: &[(PathBuf, String)], root: &Path, workspace: &str, host: &str) -> Option<String> {
    if let Some((_, to)) = rebased.iter().find(|(from, _)| from == host) {
        return Some(to.clone());
    }
    if let Some((_, to)) = mounts.iter().find(|(from, _)| from.as_os_str() == host) {
        return Some(to.clone());
    }
    let rest = host.strip_prefix(root.to_string_lossy().as_ref())?;
    (rest.is_empty() || rest.starts_with('/')).then(|| format!("{}{rest}", workspace.trim_end_matches('/')))
}

/// A copy of `from` in the run dir, named `name`: with `mode`, or the
/// original's (a 0600 key stays 0600, or ssh refuses it).
fn copy_into(run: &Path, from: &Path, name: &str, mode: Option<u32>) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let to = run.join("copies").join(name);
    std::fs::create_dir_all(to.parent().unwrap_or(run)).context("create the run's copies")?;
    // `copy` carries the original's permission bits.
    std::fs::copy(from, &to).with_context(|| format!("copy {} into the run", from.display()))?;
    if let Some(mode) = mode {
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(to)
}

/// A short stable key for the project at `root` (a provisioned project's
/// root, else the folder the run started in), leading its volumes' names.
fn project_key(root: &Path) -> String {
    let mut h = Sha256::new();
    h.update(root.as_os_str().as_encoded_bytes());
    h.update([0]);
    hex::encode(&h.finalize()[..8])
}

/// `ssai-home-<project key>`: what every home volume of the project's clients
/// starts with, then `-<client key>`.
fn home_volume_prefix(key: &str) -> String {
    format!("ssai-home-{key}")
}

/// The agent's home for `client` (its launch command) in the project.
fn home_volume(key: &str, client: &str) -> String {
    format!("{}-{}", home_volume_prefix(key), hex::encode(&Sha256::digest(client.as_bytes())[..4]))
}

/// The engine's cache (`/var/lib/docker`) of the project.
fn engine_volume(key: &str) -> String {
    format!("ssai-engine-{key}")
}

/// Sweep the project under `podman unshare` (see [`sweep`]); `container_root`
/// is [`container_root`]'s answer for the run that wrote it. Best effort: a
/// failure is reported, never fatal — the files stay deletable.
async fn sweep_project(exe: &Path, root: &Path, container_root: sweep::Root) -> bool {
    let status = tokio::process::Command::new("podman")
        .arg("unshare")
        .arg(exe)
        .arg("__sandbox-sweep")
        .arg(root)
        .args(container_root.args())
        .stdin(std::process::Stdio::null())
        .status()
        .await;
    let ok = matches!(&status, Ok(s) if s.success());
    if !ok {
        crate::say!(warn,
            "could not sweep {} — files the container wrote as root may stay read-only to you until the next run sweeps it",
            root.display()
        );
    }
    ok
}

/// Remove every docker-tier container whose `ssai` is gone (a run killed
/// before it could).
/// Whether every such container is known to be gone: a killed run's
/// container may still be writing, so its project is swept only after.
async fn remove_stale_containers() -> bool {
    let out = tokio::process::Command::new("podman")
        .args(["ps", "-a", "--filter", &format!("label={}", plan::RUN_LABEL), "--format"])
        .arg(format!("{{{{.ID}}}} {{{{index .Labels \"{}\"}}}}", plan::RUN_LABEL))
        .stdin(std::process::Stdio::null())
        .output()
        .await;
    let Ok(out) = out.map_err(drop).and_then(|o| if o.status.success() { Ok(o) } else { Err(()) }) else { return false };
    let boot = boot_id();
    let mut all_gone = true;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut f = line.split_whitespace();
        let Some(id) = f.next() else { continue };
        if !owner_alive(f.next().unwrap_or(""), &boot) {
            let removed = tokio::process::Command::new("podman")
                .args(["rm", "-f", id])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            all_gone &= removed;
        }
    }
    all_gone
}

/// Remove every run dir whose `ssai` is gone (a run killed before it could),
/// after sweeping the project it names: files that run's container wrote as
/// root would otherwise stay the container's. A live owner's dir is left.
async fn remove_stale_runs(exe: &Path) {
    use std::os::unix::ffi::OsStringExt;
    let Ok(root) = records_root() else { return };
    let boot = boot_id();
    let path_in = |base: &Path, file: &str| std::fs::read(base.join(file)).ok().map(|b| PathBuf::from(std::ffi::OsString::from_vec(b)));
    for (base, owner) in records(&root, &boot) {
        if owner_alive(&owner, &boot) {
            continue;
        }
        // A dead run's start file (its gateway key) and copies go now,
        // whether or not its record has to wait.
        let run_files = base.join("run");
        let _ = tokio::task::spawn_blocking(move || remove_run_dirs(&[&run_files])).await;
        if let Some(project) = path_in(&base, PROJECT_FILE) {
            // A live run on the same project is still writing there: the
            // record waits for it to end.
            if live_run_on(&root, &boot, &project) {
                continue;
            }
            // Unreadable, the keep-id shape: what a non-root agent's run has.
            let container_root = std::fs::read_to_string(base.join(CONTAINER_ROOT_FILE))
                .ok()
                .and_then(|s| sweep::Root::parse(&s))
                .unwrap_or(sweep::Root { uid: Some(1), gid: Some(1) });
            // A project that is no longer a real directory has nothing left to
            // sweep; one whose sweep keeps failing is retired after a few runs,
            // saying so, rather than retried by every run forever.
            let real = std::fs::symlink_metadata(&project).is_ok_and(|m| m.is_dir());
            if real && !sweep_project(exe, &project, container_root).await {
                let tries = std::fs::read_to_string(base.join(TRIES_FILE))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(0)
                    + 1;
                if tries < MAX_SWEEP_TRIES {
                    let _ = std::fs::write(base.join(TRIES_FILE), tries.to_string());
                    continue;
                }
                crate::say!(warn, "giving up sweeping {} after {tries} tries — check it for files you cannot edit", project.display());
            }
        }
        // Only a socket dir where runs keep them — `…/streamscopeai/sandbox-sockets/`
        // under any session's runtime dir, or the cache dir — is removed,
        // whatever the record says.
        let sock = path_in(&base, SOCK_FILE).filter(|s| s.parent().is_some_and(|p| p.ends_with("streamscopeai/sandbox-sockets")));
        let _ = tokio::task::spawn_blocking(move || {
            let dirs: Vec<&Path> = sock.iter().map(PathBuf::as_path).chain([base.as_path()]).collect();
            remove_run_dirs(&dirs);
        })
        .await;
    }
}

/// How long another machine's record counts as live without a word from it.
const FOREIGN_RECORD_AGE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

/// How many runs try a stale record's sweep before giving it up.
const MAX_SWEEP_TRIES: u32 = 3;
/// A stale record's failed sweeps so far.
const TRIES_FILE: &str = "tries";

/// Every run's record under `root` with its owner. A record whose owner is
/// not written yet (absent, or created and not filled) is a run starting
/// now, this boot: the pid in its name stands in.
fn records(root: &Path, boot: &str) -> Vec<(PathBuf, String)> {
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let pid = name.to_str()?.split('-').next().filter(|p| p.parse::<u32>().is_ok())?.to_string();
            let base = entry.path();
            let owner = std::fs::read_to_string(base.join(OWNER_FILE))
                .ok()
                .filter(|o| o.contains(':'))
                .unwrap_or_else(|| format!("{pid}:{boot}"));
            // Another machine's record is alive for all this one can tell —
            // for a while: one that machine left behind for a week is stale.
            let foreign = owner.trim().splitn(3, ':').nth(2).is_some_and(|h| h != host_name());
            let old = std::fs::metadata(base.join(OWNER_FILE))
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > FOREIGN_RECORD_AGE));
            let owner = if foreign && old { "0:stale".to_string() } else { owner };
            Some((base, owner))
        })
        .collect()
}

/// Whether another live run (not this one) has an engine on `project` itself
/// (whose cache volume is that project's).
fn live_engine_on(root: &Path, boot: &str, project: &Path) -> bool {
    let me = format!("{}:", std::process::id());
    records(root, boot).into_iter().any(|(base, owner)| {
        !owner.starts_with(&me)
            && owner_alive(&owner, boot)
            && base.join(ENGINE_FILE).exists()
            && std::fs::read(base.join(PROJECT_FILE)).is_ok_and(|p| p == project.as_os_str().as_encoded_bytes())
    })
}

/// Whether another live run (not this one) has a project that overlaps
/// `project` — the same one, or one inside the other: a sweep of either
/// walks what the other's container is writing.
fn live_run_on(root: &Path, boot: &str, project: &Path) -> bool {
    use std::os::unix::ffi::OsStringExt;
    let me = format!("{}:", std::process::id());
    records(root, boot).into_iter().any(|(base, owner)| {
        !owner.starts_with(&me)
            && owner_alive(&owner, boot)
            && std::fs::read(base.join(PROJECT_FILE))
                .map(|p| PathBuf::from(std::ffi::OsString::from_vec(p)))
                .is_ok_and(|other| other.starts_with(project) || project.starts_with(&other))
    })
}

/// `ssai sandbox prepare`: (re)build the project's images.
pub fn prepare_project(
    root: &Path,
    command: &str,
    default_image: Option<&streamscope_client_templates::sandbox_image::DefaultImage>,
) -> Result<()> {
    let config = read_config(root, default_image)?;
    for note in &config.notes {
        crate::say!(note, "{note}");
    }
    preflight::run(config.docker, config.limits.cpus.is_some())?;
    let npm = super::profiles::agent_for(command).and_then(|a| a.npm_package);
    let prepared = prepare::prepare(root, &config, command, npm, true)?;
    crate::say!(success, "the docker sandbox's image for {command} is ready: {}", prepared.image);
    Ok(())
}

/// The container paths a run and `ssai sandbox exec` mount: the image's home
/// (its passwd) and the project's workspace each become a volume's container
/// side, where podman reads `:` as options, and neither may overlap the other
/// or the tools' state (`state::MOUNT`).
fn check_mount_paths(workspace: &str, home: &str) -> Result<()> {
    // The image names the home (its passwd), the project the workspace: each
    // becomes a volume's container side, where podman reads `:` as options.
    for (what, path) in [("the image's home for the agent user", home), ("the workspace path", workspace)] {
        if !path.starts_with('/') || !config::container_path(path) {
            bail!("{what}, {path:?}, is not a path the sandbox can mount (absolute, without `..`, `:` or `,`)");
        }
    }
    // Two mounts on one path, or one inside the other: podman refuses the
    // first, and the second hides one of them.
    if config::overlaps(workspace, home) {
        bail!(
            "the workspace path {workspace} overlaps the agent's home {home} — name the image through a \
             devcontainer.json (`\"devcontainer\"` in sandbox.json) with a `workspaceFolder` elsewhere"
        );
    }
    // The state volumes, per client, keyed by the project (`state`).
    for (mount, what) in [(state::MOUNT, "the tools' state"), (state::RUN_HOME_MOUNT, "a tool's files for the run")] {
        if config::overlaps(workspace, mount) || config::overlaps(home, mount) {
            bail!(
                "the workspace path {workspace} or the agent's home {home} overlaps {mount}, where the sandbox keeps \
                 {what} — name another `workspaceFolder`"
            );
        }
    }
    Ok(())
}

/// `ssai sandbox exec`: run `argv` as `command`'s agent in the project at
/// `root`, in the container's folder for `cwd` as a run starts its client
/// there ([`container_cwd`]) — its image and user, its home volume and every client's state
/// volume mounted where a run mounts them, the project's limits; no network,
/// no guard, no engine, the project read-only, and none of a run's settings
/// (environment, provisioned files): a look at the files. Refused before the
/// client's first run there (no home to look at); the images are prepared
/// first as for a run, so one a prune removed is built again. A run live on the project
/// is left alone: the command never writes as the container's root. The
/// command's exit code.
pub fn exec(
    root: &Path,
    cwd: &Path,
    command: &str,
    default_image: Option<&streamscope_client_templates::sandbox_image::DefaultImage>,
    argv: Vec<String>,
) -> Result<i32> {
    use std::io::IsTerminal;
    let config = read_config(root, default_image)?;
    for note in &config.notes {
        crate::say!(note, "{note}");
    }
    // What a run checks first, before podman is asked anything.
    preflight::run(false, config.limits.cpus.is_some())?;
    let key = project_key(root);
    let home_volume = home_volume(&key, command);
    let names = volume_names()?;
    if !names.contains(&home_volume) {
        bail!(
            "{command} has not run in the docker sandbox in {} yet — there is nothing of it to look at",
            root.display()
        );
    }
    if !plan::mountable(&root.to_string_lossy()) {
        bail!("{} holds a `:` or `,`, which podman cannot mount", root.display());
    }
    // The images a run starts from: built again when a prune took them (the
    // volumes kept), as before a run.
    let npm = super::profiles::agent_for(command).and_then(|a| a.npm_package);
    let prepared = prepare::prepare(root, &config, command, npm, false)?;
    let prefix = format!("{}{key}-", state::VOLUME_PREFIX);
    let state_volumes: Vec<(String, String)> = names
        .iter()
        .filter_map(|n| n.strip_prefix(&prefix).map(|client| (n.clone(), format!("{}/{client}", state::MOUNT))))
        .collect();
    let state_env = exec_state_env(names.iter().filter_map(|n| n.strip_prefix(&prefix)));
    let workspace = workspace(&config, root);
    check_mount_paths(&workspace, &prepared.user.home)?;
    let facts = plan::ExecFacts {
        image: prepared.image,
        uid: prepared.user.uid,
        gid: prepared.user.gid,
        project: root.to_path_buf(),
        cwd: container_cwd(&workspace, root, cwd),
        workspace,
        home_volume,
        home: prepared.user.home,
        state_volumes,
        env: state_env,
        tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        limits: config.limits.clone(),
        command: argv,
    };
    let status = std::process::Command::new("podman")
        .args(plan::exec_argv(&facts))
        .status()
        .context("run podman")?;
    // Killed by a signal: 128 + its number, as a shell reports it.
    use std::os::unix::process::ExitStatusExt;
    Ok(status.code().or_else(|| status.signal().map(|n| 128 + n)).unwrap_or(1))
}

/// The variables a run gives each client whose state volume `clients`
/// names, moving its state into the volume (its row's `vars`): a command of
/// `ssai sandbox exec` finds each client's files where a run of it does. A
/// client that keeps its files in a folder of the run (`run_home`) has none:
/// no run folder outlives the run.
fn exec_state_env<'a>(clients: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for client in clients {
        let Some(row) = super::profiles::agent_for(client).and_then(|a| a.container) else { continue };
        let mount = format!("{}/{client}", state::MOUNT);
        for (var, rel) in row.vars {
            out.push((var.to_string(), if rel.is_empty() { mount.clone() } else { format!("{mount}/{rel}") }));
        }
    }
    out
}

/// Every podman volume of this user, by name.
fn volume_names() -> Result<Vec<String>> {
    let out = std::process::Command::new("podman")
        .args(["volume", "ls", "--format", "{{.Name}}"])
        .stdin(std::process::Stdio::null())
        .output()
        .context("list podman volumes")?;
    if !out.status.success() {
        bail!("could not list the sandbox's volumes — {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

/// `ssai sandbox status`: each project's images and volumes, with sizes.
pub fn status() -> Result<()> {
    images::status()
}

/// Whether the project at `root` has a build record here: a docker run or
/// `ssai sandbox prepare` happened for it. An unreadable record is an error.
pub fn has_record(root: &Path) -> Result<bool> {
    Ok(images::read(root)?.is_some())
}

/// `ssai sandbox prune --project`: remove one project's images and volumes —
/// the tools' state as `state` says; refused while a run is live on it.
pub fn prune_project(root: &Path, state: &super::StatePrune) -> Result<()> {
    refuse_live_project(root)?;
    if matches!(state, super::StatePrune::Client(_)) {
        return prune_state(Some(&project_key(root)), state);
    }
    images::prune_project(root, state)
}

/// Refuse a prune of the project at `root` while a run is live on it.
fn refuse_live_project(root: &Path) -> Result<()> {
    if records_root().is_ok_and(|r| live_run_on(&r, &boot_id(), root)) {
        bail!("a `--sandbox docker` run is still running on {} — end it first, then prune", root.display());
    }
    Ok(())
}

/// Refuse a prune of every project while any `--sandbox docker` run is live.
fn refuse_any_live_run() -> Result<()> {
    let label = format!("label={}", plan::RUN_LABEL);
    let format = format!("{{{{index .Labels \"{}\"}}}}", plan::RUN_LABEL);
    let owners = std::process::Command::new("podman")
        .args(["ps", "-a", "--filter", &label, "--format", &format])
        .stdin(std::process::Stdio::null())
        .output()
        .context("list podman containers")?;
    // Nothing listed because podman failed is not "nothing running".
    if !owners.status.success() {
        bail!("could not list the sandbox's containers — {}", String::from_utf8_lossy(&owners.stderr).trim());
    }
    let boot = boot_id();
    if String::from_utf8_lossy(&owners.stdout).lines().any(|o| owner_alive(o, &boot)) {
        bail!("a `--sandbox docker` run is still running — end it first, then prune");
    }
    Ok(())
}

/// `ssai sandbox prune [--project] --home / --engine`: the agents' homes, the
/// engines' caches, or both — the project's at `project`, else every
/// project's — and nothing else: no image, no tool state. Refused while a run
/// is live (on that project, or on any); a volume in use stays, as podman
/// refuses to remove it.
pub fn prune_volumes(project: Option<&Path>, home: bool, engine: bool) -> Result<()> {
    match project {
        Some(root) => refuse_live_project(root)?,
        None => refuse_any_live_run()?,
    }
    let key = project.map(project_key);
    remove_volumes(|n| volume_selected(n, key.as_deref(), home, engine), "sandbox")
}

/// Whether `prune --home` (`home`) / `--engine` (`engine`) removes the volume
/// `name`: an agent's home or an engine's cache of the project keyed
/// `project`, or of any project with `None`. Never a tool's state volume nor
/// a volume the sandbox did not make.
fn volume_selected(name: &str, project: Option<&str>, home: bool, engine: bool) -> bool {
    match project {
        Some(key) => {
            (home && name.starts_with(&format!("{}-", home_volume_prefix(key)))) || (engine && name == engine_volume(key))
        }
        None => (home && name.starts_with("ssai-home-")) || (engine && name.starts_with("ssai-engine-")),
    }
}

/// `prune [--project] --state --client <tool>`: that tool's state volumes
/// (the project's, or every project's), nothing else. A volume a run uses
/// stays: podman refuses to remove it.
fn prune_state(project: Option<&str>, state: &super::StatePrune) -> Result<()> {
    remove_volumes(|n| state::pruned(n, project, state), "tool state")
}

/// Remove, without force, every podman volume `selected` names; `what` names
/// them in the count.
fn remove_volumes(selected: impl Fn(&str) -> bool, what: &str) -> Result<()> {
    let names: Vec<String> = volume_names()?.into_iter().filter(|n| selected(n)).collect();
    let mut failed = Vec::new();
    for name in &names {
        let out = std::process::Command::new("podman").args(["volume", "rm", name.as_str()]).stdin(std::process::Stdio::null()).output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => failed.push(format!("{name} ({})", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => failed.push(format!("{name} ({e})")),
        }
    }
    crate::say!(success, "removed {} {what} volume(s)", names.len() - failed.len());
    if !failed.is_empty() {
        bail!("could not remove: {}", failed.join("; "));
    }
    Ok(())
}

/// `ssai sandbox prune`: remove every docker-tier volume and image of this
/// user (the agents' homes and engine caches of every project, and the tools'
/// state as `state` says).
pub fn prune(state: &super::StatePrune) -> Result<()> {
    let run = |args: &[&str]| std::process::Command::new("podman").args(args).stdin(std::process::Stdio::null()).output();
    // A forced volume removal would take a live run's container with it.
    refuse_any_live_run()?;
    if matches!(state, super::StatePrune::Client(_)) {
        return prune_state(None, state);
    }
    let volumes = run(&["volume", "ls", "--format", "{{.Name}}"]).context("list podman volumes")?;
    if !volumes.status.success() {
        bail!("could not list the sandbox's volumes — {}", String::from_utf8_lossy(&volumes.stderr).trim());
    }
    let volumes_listed = volumes.stdout.clone();
    let names: Vec<String> = String::from_utf8_lossy(&volumes.stdout)
        .lines()
        .filter(|n| n.starts_with("ssai-home-") || n.starts_with("ssai-engine-") || state::pruned(n, None, state))
        .map(str::to_string)
        .collect();
    let removed = |args: &[&str]| run(args).is_ok_and(|o| o.status.success());
    let volumes = names.iter().filter(|n| removed(&["volume", "rm", "-f", n])).count();
    // The images by the one rule (`images`), without force: one a container
    // of the developer's uses, or named by them too, stays.
    let (images, kept) = images::prune_all()?;
    // The cached user ids go with the images; the build records stay: they
    // are what a changed recipe or reference is compared with, and a prune
    // must not let the next run build or pull unasked.
    if let Ok(cache) = crate::state::cache_dir() {
        let _ = std::fs::remove_dir_all(cache.join("sandbox-ids"));
    }
    crate::say!(success, "removed {volumes} sandbox volume(s) and {images} image(s)");
    let kept_state = String::from_utf8_lossy(&volumes_listed).lines().any(|n| state::pruned(n, None, &super::StatePrune::All));
    if *state == super::StatePrune::Keep && kept_state {
        crate::say!(ssai, "the tools' state is kept (`--state` removes it too)");
    }
    if kept > 0 {
        crate::say!(ssai, "kept {kept} image(s) a container uses or you named too");
    }
    if volumes < names.len() {
        bail!("{} volume(s) could not be removed", names.len() - volumes);
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_gives_each_client_with_state_the_variables_a_run_gives_it() {
        let env = exec_state_env(["codex", "opencode", "pi", "no-such-client"].into_iter());
        let codex = super::super::profiles::agent_for("codex").and_then(|a| a.container).expect("codex row");
        // Each client's own row, under its own mount; a client its row moves
        // by links only (OpenCode) and an unknown one add nothing.
        for (var, rel) in codex.vars {
            let want = if rel.is_empty() { "/ssai-state/codex".to_string() } else { format!("/ssai-state/codex/{rel}") };
            assert!(env.contains(&(var.to_string(), want)), "{var} in {env:?}");
        }
        assert!(env.contains(&("PI_CODING_AGENT_DIR".to_string(), "/ssai-state/pi".to_string())), "{env:?}");
        assert!(!codex.vars.is_empty(), "the positive control names a variable");
        assert!(env.iter().all(|(_, v)| v.starts_with("/ssai-state/codex") || v.starts_with("/ssai-state/pi")), "{env:?}");
    }

    /// Only a stop of the user's own reads as a clean end of a web UI's run;
    /// podman's failures and a killed or failed server keep their status.
    #[test]
    fn a_web_uis_run_ends_cleanly_only_when_the_user_stopped_it() {
        use std::os::unix::process::ExitStatusExt;
        let code = |c: i32| std::process::ExitStatus::from_raw(c << 8);
        for c in [0, 129, 130, 143] {
            assert!(ended_by_the_user(&code(c)), "{c}");
        }
        for c in [1, 2, 125, 126, 127, 128, 131, 137, 142, 144] {
            assert!(!ended_by_the_user(&code(c)), "{c}");
        }
        assert!(!ended_by_the_user(&std::process::ExitStatus::from_raw(libc::SIGKILL)));
    }

    #[test]
    fn a_command_starts_where_the_developers_folder_is_in_the_container() {
        let root = Path::new("/home/dev/app");
        let at = |cwd: &str| container_cwd("/workspaces/app/", root, Path::new(cwd));
        assert_eq!(at("/home/dev/app"), "/workspaces/app/");
        assert_eq!(at("/home/dev/app/src/lib"), "/workspaces/app/src/lib");
        // Outside the project (a sibling sharing its prefix included): the workspace.
        assert_eq!(at("/home/dev/application"), "/workspaces/app/");
        assert_eq!(at("/home/dev"), "/workspaces/app/");
    }


    #[test]
    fn prune_home_and_engine_select_only_their_volumes() {
        let key = "0123456789abcdef";
        let other = "fedcba9876543210";
        let home = home_volume(key, "claude");
        let engine = engine_volume(key);
        let names = [
            home.clone(),
            engine.clone(),
            home_volume(other, "claude"),
            engine_volume(other),
            state::volume_name(key, "claude"),
            "ssai-homemade".to_string(),
            "my-volume".to_string(),
        ];
        let picked = |project, h, e| names.iter().filter(|n| volume_selected(n, project, h, e)).cloned().collect::<Vec<_>>();
        assert_eq!(picked(Some(key), true, false), std::slice::from_ref(&home));
        assert_eq!(picked(Some(key), false, true), std::slice::from_ref(&engine));
        assert_eq!(picked(Some(key), true, true), [home.clone(), engine.clone()]);
        assert_eq!(picked(None, true, false), [home.clone(), home_volume(other, "claude")]);
        assert_eq!(picked(None, false, true), [engine, engine_volume(other)]);
        assert!(picked(None, false, false).is_empty());
        // A project key that is a prefix of another's never takes the other's home.
        assert!(!volume_selected(&home_volume(&format!("{key}0"), "x"), Some(key), true, false));
    }

    #[test]
    fn a_compose_service_is_exempt_from_every_proxy_the_run_names() {
        let mut env: Vec<(String, String)> = [
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost,db"),
            ("JAVA_TOOL_OPTIONS", "-Xmx1g -Dhttp.proxyHost=100.100.100.53 -Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]"),
            ("HTTPS_PROXY", "http://100.100.100.53:3128"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .to_vec();
        exempt_from_proxy(&mut env, &["db", "api"]);
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(get("NO_PROXY"), "127.0.0.1,localhost,db,api");
        assert_eq!(get("no_proxy"), "127.0.0.1,localhost,db,api", "a name already there is not added twice");
        assert_eq!(get("JAVA_TOOL_OPTIONS"), "-Xmx1g -Dhttp.proxyHost=100.100.100.53 -Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]|db|api");
        assert_eq!(get("HTTPS_PROXY"), "http://100.100.100.53:3128", "the proxy itself is left as it is");
        // No exemption yet: one is made, holding the names.
        let mut bare = vec![("HTTPS_PROXY".to_string(), "http://x:1".to_string())];
        exempt_from_proxy(&mut bare, &["db"]);
        assert!(bare.contains(&("NO_PROXY".into(), "db".into())) && bare.contains(&("no_proxy".into(), "db".into())));
    }

    #[test]
    fn a_configuration_file_is_read_only_inside_the_project_through_its_symlinks() {
        let base = std::env::temp_dir().join(format!("ssai-read-in-project-{}-{}", std::process::id(), rand::random::<u32>()));
        let (root, outside) = (base.join("project"), base.join("home"));
        std::fs::create_dir_all(root.join(".devcontainer")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("credentials"), "aws_secret_access_key=s3cret\n").unwrap();
        std::fs::write(root.join(".devcontainer/own.env"), "A=1\n").unwrap();
        std::os::unix::fs::symlink(outside.join("credentials"), root.join(".devcontainer/.env")).unwrap();
        std::os::unix::fs::symlink("own.env", root.join(".devcontainer/inside.env")).unwrap();
        let err = format!("{:#}", read_in_project(&root, &root.join(".devcontainer/.env")).unwrap_err());
        assert!(err.contains("leads outside the project"), "{err}");
        // Positive control: a file of the project, and a link that stays in it.
        assert_eq!(read_in_project(&root, &root.join(".devcontainer/own.env")).unwrap(), "A=1\n");
        assert_eq!(read_in_project(&root, &root.join(".devcontainer/inside.env")).unwrap(), "A=1\n");
        // A missing file is the NotFound a reader takes as absent.
        let missing = read_in_project(&root, &root.join(".devcontainer/none.env")).unwrap_err();
        assert!(missing.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        // Only a regular file: a FIFO would block the open.
        let fifo = root.join("fifo.env");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: mkfifo on a path we own, a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(format!("{:#}", read_in_project(&root, &fifo).unwrap_err()).contains("not a regular file"));
        // Bounded, on both sides of the cap.
        std::fs::write(root.join("cap.json"), vec![b' '; CONFIG_FILE_CAP as usize]).unwrap();
        assert!(read_in_project(&root, &root.join("cap.json")).is_ok());
        std::fs::write(root.join("big.json"), vec![b' '; CONFIG_FILE_CAP as usize + 1]).unwrap();
        assert!(read_in_project(&root, &root.join("big.json")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_host_path_is_found_where_the_container_has_it() {
        let rebased = [("/home/dev/ca.pem".to_string(), "/run/ssai-files/0-ca.pem".to_string())];
        let mounts = [(PathBuf::from("/home/dev/.config/opencode/opencode.json"), "/home/agent/.config/opencode/opencode.json".to_string())];
        let at = |host: &str| host_to_container(&rebased, &mounts, Path::new("/home/dev/app"), "/workspaces/app/", host);
        assert_eq!(at("/home/dev/ca.pem").as_deref(), Some("/run/ssai-files/0-ca.pem"));
        assert_eq!(at("/home/dev/.config/opencode/opencode.json").as_deref(), Some("/home/agent/.config/opencode/opencode.json"));
        assert_eq!(at("/home/dev/app/.opencode/opencode.json").as_deref(), Some("/workspaces/app/.opencode/opencode.json"));
        assert_eq!(at("/home/dev/app").as_deref(), Some("/workspaces/app"));
        assert_eq!(at("/home/dev/apple/x"), None);
        assert_eq!(at("/home/dev/other.json"), None);
    }

    #[test]
    fn a_port_the_containers_plumbing_holds_is_refused_by_name() {
        let flag = |port| Forward { port, from: forward::ForwardFrom::Flag };
        let project = |port| Forward { port, from: forward::ForwardFrom::Project };
        assert!(run_forwards(&[flag(5173), project(8000)]).is_ok());
        assert!(run_forwards(&[]).is_ok());
        for (reserved, from) in [(3128, forward::ForwardFrom::Flag), (15001, forward::ForwardFrom::Project), (53, forward::ForwardFrom::Flag)] {
            let err = run_forwards(&[Forward { port: reserved, from }]).unwrap_err().to_string();
            assert!(err.contains(&format!("port {reserved} (")) && err.contains("docker sandbox"), "{err}");
        }
        // Their neighbours are ports like any other.
        assert!(run_forwards(&[flag(3127), flag(3129), flag(15000), flag(15002), flag(52), flag(54)]).is_ok());
    }

    #[test]
    fn the_socket_dir_must_hold_the_longest_forward_socket() {
        // "f-65535.sock" is two bytes longer than "guard.sock": a dir where
        // only the guard's fits is refused.
        let fits_guard_only = PathBuf::from(format!("/{}", "d".repeat(MAX_SOCKET_PATH - 1 - "/guard.sock".len())));
        assert_eq!(fits_guard_only.join("guard.sock").as_os_str().len(), MAX_SOCKET_PATH);
        assert!(check_socket_paths(&fits_guard_only).is_err());
        let fits_both = PathBuf::from(format!("/{}", "d".repeat(MAX_SOCKET_PATH - 1 - "/f-65535.sock".len())));
        assert_eq!(fits_both.join("f-65535.sock").as_os_str().len(), MAX_SOCKET_PATH);
        assert!(check_socket_paths(&fits_both).is_ok());
    }

    /// The host reaches a forward's socket only when it is the socket
    /// itself: a symlink to another listening socket (the developer's
    /// podman's, say) and a regular file are refused, the real socket (the
    /// positive control) connects.
    #[test]
    fn a_forward_socket_is_connected_only_when_it_is_a_socket_in_the_dir() {
        use std::io::{Read, Write};
        let base = std::env::temp_dir().join(format!("ssai-fwd-conn-{}-{}", std::process::id(), rand::random::<u32>()));
        let (dir, elsewhere) = (base.join("sock"), base.join("elsewhere"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let serve = |path: &Path, reply: &'static [u8]| {
            let l = std::os::unix::net::UnixListener::bind(path).unwrap();
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let _ = c.write_all(reply);
                }
            });
        };
        serve(&dir.join(plan::forward_socket(5173)), b"in");
        let host_sock = elsewhere.join("podman.sock");
        serve(&host_sock, b"ho");
        let connect = forward_connector(&dir).unwrap();

        let mut c = connect(5173).unwrap();
        let mut back = [0u8; 2];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"in");
        // The other socket is live: reached by path it answers.
        assert!(std::os::unix::net::UnixStream::connect(&host_sock).is_ok());

        std::os::unix::fs::symlink(&host_sock, dir.join(plan::forward_socket(8000))).unwrap();
        assert!(connect(8000).is_err(), "a symlink is not followed");
        std::fs::write(dir.join(plan::forward_socket(8001)), b"x").unwrap();
        assert!(connect(8001).is_err(), "a regular file is no socket");
        assert!(connect(8002).is_err(), "nothing there");
        let _ = std::fs::remove_dir_all(&base);
    }

    fn home_file(path: PathBuf) -> crate::sandbox::HomeFile {
        crate::sandbox::HomeFile { path, named: String::new(), format: None, owned: vec![] }
    }

    fn spec(home_files: Vec<PathBuf>) -> LaunchSpec {
        LaunchSpec {
            run_keys: None,
            opencode_servers: None,
            claude_settings: None,
            forward: Vec::new(),
            command: "codex".into(),
            args: vec![],
            project_root: PathBuf::from("/p"),
            cwd: PathBuf::from("/p"),
            proxy_origins: vec![],
            destinations: Default::default(),
            network_label: String::new(),
            local_profile: None,
            rules: None,
            default_image: None,
            env: vec![],
            ca_files: vec![],
            ca_bundle: None,
            home_files: home_files.into_iter().map(home_file).collect(),
            client_files: vec![],
            private_root: false,
            opencode: None,
            tool_clients: Vec::new(),
        }
    }

    #[test]
    fn a_project_without_sandbox_json_takes_the_profile_default_and_its_own_file_wins() {
        use streamscope_client_templates::sandbox_image::DefaultImage;
        let root = std::env::temp_dir().join(format!("ssai-default-image-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(root.join(".streamscopeai")).unwrap();
        let default = DefaultImage { image: "ghcr.io/team/dev:1".into(), docker: true, memory: Some("8g".into()), cpus: Some(2.0) };
        // No file, no default: refused, naming the file.
        let err = read_config(&root, None).unwrap_err();
        assert!(format!("{err:#}").contains("sandbox.json naming the image"), "{err:#}");
        // No file: the default, whole, and said.
        let c = read_config(&root, Some(&default)).unwrap();
        assert_eq!(c.source, config::ImageSource::Image("ghcr.io/team/dev:1".into()));
        assert!(c.docker);
        assert_eq!((c.limits.memory.as_deref(), c.limits.cpus, c.limits.pids), (Some("8g"), Some(2.0), config::DEFAULT_PIDS));
        assert!(c.notes.iter().any(|n| n.contains("your organisation's default")), "{:?}", c.notes);
        // A default the rules refuse is refused here too.
        let bad = DefaultImage { image: "dir:/etc".into(), ..default.clone() };
        assert!(read_config(&root, Some(&bad)).is_err());
        // A file naming only a network profile names no image: the default
        // applies, said, and the file's network is still read.
        std::fs::write(root.join(config::SANDBOX_FILE), config::example(r#"{"network": "corp-dev"}"#)).unwrap();
        let c = read_config(&root, Some(&default)).unwrap();
        assert_eq!(c.source, config::ImageSource::Image("ghcr.io/team/dev:1".into()));
        assert!(c.notes.iter().any(|n| n.contains("no image in")), "{:?}", c.notes);
        assert_eq!(crate::commands::project_network::sandbox_network(&root).unwrap().as_deref(), Some("corp-dev"));
        let err = read_config(&root, None).unwrap_err();
        assert!(format!("{err:#}").contains("sandbox.json naming the image"), "without a default it is refused: {err:#}");
        // The project's own file wins whole.
        std::fs::write(root.join(config::SANDBOX_FILE), config::example(r#"{"image": "ubuntu:24.04"}"#)).unwrap();
        let c = read_config(&root, Some(&default)).unwrap();
        assert_eq!(c.source, config::ImageSource::Image("ubuntu:24.04".into()));
        assert!(!c.docker && c.limits.memory.is_none() && c.notes.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_home_file_is_mounted_in_place_and_its_directories_go_to_the_agent() {
        let host = std::env::temp_dir().join(format!("ssai-mounts-{}", std::process::id()));
        std::fs::create_dir_all(host.join(".config/goose")).unwrap();
        std::fs::write(host.join(".config/goose/config.yaml"), "x").unwrap();
        std::fs::write(host.join(".codex.toml"), "x").unwrap();
        let files = vec![
            host.join(".config/goose/config.yaml"),
            host.join(".codex.toml"),
            // Each refused, and named on stderr: outside the home, a `..`, absent.
            PathBuf::from("/etc/passwd"),
            host.join(".config/../.codex.toml"),
            host.join(".config/missing.toml"),
        ];
        let m = file_mounts(&spec(files), "/home/vscode/", Some(&host), &[]).unwrap();
        assert_eq!(
            m.mounts,
            [
                (host.join(".config/goose/config.yaml"), "/home/vscode/.config/goose/config.yaml".to_string()),
                (host.join(".codex.toml"), "/home/vscode/.codex.toml".to_string()),
            ]
        );
        assert_eq!(m.home_dirs, ["/home/vscode/.config", "/home/vscode/.config/goose"]);
        // No host home: nothing under it to mount.
        let none = file_mounts(&spec(vec![host.join(".codex.toml")]), "/home/vscode", None, &[]).unwrap();
        assert!(none.mounts.is_empty() && none.home_dirs.is_empty());
        let _ = std::fs::remove_dir_all(&host);
    }

    #[test]
    fn an_installed_skill_is_where_every_client_of_the_container_reads() {
        let at = skill_mounts(Path::new("/run/copies/skills/pdf"), "pdf", "/home/vscode/");
        assert_eq!(at.map(|(_, to)| to), ["/home/vscode/.agents/skills/pdf", "/etc/claude-code/.claude/skills/pdf"]);
    }

    /// A client the agent may run as a tool has its home files mounted like
    /// the launched client's, and its folder given to the agent (it writes
    /// its sessions there); a run without it mounts nothing of it.
    #[test]
    fn a_tool_clients_home_file_is_mounted_and_its_folder_goes_to_the_agent() {
        let host = std::env::temp_dir().join(format!("ssai-tool-mounts-{}", std::process::id()));
        std::fs::create_dir_all(host.join(".opencodereview")).unwrap();
        let config = host.join(".opencodereview/config.json");
        std::fs::write(&config, "{}").unwrap();
        let without = file_mounts(&spec(vec![]), "/home/vscode", Some(&host), &[]).unwrap();
        assert!(without.mounts.is_empty() && without.home_dirs.is_empty());
        let mut with = spec(vec![]);
        with.tool_clients.push(crate::sandbox::ToolClient {
            client_id: "open-code-review".into(),
            sign_in: false,
            profile: crate::sandbox::profiles::agent_for("open-code-review").unwrap(),
            files: vec![config.clone()],
            home_files: vec![home_file(config.clone())],
        });
        let m = file_mounts(&with, "/home/vscode", Some(&host), &[]).unwrap();
        assert_eq!(m.mounts, [(config.clone(), "/home/vscode/.opencodereview/config.json".to_string())]);
        assert_eq!(m.home_dirs, ["/home/vscode/.opencodereview"]);
        // One a layer carries (OCR's row) is not mounted: the client reads
        // the gateway's part of it in its state volume.
        let carried = [(config, "/run/ssai/layers/ocr/0-config.json".to_string())];
        let m = file_mounts(&with, "/home/vscode", Some(&host), &carried).unwrap();
        assert!(m.mounts.is_empty() && m.home_dirs.is_empty());
        let _ = std::fs::remove_dir_all(&host);
    }


    #[test]
    fn an_owner_is_alive_only_this_boot_with_its_pid_running() {
        let boot = "b0b0";
        let me = std::process::id();
        assert!(owner_alive(&format!("{me}:{boot}"), boot), "this run, this boot");
        assert!(owner_alive(&format!("{me}:{boot}\n"), boot), "as read back from its file");
        assert!(!owner_alive(&format!("{me}:another-boot"), boot), "a live pid from an earlier boot is a reused one");
        // A pid above the kernel's maximum is never running.
        assert!(!owner_alive(&format!("{}:{boot}", i32::MAX), boot));
        for bad in ["", "42", ":b0b0", "x:b0b0", "0:b0b0", "-1:b0b0"] {
            assert!(!owner_alive(bad, boot), "{bad:?}");
        }
        assert!(owner_alive(&format!("{me}:{boot}"), ""), "no boot id to compare: the pid decides");
        assert!(owner().starts_with(&format!("{me}:")));
        // Another machine's record (a shared home): never judged dead here.
        assert!(owner_alive(&format!("{}:another-boot:another-host", i32::MAX), boot));
        assert!(!owner_alive(&format!("{}:{boot}:{}", i32::MAX, host_name()), boot), "this machine's, dead");
    }


    #[test]
    fn a_live_run_on_an_overlapping_project_holds_the_sweep() {
        let root = std::env::temp_dir().join(format!("ssai-records-{}-{}", std::process::id(), rand::random::<u32>()));
        // A live run (pid 1 is always running) on /mono/svc.
        let rec = root.join("1-aa");
        std::fs::create_dir_all(&rec).unwrap();
        std::fs::write(rec.join(PROJECT_FILE), "/mono/svc").unwrap();
        std::fs::write(rec.join(OWNER_FILE), "1:b").unwrap();
        for overlapping in ["/mono/svc", "/mono", "/mono/svc/sub"] {
            assert!(live_run_on(&root, "b", Path::new(overlapping)), "{overlapping}");
        }
        for apart in ["/mono/web", "/mono/svc2", "/other"] {
            assert!(!live_run_on(&root, "b", Path::new(apart)), "{apart}");
        }
        // Positive control: the same record from an earlier boot is not live.
        assert!(!live_run_on(&root, "another-boot", Path::new("/mono/svc")));
        // This run's own record never holds it.
        let mine = root.join(format!("{}-bb", std::process::id()));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::write(mine.join(PROJECT_FILE), "/mine").unwrap();
        std::fs::write(mine.join(OWNER_FILE), owner()).unwrap();
        assert!(!live_run_on(&root, &boot_id(), Path::new("/mine")));
        // An engine is held only by a live engine run on the same project.
        assert!(!live_engine_on(&root, "b", Path::new("/mono/svc")), "no engine in that run");
        std::fs::write(rec.join(ENGINE_FILE), "").unwrap();
        assert!(live_engine_on(&root, "b", Path::new("/mono/svc")));
        assert!(!live_engine_on(&root, "b", Path::new("/mono")), "a nested project has its own engine cache");
        let _ = std::fs::remove_dir_all(&root);
    }


    #[test]
    fn the_containers_ssai_is_last_on_the_path_once() {
        let path = path_with_ssai("/usr/bin:/bin");
        assert_eq!(path, "/usr/bin:/bin:/run/ssai-bin");
        assert_eq!(path_with_ssai(&path), path);
    }

    #[test]
    fn the_exit_file_is_read_only_as_a_short_regular_file() {
        let dir = std::env::temp_dir().join(format!("ssai-exit-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("exit");
        std::fs::write(&f, "7\n").unwrap();
        assert_eq!(read_exit(&f), Some(7));
        // A symlink to an endless device, a FIFO with no writer, a long file:
        // none is read as a code, and none blocks.
        std::os::unix::fs::symlink("/dev/zero", dir.join("link")).unwrap();
        assert_eq!(read_exit(&dir.join("link")), None);
        let fifo = std::ffi::CString::new(dir.join("fifo").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid C path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(read_exit(&dir.join("fifo")), None);
        std::fs::write(dir.join("long"), "1".repeat(1 << 20)).unwrap();
        assert_eq!(read_exit(&dir.join("long")), None, "read 16 bytes at most");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
