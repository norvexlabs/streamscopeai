//! Tools the sandbox carries, pinned: release archives downloaded on this
//! machine and checked against the SHA-256 written here (a mismatch is never
//! used). The container tier copies them into every client's layer, last on
//! the agent's `PATH`; the native tiers put ripgrep, and fd, last on the
//! `PATH` of a client that otherwise downloads them on first use (OpenCode
//! ripgrep, Pi both).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// ripgrep's release: the one OpenCode pins, so its checksums and ours agree.
macro_rules! rg_version {
    () => {
        "15.1.0"
    };
}
/// fd's release (Pi's `find` tool; Pi takes 10.3.0 on Intel macs).
macro_rules! fd_version {
    () => {
        "10.5.2"
    };
}
/// uv's release (`uv` and `uvx`, the runner a pypi MCP server is started by).
macro_rules! uv_version {
    () => {
        "0.13.10"
    };
}
const RG_RELEASE: &str = concat!("https://github.com/BurntSushi/ripgrep/releases/download/", rg_version!(), "/");
const FD_RELEASE: &str = concat!("https://github.com/sharkdp/fd/releases/download/v", fd_version!(), "/");
const FD_MAC_INTEL_RELEASE: &str = "https://github.com/sharkdp/fd/releases/download/v10.3.0/";
const UV_RELEASE: &str = concat!("https://github.com/astral-sh/uv/releases/download/", uv_version!(), "/");
/// The largest archive accepted for each (ripgrep's and fd's are ~2 MB, uv's ~19 MB).
const RG_CAP: usize = 16 << 20;
const FD_CAP: usize = 16 << 20;
const UV_CAP: usize = 64 << 20;

/// One pinned release archive.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container tier, Linux only, reads every field"))]
pub struct Pinned {
    pub tool: &'static str,
    pub version: &'static str,
    /// `std::env::consts::OS` / `ARCH` it runs on.
    pub os: &'static str,
    pub arch: &'static str,
    /// The archive's name without its extension, which is also its top folder.
    pub stem: &'static str,
    ext: &'static str,
    release: &'static str,
    /// As the publisher lists it, and as the archive downloaded and hashed here gave it.
    pub sha256: &'static str,
    cap: usize,
    /// The programs taken from the archive's top folder.
    pub bins: &'static [&'static str],
    /// Linked against glibc: never put in a musl image, where it cannot start.
    pub glibc: bool,
}

/// Every pinned archive. ripgrep publishes no musl build for aarch64 (its
/// aarch64 Linux build needs glibc) and none for FreeBSD; fd none for FreeBSD.
pub const PINNED: [Pinned; 12] = [
    rg("linux", "x86_64", concat!("ripgrep-", rg_version!(), "-x86_64-unknown-linux-musl"), ".tar.gz", "1c9297be4a084eea7ecaedf93eb03d058d6faae29bbc57ecdaf5063921491599", false),
    rg("linux", "aarch64", concat!("ripgrep-", rg_version!(), "-aarch64-unknown-linux-gnu"), ".tar.gz", "2b661c6ef508e902f388e9098d9c4c5aca72c87b55922d94abdba830b4dc885e", true),
    rg("macos", "aarch64", concat!("ripgrep-", rg_version!(), "-aarch64-apple-darwin"), ".tar.gz", "378e973289176ca0c6054054ee7f631a065874a352bf43f0fa60ef079b6ba715", false),
    rg("macos", "x86_64", concat!("ripgrep-", rg_version!(), "-x86_64-apple-darwin"), ".tar.gz", "64811cb24e77cac3057d6c40b63ac9becf9082eedd54ca411b475b755d334882", false),
    rg("windows", "x86_64", concat!("ripgrep-", rg_version!(), "-x86_64-pc-windows-msvc"), ".zip", "124510b94b6baa3380d051fdf4650eaa80a302c876d611e9dba0b2e18d87493a", false),
    fd("linux", "x86_64", concat!("fd-v", fd_version!(), "-x86_64-unknown-linux-musl"), ".tar.gz", "7e2d07fa2b8807642aaec67b7e2972a9fbe4db26fcb340a7372392db42b26694", &["fd"]),
    fd("linux", "aarch64", concat!("fd-v", fd_version!(), "-aarch64-unknown-linux-musl"), ".tar.gz", "63ea52cb31586e6d98efa2f06d73d542f16c7d0c4af0f07b579aaf9714cf907a", &["fd"]),
    fd("macos", "aarch64", concat!("fd-v", fd_version!(), "-aarch64-apple-darwin"), ".tar.gz", "81bf98a16d3d7230e4a9123fcede243d71ea31a577113476ed43f1cdf4773162", &["fd"]),
    fd_mac_intel(),
    fd("windows", "x86_64", concat!("fd-v", fd_version!(), "-x86_64-pc-windows-msvc"), ".zip", "7edac75ef96b7e9a01ebb251a21ee86ea365a09adcfb865f1ec3346a906153b6", &["fd.exe"]),
    uv("x86_64", "uv-x86_64-unknown-linux-musl", "5597970380083a340b7983af05a84824b4db1c62b7059c796935b7fd6dc95fd2"),
    uv("aarch64", "uv-aarch64-unknown-linux-musl", "68174084fe40b6300361c5b2038066120dc62c92920c22a0f31f6fc74b066b57"),
];

const fn rg(os: &'static str, arch: &'static str, stem: &'static str, ext: &'static str, sha256: &'static str, glibc: bool) -> Pinned {
    // The Windows build is the one zip.
    let bins: &[&str] = if ext.len() == ".zip".len() { &["rg.exe"] } else { &["rg"] };
    Pinned { tool: "ripgrep", version: rg_version!(), os, arch, stem, ext, release: RG_RELEASE, sha256, cap: RG_CAP, bins, glibc }
}

/// `bins`: the program the archive holds (`fd`, or `fd.exe` in the Windows zip).
const fn fd(os: &'static str, arch: &'static str, stem: &'static str, ext: &'static str, sha256: &'static str, bins: &'static [&'static str]) -> Pinned {
    Pinned { tool: "fd", version: fd_version!(), os, arch, stem, ext, release: FD_RELEASE, sha256, cap: FD_CAP, bins, glibc: false }
}

/// Intel macOS: the release Pi itself takes there.
const fn fd_mac_intel() -> Pinned {
    Pinned {
        tool: "fd",
        version: "10.3.0",
        os: "macos",
        arch: "x86_64",
        stem: "fd-v10.3.0-x86_64-apple-darwin",
        ext: ".tar.gz",
        release: FD_MAC_INTEL_RELEASE,
        sha256: "50d30f13fe3d5914b14c4fff5abcbd4d0cdab4b855970a6956f4f006c17117a3",
        cap: FD_CAP,
        bins: &["fd"],
        glibc: false,
    }
}

const fn uv(arch: &'static str, stem: &'static str, sha256: &'static str) -> Pinned {
    Pinned {
        tool: "uv",
        version: uv_version!(),
        os: "linux",
        arch,
        stem,
        ext: ".tar.gz",
        release: UV_RELEASE,
        sha256,
        cap: UV_CAP,
        bins: &["uv", "uvx"],
        glibc: false,
    }
}

impl Pinned {
    /// The archive's file name.
    pub fn file(&self) -> String {
        format!("{}{}", self.stem, self.ext)
    }

    pub fn url(&self) -> String {
        format!("{}{}", self.release, self.file())
    }

    /// The archive, from this machine's cache or downloaded into it.
    pub fn fetch(&self) -> Result<PathBuf> {
        fetch_pinned_best_effort("sandbox-tools", &self.file(), &self.url(), self.sha256, self.cap, &format!("{} {}", self.tool, self.version))
    }

    /// The archive's programs ([`Self::bins`]) extracted into `into` (an
    /// existing folder), each at `into/<bin>`.
    pub fn extract_into(&self, into: &Path) -> Result<()> {
        let archive = self.fetch()?;
        let members: Vec<String> = self.bins.iter().map(|b| format!("{}/{b}", self.stem)).collect();
        let status = tar_command()
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(into)
            .args(&members)
            .stdin(std::process::Stdio::null())
            .status()
            .context("run tar")?;
        if !status.success() {
            bail!("could not extract {} ({status})", archive.display());
        }
        for b in self.bins {
            std::fs::rename(into.join(self.stem).join(b), into.join(b)).with_context(|| format!("place {b}"))?;
        }
        let _ = std::fs::remove_dir_all(into.join(self.stem));
        Ok(())
    }
}

/// The archive tool: Windows' own (`System32\tar.exe`, which reads a zip too)
/// by its full path, never one the `PATH` puts first.
fn tar_command() -> std::process::Command {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        std::process::Command::new(root.join("System32").join("tar.exe"))
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("tar")
    }
}

/// The pinned tools of a container layer for an image of this machine's
/// architecture `arch`, its C library musl or not: ripgrep (when a build
/// runs there), fd and uv.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container tier is Linux only"))]
pub fn container_tools(arch: &str, musl: bool) -> Vec<&'static Pinned> {
    PINNED.iter().filter(|p| p.os == "linux" && p.arch == arch && !(p.glibc && musl)).collect()
}

/// The clients a native run hands pinned tools, each with the tools it
/// downloads on first use when `PATH` has none.
const NATIVE_TOOLS: [(&str, &[&str]); 2] = [("opencode", &["ripgrep"]), ("pi", &["ripgrep", "fd"])];

/// The pinned tools for a native run of `command` on `os`/`arch`, when the
/// client is one that downloads them, each where a build is published for the
/// system — a glibc build only where the system has glibc (`glibc`).
pub fn native_tools(command: &str, os: &str, arch: &str, glibc: bool) -> Vec<&'static Pinned> {
    let Some(profile) = super::profiles::agent_for(command) else { return Vec::new() };
    let Some((_, tools)) = NATIVE_TOOLS.iter().find(|(client, _)| profile.names.contains(client)) else { return Vec::new() };
    tools
        .iter()
        .filter_map(|tool| PINNED.iter().find(|p| p.tool == *tool && p.os == os && p.arch == arch && (glibc || !p.glibc)))
        .collect()
}

/// True when this system's programs can load a glibc build: its dynamic
/// loader is there (a musl system, Alpine, has none). This `ssai` is static,
/// so its own build says nothing about the system's.
fn host_has_glibc() -> bool {
    ["/lib/ld-linux-aarch64.so.1", "/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-x86-64.so.2"].iter().any(|p| Path::new(p).exists())
}

fn native_tools_here(command: &str) -> Vec<&'static Pinned> {
    native_tools(command, std::env::consts::OS, std::env::consts::ARCH, std::env::consts::OS != "linux" || host_has_glibc())
}

/// Where a native run's pinned tool is kept: a folder of its own in this
/// machine's cache, named by the archive (so a new pin is a new folder),
/// granted read and execute to the run and last on its `PATH`.
fn native_dir(pinned: &Pinned) -> Option<PathBuf> {
    Some(crate::state::cache_dir().ok()?.join("sandbox-tools").join(pinned.stem))
}

/// [`native_dir`] of each of the client's pinned tools ([`native_tools`]).
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd")),
    allow(dead_code, reason = "the Linux and FreeBSD allowlist grants them; macOS reads and runs them already, Windows grants what the launch ensured")
)]
pub fn native_tool_dirs(command: &str) -> Vec<PathBuf> {
    native_tools_here(command).into_iter().filter_map(native_dir).collect()
}

/// [`native_tool_dirs`], each with its tool in it, in the client's order. A
/// tool that could not be fetched is left out and named in the error beside
/// the folders that are ready.
pub fn ensure_native_tools(command: &str) -> (Vec<PathBuf>, Vec<anyhow::Error>) {
    let (mut ready, mut failed) = (Vec::new(), Vec::new());
    for pinned in native_tools_here(command) {
        // No cache folder on this machine: no tool here, as when none is pinned.
        if native_dir(pinned).is_none() {
            continue;
        }
        match ensure_native(pinned) {
            Ok(dir) => ready.push(dir),
            Err(e) => failed.push(e.context(format!("{} {}", pinned.tool, pinned.version))),
        }
    }
    (ready, failed)
}

/// One pinned tool's folder, with the tool in it: extracted once, into a
/// private folder renamed into place, so two runs never see half of it.
fn ensure_native(pinned: &Pinned) -> Result<PathBuf> {
    let dir = native_dir(pinned).context("the cache folder")?;
    if pinned.bins.iter().all(|b| dir.join(b).is_file()) {
        return Ok(dir);
    }
    let parent = dir.parent().context("the tools folder")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let part = parent.join(format!("{}.part-{}-{}", pinned.stem, std::process::id(), hex::encode(rand::random::<[u8; 4]>())));
    std::fs::create_dir(&part).with_context(|| format!("create {}", part.display()))?;
    let complete = || pinned.bins.iter().all(|b| dir.join(b).is_file());
    let placed = pinned.extract_into(&part).and_then(|()| match std::fs::rename(&part, &dir) {
        Ok(()) => Ok(()),
        // Another run placed it first.
        Err(_) if complete() => Ok(()),
        // A folder there without every binary (one deleted since): replaced,
        // once — a rename never lands on a folder that is not empty.
        Err(_) => {
            let _ = std::fs::remove_dir_all(&dir);
            match std::fs::rename(&part, &dir) {
                Err(_) if complete() => Ok(()),
                other => other.with_context(|| format!("place {}", dir.display())),
            }
        }
    });
    let _ = std::fs::remove_dir_all(&part);
    placed.map(|()| dir)
}

/// How long a failed download is not tried again.
const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// True when the marker `failed` was written less than [`RETRY_AFTER`]
/// before `now` (a marker from the future counts as recent).
fn failed_recently(failed: &Path, now: std::time::SystemTime) -> bool {
    std::fs::metadata(failed)
        .and_then(|m| m.modified())
        .is_ok_and(|at| now.duration_since(at).ok().is_none_or(|age| age < RETRY_AFTER))
}

/// `path` (a `PATH` value, `None` when unset) with `dir` added LAST: every
/// program the run already finds comes first, the developer's own `rg` too.
pub fn path_with_last(path: Option<&std::ffi::OsStr>, dir: &Path) -> Result<std::ffi::OsString> {
    let mut dirs: Vec<PathBuf> = path.map(|p| std::env::split_paths(p).collect()).unwrap_or_default();
    if !dirs.iter().any(|d| d == dir) {
        dirs.push(dir.to_path_buf());
    }
    std::env::join_paths(dirs).context("the run's PATH")
}

/// `file`, from this machine's cache dir `cache` or downloaded from `url`
/// into it (at most `cap` bytes); its SHA-256 checked against `sha256`
/// either way, a mismatch never used.
pub fn fetch_pinned(cache: &str, file: &str, url: &str, sha256: &str, cap: usize, what: &str) -> Result<PathBuf> {
    let dir = crate::state::cache_dir()?.join(cache);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join(file);
    if let Ok(bytes) = std::fs::read(&path)
        && hex::encode(Sha256::digest(&bytes)) == sha256
    {
        return Ok(path);
    }
    let bytes = download_checked(url, sha256, cap, what)?;
    let part = dir.join(format!("{file}.part-{}", std::process::id()));
    std::fs::write(&part, &bytes).with_context(|| format!("write {}", part.display()))?;
    std::fs::rename(&part, &path).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// [`fetch_pinned`] for a download the sandbox does without (a pinned
/// tool): one that failed is not tried again for a day — a network that
/// drops it would otherwise hold every run until it times out.
pub fn fetch_pinned_best_effort(cache: &str, file: &str, url: &str, sha256: &str, cap: usize, what: &str) -> Result<PathBuf> {
    let failed = crate::state::cache_dir()?.join(cache).join(format!("{file}.failed"));
    if failed_recently(&failed, std::time::SystemTime::now()) {
        bail!("its download failed less than a day ago; not tried again until then (delete {} to try now)", failed.display());
    }
    let fetched = fetch_pinned(cache, file, url, sha256, cap, what);
    match &fetched {
        Ok(_) => {
            let _ = std::fs::remove_file(&failed);
        }
        Err(_) => {
            let _ = std::fs::write(&failed, b"");
        }
    }
    fetched
}

/// `url`'s body (at most `cap` bytes), checked against `sha256`.
fn download_checked(url: &str, sha256: &str, cap: usize, what: &str) -> Result<Vec<u8>> {
    crate::say!(ssai, "downloading {what} for the sandbox ({url})");
    let owned = url.to_string();
    let bytes = std::thread::spawn(move || -> Result<Vec<u8>> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        rt.block_on(async {
            let client = reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(300))
                .build()?;
            let mut resp = client.get(&owned).send().await?.error_for_status()?;
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                if body.len() + chunk.len() > cap {
                    bail!("{owned} is larger than the file it should be");
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        })
    })
    .join()
    .map_err(|_| anyhow::anyhow!("the download of {what} stopped"))?
    .with_context(|| format!("download {url}"))?;
    let got = hex::encode(Sha256::digest(&bytes));
    if got != sha256 {
        bail!("{url} does not match its pinned checksum (got {got}) — not used");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_download_is_not_tried_again_for_a_day() {
        let dir = std::env::temp_dir().join(format!("ssai-rg-failed-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("rg.failed");
        let now = std::time::SystemTime::now();
        assert!(!failed_recently(&marker, now), "no marker: tried");
        std::fs::write(&marker, b"").unwrap();
        assert!(failed_recently(&marker, now), "just failed: not tried");
        assert!(failed_recently(&marker, now + RETRY_AFTER - std::time::Duration::from_secs(60)), "a minute short of a day");
        assert!(!failed_recently(&marker, now + RETRY_AFTER + std::time::Duration::from_secs(60)), "a day later: tried again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_pin_names_its_release_and_its_version() {
        for p in &PINNED {
            // ripgrep's archives name their release; uv's are named by the target alone.
            assert!(p.tool != "ripgrep" || p.stem.contains(p.version), "{}", p.stem);
            // fd tags its releases `v<version>`.
            let tag = if p.tool == "fd" { format!("v{}", p.version) } else { p.version.to_string() };
            assert!(p.url().starts_with("https://github.com/") && p.url().contains(&format!("/download/{tag}/")), "{}", p.url());
            assert!(p.url().ends_with(&p.file()));
            assert_eq!(p.sha256.len(), 64, "{}", p.stem);
            assert!(p.sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
        // OpenCode's ripgrep, so its checksums and ours agree.
        assert!(PINNED.iter().filter(|p| p.tool == "ripgrep").all(|p| p.version == "15.1.0"));
        // fd's archives name their version with a `v`, as its tags do.
        assert!(PINNED.iter().filter(|p| p.tool == "fd").all(|p| p.stem.starts_with(&format!("fd-v{}-", p.version))));
        assert!(PINNED.iter().filter(|p| p.tool == "fd").all(|p| p.version == "10.5.2" || (p.os, p.arch) == ("macos", "x86_64")));
    }

    #[test]
    fn a_container_gets_ripgrep_fd_and_uv_for_its_architecture_and_c_library() {
        let names = |arch, musl| container_tools(arch, musl).iter().map(|p| (p.tool, p.stem)).collect::<Vec<_>>();
        assert_eq!(
            names("x86_64", false),
            [
                ("ripgrep", "ripgrep-15.1.0-x86_64-unknown-linux-musl"),
                ("fd", "fd-v10.5.2-x86_64-unknown-linux-musl"),
                ("uv", "uv-x86_64-unknown-linux-musl")
            ]
        );
        assert_eq!(names("x86_64", true), names("x86_64", false), "static builds run on musl too");
        assert_eq!(
            names("aarch64", false),
            [
                ("ripgrep", "ripgrep-15.1.0-aarch64-unknown-linux-gnu"),
                ("fd", "fd-v10.5.2-aarch64-unknown-linux-musl"),
                ("uv", "uv-aarch64-unknown-linux-musl")
            ]
        );
        // ripgrep's aarch64 build needs glibc: never put where it cannot start.
        assert_eq!(names("aarch64", true), [("fd", "fd-v10.5.2-aarch64-unknown-linux-musl"), ("uv", "uv-aarch64-unknown-linux-musl")]);
        assert!(names("riscv64", false).is_empty());
        assert_eq!(container_tools("x86_64", false)[1].bins, ["fd"]);
        assert_eq!(container_tools("x86_64", false)[2].bins, ["uv", "uvx"]);
    }

    #[test]
    fn only_a_client_that_downloads_a_tool_gets_it_natively_where_a_build_exists() {
        let stems = |c, os, arch, glibc| native_tools(c, os, arch, glibc).iter().map(|p| p.stem).collect::<Vec<_>>();
        assert_eq!(stems("opencode", "linux", "x86_64", true), ["ripgrep-15.1.0-x86_64-unknown-linux-musl"]);
        assert_eq!(stems("opencode", "linux", "aarch64", true), ["ripgrep-15.1.0-aarch64-unknown-linux-gnu"]);
        assert_eq!(stems("opencode", "macos", "aarch64", true), ["ripgrep-15.1.0-aarch64-apple-darwin"]);
        assert_eq!(stems("opencode", "macos", "x86_64", true), ["ripgrep-15.1.0-x86_64-apple-darwin"]);
        assert_eq!(stems("opencode", "windows", "x86_64", true), ["ripgrep-15.1.0-x86_64-pc-windows-msvc"]);
        assert_eq!(native_tools("opencode", "windows", "x86_64", true)[0].bins, ["rg.exe"]);
        // Pi downloads both, ripgrep then fd.
        assert_eq!(
            stems("pi", "linux", "x86_64", true),
            ["ripgrep-15.1.0-x86_64-unknown-linux-musl", "fd-v10.5.2-x86_64-unknown-linux-musl"]
        );
        assert_eq!(stems("pi", "macos", "x86_64", true), ["ripgrep-15.1.0-x86_64-apple-darwin", "fd-v10.3.0-x86_64-apple-darwin"]);
        assert_eq!(
            native_tools("pi", "windows", "x86_64", true).iter().map(|p| p.bins).collect::<Vec<_>>(),
            [&["rg.exe"][..], &["fd.exe"][..]]
        );
        // A musl system (Alpine) is never given a glibc build; the musl ones stay.
        assert!(stems("opencode", "linux", "aarch64", false).is_empty());
        assert_eq!(stems("pi", "linux", "aarch64", false), ["fd-v10.5.2-aarch64-unknown-linux-musl"]);
        assert_eq!(stems("opencode", "linux", "x86_64", false), ["ripgrep-15.1.0-x86_64-unknown-linux-musl"]);
        assert!(stems("pi", "freebsd", "x86_64", true).is_empty(), "neither publishes a FreeBSD build");
        assert!(stems("claude", "linux", "x86_64", true).is_empty(), "a client with its own ripgrep");
        assert!(stems("no-such-client", "linux", "x86_64", true).is_empty());
    }

    #[test]
    fn the_native_path_carries_the_pinned_folder_last() {
        let dir = Path::new("/c/sandbox-tools/rg");
        let join = |dirs: &[&str]| std::env::join_paths(dirs).unwrap();
        let path = path_with_last(Some(&join(&["/usr/local/bin", "/usr/bin"])), dir).unwrap();
        assert_eq!(path, join(&["/usr/local/bin", "/usr/bin", "/c/sandbox-tools/rg"]));
        // Already there: left where it is.
        assert_eq!(path_with_last(Some(&path), dir).unwrap(), path);
        let first = join(&["/c/sandbox-tools/rg", "/usr/bin"]);
        assert_eq!(path_with_last(Some(&first), dir).unwrap(), first);
        assert_eq!(path_with_last(None, dir).unwrap(), "/c/sandbox-tools/rg");
    }
}
