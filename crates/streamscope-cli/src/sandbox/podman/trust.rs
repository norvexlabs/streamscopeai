//! The container's trust in the certificate authorities this machine
//! trusts: the host store baked into the agent layer at prepare (the CAs the
//! image lacks, added with the image's own CA tool, else appended to its
//! bundle files; `/etc/ssai/ca.pem` always), a run's extra CAs installed into
//! the container's store by init ([`install_cas`]), and the containers an
//! engine inside creates given the same CAs, written into their root by the
//! `runc` wrapper ([`runc_main`]).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// The merged bundle the layer bakes: the image's roots and the host's CAs.
pub const BAKED_CA: &str = "/etc/ssai/ca.pem";
/// The baked bundle and a run's extra CAs, written by init when the run has
/// any: what the store-replacing variables name when init could not install
/// them into the store.
pub const RUN_CA: &str = "/etc/ssai/ca-run.pem";
/// Every CA this machine's store held when the layer was built — those the
/// image already had included: what the `runc` wrapper gives a container the
/// engine creates, whose own store is another image's.
pub const ADDED_CA: &str = "/etc/ssai/added.pem";
/// Those and every CA of the run, written by init when the run has any: what
/// the `runc` wrapper gives a container the engine creates.
pub const RUN_ADDED_CA: &str = "/etc/ssai/run-added.pem";
/// The folders a distribution's CA tool reads one certificate per file from
/// (Debian, Ubuntu and Alpine; RHEL and Fedora; openSUSE): a certificate there
/// survives the tool regenerating the bundle files.
pub const ANCHOR_DIRS: [&str; 3] = ["/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/pki/trust/anchors"];
/// The label naming the digest of the host store a layer was built with.
pub const HOST_CA_LABEL: &str = "ai.streamscope.sandbox-host-ca";
/// That label on a layer that baked no store (an image with no shell): a run
/// then adds every one of its CAs, and says nothing about a changed store.
pub const UNBAKED: &str = "unbaked";

/// The bundle files distributions keep, in the order a reader looks for
/// them: the layer appends to each that exists when the image has no CA tool,
/// and init and the `runc` wrapper append what each lacks.
pub const BUNDLE_PATHS: [&str; 7] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/var/lib/ca-certificates/ca-bundle.pem",
];

/// Where the layer's build finds the CAs to add: `ssai-<n>.crt`, one
/// certificate each, and `missing.pem`, all of them (possibly none); and
/// `host.pem`, every CA of this machine's store, for [`ADDED_CA`].
pub const CA_CONTEXT: &str = "ssai-ca";
const CA_STAGE: &str = "/tmp/ssai-ca";

/// The layer's CA step, as root: the CAs the image lacks dropped into its
/// CA tool's anchors folder and the tool run (RHEL's `update-ca-trust`,
/// openSUSE's then Debian's and Alpine's `update-ca-certificates`), which
/// regenerates every bundle the distribution keeps; checked in the first
/// bundle found. Without a tool, or when it failed, they are appended to
/// every bundle file that exists (each real file once) — lost at the next run
/// of a CA tool installed later. `/etc/ssai/ca.pem` is the first bundle
/// afterwards — or, in an image with none, the CAs alone; [`ADDED_CA`] every
/// CA of this machine's store. Fails open (no `set -e`): an image missing a
/// tool the step uses still gets its layer, and a bundle file is rewritten
/// only from a copy written whole.
pub fn ca_step() -> String {
    let bundles = BUNDLE_PATHS.join(" ");
    format!(
        "COPY {CA_CONTEXT}/ {CA_STAGE}/\n\
         RUN d={CA_STAGE}; mkdir -p /etc/ssai; bundles=\"{bundles}\"; \
         first() {{ for b in $bundles; do if [ -s \"$b\" ]; then readlink -f \"$b\"; return 0; fi; done; return 1; }}; \
         if ls \"$d\"/ssai-*.crt >/dev/null 2>&1; then \
           ok=; \
           if command -v update-ca-trust >/dev/null 2>&1 && [ -d /etc/pki/ca-trust/source/anchors ]; then \
             cp \"$d\"/ssai-*.crt /etc/pki/ca-trust/source/anchors/ && update-ca-trust && ok=1 || true; \
           elif command -v update-ca-certificates >/dev/null 2>&1 && [ -d /etc/pki/trust/anchors ]; then \
             cp \"$d\"/ssai-*.crt /etc/pki/trust/anchors/ && update-ca-certificates && ok=1 || true; \
           elif command -v update-ca-certificates >/dev/null 2>&1; then \
             mkdir -p /usr/local/share/ca-certificates && cp \"$d\"/ssai-*.crt /usr/local/share/ca-certificates/ && update-ca-certificates && ok=1 || true; \
           fi; \
           if [ -n \"$ok\" ]; then f=$(first) && grep -qF \"$(sed -n 2p \"$d/ssai-0.crt\")\" \"$f\" || ok=; fi; \
           if [ -z \"$ok\" ]; then \
             seen=; \
             for b in $bundles; do \
               [ -e \"$b\" ] || continue; r=$(readlink -f \"$b\"); \
               case \" $seen \" in *\" $r \"*) continue;; esac; seen=\"$seen $r\"; \
               {{ cat \"$r\"; echo; cat \"$d/missing.pem\"; }} > \"$r.ssai\" && cat \"$r.ssai\" > \"$r\"; rm -f \"$r.ssai\"; \
             done; \
           fi; \
         fi; \
         if f=$(first); then cp \"$f\" {BAKED_CA}; else cp \"$d/missing.pem\" {BAKED_CA}; fi; \
         cp \"$d/host.pem\" {ADDED_CA}; chmod 644 {BAKED_CA} {ADDED_CA}; rm -rf \"$d\"\n"
    )
}

/// The PEM certificate blocks of `pem`, each from its BEGIN line to its END
/// line.
pub fn pem_certs(pem: &str) -> Vec<&str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start..];
        let Some(end) = after.find(END) else { break };
        out.push(&after[..end + END.len()]);
        rest = &after[end + END.len()..];
    }
    out
}

/// A certificate's identity: its base64 body, whitespace removed (two
/// bundles may wrap it differently).
fn body(block: &str) -> String {
    block.lines().filter(|l| !l.starts_with("-----")).flat_map(|l| l.chars().filter(|c| !c.is_whitespace())).collect()
}

/// The certificates of `certs` that `store` lacks, each once, in order.
pub fn certs_missing<'a>(certs: &'a str, store: &str) -> Vec<&'a str> {
    let mut have: std::collections::HashSet<String> = pem_certs(store).into_iter().map(body).collect();
    pem_certs(certs).into_iter().filter(|c| have.insert(body(c))).collect()
}

/// The CA step's context folder for `missing` (from [`certs_missing`]),
/// written into `context`: one certificate per file, and all of them; and
/// `host`, every CA of this machine's store.
pub fn write_ca_context(context: &Path, missing: &[&str], host: &[&str]) -> Result<()> {
    let dir = context.join(CA_CONTEXT);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let mut all = String::new();
    for (i, cert) in missing.iter().enumerate() {
        std::fs::write(dir.join(format!("ssai-{i}.crt")), format!("{cert}\n")).context("write a CA for the build")?;
        all.push_str(cert);
        all.push('\n');
    }
    std::fs::write(dir.join("missing.pem"), all).context("write the CAs for the build")?;
    let host: String = host.iter().map(|c| format!("{c}\n")).collect();
    std::fs::write(dir.join("host.pem"), host).context("write this machine's CAs for the build")
}

/// The digest a layer's [`HOST_CA_LABEL`] carries: of the host store's
/// certificates as read now (`none` without one).
pub fn host_store_digest(pem: Option<&[u8]>) -> String {
    match pem.map(String::from_utf8_lossy) {
        Some(text) if !pem_certs(&text).is_empty() => {
            let mut h = Sha256::new();
            for cert in pem_certs(&text) {
                h.update(body(cert).as_bytes());
                h.update([0]);
            }
            hex::encode(&h.finalize()[..16])
        }
        _ => "none".to_string(),
    }
}

/// What a run says when the layer's host store (`label`) is not the one this
/// machine has now (`now`): the layer is used as it was built — it still
/// trusts what it trusted — and `ssai sandbox prepare` bakes the new one.
/// Nothing for a layer without the label.
pub fn host_store_note(label: &str, now: &str, command: &str) -> Option<String> {
    let label = label.trim();
    if label.is_empty() || label == "<no value>" || label == UNBAKED || label == now {
        return None;
    }
    Some(format!(
        "ssai: your machine's certificate authorities changed since the sandbox's image was prepared — the container \
         trusts the ones it was built with; run `ssai sandbox prepare {command}` to give it the new ones"
    ))
}

/// The certificates of a run's bundle (`--ca-file`, a captured gateway CA)
/// that the host store (`host`) lacks: what the layer did not bake.
pub fn run_extras(bundle: &[u8], host: Option<&[u8]>) -> String {
    let bundle = String::from_utf8_lossy(bundle);
    let host = host.map(String::from_utf8_lossy).unwrap_or_default();
    certs_missing(&bundle, &host).iter().map(|c| format!("{c}\n")).collect()
}

/// The largest CA file a run reads.
const MAX_CA_BYTES: u64 = 4 << 20;

/// A CA file's bytes: a regular file of at most [`MAX_CA_BYTES`], read
/// without blocking on a FIFO or a device; `None` otherwise.
pub fn read_pem_capped(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CA_BYTES {
        return None;
    }
    let mut out = Vec::new();
    file.take(MAX_CA_BYTES).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The store-replacing variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
/// `CURL_CA_BUNDLE`) set on `bundle`: each that neither the run's own
/// variables (`run`) nor the image's (`image`) name. Only a fallback: the
/// store itself holds the CAs whenever init could put them there.
pub fn replacing_ca_vars(run: &[(String, String)], image: &dyn Fn(&str) -> Option<String>, bundle: &str) -> Vec<(String, String)> {
    let set = |k: &str| {
        run.iter().rev().find(|(e, _)| e == k).map(|(_, v)| v.clone()).or_else(|| image(k)).is_some_and(|v| !v.is_empty())
    };
    ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"]
        .into_iter()
        .filter(|k| !set(k))
        .map(|k| (k.to_string(), bundle.to_string()))
        .collect()
}

/// Where [`install_cas`] put the certificates.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Installed {
    /// Anchor folders written (each survives a regeneration).
    pub anchors: usize,
    /// Bundle files that now hold every certificate.
    pub bundles: usize,
}

/// Install the certificates of `certs` into the CA store of the root `root`
/// (`/`, or a container's root before it starts): one file per certificate,
/// named by its digest, in each anchor folder that exists ([`ANCHOR_DIRS`]),
/// and those a bundle file lacks appended to each that exists
/// ([`BUNDLE_PATHS`], each real file once) — the image's own certificates
/// kept. Paths are resolved inside `root`, its links included; nothing is
/// written at or under one of `mounts` (the container's own mounts) nor
/// through a link at the last component. Never creates a folder.
pub fn install_cas(root: &Path, certs: &str, mounts: &[String]) -> Result<Installed> {
    let certs = pem_certs(certs);
    let mut done = Installed::default();
    if certs.is_empty() {
        return Ok(done);
    }
    let covered = |path: &str| {
        mounts.iter().any(|d| {
            let d = d.trim_end_matches('/');
            d.is_empty() || path == d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/'))
        })
    };
    let reach = |path: &str| -> Option<PathBuf> {
        if covered(path) {
            return None;
        }
        let inside = resolve_in_root(root, path, 0)?;
        let shown = format!("/{}", inside.display());
        (!covered(&shown)).then(|| root.join(inside))
    };
    for dir in ANCHOR_DIRS {
        let Some(real) = reach(dir).filter(|r| r.is_dir()) else { continue };
        for cert in &certs {
            let name = format!("ssai-{}.crt", &hex::encode(Sha256::digest(body(cert).as_bytes()))[..16]);
            match open_no_follow(&real.join(name), true) {
                Ok(mut f) => std::io::Write::write_all(&mut f, format!("{cert}\n").as_bytes()).context("write a CA")?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("write into {}", real.display())),
            }
        }
        done.anchors += 1;
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    for path in BUNDLE_PATHS {
        let Some(real) = reach(path).filter(|r| r.is_file()) else { continue };
        if seen.contains(&real) {
            continue;
        }
        seen.push(real.clone());
        let text = std::fs::read_to_string(&real).with_context(|| format!("read {}", real.display()))?;
        let joined: String = certs.iter().map(|c| format!("{c}\n")).collect();
        let missing = certs_missing(&joined, &text);
        if !missing.is_empty() {
            let mut add = if text.is_empty() || text.ends_with('\n') { String::new() } else { "\n".to_string() };
            for c in missing {
                add.push_str(c);
                add.push('\n');
            }
            let mut f = open_no_follow(&real, false).with_context(|| format!("open {}", real.display()))?;
            std::io::Write::write_all(&mut f, add.as_bytes()).with_context(|| format!("append to {}", real.display()))?;
        }
        done.bundles += 1;
    }
    Ok(done)
}

/// `path` opened to write — created new (`create`), else appended to —
/// never through a link at its last component.
fn open_no_follow(path: &Path, create: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    if create {
        o.write(true).create_new(true).mode(0o644);
    } else {
        o.append(true);
    }
    o.custom_flags(libc::O_NOFOLLOW).open(path)
}

/// Init's half, as root in the container: the run's CAs (`extras`, a file in
/// the run dir) that the image's store lacks — read against the bundle the
/// layer baked ([`BAKED_CA`]), else the image's first bundle file — added to
/// that store ([`install_cas`]: one file per CA in each anchor folder, and
/// appended to each bundle file, never under one of the container's mounts),
/// and [`RUN_ADDED_CA`] and [`RUN_CA`] written. The image's CA tool is never
/// run: it rewrites its bundle files wherever they are, a mount included.
/// True when the run falls back on the store-replacing variables naming
/// [`RUN_CA`]: no bundle file holds the CAs, and [`RUN_CA`] — the store's
/// roots and the CAs — was written. Never an error: what fails is said, and
/// the run starts with what could be done.
pub fn install_run_extras(extras: &Path) -> bool {
    let candidates = match std::fs::read_to_string(extras) {
        Ok(text) => text,
        Err(e) => {
            crate::say!(warn, "the run's certificate authorities are not read ({}: {e})", extras.display());
            return false;
        }
    };
    let roots = std::iter::once(BAKED_CA).chain(BUNDLE_PATHS).find_map(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    let extra: String = certs_missing(&candidates, &roots).iter().map(|c| format!("{c}\n")).collect();
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").map(|m| mount_points(&m)).unwrap_or_default();
    if let Err(e) = install_cas(Path::new("/"), &extra, &mounts) {
        crate::say!(warn, "the run's certificate authorities are not added to the container's store ({e:#})");
    }
    let held = BUNDLE_PATHS.iter().any(|p| {
        std::fs::read_to_string(p).is_ok_and(|text| certs_missing(&extra, &text).is_empty())
    });
    let added = std::fs::read_to_string(ADDED_CA).unwrap_or_default();
    // The engine's containers get every CA of the run, the ones this image
    // already had included: theirs is another image's store.
    let all: String = certs_missing(&candidates, &added).iter().map(|c| format!("{c}\n")).collect();
    let written = write_run_bundles(Path::new("/etc/ssai"), &roots, &added, &extra, &all);
    if let Err(e) = &written {
        crate::say!(warn, "the run's certificate authorities are not written for the engine's containers ({e:#})");
    }
    !held && written.is_ok()
}

/// [`RUN_ADDED_CA`] (`added` and `all`) and [`RUN_CA`] (`roots` and `extra`)
/// written into `dir`, created when missing, each readable by all.
fn write_run_bundles(dir: &Path, roots: &str, added: &str, extra: &str, all: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let joined = |base: &str, more: &str| {
        let mut out = base.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(more);
        out
    };
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    for (name, text) in [(RUN_ADDED_CA, joined(added, all)), (RUN_CA, joined(roots, extra))] {
        let path = dir.join(Path::new(name).file_name().context("a bundle's name")?);
        std::fs::write(&path, text).with_context(|| format!("write {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).with_context(|| format!("chmod {}", path.display()))?;
    }
    Ok(())
}

/// The mount points of a `/proc/self/mountinfo` (`text`), its octal escapes
/// decoded, the root left out (the container's own, where the CAs go).
pub fn mount_points(text: &str) -> Vec<String> {
    let decode = |field: &str| {
        let bytes = field.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\'
                && i + 3 < bytes.len()
                && let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 4]).ok().and_then(|o| u8::from_str_radix(o, 8).ok())
            {
                out.push(b);
                i += 4;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.lines().filter_map(|l| l.split(' ').nth(4)).map(decode).filter(|p| p != "/").collect()
}

/// Where init puts the `runc` the engine finds first on its `PATH`: a link to
/// this binary, which runs [`runc_main`] when started by that name.
pub const RUNC_DIR: &str = "/etc/ssai/runc";

/// The engine's `runc` (dockerd, through containerd's shim, and BuildKit,
/// each looking it up on `PATH`), with `args` as given: for a `create` (a
/// container the engine runs — `docker run`, a compose service, a
/// Testcontainers container, a kind node), the CAs the sandbox added
/// ([`RUN_ADDED_CA`], else [`ADDED_CA`]) are first written into the
/// container's root ([`install_cas`]); BuildKit's `run` (a build step) is
/// left as it is, or the write would be part of the image built, and so is a
/// BuildKit step containerd creates ([`is_build_step`]). The classic
/// builder's steps are `create`s like any container's and get them. Fails open
/// and says nothing: whatever goes wrong, the real `runc` — the next one on
/// `PATH` — runs unchanged, and its output is the only output.
pub fn runc_main(args: &[std::ffi::OsString]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    if let Some(bundle) = create_bundle(args) {
        let _ = add_to_container(&bundle);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let real = next_runc(&path, Path::new(RUNC_DIR)).context("no runc on the engine's PATH")?;
    let err = std::process::Command::new(&real).arg0("runc").args(args).exec();
    Err(err).with_context(|| format!("run {}", real.display()))
}

/// The first `runc` on `path` outside the wrapper's own folder `own`.
pub fn next_runc(path: &std::ffi::OsStr, own: &Path) -> Option<PathBuf> {
    let own = std::fs::canonicalize(own).unwrap_or_else(|_| own.to_path_buf());
    std::env::split_paths(path)
        .filter(|d| !d.as_os_str().is_empty() && std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()) != own)
        .map(|d| d.join("runc"))
        .find(|r| r.is_file())
}

fn add_to_container(bundle: &Path) -> Result<()> {
    let certs = std::fs::read_to_string(RUN_ADDED_CA).or_else(|_| std::fs::read_to_string(ADDED_CA)).unwrap_or_default();
    add_certs(bundle, &certs)
}

/// `certs` written into the root of the container whose OCI bundle is `bundle`.
fn add_certs(bundle: &Path, certs: &str) -> Result<()> {
    if pem_certs(certs).is_empty() {
        return Ok(());
    }
    let config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(bundle.join("config.json")).context("read the container's config")?)?;
    if is_build_step(&config) {
        return Ok(());
    }
    let Some((root, mounts)) = container_root(&config, bundle) else { return Ok(()) };
    install_cas(&root, certs, &mounts).map(|_| ())
}

/// BuildKit's own host name for a build step's container, whichever worker
/// starts it — its runc executor (`runc run`) or, with the engine's
/// containerd image store, containerd (`runc create`).
const BUILDKIT_HOSTNAME: &str = "buildkitsandbox";

/// True for a BuildKit build step (by its host name): what it writes is
/// committed into the image built, so it is given nothing.
pub fn is_build_step(config: &serde_json::Value) -> bool {
    config.get("hostname").and_then(|h| h.as_str()) == Some(BUILDKIT_HOSTNAME)
}

/// The root a container's OCI `config` (in `bundle`) starts from, and its
/// mounts' destinations; `None` for a read-only root or none.
pub fn container_root(config: &serde_json::Value, bundle: &Path) -> Option<(PathBuf, Vec<String>)> {
    let root = config.get("root")?;
    if root.get("readonly").and_then(|r| r.as_bool()) == Some(true) {
        return None;
    }
    let path = Path::new(root.get("path")?.as_str()?);
    let path = if path.is_absolute() { path.to_path_buf() } else { bundle.join(path) };
    let mounts = config
        .get("mounts")
        .and_then(|m| m.as_array())
        .map(|m| m.iter().filter_map(|m| m.get("destination")?.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    Some((path, mounts))
}

/// The bundle folder of a runc `create`: `--bundle`/`-b` after the command,
/// else the working directory. Global options before the command are skipped
/// with their values; any other command is `None`.
pub fn create_bundle(args: &[std::ffi::OsString]) -> Option<PathBuf> {
    const VALUED: [&str; 4] = ["--root", "--log", "--log-format", "--criu"];
    let args: Vec<&str> = args.iter().map(|a| a.to_str()).collect::<Option<_>>()?;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if VALUED.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        if a != "create" {
            return None;
        }
        let rest = &args[i + 1..];
        for (j, b) in rest.iter().enumerate() {
            if *b == "--bundle" || *b == "-b" {
                return rest.get(j + 1).map(PathBuf::from);
            }
            if let Some(v) = b.strip_prefix("--bundle=").or_else(|| b.strip_prefix("-b=")) {
                return Some(PathBuf::from(v));
            }
        }
        return std::env::current_dir().ok();
    }
    None
}

/// `path` (absolute, in the root `root`) resolved inside that root: each
/// link followed as the root would (an absolute one from the root, `..`
/// never above it), the result relative to the root; `None` when a component
/// is missing or the links loop.
fn resolve_in_root(root: &Path, path: &str, depth: u32) -> Option<PathBuf> {
    if depth > 16 {
        return None;
    }
    let mut at = PathBuf::new();
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(part);
        match std::fs::symlink_metadata(root.join(&next)) {
            Ok(m) if m.file_type().is_symlink() => {
                let target = std::fs::read_link(root.join(&next)).ok()?;
                let target = target.to_string_lossy();
                let base = if target.starts_with('/') { String::new() } else { format!("/{}", at.to_string_lossy()) };
                let rest = parts[i + 1..].join("/");
                return resolve_in_root(root, &format!("{base}/{target}/{rest}"), depth + 1);
            }
            Ok(_) => at = next,
            Err(_) => return None,
        }
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----";
    const B: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----";

    fn temp(what: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ssai-{what}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn only_the_certificates_the_image_lacks_are_added_each_once() {
        let host = format!("# a comment\n{A}\n{B}\n{B}\n");
        // The image holds A wrapped differently: the same certificate.
        let image = "-----BEGIN CERTIFICATE-----\nAAAABBBB\n-----END CERTIFICATE-----\n";
        assert_eq!(certs_missing(&host, image), [B]);
        assert_eq!(certs_missing(&host, ""), [A, B], "an image without a store lacks them all");
        assert!(certs_missing(&host, &host).is_empty());
        assert!(certs_missing("not a certificate", "").is_empty());
        // One file per certificate, and all of them, for the build.
        let dir = temp("ca-ctx");
        write_ca_context(&dir, &[A, B], &[A, B]).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("ssai-ca/ssai-0.crt")).unwrap(), format!("{A}\n"));
        assert_eq!(std::fs::read_to_string(dir.join("ssai-ca/ssai-1.crt")).unwrap(), format!("{B}\n"));
        assert_eq!(std::fs::read_to_string(dir.join("ssai-ca/missing.pem")).unwrap(), format!("{A}\n{B}\n"));
        assert_eq!(std::fs::read_to_string(dir.join("ssai-ca/host.pem")).unwrap(), format!("{A}\n{B}\n"), "every CA of this machine");
        write_ca_context(&dir, &[], &[]).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ca_file_is_read_only_when_a_regular_file_within_the_cap() {
        let dir = temp("ca-read");
        std::fs::write(dir.join("ok.pem"), A).unwrap();
        assert_eq!(read_pem_capped(&dir.join("ok.pem")).as_deref(), Some(A.as_bytes()), "the positive control");
        assert_eq!(read_pem_capped(Path::new("/dev/zero")), None, "a device is never read");
        assert_eq!(read_pem_capped(&dir), None, "nor a folder");
        let big = std::fs::File::create(dir.join("big.pem")).unwrap();
        big.set_len(MAX_CA_BYTES + 1).unwrap();
        assert_eq!(read_pem_capped(&dir.join("big.pem")), None, "nor one over the cap");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_mount_points_are_read_from_mountinfo_without_the_root() {
        let info = "21 1 0:20 / / rw - overlay overlay rw\n\
                    22 21 0:21 / /proc rw - proc proc rw\n\
                    23 21 8:1 /home/dev/certs /usr/local/share/ca-certificates ro - ext4 /dev/sda1 rw\n\
                    24 21 8:1 /x /etc/my\\040certs rw - ext4 /dev/sda1 rw\n";
        assert_eq!(mount_points(info), ["/proc", "/usr/local/share/ca-certificates", "/etc/my certs"]);
        // Each is kept out of the install: the positive control is the root's own folder.
        let root = temp("mounted");
        for d in ["usr/local/share/ca-certificates", "etc/pki/trust/anchors"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let done = install_cas(&root, A, &mount_points(info)).unwrap();
        assert_eq!(done.anchors, 1, "the root's own folder only");
        assert_eq!(std::fs::read_dir(root.join("usr/local/share/ca-certificates")).unwrap().count(), 0, "the mount untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_run_bundles_are_written_into_a_folder_created_for_them_and_hold_the_stores_roots() {
        let base = temp("run-bundles");
        let dir = base.join("etc-ssai");
        write_run_bundles(&dir, A, A, B, &format!("{B}\n")).unwrap();
        assert_eq!(pem_certs(&std::fs::read_to_string(dir.join("ca-run.pem")).unwrap()), [A, B], "complete: the roots and the extras");
        assert_eq!(pem_certs(&std::fs::read_to_string(dir.join("run-added.pem")).unwrap()), [A, B], "this machine's and the run's");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_runs_extras_are_what_the_host_store_lacks() {
        assert_eq!(run_extras(format!("{A}\n{B}\n").as_bytes(), Some(format!("{A}\n").as_bytes())), format!("{B}\n"));
        assert_eq!(run_extras(format!("{A}\n").as_bytes(), Some(format!("{A}\n").as_bytes())), "");
        assert_eq!(run_extras(format!("{A}\n").as_bytes(), None), format!("{A}\n"));
    }

    #[test]
    fn the_fallback_variables_name_the_runs_bundle_unless_one_is_set() {
        let kv = |k: &str, v: &str| (k.to_string(), v.to_string());
        let none = |_: &str| None;
        assert_eq!(
            replacing_ca_vars(&[], &none, RUN_CA),
            [kv("SSL_CERT_FILE", RUN_CA), kv("REQUESTS_CA_BUNDLE", RUN_CA), kv("CURL_CA_BUNDLE", RUN_CA)]
        );
        // The run's own (a `-e`, a gateway bundle), and the image's, are kept; an empty one is unset.
        let run = [kv("SSL_CERT_FILE", "/mine.pem"), kv("REQUESTS_CA_BUNDLE", "")];
        let image = |k: &str| (k == "CURL_CA_BUNDLE").then(|| "/image.pem".to_string());
        assert_eq!(replacing_ca_vars(&run, &image, RUN_CA), [kv("REQUESTS_CA_BUNDLE", RUN_CA)]);
    }

    #[test]
    fn the_layer_label_check_warns_on_a_changed_store_and_never_rebuilds() {
        let now = host_store_digest(Some(format!("{A}\n").as_bytes()));
        assert_eq!(host_store_note(&now, &now, "claude"), None, "same store: silent");
        let note = host_store_note(&host_store_digest(None), &now, "claude").expect("a changed store is said");
        assert!(note.contains("`ssai sandbox prepare claude`"), "{note}");
        assert_eq!(host_store_note("<no value>", &now, "claude"), None, "a layer without the label");
        assert_eq!(host_store_note(UNBAKED, &now, "claude"), None, "a layer that baked none");
        // The digest reads certificates, not their wrapping.
        let rewrapped = "-----BEGIN CERTIFICATE-----\nAAAABBBB\n-----END CERTIFICATE-----";
        assert_eq!(host_store_digest(Some(rewrapped.as_bytes())), now);
        assert_ne!(host_store_digest(Some(format!("{A}\n{B}").as_bytes())), now);
        assert_eq!(host_store_digest(Some(b"")), "none");
    }

    #[test]
    fn the_ca_step_uses_the_distributions_tool_then_the_bundle_files_and_always_writes_its_own() {
        let step = ca_step();
        // Fail open: no `set -e`, so an image missing a tool the step uses
        // still gets its layer (the step's last command decides its status).
        assert!(step.starts_with("COPY ssai-ca/ /tmp/ssai-ca/\nRUN d=/tmp/ssai-ca; "), "{step}");
        for tool in [
            "cp \"$d\"/ssai-*.crt /etc/pki/ca-trust/source/anchors/ && update-ca-trust",
            "cp \"$d\"/ssai-*.crt /etc/pki/trust/anchors/ && update-ca-certificates",
            "cp \"$d\"/ssai-*.crt /usr/local/share/ca-certificates/ && update-ca-certificates",
        ] {
            assert!(step.contains(tool), "{tool}: {step}");
        }
        // The tool's result is checked, and the fallback appends to every bundle file there.
        assert!(step.contains("grep -qF \"$(sed -n 2p \"$d/ssai-0.crt\")\" \"$f\" || ok="), "{step}");
        assert!(step.contains("{ cat \"$r\"; echo; cat \"$d/missing.pem\"; } > \"$r.ssai\""), "{step}");
        for path in BUNDLE_PATHS {
            assert!(step.contains(path), "{path}");
        }
        // The baked bundle always, the CAs alone without any image bundle; the CAs added kept.
        assert!(step.contains("if f=$(first); then cp \"$f\" /etc/ssai/ca.pem; else cp \"$d/missing.pem\" /etc/ssai/ca.pem; fi"), "{step}");
        assert!(step.ends_with("cp \"$d/host.pem\" /etc/ssai/added.pem; chmod 644 /etc/ssai/ca.pem /etc/ssai/added.pem; rm -rf \"$d\"\n"), "{step}");
    }

    /// The step's shell, run against a fake image root: the fallback
    /// appends to each real bundle file once, and the baked bundle follows.
    #[test]
    fn the_ca_steps_fallback_appends_to_each_bundle_file_once() {
        let base = temp("trust-step");
        let (root, stage, etc) = (base.join("root"), base.join("stage"), base.join("etc-ssai"));
        std::fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
        std::fs::write(root.join("etc/ssl/certs/ca-certificates.crt"), format!("{A}\n")).unwrap();
        std::os::unix::fs::symlink(root.join("etc/ssl/certs/ca-certificates.crt"), root.join("etc/ssl/cert.pem")).unwrap();
        write_ca_context(&stage, &[B], &[A, B]).unwrap();
        // The step with its paths moved under the fake root, and no CA tool on PATH.
        let mut script = ca_step().lines().nth(1).unwrap().trim_start_matches("RUN ").to_string();
        script = script.replace("/tmp/ssai-ca", &stage.join("ssai-ca").to_string_lossy()).replace("/etc/ssai", &etc.to_string_lossy());
        for p in BUNDLE_PATHS {
            script = script.replace(p, &format!("{}{p}", root.display()));
        }
        std::fs::create_dir_all(&etc).unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(&script).env("PATH", "/usr/bin:/bin").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let bundle = std::fs::read_to_string(root.join("etc/ssl/certs/ca-certificates.crt")).unwrap();
        assert_eq!(pem_certs(&bundle), [A, B], "appended once, through the link too: {bundle}");
        assert_eq!(std::fs::read_to_string(etc.join("ca.pem")).unwrap(), bundle);
        assert_eq!(std::fs::read_to_string(etc.join("added.pem")).unwrap(), format!("{A}\n{B}\n"), "every CA of this machine, the image's own A included");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn only_a_runc_create_names_its_bundle() {
        let v = |s: &str| s.split(' ').map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(
            create_bundle(&v("--root /r --log /l.json --log-format json create --bundle /b --pid-file /p id")),
            Some(PathBuf::from("/b"))
        );
        assert_eq!(create_bundle(&v("--systemd-cgroup create -b /c id")), Some(PathBuf::from("/c")));
        assert_eq!(create_bundle(&v("create --bundle=/d id")), Some(PathBuf::from("/d")));
        // A build step (BuildKit's `run`) and every other command pass as they are.
        for other in [
            "--log /l --log-format json run --bundle /k --keep id",
            "--version",
            "features",
            "--root /r start id",
            "--root create delete id",
            "--log /l --log-format json delete id",
        ] {
            assert_eq!(create_bundle(&v(other)), None, "{other}");
        }
    }

    #[test]
    fn the_real_runc_is_the_next_on_path_never_the_wrappers_own() {
        let base = temp("runc-path");
        let (own, real, empty) = (base.join("own"), base.join("real"), base.join("empty"));
        for d in [&own, &real, &empty] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(own.join("runc"), "").unwrap();
        std::fs::write(real.join("runc"), "").unwrap();
        let path = std::env::join_paths([&own, &empty, &real]).unwrap();
        assert_eq!(next_runc(&path, &own), Some(real.join("runc")));
        assert_eq!(next_runc(&std::env::join_paths([&own]).unwrap(), &own), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_containers_root_is_read_from_its_config_and_a_read_only_one_is_skipped() {
        let config = serde_json::json!({"root": {"path": "rootfs"}, "mounts": [{"destination": "/proc"}, {"destination": "/etc/ssl/certs"}]});
        assert_eq!(
            container_root(&config, Path::new("/b")),
            Some((PathBuf::from("/b/rootfs"), vec!["/proc".to_string(), "/etc/ssl/certs".to_string()]))
        );
        assert_eq!(container_root(&serde_json::json!({"root": {"path": "/abs"}}), Path::new("/b")).unwrap().0, PathBuf::from("/abs"));
        assert_eq!(container_root(&serde_json::json!({"root": {"path": "rootfs", "readonly": true}}), Path::new("/b")), None);
        assert_eq!(container_root(&serde_json::json!({}), Path::new("/b")), None);
    }

    /// An Alpine-like root (`cert.pem` an absolute link) and a RHEL-like one:
    /// the CAs land in the root's own files, never this machine's, the
    /// image's own kept, once however often it runs; an anchor folder that
    /// exists gets them, one that does not is not created; nothing under a
    /// mount of the container's.
    #[test]
    fn the_cas_are_written_into_the_containers_root_once_and_never_outside_it() {
        let root = temp("root");
        std::fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
        std::fs::write(root.join("etc/ssl/certs/ca-certificates.crt"), A).unwrap();
        std::os::unix::fs::symlink("/etc/ssl/certs/ca-certificates.crt", root.join("etc/ssl/cert.pem")).unwrap();
        std::fs::create_dir_all(root.join("usr/local/share/ca-certificates")).unwrap();
        // RHEL's: the bundle a link to the extracted one, relative.
        std::fs::create_dir_all(root.join("etc/pki/tls/certs")).unwrap();
        std::fs::create_dir_all(root.join("etc/pki/ca-trust/extracted/pem")).unwrap();
        std::fs::write(root.join("etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"), "").unwrap();
        std::os::unix::fs::symlink("../../ca-trust/extracted/pem/tls-ca-bundle.pem", root.join("etc/pki/tls/certs/ca-bundle.crt")).unwrap();
        // A link out of the root lands inside it, where nothing is.
        std::os::unix::fs::symlink("/proc/self/status", root.join("etc/ssl/ca-bundle.pem")).unwrap();
        let certs = format!("{A}\n{B}\n");
        let done = install_cas(&root, &certs, &["/proc".into()]).unwrap();
        assert_eq!(done, Installed { anchors: 1, bundles: 2 });
        let deb = std::fs::read_to_string(root.join("etc/ssl/certs/ca-certificates.crt")).unwrap();
        assert_eq!(pem_certs(&deb), [A, B], "the image's own kept, B added once: {deb}");
        assert_eq!(pem_certs(&std::fs::read_to_string(root.join("etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")).unwrap()), [A, B]);
        assert_eq!(std::fs::read_dir(root.join("usr/local/share/ca-certificates")).unwrap().count(), 2);
        assert!(!root.join("etc/pki/trust/anchors").exists(), "no folder created");
        // Idempotent.
        assert_eq!(install_cas(&root, &certs, &[]).unwrap(), Installed { anchors: 1, bundles: 2 });
        assert_eq!(pem_certs(&std::fs::read_to_string(root.join("etc/ssl/certs/ca-certificates.crt")).unwrap()), [A, B]);
        assert_eq!(std::fs::read_dir(root.join("usr/local/share/ca-certificates")).unwrap().count(), 2);
        // Under a mount of the container's (a user's certs volume): left alone.
        let other = temp("root2");
        std::fs::create_dir_all(other.join("etc/ssl/certs")).unwrap();
        std::fs::write(other.join("etc/ssl/certs/ca-certificates.crt"), "").unwrap();
        std::os::unix::fs::symlink("/etc/ssl/certs/ca-certificates.crt", other.join("etc/ssl/cert.pem")).unwrap();
        assert_eq!(install_cas(&other, &certs, &["/etc/ssl/certs/".into()]).unwrap(), Installed::default());
        assert_eq!(std::fs::read_to_string(other.join("etc/ssl/certs/ca-certificates.crt")).unwrap(), "");
        // Nothing to add: nothing touched.
        assert_eq!(install_cas(&other, "", &[]).unwrap(), Installed::default());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other);
    }

    /// A final link is never written through: a bundle file that is a link
    /// leading out of the resolution (it cannot, resolved inside the root)
    /// and an anchor name already a link are both refused, not followed.
    #[test]
    fn a_write_never_follows_a_link_at_its_last_component() {
        let root = temp("nofollow");
        let outside = temp("nofollow-out");
        std::fs::write(outside.join("victim"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), root.join("link")).unwrap();
        assert!(open_no_follow(&root.join("link"), false).is_err());
        assert!(open_no_follow(&root.join("link"), true).is_err());
        assert_eq!(std::fs::read_to_string(outside.join("victim")).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    proptest::proptest! {
        /// The claim: whatever links a container's root holds — absolute,
        /// relative, climbing with `..`, looping — a resolution is relative,
        /// holds no `..`, names no link, and what it names is inside the root.
        /// Not claimed: that it still is when written to (the root is the
        /// engine's, changed only before the container starts), nor that every
        /// path the kernel would resolve inside the root is resolved (a missing
        /// component is `None`).
        #[test]
        fn a_resolution_never_leaves_the_root(
            links in proptest::collection::vec(
                (proptest::sample::select(vec!["a", "b", "a/c", "b/d"]),
                 proptest::sample::select(vec!["/", "..", "../..", "/a", "../b", "/../..", "a", "c/../..", "/etc", "x"])),
                0..6),
            query in proptest::sample::select(vec!["/a", "/b", "/a/c", "/b/d", "/a/c/x", "/b/d/etc", "/../a", "/a/../../b"]),
        ) {
            let base = temp("resolve-prop");
            let root = base.join("root");
            for d in ["a", "b", "x", "etc"] {
                std::fs::create_dir_all(root.join(d)).unwrap();
            }
            std::fs::create_dir_all(base.join("outside")).unwrap();
            for (at, target) in &links {
                let at = root.join(at);
                if std::fs::symlink_metadata(&at).is_err() && at.parent().is_some_and(|p| p.is_dir()) {
                    let _ = std::os::unix::fs::symlink(target, &at);
                }
            }
            if let Some(inside) = resolve_in_root(&root, query, 0) {
                proptest::prop_assert!(inside.is_relative(), "{inside:?}");
                proptest::prop_assert!(!inside.components().any(|c| matches!(c, std::path::Component::ParentDir)), "{inside:?}");
                let mut at = root.clone();
                for c in inside.components() {
                    at.push(c);
                    proptest::prop_assert!(!std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()), "{at:?} is a link");
                }
                let real = std::fs::canonicalize(root.join(&inside)).unwrap();
                proptest::prop_assert!(real.starts_with(std::fs::canonicalize(&root).unwrap()), "{real:?}");
            }
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// Fail open: a container whose config cannot be read is left as it is.
    #[test]
    fn a_config_that_cannot_be_read_changes_nothing() {
        let bundle = temp("bundle");
        std::fs::write(bundle.join("config.json"), "{not json").unwrap();
        assert!(add_certs(&bundle, &format!("{A}\n")).is_err());
        assert_eq!(std::fs::read_to_string(bundle.join("config.json")).unwrap(), "{not json");
        // Positive control: a readable config's root gets them.
        std::fs::create_dir_all(bundle.join("rootfs/etc/ssl/certs")).unwrap();
        std::fs::write(bundle.join("rootfs/etc/ssl/certs/ca-certificates.crt"), "").unwrap();
        std::fs::write(bundle.join("config.json"), r#"{"root": {"path": "rootfs"}, "mounts": []}"#).unwrap();
        // A BuildKit step created through containerd: nothing written.
        std::fs::write(bundle.join("config.json"), r#"{"root": {"path": "rootfs"}, "hostname": "buildkitsandbox", "mounts": []}"#).unwrap();
        add_certs(&bundle, &format!("{A}\n")).unwrap();
        assert_eq!(std::fs::read_to_string(bundle.join("rootfs/etc/ssl/certs/ca-certificates.crt")).unwrap(), "");
        std::fs::write(bundle.join("config.json"), r#"{"root": {"path": "rootfs"}, "hostname": "web", "mounts": []}"#).unwrap();
        add_certs(&bundle, &format!("{A}\n")).unwrap();
        assert_eq!(pem_certs(&std::fs::read_to_string(bundle.join("rootfs/etc/ssl/certs/ca-certificates.crt")).unwrap()), [A]);
        let _ = std::fs::remove_dir_all(&bundle);
    }
}
