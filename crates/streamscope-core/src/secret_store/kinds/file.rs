//! Secrets another program writes to files: a mounted Kubernetes Secret, the agent
//! of a store, External Secrets Operator.
//!
//! `<root>/<path>` is the secret when it is a file, or an item whose fields are its
//! files when it is a directory. The files are read each time, so a change is seen
//! at the next read. What the program does not remove is not seen as deleted. A root
//! with nothing in it is one that was not mounted, and ends no value.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::sync::Semaphore;

use crate::secret_store::backend::{Backend, Content, MAX_VALUE, Outcome, Unavailable, Unusable, Why};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::reference::SecretPath;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    root: PathBuf,
}

/// A mount whose server is gone answers never.
const TIMEOUT: Duration = Duration::from_secs(10);
/// A read that is given up keeps its thread until the system ends it: no more than these.
const AT_ONCE: usize = 64;

struct Files {
    root: PathBuf,
    /// Held by the read of a path until the system ends it. A path that never answers then
    /// has one read at most, and leaves the others to the rest of the store.
    paths: Mutex<HashMap<PathBuf, Weak<Semaphore>>>,
    reads: Arc<Semaphore>,
}

impl Files {
    fn new(root: PathBuf) -> Self {
        Self { root, paths: Mutex::default(), reads: Arc::new(Semaphore::new(AT_ONCE)) }
    }

    fn turn_of(&self, at: &Path) -> Arc<Semaphore> {
        let mut paths = self.paths.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(turn) = paths.get(at).and_then(Weak::upgrade) {
            return turn;
        }
        paths.retain(|_, turn| turn.strong_count() > 0);
        let turn = Arc::new(Semaphore::new(1));
        paths.insert(at.to_path_buf(), Arc::downgrade(&turn));
        turn
    }
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { root } = settings.read()?;
    if !root.is_absolute() {
        return Err("`root` is an absolute path in the container".into());
    }
    // Reading a file costs nothing.
    Ok(Made::new(Files::new(root)).every(Duration::from_secs(30)).at_most(6_000))
}

impl Backend for Files {
    fn check_path(&self, _: &SecretPath) -> Result<(), &'static str> {
        Ok(())
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        async move {
            let (root, at) = (self.root.clone(), self.root.join(path.as_str()));
            let read = async {
                // Its own turn first: who waits for a path takes nothing from the others.
                let turns = (self.turn_of(&at).acquire_owned().await, self.reads.clone().acquire_owned().await);
                tokio::task::spawn_blocking(move || {
                    let _turns = turns;
                    read(&root, &at)
                })
                .await
                .unwrap_or_else(|_| Unavailable::new(Why::Failing, "the read of the file ended").into())
            };
            tokio::time::timeout(TIMEOUT, read)
                .await
                .unwrap_or_else(|_| Unavailable::new(Why::Unreachable, "the files did not answer in time").into())
        }
        .boxed()
    }
}

/// The files were swapped while they were read: what is missing says nothing.
struct Swapped;

/// Read `at`. Kubernetes swaps a whole Secret at once and deletes the files of before,
/// so nothing is called missing before a second look.
fn read(root: &Path, at: &Path) -> Outcome {
    match read_once(root, at, false) {
        Ok(outcome) if outcome != Outcome::NotFound => outcome,
        _ => read_once(root, at, true)
            .unwrap_or_else(|Swapped| Unavailable::new(Why::Failing, "the files changed during the read").into()),
    }
}

/// Read `at`, which must stay under `root` once its links are followed. `again`: a file
/// of an item that the first look missed is a link to nothing.
fn read_once(root: &Path, at: &Path, again: bool) -> Result<Outcome, Swapped> {
    let failed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => Outcome::NotFound,
        std::io::ErrorKind::PermissionDenied => Outcome::Denied,
        _ => Unavailable::new(Why::Failing, e.kind().to_string()).into(),
    };
    // Of a path that was there a moment ago.
    let lost = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => Err(Swapped),
        _ => Ok(failed(e)),
    };
    // A root that is not there is a mount that failed, not a secret that is gone.
    let root = match root.canonicalize() {
        Ok(root) => root,
        Err(e) => return Ok(Unavailable::new(Why::Unreachable, format!("the root: {}", e.kind())).into()),
    };
    match std::fs::read_dir(&root).map(|mut entries| entries.next().is_none()) {
        Ok(false) => {}
        Ok(true) => return Ok(Unavailable::new(Why::Unreachable, "the root is empty").into()),
        // It may be entered and not listed: what is in it can still be read by its name.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(e) => return Ok(Unavailable::new(Why::Unreachable, format!("the root: {}", e.kind())).into()),
    }
    let inside = |path: &Path| path.canonicalize().map(|real| real.starts_with(&root).then_some(real));
    let real = match inside(at) {
        Ok(Some(real)) => real,
        Ok(None) => return Ok(Outcome::Denied),
        Err(e) => return Ok(failed(e)),
    };
    let kind = match std::fs::metadata(&real) {
        Ok(kind) => kind,
        Err(e) => return lost(e),
    };
    // The open of a pipe waits for who writes to it.
    if !kind.is_dir() && !kind.is_file() {
        return Ok(Outcome::Unusable(Unusable::NotText));
    }
    if kind.is_file() {
        return match text(&real) {
            // Emptied by who writes it, most often: looked at again sooner than a value is.
            Ok(Ok(text)) if text.trim().is_empty() => Ok(Outcome::Unusable(Unusable::Empty)),
            Ok(Ok(text)) => Ok(Outcome::Value { content: Content::text(text), version: None }),
            Ok(Err(why)) => Ok(Outcome::Unusable(why)),
            Err(e) => lost(e),
        };
    }
    let mut fields = std::collections::BTreeMap::new();
    let entries = match std::fs::read_dir(&real) {
        Ok(entries) => entries,
        Err(e) => return lost(e),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => return lost(e),
        };
        // `..data` and `..2026_…` are how Kubernetes swaps the files.
        let Ok(name) = entry.file_name().into_string() else { continue };
        if name.starts_with("..") {
            continue;
        }
        let value = match inside(&entry.path()) {
            Ok(Some(file)) => match std::fs::metadata(&file) {
                Ok(kind) if kind.is_file() => text(&file),
                Ok(_) => continue,
                Err(e) => Err(e),
            },
            Ok(None) => continue,
            Err(e) => Err(e),
        };
        match value {
            Ok(Ok(text)) => drop(fields.insert(name, text.into())),
            // A field that cannot be used says nothing about its neighbours.
            Ok(Err(_)) => drop(fields.insert(name, serde_json::Value::Null)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => drop(fields.insert(name, serde_json::Value::Null)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && again => {}
            Err(e) => return lost(e),
        }
    }
    Ok(if fields.is_empty() { Outcome::NotFound } else { Outcome::Value { content: Content::Fields(fields), version: None } })
}

/// A file's text without the line end that an editor or an agent adds.
fn text(file: &Path) -> std::io::Result<Result<String, Unusable>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    // One more than is used, and the line end.
    std::fs::File::open(file)?.take(MAX_VALUE as u64 + 3).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_VALUE + 2 {
        return Ok(Err(Unusable::TooLarge));
    }
    Ok(match String::from_utf8(bytes) {
        Ok(text) => Ok(text.trim_suffix('\n').trim_suffix('\r').to_string()),
        Err(_) => Err(Unusable::NotText),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn read_at(files: &Files, path: &str) -> Outcome {
        read(&files.root, &files.root.join(SecretPath::parse(path).unwrap().as_str()))
    }

    fn credential(outcome: Outcome, field: Option<&str>) -> Result<String, String> {
        match outcome {
            Outcome::Value { content, .. } => content.credential(field).map(|v| v.to_string()).map_err(|e| format!("{e:?}")),
            other => Err(format!("{other:?}")),
        }
    }

    #[test]
    fn a_mounted_secret_is_an_item_and_a_swap_is_seen() {
        let dir = std::env::temp_dir().join(format!("secret-files-{}", uuid::Uuid::new_v4()));
        let mount = dir.join("root/openai");
        std::fs::create_dir_all(mount.join("..1")).unwrap();
        std::fs::create_dir_all(mount.join("..2")).unwrap();
        std::fs::write(mount.join("..1/key"), "old\n").unwrap();
        std::fs::write(mount.join("..2/key"), "new\r\n").unwrap();
        symlink("..1", mount.join("..data")).unwrap();
        symlink("..data/key", mount.join("key")).unwrap();
        std::fs::write(dir.join("root/plain"), "sk").unwrap();
        std::fs::write(dir.join("root/openai/bin"), [0xff, 0xfe]).unwrap();
        std::fs::write(dir.join("outside"), "not yours").unwrap();
        symlink(dir.join("outside"), dir.join("root/escape")).unwrap();
        std::fs::create_dir_all(dir.join("root/empty")).unwrap();
        let files = Files::new(dir.join("root"));

        assert_eq!(credential(read_at(&files, "openai"), Some("key")), Ok("old".into()));
        std::fs::remove_file(mount.join("..data")).unwrap();
        symlink("..2", mount.join("..data")).unwrap();
        assert_eq!(credential(read_at(&files, "openai"), Some("key")), Ok("new".into()));
        assert_eq!(credential(read_at(&files, "openai/key"), None), Ok("new".into()));
        assert_eq!(credential(read_at(&files, "plain"), None), Ok("sk".into()));

        assert_eq!(credential(read_at(&files, "openai"), None), Err("FieldNeeded".into()));
        assert_eq!(credential(read_at(&files, "openai"), Some("bin")), Err("FieldNotText".into()));
        assert_eq!(credential(read_at(&files, "openai"), Some("..data")), Err("NoSuchField".into()));
        assert_eq!(read_at(&files, "escape"), Outcome::Denied);
        for absent in ["gone", "plain/key", "empty"] {
            assert_eq!(read_at(&files, absent), Outcome::NotFound, "{absent}");
        }
        std::fs::write(dir.join("root/long"), "a".repeat(MAX_VALUE + 3)).unwrap();
        assert_eq!(read_at(&files, "long"), Outcome::Unusable(Unusable::TooLarge));
        // A link to nothing takes no neighbour with it.
        symlink("nowhere", mount.join("dangling")).unwrap();
        assert_eq!(credential(read_at(&files, "openai"), Some("key")), Ok("new".into()));
        assert_eq!(credential(read_at(&files, "openai"), Some("dangling")), Err("NoSuchField".into()));
        // Nor does one that the gateway may not read. Root reads every file.
        let closed = mount.join("closed");
        std::fs::write(&closed, "sk").unwrap();
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        if std::fs::File::open(&closed).is_err() {
            assert_eq!(credential(read_at(&files, "openai"), Some("key")), Ok("new".into()));
            assert_eq!(credential(read_at(&files, "openai"), Some("closed")), Err("FieldNotText".into()));
            assert_eq!(read_at(&files, "openai/closed"), Outcome::Denied);
        }
        std::fs::write(dir.join("root/blank"), " \n").unwrap();
        assert_eq!(read_at(&files, "blank"), Outcome::Unusable(Unusable::Empty));
        // The open of a socket or a pipe is not tried.
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("root/agent")).unwrap();
        assert_eq!(read_at(&files, "agent"), Outcome::Unusable(Unusable::NotText));
        let set_mode = |mode| std::fs::set_permissions(dir.join("root"), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        set_mode(0o311);
        assert_eq!(credential(read_at(&files, "plain"), None), Ok("sk".into()), "a root that may be entered and not listed");
        assert_eq!(read_at(&files, "gone"), Outcome::NotFound);
        set_mode(0o755);
        // A mount that is not there, is a file or holds nothing is no answer about the secret.
        for root in ["no-mount", "outside", "root/empty"] {
            let files = Files::new(dir.join(root));
            assert!(matches!(read_at(&files, "plain"), Outcome::Unavailable(_)), "{root}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// As kubelet does it: the new directory, the link renamed over, the old one deleted.
    #[test]
    fn a_secret_swapped_while_it_is_read_is_never_gone() {
        let dir = std::env::temp_dir().join(format!("secret-swap-{}", uuid::Uuid::new_v4()));
        let mount = dir.join("openai");
        std::fs::create_dir_all(&mount).unwrap();
        let swap = |turn: usize| {
            std::fs::create_dir(mount.join(format!("..{turn}"))).unwrap();
            std::fs::write(mount.join(format!("..{turn}/key")), "sk").unwrap();
            symlink(format!("..{turn}"), mount.join("..next")).unwrap();
            std::fs::rename(mount.join("..next"), mount.join("..data")).unwrap();
            if turn > 0 {
                std::fs::remove_dir_all(mount.join(format!("..{}", turn - 1))).unwrap();
            }
        };
        swap(0);
        symlink("..data/key", mount.join("key")).unwrap();
        let files = Files::new(dir.clone());
        // A swap waits for the end of the read that the one before came in.
        let (reads, turns) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut wrong = None;
        std::thread::scope(|threads| {
            threads.spawn(|| {
                for turn in 1..=2_000 {
                    let seen = reads.load(Ordering::SeqCst);
                    swap(turn);
                    turns.store(turn, Ordering::SeqCst);
                    while turn < 2_000 && reads.load(Ordering::SeqCst) == seen {
                        std::thread::yield_now();
                    }
                }
            });
            while turns.load(Ordering::SeqCst) < 2_000 {
                let (path, field) = if reads.load(Ordering::SeqCst) % 2 == 0 { ("openai/key", None) } else { ("openai", Some("key")) };
                let got = credential(read_at(&files, path), field);
                if got != Ok("sk".into()) {
                    wrong.get_or_insert((path, got));
                }
                reads.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert_eq!(wrong, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A test cannot make a mount hang: every turn is taken, as reads that never end take them.
    #[tokio::test(start_paused = true)]
    async fn files_that_never_answer_are_a_store_that_cannot_be_reached() {
        let files = Files::new(std::env::temp_dir());
        let path = SecretPath::parse("any").unwrap();
        let stuck = files.reads.clone().acquire_many_owned(AT_ONCE as u32).await.unwrap();
        let outcome = files.read(&path, false).await;
        assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == Why::Unreachable), "{outcome:?}");
        drop(stuck);
        assert!(!matches!(files.read(&path, false).await, Outcome::Unavailable(u) if u.why == Why::Unreachable));
    }

    #[tokio::test(start_paused = true)]
    async fn a_path_that_never_answers_takes_one_read_and_no_other_path() {
        let dir = std::env::temp_dir().join(format!("secret-stuck-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("good"), "sk").unwrap();
        let files = Files::new(dir.clone());
        let [stuck, good] = ["stuck", "good"].map(|path| SecretPath::parse(path).unwrap());
        // As its read holds it for as long as the system does not end it.
        let held = files.turn_of(&dir.join("stuck")).acquire_owned().await.unwrap();
        for _ in 0..3 {
            let mut read = files.read(&stuck, false);
            assert!(futures::poll!(&mut read).is_pending());
            assert_eq!(files.reads.available_permits(), AT_ONCE, "who waits for its path holds no other read");
            let outcome = read.await;
            assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == Why::Unreachable), "{outcome:?}");
        }
        assert_eq!(credential(files.read(&good, false).await, None), Ok("sk".into()));
        drop(held);
        assert_eq!(files.read(&stuck, false).await, Outcome::NotFound);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
