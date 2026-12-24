//! Which skills and local MCP servers a workspace trusts, as the gateway
//! answers it and `ssai run` applies it, and the one hash that names a skill.
//!
//! The admin API and the CLI both compute [`skill_hash`]: an approval made in
//! the console is found again on a developer's machine only because the two
//! run the same function over the same files.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What a run does with a skill or a local MCP server nobody approved. A
/// blocked one is refused in every mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    /// It runs.
    Open,
    /// It runs, and is named until the developer trusts it or an
    /// administrator approves it.
    #[default]
    Guided,
    /// It is refused.
    Locked,
}

impl TrustMode {
    /// The stored form. Keep in step with [`Self::parse`].
    pub fn as_str(self) -> &'static str {
        match self {
            TrustMode::Open => "open",
            TrustMode::Guided => "guided",
            TrustMode::Locked => "locked",
        }
    }

    /// `None` for a value this version does not know.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(TrustMode::Open),
            "guided" => Some(TrustMode::Guided),
            "locked" => Some(TrustMode::Locked),
            _ => None,
        }
    }
}

/// One approved version of a skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApprovedSkill {
    pub name: String,
    /// [`skill_hash`] of the approved folder.
    pub hash: String,
    /// `ssai sync` writes it on every developer's machine; otherwise the
    /// developer chooses it.
    pub installed: bool,
}

/// What names a blocked skill: every version of a name, or one exact content
/// under any name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum BlockedSkill {
    Name(String),
    Hash(String),
}

/// The skills a workspace trusts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SkillTrust {
    pub mode: TrustMode,
    pub approved: Vec<ApprovedSkill>,
    pub blocked: Vec<BlockedSkill>,
}

/// One environment variable of a trusted launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TrustedEnv {
    pub name: String,
    /// The value the administrator set. Absent: the developer's own, which is
    /// never compared, printed or sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// How an approved local MCP server starts. A client's entry is compared to
/// this, never by its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TrustedLaunch {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<TrustedEnv>,
}

/// One approved local MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApprovedServer {
    /// The server's id, as `ssai provision` records it.
    pub id: String,
    pub slug: String,
    pub launch: TrustedLaunch,
    pub installed: bool,
}

/// What names a blocked local MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum BlockedServer {
    /// A registry package, at any version.
    Package(String),
    /// A whole command line: the program, then its arguments.
    Command(Vec<String>),
}

/// The local MCP servers a workspace trusts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LocalMcpTrust {
    pub mode: TrustMode,
    pub approved: Vec<ApprovedServer>,
    pub blocked: Vec<BlockedServer>,
}

/// The most files one skill may hold.
pub const SKILL_MAX_FILES: usize = 1_000;
/// The most bytes one skill's files may hold together.
pub const SKILL_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Why a folder has no [`skill_hash`]. It is then unknown, and never approved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillHashError {
    #[error("it holds no file")]
    Empty,
    #[error("it holds more than {SKILL_MAX_FILES} files")]
    TooManyFiles,
    #[error("its files hold more than {} MB", SKILL_MAX_BYTES / (1024 * 1024))]
    TooLarge,
    #[error("the path {0:?} is not a plain relative path")]
    Path(String),
}

/// The prefix of the hashed bytes: another way to hash is another version of
/// it, so two ways never give the same name to different content.
const HASH_DOMAIN: &[u8] = b"ssai-skill-v1\0";

/// The hash that names a skill's content: `sha256:` and 64 hex digits.
///
/// `files` is every file of the folder, by its path from the folder with `/`
/// between its parts. The result depends on the paths and the contents alone:
/// not on the order, the system, a mode bit or a time. Two differences are
/// left out because a copy makes them by itself:
/// - CRLF is LF in a file without a NUL byte (git on Windows rewrites them);
/// - what a system or Python writes beside a skill ([`is_left_out`]).
pub fn skill_hash(files: &BTreeMap<String, Vec<u8>>) -> Result<String, SkillHashError> {
    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN);
    let (mut count, mut bytes) = (0usize, 0u64);
    for (path, content) in files {
        if !is_plain_path(path) {
            return Err(SkillHashError::Path(path.clone()));
        }
        if is_left_out(path, |source| files.contains_key(source)) {
            continue;
        }
        count += 1;
        bytes = bytes.saturating_add(content.len() as u64);
        if count > SKILL_MAX_FILES {
            return Err(SkillHashError::TooManyFiles);
        }
        if bytes > SKILL_MAX_BYTES {
            return Err(SkillHashError::TooLarge);
        }
        // The length before the path keeps two folders apart whose paths and
        // contents would run together to the same bytes.
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(content_digest(content));
    }
    if count == 0 {
        return Err(SkillHashError::Empty);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Whether `s` has the form [`skill_hash`] returns.
pub fn is_skill_hash(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The program behind `cmd /c`, which Windows needs before one that is a
/// script, and its arguments. Only the system's own `cmd` counts, by its bare
/// name: a path may lead to a program of the project.
pub fn behind_cmd(command: String, mut args: Vec<String>) -> (String, Vec<String>) {
    let is_cmd = command.eq_ignore_ascii_case("cmd") || command.eq_ignore_ascii_case("cmd.exe");
    if is_cmd && args.len() > 1 && args[0].eq_ignore_ascii_case("/c") {
        args.remove(0);
        let command = args.remove(0);
        return (command, args);
    }
    (command, args)
}

/// Whether the variable `name` can make the usual programs load or fetch other
/// code than their command names: such a variable is approved with its value
/// alone. The known ones; not every program's.
pub fn loads_code(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["DYLD_", "NPM_CONFIG_", "YARN_", "UV_", "PIP_", "BUN_CONFIG_"].iter().any(|start| name.starts_with(start))
        || matches!(
            name.as_str(),
            "PATH"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "LD_AUDIT"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "PYTHONPATH"
                | "PYTHONHOME"
                | "PYTHONSTARTUP"
                | "PYTHONUSERBASE"
                | "BASH_ENV"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "RUBYLIB"
                | "JAVA_TOOL_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "_JAVA_OPTIONS"
        )
}

/// Whether the file at `path` is no part of a skill: what a file manager
/// drops in a folder, and the bytecode Python writes for a source of the same
/// folder (`exists` answers for a path). Bytecode without its source counts:
/// Python can run it.
pub fn is_left_out(path: &str, exists: impl Fn(&str) -> bool) -> bool {
    // A folder that is a clone: what git keeps there changes at each fetch.
    if path == ".git" || path.starts_with(".git/") {
        return true;
    }
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini") {
        return true;
    }
    let parent = match dir.strip_suffix("__pycache__") {
        Some("") => "",
        Some(rest) if rest.ends_with('/') => rest,
        _ => return false,
    };
    // `module.cpython-314.pyc` and `module.cpython-314.opt-1.pyc` come from
    // `module.py`; a module's own name holds no dot.
    name.strip_suffix(".pyc").and_then(|n| n.split_once('.')).is_some_and(|(module, tag)| {
        !module.is_empty() && !tag.is_empty() && exists(&format!("{parent}{module}.py"))
    })
}

/// A path that stays in its folder and reads the same on every system.
fn is_plain_path(path: &str) -> bool {
    !path.contains(['\\', '\0']) && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn content_digest(content: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    if content.contains(&0) {
        hasher.update(content);
    } else {
        let mut rest = content;
        while let Some(at) = rest.windows(2).position(|w| w == b"\r\n") {
            hasher.update(&rest[..at]);
            hasher.update(b"\n");
            rest = &rest[at + 2..];
        }
        hasher.update(rest);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn folder(files: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        files.iter().map(|(p, c)| (p.to_string(), c.to_vec())).collect()
    }

    fn demo() -> BTreeMap<String, Vec<u8>> {
        folder(&[
            ("SKILL.md", b"---\nname: demo\n---\nRead me.\n"),
            ("scripts/run.py", b"print('hi')\n"),
            ("assets/x.bin", b"\x00\r\n\x01"),
        ])
    }

    /// The vector is computed outside this code: an approval stored by one
    /// release is read by every later one.
    #[test]
    fn the_hash_of_a_known_folder_never_changes() {
        assert_eq!(skill_hash(&demo()).unwrap(), "sha256:1f2290f35783b3f14c2e8479f8967eab51baffc71afa2d6e6bccd921dd977bf7");
    }

    #[test]
    fn line_ends_count_in_a_binary_file_alone() {
        let known = skill_hash(&demo()).unwrap();
        let mut windows = demo();
        windows.insert("SKILL.md".into(), b"---\r\nname: demo\r\n---\r\nRead me.\r\n".to_vec());
        assert_eq!(skill_hash(&windows).unwrap(), known);
        let mut binary = demo();
        binary.insert("assets/x.bin".into(), b"\x00\n\x01".to_vec());
        assert_ne!(skill_hash(&binary).unwrap(), known);
        let mut lone = demo();
        lone.insert("SKILL.md".into(), b"---\rname: demo\n---\nRead me.\n".to_vec());
        assert_ne!(skill_hash(&lone).unwrap(), known, "a CR alone is content");
    }

    #[test]
    fn only_what_a_copy_makes_by_itself_is_left_out() {
        let known = skill_hash(&demo()).unwrap();
        let with = |path: &str| {
            let mut f = demo();
            f.insert(path.into(), b"x".to_vec());
            skill_hash(&f).unwrap()
        };
        for same in [".git", ".git/HEAD", ".DS_Store", "assets/Thumbs.db", "scripts/desktop.ini", "scripts/__pycache__/run.cpython-314.pyc", "scripts/__pycache__/run.cpython-314.opt-1.pyc"] {
            assert_eq!(with(same), known, "{same}");
        }
        for counted in [
            "scripts/__pycache__/other.cpython-314.pyc",
            "scripts/__pycache__/run.pyc",
            "scripts/__pycache__/run.py",
            "scripts/run.cpython-314.pyc",
            "scripts/x__pycache__/run.cpython-314.pyc",
            "__pycache__/run.cpython-314.pyc",
            "ds_store",
        ] {
            assert_ne!(with(counted), known, "{counted}");
        }
    }

    #[test]
    fn the_caps_hold_at_their_value_and_not_one_past_it() {
        let many = |n: usize| (0..n).map(|i| (format!("f{i}"), Vec::new())).collect::<BTreeMap<_, _>>();
        assert!(skill_hash(&many(SKILL_MAX_FILES)).is_ok());
        assert_eq!(skill_hash(&many(SKILL_MAX_FILES + 1)), Err(SkillHashError::TooManyFiles));
        let big = |n: u64| folder(&[("SKILL.md", &vec![b'a'; n as usize])]);
        assert!(skill_hash(&big(SKILL_MAX_BYTES)).is_ok());
        assert_eq!(skill_hash(&big(SKILL_MAX_BYTES + 1)), Err(SkillHashError::TooLarge));
        assert_eq!(skill_hash(&folder(&[(".DS_Store", b"x")])), Err(SkillHashError::Empty));
    }

    #[test]
    fn a_path_that_leaves_the_folder_or_reads_differently_is_refused() {
        for bad in ["../a", "a/../b", "/a", "a//b", "a/", "./a", "", "a\\b", "a\0"] {
            assert_eq!(skill_hash(&folder(&[(bad, b"x")])), Err(SkillHashError::Path(bad.into())), "{bad:?}");
        }
    }

    #[test]
    fn a_hash_is_told_from_other_text() {
        assert!(is_skill_hash(&skill_hash(&demo()).unwrap()));
        for bad in ["", "sha256:", "sha256:ABCDEF", &"a".repeat(64), &format!("sha256:{}", "g".repeat(64)), &format!("sha256:{}", "a".repeat(63))] {
            assert!(!is_skill_hash(bad), "{bad}");
        }
    }

    #[test]
    fn the_stored_mode_is_the_one_read_back() {
        for mode in [TrustMode::Open, TrustMode::Guided, TrustMode::Locked] {
            assert_eq!(TrustMode::parse(mode.as_str()), Some(mode));
            assert_eq!(serde_json::to_value(mode).unwrap(), mode.as_str());
        }
        assert_eq!(TrustMode::parse("Open"), None);
        assert_eq!(TrustMode::default(), TrustMode::Guided);
    }

    fn folders() -> impl Strategy<Value = BTreeMap<String, Vec<u8>>> {
        prop::collection::btree_map("[a-c]{1,2}(/[a-c]{1,2}){0,2}", prop::collection::vec(any::<u8>(), 0..12), 1..6)
    }

    /// Two folders have one hash only when they differ in line ends alone.
    fn seen(files: &BTreeMap<String, Vec<u8>>) -> Vec<(String, Vec<u8>)> {
        files
            .iter()
            .map(|(p, c)| {
                let text = !c.contains(&0);
                let read = c.iter().enumerate().filter(|(i, b)| !(text && **b == b'\r' && c.get(i + 1) == Some(&b'\n')));
                (p.clone(), read.map(|(_, b)| *b).collect())
            })
            .collect()
    }

    proptest! {
        #[test]
        fn a_changed_name_or_byte_changes_the_hash(a in folders(), b in folders()) {
            prop_assert_eq!(seen(&a) == seen(&b), skill_hash(&a) == skill_hash(&b));
        }

        #[test]
        fn one_more_byte_changes_the_hash(mut a in folders(), at in any::<prop::sample::Index>(), byte in 1u8..=255) {
            let before = skill_hash(&a);
            let key = at.get(&a.keys().cloned().collect::<Vec<_>>()).clone();
            if let Some(c) = a.get_mut(&key) {
                c.push(byte);
            }
            // A CR that now stands before the added LF is a line end: the same text.
            prop_assume!(byte != b'\n' || !a[&key].ends_with(b"\r\n"));
            prop_assert_ne!(before, skill_hash(&a));
        }
    }
}
