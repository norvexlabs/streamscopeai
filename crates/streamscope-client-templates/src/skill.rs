//! A skill's folder as one ZIP, and what is in it for a person who decides on
//! it. Shared: `ssai request skill` packs a folder, the server unpacks it, and
//! `ssai sync` unpacks what the server approved.
//!
//! An archive is untrusted: [`unpack`] bounds what it reads by the caps of
//! [`crate::trust`], whatever the archive says of its own sizes, and takes
//! plain files under plain relative paths alone.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};

use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::trust::{is_left_out, skill_hash, SkillHashError, SKILL_MAX_BYTES, SKILL_MAX_FILES};

/// The file that makes a folder a skill.
pub const SKILL_FILE: &str = "SKILL.md";
/// The largest archive stored or sent: the console's body limit.
pub const ARCHIVE_MAX_BYTES: usize = 2 * 1024 * 1024 - 64 * 1024;
/// The longest path of a file in a skill.
const MAX_PATH_BYTES: usize = 300;
/// The entries of an archive that are looked at: a whole repository's.
const MAX_ENTRIES: usize = 100_000;

/// A skill's files, by their path from its folder.
pub type SkillFiles = BTreeMap<String, Vec<u8>>;

/// Why an archive or a folder is not taken as a skill.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillError {
    #[error("this is not a ZIP archive that can be read")]
    NotAnArchive,
    #[error("it holds no {SKILL_FILE}, and is not one .md file")]
    NoSkillFile,
    #[error("it holds more than one skill ({0}): send one folder")]
    SeveralSkills(String),
    #[error("'{0}' is a link, not a file")]
    Link(String),
    #[error("'{0}' is encrypted")]
    Encrypted(String),
    #[error("'{0}' is not a plain relative path")]
    Path(String),
    #[error("'{0}' is there twice, or differs only in case")]
    Twice(String),
    #[error("{SKILL_FILE} does not begin with a header that names the skill")]
    Header,
    #[error("the file's name is not one every system can write and a person can read")]
    FileName,
    #[error("the name in {SKILL_FILE} is not 1 to 64 lowercase letters, digits and '-'")]
    Name,
    #[error("packed, it is over {} KB", ARCHIVE_MAX_BYTES / 1024)]
    ArchiveTooLarge,
    #[error(transparent)]
    Content(#[from] SkillHashError),
}

/// Whether `path` is a file name every system writes as the same one file in
/// its folder.
fn is_portable_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.split('/').all(|part| {
            let stem = part.split('.').next().unwrap_or_default().to_ascii_uppercase();
            let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.ends_with(|c: char| c.is_ascii_digit()));
            !matches!(part, "" | "." | "..")
                && !device
                && !part.ends_with(['.', ' '])
                && !part.chars().any(|c| c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        })
}

/// The files of the one skill in `archive`: at its root, or in the one folder
/// that holds a [`SKILL_FILE`]; or its one file, when that is a `.md` (a
/// command such as Claude Code's `commands/ship.md`).
pub fn unpack(archive: &[u8]) -> Result<SkillFiles, SkillError> {
    let mut zip = open(archive)?;
    let names = names(&zip)?;
    let mut roots: Vec<&str> = names.keys().filter_map(|n| skill_root(n)).collect();
    // A skill holds its own folder whole, one nested in it included.
    roots.sort_by_key(|r| r.len());
    let Some(first) = roots.first().copied() else {
        let mut files = names.keys().filter(|n| !n.starts_with("__MACOSX/") && !is_left_out(n, |source| names.contains_key(source)));
        return match (files.next().cloned(), files.next()) {
            (Some(one), None) if is_single_file(one.rsplit('/').next().unwrap_or_default()) => {
                let folder = one.rfind('/').map_or(0, |at| at + 1);
                read_folder(&mut zip, &names, &one[..folder])
            }
            _ => Err(SkillError::NoSkillFile),
        };
    };
    let others: Vec<&str> = roots.iter().filter(|r| !r.starts_with(first)).map(|r| r.trim_end_matches('/')).take(3).collect();
    if !others.is_empty() {
        return Err(SkillError::SeveralSkills(format!("{}, {}", first.trim_end_matches('/'), others.join(", "))));
    }
    let first = first.to_string();
    read_folder(&mut zip, &names, &first)
}

/// The files of the skill at `folder` (a path from the repository's root) in a
/// repository's archive, whose entries all lie under one top folder.
pub fn unpack_from_repository(archive: &[u8], folder: &str) -> Result<SkillFiles, SkillError> {
    let mut zip = open(archive)?;
    let names = names(&zip)?;
    let top = names.keys().next().and_then(|n| n.split_once('/')).map(|(top, _)| top).ok_or(SkillError::NoSkillFile)?;
    let folder = folder.trim_matches('/');
    let file = folder.rsplit('/').next().unwrap_or_default();
    if is_single_file(file) && names.contains_key(&format!("{top}/{folder}")) {
        let whole = format!("{top}/{folder}");
        let only = BTreeMap::from([(whole.clone(), names[&whole])]);
        return read_folder(&mut zip, &only, &whole[..whole.len() - file.len()]);
    }
    let prefix = if folder.is_empty() { format!("{top}/") } else { format!("{top}/{folder}/") };
    if !names.contains_key(&format!("{prefix}{SKILL_FILE}")) {
        return Err(SkillError::NoSkillFile);
    }
    read_folder(&mut zip, &names, &prefix)
}

/// The commit a repository's archive is of: git writes it as the archive's
/// comment.
pub fn repository_commit(archive: &[u8]) -> Option<String> {
    let zip = open(archive).ok()?;
    let comment = std::str::from_utf8(zip.comment()).ok()?;
    (matches!(comment.len(), 40 | 64) && comment.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| comment.to_string())
}

type Zip<'a> = ZipArchive<Cursor<&'a [u8]>>;

fn open(archive: &[u8]) -> Result<Zip<'_>, SkillError> {
    let zip = ZipArchive::new(Cursor::new(archive)).map_err(|_| SkillError::NotAnArchive)?;
    if zip.len() > MAX_ENTRIES {
        return Err(SkillHashError::TooManyFiles.into());
    }
    Ok(zip)
}

/// Every file entry's name with its position.
fn names(zip: &Zip<'_>) -> Result<BTreeMap<String, usize>, SkillError> {
    let mut out = BTreeMap::new();
    for i in 0..zip.len() {
        let Some(Ok(name)) = zip.name_for_index(i) else { return Err(SkillError::NotAnArchive) };
        if !name.ends_with('/') && out.insert(name.to_string(), i).is_some() {
            return Err(SkillError::Twice(name.to_string()));
        }
    }
    Ok(out)
}

/// The folder (`""`, or ending with `/`) `path` makes a skill.
fn skill_root(path: &str) -> Option<&str> {
    path.strip_suffix(SKILL_FILE).filter(|root| root.is_empty() || root.ends_with('/'))
}

fn read_folder(zip: &mut Zip<'_>, names: &BTreeMap<String, usize>, prefix: &str) -> Result<SkillFiles, SkillError> {
    let mut files = SkillFiles::new();
    let mut folded = BTreeSet::new();
    let mut left = SKILL_MAX_BYTES;
    for (name, index) in names.range(prefix.to_string()..).take_while(|(n, _)| n.starts_with(prefix)) {
        let path = &name[prefix.len()..];
        // What macOS adds to every archive it makes.
        if path.starts_with("__MACOSX/") || is_left_out(path, |source| names.contains_key(&format!("{prefix}{source}"))) {
            continue;
        }
        if !is_portable_path(path) {
            return Err(SkillError::Path(path.to_string()));
        }
        if !folded.insert(path.to_lowercase()) {
            return Err(SkillError::Twice(path.to_string()));
        }
        if files.len() == SKILL_MAX_FILES {
            return Err(SkillHashError::TooManyFiles.into());
        }
        let entry = zip.by_index(*index).map_err(|e| match e {
            zip::result::ZipError::UnsupportedArchive(why) if why == zip::result::ZipError::PASSWORD_REQUIRED => {
                SkillError::Encrypted(path.to_string())
            }
            _ => SkillError::NotAnArchive,
        })?;
        if !entry.is_file() || entry.is_symlink() {
            return Err(SkillError::Link(path.to_string()));
        }
        // One byte past what is left says the skill is too large, whatever
        // size the entry declares.
        let mut content = Vec::new();
        entry.take(left + 1).read_to_end(&mut content).map_err(|_| SkillError::NotAnArchive)?;
        left = left.checked_sub(content.len() as u64).ok_or(SkillHashError::TooLarge)?;
        files.insert(path.to_string(), content);
    }
    Ok(files)
}

/// Pack `files`: the same files give the same archive.
pub fn pack(files: &SkillFiles) -> Result<Vec<u8>, SkillError> {
    // Refuses what has no hash, so what is packed can be named.
    skill_hash(files)?;
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o644);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, content) in files {
        if !is_portable_path(path) {
            return Err(SkillError::Path(path.clone()));
        }
        if is_left_out(path, |source| files.contains_key(source)) {
            continue;
        }
        zip.start_file(path.as_str(), options).map_err(|_| SkillError::NotAnArchive)?;
        zip.write_all(content).map_err(|_| SkillError::NotAnArchive)?;
    }
    let out = zip.finish().map_err(|_| SkillError::NotAnArchive)?.into_inner();
    if out.len() > ARCHIVE_MAX_BYTES {
        return Err(SkillError::ArchiveTooLarge);
    }
    Ok(out)
}

/// What the header of a [`SKILL_FILE`] says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillHeader {
    pub name: String,
    pub description: String,
    pub licence: String,
}

fn header_value(text: &str) -> Option<serde_json::Value> {
    let text = text.trim_prefix('\u{feff}');
    let mut lines = text.split_inclusive('\n');
    if lines.next()?.trim_end() != "---" {
        return None;
    }
    let mut yaml = String::new();
    for line in lines {
        if line.trim_end() == "---" {
            return yaml_serde::from_str::<serde_json::Value>(&yaml).ok().filter(serde_json::Value::is_object);
        }
        yaml.push_str(line);
    }
    None
}

/// Whether `name` can be a skill's: its folder's name on every system.
pub fn is_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && is_portable_path(name)
}

/// Whether `name` is the name of a skill that is one `.md` file. It keeps its
/// ending, which no folder's name has ([`is_skill_name`]), so the command
/// `ship.md` is never taken for the skill `ship`.
pub fn is_single_file(name: &str) -> bool {
    name.len() > 3
        && name.len() <= 100
        && name.to_ascii_lowercase().ends_with(".md")
        && !name.contains('/')
        && is_portable_path(name)
        && !name.chars().any(is_hidden)
}

/// Read the header of the skill's [`SKILL_FILE`], or of its one file, which is
/// then named by the file and needs no header.
pub fn header(files: &SkillFiles) -> Result<SkillHeader, SkillError> {
    let mut counted = files.iter().filter(|(path, _)| !is_left_out(path, |source| files.contains_key(source)));
    if let (Some((name, text)), None) = (counted.next(), counted.next())
        && name != SKILL_FILE
    {
        if !name.to_ascii_lowercase().ends_with(".md") {
            return Err(SkillError::NoSkillFile);
        }
        if !is_single_file(name) {
            return Err(SkillError::FileName);
        }
        let value = header_value(&String::from_utf8_lossy(text)).unwrap_or_default();
        let field = |key: &str| value.get(key).and_then(serde_json::Value::as_str).unwrap_or_default().trim().to_string();
        return Ok(SkillHeader { name: name.clone(), description: field("description"), licence: field("license") });
    }
    let text = files.get(SKILL_FILE).ok_or(SkillError::NoSkillFile)?;
    let value = header_value(&String::from_utf8_lossy(text)).ok_or(SkillError::Header)?;
    let field = |key: &str| value.get(key).and_then(serde_json::Value::as_str).unwrap_or_default().trim().to_string();
    let header = SkillHeader { name: field("name"), description: field("description"), licence: field("license") };
    if header.name.is_empty() {
        return Err(SkillError::Header);
    }
    if !is_skill_name(&header.name) {
        return Err(SkillError::Name);
    }
    Ok(header)
}

/// Something in a skill a person should look at. It is a fact about the text,
/// never a verdict: a skill with none of them can still ask for harm in words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SkillFact {
    /// A program the agent can run.
    Script,
    /// A file that is not text: it cannot be read here.
    Binary,
    /// Characters a reader does not see, or that change the order of the text.
    HiddenCharacters,
    /// A command the client runs while it loads the text, before the model
    /// answers.
    InlineCommand,
    /// The header gives tools the client then runs without asking.
    AllowedTools,
    /// The header sets commands the client runs by itself.
    Hooks,
    /// An address on the network.
    Link,
}

/// One file of a skill, for the review page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SkillFileReview {
    pub path: String,
    pub bytes: u64,
    pub facts: Vec<SkillFact>,
}

const SCRIPT_ENDINGS: [&str; 17] =
    [".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".lua"];

/// What each file holds that a person should look at.
pub fn review(files: &SkillFiles) -> Vec<SkillFileReview> {
    files
        .iter()
        .map(|(path, content)| {
            let mut facts = BTreeSet::new();
            let lower = path.to_ascii_lowercase();
            if content.starts_with(b"#!") || SCRIPT_ENDINGS.iter().any(|end| lower.ends_with(end)) {
                facts.insert(SkillFact::Script);
            }
            match std::str::from_utf8(content) {
                Ok(text) if !text.contains('\0') => {
                    if text.trim_prefix('\u{feff}').chars().any(is_hidden) {
                        facts.insert(SkillFact::HiddenCharacters);
                    }
                    if text.contains("http://") || text.contains("https://") {
                        facts.insert(SkillFact::Link);
                    }
                    if lower.ends_with(".md") {
                        // Claude Code's two forms: inline, and a fence.
                        if text.contains("!`") || text.contains("```!") {
                            facts.insert(SkillFact::InlineCommand);
                        }
                        let header = header_value(text);
                        let says = |key: &str| header.as_ref().is_some_and(|h| h.get(key).is_some_and(|v| !v.is_null()));
                        if says("allowed-tools") {
                            facts.insert(SkillFact::AllowedTools);
                        }
                        if says("hooks") {
                            facts.insert(SkillFact::Hooks);
                        }
                    }
                }
                _ => {
                    facts.insert(SkillFact::Binary);
                }
            }
            SkillFileReview { path: path.clone(), bytes: content.len() as u64, facts: facts.into_iter().collect() }
        })
        .collect()
}

/// A character that shows as a blank or as nothing and that no format class
/// names: Hangul and Khmer fillers, variation selectors, tag characters.
pub fn is_filler_or_selector(c: char) -> bool {
    matches!(
        c,
        '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// The selector that asks for an emoji's picture.
const EMOJI_SELECTOR: char = '\u{FE0F}';

/// A character that shows as nothing or reorders what is around it. The joiner
/// and the selector ordinary emoji are written with are left out.
fn is_hidden(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
        || (is_filler_or_selector(c) && c != EMOJI_SELECTOR)
        || (c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{0c}'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;

    const HEAD: &str = "---\nname: demo\ndescription: Shows.\nlicense: MIT\n---\nText.\n";

    fn files(list: &[(&str, &str)]) -> SkillFiles {
        list.iter().map(|(p, c)| (p.to_string(), c.as_bytes().to_vec())).collect()
    }

    /// A ZIP of entries as given, whatever they are.
    fn raw(list: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in list {
            zip.start_file(*name, SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)).unwrap();
            zip.write_all(content).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn what_is_packed_is_unpacked_with_the_same_hash() {
        let skill = files(&[(SKILL_FILE, HEAD), ("scripts/run.py", "print(1)\n"), (".DS_Store", "x")]);
        let archive = pack(&skill).unwrap();
        assert_eq!(archive, pack(&skill).unwrap(), "the same files give the same archive");
        let back = unpack(&archive).unwrap();
        assert_eq!(back.len(), 2, "what a system leaves is not packed");
        assert_eq!(skill_hash(&back), skill_hash(&skill));
    }

    #[test]
    fn a_skill_is_found_at_the_root_or_in_its_one_folder() {
        let head = HEAD.as_bytes();
        let one = unpack(&raw(&[("demo/SKILL.md", head), ("demo/a.txt", b"a"), ("__MACOSX/demo/._a.txt", b"x"), ("README.md", b"r")])).unwrap();
        assert_eq!(one.keys().collect::<Vec<_>>(), [SKILL_FILE, "a.txt"]);
        // One nested in the skill is part of it.
        assert_eq!(unpack(&raw(&[("SKILL.md", head), ("examples/x/SKILL.md", head)])).unwrap().len(), 2);
        assert_matches!(unpack(&raw(&[("a/SKILL.md", head), ("b/SKILL.md", head)])), Err(SkillError::SeveralSkills(_)));
        assert_eq!(unpack(&raw(&[("a/OTHER-SKILL.md", head), ("a/x.txt", b"x")])), Err(SkillError::NoSkillFile));
        assert_eq!(unpack(b"not a zip"), Err(SkillError::NotAnArchive));
    }

    #[test]
    fn one_folder_of_a_repository_is_read_and_no_other() {
        let head = HEAD.as_bytes();
        let repo = raw(&[("repo-abc/README.md", b"r"), ("repo-abc/skills/demo/SKILL.md", head), ("repo-abc/skills/demo/a.txt", b"a"),
                         ("repo-abc/skills/demo-two/SKILL.md", head), ("repo-abc/skills/demo-two/b.txt", b"b")]);
        let one = unpack_from_repository(&repo, "skills/demo").unwrap();
        assert_eq!(one.keys().collect::<Vec<_>>(), [SKILL_FILE, "a.txt"]);
        for none in ["skills", "skills/dem", "", "../repo-abc/skills/demo"] {
            assert_eq!(unpack_from_repository(&repo, none), Err(SkillError::NoSkillFile), "{none}");
        }
    }

    #[test]
    fn one_md_file_is_a_skill_of_its_own_name_and_two_are_not() {
        let ship: &[u8] = b"---\ndescription: ship it\n---\ngo\n";
        let alone = SkillFiles::from([("ship.md".to_string(), ship.to_vec())]);
        for archive in [raw(&[("ship.md", ship)]), raw(&[("commands/ship.md", ship), ("commands/.DS_Store", b"x"), ("__MACOSX/commands/._ship.md", b"x")])] {
            assert_eq!(unpack(&archive).unwrap(), alone);
        }
        assert_eq!(unpack(&pack(&alone).unwrap()).unwrap(), alone, "what is stored reads back");
        let head = header(&alone).unwrap();
        assert_eq!((head.name.as_str(), head.description.as_str()), ("ship.md", "ship it"));
        assert!(header(&SkillFiles::from([("a.md".to_string(), b"no header".to_vec())])).is_ok());
        assert!(!is_skill_name("ship.md"), "never written as a folder");
        for none in [raw(&[("a.md", ship), ("b.md", ship)]), raw(&[("ship.txt", ship)]), raw(&[(".md", ship)])] {
            assert_eq!(unpack(&none), Err(SkillError::NoSkillFile));
        }
        assert_eq!(header(&SkillFiles::from([("a\u{202e}.md".to_string(), vec![])])), Err(SkillError::FileName));
        let repo = raw(&[("repo-abc/commands/ship.md", ship), ("repo-abc/commands/other.md", ship)]);
        assert_eq!(unpack_from_repository(&repo, "commands/ship.md").unwrap(), alone);
        for none in ["commands", "commands/none.md", "ship.md"] {
            assert_eq!(unpack_from_repository(&repo, none), Err(SkillError::NoSkillFile), "{none}");
        }
    }

    #[test]
    fn a_character_a_reader_does_not_see_is_found_and_ordinary_emoji_are_not() {
        for c in ['\u{3164}', '\u{115F}', '\u{034F}', '\u{FE00}', '\u{FFA0}', '\u{180E}', '\u{200B}', '\u{202E}', '\u{2060}', '\u{E0041}'] {
            assert!(is_hidden(c), "{c:?}");
        }
        for c in ['\u{FE0F}', '\u{200D}', 'a', 'é', ' ', '한'] {
            assert!(!is_hidden(c), "{c:?}");
        }
    }

    #[test]
    fn a_repositorys_commit_is_its_archives_comment_and_nothing_else() {
        let with = |comment: &str| {
            let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
            zip.start_file("a", SimpleFileOptions::default()).unwrap();
            zip.set_comment(comment).unwrap();
            repository_commit(&zip.finish().unwrap().into_inner())
        };
        let commit = "c82f95b0".repeat(5);
        assert_eq!(with(&commit), Some(commit.clone()));
        for none in ["", "main", &commit[1..], &commit.to_uppercase(), &format!("{}/", &commit[1..])] {
            assert_eq!(with(none), None, "{none}");
        }
    }

    #[test]
    fn a_path_that_leaves_the_folder_or_differs_by_system_is_refused() {
        let head = HEAD.as_bytes();
        for bad in ["../x", "a/../../x", "/etc/x", "a\\b", "C:x", "a//b", "aux.txt", "sub/COM1", "end.", "end ", "a\nb", "a?b"] {
            let got = unpack(&raw(&[(SKILL_FILE, head), (bad, b"x")]));
            assert_matches!(got, Err(SkillError::Path(_)) | Err(SkillError::NotAnArchive), "{bad:?}: {got:?}");
        }
        assert_eq!(unpack(&raw(&[(SKILL_FILE, head), ("A.txt", b"x"), ("a.txt", b"y")])), Err(SkillError::Twice("a.txt".into())));
        assert!(unpack(&raw(&[(SKILL_FILE, head), ("company.txt", b"x"), ("a/console.md", b"y")])).is_ok(), "only the device names");
    }

    #[test]
    fn a_link_is_refused_and_never_followed() {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(SKILL_FILE, SimpleFileOptions::default()).unwrap();
        zip.write_all(HEAD.as_bytes()).unwrap();
        zip.add_symlink("key", "/etc/passwd", SimpleFileOptions::default()).unwrap();
        assert_eq!(unpack(&zip.finish().unwrap().into_inner()), Err(SkillError::Link("key".into())));
    }

    #[test]
    fn the_caps_hold_on_what_is_read_not_on_what_is_said() {
        let head = HEAD.as_bytes();
        let zeros = vec![0u8; SKILL_MAX_BYTES as usize - head.len()];
        let at_cap = raw(&[(SKILL_FILE, head), ("zeros", &zeros)]);
        assert!(at_cap.len() < 100_000, "a small archive of a large file");
        assert!(unpack(&at_cap).is_ok());
        let past = raw(&[(SKILL_FILE, head), ("more", b"x"), ("zeros", &zeros)]);
        assert_eq!(unpack(&past), Err(SkillHashError::TooLarge.into()));
        let many = |n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("f{i}")).collect();
            let mut list: Vec<(&str, &[u8])> = vec![(SKILL_FILE, head)];
            list.extend(names.iter().map(|n| (n.as_str(), b"".as_slice())));
            unpack(&raw(&list))
        };
        assert!(many(SKILL_MAX_FILES - 1).is_ok());
        assert_eq!(many(SKILL_MAX_FILES), Err(SkillHashError::TooManyFiles.into()));
    }

    #[test]
    fn an_archive_over_the_limit_is_not_sent() {
        // Bytes that do not compress.
        let mut x = 1u64;
        let noise: Vec<u8> = (0..ARCHIVE_MAX_BYTES + 1)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (x >> 56) as u8
            })
            .collect();
        let mut skill = files(&[(SKILL_FILE, HEAD)]);
        skill.insert("noise".into(), noise);
        assert_eq!(pack(&skill), Err(SkillError::ArchiveTooLarge));
    }

    #[test]
    fn the_header_names_the_skill() {
        let of = |text: &str| header(&files(&[(SKILL_FILE, text)]));
        assert_eq!(of(HEAD).unwrap(), SkillHeader { name: "demo".into(), description: "Shows.".into(), licence: "MIT".into() });
        assert!(of("\u{feff}---\r\nname: demo\r\n---\r\n").is_ok());
        for none in ["", "Text", "---\nname: demo\n", "---\n- a\n---\n", "---\ndescription: x\n---\n", "---\nname: [a]\n---\n"] {
            assert_eq!(of(none), Err(SkillError::Header), "{none:?}");
        }
        for bad in ["Demo", "a b", "../x", "-a", "con"] {
            assert_eq!(of(&format!("---\nname: \"{bad}\"\n---\n")), Err(SkillError::Name), "{bad}");
        }
        assert!(is_skill_name(&"a".repeat(64)) && !is_skill_name(&"a".repeat(65)));
    }

    #[test]
    fn the_review_says_what_is_there() {
        let facts = |path: &str, content: &[u8]| {
            review(&BTreeMap::from([(path.to_string(), content.to_vec())]))[0].facts.clone()
        };
        use SkillFact::*;
        assert_eq!(facts("a.md", b"Plain text, `code` and caf\xc3\xa9.\n"), []);
        assert_eq!(facts("run.py", b"x"), [Script]);
        assert_eq!(facts("tool", b"#!/bin/sh\n"), [Script]);
        assert_eq!(facts("a.png", b"\x89PNG\0"), [Binary]);
        assert_eq!(facts("a.txt", "a\u{200b}b".as_bytes()), [HiddenCharacters]);
        assert_eq!(facts("a.txt", "a\u{e0041}b".as_bytes()), [HiddenCharacters]);
        assert_eq!(facts("a.txt", "\u{feff}a \u{1f469}\u{200d}\u{1f4bb} \u{2764}\u{fe0f}\r\n\t".as_bytes()), [], "ordinary text");
        assert_eq!(facts("a.md", b"Now: !`git status`"), [InlineCommand]);
        assert_eq!(facts("a.md", b"See https://example.com"), [Link]);
        assert_eq!(facts("SKILL.md", b"---\nname: a\nallowed-tools: Bash(*)\nhooks:\n  Stop: []\n---\n"), [AllowedTools, Hooks]);
    }

    proptest! {
        /// Whatever the bytes, reading an archive ends with files that have a
        /// hash and paths that stay in the folder, or with a refusal.
        #[test]
        fn unpacking_any_archive_gives_plain_paths_or_a_refusal(
            names in prop::collection::vec("(\\.\\./|/|[a-c]{1,2}/){0,3}[a-cA-C.]{1,3}", 0..6),
            flip in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..3),
        ) {
            let mut list: Vec<(&str, &[u8])> = vec![(SKILL_FILE, HEAD.as_bytes())];
            let unique: BTreeSet<&str> = names.iter().map(String::as_str).filter(|n| *n != SKILL_FILE).collect();
            list.extend(unique.iter().map(|n| (*n, b"x".as_slice())));
            let mut archive = raw(&list);
            for (at, byte) in flip {
                let i = at.index(archive.len());
                archive[i] = byte;
            }
            if let Ok(files) = unpack(&archive) {
                prop_assert!(files.keys().all(|p| is_portable_path(p)));
                prop_assert!(skill_hash(&files).is_ok());
            }
        }
    }
}
