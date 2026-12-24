//! Which local MCP servers a block names. One reading for the CLI, which
//! refuses them, and the gateway, which tells an administrator that an approval
//! would change nothing.

use crate::trust::BlockedServer;

/// Whether `blocked` names the server that starts as `words`: the program,
/// then its arguments.
pub fn names(blocked: &BlockedServer, words: &[&str]) -> bool {
    match blocked {
        BlockedServer::Command(line) => {
            let line: Vec<&str> = line.iter().map(String::as_str).collect();
            let (ours, theirs) = (behind_cmd(words), behind_cmd(&line));
            // `npx.cmd` is `npx`; a path names one program.
            let program = |words: &[&str]| words.first().map(|w| if w.contains(['/', '\\']) { w.to_string() } else { base_name(w) });
            program(ours) == program(theirs) && ours.get(1..) == theirs.get(1..)
        }
        BlockedServer::Package(name) => packages(words).iter().any(|p| p.name == bare_name(name, p.python)),
    }
}

/// `cmd /c npx …` starts `npx …`.
fn behind_cmd<'a, 'b>(words: &'a [&'b str]) -> &'a [&'b str] {
    match words {
        [cmd, c, rest @ ..] if base_name(cmd) == "cmd" && c.eq_ignore_ascii_case("/c") && !rest.is_empty() => rest,
        all => all,
    }
}

/// The registry packages it runs, best effort: the usual runners, behind a
/// shell too. A script that runs one, or a path to an installed copy, is not
/// seen.
pub fn packages(words: &[&str]) -> Vec<Package> {
    let Some(command) = words.first() else { return Vec::new() };
    let program = base_name(command);
    let shell = matches!(program.as_str(), "sh" | "bash" | "zsh" | "dash" | "cmd" | "powershell" | "pwsh");
    let words: Vec<String> = if shell || command.contains(char::is_whitespace) {
        let split = |w: &&str| w.split(|c: char| c.is_whitespace() || "\"';&|()".contains(c)).filter(|p| !p.is_empty()).map(str::to_string).collect::<Vec<_>>();
        words.iter().flat_map(split).collect()
    } else {
        words.iter().map(|w| w.to_string()).collect()
    };
    (0..words.len()).filter_map(|at| runner(&words[at..])).flat_map(|(rest, python, run)| named_packages(rest, python, run)).collect()
}

/// A program's name without its folder and a Windows ending.
fn base_name(program: &str) -> String {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    [".exe", ".cmd", ".ps1", ".bat"].iter().find_map(|end| name.strip_suffix(end)).unwrap_or(&name).to_string()
}

/// A package a runner is told to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Without its version, as its registry compares names.
    pub name: String,
    pub python: bool,
}

/// When `words` starts with a package runner: what follows it, whether its
/// packages are Python's, and whether its first plain argument is one.
fn runner(words: &[String]) -> Option<(&[String], bool, bool)> {
    let second = words.get(1).map(String::as_str).unwrap_or_default();
    let (skip, python, run) = match (base_name(words.first()?).as_str(), second) {
        ("npx" | "bunx" | "pnpx", _) => (1, false, true),
        ("npm", "exec" | "x") | ("pnpm" | "yarn", "dlx") | ("bun", "x") => (2, false, true),
        ("uvx", _) => (1, true, true),
        ("uv", "tool") if words.get(2).is_some_and(|w| w == "run") => (3, true, true),
        ("uv", "run") => (2, true, false),
        ("pipx", "run") => (2, true, true),
        _ => return None,
    };
    Some((&words[skip..], python, run))
}

/// Runner flags whose value names a package.
const PACKAGE_FLAGS: &[&str] = &["-p", "--package", "--from", "--with", "--spec"];
/// Runner flags whose value is something else.
const VALUE_FLAGS: &[&str] = &[
    "-c", "--call", "--registry", "--cache", "--prefix", "--userconfig", "-w", "--workspace", "--python", "--index", "--index-url",
    "--default-index", "--extra-index-url", "--cache-dir", "--directory", "--project", "--env-file", "--with-requirements",
];

/// The packages the arguments `rest` of a runner name.
fn named_packages(rest: &[String], python: bool, run: bool) -> Vec<Package> {
    let mut found = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        if let Some((flag, value)) = word.split_once('=').filter(|(f, _)| f.starts_with('-')) {
            if PACKAGE_FLAGS.contains(&flag) {
                found.push(value);
            }
        } else if PACKAGE_FLAGS.contains(&word.as_str()) && !(python && word == "-p") {
            found.extend(words.next().map(String::as_str));
        } else if VALUE_FLAGS.contains(&word.as_str()) || (python && word == "-p") {
            words.next();
        } else if !word.starts_with('-') {
            if run {
                found.push(word);
            }
            break;
        }
    }
    // `--with a,b` names two; an npm alias (`x@npm:real@1`) runs the real one.
    let parts = found.iter().flat_map(|w| if python { w.split(',').collect() } else { w.split("npm:").collect::<Vec<_>>() });
    parts.map(|w| Package { name: bare_name(w, python), python }).filter(|p| !p.name.is_empty()).collect()
}

/// A package's name without its version, as its registry compares names.
fn bare_name(spec: &str, python: bool) -> String {
    let spec = spec.trim();
    if python {
        let name = spec.split(['[', '=', '<', '>', '!', '~', '@', ' ', ';']).next().unwrap_or_default();
        let mut out = String::new();
        for c in name.chars() {
            let c = if matches!(c, '-' | '_' | '.') { '-' } else { c.to_ascii_lowercase() };
            if !(c == '-' && out.ends_with('-')) {
                out.push(c);
            }
        }
        return out;
    }
    let end = spec.char_indices().skip(1).find(|(_, c)| *c == '@').map_or(spec.len(), |(i, _)| i);
    spec[..end].to_ascii_lowercase()
}
