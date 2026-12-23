//! What a shell line runs, for the rule target `command`.
//!
//! The canonical form the other targets read has no quotes, so a word of it may
//! be a program or a piece of a text. Here the raw value is read with its
//! quotes: a quoted text is one word, and only what a shell would run is listed.
//! Best effort, like every reading of a command by its text: a line that hides
//! what it runs on purpose is the sandbox's to stop.

use std::collections::BTreeSet;

use super::tool_rules_detectors::{SHELL_INTERPRETERS, any_command, command_name};

/// A space inside a quoted word, as a listed command shows it: `git -C My␣App push`.
const QUOTED_SPACE: char = '\u{2423}';
/// A line end inside a quoted word.
const QUOTED_NEWLINE: char = '\u{2424}';
/// Before a word that a quote opens and that holds a space: a text, or a script
/// where a command stands, never the assignment it may begin with
/// (`bash -c 'A=1 git push'`). Never listed.
const TEXT: char = '\u{2402}';
/// A backtick and the parenthesis of a `$(` in a word: what a substitution runs
/// is read apart, and quoted with `'` it runs nothing. Listed as written.
const LITERAL_BACKTICK: char = '\u{FF40}';
const LITERAL_PAREN: char = '\u{FF08}';

/// Scripts within scripts read (`ssh host "bash -c '…'"`).
const MAX_DEPTH: usize = 8;
/// Here-documents whose end is looked for: each search may read the whole rest.
const MAX_HEREDOCS: usize = 64;
/// The bytes listed whatever the value's size, and the times its size past that:
/// nested substitutions repeat their words once per level.
const LISTED_FLOOR: usize = 64 * 1024;
const LISTED_GROWTH: usize = 4;

/// Every command a shell line runs, one line each: the program's name without
/// its folder, in lowercase, then its words (`git push origin`). A chain, a
/// wrapper, a keyword, an assignment, a substitution, a script given to a shell
/// or a full path does not hide one; a command that runs another (`sudo`, `ssh`,
/// `timeout`) is there beside what it runs. The body of a here-document is text
/// unless its line starts a shell. What exceeds the size bound is not listed.
pub fn commands_run(value: &str) -> Vec<String> {
    let mut listed = Listed {
        lines: BTreeSet::new(),
        left: LISTED_FLOOR.saturating_add(value.len().saturating_mul(LISTED_GROWTH)),
    };
    listed.read(&super::tool_rules_normalize::expand_ifs_evasions(value), 0);
    listed.lines.into_iter().collect()
}

/// A list of words, each one argument whatever it holds, as a shell line.
pub fn quoted_line<'w>(words: impl Iterator<Item = &'w str>) -> String {
    words.map(|word| format!("'{}'", word.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ")
}

/// `text` as it was written, for a word that is read again.
fn unmarked(text: &str) -> String {
    text.chars()
        .filter(|c| *c != TEXT)
        .map(|c| match c {
            QUOTED_SPACE => ' ',
            QUOTED_NEWLINE => '\n',
            LITERAL_BACKTICK => '`',
            LITERAL_PAREN => '(',
            _ => c,
        })
        .collect()
}

struct Listed {
    lines: BTreeSet<String>,
    left: usize,
}

impl Listed {
    /// Whether `size` more bytes fit; they are taken when they do.
    fn take(&mut self, size: usize) -> bool {
        let fits = size <= self.left;
        if fits {
            self.left -= size;
        }
        fits
    }

    /// List what `text` runs. `false` once the bound is reached.
    fn read(&mut self, text: &str, depth: usize) -> bool {
        let read = Reader::read(text);
        if !self.take(read.scripts.iter().map(String::len).sum()) {
            return false;
        }
        let mut scripts: BTreeSet<String> = read.scripts.into_iter().collect();
        for words in &read.statements {
            let argv: Vec<&str> = words.iter().map(String::as_str).collect();
            let full = any_command(&argv, &mut |name, words| {
                let head = words.first().copied().unwrap_or_default();
                // A quoted text where a command stands is a script: read below.
                if head.contains([QUOTED_SPACE, QUOTED_NEWLINE]) {
                    let script = unmarked(head);
                    return !scripts.contains(&script) && (!self.take(script.len()) || !scripts.insert(script));
                }
                let rest = words.get(1..).unwrap_or_default();
                let size = name.len() + rest.iter().map(|word| word.len() + 1).sum::<usize>();
                if size > self.left {
                    return true;
                }
                let line = std::iter::once(name).chain(rest.iter().copied()).collect::<Vec<_>>().join(" ");
                let line = line.replace(TEXT, "").replace(LITERAL_BACKTICK, "`").replace(LITERAL_PAREN, "(");
                self.lines.insert(line) && !self.take(size)
            });
            if full {
                return false;
            }
        }
        // A word that is one substitution reads as itself again.
        scripts.iter().filter(|script| script.as_str() != text).all(|script| depth >= MAX_DEPTH || self.read(script, depth + 1))
    }
}

/// A shell text cut into statements, each its words without their quotes, and
/// what its substitutions run. A quote or a substitution with no end is a
/// character like another (`don't`).
#[derive(Default)]
struct Reader {
    statements: Vec<Vec<String>>,
    scripts: Vec<String>,
    words: Vec<String>,
    word: Option<Word>,
}

#[derive(Default)]
struct Word {
    text: Vec<u8>,
    /// A quote opens it.
    quoted: bool,
    /// A quote or a substitution of it holds a space.
    spaced: bool,
}

/// What still has an end further on. Once a search found none, none is started
/// again: the reading stays linear.
struct Ends {
    single: bool,
    double: bool,
    substitution: bool,
    backtick: bool,
    heredocs: usize,
}

impl Reader {
    fn read(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut reader = Self::default();
        let mut ends = Ends { single: true, double: true, substitution: true, backtick: true, heredocs: MAX_HEREDOCS };
        let mut heredocs: Vec<String> = Vec::new();
        // Where the current line's first statement is: a shell on it runs the body.
        let mut line_from = 0;
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            let next = bytes.get(i + 1).copied();
            if let Some(end) = reader.substitution(bytes, i, false, &mut ends) {
                i = end;
                continue;
            }
            match b {
                b'\\' => {
                    match next {
                        Some(b'\n') => {}
                        Some(c) => reader.quoted(&literal(&[c])),
                        None => reader.plain(b),
                    }
                    i += 2;
                    continue;
                }
                b'\'' if ends.single => {
                    if let Some(len) = bytes.iter().skip(i + 1).position(|c| *c == b'\'') {
                        reader.open_quote();
                        reader.quoted(&literal(bytes.get(i + 1..i + 1 + len).unwrap_or_default()));
                        i += len + 2;
                        continue;
                    }
                    ends.single = false;
                    reader.plain(b);
                }
                b'"' if ends.double => {
                    if let Some(end) = double_quote_end(bytes, i + 1, &mut ends) {
                        reader.open_quote();
                        reader.double_quoted(bytes.get(..end).unwrap_or_default(), i + 1, &mut ends);
                        i = end + 1;
                        continue;
                    }
                    ends.double = false;
                    reader.plain(b);
                }
                b'#' if reader.word.is_none() => {
                    i += bytes.iter().skip(i).position(|c| *c == b'\n').unwrap_or(bytes.len());
                    continue;
                }
                b'<' if bytes.get(i..i + 3) == Some(b"<<<") => {
                    reader.quoted(b"<<<");
                    i += 3;
                    continue;
                }
                b'<' if next == Some(b'<') => {
                    heredocs.extend(heredoc_end(bytes, i + 2));
                    reader.quoted(b"<<");
                    i += 2;
                    continue;
                }
                b'\n' => {
                    reader.end_statement();
                    let runs = reader.statements.get(line_from..).unwrap_or_default().iter().flatten().any(|word| {
                        let name = command_name(word);
                        SHELL_INTERPRETERS.contains(&name.as_str()) || name == "ssh" || name == "su"
                    });
                    let from = if runs { i + 1 } else { after_heredocs(bytes, i + 1, &heredocs, &mut ends) };
                    heredocs.clear();
                    line_from = reader.statements.len();
                    i = from;
                    continue;
                }
                // `2>&1` and `&>file` are redirections, not the end of a statement.
                b'&' if next == Some(b'>') || (i > 0 && matches!(bytes.get(i - 1), Some(b'>' | b'<'))) => reader.plain(b),
                b';' | b'|' | b'&' => reader.end_statement(),
                _ if b.is_ascii_whitespace() => reader.end_word(),
                _ => reader.plain(b),
            }
            i += 1;
        }
        reader.end_statement();
        reader
    }

    /// Take the substitution that opens at `i`, if one does: its script is kept
    /// apart and it is a part of the word. Where it ends.
    fn substitution(&mut self, bytes: &[u8], i: usize, in_quotes: bool, ends: &mut Ends) -> Option<usize> {
        let (from, close) = match (bytes.get(i)?, bytes.get(i + 1)) {
            (b'$', Some(b'(')) => (i + 2, substitution_end(bytes, i + 2, ends)?),
            (b'<' | b'>', Some(b'(')) if !in_quotes => (i + 2, substitution_end(bytes, i + 2, ends)?),
            (b'`', _) => (i + 1, backtick_end(bytes, i + 1, ends)?),
            _ => return None,
        };
        let content = bytes.get(from..close).unwrap_or_default();
        // `$((1 << 2))` is a sum.
        if !content.starts_with(b"(") {
            let script = String::from_utf8_lossy(content);
            self.scripts.push(if from == i + 1 { script.replace("\\`", "`") } else { script.into_owned() });
        }
        self.quoted(&literal(bytes.get(i..=close).unwrap_or_default()));
        Some(close + 1)
    }

    /// Take the double-quoted text from `i` to the end of `bytes`.
    fn double_quoted(&mut self, bytes: &[u8], mut i: usize, ends: &mut Ends) {
        while let Some(&b) = bytes.get(i) {
            if let Some(end) = self.substitution(bytes, i, true, ends) {
                i = end;
                continue;
            }
            match (b, bytes.get(i + 1)) {
                (b'\\', Some(b'\n')) => i += 2,
                (b'\\', Some(b'$')) if bytes.get(i + 2) == Some(&b'(') => {
                    self.quoted(&literal(b"$("));
                    i += 3;
                }
                (b'\\', Some(&c)) if matches!(c, b'"' | b'\\' | b'$' | b'`') => {
                    self.quoted(&literal(&[c]));
                    i += 2;
                }
                // Only a `$(` or a backtick runs something in here.
                (b'<' | b'>', Some(b'(')) => {
                    self.quoted(&literal(&[b, b'(']));
                    i += 2;
                }
                _ => {
                    self.quoted(&[b]);
                    i += 1;
                }
            }
        }
    }

    fn plain(&mut self, b: u8) {
        self.word.get_or_insert_default().text.push(b);
    }

    fn open_quote(&mut self) {
        self.word.get_or_insert_with(|| Word { quoted: true, ..Word::default() });
    }

    /// Text whose spaces do not end the word.
    fn quoted(&mut self, text: &[u8]) {
        let word = self.word.get_or_insert_default();
        for &b in text {
            word.spaced |= b.is_ascii_whitespace();
            match b {
                b'\n' => push(&mut word.text, QUOTED_NEWLINE),
                _ if b.is_ascii_whitespace() => push(&mut word.text, QUOTED_SPACE),
                _ => word.text.push(b),
            }
        }
    }

    fn end_word(&mut self) {
        if let Some(word) = self.word.take() {
            let mut text = String::from_utf8_lossy(&word.text).into_owned();
            if word.quoted && word.spaced {
                text.insert(0, TEXT);
            }
            self.words.push(text);
        }
    }

    fn end_statement(&mut self) {
        self.end_word();
        if !self.words.is_empty() {
            self.statements.push(std::mem::take(&mut self.words));
        }
    }
}

fn push(text: &mut Vec<u8>, c: char) {
    text.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// `text` with what would start a substitution marked as the text it is.
fn literal(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut before = 0;
    for &b in text {
        match b {
            b'`' => push(&mut out, LITERAL_BACKTICK),
            b'(' if matches!(before, b'$' | b'<' | b'>') => push(&mut out, LITERAL_PAREN),
            _ => out.push(b),
        }
        before = b;
    }
    out
}

/// Where the double-quoted text that starts at `i` ends.
fn double_quote_end(bytes: &[u8], mut i: usize, ends: &mut Ends) -> Option<usize> {
    while let Some(&b) = bytes.get(i) {
        let close = match b {
            b'"' => return Some(i),
            b'\\' => Some(i + 1),
            b'$' if bytes.get(i + 1) == Some(&b'(') => substitution_end(bytes, i + 2, ends),
            b'`' => backtick_end(bytes, i + 1, ends),
            _ => None,
        };
        i = close.unwrap_or(i) + 1;
    }
    None
}

/// Where the backtick that ends the command from `from` is.
fn backtick_end(bytes: &[u8], from: usize, ends: &mut Ends) -> Option<usize> {
    if !ends.backtick {
        return None;
    }
    let mut i = from;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'`' => return Some(i),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    ends.backtick = false;
    None
}

/// Where the parenthesis that ends the `$(` whose content starts at `from` is:
/// not one in a quote, a here-document or a pair of its own.
fn substitution_end(bytes: &[u8], from: usize, ends: &mut Ends) -> Option<usize> {
    if !ends.substitution {
        return None;
    }
    // What is open, innermost last: a parenthesis, or a double quote (`true`).
    let mut open = vec![false];
    let mut heredocs = Vec::new();
    let mut i = from;
    while let Some(&b) = bytes.get(i) {
        let in_quotes = open.last() == Some(&true);
        match b {
            b'\\' => i += 1,
            b'"' if in_quotes => {
                open.pop();
            }
            b'"' => open.push(true),
            b'$' if in_quotes && bytes.get(i + 1) == Some(&b'(') => {
                open.push(false);
                i += 1;
            }
            _ if in_quotes => {}
            b'\'' => i += bytes.iter().skip(i + 1).position(|c| *c == b'\'').map_or(0, |len| len + 1),
            b'(' => open.push(false),
            b')' => {
                open.pop();
                if open.is_empty() {
                    return Some(i);
                }
            }
            b'<' if bytes.get(i..i + 3) == Some(b"<<<") => i += 2,
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                heredocs.extend(heredoc_end(bytes, i + 2));
                i += 1;
            }
            b'\n' if !heredocs.is_empty() => {
                i = after_heredocs(bytes, i + 1, &heredocs, ends);
                heredocs.clear();
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    ends.substitution = false;
    None
}

/// The word that ends the here-document whose `<<` ends at `from`. `None` for
/// a shift (`1 << 2`).
fn heredoc_end(bytes: &[u8], from: usize) -> Option<String> {
    let rest = bytes.get(from..)?;
    let rest = rest.strip_prefix(b"-").unwrap_or(rest);
    let word: String = rest
        .iter()
        .skip_while(|b| **b == b' ')
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'"' | b'\\' | b'-' | b'.'))
        .filter(|b| !matches!(b, b'\'' | b'"' | b'\\'))
        .map(|b| char::from(*b))
        .collect();
    word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_').then_some(word)
}

/// Where the text after the bodies of `heredocs` starts, from the line at `from`.
/// A body with no end is none.
fn after_heredocs(bytes: &[u8], mut from: usize, heredocs: &[String], ends: &mut Ends) -> usize {
    for end in heredocs {
        if ends.heredocs == 0 {
            break;
        }
        ends.heredocs -= 1;
        let mut at = from;
        for line in bytes.get(from..).unwrap_or_default().split(|b| *b == b'\n') {
            let closes = line.trim_ascii().strip_prefix(end.as_bytes());
            // `EOF)` closes the substitution too: reading goes on at its `)`.
            if closes.is_some_and(|rest| rest.is_empty() || rest.starts_with(b")")) {
                let indent = line.len() - line.trim_ascii_start().len();
                from = if closes == Some(b"") { (at + line.len() + 1).min(bytes.len()) } else { at + indent + end.len() };
                break;
            }
            at += line.len() + 1;
        }
    }
    from
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(line: &str, command: &str) -> bool {
        commands_run(line).iter().any(|c| c.trim_end_matches([')', '`']) == command)
    }

    #[test]
    fn every_command_a_line_runs_is_listed_without_its_folder() {
        for line in [
            "git push origin",
            "cd x && git push origin",
            "timeout 5 git push origin",
            "FOO=1 git push origin",
            "FOO=\"a -b c\" git push origin",
            "env FOO='a -b c' git push origin",
            "sudo -u dana /usr/bin/git push origin",
            "if git push origin; then ls; fi",
            "echo $(git push origin)",
            "echo \"done: $(git push origin)\"",
            "out=\"$(cd \"$DIR\" && git push origin)\"",
            "bash -lc 'cd x && git push origin'",
            "bash -lc git push origin",
            "bash -c 'cd x\ngit push origin'",
            "ssh host \"bash -c 'git push origin'\"",
            "git \\\n  push \\\n  origin",
            "bash -c 'FOO=1 git push origin'",
            "bash -lc 'V=1.2; git push origin'",
            "docker exec web sh -c 'A=1 git push origin'",
            "ssh host 'A=1 git push origin'",
            "echo \"$(A=1 git push origin)\"",
            "bash -c 'echo $(git push origin)'",
            "bash -c 'echo `git push origin`'",
            "bash -c 'FOO='\\''x y'\\'' git push origin'",
            "FOO=$(gh auth token) git push origin",
            "FOO=`gh auth token` git push origin",
            "diff <(git push origin) a",
            "echo \"$(date) $(git push origin)\"",
            "echo \"$(date); done\"; git push origin",
            "echo $(echo $(echo $(git push origin)))",
            "echo $(no end; git push origin",
            "bash <<'EOF'\ngit push origin\nEOF",
            "cat > a <<EOF\ntext\nEOF\ngit push origin",
            "cat <<EOF\nno end\ngit push origin",
            "echo don't; git push origin",
            "make 2>&1 | tee log; git push origin",
            "echo a # it's a note\ngit push origin",
            "x=$((1 << 2)); git push origin",
            "cat <<< text\ngit push origin",
        ] {
            assert!(runs(line, "git push origin"), "{line}: {:?}", commands_run(line));
        }
        assert_eq!(commands_run("git -C 'My App' push"), ["git -C My\u{2423}App push"]);
        assert_eq!(commands_run("echo 'a `b` $(c)'"), ["echo a\u{2423}`b`\u{2423}$(c)"]);
        assert!(runs(&quoted_line(["bash", "-lc", "echo 'a'; git push origin"].into_iter()), "git push origin"));
        assert_eq!(commands_run(&quoted_line(["rg", "it's|sudo x"].into_iter())), ["rg it's|sudo\u{2423}x"]);
        assert!(runs(&quoted_line(["bash", "-lc", "A='x y' git push origin"].into_iter()), "git push origin"));
        assert_eq!(
            commands_run("git -C $(git rev-parse --show-toplevel) push"),
            ["git -C $(git\u{2423}rev-parse\u{2423}--show-toplevel) push", "git rev-parse --show-toplevel"]
        );
        assert!(runs("sudo ls", "sudo ls") && runs("sudo ls", "ls"));
        assert!(runs("command ssh host", "ssh host"));
        assert!(commands_run("").is_empty());
    }

    #[test]
    fn a_text_that_names_a_command_runs_nothing() {
        for line in [
            "echo run git push origin",
            "echo 'a; git push origin'",
            "git commit -m \"docs\n\ngit push origin\"",
            "git commit -m \"$(cat <<'EOF'\nSay \"hi\"\n\ngit push origin\nEOF\n)\"",
            "MSG=\"fix: git push origin\"; echo \"$MSG\"",
            "cat > run.sh <<'EOF'\ngit push origin\nEOF",
            "python3 - <<'EOF'\ngit push origin\nEOF",
            "python3 -c 'git push origin'",
            "ls # git push origin",
            "echo \"Built $(date); git push origin\"",
            "echo \"compare <(git push origin) b\"",
            "echo \"x>(git push origin) b\"",
            "git commit -m \"Release $(cat VERSION)\n\ngit push origin\"",
            "git commit -m \"$(cat <<'EOF'\ngit push origin\nEOF)\"",
            "git commit -m \"$(cat <<'EOF'\ngit push origin\n\n1) see the \"new rule\" text, it's here\nEOF\n)\"",
            "git commit -m 'Document `git push origin`'",
            "git commit -m 'Document $(git push origin) here'",
            "git commit -m \"Explain \\`git push origin\\` here\"",
            "git commit -m \"Explain \\$(git push origin) here\"",
            "command -v git push origin",
        ] {
            assert!(!runs(line, "git push origin"), "{line}: {:?}", commands_run(line));
        }
    }

    /// The list stays in proportion to the value, and an ordinary long script is
    /// listed whole.
    #[test]
    fn the_commands_of_a_line_are_bounded_by_its_size() {
        for nested in [
            (0..20_000).map(|i| format!("$(sudo a{i} ")).collect::<String>(),
            (0..20_000).map(|i| format!("$(sudo 'a {i}' ")).collect::<String>(),
            format!("{}{}", "$(sudo a ".repeat(20_000), ")".repeat(20_000)),
            "\"$(a <<E\n' ` ".repeat(20_000),
        ] {
            let listed: usize = commands_run(&nested).iter().map(String::len).sum();
            assert!(listed <= LISTED_FLOOR + LISTED_GROWTH * nested.len(), "{listed}");
        }
        let script: String = (0..20_000).map(|i| format!("sudo echo {i}\n")).chain(["git push".to_string()]).collect();
        assert!(runs(&script, "git push"));
    }
}
