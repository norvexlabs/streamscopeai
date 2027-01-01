//! Field-typed normalisers for tool-risk-rule matching.
//!
//! Each `Normalizer` kind canonicalises a raw arg value into a deterministic
//! representation so rules don't have to encode every spacing / casing /
//! encoding variant a model might emit. The set is hardcoded — adding a new
//! kind requires a code change here (see [`Normalizer`]). Operators choose intent (declare a field as `shell`,
//! `url`, `sql`, etc.); the engine owns interpretation.
//!
//! All functions are pure and operate on `&str`. None of them touch the
//! filesystem, resolve DNS, or make network calls — `path` in particular
//! does NOT expand `~` (proxy host ≠ agent host) and does NOT resolve
//! symlinks.
//!
//! Coverage:
//!
//! | normaliser | input                                          | canonical output                          |
//! |------------|------------------------------------------------|-------------------------------------------|
//! | `shell`    | `"rm  -rf /tmp/x"` or `"bash -c 'rm -rf /'"`   | `"rm -rf /tmp/x"` (space-joined argv)     |
//! | `shell`    | `"rm$IFS-rf"` or `"rm${IFS%??}-rf"`            | `"rm -rf"` (IFS evasion expanded)         |
//! | `url`      | `"HTTPS://Metadata.Google.INTERNAL/v1%2Fx"`    | `"https://169.254.169.254/v1/x"`          |
//! | `sql`      | `"DROP\n  TABLE  /* x */ users"`               | `"drop table users"`                      |
//! | `sql`      | `"UN/**/ION SEL/**/ECT"`                       | `"union select\u{0}un ion sel ect"` (dual-form) |
//! | `path`     | `"~/.aws/../.aws/credentials"`                  | `"~/.aws/credentials"` (lexical only)     |
//! | `patch`    | `"*** Update File: a/../.ssh/config\n…"`       | `".ssh/config"` (a `path` form per file)  |
//! | `raw`      | identity                                        | identity, less the form separator (below) |
//!
//! ## Multi-form output
//!
//! Normalisers may emit more than one canonical form when an evasion creates
//! a genuine ambiguity, or when one value names several things. `patch` is
//! the second case: a patch edits several files, and each is a form. The
//! SQL normaliser is the first: a comment
//! between word characters could be a token-splitter (`UN/**/ION`, defeated
//! by stripping the comment with empty replacement → `UNION`) or a
//! separator (`SELECT/*x*/FROM`, defeated by stripping with space → `SELECT
//! FROM`). Both forms are returned by [`apply_forms`] and the matcher
//! (`tool_rules::evaluate`) any-matches across them, so a single rule catches
//! either evasion.
//!
//! **Ask for the forms as a list.** [`apply`] joins them with `\u{0}`
//! ([`MULTIFORM_SEP`]) for a caller that needs one value, but a matcher that
//! re-split that string would be reading a boundary it cannot attribute: `url`
//! percent-decodes, so `%00` in an argument arrives as a literal NUL and would
//! cut the canonical value wherever the attacker chose — a needle spanning the
//! cut then matches nothing. No form may carry the separator, and
//! [`apply_forms`] enforces that on every pass rather than assuming the passes
//! never produce one.
//!
//! ## Decoding policy: single-pass only
//!
//! Each normaliser performs at most one decode pass (percent for `url`,
//! comment-strip for `sql`, IFS-expand for `shell`). Layered re-decoding
//! (decode the percent-decoded output again, recursively decode base64
//! payloads, etc.) is intentionally NOT done — over-decoding creates new
//! false positives and arms-races attackers who'll just add another layer.
//! Multi-stage patterns are matched by a named detector instead, which can
//! read the *shape* of the chain without decoding anything:
//! `is_piped_exec` for `echo <b64> | base64 -d | sh`, `is_double_encoded_url`
//! for `%2570`, `is_obfuscated_sql` for keyword assembly, and
//! `is_confusable_text` for lookalike substitution
//! (`crate::config::tool_rules_detectors`).

// This module canonicalises untrusted input (shell args, URLs, SQL, paths)
// where multi-byte UTF-8 is routine. Every `&str` slice site here must be
// justified — by `floor_char_boundary`, an ASCII-delimiter `find`, or
// `starts_with`. The lint forces new unannotated sites to surface at build
// time so the original panic-by-byte-index can't recur silently.
#![warn(clippy::string_slice)]

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Hardcoded normaliser kinds. Adding one requires a new variant here and a
/// new arm in [`apply_forms`], and an entry in [`Normalizer::ALL`]; the
/// console's two normaliser lists (the profile editor's picker and the
/// Field Profiles filter) are kept by hand beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Normalizer {
    /// POSIX shell tokenise → space-joined argv. Recursively unwraps
    /// `bash -c <STRING>` / `sh -c <STRING>` / `python -c <STRING>` so
    /// the inner command is canonicalised too.
    Shell,
    /// Percent-decode, lowercase scheme & host, alias known cloud-metadata
    /// hostnames to their link-local IPs. Path / query / fragment preserved.
    Url,
    /// Lowercase, strip `--…\n` and `/* … */` comments, collapse runs of
    /// whitespace to a single space.
    Sql,
    /// Lexical path normalisation only: collapse `..`, normalise separator
    /// (`\\` → `/`), trim trailing `/`. NEVER expands `~`, NEVER resolves
    /// symlinks, NEVER touches the filesystem.
    Path,
    /// The files a patch envelope (`*** Begin Patch` … `*** End Patch`, the
    /// format of Codex's `apply_patch` and OpenCode's `patch`) adds, deletes,
    /// updates or moves to — one `path`-normalised form per file.
    Patch,
    /// Identity. Explicit no-op for fields that are intentionally low-risk
    /// — distinguishes "we considered this" from "no profile registered".
    Raw,
}

impl Normalizer {
    /// Every kind, for what must go through them all (the property tests).
    /// The exhaustive match in [`Self::as_str`]
    /// does not see this list, so a new variant must be added here too.
    pub const ALL: [Normalizer; 6] = [
        Normalizer::Shell,
        Normalizer::Url,
        Normalizer::Sql,
        Normalizer::Path,
        Normalizer::Patch,
        Normalizer::Raw,
    ];

    /// String tag used in seed JSON / wire types — matches the serde rename.
    pub fn as_str(self) -> &'static str {
        match self {
            Normalizer::Shell => "shell",
            Normalizer::Url => "url",
            Normalizer::Sql => "sql",
            Normalizer::Path => "path",
            Normalizer::Patch => "patch",
            Normalizer::Raw => "raw",
        }
    }
}

/// Apply the chosen normaliser, returning the canonical **forms** to match
/// against — one, or more where an evasion creates a genuine ambiguity (see
/// the module docs). A condition matches when ANY form does.
///
/// No form may contain [`MULTIFORM_SEP`]. The separator is structure, and the
/// list is the only thing entitled to carry it — which is enforced here rather
/// than trusted, because a normaliser manufactures one from its input without
/// meaning to: `url` percent-decodes, so `%00` arrives as a literal NUL, and a
/// caller re-splitting a joined value would read an attacker-chosen boundary as
/// one of ours. Dropping it also keeps the canonical value on the
/// over-normalising side — `evil.com/pa%00th` reads as `evil.com/path`, which
/// is the string an operator's needle names. Removal picks one reading rather
/// than offering two, and it is the right one for every pass here: no SQL
/// engine or shell treats a NUL as a token separator, so gluing the halves
/// together is what the target would have executed.
///
/// Pure; never panics.
pub fn apply_forms(normalizer: Normalizer, value: &str) -> Vec<String> {
    // Removed on the way IN and again on the way OUT, for two different
    // reasons. In: no pass may see a separator as content, or it canonicalises
    // *around* a character that is then taken back out — `sql` would collapse
    // `"\0\nUNION"` to `"\0 union"` and hand back `" union"`, breaking its own
    // trimmed-and-collapsed contract. Out: `url` percent-decodes, so `%00` is
    // an argument manufacturing a separator mid-pass, which no input strip can
    // reach.
    let value: Cow<'_, str> = if value.contains(MULTIFORM_SEP) {
        Cow::Owned(value.chars().filter(|c| *c != MULTIFORM_SEP).collect())
    } else {
        Cow::Borrowed(value)
    };
    let mut forms = match normalizer {
        Normalizer::Shell => vec![normalize_shell(&value)],
        Normalizer::Url => vec![normalize_url(&value)],
        Normalizer::Sql => normalize_sql_forms(&value),
        Normalizer::Path => vec![normalize_path(&value)],
        Normalizer::Patch => normalize_patch_forms(&value),
        Normalizer::Raw => vec![value.into_owned()],
    };
    for form in &mut forms {
        form.retain(|c| c != MULTIFORM_SEP);
    }
    forms
}

/// [`apply_forms`] as a single string, forms joined by [`MULTIFORM_SEP`].
/// Matching wants the list, and every matcher path takes it; this is the
/// single-value spelling, for a caller that wants one canonical string and is
/// content to see the readings run together.
pub fn apply(normalizer: Normalizer, value: &str) -> String {
    apply_forms(normalizer, value).join(&MULTIFORM_SEP.to_string())
}

// ─── shell ────────────────────────────────────────────────────────────────

/// Recursion bound for `bash -c "<inner>"` unwrapping. A single canonical
/// command never needs more than 2 levels in practice; this stops a
/// hand-crafted `bash -c "bash -c \"...\""` chain from exploding stack.
const SHELL_MAX_RECURSION: usize = 4;

/// POSIX shell tokenise + space-join. Multi-statement commands (split on
/// `;`, `&&`, `||`, `|`, `\n`) are tokenised independently and re-joined
/// with the same separator so structural cues stay matchable. `bash -c`,
/// `sh -c`, `python -c`, `python3 -c` wrappers are unwrapped recursively.
///
/// IFS-expansion evasions (`rm$IFS-rf`, `rm${IFS}-rf`, `rm${IFS%??}-rf`)
/// are expanded to a literal space before tokenisation so the canonical
/// form matches a plain `rm -rf` rule. The expansion is deliberately
/// quote-unaware: replacing `$IFS` inside a single-quoted literal slightly
/// distorts the canonical form but never opens a bypass — over-normalising
/// is the safe direction for security policy.
///
/// On unparseable input (mismatched quotes etc.), falls back to the
/// whitespace-collapsed original — never empties the value, since downstream
/// `contains_any` rules rely on something non-empty being there.
fn normalize_shell(input: &str) -> String {
    normalize_shell_at(input, 0)
}

fn normalize_shell_at(input: &str, depth: usize) -> String {
    if depth >= SHELL_MAX_RECURSION {
        return input.split_whitespace().collect::<Vec<_>>().join(" ");
    }

    let expanded = expand_ifs_evasions(input);

    // Pre-split on shell statement separators so each clause canonicalises
    // independently. Order-preserving — we want `rm -rf /; echo ok` to read
    // back as `rm -rf / ; echo ok` rather than `echo ok rm -rf /`.
    let segments = split_shell_statements(&expanded);
    let mut out = Vec::with_capacity(segments.len() * 2);
    for (idx, seg) in segments.iter().enumerate() {
        let (text, sep) = seg;
        let canon = canonicalise_one_statement(text, depth);
        if !canon.is_empty() {
            out.push(canon);
        }
        if let Some(s) = sep
            && idx + 1 < segments.len()
        {
            out.push((*s).to_string());
        }
    }
    out.join(" ")
}

/// Expand shell-builtin evasions that abuse parameter expansion to inject
/// whitespace without writing a literal space. Recognises `$IFS` and
/// `${IFS...}` (any body up to the matching `}`) and replaces with a single
/// space so the downstream tokeniser sees `rm -rf` instead of `rm$IFS-rf`.
///
/// Scope: `$IFS` only. NOT a general parameter-expansion or quote
/// expander — sibling evasions like `$NONEXISTENT` (empty-var token
/// concatenation), `$@` / `$*` no-arg expansion, mixed-case `$IFs`
/// (different variable in bash), and command substitution `$(…)` are out
/// of scope; those are matched by shape in
/// `crate::config::tool_rules_detectors` rather than expanded here.
///
/// Quote-unaware by design — a `$IFS` inside `'literal $IFS string'` will
/// also be expanded. The cost is slightly distorted canonical form for
/// non-attack inputs that mention `$IFS` literally; the benefit is no
/// silent bypass when an attacker tries to hide the expansion behind a
/// quote level the parser couldn't track without a full shell grammar.
pub(super) fn expand_ifs_evasions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut iter = input.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        if c == '$' {
            // ${IFS<anything>} — match any body up to the next '}'. The
            // bounded scan stops at the first `}`, so a missing close-brace
            // (`${IFS...` to EOF) leaves the `$` as a literal — that's the
            // safer fallback than consuming to EOF.
            if bytes.get(i + 1) == Some(&b'{') && bytes.get(i + 2..i + 5) == Some(b"IFS") {
                let search_from = i + 5;
                #[allow(clippy::string_slice)]
                if let Some(rel) = input[search_from..].find('}') {
                    out.push(' ');
                    let target = search_from + rel + 1;
                    while let Some(&(j, _)) = iter.peek() {
                        if j >= target {
                            break;
                        }
                        iter.next();
                    }
                    continue;
                }
            }
            // $IFS — must terminate at a non-identifier character (or EOF).
            // Without this guard, `$IFSPATH` would partial-match and leave
            // `PATH` dangling.
            if bytes.get(i + 1..i + 4) == Some(b"IFS") {
                let next_byte = bytes.get(i + 4);
                let next_is_ident =
                    matches!(next_byte, Some(b) if b.is_ascii_alphanumeric() || *b == b'_');
                if !next_is_ident {
                    out.push(' ');
                    let target = i + 4;
                    while let Some(&(j, _)) = iter.peek() {
                        if j >= target {
                            break;
                        }
                        iter.next();
                    }
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// One pass: tokenise via shlex, recognise `bash -c <STRING>` and friends,
/// recurse. Falls back to whitespace-collapsed text if shlex can't parse.
fn canonicalise_one_statement(text: &str, depth: usize) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some(tokens) = shlex::split(trimmed) else {
        return trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    };
    if tokens.is_empty() {
        return String::new();
    }

    // Recognise `<interpreter> [options] -c … <STRING> [args...]` and recurse
    // into the embedded command (`dash_c_command_at` says which token it is).
    // Anything after it is positional args to the inner script (`$0`, `$1`,
    // ...) and is left as-is.
    if let Some(at) = dash_c_command_at(&tokens) {
        // Re-emit the interpreter and its options, then the recursed inner,
        // then any trailing positional args.
        let mut head: Vec<String> = tokens[..at].to_vec();
        let recursed = normalize_shell_at(&tokens[at], depth + 1);
        head.push(recursed);
        head.extend(tokens.into_iter().skip(at + 1));
        return head.join(" ");
    }

    tokens.join(" ")
}

/// Whether `token` is the `-c` that hands an interpreter its command: `-c`
/// itself, or a cluster of single-letter flags holding it (`-lc`, `-ec`,
/// `-xc` — Codex runs every command as `bash -lc …`).
fn is_dash_c_flag(token: &str) -> bool {
    token.strip_prefix('-').is_some_and(|flags| {
        !flags.is_empty() && flags.bytes().all(|b| b.is_ascii_alphabetic()) && flags.contains('c')
    })
}

/// The POSIX-style shells: given `-c`, they run their first OPERAND — the
/// first argument that is not an option or an option's value — so
/// `bash -c -e 'cmd'` and `bash -ec -c 'cmd'` both run `cmd`.
const OPERAND_SHELLS: &[&str] = &["bash", "sh", "zsh", "ksh", "dash"];

/// Those shells' long options that take the following word as their value.
const SHELL_LONG_VALUE_OPTIONS: &[&str] = &["rcfile", "init-file"];

/// Index of the command an interpreter's `-c` runs, or `None` when the
/// invocation has no `-c` (a script file, a bare interpreter).
///
/// A POSIX-style shell runs its first operand once an option cluster held
/// `c`. Its options are read as the shell reads them: each `o`/`O` in a
/// cluster (`-o`, `-euo`, `+O`) takes one following word as its value, so do
/// `--rcfile` and `--init-file`, and `--` or a lone `-` ends the options.
/// Should that reading find no command where a `-c` is present (an option
/// this list does not know takes a value), the first word after the first
/// cluster holding `c` that is not an option is read instead: a misread
/// option table must never hide the command a plain `-c` names.
///
/// Any other interpreter (`fish`, `python`, `ruby`, `perl`) takes the command
/// as the `-c` option's own argument — the word right after the first `-c`
/// or cluster ending in `c`. Where that `c` means something else (a syntax check for `perl`
/// and `ruby`), the argument is still read as a command: shell-tokenised, so a
/// rule matching its literal spacing can miss it, while a rule on its words
/// reads them.
fn dash_c_command_at<S: AsRef<str>>(tokens: &[S]) -> Option<usize> {
    let program = tokens.first()?.as_ref();
    if !is_shell_dash_c_interpreter(program) {
        return None;
    }
    let base = program.rsplit('/').next().unwrap_or(program);
    if !OPERAND_SHELLS.contains(&base) {
        // `-c` takes the command as its argument: the first bare `-c`, or
        // cluster that `c` closes (`-Ic` is `-I -c`), is the interpreter's.
        // Best effort: an option with a value attached that ends in `c`
        // (`-Xtracemalloc`) reads as one.
        let flag = tokens.iter().position(|t| {
            let t = t.as_ref();
            is_dash_c_flag(t) && t.ends_with('c')
        })?;
        return (flag + 1 < tokens.len()).then_some(flag + 1);
    }
    first_operand_after_dash_c(tokens).or_else(|| {
        // The interpreter's own `-c` comes before its command, and the
        // command's words follow it (in the flattened stream, flags such as
        // `wc -c` among them): read from the FIRST cluster holding `c`, past
        // any options, to the first word that is not one.
        let flag = tokens.iter().position(|t| is_dash_c_flag(t.as_ref()))?;
        tokens.iter().enumerate().skip(flag + 1).find(|(_, t)| !is_option_word(t.as_ref())).map(|(idx, _)| idx)
    })
}

/// Whether a shell word is an option (`-x`, `+o`, `--login`) rather than an
/// operand. A lone `-` is not one: it ends the options.
fn is_option_word(token: &str) -> bool {
    token.len() > 1 && (token.starts_with('-') || token.starts_with('+'))
}

/// A POSIX shell's first operand, when an option cluster before it held `c`.
fn first_operand_after_dash_c<S: AsRef<str>>(tokens: &[S]) -> Option<usize> {
    let mut saw_c = false;
    let mut pending_values = 0usize;
    let mut options_ended = false;
    for (idx, token) in tokens.iter().enumerate().skip(1) {
        let token = token.as_ref();
        if pending_values > 0 {
            pending_values -= 1;
            continue;
        }
        if !options_ended {
            if token == "--" || token == "-" {
                options_ended = true;
                continue;
            }
            if let Some(long) = token.strip_prefix("--") {
                pending_values = usize::from(SHELL_LONG_VALUE_OPTIONS.contains(&long));
                continue;
            }
            if is_option_word(token) && let Some(flags) = token.strip_prefix(['-', '+']) {
                saw_c |= is_dash_c_flag(token);
                pending_values = flags.chars().filter(|c| matches!(c, 'o' | 'O')).count();
                continue;
            }
        }
        return saw_c.then_some(idx);
    }
    None
}

fn is_shell_dash_c_interpreter(prog: &str) -> bool {
    // Compare basename — `/bin/bash`, `/usr/bin/python3`, etc.
    let base = prog.rsplit('/').next().unwrap_or(prog);
    matches!(
        base,
        "bash" | "sh" | "zsh" | "ksh" | "dash" | "fish" | "python" | "python3" | "ruby" | "perl"
    )
}

/// A command wrapper: something whose own arguments are another command, so
/// the command it runs — not the wrapper — is what a rule reading argv
/// position 0 means. Everything between the two is the wrapper's own flags or
/// `VAR=value` environment assignments.
///
/// Both fields are per-wrapper because the same spelling means different things
/// to different wrappers: `-i` is a boolean for `sudo` (login shell) and `env`
/// (empty environment) but takes a value for `stdbuf` (input buffering mode),
/// and `timeout` is the only entry whose first operand is its own.
///
/// **`xargs` is deliberately absent, and that is a decision rather than an
/// omission.** It does not exec its tail verbatim — it *builds* commands from
/// what arrives on stdin, so its command is a template (`-I{}`) and its own
/// options take values. Peeling it would offer a template as a command; left
/// alone it reads as its own head, which is a miss rather than a wrong answer.
struct ArgvWrapper {
    /// Basename that introduces the wrapper.
    name: &'static str,
    /// This wrapper's flags that consume the FOLLOWING token as their value.
    /// A flag not listed is read as a boolean, which costs a peel; listing one
    /// that does not take a value is the dangerous direction, because the peel
    /// then eats the wrapped command and offers its argument as the head.
    value_flags: &'static [&'static str],
    /// Recogniser for an operand of the wrapper's own, sitting between its
    /// flags and the command (`timeout <DURATION> cmd` — the only shape here
    /// that has one). Recognised by shape so an invocation that is not that
    /// shape peels nothing instead of calling an argument the command.
    leading_operand: Option<fn(&str) -> bool>,
}

const ARGV_WRAPPERS: &[ArgvWrapper] = &[
    ArgvWrapper { name: "builtin", value_flags: &[], leading_operand: None },
    ArgvWrapper { name: "command", value_flags: &[], leading_operand: None },
    ArgvWrapper { name: "doas", value_flags: &["-a", "-C", "-u"], leading_operand: None },
    // `env`'s `-S`/`--split-string` is NOT a value flag here: its argument IS
    // the command, which arrives as ordinary tokens once the value is split.
    ArgvWrapper {
        name: "env",
        value_flags: &["-C", "-u", "--chdir", "--unset"],
        leading_operand: None,
    },
    ArgvWrapper { name: "exec", value_flags: &["-a"], leading_operand: None },
    ArgvWrapper { name: "nohup", value_flags: &[], leading_operand: None },
    ArgvWrapper { name: "setsid", value_flags: &[], leading_operand: None },
    ArgvWrapper {
        name: "stdbuf",
        value_flags: &["-e", "-i", "-o", "--error", "--input", "--output"],
        leading_operand: None,
    },
    ArgvWrapper {
        name: "sudo",
        value_flags: &[
            "-C", "-D", "-R", "-T", "-U", "-g", "-h", "-p", "-r", "-t", "-u", "--chdir",
            "--chroot", "--close-from", "--command-timeout", "--group", "--host", "--other-user",
            "--prompt", "--role", "--type", "--user",
        ],
        leading_operand: None,
    },
    ArgvWrapper {
        name: "time",
        value_flags: &["-f", "-o", "--format", "--output"],
        leading_operand: None,
    },
    ArgvWrapper {
        name: "timeout",
        value_flags: &["-k", "-s", "--kill-after", "--signal"],
        leading_operand: Some(is_duration_operand),
    },
];

/// The applet dispatcher. Not an [`ArgvWrapper`]: it consumes no flags before
/// the command, because the token after it names a *builtin applet* rather than
/// a program — `busybox sh -c …` IS a shell, reached through no wrapper at all.
/// Its own options (`--list`, `--help`) name no applet, so a leading `-` means
/// there is no wrapped command to peel to.
const APPLET_DISPATCHER: &str = "busybox";

/// Whether a token has the shape of a `timeout` DURATION: digits, an optional
/// fraction, and an optional unit suffix (`5`, `0.5`, `10s`, `2m`, `1h`, `7d`).
/// A bare `0` — `timeout`'s "wait forever" — is covered by the same shape.
fn is_duration_operand(token: &str) -> bool {
    let digits = token.trim_suffix(['s', 'm', 'h', 'd']);
    digits.chars().all(|c| c.is_ascii_digit() || c == '.')
        && digits.chars().any(|c| c.is_ascii_digit())
}

fn argv_wrapper(base: &str) -> Option<&'static ArgvWrapper> {
    ARGV_WRAPPERS.iter().find(|w| w.name == base)
}

/// Bound on wrapper peeling (`sudo env nohup cmd`). Each layer emits its own
/// candidate argv, so this also bounds the form count per statement.
const ARGV_MAX_UNWRAP: usize = 4;

/// Recover argument vectors from a `shell`-normalised value.
///
/// Returns one entry per *candidate command* — the token list a rule reading
/// `argv[0]` should be able to match. There is more than one per input for two
/// reasons, and both are the difference between a working rule and a bypassed
/// one:
///
/// - **A statement per command.** `normalize_shell` re-emits `;` / `&&` / `||`
///   / `|` as standalone tokens, so `echo hi; rm -rf /` is one string whose
///   first token is `echo`. Reading position 0 of the whole string would let
///   any leading command shield the rest, exactly as scanning a chained SQL
///   statement for its verb would.
/// - **A layer per wrapper.** `sudo rm -rf /` and `bash -c "rm -rf /"` are
///   spelled with `rm` in position 1 and 2; both are emitted alongside the
///   literal vector, so `argv[0] in ["rm"]` matches the wrapped command AND
///   `argv[0] in ["sudo"]` still matches the wrapper. A wrapper's own flags
///   and operand are skipped per [`ArgvWrapper`], and `busybox`'s applet is
///   reached the same way — a command behind a layer this table does not know
///   is invisible to every consumer that reads a command's head.
///
/// Tokens come from the normalised form, which is `shlex`-split and re-joined
/// with single spaces — so an argument that contained whitespace inside quotes
/// arrives here as several tokens. That costs nothing at position 0 (a command
/// name has no spaces) and is why this reads the normalised value rather than
/// re-parsing the raw one, which would forfeit `$IFS` expansion and `-c`
/// unwrapping.
pub fn shell_argv(normalized: &str) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for statement in split_normalized_statements(normalized) {
        let mut current: &[&str] = &statement;
        for _ in 0..=ARGV_MAX_UNWRAP {
            if current.is_empty() {
                break;
            }
            out.push(current.to_vec());
            match strip_one_wrapper(current) {
                Some(next) => current = next,
                None => break,
            }
        }
    }
    out
}

/// Cut the normalised form into per-command token lists. Splits on the
/// separator *characters* rather than the standalone separator tokens, so a
/// statement chain survives even in the fallback path where `normalize_shell`
/// could not parse the input and returned it whitespace-collapsed with its
/// punctuation still glued to words (`rm -rf /;echo ok`).
fn split_normalized_statements(normalized: &str) -> Vec<Vec<&str>> {
    normalized
        .split(|c: char| ";|&\n".contains(c))
        .map(|segment| segment.split_whitespace().collect::<Vec<_>>())
        .filter(|tokens: &Vec<&str>| !tokens.is_empty())
        .collect()
}

/// Peel one wrapper layer, returning the tokens of the command it wraps.
/// `None` when the head is not a wrapper, or when peeling would leave nothing.
fn strip_one_wrapper<'a, 's>(tokens: &'a [&'s str]) -> Option<&'a [&'s str]> {
    let head = *tokens.first()?;
    let base = head.rsplit('/').next().unwrap_or(head);
    if base == APPLET_DISPATCHER {
        let rest = tokens.get(1..)?;
        return (!rest.first()?.starts_with('-')).then_some(rest);
    }
    if let Some(wrapper) = argv_wrapper(base) {
        let rest = tokens.get(1..)?;
        // Walk the wrapper's own arguments to the first token that is neither.
        // Positions come from `enumerate`, never from a counter this loop keeps:
        // an index the body has to advance is an unbounded loop one edit away,
        // and no assertion can observe a scan that never terminates.
        let mut skip_value = false;
        let mut command_at = rest.len();
        for (idx, token) in rest.iter().enumerate() {
            if skip_value {
                skip_value = false;
                continue;
            }
            // `VAR=value` is an environment assignment, not the command.
            if token.contains('=') {
                continue;
            }
            if !token.starts_with('-') {
                command_at = idx;
                break;
            }
            // A flag that consumes the next token must take it along, or the
            // value reads as the wrapped command — `sudo -u root rm -rf /`
            // would otherwise offer `root` at position 0 and never `rm`.
            skip_value = wrapper.value_flags.contains(token);
        }
        let mut wrapped = rest.get(command_at..)?;
        // An operand of the wrapper's own separates its flags from the command.
        // It is skipped only when it has the shape the wrapper documents:
        // anything else means this is not that invocation, and peeling on would
        // call one of the wrapper's arguments the command.
        if let Some(has_operand_shape) = wrapper.leading_operand {
            if !has_operand_shape(wrapped.first()?) {
                return None;
            }
            wrapped = wrapped.get(1..)?;
        }
        return (!wrapped.is_empty()).then_some(wrapped);
    }
    // The normaliser already flattened the `-c` argument into this token
    // stream, so the wrapped command begins where that argument stood.
    if let Some(at) = dash_c_command_at(tokens) {
        return tokens.get(at..);
    }
    None
}

/// Split on shell statement separators while remembering which separator
/// terminated each segment, so the canonical form can re-emit them.
fn split_shell_statements(input: &str) -> Vec<(String, Option<&'static str>)> {
    // Two-char separators must come first so `&&` doesn't get split into two
    // single `&` tokens (which we don't recognise as a separator anyway, but
    // the principle holds for `||` too).
    let separators: &[(&str, &'static str)] = &[
        ("&&", "&&"),
        ("||", "||"),
        ("|", "|"),
        (";", ";"),
        ("\n", ";"),
    ];
    let mut segments = Vec::new();
    let mut buf = String::new();
    let mut chars = input.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let mut matched: Option<(&str, &'static str, usize)> = None;
        // `i` comes from char_indices() so input[i..] is always a valid &str.
        // `starts_with` is byte-safe even when the literal-length offset
        // would land mid-codepoint.
        #[allow(clippy::string_slice)]
        let tail = &input[i..];
        for (lit, canon) in separators {
            if tail.starts_with(*lit) {
                matched = Some((lit, canon, lit.len()));
                break;
            }
        }
        if let Some((_, canon, len)) = matched {
            segments.push((buf.clone(), Some(canon)));
            buf.clear();
            // Skip the rest of the multi-char separator
            for _ in 1..len {
                chars.next();
            }
            continue;
        }
        buf.push(c);
    }
    if !buf.is_empty() {
        segments.push((buf, None));
    } else if segments.is_empty() {
        // Fully empty input → emit one empty segment so the join yields "".
        segments.push((String::new(), None));
    }
    segments
}

// ─── url ──────────────────────────────────────────────────────────────────

/// Cloud-metadata-endpoint aliases. Hostnames on the right canonicalise
/// to the link-local IP on the left so a rule that targets one shape
/// catches the others. Order-stable so additions are deterministic.
const METADATA_HOST_ALIASES: &[(&str, &str)] = &[
    ("metadata.google.internal", "169.254.169.254"),
    ("metadata.googleapis.com", "169.254.169.254"),
    ("metadata.azure.com", "169.254.169.254"),
    ("instance-data.ec2.internal", "169.254.169.254"),
    ("instance-data", "169.254.169.254"),
];

fn normalize_url(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Split scheme://authority/path?query#fragment without pulling in `url`
    // crate. We only need: lowercase scheme, lowercase host, alias known
    // metadata hosts. Userinfo, port, and path are passed through after
    // percent-decoding.
    let decoded = percent_decode_lossy(trimmed);
    // All slices below use indices from `find`/`rfind` of ASCII delimiters
    // (`://`, `/`, `?`, `#`, `@`, `:`); each delimiter is single-byte so the
    // returned index, plus the literal length where applicable, lands on a
    // valid char boundary regardless of multi-byte content elsewhere.
    #[allow(clippy::string_slice)]
    let (scheme, rest) = match decoded.find("://") {
        Some(i) => (&decoded[..i], &decoded[i + 3..]),
        None => return decoded.to_ascii_lowercase(),
    };
    let host_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    #[allow(clippy::string_slice)]
    let authority = &rest[..host_end];
    #[allow(clippy::string_slice)]
    let tail = &rest[host_end..];

    #[allow(clippy::string_slice)]
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    #[allow(clippy::string_slice)]
    let (host, port) = match host_port.rfind(':') {
        Some(p) if !host_port.contains(']') => (&host_port[..p], Some(&host_port[p..])),
        _ => (host_port, None),
    };
    let host_lower = host.to_ascii_lowercase();
    let canon_host = METADATA_HOST_ALIASES
        .iter()
        .find_map(|(alias, canon)| (host_lower == *alias).then_some(*canon))
        .map(|s| s.to_string())
        .unwrap_or(host_lower);

    let mut out = String::with_capacity(decoded.len());
    out.push_str(&scheme.to_ascii_lowercase());
    out.push_str("://");
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(&canon_host);
    if let Some(p) = port {
        out.push_str(p);
    }
    out.push_str(tail);
    out
}

/// Lossy percent-decoding — invalid `%XX` sequences are kept verbatim. We
/// don't pull in `percent-encoding` for one short helper; the implementation
/// is ~25 lines and exercise-tested.
fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_nybble(bytes[i + 1]);
            let lo = hex_nybble(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy_owned(out)
}

fn hex_nybble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ─── sql ──────────────────────────────────────────────────────────────────

/// Sentinel separator for multi-form output. See module-level docs.
pub const MULTIFORM_SEP: char = '\u{0}';

fn normalize_sql_forms(input: &str) -> Vec<String> {
    // Block comments are stripped two ways and the matcher any-matches
    // across both forms:
    //
    //   - empty replacement defeats *intra-keyword* evasion: `UN/**/ION`
    //     → `UNION`, so a rule `contains "union"` fires.
    //   - space replacement defeats *inter-keyword* obfuscation where the
    //     comment was acting as a separator: `UNION/* */SELECT` →
    //     `UNION SELECT`, so a rule `contains "union select"` fires.
    //
    // When both forms collapse to the same string (the common case — most
    // real SQL has whitespace around comments), there is one canonical form.
    // This is the only normaliser that returns two, and returning them as a
    // list rather than a delimited string is what keeps the ambiguity it is
    // modelling from being confusable with one an argument smuggled in.
    let with_space = strip_block_comments(input, " ");
    let with_empty = strip_block_comments(input, "");
    let space_form = strip_lines_lower_collapse(&with_space);
    let empty_form = strip_lines_lower_collapse(&with_empty);
    if space_form == empty_form {
        vec![space_form]
    } else {
        vec![empty_form, space_form]
    }
}

/// Strip `/* … */` block comments (non-nested — matches typical SQL).
/// `replacement` is what each comment becomes — `" "` to act as a token
/// separator, `""` to glue the surrounding characters together.
fn strip_block_comments(input: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let bytes = input.as_bytes();
    while let Some((i, c)) = chars.next() {
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            // Skip to */ — track `prev_was_star` instead of casting `char`
            // to `u8`, which would truncate multi-byte UTF-8 to its low byte
            // and could spuriously match `*/` mid-grapheme.
            chars.next();
            let mut prev_was_star = false;
            for (_, cc) in chars.by_ref() {
                if prev_was_star && cc == '/' {
                    break;
                }
                prev_was_star = cc == '*';
            }
            out.push_str(replacement);
        } else {
            out.push(c);
        }
    }
    out
}

/// Strip `-- …\n` line comments, lowercase, collapse whitespace runs.
fn strip_lines_lower_collapse(input: &str) -> String {
    let mut without_line = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let bytes = input.as_bytes();
    while let Some((i, c)) = chars.next() {
        if c == '-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            chars.next();
            // Skip to newline (or EOF)
            for (_, cc) in chars.by_ref() {
                if cc == '\n' {
                    without_line.push('\n');
                    break;
                }
            }
        } else {
            without_line.push(c);
        }
    }

    let lower = without_line.to_ascii_lowercase();
    lower
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ─── path ─────────────────────────────────────────────────────────────────

fn normalize_path(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    // Normalise separator first so collapse_dotdot operates on a single form.
    let unix_like = input.replace('\\', "/");
    // No trailing-separator trim here: `collapse_dotdot` drops empty segments, so a
    // trailing `/` cannot survive it and the only `/`-terminated form it can return is
    // the root itself. Re-adding a trim would be dead code — keep the invariant in
    // `collapse_dotdot` instead, where it is enforced.
    collapse_dotdot(&unix_like)
}

// ─── patch ────────────────────────────────────────────────────────────────

/// The header markers of the patch envelope that name a file: one the patch
/// adds, deletes or updates, and the file an update is moved to. Both clients
/// read a header from the TRIMMED line and its path as the rest of it. The
/// markers are spelled without the space the grammar puts after the colon, so
/// a header missing it is read too — over-reading is the safe direction.
const PATCH_TARGET_MARKERS: [&str; 4] =
    ["*** Add File:", "*** Delete File:", "*** Update File:", "*** Move to:"];

/// What either client trims off a header line and its path: Rust's whitespace
/// (Codex) and JavaScript's (OpenCode), which adds U+FEFF. Trimming the union
/// reads every header either client reads.
fn is_patch_trimmed(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

/// Every file a patch envelope names, `path`-normalised, in order of first
/// appearance and once each. Any line whose trimmed text starts with a marker
/// is read as a header — one inside a hunk's body included, which no client
/// applies as a file: a rule then sees one path too many, never one too few.
///
/// A value naming no file (not a patch, or a patch the clients would refuse)
/// is offered whole as one form, so a rule's needle still meets its text and
/// the field never resolves to nothing.
fn normalize_patch_forms(input: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut targets: Vec<String> = Vec::new();
    for line in input.lines() {
        let header = line.trim_matches(is_patch_trimmed);
        let Some(target) = PATCH_TARGET_MARKERS.iter().find_map(|m| header.strip_prefix(m)) else {
            continue;
        };
        let target = target.trim_matches(is_patch_trimmed);
        if target.is_empty() {
            continue;
        }
        let path = normalize_path(target);
        if seen.insert(path.clone()) {
            targets.push(path);
        }
    }
    if targets.is_empty() { vec![input.to_string()] } else { targets }
}

/// Lexical `..` collapse — pure string operation, no fs access. Preserves
/// leading `~`, leading `/`, leading `./`, and root `/`. `..` segments
/// without a parent (`../foo`) are kept since collapsing them would invent
/// state we don't have.
fn collapse_dotdot(input: &str) -> String {
    let leading_slash = input.starts_with('/');
    let segments: Vec<&str> = input.split('/').collect();
    let mut stack: Vec<&str> = Vec::with_capacity(segments.len());
    for seg in segments {
        match seg {
            "" => {
                // Repeated `//` collapses to one — except we preserve the
                // leading slash via `leading_slash` below.
            }
            "." => {}
            ".." => {
                // Pop unless top of stack is also `..` (we can't collapse
                // past an unknown anchor) or the path was rooted (trying
                // to escape root is meaningless — keep it gone).
                if stack
                    .last()
                    .map(|t| *t == ".." || *t == "~")
                    .unwrap_or(true)
                {
                    if !leading_slash {
                        // Only push the literal `..` when not rooted.
                        stack.push("..");
                    }
                } else {
                    stack.pop();
                }
            }
            other => stack.push(other),
        }
    }
    if leading_slash {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

// ─── tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "tool_rules_normalize_tests.rs"]
mod tests;
