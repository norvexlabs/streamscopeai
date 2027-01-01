use super::*;

#[test]
fn every_normaliser_kind_is_listed_once() {
    // The schema is derived from the enum itself, so it names every
    // variant; `ALL` is the hand-kept list that must match it.
    let schema = serde_json::to_value(<Normalizer as utoipa::PartialSchema>::schema())
        .expect("the schema serialises");
    let derived: Vec<&str> = schema["enum"]
        .as_array()
        .expect("a string enum's schema lists its values")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let listed: Vec<&str> = Normalizer::ALL.iter().map(|n| n.as_str()).collect();
    assert_eq!(listed, derived);
}

#[test]
fn shell_unwraps_a_clustered_dash_c() {
    assert_eq!(normalize_shell("bash -lc 'rm  -rf /'"), "bash -lc rm -rf /");
    let heads: Vec<&str> =
        shell_argv("bash -lc rm -rf /").iter().filter_map(|a| a.first().copied()).collect();
    assert_eq!(heads, ["bash", "rm"]);
    // A double-dash option is not a cluster, and a flag without `c` is not `-c`.
    assert!(!is_dash_c_flag("--c"));
    assert!(!is_dash_c_flag("-l"));
    assert!(!is_dash_c_flag("-"));
    assert!(!is_dash_c_flag("-1c"));
}

#[test]
fn a_shell_runs_its_first_operand_after_its_options() {
    fn at(line: &str) -> Option<&str> {
        let tokens: Vec<&str> = line.split(' ').collect();
        dash_c_command_at(&tokens).map(|i| tokens[i])
    }
    // A shell runs the first operand once an option cluster held `c`,
    // wherever the cluster sat and whatever options follow it.
    assert_eq!(at("bash -ec -c CMD"), Some("CMD"));
    assert_eq!(at("bash -c -e CMD"), Some("CMD"));
    assert_eq!(at("bash -o pipefail -c CMD"), Some("CMD"));
    assert_eq!(at("/bin/sh -c -- CMD"), Some("CMD"));
    assert_eq!(at("zsh +x -lc CMD arg0"), Some("CMD"));
    // No `-c`: a script file, not a command string.
    assert_eq!(at("bash script.sh"), None);
    assert_eq!(at("bash -e script.sh"), None);
    // `python` takes the command as the option's own argument.
    assert_eq!(at("python3 -W ignore -c CMD"), Some("CMD"));
    assert_eq!(at("python3 -Ic CMD"), Some("CMD"));
    // A `-c` with nothing after it names no command.
    assert_eq!(at("bash -c"), None);
    assert_eq!(at("python3 -c"), None);
    // An `o` in a cluster takes the next word, as do the long options with
    // a value; a lone `-` ends the options like `--`.
    assert_eq!(at("bash -euo pipefail -c CMD"), Some("CMD"));
    assert_eq!(at("bash -co pipefail CMD"), Some("CMD"));
    assert_eq!(at("bash --rcfile /dev/null -c CMD"), Some("CMD"));
    assert_eq!(at("bash --login -c CMD"), Some("CMD"));
    assert_eq!(at("sh -c - CMD"), Some("CMD"));
    // An option this table does not know to take a value still leaves the
    // word after `-c` read as the command.
    assert_eq!(at("bash --unknown-with-value VALUE -c CMD"), Some("CMD"));
    // ...and in the flattened stream the command's own `-c` (`wc -c`)
    // never stands in for the interpreter's.
    assert_eq!(at("bash --unknown-with-value VALUE -c wc -c secret"), Some("wc"));
    // A non-POSIX interpreter's `c` closes its cluster: an option with a
    // value holding a `c` is not `-c`.
    assert_eq!(at("fish -dconfig -c CMD"), Some("CMD"));
}

#[test]
fn patch_reads_every_file_header_once() {
    let patch = "*** Begin Patch\r\n\
                     *** Add File: new.txt\r\n+hi\r\n\
                     *** Delete File: old/../gone.txt\r\n\
                     \t*** Update File:src/a.rs  \r\n\
                     *** Move to: src/b.rs\r\n@@\r\n-a\r\n+b\r\n\
                     *** Update File: new.txt\r\n\
                     *** End Patch";
    assert_eq!(normalize_patch_forms(patch), ["new.txt", "gone.txt", "src/a.rs", "src/b.rs"]);
}

#[test]
fn a_patch_header_with_no_path_names_no_file() {
    assert_eq!(normalize_patch_forms("*** Move to:   \n"), ["*** Move to:   \n"]);
    assert_eq!(normalize_patch_forms(""), [""]);
}

/// The SQL forms as one string — the shape the assertions below read.
fn normalize_sql(input: &str) -> String {
    normalize_sql_forms(input).join(&MULTIFORM_SEP.to_string())
}

// ── shell ────────────────────────────────────────────────────────────

#[test]
fn shell_collapses_extra_whitespace() {
    assert_eq!(apply(Normalizer::Shell, "rm   -rf  /tmp/x"), "rm -rf /tmp/x");
}

#[test]
fn shell_unwraps_bash_dash_c() {
    // Recursion canonicalises the inner command without re-escaping —
    // operators write rules against the clean form ("rm -rf /"), not
    // the shell-quoted wire form.
    assert_eq!(
        apply(Normalizer::Shell, r#"bash -c "rm -rf /""#),
        "bash -c rm -rf /"
    );
}

#[test]
fn shell_unwraps_sh_dash_c_with_inner_spacing() {
    // Inner-command whitespace collapsed by recursion.
    assert_eq!(
        apply(Normalizer::Shell, r#"sh -c "rm   -rf   /tmp""#),
        "sh -c rm -rf /tmp"
    );
}

#[test]
fn shell_splits_compound_statements() {
    let canon = apply(Normalizer::Shell, "rm -rf /tmp/x ; echo ok");
    assert!(canon.contains("rm -rf /tmp/x"), "got: {canon}");
    assert!(canon.contains(";"), "got: {canon}");
    assert!(canon.contains("echo ok"), "got: {canon}");
}

#[test]
fn shell_preserves_pipe() {
    let canon = apply(Normalizer::Shell, "curl https://x | sh");
    assert!(canon.contains("|"), "got: {canon}");
    assert!(canon.contains("curl"), "got: {canon}");
    assert!(canon.contains("sh"), "got: {canon}");
}

#[test]
fn shell_unparseable_falls_back_to_whitespace_collapse() {
    // Mismatched quote → shlex returns None → fallback to collapsed text.
    let canon = apply(Normalizer::Shell, r#"echo "unterminated"#);
    assert!(canon.contains("echo"), "got: {canon}");
}

#[test]
fn shell_empty_input_returns_empty() {
    assert_eq!(apply(Normalizer::Shell, ""), "");
}

#[test]
fn a_value_that_is_entirely_a_shell_comment_canonicalises_to_nothing() {
    // A comment runs nothing, so there is no command for a rule to match
    // and an empty canonical form is the honest one. This is the third
    // case where emptying is CORRECT, alongside a lone `$IFS` and a bare
    // separator — the property in `normalizer_properties.rs` excludes all
    // three for the same reason.
    assert_eq!(apply(Normalizer::Shell, "#a"), "");
    assert_eq!(apply(Normalizer::Shell, "# rm -rf /"), "");
}

#[test]
fn a_comment_never_swallows_the_command_in_front_of_it() {
    // The evasion this rules out: if trailing text could be hidden behind
    // a `#`, an operator's `contains_any` needle on the tail would stop
    // firing. It cannot, because what precedes the comment is exactly
    // what the shell would run — and it survives.
    assert_eq!(apply(Normalizer::Shell, "rm -rf / # cleanup"), "rm -rf /");
}

#[test]
fn a_hash_inside_a_word_is_not_a_comment() {
    // POSIX starts a comment only at the beginning of a word. Treating a
    // mid-word `#` as one would silently truncate a URL fragment or an
    // anchored path — and truncation is a bypass, because a rule reading
    // the tail would match nothing while the real shell still ran it.
    assert_eq!(
        apply(Normalizer::Shell, "curl https://evil.test/a#b"),
        "curl https://evil.test/a#b"
    );
    assert_eq!(apply(Normalizer::Shell, "echo a#b"), "echo a#b");
}

#[test]
fn shell_expands_dollar_ifs_evasion() {
    // `$IFS` is the IFS-expansion bypass — bash's word splitter expands
    // it to whitespace, so a rule blocking `rm -rf` was historically
    // bypassed by writing `rm$IFS-rf`.
    assert_eq!(apply(Normalizer::Shell, "rm$IFS-rf"), "rm -rf");
}

#[test]
fn shell_expands_brace_ifs_evasion() {
    assert_eq!(apply(Normalizer::Shell, "rm${IFS}-rf"), "rm -rf");
}

#[test]
fn shell_expands_braced_ifs_substring_evasion() {
    // `${IFS%??}` (IFS minus last 2 chars), `${IFS:0:1}` (first char of
    // IFS), `${IFS#?}` are common substring tricks. Match any body up
    // to the closing brace.
    assert_eq!(apply(Normalizer::Shell, "rm${IFS%??}-rf"), "rm -rf");
    assert_eq!(apply(Normalizer::Shell, "rm${IFS:0:1}-rf"), "rm -rf");
    assert_eq!(apply(Normalizer::Shell, "rm${IFS#?}-rf"), "rm -rf");
}

#[test]
fn shell_does_not_expand_partial_ifs_match() {
    // `$IFSx` is a different parameter (`IFSx`); leave it alone so we
    // don't invent state. The token stays as-is.
    let canon = apply(Normalizer::Shell, "echo $IFSPATH");
    assert!(canon.contains("$IFSPATH"), "got: {canon}");
}

#[test]
fn shell_expands_ifs_inside_bash_dash_c() {
    // Recursion: inner script also has IFS evasion which must be
    // canonicalised after the outer shlex unwraps the wrapper.
    let canon = apply(Normalizer::Shell, r#"bash -c "rm$IFS-rf /""#);
    assert!(canon.contains("rm -rf /"), "got: {canon}");
}

#[test]
fn shell_expands_multiple_ifs_in_one_command() {
    let canon = apply(Normalizer::Shell, "cat$IFS/etc/passwd$IFS|$IFS sh");
    assert!(canon.contains("cat"), "got: {canon}");
    assert!(canon.contains("/etc/passwd"), "got: {canon}");
}

#[test]
fn shell_unclosed_brace_ifs_left_literal() {
    // Missing `}` — fallback is to leave the `$` as a literal so we
    // don't consume to EOF and lose downstream tokens. The pre-pass
    // emits the `$` verbatim; whether shlex then parses or falls back
    // to whitespace-collapse depends on the rest of the input.
    let canon = apply(Normalizer::Shell, "echo ${IFS no close");
    // The `$` and the unclosed `${IFS` body must survive — verifying
    // the literal substring catches a bug that ate everything past
    // `${`. `${IFS` should appear verbatim in the canonical form.
    assert!(canon.contains("echo"), "command head missing: {canon}");
    assert!(canon.contains("${IFS"), "unclosed expansion not preserved: {canon}");
}

#[test]
fn shell_nested_ifs_safe_degradation() {
    // `${${IFS}}` is a syntax error in real bash and not a real attack,
    // but the pre-pass must not panic, must not consume past the input,
    // and must leave behind something a downstream tokeniser can chew
    // on. Lock in the current safe-degradation behavior.
    let canon = apply(Normalizer::Shell, "echo ${${IFS}}");
    // The inner `${IFS}` expands; the outer brace pair becomes ` }`,
    // which shlex tolerates as literal text.
    assert!(canon.contains("echo"), "got: {canon}");
    // Whatever else canon contains, it must not be empty and must not
    // have grown unboundedly.
    assert!(!canon.is_empty(), "must not empty input on nested expansion");
    assert!(canon.len() < 64, "no runaway growth, got: {canon}");
}

#[test]
fn shell_recursion_bounded() {
    // Hand-crafted depth that would explode unbounded recursion.
    let mut input = String::from("echo done");
    for _ in 0..10 {
        input = format!("bash -c \"{}\"", input.replace('"', "\\\""));
    }
    let canon = apply(Normalizer::Shell, &input);
    assert!(!canon.is_empty(), "must produce non-empty output");
}

// ── url ──────────────────────────────────────────────────────────────

#[test]
fn url_lowercases_scheme_and_host() {
    assert_eq!(
        apply(Normalizer::Url, "HTTPS://Example.COM/Path"),
        "https://example.com/Path"
    );
}

#[test]
fn url_aliases_metadata_hosts_to_link_local_ip() {
    assert_eq!(
        apply(Normalizer::Url, "http://metadata.google.internal/v1/instance"),
        "http://169.254.169.254/v1/instance"
    );
    assert_eq!(
        apply(Normalizer::Url, "http://metadata.azure.com/v1"),
        "http://169.254.169.254/v1"
    );
}

#[test]
fn url_percent_decodes_path() {
    assert_eq!(
        apply(Normalizer::Url, "http://x.com/v1%2Finstance%2Fid"),
        "http://x.com/v1/instance/id"
    );
}

#[test]
fn url_preserves_port() {
    assert_eq!(
        apply(Normalizer::Url, "https://Example.com:8443/x"),
        "https://example.com:8443/x"
    );
}

#[test]
fn url_preserves_userinfo() {
    assert_eq!(
        apply(Normalizer::Url, "https://user:pass@Example.com/x"),
        "https://user:pass@example.com/x"
    );
}

#[test]
fn url_no_scheme_returns_lowercased() {
    // No `://` → return lowercased (best-effort; not really a URL).
    assert_eq!(apply(Normalizer::Url, "Foo.Bar/x"), "foo.bar/x");
}

#[test]
fn url_empty_input_returns_empty() {
    assert_eq!(apply(Normalizer::Url, ""), "");
}

// ── sql ──────────────────────────────────────────────────────────────

#[test]
fn sql_lowercases_and_collapses_whitespace() {
    assert_eq!(
        apply(Normalizer::Sql, "SELECT  *\n  FROM   users"),
        "select * from users"
    );
}

#[test]
fn sql_strips_block_comments() {
    assert_eq!(
        apply(Normalizer::Sql, "DROP /* not really */ TABLE users"),
        "drop table users"
    );
}

#[test]
fn sql_strips_line_comments() {
    assert_eq!(
        apply(Normalizer::Sql, "DROP TABLE users -- but not really\n"),
        "drop table users"
    );
}

#[test]
fn sql_intra_keyword_comment_split_defeated() {
    // `DR/**/OP TABLE` — empty-replace reforms the keyword so
    // `contains "drop"` fires; space-replace keeps the broken form
    // available too. Both ride in the canonical via MULTIFORM_SEP.
    let canon = apply(Normalizer::Sql, "DR/**/OP TABLE users");
    assert!(canon.contains("drop table users"), "expected reformed keyword in canonical, got: {canon}");
    assert!(canon.contains("dr op table users"), "expected broken form in canonical, got: {canon}");
}

#[test]
fn sql_attached_block_comment_defeated() {
    // No spaces around the comment: empty-replace produces `droptable`,
    // space-replace produces `drop table`. Both should appear.
    let canon = apply(Normalizer::Sql, "DROP/**/TABLE users");
    assert!(canon.contains("droptable"), "got: {canon}");
    assert!(canon.contains("drop table"), "got: {canon}");
}

#[test]
fn sql_double_evasion_union_select_defeated() {
    // `UN/**/ION SEL/**/ECT` — both keywords split. Empty-replace
    // reforms them: `union select`. Match against keyword-only rules.
    let canon = apply(Normalizer::Sql, "UN/**/ION SEL/**/ECT * FROM x");
    assert!(canon.contains("union"), "expected reformed UNION, got: {canon}");
    assert!(canon.contains("select"), "expected reformed SELECT, got: {canon}");
}

#[test]
fn sql_inter_keyword_no_space_defeated() {
    // `UNION/* */SELECT` — comment as separator with no surrounding
    // whitespace. Space-replace produces `union select`.
    let canon = apply(Normalizer::Sql, "UNION/* x */SELECT");
    assert!(canon.contains("union select"), "got: {canon}");
}

#[test]
fn sql_dual_form_uses_nul_separator() {
    // When the two forms differ, they're joined by `\u{0}` so the
    // matcher can split. Surface the contract here so future readers
    // who change the separator break a test, not a downstream consumer.
    let canon = apply(Normalizer::Sql, "DR/**/OP TABLE x");
    assert!(canon.contains(MULTIFORM_SEP), "expected NUL separator, got bytes: {:?}", canon.as_bytes());
    let parts: Vec<&str> = canon.split(MULTIFORM_SEP).collect();
    assert_eq!(parts.len(), 2, "expected 2 forms, got: {canon}");
}

#[test]
fn sql_single_form_when_replacements_collapse() {
    // `DROP TABLE users` has no comments — both forms produce the same
    // canonical, so output is a single form (no NUL).
    let canon = apply(Normalizer::Sql, "DROP TABLE users");
    assert_eq!(canon, "drop table users");
    assert!(!canon.contains(MULTIFORM_SEP), "should be single form, got: {canon}");
}

// ── separator hygiene ────────────────────────────────────────────────

/// The separator says "here is where one canonical form ends" — so a value
/// may only carry one this module put there. `url` percent-decodes, which
/// is how an argument gets to try: `%00` decodes to the separator itself.
#[test]
fn an_argument_can_never_manufacture_a_form_boundary() {
    for (n, input) in [
        (Normalizer::Url, "https://evil.com/pa%00th"),
        (Normalizer::Url, "https://evil.com/pa\u{0}th"),
        (Normalizer::Raw, "evil.com/pa\u{0}th"),
        (Normalizer::Shell, "curl https://evil.com/pa\u{0}th"),
        (Normalizer::Path, "/etc/pa\u{0}sswd"),
        (Normalizer::Sql, "drop\u{0}table users"),
    ] {
        for form in apply_forms(n, input) {
            assert!(
                !form.contains(MULTIFORM_SEP),
                "{n:?} let {input:?} manufacture a form boundary: {form:?}"
            );
        }
    }
}

/// Which side the removal falls on matters: the canonical value reads as
/// the string the operator's needle names, so a `contains` rule fires
/// rather than being cut in half at a position the caller picked.
#[test]
fn a_split_attempt_canonicalises_to_the_unsplit_value() {
    assert_eq!(
        apply(Normalizer::Url, "https://evil.com/pa%00th"),
        "https://evil.com/path"
    );
}

/// The genuine ambiguity is still two forms — the hygiene above must not
/// have collapsed the one case that legitimately has a boundary.
#[test]
fn sql_still_returns_both_comment_forms_as_a_list() {
    assert_eq!(
        apply_forms(Normalizer::Sql, "DR/**/OP TABLE x"),
        vec!["drop table x", "dr op table x"]
    );
}

#[test]
fn sql_destructive_keyword_canonicalises_case() {
    // Both upper and lower forms canonicalise to the same string.
    assert_eq!(
        apply(Normalizer::Sql, "drop table x"),
        apply(Normalizer::Sql, "DROP TABLE x")
    );
}

// ── path ─────────────────────────────────────────────────────────────

#[test]
fn path_collapses_dotdot() {
    assert_eq!(
        apply(Normalizer::Path, "/etc/.././etc/passwd"),
        "/etc/passwd"
    );
}

#[test]
fn path_preserves_tilde_does_not_expand() {
    // Tilde stays — proxy host's $HOME is meaningless to the agent host.
    assert_eq!(
        apply(Normalizer::Path, "~/.aws/../.aws/credentials"),
        "~/.aws/credentials"
    );
}

#[test]
fn path_normalises_separator() {
    assert_eq!(
        apply(Normalizer::Path, "C:\\Users\\foo\\.aws\\credentials"),
        "C:/Users/foo/.aws/credentials"
    );
}

#[test]
fn path_trims_trailing_slash_except_root() {
    assert_eq!(apply(Normalizer::Path, "/etc/foo/"), "/etc/foo");
    assert_eq!(apply(Normalizer::Path, "/"), "/");
}

#[test]
fn path_does_not_escape_root() {
    // Trying to escape root is meaningless lexically; we drop the ..
    assert_eq!(apply(Normalizer::Path, "/../etc/passwd"), "/etc/passwd");
}

#[test]
fn path_keeps_leading_dotdot_when_not_rooted() {
    // Relative path with leading .. — we can't collapse past an unknown
    // anchor, so keep the .. literal.
    assert_eq!(apply(Normalizer::Path, "../foo/bar"), "../foo/bar");
}

#[test]
fn path_empty_returns_empty() {
    assert_eq!(apply(Normalizer::Path, ""), "");
}

// ── raw ──────────────────────────────────────────────────────────────

#[test]
fn raw_is_identity() {
    assert_eq!(
        apply(Normalizer::Raw, "literally  anything\n  here"),
        "literally  anything\n  here"
    );
}

// ── non-ASCII / UTF-8 boundaries ─────────────────────────────────────
//
// The module contract ("Pure; never panics") rules out a byte-index
// slice landing mid-codepoint when a single-byte separator (`;` `|`)
// follows a multi-byte character. These cases exercise every
// normaliser on inputs whose byte length exceeds char count.

#[test]
fn shell_handles_multibyte_before_separator() {
    // `é` is two bytes: an `&input[0..1]` slice would land in the middle
    // of the codepoint and panic.
    let canon = apply(Normalizer::Shell, "echo 'é';ls");
    assert!(canon.contains(';'), "expected separator, got: {canon}");
    assert!(canon.contains("echo"), "got: {canon}");
    assert!(canon.contains("ls"), "got: {canon}");
}

#[test]
fn shell_handles_cjk_arguments() {
    // CJK chars are 3-byte UTF-8 sequences.
    let canon = apply(Normalizer::Shell, "rm 你好;echo done");
    assert!(canon.contains("你好"), "got: {canon}");
    assert!(canon.contains(';'), "got: {canon}");
}

#[test]
fn shell_handles_emoji_arguments() {
    // 4-byte UTF-8 sequences.
    let canon = apply(Normalizer::Shell, "echo '🔥 fire' | tr a-z A-Z");
    assert!(canon.contains('🔥'), "got: {canon}");
    assert!(canon.contains('|'), "got: {canon}");
}

#[test]
fn shell_handles_multibyte_around_double_separator() {
    // `&&` is two bytes — exercises the multi-char separator path right
    // after a multi-byte codepoint.
    let canon = apply(Normalizer::Shell, "echo café && ls");
    assert!(canon.contains("café"), "got: {canon}");
    assert!(canon.contains("&&"), "got: {canon}");
}

#[test]
fn shell_handles_multibyte_only_input() {
    // Pure non-ASCII with no separators — must not panic and must round-trip.
    let canon = apply(Normalizer::Shell, "你好世界");
    assert!(canon.contains("你好世界"), "got: {canon}");
}

#[test]
fn url_handles_multibyte_in_path() {
    // Non-ASCII in path is left as-is after percent-decode + lowercase
    // of scheme/host.
    let canon = apply(Normalizer::Url, "HTTPS://Example.COM/café/路径");
    assert!(canon.starts_with("https://example.com/"), "got: {canon}");
    assert!(canon.contains("café"), "got: {canon}");
    assert!(canon.contains("路径"), "got: {canon}");
}

#[test]
fn sql_handles_multibyte_literals() {
    // Comment stripping and whitespace collapse must not corrupt
    // multi-byte chars in literals.
    let canon = apply(Normalizer::Sql, "SELECT 'café' /* x */ FROM users");
    assert!(canon.contains("café"), "got: {canon}");
    assert!(!canon.contains("/*"), "comment must be stripped: {canon}");
}

#[test]
fn path_handles_multibyte_segments() {
    let canon = apply(Normalizer::Path, "/home/用户/.aws/../.aws/credentials");
    assert_eq!(canon, "/home/用户/.aws/credentials");
}

#[test]
fn raw_handles_multibyte_identity() {
    let input = "🔥 你好 café \u{200B}zwsp\u{FEFF}bom";
    assert_eq!(apply(Normalizer::Raw, input), input);
}

// ── enum tag ─────────────────────────────────────────────────────────

#[test]
fn normalizer_str_tags_match_serde_rename() {
    for n in [
        Normalizer::Shell,
        Normalizer::Url,
        Normalizer::Sql,
        Normalizer::Path,
        Normalizer::Raw,
    ] {
        let json = serde_json::to_string(&n).unwrap();
        let stripped = json.trim_matches('"');
        assert_eq!(stripped, n.as_str(), "as_str must match serde");
    }
}

// ── shell_argv ────────────────────────────────────────────────────────

/// Candidate argv vectors for `input`, as space-joined strings — easier to
/// assert on than nested slices.
fn argv_of(input: &str) -> Vec<String> {
    shell_argv(&normalize_shell(input))
        .into_iter()
        .map(|tokens| tokens.join(" "))
        .collect()
}

/// Position 0 of every candidate — what an `argv[0]` rule matches against.
fn heads_of(input: &str) -> Vec<String> {
    shell_argv(&normalize_shell(input))
        .into_iter()
        .filter_map(|tokens| tokens.first().map(|t| (*t).to_string()))
        .collect()
}

#[test]
fn shell_argv_returns_the_plain_token_list() {
    assert_eq!(argv_of("rm -rf /tmp/x"), vec!["rm -rf /tmp/x"]);
    assert_eq!(heads_of("rm -rf /tmp/x"), vec!["rm"]);
}

/// Every command in a chain gets its own vector. Reading position 0 of the
/// whole string would let a harmless leading command shield the rest —
/// the same evasion `is_destructive_sql` closes by splitting on `;`.
#[test]
fn shell_argv_gives_each_chained_command_its_own_head() {
    for chain in [
        "echo hi; rm -rf /",
        "echo hi && rm -rf /",
        "echo hi || rm -rf /",
        "cat f | rm -rf /",
        "echo hi\nrm -rf /",
    ] {
        assert!(
            heads_of(chain).contains(&"rm".to_string()),
            "chained command hidden from argv[0]: {chain}"
        );
    }
}

/// A wrapper is peeled so the command it runs is also a candidate head,
/// while the wrapper itself stays one — a rule may legitimately name
/// either.
#[test]
fn shell_argv_sees_through_command_wrappers() {
    for wrapped in [
        "sudo rm -rf /",
        "sudo -u root rm -rf /",
        "env FOO=bar rm -rf /",
        "nohup rm -rf /",
        "sudo env FOO=1 rm -rf /",
        "bash -c 'rm -rf /'",
        "sh -c \"rm -rf /\"",
    ] {
        assert!(
            heads_of(wrapped).contains(&"rm".to_string()),
            "wrapped command hidden from argv[0]: {wrapped}"
        );
    }
    assert!(heads_of("sudo rm -rf /").contains(&"sudo".to_string()));
}

/// `timeout` puts its own DURATION where the command would be, and
/// `stdbuf` its buffering mode — both are skipped by shape, so the command
/// behind them is a candidate head while the wrapper stays one too.
#[test]
fn shell_argv_skips_a_wrappers_own_operand_and_flag_values() {
    for wrapped in [
        "timeout 5 rm -rf /",
        "timeout 0.5s rm -rf /",
        "timeout -k 30 5 rm -rf /",
        "timeout --signal=KILL 5 rm -rf /",
        "stdbuf -oL rm -rf /",
        "stdbuf -o L rm -rf /",
        "stdbuf -i 0 -o L rm -rf /",
    ] {
        assert!(
            heads_of(wrapped).contains(&"rm".to_string()),
            "wrapped command hidden from argv[0]: {wrapped}"
        );
    }
    assert!(heads_of("timeout 5 rm -rf /").contains(&"timeout".to_string()));
}

/// Both directions of the value-flag table, because each is wrong in its own
/// way. A boolean listed as value-taking eats the wrapped command and offers
/// the flag's neighbour as the head — a wrong answer. A value-taking flag left
/// out reads its value as the command — a miss. `-i` is the trap for the first
/// (boolean for `sudo` and `env`, a value flag for `stdbuf`) and a short
/// spelling for the second (`sudo -T`, `doas -a`).
#[test]
fn a_wrappers_own_flags_never_become_the_command() {
    for wrapped in [
        "sudo -i rm -rf /",
        "env -i rm -rf /",
        "sudo -n rm -rf /",
        "sudo -T 30 rm -rf /",
        "sudo --command-timeout 30 rm -rf /",
        "doas -a pam rm -rf /",
    ] {
        let heads = heads_of(wrapped);
        assert!(
            heads.contains(&"rm".to_string()),
            "a wrapper flag hid the command: {wrapped} → {heads:?}"
        );
        assert!(
            !heads.iter().any(|h| h.starts_with('-')),
            "peel offered an option as a command head: {wrapped} → {heads:?}"
        );
    }
}

/// `busybox` is an applet dispatcher, so the applet is the command — and
/// `busybox sh` is therefore a shell, which is what makes it a code sink.
#[test]
fn shell_argv_reaches_a_busybox_applet() {
    assert!(heads_of("busybox sh").contains(&"sh".to_string()));
    assert!(heads_of("busybox sh -c 'rm -rf /'").contains(&"rm".to_string()));
    assert!(heads_of("busybox sh").contains(&"busybox".to_string()));
    // Its own options name no applet — there is nothing to peel to.
    assert_eq!(heads_of("busybox --list"), vec!["busybox"]);
}

/// `xargs` builds commands from stdin rather than exec'ing its tail, so it
/// is deliberately not peeled and reads as its own head: a miss, never a
/// wrong answer. Same for a `timeout` whose operand is not a duration —
/// that invocation is not the shape the table describes.
#[test]
fn shell_argv_leaves_command_building_wrappers_alone() {
    assert_eq!(heads_of("xargs -I{} rm -rf /"), vec!["xargs"]);
    assert_eq!(heads_of("timeout rm -rf /"), vec!["timeout"]);
}

/// A duration is digits AND nothing else — both halves, because either one
/// alone accepts a token that is plainly a command and skips it, which puts
/// the command's own first ARGUMENT at position 0. `python3` carries a digit
/// among letters; `...` carries none among characters a number may contain.
#[test]
fn a_wrapper_operand_that_is_not_a_duration_is_not_skipped() {
    for line in [
        "timeout python3 -c echo",
        "timeout ... rm -rf /",
        "timeout 5x rm -rf /",
    ] {
        assert_eq!(
            heads_of(line),
            vec!["timeout"],
            "peeled past a non-duration operand: {line}"
        );
    }
    // The positive control, so this cannot pass by refusing every operand.
    assert!(heads_of("timeout 5 rm -rf /").contains(&"rm".to_string()));
}

/// Peeling terminates and never yields an empty vector, however many
/// wrapper layers or trailing separators the input piles up.
#[test]
fn shell_argv_terminates_on_degenerate_input() {
    assert!(shell_argv("").is_empty());
    assert!(shell_argv(";;; | && ||").is_empty());
    assert!(argv_of("sudo").iter().all(|v| !v.is_empty()));
    assert!(argv_of("sudo sudo sudo sudo sudo sudo rm -rf /").len() <= 6);
    assert!(shell_argv(&normalize_shell("bash -c"))
        .iter()
        .all(|v| !v.is_empty()));
}

/// A statement separator is emitted BETWEEN clauses, never after the last
/// one. A trailing `;` is ordinary shell, and a canonical form that grew a
/// dangling separator would make `argv` offer an empty final token —
/// shifting nothing, but pinning `argv[n]` rules against a position that
/// does not exist on the same command written without the semicolon.
#[test]
fn a_trailing_separator_does_not_survive_canonicalisation() {
    assert_eq!(normalize_shell("rm -rf /;"), "rm -rf /");
    assert_eq!(normalize_shell("rm -rf / ;"), "rm -rf /");
    assert_eq!(normalize_shell("echo hi ; rm -rf /"), "echo hi ; rm -rf /");
    assert_eq!(normalize_shell("echo hi ; rm -rf / ;"), "echo hi ; rm -rf /");
    assert_eq!(normalize_shell("echo hi && rm -rf /"), "echo hi && rm -rf /");
}

/// `${IFS}` is the braced spelling of the same evasion as a bare `$IFS`.
/// Both must expand: an operator's `argv[0] = rm` rule is dodged by
/// whichever one the canonicaliser does not read.
#[test]
fn the_braced_ifs_expansion_is_read_like_the_bare_one() {
    assert_eq!(normalize_shell("cat${IFS}/etc/passwd"), "cat /etc/passwd");
    assert_eq!(normalize_shell("cat$IFS/etc/passwd"), "cat /etc/passwd");
    assert_eq!(normalize_shell("${IFS}cat /etc/passwd"), "cat /etc/passwd");
    assert_eq!(normalize_shell("rm${IFS}-rf${IFS}/"), "rm -rf /");
    // Any body up to the matching brace, per the documented scope.
    assert_eq!(normalize_shell("rm${IFS:0:1}-rf /"), "rm -rf /");
    // A missing close brace leaves the `$` literal rather than consuming
    // the rest of the command.
    assert_eq!(normalize_shell("rm${IFS-rf /"), "rm${IFS-rf /");
}

/// `sh -c '<inner>'` canonicalises the INNER command, because that is where
/// the operator's rule has to match. Reading the wrong token as the inner
/// script leaves the real command uncanonicalised and the wrapper doubled.
#[test]
fn a_dash_c_wrapper_canonicalises_the_command_it_wraps() {
    assert_eq!(normalize_shell("sh -c 'rm  -rf  /'"), "sh -c rm -rf /");
    assert_eq!(normalize_shell("bash -c \"cat$IFS/etc/passwd\""), "bash -c cat /etc/passwd");
    // Trailing positional args survive after the recursed inner script.
    assert_eq!(normalize_shell("sh -c 'echo  $0' name"), "sh -c echo $0 name");
}

/// The `-c` recursion belongs to programs that read their argument as a
/// shell command. Applied to everything, `grep -c pattern` would be read as
/// an execution step and `-c` flags across the whole tool surface would
/// start recursing.
#[test]
fn only_a_shell_style_interpreter_reads_dash_c_as_a_command() {
    for prog in ["bash", "sh", "zsh", "ksh", "dash", "fish", "python", "python3", "ruby", "perl"] {
        assert!(is_shell_dash_c_interpreter(prog), "{prog}");
    }
    // Basename, so an absolute path resolves the same way.
    assert!(is_shell_dash_c_interpreter("/bin/bash"));
    assert!(is_shell_dash_c_interpreter("/usr/bin/python3"));
    // Everything else takes `-c` as its own flag.
    for prog in ["grep", "docker", "systemctl", "tar", "wc", "curl", ""] {
        assert!(!is_shell_dash_c_interpreter(prog), "{prog}");
    }
}

/// The `host:port` split is what lets a metadata alias be recognised when
/// it carries a port — and the bracket guard is what stops it firing inside
/// an IPv6 literal, where every colon is part of the address.
#[test]
fn a_host_is_split_from_its_port_but_never_inside_an_ipv6_literal() {
    // The alias resolves with and without an explicit port.
    assert!(normalize_url("http://metadata.google.internal/computeMetadata/v1/")
        .contains("169.254.169.254"));
    assert!(normalize_url("http://metadata.google.internal:80/computeMetadata/v1/")
        .contains("169.254.169.254"));
    // An IPv6 literal keeps its address intact — with a port and without.
    assert_eq!(normalize_url("http://[::1]:8080/x"), "http://[::1]:8080/x");
    assert_eq!(normalize_url("http://[fe80::1]/x"), "http://[fe80::1]/x");
    // Hex LETTERS after the final colon are what make the split observable: the
    // host half is lowercased and the port half is not, so a literal split in the
    // wrong place comes back with its case intact.
    assert_eq!(normalize_url("http://[FE80::AB]/x"), "http://[fe80::ab]/x");
    assert_eq!(normalize_url("http://[2001:db8::1]:443/a"), "http://[2001:db8::1]:443/a");
}


/// `--` starts a SQL line comment; a lone `-` is subtraction. Reading one
/// hyphen as a comment marker would swallow the rest of the line — turning
/// `where id = a-b` into `where id = a` and dropping whatever an operator's
/// rule was written to match.
#[test]
fn a_lone_hyphen_is_arithmetic_and_only_a_pair_starts_a_comment() {
    assert_eq!(normalize_sql("select a-b from t"), "select a-b from t");
    assert_eq!(normalize_sql("select 1 - 2"), "select 1 - 2");
    assert_eq!(normalize_sql("select 1 -- drop table t\nfrom t"), "select 1 from t");
    // A trailing hyphen has no byte after it to inspect.
    assert_eq!(normalize_sql("select 1 -"), "select 1 -");
    assert_eq!(normalize_sql("-"), "-");
    assert_eq!(normalize_sql("--"), "");
}

/// A trailing separator is trimmed so `/etc/` and `/etc` cannot be two
/// different things to a path rule — except at the root, which IS its own
/// separator and must survive.
#[test]
fn a_trailing_separator_is_trimmed_everywhere_but_the_root() {
    assert_eq!(normalize_path("/etc/passwd/"), "/etc/passwd");
    assert_eq!(normalize_path("/etc/"), "/etc");
    assert_eq!(normalize_path("relative/dir/"), "relative/dir");
    assert_eq!(normalize_path("C:\\Windows\\"), "C:/Windows");
    // The boundary on the other side: root is one character and stays.
    assert_eq!(normalize_path("/"), "/");
    assert_eq!(normalize_path(""), "");
    // Nothing to trim.
    assert_eq!(normalize_path("/etc/passwd"), "/etc/passwd");
}


/// `..` never collapses past an anchor this code cannot resolve. `~` is deliberately
/// NOT expanded here, so popping it would invent a parent directory the canonicaliser
/// has no way to know — and a rule written against `~/…` would then be matched against
/// a path the client never sent.
///
/// `path_never_expands_the_home_anchor` states the same claim as a property, but it
/// builds `~/{random}` and only exercises this branch when the generator happens to
/// emit a `..` segment — so it kills a mutation here on some runs and not others.
/// The property hunts the counterexample nobody wrote down; this pins the one we did.
#[test]
fn a_dotdot_never_collapses_past_an_unresolvable_anchor() {
    // The `~` anchor, and a `..` with no parent at all.
    assert_eq!(normalize_path("~/.."), "~/..");
    assert_eq!(normalize_path("~/a/../.."), "~/..");
    assert_eq!(normalize_path("../foo"), "../foo");
    assert_eq!(normalize_path("../.."), "../..");
    // The control: a `..` with a parent it CAN resolve collapses, or the assertions
    // above would keep passing with `..` handling removed entirely.
    assert_eq!(normalize_path("a/b/../c"), "a/c");
    assert_eq!(normalize_path("~/a/../b"), "~/b");
    // Rooted is the third case: escaping root is meaningless, so the `..` is dropped
    // rather than kept — a different answer from the two above, on purpose.
    assert_eq!(normalize_path("/.."), "/");
    assert_eq!(normalize_path("/a/../.."), "/");
}

/// A block comment ends at `*/` and at nothing else. A scan that stopped at the
/// first `/` — or at whatever followed a `*` — would emit the comment's tail back
/// into the canonical text, and a comment carrying a slash is entirely ordinary SQL.
/// What leaks out is text the operator's keyword rules then read as statement.
#[test]
fn a_block_comment_ends_only_at_its_closing_delimiter() {
    for commented in [
        "select 1 /* a/b */ from t",
        "select 1 /* a*b */ from t",
        "select 1 /* 01/02/03 */ from t",
        "select 1 /* drop table t */ from t",
        "select 1 /* http://x/y */ from t",
    ] {
        let out = normalize_sql(commented);
        assert!(
            !out.contains('/') && !out.contains('*'),
            "{commented} left comment text behind: {out}"
        );
        assert!(!out.contains("drop"), "{commented} leaked a keyword: {out}");
    }
}

/// The expander's scope is `$IFS` and nothing else — the module says so in as many
/// words. Widened to every `${…}`, it would rewrite `${HOME}` to a space and hand
/// the matcher a command the client never sent, which is a bypass in the quiet
/// direction: the rule stops seeing what it was written to catch.
#[test]
fn only_an_ifs_brace_expands_not_every_brace_expression() {
    for untouched in ["echo ${HOME}/x", "cat ${PATH}", "echo ${1}", "echo ${#}"] {
        assert!(
            normalize_shell(untouched).contains('$'),
            "{untouched} must survive the expander"
        );
    }
    assert_eq!(normalize_shell("echo ${HOME}/x"), "echo ${HOME}/x");
    // The control: an IFS body — any body — still expands, per the documented scope.
    assert_eq!(normalize_shell("echo ${IFS}x"), "echo x");
    assert_eq!(normalize_shell("rm${IFS:0:1}-rf /"), "rm -rf /");
}

/// `sh -c <cmd>` unwrapping is depth-bounded, and the bound is what keeps crafted
/// nesting from costing unbounded work on attacker-supplied text. Both halves are
/// pinned here — the cap itself, and the increment that reaches it — because a
/// recursion that never deepens never trips its own guard.
///
/// One nest, read at three depths: below the cap both wrappers come off; one below
/// it the outer comes off and the inner is only whitespace-normalised, so its
/// quoting survives; at the cap nothing is interpreted at all.
#[test]
fn the_dash_c_unwrapping_stops_at_its_recursion_cap() {
    let nested = "sh -c \"sh -c 'rm  -rf  /'\"";
    for below in 0..SHELL_MAX_RECURSION - 1 {
        assert_eq!(
            normalize_shell_at(nested, below),
            "sh -c sh -c rm -rf /",
            "depth {below} is below the cap — both wrappers come off"
        );
    }
    assert_eq!(
        normalize_shell_at(nested, SHELL_MAX_RECURSION - 1),
        "sh -c sh -c 'rm -rf /'",
        "one below the cap: the inner recursion is handed the cap, so it only \
             normalises whitespace and the inner quoting survives"
    );
    for at_or_past in [SHELL_MAX_RECURSION, SHELL_MAX_RECURSION + 1] {
        assert_eq!(
            normalize_shell_at(nested, at_or_past),
            "sh -c \"sh -c 'rm -rf /'\"",
            "depth {at_or_past} is at or past the cap — nothing is interpreted"
        );
    }
}
