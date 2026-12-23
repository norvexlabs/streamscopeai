//! The Python names of tools and of their parameters.
//!
//! A tool is called by its own name wherever Python can spell it. Elsewhere a character Python has
//! no place for becomes `_`, and two names that would then be one are kept apart: every tool a
//! search shows can be called by what it shows.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

const KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del", "elif",
    "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
    "pass", "raise", "return", "try", "while", "with", "yield",
];

/// `name` as a Python name: itself when it is one. ASCII only, so Python never reads two spellings
/// as one name.
fn spelled(name: &str) -> String {
    let mut out: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if KEYWORDS.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

/// The part of a tool's name that says its server, up to the first `__`: it holds none, whatever the
/// server calls its tools, so no server can give a tool the name of another's. An address `_` cannot
/// spell apart from another's (`a--b`, `a-`) carries a mark of its own, with a capital that no
/// address has, so a server's name never depends on the other servers.
pub(in crate::mcp) fn server(name: &str) -> String {
    if !name.contains('-') {
        return spelled(name);
    }
    let words: Vec<&str> = name.split(['-', '_']).filter(|word| !word.is_empty()).collect();
    // Spelled whole: the mark already keeps a keyword (`if-`) from being one.
    spelled(&format!("{}_X{}", words.join("_"), mark(name)))
}

/// The names of one server's tools, in their order; `tools` are the names its address lists.
pub(in crate::mcp) fn tools(server_name: &str, tools: &[&str]) -> Vec<String> {
    let server = server(server_name);
    let mut met: HashMap<String, usize> = HashMap::new();
    let plain: Vec<String> = tools.iter().map(|tool| spelled_part(tool)).collect();
    for (_, plain) in tools.iter().zip(&plain).collect::<HashSet<_>>() {
        *met.entry(plain.clone()).or_default() += 1;
    }
    tools
        .iter()
        .zip(plain)
        .map(|(tool, plain)| {
            // The tool Python can spell keeps its name; the ones that meet it take a mark.
            if *tool == plain || met.get(&plain) == Some(&1) {
                format!("{server}__{plain}")
            } else {
                format!("{server}__{plain}_{}", mark(tool))
            }
        })
        .collect()
}

/// As [`spelled`], for what follows `__`: any digit or keyword is fine there.
fn spelled_part(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// A few characters of a name's own, the same on every gateway.
fn mark(name: &str) -> String {
    hex::encode(&Sha256::digest(name.as_bytes())[..3])
}

/// The names of a tool's parameters, by the schema's own. Those Python can spell are themselves.
pub(in crate::mcp) fn parameters<'a>(names: impl IntoIterator<Item = &'a str>) -> HashMap<&'a str, String> {
    let mut names: Vec<&str> = names.into_iter().collect();
    names.sort_unstable();
    names.dedup();
    let (own, others): (Vec<&str>, Vec<&str>) = names.into_iter().partition(|name| spelled(name) == *name);
    let mut taken: HashSet<String> = own.iter().map(|name| (*name).to_owned()).collect();
    let mut out: HashMap<&str, String> = own.into_iter().map(|name| (name, name.to_owned())).collect();
    // The number to try next for each spelling: the names are an upstream's, and thousands may have one.
    let mut next: HashMap<String, usize> = HashMap::new();
    for name in others {
        let plain = spelled(name);
        let number = next.entry(plain.clone()).or_insert(1);
        let free = loop {
            let free = if *number == 1 { plain.clone() } else { format!("{plain}_{number}") };
            *number += 1;
            if !taken.contains(&free) {
                break free;
            }
        };
        taken.insert(free.clone());
        out.insert(name, free);
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_name_python_can_spell_is_itself() {
        assert_eq!(tools("git_hub", &["create_issue", "gh__list"]), ["git_hub__create_issue", "git_hub__gh__list"]);
        assert_eq!(parameters(["title", "from_"]), HashMap::from([("title", "title".into()), ("from_", "from_".into())]));
    }

    #[test]
    fn what_python_cannot_spell_becomes_an_underscore() {
        assert_eq!(tools("3cx", &["get-page", "class", "é.x"]), ["_3cx__get_page", "_3cx__class", "_3cx____x"]);
        assert_eq!(parameters(["from", "x-id", "2d", ""]), HashMap::from([
            ("from", "from_".into()), ("x-id", "x_id".into()), ("2d", "_2d".into()), ("", "_".into()),
        ]));
    }

    #[test]
    fn names_that_meet_are_kept_apart_and_the_spelled_one_keeps_its_own() {
        let names = tools("s", &["get-page", "get_page", "get.page"]);
        assert_eq!(names[1], "s__get_page");
        assert!(names[0].starts_with("s__get_page_") && names[2].starts_with("s__get_page_") && names[0] != names[2], "{names:?}");
        assert_eq!(parameters(["from", "from_"]), HashMap::from([("from", "from__2".into()), ("from_", "from_".into())]));
        // Without a namesake, no mark.
        assert_eq!(tools("s", &["get-page"]), ["s__get_page"]);
    }

    #[test]
    fn thousands_of_parameters_with_one_spelling_are_named_at_once() {
        let names: Vec<String> = (0..20_000u32).filter_map(|n| char::from_u32(0x4e00 + n)).map(String::from).collect();
        let started = std::time::Instant::now();
        let named = parameters(names.iter().map(String::as_str));
        assert_eq!(named.values().collect::<HashSet<_>>().len(), names.len());
        assert!(named.values().any(|n| *n == format!("__{}", names.len())));
        // Trying each number from the first takes minutes.
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    }

    #[test]
    fn a_servers_name_does_not_depend_on_the_others() {
        assert_eq!(server("a_b"), "a_b");
        assert_ne!(server("a--b"), "a__b");
        assert_ne!(server("a-"), server("a_"));
    }

    #[test]
    fn a_server_cannot_name_a_tool_as_anothers() {
        let of_the_other = &tools("a--b", &["delete"])[0];
        let (_, rest) = of_the_other.split_once('_').unwrap();
        for tool in [rest.to_owned(), format!("_{rest}")] {
            assert_ne!(&tools("a", &[tool.as_str()])[0], of_the_other);
        }
        assert_eq!(of_the_other, &format!("a_b_X{}__delete", mark("a--b")));
        assert_eq!(server("if-"), format!("if_X{}", mark("if-")));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]
        /// Whatever two servers call their tools, no name says both: its first `__` ends the server's.
        #[test]
        fn a_name_says_one_server(address in "[a-z][a-z0-9-]{0,8}", tool in "[a_\\-X0-9]{0,8}") {
            // As the connection names it (`tool_search::named`).
            let kept = address.contains("--") || address.ends_with('-');
            let of = server(&if kept { address.clone() } else { address.replace('-', "_") });
            prop_assert!(!of.contains("__"), "{of}");
            let name = &tools(&address, &[&tool])[0];
            let spelled = server(&address);
            prop_assert_eq!(name.split_once("__").map(|(s, _)| s), Some(spelled.trim_end_matches('_')));
        }

        /// Whatever the upstream calls them, distinct tools and distinct parameters have distinct
        /// names, each one Python can write.
        #[test]
        fn distinct_names_stay_distinct(names in proptest::collection::hash_set("[a_\\-.é0-9]{0,4}|from|class", 1..12)) {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let of_tools = tools("s", &names);
            let of_parameters: Vec<String> = parameters(names.iter().copied()).into_values().collect();
            for shown in [of_tools, of_parameters] {
                prop_assert_eq!(shown.iter().collect::<HashSet<_>>().len(), names.len());
                for name in shown {
                    prop_assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
                    prop_assert!(!name.starts_with(|c: char| c.is_ascii_digit()) && !KEYWORDS.contains(&name.as_str()));
                }
            }
        }
    }
}
