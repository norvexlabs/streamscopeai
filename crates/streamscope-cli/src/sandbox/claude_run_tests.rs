use super::super::trust::Starts;
use super::*;
use serde_json::json;

fn servers(names: &[&str]) -> Servers {
    names.iter().map(|n| (n.to_string(), json!({"type": "http", "url": format!("https://gw.example.com/mcp/{n}")}))).collect()
}

fn own(name: &str, place: &str) -> FoundServer {
    FoundServer { name: name.into(), places: vec![place.into()], project: false, starts: Starts::Unread("test".into()) }
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

fn names(servers: &Servers) -> Vec<&str> {
    servers.keys().map(String::as_str).collect()
}

/// The value is part of the argument: written apart, Claude Code takes the
/// developer's prompt for a second file.
#[test]
fn the_servers_are_one_argument_that_takes_nothing_after_it() {
    let argument = argument(&servers(&["fs", "web"])).unwrap();
    let value = argument.strip_prefix("--mcp-config=").expect("one word");
    let doc: serde_json::Value = serde_json::from_str(value).unwrap();
    assert_eq!(doc, json!({"mcpServers": servers(&["fs", "web"])}));
    assert_eq!(super::argument(&Servers::new()), None);
}

#[test]
fn the_developers_own_server_of_that_name_is_kept() {
    for (place, kept) in [
        ("~/.claude.json", vec!["fs"]),
        (".mcp.json", vec!["fs"]),
        ("sub/.mcp.json", vec!["fs"]),
        // Named after the plugin, or a subagent's alone.
        ("~/.claude/plugins/x/.mcp.json", vec!["fs", "web"]),
        ("~/.claude/agents/a.md", vec!["fs", "web"]),
    ] {
        let (given, notes) = given(servers(&["fs", "web"]), &[own("web", place)], &[], false);
        assert_eq!(names(&given), kept, "{place}");
        assert_eq!(notes.len(), 2 - kept.len(), "{place}: {notes:?}");
        assert!(notes.iter().all(|n| n.contains(place)));
    }
    let (given, notes) = given(servers(&["web"]), &[own("other", "~/.claude.json")], &[], false);
    assert_eq!((names(&given), notes), (vec!["web"], vec![]));
}

#[test]
fn only_the_developers_servers_when_they_ask_for_it() {
    for (words, count) in [
        (vec!["--strict-mcp-config", "--mcp-config", "a.json"], 0),
        (vec!["-p", "hi", "--strict-mcp-config"], 0),
        // A prompt, not an option.
        (vec!["-p", "--", "--strict-mcp-config"], 1),
        (vec!["--mcp-config", "a.json"], 1),
    ] {
        let (given, notes) = given(servers(&["web"]), &[], &args(&words), false);
        assert_eq!((given.len(), notes.len()), (count, 0), "{words:?}");
    }
}

/// Claude Code would refuse to start.
#[test]
fn nothing_is_given_where_the_computer_has_a_managed_list() {
    let (given, notes) = given(servers(&["web"]), &[], &[], true);
    assert!(given.is_empty() && notes.len() == 1);
    // Nothing to give, nothing to say.
    assert!(super::given(Servers::new(), &[], &[], true).1.is_empty());
}

#[test]
fn an_argument_the_system_would_refuse_is_not_given() {
    let of = |n: usize| Some("x".repeat(n));
    assert!(bounded(of(ARGUMENT_BYTES)).is_some());
    assert!(bounded(of(ARGUMENT_BYTES + 1)).is_none());
}

#[test]
fn in_a_container_they_come_between_the_program_and_the_developers_arguments() {
    if only_managed() {
        return;
    }
    let argv = args(&["claude", "--mcp-config", "mine.json", "-p", "hi"]);
    let argument = argument(&servers(&["web"])).unwrap();
    let given = give_in_container(&argv, &servers(&["fs", "web"]), &[own("fs", ".mcp.json")]);
    assert_eq!(given, [&argv[..1], &[argument], &argv[1..]].concat());
    assert_eq!(give_in_container(&argv, &Servers::new(), &[]), argv);
}
