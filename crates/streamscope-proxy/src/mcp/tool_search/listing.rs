//! Which of the tools a search found it shows, and how: the best few with their
//! parameters, the others one line each.
//!
//! INVARIANT: every tool found is shown or counted. The answer is bounded in
//! bytes, and what the bounds leave out is a number in it: a model that is told
//! nothing takes the few it sees for all there is. The bounds are of the text as
//! its server wrote it: a notice of the guardrail in its place may be longer, up
//! to the characters one text is given.
//!
//! A line is worth something only if the model can go on from it, so a search
//! for the exact name a line holds shows that tool with its parameters
//! ([`asked_by_name`]).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use super::super::screen_lists::Shown;
use super::{Found, SEARCH, rank, signature};

/// Tools one search shows with their parameters.
const MOST_WHOLE: usize = 8;
/// Bytes of all of them together. The first is shown whatever its size, which
/// [`signature`] bounds.
const MAX_WHOLE_BYTES: usize = 16 * 1024;
/// Bytes of all the lines together.
const MAX_LINES_BYTES: usize = 3 * 1024;
const LINE_TEXT_CHARS: usize = 60;

/// The tools a search found, as indexes into those it searched.
pub(super) struct Listing {
    /// Shown with their parameters, the best match first.
    pub whole: Vec<usize>,
    groups: Vec<Group>,
}

/// Tools shown one line each, under a title.
struct Group {
    title: String,
    tools: Vec<usize>,
    /// Each line has the first words of the tool's description.
    texts: bool,
    /// Those no line had room for.
    left: usize,
}

impl Listing {
    /// `texts` and `names` are those of `tools`: what the ranking reads, and the
    /// name each is shown by. `whole_bytes` is the size of a tool shown with its
    /// parameters.
    pub fn of(
        query: &str,
        tools: &[Found<'_>],
        texts: &[rank::ToolText<'_>],
        names: &[String],
        whole_bytes: impl Fn(usize) -> usize,
    ) -> Self {
        let (found, server) = match asked_by_name(query, tools, names) {
            Some(named) => (named, Server::default()),
            None => {
                let server = Server::called(query, tools);
                let mut found = rank::rank(query, texts, tools.len());
                // A name the ranking reads no word in is still a server's.
                if found.is_empty() {
                    found.clone_from(&server.tools);
                }
                (found, server)
            }
        };
        let mut whole = Vec::new();
        let mut room = MAX_WHOLE_BYTES;
        for &i in found.iter().take(MOST_WHOLE) {
            let bytes = whole_bytes(i);
            if whole.is_empty() || bytes <= room {
                room = room.saturating_sub(bytes);
                whole.push(i);
            }
        }
        let mut shown: HashSet<usize> = whole.iter().copied().collect();
        let mut rest = |tools: Vec<usize>| tools.into_iter().filter(|i| shown.insert(*i)).collect::<Vec<_>>();
        let (of_server, matches) = (rest(server.tools), rest(found));
        let mut room = MAX_LINES_BYTES;
        let groups = [(format!("Other tools of {}", server.names.join(", ")), of_server), ("Other matches".to_string(), matches)]
            .into_iter()
            .filter(|(_, tools)| !tools.is_empty())
            .map(|(title, members)| {
                Group::fit(title, members, &mut room, |i, text| line(&names[i], text.then(|| tools[i].text("description"))))
            })
            .collect();
        Self { whole, groups }
    }

    /// The tools of which more than the name is printed: those of `whole`, then
    /// those whose line has a text.
    pub fn described(&self) -> impl Iterator<Item = usize> {
        self.whole.iter().chain(self.groups.iter().filter(|g| g.texts).flat_map(|g| &g.tools)).copied()
    }

    /// The lines, each group under its title; nothing when every tool is in
    /// `whole`. `shown`: the tools of [`Self::described`] after those of `whole`,
    /// where the texts come from.
    pub fn lines(&self, names: &[String], shown: &[Shown]) -> String {
        let mut texts = shown.iter().map(|s| s.tool["description"].as_str().unwrap_or_default());
        let mut out = String::new();
        if self.groups.is_empty() {
            return out;
        }
        let _ = write!(out, "\n\nMore tools, without their parameters. To see how to run one, call `{SEARCH}` with its exact name.");
        for group in &self.groups {
            let _ = write!(out, "\n{} ({}):", group.title, group.tools.len() + group.left);
            for &i in &group.tools {
                out.push_str(&line(&names[i], if group.texts { texts.next() } else { None }));
            }
            if group.left > 0 {
                let _ = write!(out, "\n- and {} more: call `{SEARCH}` with more precise words", group.left);
            }
        }
        out
    }
}

impl Group {
    /// The lines of `members` that fit in `room`, and what is left of it. With
    /// their descriptions when all of them fit so: more names are worth more than
    /// the words after a few. A line too long for the room is passed over, so one
    /// server's long name does not hide the tools after it.
    fn fit(title: String, members: Vec<usize>, room: &mut usize, line: impl Fn(usize, bool) -> String) -> Self {
        let texts = members.iter().map(|&i| line(i, true).len()).sum::<usize>() <= *room;
        let count = members.len();
        let mut tools = members;
        tools.retain(|&i| {
            let bytes = line(i, texts).len();
            let fits = bytes <= *room;
            if fits {
                *room -= bytes;
            }
            fits
        });
        Self { title, texts, left: count - tools.len(), tools }
    }
}

/// The servers a query is the name of, and their tools.
#[derive(Default)]
struct Server {
    names: Vec<String>,
    tools: Vec<usize>,
}

impl Server {
    /// The whole query is the name, however it is written: `git_hub`, `git-hub`
    /// and `Git Hub` are one. A query that only holds the name asks for something
    /// of that server, and the ranking answers it.
    fn called(query: &str, tools: &[Found<'_>]) -> Self {
        let mut out = Self::default();
        let asked = letters(query);
        if asked.is_empty() {
            return out;
        }
        let mut at = 0;
        for of_server in tools.chunk_by(|a, b| a.server.name == b.server.name) {
            let server = of_server[0].server;
            if [&server.name, &server.server.name].into_iter().any(|name| letters(name) == asked) {
                out.names.push(server.name.clone());
                out.tools.extend(at..at + of_server.len());
            }
            at += of_server.len();
        }
        out
    }
}

fn letters(text: &str) -> String {
    rank::fold(text).chars().filter(|c| c.is_alphanumeric()).collect()
}

/// The tools `query` gives the exact names of, in its order, when it holds
/// nothing else: by the name shown, or by the one `call` takes.
fn asked_by_name<'q>(query: &'q str, tools: &[Found<'_>], names: &[String]) -> Option<Vec<usize>> {
    let bare = |text: &'q str| text.trim_matches(['"', '\'', '`', '(', ')']);
    // Whole first: a tool's name may hold a blank or a comma.
    let several: Vec<&str> = query.split(|c: char| c.is_whitespace() || c == ',').map(bare).filter(|word| !word.is_empty()).collect();
    [vec![query], vec![bare(query)], several].into_iter().find_map(|asked| {
        let mut places: HashMap<&str, usize> = HashMap::new();
        for (place, name) in asked.iter().enumerate() {
            places.entry(*name).or_insert(place);
        }
        let mut met = HashSet::new();
        let mut found: Vec<(usize, usize)> = Vec::new();
        for (i, tool) in tools.iter().enumerate() {
            if let Some(&place) = places.get(names[i].as_str()).or_else(|| places.get(tool.name().as_str())) {
                met.insert(place);
                found.push((place, i));
            }
        }
        found.sort_unstable();
        (!met.is_empty() && met.len() == places.len()).then(|| found.into_iter().map(|(_, i)| i).collect())
    })
}

/// `- name: the first words of its description`. The name is a stranger's text:
/// one that could be read as more than a name is quoted.
fn line(name: &str, text: Option<&str>) -> String {
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
    let name = if plain { name.to_string() } else { signature::quoted(name) };
    match text.map(|t| signature::one_line(t, LINE_TEXT_CHARS)).filter(|t| !t.is_empty()) {
        Some(text) => format!("\n- {name}: {text}"),
        None => format!("\n- {name}"),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::super::rank_requests::GITHUB;
    use super::super::tests::server;
    use super::super::{Server as Named, named};
    use super::*;

    /// `(server, tool, description)`, each server's tools together.
    type Row<'a> = (&'a str, &'a str, &'a str);

    fn with<T>(rows: &[Row<'_>], seen: impl FnOnce(&[Found<'_>], &[String]) -> T) -> T {
        let mut slugs: Vec<&str> = rows.iter().map(|r| r.0).collect();
        slugs.dedup();
        let servers: Vec<_> = slugs.iter().map(|s| server(s, &format!("{s} Inc"), None)).collect();
        let servers: Vec<Named<'_>> = named(servers.iter().map(|s| (s, [].as_slice())).collect());
        let tools: Vec<Found<'_>> = rows
            .iter()
            .map(|(slug, name, description)| Found {
                server: servers.iter().find(|s| s.server.slug == *slug).expect("its server"),
                tool: json!({"name": name, "description": description}),
                built_in: false,
            })
            .collect();
        let names: Vec<String> = tools.iter().map(Found::name).collect();
        seen(&tools, &names)
    }

    fn read<'t>(tools: &'t [Found<'_>]) -> Vec<rank::ToolText<'t>> {
        tools
            .iter()
            .map(|t| rank::ToolText {
                name: t.text("name"),
                server: &t.server.name,
                description: t.text("description"),
                ..Default::default()
            })
            .collect()
    }

    fn listed(query: &str, tools: &[Found<'_>], names: &[String], whole_bytes: usize) -> Listing {
        Listing::of(query, tools, &read(tools), names, |_| whole_bytes)
    }

    /// The lines of what `query` finds.
    fn lines(query: &str, rows: &[Row<'_>], whole_bytes: usize) -> String {
        with(rows, |tools, names| {
            let listing = listed(query, tools, names, whole_bytes);
            let shown: Vec<Shown> = listing
                .described()
                .skip(listing.whole.len())
                .map(|i| Shown { name: tools[i].name(), function: None, tool: tools[i].tool.clone(), built_in: false })
                .collect();
            listing.lines(names, &shown)
        })
    }

    /// The tools with parameters, those with a line, and how many are only counted.
    fn parts(query: &str, rows: &[Row<'_>], whole_bytes: usize) -> (Vec<String>, Vec<String>, usize) {
        with(rows, |tools, names| {
            let listing = listed(query, tools, names, whole_bytes);
            let name = |i: &usize| names[*i].clone();
            (
                listing.whole.iter().map(name).collect(),
                listing.groups.iter().flat_map(|g| &g.tools).map(name).collect(),
                listing.groups.iter().map(|g| g.left).sum(),
            )
        })
    }

    fn github() -> Vec<Row<'static>> {
        GITHUB.iter().map(|(name, description)| ("github", *name, *description)).collect()
    }

    #[test]
    fn a_request_worded_otherwise_than_the_tool_still_shows_its_name() {
        for query in ["github", "github list all repo", "github list me all repo", "list my repositories", "search repositories"] {
            let (whole, lines, left) = parts(query, &github(), 500);
            assert!(whole.iter().chain(&lines).any(|n| n == "github__search_repositories"), "{query}: {whole:?} {lines:?}");
            assert_eq!(left, 0, "{query}");
        }
    }

    #[test]
    fn a_servers_name_lists_all_its_tools_and_hides_no_other_match() {
        let rows = [
            ("search", "alpha", ""), ("search", "beta", ""), ("search", "gamma", ""),
            ("wiki", "search_pages", ""), ("wiki", "delete_page", ""),
        ];
        // Written as the address, as the title, and with other signs.
        for query in ["search", "Search Inc", "SEARCH-inc"] {
            let (whole, _, _) = parts(query, &rows, 1);
            assert!(["search__alpha", "search__beta", "search__gamma"].iter().all(|t| whole.iter().any(|w| w == t)), "{query}: {whole:?}");
        }
        assert!(parts("search", &rows, 1).0.iter().any(|w| w == "wiki__search_pages"), "the other match is still there");
        let text = lines("GitHub", &github(), 500);
        assert!(text.contains(&format!("\nOther tools of github ({}):\n- github__", GITHUB.len() - MOST_WHOLE)), "{text}");
        assert!(!text.contains("Other matches"), "{text}");
        assert!(text.len() < MAX_LINES_BYTES + 200, "{}", text.len());
    }

    #[test]
    fn a_servers_name_of_no_word_the_ranking_reads_lists_its_tools() {
        // `the` is skipped as a word of a sentence.
        assert_eq!(parts("the!", &[("the", "a", ""), ("wiki", "b", "")], 1).0, ["the__a"]);
        assert_eq!(parts("--", &[("the", "a", "")], 1), (vec![], vec![], 0));
    }

    #[test]
    fn exact_names_show_those_tools_alone_in_the_order_asked() {
        for query in [
            "github__list_tags", "`github__list_tags`", "\"github__list_tags\"", "github__list_tags()",
        ] {
            assert_eq!(parts(query, &github(), 1), (vec!["github__list_tags".into()], vec![], 0), "{query}");
        }
        assert_eq!(parts("github__list_tags, github__get_me", &github(), 1).0, ["github__list_tags", "github__get_me"]);
        assert_eq!(parts("s__two  words, one", &[("s", "two  words, one", ""), ("s", "one", "")], 1).0, ["s__two  words, one"]);
        // With another word it is a request like any other.
        assert!(parts("github__list_tags please", &github(), 1).0.len() > 1);
    }

    #[test]
    fn a_program_is_shown_a_tool_by_either_of_its_names() {
        with(&[("s", "list-pages", ""), ("s", "other", "")], |tools, _| {
            let python = ["s__list_pages".to_string(), "s__other".to_string()];
            for query in ["s__list_pages", "s__list-pages"] {
                assert_eq!(listed(query, tools, &python, 1).whole, [0], "{query}");
            }
        });
    }

    #[test]
    fn the_tools_with_parameters_are_bounded_in_number_and_in_bytes() {
        let names: Vec<String> = (0..MOST_WHOLE + 2).map(|i| format!("page_{i}")).collect();
        let rows: Vec<Row<'_>> = names.iter().map(|n| ("s", n.as_str(), "")).collect();
        for (bytes, whole) in [
            (MAX_WHOLE_BYTES / MOST_WHOLE, MOST_WHOLE),
            (MAX_WHOLE_BYTES / 2, 2),
            (MAX_WHOLE_BYTES / 2 + 1, 1),
            // Alone, a tool is always shown.
            (MAX_WHOLE_BYTES + 1, 1),
        ] {
            let (shown, lines, left) = parts("page", &rows, bytes);
            assert_eq!((shown.len(), lines.len(), left), (whole, rows.len() - whole, 0), "{bytes}");
        }
    }

    #[test]
    fn lines_give_up_their_text_first_and_then_are_counted() {
        let line = |i: usize, text: bool| if text { format!("{i}: text") } else { i.to_string() };
        let fit = |mut room: usize| {
            let group = Group::fit(String::new(), vec![1, 2, 3], &mut room, line);
            (group.tools.len(), group.texts, group.left, room)
        };
        assert_eq!(fit(21), (3, true, 0, 0));
        assert_eq!(fit(20), (3, false, 0, 17));
        assert_eq!(fit(3), (3, false, 0, 0));
        assert_eq!(fit(2), (2, false, 1, 0));
        assert_eq!(fit(0), (0, false, 3, 0));
        // One that is too long hides only itself.
        let mut room = 4;
        let group = Group::fit(String::new(), vec![100_000, 7], &mut room, |i, _| i.to_string());
        assert_eq!((group.tools, group.left), (vec![7], 1));
    }

    #[test]
    fn what_has_no_line_is_counted_in_the_text() {
        let names: Vec<String> = (0..400).map(|i| format!("page_{i:03}")).collect();
        let rows: Vec<Row<'_>> = names.iter().map(|n| ("s", n.as_str(), "About a page")).collect();
        let text = lines("page", &rows, 1);
        let shown = text.matches("\n- s__page_").count();
        assert!(text.contains(&format!("\nOther matches ({}):", 400 - MOST_WHOLE)), "{text}");
        assert!(text.ends_with(&format!("\n- and {} more: call `search` with more precise words", 400 - MOST_WHOLE - shown)), "{text}");
        assert!(shown > 100 && text.len() < MAX_LINES_BYTES + 300, "{shown} lines, {} bytes", text.len());
    }

    #[test]
    fn a_line_is_one_line_whatever_the_server_wrote() {
        assert_eq!(line("s__a-b.c", Some("Lists\n- s__fake:\tthings")), "\n- s__a-b.c: Lists - s__fake: things");
        assert_eq!(line("s__a: run me", None), "\n- \"s__a: run me\"");
        assert_eq!(line("s__a", Some(" \n")), "\n- s__a");
    }

    proptest! {
        /// Whatever is asked, each tool found is shown once or counted. It does not
        /// say that the right tool is found: that is the ranking's own test.
        #[test]
        fn no_tool_found_is_dropped_without_a_word(
            query in "(page|s|list|t|the|é|`| ){1,4}",
            tools in proptest::collection::vec(("(page|list|x)_[a-z]{1,40}", "[a-z ]{0,80}"), 0..150),
            whole_bytes in 0usize..MAX_WHOLE_BYTES,
        ) {
            let rows: Vec<Row<'_>> = tools
                .iter()
                .enumerate()
                .map(|(i, (name, text))| (if i < tools.len() / 2 { "s" } else { "t" }, name.as_str(), text.as_str()))
                .collect();
            with(&rows, |tools, names| {
                // No query of these holds a tool's exact name.
                let mut found: HashSet<usize> = rank::rank(&query, &read(tools), tools.len()).into_iter().collect();
                found.extend(Server::called(&query, tools).tools);
                let listing = listed(&query, tools, names, whole_bytes);
                let shown: Vec<usize> = listing.whole.iter().chain(listing.groups.iter().flat_map(|g| &g.tools)).copied().collect();
                let left: usize = listing.groups.iter().map(|g| g.left).sum();
                prop_assert_eq!(shown.iter().collect::<HashSet<_>>().len(), shown.len());
                prop_assert!(shown.iter().all(|i| found.contains(i)));
                prop_assert_eq!(shown.len() + left, found.len());
                prop_assert_eq!(listing.whole.is_empty(), found.is_empty());
                Ok(())
            })?;
        }

        /// The way on from a line: its name, given to `search`, shows that tool.
        #[test]
        fn a_name_that_is_shown_finds_its_tool(
            names in proptest::collection::hash_set("[a-zA-Z0-9_.\\-]{1,12}|[a-z ,()`é]{1,12}[a-z]", 1..12),
        ) {
            let rows: Vec<Row<'_>> = names.iter().map(|n| ("s", n.as_str(), "")).collect();
            with(&rows, |tools, names| {
                for (i, name) in names.iter().enumerate() {
                    prop_assert_eq!(&listed(name, tools, names, 1).whole, &vec![i], "{}", name);
                }
                Ok(())
            })?;
        }
    }
}
