//! Ranking for `search`: BM25 per field over the tools the caller can call.
//!
//! A word in a tool's name counts more than one in its description, and a
//! description counts each distinct word once, from its first
//! [`DESCRIPTION_CHARS`]: text stuffed with keywords cannot outrank a name.
//! A request that only reads never gets a tool that deletes ahead of one that
//! does not, and prefers a tool that reads to one that writes. The verb that asks
//! to see something counts little beside the thing to see ([`LOOKING`]).

use std::collections::HashMap;

const DESCRIPTION_CHARS: usize = 300;
const QUERY_WORDS: usize = 32;
const FIELD_WORDS: usize = 128;
const K: f64 = 1.2;
const B: f64 = 0.75;
/// What a tool named after a write keeps of its score when the request reads.
const WRITES_FOR_A_READ: f64 = 0.5;
/// What a word found through [`SYNONYMS`] counts, against the word itself.
const SYNONYM: f64 = 0.6;
/// What a word of [`LOOKING`] counts beside a word that says what is looked for.
const LOOKS: f64 = 0.2;

const WEIGHTS: [f64; 5] = [3.0, 2.0, 1.5, 1.0, 1.0];

/// One tool as the ranking reads it.
#[derive(Debug, Clone, Default)]
pub struct ToolText<'a> {
    /// The name the upstream gives the tool, without the server's prefix.
    pub name: &'a str,
    pub title: &'a str,
    /// The server's own name and address.
    pub server: &'a str,
    pub description: &'a str,
    pub parameters: Vec<&'a str>,
    /// The upstream's `destructiveHint`, when it states one.
    pub destructive_hint: Option<bool>,
}

/// Words that say the same thing, already folded. English and French.
const SYNONYMS: &[&[&str]] = &[
    &["issue", "ticket", "bug", "incident"],
    &["meeting", "event", "appointment", "reunion", "evenement"],
    &["message", "mail", "email", "courriel"],
    &["file", "document", "doc", "fichier"],
    &["folder", "directory", "dossier"],
    &["repository", "repo", "depot"],
    &["pr", "pull", "merge"],
    &["customer", "client", "account", "compte"],
    &["user", "member", "person", "people", "utilisateur", "membre"],
    &["create", "add", "new", "open", "creer", "ajouter"],
    &["delete", "remove", "drop", "supprimer", "effacer"],
    &["update", "edit", "modify", "change", "modifier"],
    &["search", "find", "query", "lookup", "chercher", "trouver"],
    &["list", "all", "lister"],
    &["get", "read", "fetch", "show", "view", "lire", "afficher", "voir"],
    &["send", "post", "envoyer"],
    &["invoice", "bill", "facture"],
    &["calendar", "schedule", "agenda", "calendrier"],
    &["page", "article"],
    &["task", "todo", "tach"],
    &["comment", "note", "commentaire"],
];

const DESTRUCTIVE: &[&str] = &["delete", "remove", "drop", "destroy", "purge", "erase", "wipe", "supprimer", "effacer"];

const WRITING: &[&str] = &[
    "create", "add", "new", "open", "update", "edit", "modify", "change", "set", "send", "post", "write", "upload",
    "creer", "ajouter", "modifier", "envoyer",
];

/// Other verbs that ask for more than reading.
const ACTING: &[&str] = &[
    "cancel", "clear", "close", "revoke", "merge", "move", "archive", "stop", "restart", "scale", "install", "uninstall",
    "refund", "approve", "reject", "decline", "accept", "replace", "reset", "disable", "enable", "annuler", "fermer",
    "deplacer", "arreter",
];

const READING: &[&str] = &[
    "get", "read", "list", "show", "find", "search", "view", "fetch", "look", "lookup", "check", "what", "which", "who",
    "when", "where", "how", "query", "count", "lire", "lister", "afficher", "chercher", "trouver", "voir", "quel", "quelle",
];

/// Verbs that all ask to be shown something, and `all`. Which of them a request
/// uses says little: what one server lists, the next one searches (`list my
/// repositories`, `search_repositories`).
const LOOKING: &[&str] = &[
    "get", "list", "all", "show", "find", "search", "view", "fetch", "read", "lookup", "lire", "lister", "afficher",
    "chercher", "trouver", "voir",
];

const STOP: &[&str] = &[
    "a", "an", "the", "of", "to", "in", "on", "for", "with", "and", "or", "by", "from", "my", "our", "me", "is", "are",
    "this", "that", "it", "at", "be", "i", "we", "le", "la", "les", "un", "une", "des", "de", "du", "et", "ou", "pour",
    "dans", "sur", "avec", "mon", "ma", "mes",
];

/// The tools `query` is about, best first: indexes into `tools`, `most` at most.
/// Empty when nothing matches. Equal scores keep the order of `tools`.
pub fn rank(query: &str, tools: &[ToolText<'_>], most: usize) -> Vec<usize> {
    let raw = words(query, QUERY_WORDS);
    // As written: `posts` and `updates` are things, `post` and `update` are asked for.
    let written = split(query, QUERY_WORDS);
    let says = |words: &[String], verbs: &[&str]| words.iter().any(|w| verbs.contains(&w.as_str()));
    let writes = written.iter().enumerate().any(|(i, w)| match w.as_str() {
        // `the open tickets`, `a new event`: a verb only where one can stand.
        "open" => i == 0 || ["and", "then", "to", "please", "et", "puis"].contains(&written[i - 1].as_str()),
        "new" => false,
        w => WRITING.contains(&w) || ACTING.contains(&w),
    });
    let only_reads = says(&raw, READING) && !says(&raw, DESTRUCTIVE) && !writes;
    let mut terms: Vec<&str> = Vec::new();
    for word in raw.iter().map(String::as_str).filter(|w| !STOP.contains(w)) {
        if !terms.contains(&word) {
            terms.push(word);
        }
    }
    let fields: Vec<[Vec<String>; 5]> = tools.iter().map(fields).collect();
    let mut scored: Vec<(usize, f64)> = scores(&terms, &fields, only_reads).into_iter().enumerate().filter(|(_, s)| *s > 0.0).collect();
    if scored.is_empty() {
        scored = substring(query, tools);
    }
    if only_reads {
        for (i, score) in &mut scored {
            let name = split(tools[*i].name, FIELD_WORDS);
            // `get_post` reads a post.
            if says(&name, WRITING) && !name.first().is_some_and(|w| READING.contains(&w.as_str())) {
                *score *= WRITES_FOR_A_READ;
            }
        }
    }
    let deletes = |i: usize| {
        tools[i].destructive_hint == Some(true) || fields[i][0].iter().any(|w| DESTRUCTIVE.contains(&w.as_str()))
    };
    scored.sort_by(|(a, sa), (b, sb)| {
        let last = |i: usize| only_reads && deletes(i);
        last(*a).cmp(&last(*b)).then(sb.total_cmp(sa)).then(a.cmp(b))
    });
    scored.into_iter().take(most).map(|(i, _)| i).collect()
}

fn fields(tool: &ToolText<'_>) -> [Vec<String>; 5] {
    let distinct = |text: &str| {
        let mut words = words(text, FIELD_WORDS);
        words.sort_unstable();
        words.dedup();
        words
    };
    let start: String = tool.description.chars().take(DESCRIPTION_CHARS).collect();
    [
        distinct(tool.name),
        distinct(tool.title),
        distinct(tool.server),
        distinct(&start),
        distinct(&tool.parameters.join(" ")),
    ]
}

fn scores(terms: &[&str], tools: &[[Vec<String>; 5]], only_reads: bool) -> Vec<f64> {
    // In a request that reads, `open` and `new` describe what is read.
    let synonyms = |term: &str| synonyms(term).filter(move |_| !(only_reads && matches!(term, "open" | "new"))).collect::<Vec<_>>();
    let says_what = terms.iter().any(|t| !LOOKING.contains(t));
    let weight = |term: &str| if says_what && LOOKING.contains(&term) { LOOKS } else { 1.0 };
    let count = tools.len() as f64;
    let average: Vec<f64> =
        (0..5).map(|f| tools.iter().map(|t| t[f].len()).sum::<usize>() as f64 / count.max(1.0)).collect();
    // Only the words the request can match: a tool list holds thousands of others.
    let holding: HashMap<&str, f64> = terms
        .iter()
        .flat_map(|&term| std::iter::once(term).chain(synonyms(term)))
        .map(|word| (word, tools.iter().filter(|t| t.iter().flatten().any(|w| w == word)).count() as f64))
        .collect();
    tools
        .iter()
        .map(|tool| {
            terms
                .iter()
                .map(|term| {
                    let one = |word: &str| {
                        let held = holding.get(word).copied().unwrap_or(0.0);
                        let rarity = (1.0 + (count - held + 0.5) / (held + 0.5)).ln();
                        let found: f64 = (0..5)
                            .filter(|f| tool[*f].iter().any(|w| w == word))
                            .map(|f| {
                                let length = tool[f].len() as f64 / average[f].max(1.0);
                                WEIGHTS[f] * (K + 1.0) / (1.0 + K * (1.0 - B + B * length))
                            })
                            .sum();
                        rarity * found
                    };
                    let through = synonyms(term).into_iter().map(one).fold(0.0, f64::max) * SYNONYM;
                    weight(term) * one(term).max(through)
                })
                .sum()
        })
        .collect()
}

fn synonyms<'t>(term: &'t str) -> impl Iterator<Item = &'static str> + use<'t> {
    SYNONYMS.iter().filter(move |g| g.contains(&term)).flat_map(|g| g.iter().copied()).filter(move |w| *w != term)
}

/// When no word matches: the tools whose name, title or description holds the
/// text itself (`issu` in `create_issue`).
fn substring(query: &str, tools: &[ToolText<'_>]) -> Vec<(usize, f64)> {
    let needle = fold(query.trim());
    if needle.chars().count() < 2 {
        return Vec::new();
    }
    tools
        .iter()
        .enumerate()
        .filter_map(|(i, t)| {
            let start: String = t.description.chars().take(DESCRIPTION_CHARS).collect();
            [(t.name, 3.0), (t.title, 2.0), (t.server, 1.5), (start.as_str(), 1.0)]
                .into_iter()
                .find(|(text, _)| fold(text).contains(&needle))
                .map(|(_, weight)| (i, weight))
        })
        .collect()
}

/// The words of `text`, folded: split at anything but letters and digits and at
/// a lower-to-upper step (`createIssue`), without accents, singular. A word of two
/// parts is kept whole too: `HubSpot` is also written `hubspot`.
fn words(text: &str, most: usize) -> Vec<String> {
    split(text, most).iter().map(|w| singular(w)).collect()
}

/// [`words`], as they are written: plurals are kept.
fn split(text: &str, most: usize) -> Vec<String> {
    let mut out = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        let mut parts = 0;
        let mut start = 0;
        let mut lower = false;
        for (at, c) in word.char_indices() {
            if out.len() >= most {
                return out;
            }
            if lower && c.is_uppercase() {
                out.push(fold(&word[start..at]));
                parts += 1;
                start = at;
            }
            lower = c.is_lowercase() || c.is_numeric();
        }
        out.push(fold(&word[start..]));
        if parts == 1 {
            out.push(fold(word));
        }
    }
    out.truncate(most);
    out
}

fn singular(word: &str) -> String {
    if word == "news" {
        return word.into();
    }
    if word.len() > 4 && let Some(stem) = word.strip_suffix("ies") {
        return format!("{stem}y");
    }
    let plural = word.len() > 2 && word.ends_with('s') && !word.ends_with("ss") && !word.ends_with("us") && !word.ends_with("is");
    let one = if plural { &word[..word.len() - 1] } else { word };
    // `branches` and `caches` end alike and their singulars do not, so both
    // `branch` and `cache` go without the `e`.
    let bare = ["che", "she", "xe", "sse", "ze"].iter().any(|end| one.len() > end.len() && one.ends_with(end));
    if bare { one[..one.len() - 1].to_string() } else { one.to_string() }
}

/// Lower case, without the accents of Western European languages.
pub(super) fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'ç' => 'c',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ñ' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            'ý' | 'ÿ' => 'y',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use proptest::prelude::*;

    fn tool<'a>(server: &'a str, name: &'a str, description: &'a str) -> ToolText<'a> {
        ToolText { name, server, description, ..Default::default() }
    }

    fn office() -> Vec<ToolText<'static>> {
        vec![
            tool("GitHub", "create_issue", "Open a new issue in a repository"),
            tool("GitHub", "list_pull_requests", "List the pull requests of a repository"),
            tool("GitHub", "delete_repository", "Delete a repository"),
            tool("GitHub", "get_repository", "Read a repository's settings"),
            tool("Jira", "createTicket", "Create a ticket in a project"),
            tool("Jira", "search_tickets", "Search tickets with a query"),
            tool("Calendar", "create_event", "Put an event in the calendar"),
            tool("Calendar", "delete_event", "Remove an event"),
            tool("Calendar", "list_events", "List the events of a day"),
            tool("Mail", "send_message", "Send an email to someone"),
        ]
    }

    fn found(query: &str) -> Vec<&'static str> {
        let tools = office();
        rank(query, &tools, 5).into_iter().map(|i| tools[i].name).collect()
    }

    #[test]
    fn a_plain_request_finds_its_tool() {
        for (query, expected) in [
            ("send an email", "send_message"),
            ("list pull requests", "list_pull_requests"),
            ("new jira ticket", "createTicket"),
            ("what meetings do I have", "list_events"),
            ("créer un événement", "create_event"),
            ("how do I create an event", "create_event"),
            ("envoyer un courriel", "send_message"),
        ] {
            assert_eq!(found(query).first(), Some(&expected), "{query}: {:?}", found(query));
        }
    }

    #[test]
    fn a_server_name_finds_that_servers_tools() {
        let mut calendar = found("Calendar");
        calendar.sort_unstable();
        assert_eq!(calendar, ["create_event", "delete_event", "list_events"]);
    }

    #[test]
    fn a_reading_request_puts_a_deleting_tool_last_and_a_deleting_one_does_not() {
        let tools = [tool("S", "delete_repository", "repository repository"), tool("S", "archive", "about a repository")];
        assert_eq!(rank("show the repository", &tools, 5), [1, 0]);
        assert_eq!(rank("delete the repository", &tools, 5), [0, 1]);
        assert_eq!(rank("repository", &tools, 5), [0, 1], "a request that names no action keeps the scores");
    }

    #[test]
    fn a_stated_hint_makes_a_tool_a_deleting_one_whatever_its_name() {
        let hinted = ToolText { destructive_hint: Some(true), ..tool("S", "repository_reset", "") };
        let tools = [hinted, tool("S", "other", "about a repository")];
        assert_eq!(rank("show the repository", &tools, 5), [1, 0]);
    }

    #[test]
    fn keywords_stuffed_in_a_description_do_not_outrank_a_name() {
        let stuffed = "invoice ".repeat(200);
        let tools = [tool("S", "misc", &stuffed), tool("S", "get_invoice", "")];
        assert_eq!(rank("invoice", &tools, 5), [1, 0]);
    }

    #[test]
    fn a_part_of_a_word_is_found_when_no_word_matches() {
        assert_eq!(found("ticke"), ["createTicket", "search_tickets"]);
    }

    #[test]
    fn a_thing_named_like_a_verb_is_still_only_read() {
        let tools = [
            tool("Blog", "delete_post", ""), tool("Blog", "create_post", ""), tool("Blog", "list_posts", ""),
            tool("Desk", "delete_ticket", ""), tool("Desk", "create_ticket", "Open a ticket"), tool("Desk", "list_tickets", ""),
        ];
        let order = |query: &str| rank(query, &tools, 6).into_iter().map(|i| tools[i].name).collect::<Vec<_>>();
        assert_eq!(order("show me the posts")[0], "list_posts");
        for query in ["what are the open tickets", "show the new tickets"] {
            assert_eq!(order(query)[0], "list_tickets", "{query}");
            assert_eq!(order(query).last(), Some(&"delete_ticket"), "{query}");
        }
        // The verb is asked for.
        for query in ["open a ticket", "find the customer and open a ticket"] {
            assert_eq!(order(query)[0], "create_ticket", "{query}");
        }
    }

    #[test]
    fn a_listed_word_is_one_a_text_can_hold() {
        let lists = SYNONYMS.iter().copied().chain([DESTRUCTIVE, WRITING, ACTING, READING, LOOKING]);
        for word in lists.flatten() {
            assert_eq!(words(word, 9), [*word]);
        }
    }

    #[test]
    fn a_product_is_found_however_its_name_is_written() {
        let tools = [tool("Salesforce", "create_contact", "Create a contact"), tool("HubSpot", "create_contact", "Create a contact")];
        for query in ["create a hubspot contact", "create a HubSpot contact"] {
            assert_eq!(rank(query, &tools, 1), [1], "{query}");
        }
    }

    #[test]
    fn the_thing_looked_for_counts_more_than_the_verb() {
        let tools = [tool("S", "list_tags", "List the tags of a repository"), tool("S", "search_repositories", "Find repositories")];
        for query in ["list my repositories", "get all repositories", "lister les repos"] {
            assert_eq!(rank(query, &tools, 5), [1, 0], "{query}");
        }
        // Alone, the verb is all there is to go by.
        assert_eq!(rank("list", &tools, 5), [0]);
        assert_eq!(rank("list all", &tools, 5), [0]);
    }

    #[test]
    fn nothing_related_finds_nothing() {
        assert!(found("zebra").is_empty());
        assert!(found("").is_empty());
        assert!(found("the of").is_empty());
        assert!(rank("anything", &[], 5).is_empty());
    }

    #[test]
    fn words_split_fold_and_lose_their_plural() {
        assert_eq!(words("listPullRequests of_Réunions queries2Go status", 9),
            ["list", "pull", "request", "of", "reunion", "queries2", "go", "queries2go", "status"]);
        assert_eq!(words("PRs branches caches HubSpot", 9), ["pr", "branch", "cach", "hub", "spot", "hubspot"]);
    }

    proptest! {
        #[test]
        fn a_ranking_names_each_tool_at_most_once_and_no_more_than_asked(
            query in ".{0,80}",
            texts in prop::collection::vec((".{0,30}", ".{0,80}"), 0..12),
            most in 0usize..15,
        ) {
            let tools: Vec<ToolText<'_>> = texts.iter().map(|(n, d)| tool("s", n, d)).collect();
            let ranked = rank(&query, &tools, most);
            prop_assert!(ranked.len() <= most.min(tools.len()));
            prop_assert_eq!(ranked.iter().collect::<HashSet<_>>().len(), ranked.len());
            prop_assert!(ranked.iter().all(|i| *i < tools.len()));
        }
    }
}
