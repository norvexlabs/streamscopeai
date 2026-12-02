//! A client's own `allowed_domains` / `blocked_domains`, as a URL filter.
//!
//! An Anthropic web tool definition the gateway substitutes may name the
//! domains its searches and fetches are limited to. The gateway honours
//! them after the operator's own filters, so they only ever narrow what
//! the operator allows. Matching follows Anthropic's server-tools domain
//! filtering:
//!
//! - an entry is a bare domain with an optional path, no scheme;
//! - a domain covers its subdomains (`example.com` covers
//!   `docs.example.com`), never a host that merely ends with its text
//!   (`badexample.com`);
//! - a search matches a path entry on anything after the path
//!   (`example.com/blog` matches `/blog/post-1`), `*` standing for any
//!   text in the path, never in the domain;
//! - a fetch matches on the domain only: an entry with a path never
//!   matches a fetched URL.
//!
//! A path entry is a plain prefix of the URL's path, as the spec words it
//! ("match anything after the path"): `example.com/blog` also matches
//! `/blogroll`. An entry's path is put through the same URL parser as the
//! URL it is compared with (non-ASCII and spaces percent-encoded, dot
//! segments resolved, `\` read as `/`), and a percent-escape compares
//! whatever the case of its hex digits.
//!
//! A port in an entry: an allowed entry with a port lets through that port
//! only (an entry without one, any port); a blocked entry blocks its host on
//! every port, the wider refusal. A wildcard path carries no `.` or `..`
//! segment, which the parser would resolve across the wildcard.
//!
//! A URL with no host (`data:`, `javascript:`) is no domain's: an allowed
//! list refuses it, a blocked list refuses it as a search hit (nothing
//! checks a hit's scheme) and leaves a fetch to the fetcher's scheme check.
//!
//! Not a claim: the gateway does not apply the provider's organisation-level
//! lists, nor check a request-level list against them.

use std::pin::Pin;

use url::Url;

use crate::web::url_filter::{FilterContext, FilterError, FilterVerdict, UrlFilter};

/// What a client's domain lists hold that Anthropic refuses with a 400.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainListError {
    /// `allowed_domains` and `blocked_domains` both sent.
    BothLists,
    /// The member is not a list of strings.
    NotAList { member: &'static str },
    /// One entry is not a domain with an optional path.
    BadEntry { member: &'static str, entry: String, why: &'static str },
}

impl std::fmt::Display for DomainListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BothLists => f.write_str("allowed_domains and blocked_domains cannot be used together"),
            Self::NotAList { member } => write!(f, "{member} must be a list of domains"),
            Self::BadEntry { member, entry, why } => write!(f, "{member} entry `{entry}`: {why}"),
        }
    }
}

/// One entry of a client's domain list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// The host as a URL carries it: punycode, case folded, no port, no
    /// trailing dot.
    domain: String,
    /// The port the entry names, if any.
    port: Option<u16>,
    /// The path after the domain, starting with `/`, when the entry has one.
    path: Option<String>,
}

/// Which list the client sent. The spec accepts one or the other.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Allowed,
    Blocked,
}

/// A client's domain list, parsed from its tool definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDomains {
    kind: Kind,
    entries: Vec<Entry>,
}

/// The operation a URL is considered for: search results match path
/// entries, fetched URLs never do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Search,
    Fetch,
}

impl Op {
    /// Only a search matches a path entry: any other operation is read as a
    /// fetch, the stricter rule.
    fn of(operation: &str) -> Self {
        if operation == "search" { Op::Search } else { Op::Fetch }
    }
}

impl ClientDomains {
    /// Parse the definition's two members. `Ok(None)` when it sends neither
    /// (or an empty list); `Err` names what the spec refuses with a 400:
    /// both lists, a value that is not a list of strings, an entry with a
    /// scheme, no domain, a wildcard in its domain, or anything a URL would
    /// not read as its host (userinfo, a query, a fragment, a space, an
    /// empty label, an empty port). Any other domain is read as the host a
    /// URL carries (punycode, case folded), its port kept apart, and its path
    /// as a URL's path.
    pub fn parse(
        allowed: Option<&serde_json::Value>,
        blocked: Option<&serde_json::Value>,
    ) -> Result<Option<Self>, DomainListError> {
        // An empty list is a list not sent: an SDK writing unset options as
        // `[]` beside the other list has set only that one.
        let unset = |v: &&serde_json::Value| v.is_null() || v.as_array().is_some_and(Vec::is_empty);
        let allowed = allowed.filter(|v| !unset(v));
        let blocked = blocked.filter(|v| !unset(v));
        let (kind, value, member) = match (allowed, blocked) {
            (Some(_), Some(_)) => {
                return Err(DomainListError::BothLists);
            }
            (Some(v), None) => (Kind::Allowed, v, "allowed_domains"),
            (None, Some(v)) => (Kind::Blocked, v, "blocked_domains"),
            (None, None) => return Ok(None),
        };
        let Some(items) = value.as_array() else {
            return Err(DomainListError::NotAList { member });
        };
        let mut entries = Vec::with_capacity(items.len());
        for item in items {
            let Some(text) = item.as_str() else {
                return Err(DomainListError::NotAList { member });
            };
            entries.push(
                Entry::parse(text).map_err(|why| DomainListError::BadEntry { member, entry: text.to_string(), why })?,
            );
        }
        if entries.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { kind, entries }))
    }

    /// Whether the client's list lets `url` through for `op`.
    fn permits(&self, url: &Url, op: Op) -> bool {
        // A URL with no host is no domain's: an allowed list never lets it
        // through; a blocked one lets only a fetch through, which the
        // fetcher's scheme check refuses — a search hit's scheme is checked
        // nowhere else.
        let Some(host) = url.host_str() else { return self.kind == Kind::Blocked && op == Op::Fetch };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let path = upper_escapes(url.path());
        let port = url.port_or_known_default();
        let listed = self.entries.iter().any(|e| e.matches(&host, port, &path, op, &self.kind));
        match self.kind {
            Kind::Allowed => listed,
            Kind::Blocked => !listed,
        }
    }
}

impl Entry {
    fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        let (domain, path) = match text.find('/') {
            Some(i) => (&text[..i], Some(&text[i..])),
            None => (text, None),
        };
        // A scheme ends before the first `/` (`https://x`, `https:/x`); a
        // `://` later is part of the path (`web.archive.org/web/*/https://x`).
        if let Some(before) = domain.strip_suffix(':') {
            return Err(if before.is_empty() {
                "no domain"
            } else if path.is_some_and(|p| p.starts_with('/')) && before.chars().all(|c| c.is_ascii_alphabetic()) {
                "a domain carries no scheme"
            } else {
                "a port is empty"
            });
        }
        if domain.trim_end_matches('.').is_empty() {
            return Err("no domain");
        }
        if domain.contains('*') {
            return Err("a wildcard is allowed only in the path");
        }
        if domain.contains(['@', '?', '#', '\\']) || domain.contains(char::is_whitespace) {
            return Err("not a domain name");
        }
        if path.is_some_and(|p| p.contains(['?', '#'])) {
            return Err("a path carries no query or fragment");
        }
        if path.is_some_and(|p| p.contains('*') && p.split(['/', '\\']).any(|seg| seg == "." || seg == "..")) {
            return Err("a wildcard path carries no `.` or `..` segment");
        }
        // The host and path as a URL carries them (punycode, case folded, the
        // path percent-encoded and its dot segments resolved): a URL is
        // compared in that form, so an entry written otherwise matches what it
        // names.
        let parsed = url::Url::parse(&format!("http://{domain}{}", path.unwrap_or("/"))).map_err(|_| "not a domain name")?;
        let host = parsed.host_str().map(|h| h.trim_end_matches('.').to_string()).unwrap_or_default();
        if host.is_empty() || host.split('.').any(str::is_empty) {
            return Err("not a domain name");
        }
        // As written, not as the parser keeps it (it drops `:80` on http).
        let port = domain.rsplit_once(':').filter(|_| !domain.ends_with(']')).and_then(|(_, p)| p.parse::<u16>().ok());
        // A bare `/` names the whole domain, as no path does.
        let path = path.map(|_| upper_escapes(parsed.path())).filter(|p| p != "/");
        Ok(Self { domain: host, port, path })
    }

    fn matches(&self, host: &str, port: Option<u16>, path: &str, op: Op, kind: &Kind) -> bool {
        let covered = host == self.domain
            || host.strip_suffix(self.domain.as_str()).is_some_and(|rest| rest.ends_with('.'));
        if !covered {
            return false;
        }
        if *kind == Kind::Allowed && self.port.is_some() && self.port != port {
            return false;
        }
        match (&self.path, op) {
            (None, _) => true,
            (Some(_), Op::Fetch) => false,
            (Some(pattern), Op::Search) => path_matches(pattern, path),
        }
    }
}

/// `path` with every percent-escape's hex digits upper-cased, the case a URL
/// parser writes them in, so an entry written `%c3%a9` meets `%C3%A9`.
fn upper_escapes(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            out.push('%');
            out.push(bytes[i + 1].to_ascii_uppercase() as char);
            out.push(bytes[i + 2].to_ascii_uppercase() as char);
            i += 3;
        } else {
            let ch = path[i..].chars().next().unwrap_or_default();
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }
    out
}

/// Whether `path` starts with `pattern`, each `*` in it standing for any
/// text: the pieces between wildcards are found in order, the first at the
/// start, and anything may follow the last.
fn path_matches(pattern: &str, path: &str) -> bool {
    let mut pieces = pattern.split('*');
    let Some(first) = pieces.next() else { return true };
    let Some(mut rest) = path.strip_prefix(first) else { return false };
    for piece in pieces {
        match rest.find(piece) {
            Some(i) => rest = &rest[i + piece.len()..],
            None => return false,
        }
    }
    true
}

impl ClientDomains {
    /// The filter's id on an audit row's `url_results[].filter_id`, and what
    /// a refusal's model text is chosen by.
    pub const ID: &'static str = "client_domain_list";
}

impl UrlFilter for ClientDomains {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate<'a>(
        &'a self,
        url: &'a Url,
        ctx: &'a FilterContext,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<FilterVerdict, FilterError>> + Send + 'a>>
    {
        Box::pin(async move {
            let op = Op::of(ctx.operation);
            if self.permits(url, op) {
                return Ok(FilterVerdict::Allow);
            }
            let host = url.host_str().unwrap_or_default();
            Ok(FilterVerdict::Deny {
                reason: match self.kind {
                    Kind::Allowed => format!("`{host}` is not on the client's allowed_domains"),
                    Kind::Blocked => format!("`{host}` is on the client's blocked_domains"),
                },
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn allowed(entries: &[&str]) -> ClientDomains {
        ClientDomains::parse(Some(&json!(entries)), None).unwrap().unwrap()
    }

    fn blocked(entries: &[&str]) -> ClientDomains {
        ClientDomains::parse(None, Some(&json!(entries))).unwrap().unwrap()
    }

    fn url(u: &str) -> Url {
        Url::parse(u).unwrap()
    }

    #[test]
    fn both_lists_are_refused_and_neither_is_no_filter() {
        let both = ClientDomains::parse(Some(&json!(["a.com"])), Some(&json!(["b.com"])));
        assert_eq!(both, Err(DomainListError::BothLists));
        assert_eq!(both.unwrap_err().to_string(), "allowed_domains and blocked_domains cannot be used together");
        assert_eq!(ClientDomains::parse(None, None), Ok(None));
        assert_eq!(ClientDomains::parse(Some(&json!([])), None), Ok(None));
        assert_eq!(ClientDomains::parse(Some(&serde_json::Value::Null), None), Ok(None));
        // An empty list beside the other is not "both".
        assert!(ClientDomains::parse(Some(&json!([])), Some(&json!(["b.com"]))).unwrap().is_some());
    }

    #[test]
    fn an_entry_the_spec_refuses_is_an_error() {
        for bad in [
            "https://example.com", "*.example.com", "ex*.com", "", "/blog", "docs.example.com@evil.test",
            "example.com?x", "example.com#y", "exa mple.com", "example.com/search?q=", "example.com\\evil.test",
            // An empty label, a one-slash scheme, an empty port, a wildcard
            // path with a dot segment: each names nothing a URL carries, so it
            // is refused rather than accepted as a list entry matching nothing.
            ".evil.com", "evil..com", "\u{ff0e}evil.com", "https:/evil.com", "evil.com:", ":", "example.com/*/..", "example.com/docs/*/./x",
        ] {
            assert!(ClientDomains::parse(Some(&json!([bad])), None).is_err(), "{bad:?}");
        }
        assert!(ClientDomains::parse(Some(&json!("example.com")), None).is_err());
        assert!(ClientDomains::parse(Some(&json!([1])), None).is_err());
        // The positive control: the spec's own valid forms.
        for good in [
            "example.com", "example.com/blog", "example.com/*", "example.com/*/articles", "Docs.Example.COM", "example.com:8443",
            // A `://` after the first `/` is part of the path.
            "web.archive.org/web/*/https://example.com",
        ] {
            assert!(ClientDomains::parse(Some(&json!([good])), None).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn a_domain_covers_its_subdomains_and_nothing_that_only_ends_like_it() {
        let f = allowed(&["example.com"]);
        assert!(f.permits(&url("https://example.com/x"), Op::Search));
        assert!(f.permits(&url("https://docs.example.com/x"), Op::Fetch));
        assert!(f.permits(&url("https://EXAMPLE.com./x"), Op::Search));
        assert!(!f.permits(&url("https://badexample.com/x"), Op::Search));
        assert!(!f.permits(&url("https://example.com.evil.net/x"), Op::Search));
        // A specific subdomain restricts to that subdomain.
        let sub = allowed(&["docs.example.com"]);
        assert!(!sub.permits(&url("https://example.com/"), Op::Search));
        assert!(sub.permits(&url("https://docs.example.com/"), Op::Search));
    }

    #[test]
    fn a_path_entry_matches_a_search_after_its_path_and_never_a_fetch() {
        let f = allowed(&["example.com/blog"]);
        assert!(f.permits(&url("https://example.com/blog/post-1"), Op::Search));
        assert!(!f.permits(&url("https://example.com/news"), Op::Search));
        assert!(!f.permits(&url("https://example.com/blog/post-1"), Op::Fetch));
        let wild = allowed(&["example.com/*/articles"]);
        assert!(wild.permits(&url("https://example.com/en/articles/1"), Op::Search));
        assert!(!wild.permits(&url("https://example.com/en/news"), Op::Search));
        // A blocked path entry never blocks a fetch.
        assert!(blocked(&["example.com/blog"]).permits(&url("https://example.com/blog/x"), Op::Fetch));
    }

    #[test]
    fn an_entry_names_the_host_as_a_url_carries_it() {
        let f = blocked(&["bücher.example", "example.com:8443"]);
        assert!(!f.permits(&url("https://bücher.example/x"), Op::Fetch), "a Unicode entry blocks its punycode host");
        assert!(!f.permits(&url("https://xn--bcher-kva.example/x"), Op::Search));
        assert!(!f.permits(&url("https://example.com/x"), Op::Fetch), "a blocked entry's port blocks every port");
        assert!(f.permits(&url("https://other.example/x"), Op::Fetch));
    }

    /// An entry's path is read as the URL parser reads a URL's, so a blocked
    /// path written in Unicode, with a space, dot segments, a backslash or
    /// lowercase escapes blocks what it names (positive control: another
    /// path is let through).
    #[test]
    fn an_entry_path_is_read_as_a_url_carries_it() {
        let f = blocked(&["example.com/café", "example.com/my docs", "example.com/a/../secret", "example.com/admin\\x", "example.com/t%c3%a9"]);
        for hit in ["https://example.com/café/menu", "https://example.com/my%20docs/a", "https://example.com/secret/x", "https://example.com/admin/x/y", "https://example.com/t%C3%A9/1"] {
            assert!(!f.permits(&url(hit), Op::Search), "{hit}");
        }
        assert!(f.permits(&url("https://example.com/other"), Op::Search));
        let archive = allowed(&["web.archive.org/web/*/https://example.com"]);
        assert!(archive.permits(&url("https://web.archive.org/web/2024/https://example.com/x"), Op::Search));
    }

    /// An allowed entry's port lets through that port alone; a blocked one
    /// blocks the host on every port.
    #[test]
    fn a_port_narrows_an_allowed_entry_and_never_a_blocked_one() {
        let f = allowed(&["internal.example.com:8443", "plain.example.com:80"]);
        assert!(f.permits(&url("https://internal.example.com:8443/x"), Op::Fetch));
        assert!(!f.permits(&url("https://internal.example.com/x"), Op::Fetch));
        assert!(!f.permits(&url("https://internal.example.com:1234/x"), Op::Fetch));
        assert!(f.permits(&url("http://plain.example.com/x"), Op::Fetch), "the scheme's default port is the port");
        assert!(!f.permits(&url("https://plain.example.com/x"), Op::Fetch));
        let b = blocked(&["internal.example.com:8443"]);
        assert!(!b.permits(&url("https://internal.example.com/x"), Op::Fetch));
        assert!(b.permits(&url("https://other.example.com/x"), Op::Fetch));
    }

    /// A URL with no host is no domain's: an allowed list refuses it, a
    /// blocked one leaves it to the scheme guards. Any operation but a
    /// search is read as a fetch.
    #[test]
    fn a_url_without_a_host_and_an_unknown_operation_read_the_stricter_way() {
        let data = url("data:text/plain,hi");
        assert!(!allowed(&["example.com"]).permits(&data, Op::Fetch));
        assert!(blocked(&["example.com"]).permits(&data, Op::Fetch), "left to the fetcher's scheme check");
        assert!(!blocked(&["example.com"]).permits(&url("javascript:alert(1)"), Op::Search), "a search hit's scheme is checked nowhere else");
        let err = |e: &str| ClientDomains::parse(None, Some(&json!([e]))).unwrap_err().to_string();
        assert!(err("localhost:").contains("a port is empty"), "{}", err("localhost:"));
        assert!(err("https:/evil.com").contains("no scheme"));
        assert_eq!(Op::of("search"), Op::Search);
        for other in ["fetch", "web_fetch", ""] {
            assert_eq!(Op::of(other), Op::Fetch, "{other:?}");
        }
    }

    #[test]
    fn a_bare_slash_names_the_whole_domain() {
        let f = allowed(&["example.com/"]);
        assert!(f.permits(&url("https://example.com/page"), Op::Fetch), "a fetch matches it like a bare domain");
        assert!(f.permits(&url("https://example.com/page"), Op::Search));
    }

    #[test]
    fn a_blocked_list_lets_through_only_what_it_does_not_name() {
        let f = blocked(&["example.com"]);
        assert!(!f.permits(&url("https://www.example.com/"), Op::Search));
        assert!(!f.permits(&url("https://www.example.com/"), Op::Fetch));
        assert!(f.permits(&url("https://example.org/"), Op::Fetch));
    }

    fn label() -> impl Strategy<Value = String> {
        // A label starting with a letter: an all-digit last label is read as
        // an IPv4 address by the URL parser, not as a name. Never `xn--`: a
        // punycode label is valid only when it decodes, and one that does not
        // is refused as an entry (the property's stated non-claim).
        "[a-z]([a-z0-9-]{0,6}[a-z0-9])?".prop_filter("not a punycode label", |l| !l.starts_with("xn--"))
    }

    fn piece() -> impl Strategy<Value = String> {
        "[a-c/]{0,4}"
    }

    fn path_piece() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-c]{1,3}",
            Just("é".to_string()),
            Just("my docs".to_string()),
            Just("%c3%a9".to_string()),
            Just("%C3%A9".to_string()),
            Just("..".to_string()),
            Just(".".to_string()),
        ]
    }

    proptest! {
        /// A pattern without `*` matches exactly the paths it is a prefix of;
        /// with `*`, a path matches when its pieces occur in it in order, the
        /// first at the start — the reference below, written as a search over
        /// every split. Not a claim: segment boundaries (`/blog` matches
        /// `/blogroll`, as the spec's wording does).
        #[test]
        fn a_path_pattern_matches_its_pieces_in_order(
            pieces in prop::collection::vec(piece(), 1..4),
            path in "[a-c/]{0,10}",
        ) {
            fn reference(pieces: &[String], path: &str, first: bool) -> bool {
                let Some((head, rest)) = pieces.split_first() else { return true };
                if first {
                    return path.strip_prefix(head.as_str()).is_some_and(|p| reference(rest, p, false));
                }
                (0..=path.len()).filter(|i| path.is_char_boundary(*i)).any(|i| {
                    path[i..].strip_prefix(head.as_str()).is_some_and(|p| reference(rest, p, false))
                })
            }
            let pattern = pieces.join("*");
            prop_assert_eq!(path_matches(&pattern, &path), reference(&pieces, &path, true), "{} vs {}", pattern, path);
        }

        /// The claim: an entry's path names what the URL parser makes of the
        /// same text — a blocked `d/<p>` blocks a search of `https://d/<p>/…`
        /// for a path of letters, non-ASCII text, spaces, escapes in either
        /// case, `\\` and dot segments (positive control: another domain is
        /// let through). Not claimed: an escaped unreserved character
        /// (`%41`) meeting its plain form (`A`), which the parser keeps apart.
        #[test]
        fn an_entry_path_names_what_the_url_parser_makes_of_it(
            pieces in prop::collection::vec(path_piece(), 1..5),
            sep in prop::sample::select(vec!["/", "\\"]),
        ) {
            let path = pieces.join(sep);
            let b = blocked(&[&format!("example.com/{path}")]);
            let hit = url(&format!("https://example.com/{path}/z"));
            prop_assert!(!b.permits(&hit, Op::Search), "{} vs {}", path, hit.path());
            let elsewhere = url(&format!("https://other.example/{path}/z"));
            prop_assert!(b.permits(&elsewhere, Op::Search));
        }

        /// The domain match is exactly "the host is the domain or one of its
        /// subdomains", label by label: no host whose text merely ends with
        /// the domain's passes an allowed list, and none is blocked by it.
        /// Not claimed: anything about a host or an entry the URL parser
        /// refuses (an invalid punycode label), which is refused before.
        #[test]
        fn a_domain_entry_matches_exactly_itself_and_its_subdomains(
            domain in prop::collection::vec(label(), 1..3),
            host in prop::collection::vec(label(), 1..4),
            glue in "[a-z0-9-]{0,3}",
        ) {
            let domain = domain.join(".");
            let host = format!("{glue}{}", host.join("."));
            // A host the URL parser refuses (an invalid punycode `xn--` label,
            // which the glue can make) never reaches this match; every entry
            // the generator makes is a domain the list accepts.
            prop_assume!(Url::parse(&format!("https://{host}/p")).is_ok());
            prop_assert!(Entry::parse(&domain).is_ok(), "{}", domain);
            let expect = host == domain || host.ends_with(&format!(".{domain}"));
            let u = url(&format!("https://{host}/p"));
            prop_assert_eq!(allowed(&[&domain]).permits(&u, Op::Fetch), expect);
            prop_assert_eq!(blocked(&[&domain]).permits(&u, Op::Search), !expect);
        }
    }
}
