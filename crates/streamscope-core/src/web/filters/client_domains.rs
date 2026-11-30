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
//! `/blogroll`. The path is compared as the URL carries it (percent-encoded),
//! so an entry path is matched as written in ASCII.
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

impl ClientDomains {
    /// Parse the definition's two members. `Ok(None)` when it sends neither
    /// (or an empty list); `Err` names what the spec refuses with a 400:
    /// both lists, a value that is not a list of strings, an entry with a
    /// scheme, no domain, a wildcard in its domain, or anything a URL would
    /// not read as its host (userinfo, a query, a fragment, a space). Any
    /// other domain is read as the host a URL carries (punycode, no port).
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
        let Some(host) = url.host_str() else { return false };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let path = url.path();
        let listed = self.entries.iter().any(|e| e.matches(&host, path, op));
        match self.kind {
            Kind::Allowed => listed,
            Kind::Blocked => !listed,
        }
    }
}

impl Entry {
    fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        if text.contains("://") {
            return Err("a domain carries no scheme");
        }
        let (domain, path) = match text.find('/') {
            Some(i) => (&text[..i], Some(&text[i..])),
            None => (text, None),
        };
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
        // A bare `/` names the whole domain, as no path does.
        let path = path.filter(|p| *p != "/");
        // The host as a URL carries it (punycode, case folded, no port): a
        // URL's host is compared in that form, so an entry written in Unicode
        // or with a port matches what it names.
        let domain = url::Url::parse(&format!("http://{domain}/"))
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_string()))
            .filter(|h| !h.is_empty())
            .ok_or("not a domain name")?;
        Ok(Self { domain, path: path.map(str::to_string) })
    }

    fn matches(&self, host: &str, path: &str, op: Op) -> bool {
        let covered = host == self.domain
            || host.strip_suffix(self.domain.as_str()).is_some_and(|rest| rest.ends_with('.'));
        if !covered {
            return false;
        }
        match (&self.path, op) {
            (None, _) => true,
            (Some(_), Op::Fetch) => false,
            (Some(pattern), Op::Search) => path_matches(pattern, path),
        }
    }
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
            let op = if ctx.operation == "fetch" { Op::Fetch } else { Op::Search };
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
        ] {
            assert!(ClientDomains::parse(Some(&json!([bad])), None).is_err(), "{bad:?}");
        }
        assert!(ClientDomains::parse(Some(&json!("example.com")), None).is_err());
        assert!(ClientDomains::parse(Some(&json!([1])), None).is_err());
        // The positive control: the spec's own valid forms.
        for good in ["example.com", "example.com/blog", "example.com/*", "example.com/*/articles", "Docs.Example.COM", "example.com:8443"] {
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
        assert!(!f.permits(&url("https://example.com/x"), Op::Fetch), "an entry's port is not part of the domain");
        assert!(f.permits(&url("https://other.example/x"), Op::Fetch));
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
        // an IPv4 address by the URL parser, not as a name.
        "[a-z]([a-z0-9-]{0,6}[a-z0-9])?"
    }

    fn piece() -> impl Strategy<Value = String> {
        "[a-c/]{0,4}"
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

        /// The domain match is exactly "the host is the domain or one of its
        /// subdomains", label by label: no host whose text merely ends with
        /// the domain's passes an allowed list, and none is blocked by it.
        #[test]
        fn a_domain_entry_matches_exactly_itself_and_its_subdomains(
            domain in prop::collection::vec(label(), 1..3),
            host in prop::collection::vec(label(), 1..4),
            glue in "[a-z0-9-]{0,3}",
        ) {
            let domain = domain.join(".");
            let host = format!("{glue}{}", host.join("."));
            let expect = host == domain || host.ends_with(&format!(".{domain}"));
            let u = url(&format!("https://{host}/p"));
            prop_assert_eq!(allowed(&[&domain]).permits(&u, Op::Fetch), expect);
            prop_assert_eq!(blocked(&[&domain]).permits(&u, Op::Search), !expect);
        }
    }
}
