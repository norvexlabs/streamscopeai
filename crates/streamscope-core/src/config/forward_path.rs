//! The path of a forwarded (catch-all) request, as a type the matcher and the
//! forwarder share.
//!
//! A path rule is matched on the text the client sent, while a URL parser and
//! the provider may read that text differently: `..` (also spelled `%2e%2e`)
//! climbs out of the matched prefix, and `//`, an escaped letter or a trailing
//! slash can name an endpoint the gateway serves itself. A path is therefore
//! judged by its loosest reading and then sent as it came, never rewritten.

use percent_encoding::percent_decode_str;

/// The endpoints the gateway serves itself, with its rules, checks and costs. A
/// forwarded path has none of those, so no rule may reach one of these under
/// another spelling. Locked to the router by
/// `every_endpoint_the_gateway_serves_is_kept_off_the_catch_all`.
pub const SERVED_ENDPOINTS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/v1/messages/count_tokens",
    "/v1/models",
    "/v1/analyze",
    "/v1/embeddings",
    "/v1/audio/speech",
    "/v1/audio/transcriptions",
    "/v1/audio/translations",
    "/v1/images/generations",
    "/v1/images/edits",
    "/v1/images/variations",
    "/v1/videos/generations",
    "/v1/systemone",
];

/// A `/v1/…` path that stays where its text says. [`ForwardPath::parse`] is the
/// only constructor, so a path that reached a rule or an upstream URL was
/// checked.
///
/// The claim is about one decoding, the one a URL parser or server performs. A
/// provider that decodes twice is outside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardPath(String);

impl ForwardPath {
    /// `path`, unless a provider could read it as leaving its place: the error
    /// says why, for the client or the administrator who wrote it.
    pub fn parse(path: &str) -> Result<Self, &'static str> {
        let rest = path.strip_prefix("/v1/").ok_or("a forwarded path starts with /v1/")?;
        // Neither belongs to a path: a URL parser would end the path there.
        if rest.contains(['?', '#']) {
            return Err("a forwarded path holds no '?' or '#'");
        }
        let decoded: Vec<u8> = percent_decode_str(rest).collect();
        // A URL parser turns a backslash into a slash, so it is never sent.
        if decoded.iter().any(|b| *b == b'\\' || b.is_ascii_control()) {
            return Err("a forwarded path holds no backslash or control character");
        }
        // The loosest reading a server makes: escapes decoded, path parameters
        // (`;x`) dropped, empty segments merged, and case ignored, as some front
        // ends do.
        let segments: Vec<&[u8]> = decoded
            .split(|b| *b == b'/')
            .map(|s| s.split(|b| *b == b';').next().unwrap_or_default())
            .filter(|s| !s.is_empty())
            .collect();
        if segments.iter().any(|s| matches!(*s, b"." | b"..")) {
            return Err("a forwarded path holds no '.' or '..' segment");
        }
        let reading = format!("/v1/{}", String::from_utf8_lossy(&segments.join(&b'/')).to_ascii_lowercase());
        if SERVED_ENDPOINTS.contains(&reading.as_str()) {
            return Err("the gateway serves this endpoint itself, at its own address");
        }
        Ok(Self(path.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ForwardPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::config::RoutePolicy;

    #[test]
    fn a_path_that_reads_as_another_place_is_refused() {
        for path in [
            "/v1/batches/../files/1",
            "/v1/batches/%2e%2e/files/1",
            "/v1/batches/.%2E/files/1",
            "/v1/batches/../../admin",
            "/v1/batches/..",
            "/v1/batches/./1",
            "/v1/batches/..;x/files",
            "/v1/batches/..%2ffiles",
            "/v1/batches/a%2F..%2F..%2Ffiles",
            "/v1/batches/a%5c..%5cfiles",
            "/v1/batches/..\\files",
            "/v1/batches/a%00",
            "/v1/batches/1?x=/../",
            "/v1/batches/1#x",
            "/v2/batches/1",
            "/v1",
            "",
        ] {
            assert!(ForwardPath::parse(path).is_err(), "{path}");
        }
    }

    /// Under a rule as wide as `/v1/*`, every other spelling of an endpoint the
    /// gateway serves would reach the model past its rules, checks and costs.
    #[test]
    fn no_spelling_of_a_served_endpoint_is_forwarded() {
        for served in SERVED_ENDPOINTS {
            let tail = &served["/v1/".len()..];
            let first = format!("%{:02X}", tail.as_bytes()[0]);
            for path in [
                served.to_string(),
                format!("{served}/"),
                format!("/v1//{tail}"),
                format!("{served};x=1"),
                format!("/v1/{}", tail.to_ascii_uppercase()),
                format!("/v1/{first}{}", &tail[1..]),
                format!("/v1/{}", tail.replace('/', "%2F")),
                format!("/v1/{}", tail.replace('/', "//")),
            ] {
                assert!(ForwardPath::parse(&path).is_err(), "{path}");
            }
            // What lies below one is the provider's own.
            assert!(ForwardPath::parse(&format!("{served}/abc")).is_ok(), "{served}/abc");
        }
    }

    #[test]
    fn an_ordinary_path_is_kept_as_it_was_sent() {
        for path in [
            "/v1/completions",
            "/v1/batches/batch_123/cancel",
            "/v1/files/file-a.b..c",
            "/v1/files/...",
            "/v1/files/my%20file.txt",
            "/v1/vector_stores/vs_1/",
            "/v1/models/org:model@1",
            "/v1/models/meta-llama%2FLlama-3",
        ] {
            assert_eq!(ForwardPath::parse(path).as_ref().map(ForwardPath::as_str), Ok(path));
        }
    }

    proptest! {
        /// A path a wildcard rule accepts still lies under that rule's prefix
        /// once a URL parser has read it, and is not rewritten on the way.
        #[test]
        fn an_accepted_path_never_resolves_outside_its_rule(
            parts in proptest::collection::vec(
                prop_oneof![
                    Just("..".to_string()), Just(".".to_string()), Just("%2e%2e".to_string()),
                    Just(".%2E".to_string()), Just("%2f".to_string()), Just("\\".to_string()),
                    Just("%5c".to_string()), Just(String::new()), Just("..;a".to_string()),
                    "[a-z0-9._~%;:@-]{0,6}",
                ],
                0..6,
            )
        ) {
            let rule = RoutePolicy {
                path_pattern: "/v1/batches/*".to_string(),
                enabled: true,
                max_body_bytes: 1024,
                audit_body: false,
            };
            let sent = format!("/v1/batches/{}", parts.join("/"));
            if let Ok(path) = ForwardPath::parse(&sent) {
                prop_assert!(rule.matches(&path));
                let url = url::Url::parse(&format!("https://provider.example{path}")).unwrap();
                prop_assert_eq!(url.path(), sent.as_str());
            }
        }
    }
}
