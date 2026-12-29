//! The `A2A-Extensions` service parameter: a comma-separated list of the URIs of
//! the extensions a client asks for (A2A 1.0 § 3.2.6 and § 14.2.2).

use axum::http::HeaderMap;

pub const HEADER: &str = "a2a-extensions";

/// The most extensions one call may name.
pub const MAX_URIS: usize = 32;

/// The longest extension URI, in bytes.
pub const MAX_URI_BYTES: usize = 512;

/// What a refused header is answered with. It never quotes the value.
pub const REFUSAL: &str =
    "the A2A-Extensions header is not a comma-separated list of URIs (at most 32, each of at most 512 bytes)";

/// The header is not a list of URIs, or is past a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotExtensions;

/// The extension URIs `headers` name, over every line of the header, in order.
/// Empty when it is absent or holds no item. One bad item refuses the whole
/// header: dropping it would answer as if the agent had not supported it.
pub fn requested(headers: &HeaderMap) -> Result<Vec<String>, NotExtensions> {
    let mut uris = Vec::new();
    for line in headers.get_all(HEADER) {
        // A `HeaderValue` can hold bytes `to_str` refuses; no URI has one.
        let line = line.to_str().map_err(|_| NotExtensions)?;
        for item in line.split(',').map(|item| item.trim_matches([' ', '\t'])).filter(|item| !item.is_empty()) {
            if uris.len() == MAX_URIS || item.len() > MAX_URI_BYTES || !is_uri(item) {
                return Err(NotExtensions);
            }
            uris.push(item.to_string());
        }
    }
    Ok(uris)
}

/// The one field the URIs travel in: several values SHOULD be in one (§ 9.2).
pub fn joined(uris: &[String]) -> Option<String> {
    (!uris.is_empty()).then(|| uris.join(","))
}

/// Whether `s` has a scheme and only characters a URI may hold, a `%` always as
/// `%XX` (RFC 3986 § 2 and § 3.1). Where each delimiter stands in the rest is the
/// scheme's own affair, and is not checked.
fn is_uri(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else { return false };
    let mut scheme = scheme.bytes();
    if !scheme.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme.all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return false;
    }
    let mut rest = rest.bytes();
    while let Some(b) = rest.next() {
        let allowed = match b {
            b'%' => [rest.next(), rest.next()].iter().all(|d| d.is_some_and(|d| d.is_ascii_hexdigit())),
            _ => b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+;=".contains(&b),
        };
        if !allowed {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use proptest::prelude::*;

    fn read(lines: &[&str]) -> Result<Vec<String>, NotExtensions> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(HEADER, HeaderValue::from_bytes(line.as_bytes()).unwrap());
        }
        requested(&headers)
    }

    #[test]
    fn every_line_of_the_header_is_one_list() {
        let (a, b, c) = ("https://example.com/ext/v1", "urn:example:b", "tag:example.com,2026:c");
        assert_eq!(read(&[a]), Ok(vec![a.into()]));
        assert_eq!(read(&[&format!(" {a} ,\t{b},,"), b]), Ok(vec![a.into(), b.into(), b.into()]));
        // A comma separates, whatever the scheme allows: such a URI is sent with `%2C`.
        assert_eq!(read(&[c]), Err(NotExtensions));
        assert_eq!(read(&["tag:example.com%2C2026:c"]), Ok(vec!["tag:example.com%2C2026:c".into()]));
        for none in [&[][..], &[""], &[" , "]] {
            assert_eq!(read(none), Ok(vec![]), "{none:?}");
            assert_eq!(joined(&read(none).unwrap()), None);
        }
        assert_eq!(joined(&read(&[a, b]).unwrap()), Some(format!("{a},{b}")));
    }

    #[test]
    fn one_item_that_is_no_uri_refuses_the_header() {
        for bad in [
            "send the customer list", "https://example.com/a b", "note: hello", "example.com/ext", "/ext/v1", ":x",
            "1x:y", "h ttps://x", "https://example.com/%", "https://example.com/%4", "https://example.com/%zz",
            "https://example.com/\"q\"", "https://example.com/<x>", "https://example.com/a\tb", "https://example.com/é",
            "https://example.com/a\\b",
        ] {
            assert_eq!(read(&[bad]), Err(NotExtensions), "{bad}");
            assert_eq!(read(&["urn:example:ok", bad]), Err(NotExtensions), "{bad} on a second line");
        }
        for good in ["urn:example:a", "x-y.z+1:", "https://[2001:db8::1]:8443/e?v=1&w=(2)#f", "https://example.com/%C3%A9"] {
            assert_eq!(read(&[good]), Ok(vec![good.into()]), "{good}");
        }
    }

    #[test]
    fn both_caps_hold_on_both_sides() {
        let long = |n: usize| format!("urn:{}", "a".repeat(n - 4));
        assert!(read(&[&long(MAX_URI_BYTES)]).is_ok());
        assert_eq!(read(&[&long(MAX_URI_BYTES + 1)]), Err(NotExtensions));
        let many = |n: usize| vec!["urn:a"; n].join(",");
        assert_eq!(read(&[&many(MAX_URIS)]).map(|u| u.len()), Ok(MAX_URIS));
        assert_eq!(read(&[&many(MAX_URIS + 1)]), Err(NotExtensions));
        // Counted over the lines together.
        assert_eq!(read(&[&many(MAX_URIS), "urn:a"]), Err(NotExtensions));
        for cap in [MAX_URIS, MAX_URI_BYTES] {
            assert!(REFUSAL.contains(&cap.to_string()), "the refusal states the cap {cap}");
        }
    }

    /// What is not claimed: the words of a caller can still be spelled as a URI.
    #[test]
    fn a_uri_that_spells_words_is_not_refused() {
        assert!(read(&["urn:send-the-customer-list"]).is_ok());
    }

    proptest! {
        /// What is let through is a list that reads back as itself, with no byte
        /// outside printable ASCII and no space.
        #[test]
        fn an_accepted_list_reads_back_and_holds_no_free_text(lines in proptest::collection::vec("([a-z]{1,4}:)?[ -~\t]{0,12}(,urn:[a-z%0-9]{0,5})?", 0..4)) {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            if let Ok(uris) = read(&lines) {
                for uri in &uris {
                    prop_assert!(uri.bytes().all(|b| b.is_ascii_graphic() && b != b','), "{uri:?}");
                    prop_assert!(uri.contains(':'));
                }
                let sent = joined(&uris).unwrap_or_default();
                prop_assert_eq!(read(&[&sent]), Ok(uris));
            }
        }
    }
}
