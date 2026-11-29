//! A fetched body's text, decoded by the charset it declares.
//!
//! Order: a byte-order mark, then the `Content-Type` header's `charset`
//! parameter, then (HTML only) a `<meta charset>` / `http-equiv` declaration
//! complete within the first [`META_PRESCAN_BYTES`] bytes, then UTF-8. An
//! unknown label is passed over to the next source. Malformed sequences become
//! U+FFFD; nothing fails.

use encoding_rs::{Encoding, UTF_8};

/// How much of an HTML body is searched for a `<meta>` charset declaration —
/// the prescan length browsers use. A declaration must END within it.
pub const META_PRESCAN_BYTES: usize = 1024;

/// Decode `bytes` as text. `content_type` is the response header as sent;
/// `html` says whether a `<meta>` declaration may be read.
pub fn decode(bytes: &[u8], content_type: &str, html: bool) -> String {
    let declared = header_charset(content_type).or_else(|| if html { meta_charset(bytes) } else { None });
    // `Encoding::decode` sniffs a BOM first, which overrides every label.
    let (text, _, _) = declared.unwrap_or(UTF_8).decode(bytes);
    text.into_owned()
}

/// The encoding a `Content-Type` header's `charset` parameter names, if it
/// names one encoding_rs knows.
fn header_charset(content_type: &str) -> Option<&'static Encoding> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        Encoding::for_label(value.trim().trim_matches(|c| c == '"' || c == '\'').as_bytes())
    })
}

/// The encoding the first `<meta>` declaration in the prescan window names:
/// `<meta charset=…>` or the `charset=` inside an `http-equiv` `content`.
/// A UTF-16 label read from inside the document means UTF-8 (the bytes that
/// spelled it were ASCII), as browsers read it.
fn meta_charset(bytes: &[u8]) -> Option<&'static Encoding> {
    let head = &bytes[..bytes.len().min(META_PRESCAN_BYTES)];
    let lower = head.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = memchr::memmem::find(&lower[from..], b"<meta") {
        let start = from + rel + b"<meta".len();
        let end_rel = memchr::memchr(b'>', &lower[start..])?;
        let tag = &lower[start..start + end_rel];
        if let Some(enc) = charset_in_tag(tag) {
            return Some(enc.output_encoding());
        }
        from = start + end_rel;
    }
    None
}

fn charset_in_tag(tag: &[u8]) -> Option<&'static Encoding> {
    let at = memchr::memmem::find(tag, b"charset")? + b"charset".len();
    let rest = &tag[at..];
    let rest = &rest[rest.iter().position(|b| !b.is_ascii_whitespace())?..];
    let rest = rest.strip_prefix(b"=")?;
    let rest = &rest[rest.iter().position(|b| !b.is_ascii_whitespace())?..];
    let rest = rest.strip_prefix(b"\"").or_else(|| rest.strip_prefix(b"'")).unwrap_or(rest);
    let len = rest
        .iter()
        .position(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b';' | b'/'))
        .unwrap_or(rest.len());
    Encoding::for_label(&rest[..len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_header_charset_decodes_a_legacy_page() {
        let (bytes, _, _) = encoding_rs::WINDOWS_1252.encode("café — naïve");
        assert_eq!(decode(&bytes, "text/html; charset=windows-1252", true), "café — naïve");
        // Positive control: the same bytes read as UTF-8 are not the text.
        assert_ne!(decode(&bytes, "text/html", false), "café — naïve");
    }

    #[test]
    fn a_quoted_or_spaced_label_is_read() {
        let (bytes, _, _) = encoding_rs::SHIFT_JIS.encode("日本語");
        for ct in ["text/plain; charset=\"Shift_JIS\"", "text/plain ;  CHARSET = shift_jis", "text/plain; q=1; charset=sjis"] {
            assert_eq!(decode(&bytes, ct, false), "日本語", "{ct}");
        }
    }

    #[test]
    fn a_bom_overrides_every_label() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice("é".as_bytes());
        assert_eq!(decode(&bytes, "text/html; charset=windows-1252", true), "é");
        let utf16le = [0xFF, 0xFE, b'h', 0, b'i', 0];
        assert_eq!(decode(&utf16le, "text/plain; charset=iso-8859-1", false), "hi");
    }

    #[test]
    fn the_header_wins_over_the_meta_and_an_unknown_label_falls_through() {
        let body = |s: &str| {
            let mut b = b"<html><head><meta charset=\"shift_jis\"></head><body>".to_vec();
            b.extend_from_slice(&encoding_rs::SHIFT_JIS.encode(s).0);
            b
        };
        let page = body("日本");
        assert!(decode(&page, "text/html; charset=shift_jis", true).contains("日本"));
        assert!(decode(&page, "text/html", true).contains("日本"), "meta read without a header charset");
        assert!(decode(&page, "text/html; charset=no-such-label", true).contains("日本"), "unknown header label falls through");
        assert!(!decode(&page, "text/html; charset=utf-8", true).contains("日本"), "the header wins over the meta");
        assert!(!decode(&page, "text/plain", false).contains("日本"), "a meta is read only in HTML");
    }

    #[test]
    fn the_http_equiv_form_is_read() {
        let mut page = b"<meta http-equiv='Content-Type' content='text/html; charset=windows-1252'>".to_vec();
        page.extend_from_slice(&encoding_rs::WINDOWS_1252.encode("déjà").0);
        assert!(decode(&page, "text/html", true).ends_with("déjà"));
    }

    #[test]
    fn a_meta_utf16_label_reads_as_utf8() {
        let page = "<meta charset=utf-16le>é".as_bytes();
        assert!(decode(page, "text/html", true).ends_with('é'));
    }

    /// The declaration must END within the prescan window: a tag whose `>` is
    /// the window's last byte is read, one byte later it is not.
    #[test]
    fn the_meta_prescan_window_boundary() {
        let tag = "<meta charset=windows-1252>";
        let text = encoding_rs::WINDOWS_1252.encode("é").0.into_owned();
        for (pad, read) in [(META_PRESCAN_BYTES - tag.len(), true), (META_PRESCAN_BYTES - tag.len() + 1, false)] {
            let mut page = " ".repeat(pad).into_bytes();
            page.extend_from_slice(tag.as_bytes());
            page.extend_from_slice(&text);
            assert_eq!(decode(&page, "text/html", true).ends_with('é'), read, "pad {pad}");
        }
    }

    /// Each label beside characters it can spell.
    const LABELS: &[(&str, &str)] = &[
        ("utf-8", "é日本🙂"),
        ("windows-1252", "éèàçœ€—’"),
        ("iso-8859-2", "łśćžőŁ"),
        ("shift_jis", "日本語テスト"),
        ("euc-jp", "日本語テスト"),
        ("gbk", "中文测试"),
        ("big5", "中文測試"),
        ("euc-kr", "한국어"),
        ("koi8-r", "русский"),
    ];

    proptest! {
        /// Text that an encoding can represent, encoded in it and declared as
        /// it (header, or meta for HTML), decodes back to itself. The text is
        /// drawn from ASCII and characters of the encoding's own repertoire.
        /// UTF-16 is left out: encoding_rs encodes it as UTF-8 (a BOM case is
        /// above).
        #[test]
        fn declared_text_decodes_back(
            idx in 0usize..LABELS.len(),
            picks in proptest::collection::vec(any::<proptest::sample::Index>(), 0..80),
            by_meta in any::<bool>(),
        ) {
            let (label, own) = LABELS[idx];
            let alphabet: Vec<char> = "abcXYZ019 .,;:!?'\"<>&\n".chars().chain(own.chars()).collect();
            let s: String = picks.iter().map(|i| *i.get(&alphabet)).collect();
            let enc = Encoding::for_label(label.as_bytes()).unwrap();
            let (bytes, _, unmappable) = enc.encode(&s);
            prop_assert!(!unmappable, "{label} cannot spell {s:?}");
            if by_meta {
                let mut page = format!("<meta charset={label}>").into_bytes();
                page.extend_from_slice(&bytes);
                let out = decode(&page, "text/html", true);
                prop_assert_eq!(out.strip_prefix(&format!("<meta charset={label}>")).unwrap(), s.as_str());
            } else {
                prop_assert_eq!(decode(&bytes, &format!("text/plain; charset={label}"), false), s);
            }
        }

        /// Any bytes under any header: never panics.
        #[test]
        fn any_bytes_decode(bytes in proptest::collection::vec(any::<u8>(), 0..2048), ct in "\\PC{0,60}") {
            let _ = decode(&bytes, &ct, true);
        }
    }
}
