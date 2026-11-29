//! HTML character references, decoded in ONE pass: the text a reference
//! decodes to is never read again, so `&amp;lt;` is `&lt;`, not `<`.
//!
//! Numeric references follow the HTML rules (a missing `;` is accepted, NUL /
//! a surrogate / past U+10FFFF is U+FFFD, 0x80–0x9F are read as windows-1252).
//! Named references are a compact table of the common ones and need their
//! `;` — an unknown name stays as written (best effort, not the full table).

use std::borrow::Cow;

/// Decode every character reference in `s`.
pub fn decode(s: &str) -> Cow<'_, str> {
    let Some(first) = memchr::memchr(b'&', s.as_bytes()) else {
        return Cow::Borrowed(s);
    };
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first]);
    let mut i = first;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            let next = memchr::memchr(b'&', &bytes[i..]).map_or(bytes.len(), |r| i + r);
            out.push_str(&s[i..next]);
            i = next;
            continue;
        }
        match reference_at(&s[i + 1..]) {
            Some((decoded, consumed)) => {
                out.push(decoded);
                i += 1 + consumed;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// The character the reference starting right after a `&` stands for, and
/// how many bytes of `rest` it spans.
fn reference_at(rest: &str) -> Option<(char, usize)> {
    let b = rest.as_bytes();
    if b.first() == Some(&b'#') {
        let (hex, start) = match b.get(1) {
            Some(b'x' | b'X') => (true, 2),
            _ => (false, 1),
        };
        let radix = if hex { 16 } else { 10 };
        let digits = b[start..].iter().take_while(|c| (**c as char).is_digit(radix)).count();
        if digits == 0 {
            return None;
        }
        let mut value: u32 = 0;
        for &d in &b[start..start + digits] {
            // Saturate past the last code point: the value is then invalid
            // whatever further digits say.
            value = value.saturating_mul(radix).saturating_add((d as char).to_digit(radix).unwrap_or(0)).min(0x11_0000);
        }
        let mut consumed = start + digits;
        if b.get(consumed) == Some(&b';') {
            consumed += 1;
        }
        return Some((numeric(value), consumed));
    }
    let name_len = b.iter().take(MAX_NAME).take_while(|c| c.is_ascii_alphanumeric()).count();
    if name_len == 0 || b.get(name_len) != Some(&b';') {
        return None;
    }
    let name = &rest[..name_len];
    NAMED.iter().find(|(n, _)| *n == name).map(|(_, c)| (*c, name_len + 1))
}

fn numeric(value: u32) -> char {
    match value {
        0 => '\u{FFFD}',
        0x80..=0x9F => WINDOWS_1252_C1[(value - 0x80) as usize],
        v => char::from_u32(v).unwrap_or('\u{FFFD}'),
    }
}

/// What browsers read 0x80–0x9F numeric references as (windows-1252); an
/// unassigned slot keeps its C1 control.
const WINDOWS_1252_C1: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž', '\u{8F}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', 'ž', 'Ÿ',
];

const MAX_NAME: usize = 8;

/// The named references decoded (case-sensitive, as HTML names are).
const NAMED: &[(&str, char)] = &[
    ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", '\u{A0}'),
    ("copy", '©'), ("reg", '®'), ("trade", '™'), ("hellip", '…'), ("mdash", '—'), ("ndash", '–'),
    ("lsquo", '‘'), ("rsquo", '’'), ("sbquo", '‚'), ("ldquo", '“'), ("rdquo", '”'), ("bdquo", '„'),
    ("laquo", '«'), ("raquo", '»'), ("lsaquo", '‹'), ("rsaquo", '›'), ("bull", '•'), ("middot", '·'),
    ("deg", '°'), ("euro", '€'), ("pound", '£'), ("yen", '¥'), ("cent", '¢'), ("sect", '§'),
    ("para", '¶'), ("times", '×'), ("divide", '÷'), ("plusmn", '±'), ("frac12", '½'), ("frac14", '¼'),
    ("frac34", '¾'), ("shy", '\u{AD}'), ("zwj", '\u{200D}'), ("zwnj", '\u{200C}'), ("thinsp", '\u{2009}'),
    ("ensp", '\u{2002}'), ("emsp", '\u{2003}'), ("larr", '←'), ("rarr", '→'), ("uarr", '↑'), ("darr", '↓'),
    ("harr", '↔'), ("le", '≤'), ("ge", '≥'), ("ne", '≠'), ("asymp", '≈'), ("infin", '∞'), ("minus", '−'),
    ("micro", 'µ'), ("prime", '′'), ("Prime", '″'), ("dagger", '†'), ("Dagger", '‡'), ("permil", '‰'),
    ("acute", '´'), ("cedil", '¸'), ("uml", '¨'), ("macr", '¯'), ("not", '¬'), ("brvbar", '¦'),
    ("curren", '¤'), ("iexcl", '¡'), ("iquest", '¿'), ("ordf", 'ª'), ("ordm", 'º'), ("sup1", '¹'), ("sup2", '²'), ("sup3", '³'),
    ("Agrave", 'À'), ("Aacute", 'Á'), ("Acirc", 'Â'), ("Atilde", 'Ã'), ("Auml", 'Ä'), ("Aring", 'Å'),
    ("AElig", 'Æ'), ("Ccedil", 'Ç'), ("Egrave", 'È'), ("Eacute", 'É'), ("Ecirc", 'Ê'), ("Euml", 'Ë'),
    ("Igrave", 'Ì'), ("Iacute", 'Í'), ("Icirc", 'Î'), ("Iuml", 'Ï'), ("Ntilde", 'Ñ'), ("Ograve", 'Ò'),
    ("Oacute", 'Ó'), ("Ocirc", 'Ô'), ("Otilde", 'Õ'), ("Ouml", 'Ö'), ("Oslash", 'Ø'), ("Ugrave", 'Ù'),
    ("Uacute", 'Ú'), ("Ucirc", 'Û'), ("Uuml", 'Ü'), ("Yacute", 'Ý'), ("szlig", 'ß'), ("agrave", 'à'),
    ("aacute", 'á'), ("acirc", 'â'), ("atilde", 'ã'), ("auml", 'ä'), ("aring", 'å'), ("aelig", 'æ'),
    ("ccedil", 'ç'), ("egrave", 'è'), ("eacute", 'é'), ("ecirc", 'ê'), ("euml", 'ë'), ("igrave", 'ì'),
    ("iacute", 'í'), ("icirc", 'î'), ("iuml", 'ï'), ("ntilde", 'ñ'), ("ograve", 'ò'), ("oacute", 'ó'),
    ("ocirc", 'ô'), ("otilde", 'õ'), ("ouml", 'ö'), ("oslash", 'ø'), ("ugrave", 'ù'), ("uacute", 'ú'),
    ("ucirc", 'û'), ("uuml", 'ü'), ("yacute", 'ý'), ("yuml", 'ÿ'), ("oelig", 'œ'), ("OElig", 'Œ'),
    ("scaron", 'š'), ("Scaron", 'Š'), ("alpha", 'α'), ("beta", 'β'), ("gamma", 'γ'), ("delta", 'δ'),
    ("pi", 'π'), ("sigma", 'σ'), ("mu", 'μ'), ("lambda", 'λ'), ("omega", 'ω'), ("Omega", 'Ω'),
];

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn named_and_numeric_references_decode() {
        assert_eq!(decode("Tom &amp; Jerry &lt;b&gt; &eacute;t&eacute;"), "Tom & Jerry <b> été");
        assert_eq!(decode("&#233;&#xE9;&#XE9;&#233"), "éééé");
        assert_eq!(decode("&#150; &#8217;"), "– ’", "0x80–0x9F read as windows-1252");
    }

    #[test]
    fn decoding_is_one_pass() {
        assert_eq!(decode("&amp;lt;"), "&lt;");
        assert_eq!(decode("&amp;#60;"), "&#60;");
    }

    #[test]
    fn invalid_code_points_are_the_replacement_character() {
        for s in ["&#0;", "&#xD800;", "&#x110000;", "&#99999999999999999999;"] {
            assert_eq!(decode(s), "\u{FFFD}", "{s}");
        }
        assert_eq!(decode("&#x10FFFF;"), "\u{10FFFF}", "the last code point is valid");
    }

    #[test]
    fn what_is_not_a_reference_stays_as_written() {
        for s in ["AT&T", "a & b", "&;", "&#;", "&#x;", "&unknownname;", "&amp", "&eacute", "&"] {
            assert_eq!(decode(s), s, "{s}");
        }
    }

    proptest! {
        /// Every character escaped as a reference (named where the table has
        /// one, else decimal or hex) decodes back, outside the code points a
        /// numeric reference cannot spell (NUL, C1 controls).
        #[test]
        fn escaped_text_decodes_back(s in "\\PC{0,100}", hex in any::<bool>()) {
            prop_assume!(!s.chars().any(|c| c == '\0' || ('\u{80}'..='\u{9F}').contains(&c)));
            let escaped: String = s.chars().map(|c| match NAMED.iter().find(|(_, v)| *v == c) {
                Some((n, _)) if !hex => format!("&{n};"),
                _ if hex => format!("&#x{:X};", c as u32),
                _ => format!("&#{};", c as u32),
            }).collect();
            prop_assert_eq!(decode(&escaped), s);
        }

        /// Text with no `&` is returned untouched; any text never panics.
        #[test]
        fn text_without_a_reference_is_untouched(s in "[^&]{0,200}", any_text in "\\PC{0,200}") {
            prop_assert_eq!(decode(&s), s.as_str());
            let _ = decode(&any_text);
        }
    }
}
