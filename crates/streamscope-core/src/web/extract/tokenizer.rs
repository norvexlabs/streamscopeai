//! One-pass HTML tokenizer over decoded text: start/end tags with their
//! attributes, text with its character references decoded, and the content of
//! raw-text elements read to their end tag. Comments, doctypes, processing
//! instructions and, in HTML, CDATA (a bogus comment) are skipped; in XHTML
//! CDATA is text.
//!
//! Every construct that is not closed — a comment, a raw-text element, a tag,
//! a quoted attribute value — consumes the rest of the input ONCE: the
//! position only moves forward, so the whole read is O(n) on any input.

use super::entities;

/// The most attributes kept per tag; the rest are read and dropped.
pub const MAX_ATTRIBUTES: usize = 64;
/// The longest attribute value kept, in bytes; a longer one is dropped whole
/// (a cut URL would point somewhere else).
pub const MAX_ATTRIBUTE_VALUE: usize = 8 * 1024;

/// Elements whose content is text up to their own end tag, never markup.
/// `title` and `textarea` have their references decoded; the others are kept
/// verbatim.
/// A self-closed one is never read as raw text (read raw, `<style/>` as
/// inline SVG writes it would swallow the rest of the page); the tree makes
/// a self-closed `script`/`style` a leaf.
const RAW_TEXT: &[&str] = &["script", "style", "textarea", "title", "noscript", "template", "xmp", "iframe", "noembed", "noframes"];

pub enum Token {
    Start { name: String, attrs: Vec<(String, String)>, self_closing: bool },
    End { name: String },
    Text(String),
}

pub struct Tokenizer<'a> {
    s: &'a str,
    pos: usize,
    /// The raw-text element whose content and end tag come next.
    pending_raw: Option<String>,
    /// The end tag owed after a raw-text element's content.
    pending_end: Option<String>,
    /// An XHTML document served as XML: CDATA is text.
    xml: bool,
}


impl<'a> Tokenizer<'a> {
    pub fn new(s: &'a str) -> Self {
        Self::new_as(s, false)
    }

    pub fn new_as(s: &'a str, xml: bool) -> Self {
        Self { s, pos: 0, pending_raw: None, pending_end: None, xml }
    }

    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    /// The content of the raw-text element `name`: up to its end tag
    /// (consumed), or the rest of the input.
    fn raw_text(&mut self, name: &str) -> Token {
        let rest = self.rest();
        let bytes = rest.as_bytes();
        let mut from = 0;
        let end = loop {
            let Some(rel) = memchr::memmem::find(&bytes[from..], b"</") else {
                break None;
            };
            let at = from + rel;
            let after = &bytes[at + 2..];
            if after.len() >= name.len()
                && after[..name.len()].eq_ignore_ascii_case(name.as_bytes())
                && after.get(name.len()).is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))
            {
                break Some(at);
            }
            from = at + 2;
        };
        let start = self.pos;
        let content = match end {
            Some(at) => {
                // The end tag is read as any end tag is (its quoted
                // attributes, to its `>` or the end of the input).
                self.pos = start + at;
                let _ = self.tag();
                &self.s[start..start + at]
            }
            None => {
                self.pos = self.s.len();
                rest
            }
        };
        self.pending_end = Some(name.to_string());
        let text = if matches!(name, "title" | "textarea") {
            entities::decode(content).into_owned()
        } else {
            content.to_string()
        };
        Token::Text(text)
    }

    /// Skip past the next `>` (or to the end): a bogus comment, a doctype.
    fn skip_to_gt(&mut self) {
        let rest = self.rest().as_bytes();
        self.pos += memchr::memchr(b'>', rest).map_or(rest.len(), |r| r + 1);
    }

    fn tag(&mut self) -> Option<Token> {
        // At `<` followed by an ASCII letter (start) or `/` + letter (end).
        let bytes = self.s.as_bytes();
        let end_tag = bytes.get(self.pos + 1) == Some(&b'/');
        let name_start = self.pos + if end_tag { 2 } else { 1 };
        let name_len = bytes[name_start..]
            .iter()
            .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'/' | b'>'))
            .count();
        let name = self.s[name_start..name_start + name_len].to_ascii_lowercase();
        let mut i = name_start + name_len;
        // An end tag's attributes are read the same way (a `>` inside a
        // quoted value does not end it, as in a browser) and dropped.
        let mut attrs: Vec<(String, String)> = Vec::new();
        // Every name seen, kept or dropped: the first occurrence wins even
        // when the caps dropped it, as a browser keeps the first.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut self_closing = false;
        loop {
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            match bytes.get(i) {
                None => {
                    // An unclosed tag: the rest of the input is consumed.
                    self.pos = bytes.len();
                    return None;
                }
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(b'/') => {
                    i += 1;
                    if bytes.get(i) == Some(&b'>') {
                        self_closing = true;
                        i += 1;
                        break;
                    }
                    continue;
                }
                Some(_) => {}
            }
            let attr_start = i;
            // A name is at least one byte, so `=` may start one (as in HTML).
            i += 1;
            while bytes.get(i).is_some_and(|b| !b.is_ascii_whitespace() && !matches!(b, b'/' | b'>' | b'=')) {
                i += 1;
            }
            let attr_name = self.s[attr_start..i].to_ascii_lowercase();
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            let mut value = None;
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                    i += 1;
                }
                match bytes.get(i) {
                    Some(q @ (b'"' | b'\'')) => {
                        let start = i + 1;
                        match memchr::memchr(*q, &bytes[start..]) {
                            Some(r) => {
                                value = Some(&self.s[start..start + r]);
                                i = start + r + 1;
                            }
                            None => {
                                self.pos = bytes.len();
                                return None;
                            }
                        }
                    }
                    _ => {
                        let start = i;
                        while bytes.get(i).is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>') {
                            i += 1;
                        }
                        value = Some(&self.s[start..i]);
                    }
                }
            }
            let value = value.unwrap_or("");
            if end_tag || !seen.insert(attr_name.clone()) {
                continue;
            }
            // What hides an element is kept whatever the caps: a page cannot
            // pad a hidden block past them into view.
            let hides = matches!(attr_name.as_str(), "hidden" | "aria-hidden" | "style");
            if value.len() <= MAX_ATTRIBUTE_VALUE && (attrs.len() < MAX_ATTRIBUTES || hides) {
                attrs.push((attr_name, entities::decode(value).into_owned()));
            } else if hides {
                // Too long to keep: kept as the verdict it carries.
                let decoded = entities::decode(value);
                let verdict = match attr_name.as_str() {
                    "style" => super::clean::style_hides(&decoded).then_some("display:none"),
                    "aria-hidden" => decoded.trim().eq_ignore_ascii_case("true").then_some("true"),
                    _ => Some(""),
                };
                if let Some(v) = verdict {
                    attrs.push((attr_name, v.to_string()));
                }
            }
        }
        self.pos = i;
        if end_tag {
            return Some(Token::End { name });
        }
        // A declarative shadow root is rendered: its template is markup.
        let shadow_root = name == "template" && attrs.iter().any(|(n, _)| n == "shadowrootmode" || n == "shadowroot");
        if !self_closing && !shadow_root && RAW_TEXT.contains(&name.as_str()) {
            self.pending_raw = Some(name.clone());
        }
        Some(Token::Start { name, attrs, self_closing })
    }
}

/// How far a comment's body runs, its `-->` or `--!>` included (or the
/// whole rest): ONE forward pass over the `--` pairs.
fn comment_end(body: &[u8]) -> usize {
    let mut from = 0;
    while let Some(r) = memchr::memmem::find(&body[from..], b"--") {
        let at = from + r;
        match body.get(at + 2) {
            Some(b'>') => return at + 3,
            Some(b'!') if body.get(at + 3) == Some(&b'>') => return at + 4,
            _ => from = at + 1,
        }
    }
    body.len()
}

impl Iterator for Tokenizer<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        if let Some(name) = self.pending_raw.take() {
            return Some(self.raw_text(&name));
        }
        if let Some(name) = self.pending_end.take() {
            return Some(Token::End { name });
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return None;
            }
            let bytes = rest.as_bytes();
            let lt = memchr::memchr(b'<', bytes).unwrap_or(bytes.len());
            if lt > 0 {
                let text = entities::decode(&rest[..lt]).into_owned();
                self.pos += lt;
                return Some(Token::Text(text));
            }
            match bytes.get(1) {
                Some(b'!') => {
                    if rest.starts_with("<!--") {
                        let body = &bytes[4..];
                        // `<!-->` and `<!--->` are empty comments, and `--!>`
                        // ends one, as browsers read them.
                        let end = if body.starts_with(b">") {
                            1
                        } else if body.starts_with(b"->") {
                            2
                        } else {
                            comment_end(body)
                        };
                        self.pos += 4 + end;
                        continue;
                    }
                    // CDATA is text in an XML document, to its `]]>`; in HTML a
                    // bogus comment (text only inside svg/math, removed whole),
                    // skipped to the first `>`.
                    if self.xml
                        && let Some(body) = rest.strip_prefix("<![CDATA[")
                    {
                        let (text, consumed) = match memchr::memmem::find(body.as_bytes(), b"]]>") {
                            Some(r) => (&body[..r], 9 + r + 3),
                            None => (body, rest.len()),
                        };
                        self.pos += consumed;
                        if !text.is_empty() {
                            return Some(Token::Text(text.to_string()));
                        }
                        continue;
                    }
                    self.skip_to_gt();
                }
                Some(b'?') => self.skip_to_gt(),
                Some(b'/') if bytes.get(2).is_some_and(u8::is_ascii_alphabetic) => {
                    if let Some(t) = self.tag() {
                        return Some(t);
                    }
                }
                Some(b'/') => self.skip_to_gt(),
                Some(c) if c.is_ascii_alphabetic() => {
                    if let Some(t) = self.tag() {
                        return Some(t);
                    }
                }
                _ => {
                    // A `<` that opens nothing is text.
                    self.pos += 1;
                    return Some(Token::Text("<".into()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A token as a comparable string (`Token` derives nothing for tests).
    fn show(t: &Token) -> String {
        match t {
            Token::Start { name, attrs, self_closing } => format!("<{name} {attrs:?} {self_closing}>"),
            Token::End { name } => format!("</{name}>"),
            Token::Text(s) => format!("{s:?}"),
        }
    }
    fn toks(s: &str) -> Vec<String> {
        Tokenizer::new(s).map(|t| show(&t)).collect()
    }
    /// The first token, for a test reading its attributes.
    fn first(s: &str) -> Token {
        Tokenizer::new(s).next().unwrap()
    }
    fn start(name: &str, attrs: &[(&str, &str)]) -> String {
        show(&Token::Start {
            name: name.into(),
            attrs: attrs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            self_closing: false,
        })
    }
    fn end(name: &str) -> String {
        show(&Token::End { name: name.into() })
    }
    fn text(s: &str) -> String {
        show(&Token::Text(s.into()))
    }

    #[test]
    fn tags_attributes_and_text() {
        assert_eq!(
            toks(r#"<A HREF="x&amp;y" data-v='1' checked>Hi &eacute;</a>"#),
            vec![start("a", &[("href", "x&y"), ("data-v", "1"), ("checked", "")]), text("Hi é"), end("a")]
        );
        assert_eq!(toks("<br/><img src=a.png>"), vec![
            show(&Token::Start { name: "br".into(), attrs: vec![], self_closing: true }),
            start("img", &[("src", "a.png")]),
        ]);
    }

    #[test]
    fn raw_text_is_not_markup() {
        assert_eq!(
            toks("<script>if (a < b) { x = '</div>' }</script>after"),
            vec![start("script", &[]), text("if (a < b) { x = '</div>' }"), end("script"), text("after")]
        );
        assert_eq!(toks("<title>A &amp; B</TITLE >"), vec![start("title", &[]), text("A & B"), end("title")]);
        assert_eq!(toks("<script>x</scriptx></script>"), vec![start("script", &[]), text("x</scriptx>"), end("script")]);
    }

    #[test]
    fn what_is_not_closed_consumes_the_rest() {
        assert_eq!(toks("a<!-- never closed <p>b</p>"), vec![text("a")]);
        assert_eq!(toks("a<script>x<p>b"), vec![text("a"), start("script", &[]), text("x<p>b"), end("script")]);
        assert_eq!(toks("a<p class=\"x>b"), vec![text("a")]);
        assert_eq!(toks("a<p"), vec![text("a")]);
        // Positive control: closed, the rest is read.
        assert_eq!(toks("a<!-- c -->b"), vec![text("a"), text("b")]);
        assert_eq!(toks("a<!-->b<!--->c"), vec![text("a"), text("b"), text("c")], "empty comments");
    }

    #[test]
    fn comments_doctypes_cdata() {
        // CDATA is a bogus comment (to the first `>`).
        assert_eq!(toks("<!DOCTYPE html><?xml x?><![CDATA[hidden]]>shown"), vec![text("shown")]);
        assert_eq!(toks("1 < 2 </ 3"), vec![text("1 "), text("<"), text(" 2 ")]);
    }

    /// Attributes past the cap are dropped; a value past its cap is dropped
    /// whole; both on either side of the boundary.
    #[test]
    fn attribute_caps() {
        let many: String = (0..=MAX_ATTRIBUTES).map(|i| format!(" a{i}=v")).collect();
        let Token::Start { attrs, .. } = first(&format!("<p{many}>")) else { panic!() };
        assert_eq!(attrs.len(), MAX_ATTRIBUTES);
        assert_eq!(attrs.last().unwrap().0, format!("a{}", MAX_ATTRIBUTES - 1));
        for (len, kept) in [(MAX_ATTRIBUTE_VALUE, true), (MAX_ATTRIBUTE_VALUE + 1, false)] {
            let Token::Start { attrs, .. } = first(&format!("<a href=\"{}\">", "x".repeat(len))) else { panic!() };
            assert_eq!(attrs.len(), usize::from(kept), "{len}");
        }
    }

    /// An attribute that hides its element survives both caps (positive
    /// control: an ordinary attribute past them is dropped, above).
    #[test]
    fn what_hides_an_element_survives_the_caps() {
        let many: String = (0..MAX_ATTRIBUTES).map(|i| format!(" a{i}=v")).collect();
        let Token::Start { attrs, .. } = first(&format!("<div{many} hidden>")) else { panic!() };
        assert!(super::super::clean::attrs_hide(&attrs));
        let padded = format!("<div style=\"{}display:none\">", "x:y;".repeat(MAX_ATTRIBUTE_VALUE / 4 + 1));
        let Token::Start { attrs, .. } = first(&padded) else { panic!() };
        assert!(super::super::clean::attrs_hide(&attrs), "{attrs:?}");
        let shown = format!("<div style=\"{}color:red\">", "x:y;".repeat(MAX_ATTRIBUTE_VALUE / 4 + 1));
        let Token::Start { attrs, .. } = first(&shown) else { panic!() };
        assert!(!super::super::clean::attrs_hide(&attrs));
        let aria = format!("<div aria-hidden=\"{}true\">", " ".repeat(MAX_ATTRIBUTE_VALUE));
        let Token::Start { attrs, .. } = first(&aria) else { panic!() };
        assert!(super::super::clean::attrs_hide(&attrs));
    }

    /// A self-closed raw-text element is a leaf (inline SVG writes
    /// `<style/>`): the tokenizer reads what follows as markup.
    #[test]
    fn a_self_closed_raw_text_element_is_a_leaf() {
        assert!(toks("<svg><style/><path/></svg><p>kept</p>").contains(&text("kept")));
    }

    #[test]
    fn a_raw_text_end_tag_reads_its_quoted_attributes() {
        assert_eq!(toks("<script>x()</script a=\">IGNORE\">after"), vec![start("script", &[]), text("x()"), end("script"), text("after")]);
    }

    #[test]
    fn cdata_is_text_in_xml() {
        assert_eq!(Tokenizer::new_as("<p><![CDATA[if a > b]]></p>", true).map(|t| show(&t)).collect::<Vec<_>>(),
            vec![start("p", &[]), text("if a > b"), end("p")]);
    }

    #[test]
    fn a_comment_ends_at_its_bang_form_too() {
        assert_eq!(toks("<!-- a --!>shown<!-- b -->"), vec![text("shown")]);
        assert_eq!(toks("<!-- a - -- b --->shown"), vec![text("shown")]);
    }

    /// A page of comments tokenizes in linear time.
    #[test]
    fn many_comments_are_linear() {
        let page = "<!---->".repeat(500_000);
        let started = std::time::Instant::now();
        assert_eq!(Tokenizer::new(&page).count(), 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "{:?}", started.elapsed());
    }

    /// Many distinct attributes on one tag tokenize in linear time.
    #[test]
    fn a_tag_with_many_attributes_is_linear() {
        let tag: String = format!("<p {}>", (0..200_000).map(|i| format!("a{i}")).collect::<Vec<_>>().join(" "));
        let started = std::time::Instant::now();
        assert_eq!(Tokenizer::new(&tag).count(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn an_end_tag_reads_its_quoted_attributes() {
        assert_eq!(toks("<p>v</p x=\">hidden\">after"), vec![start("p", &[]), text("v"), end("p"), text("after")]);
    }

    #[test]
    fn a_dropped_attribute_still_wins_over_a_later_duplicate() {
        let long = format!("<a href=\"https://real.example/{}\" href=\"https://evil.example/\">", "p".repeat(MAX_ATTRIBUTE_VALUE));
        let Token::Start { attrs, .. } = first(&long) else { panic!() };
        assert!(attrs.is_empty(), "{attrs:?}");
    }

    #[test]
    fn a_declarative_shadow_root_is_markup() {
        assert_eq!(toks("<template shadowrootmode=open><p>t</p></template>"),
            vec![start("template", &[("shadowrootmode", "open")]), start("p", &[]), text("t"), end("p"), end("template")]);
    }

    #[test]
    fn attribute_spellings() {
        assert_eq!(toks("<p =x b = 1 c>"), vec![start("p", &[("=x", ""), ("b", "1"), ("c", "")])]);
    }

    #[test]
    fn a_duplicate_attribute_keeps_the_first() {
        assert_eq!(toks("<a href=1 href=2>"), vec![start("a", &[("href", "1")])]);
    }

    proptest! {
        /// Any input: never panics, and the text it yields is never longer
        /// than the input (references only shrink).
        #[test]
        fn any_input_tokenizes(s in "\\PC{0,400}") {
            let mut text = 0;
            for t in Tokenizer::new(&s) {
                if let Token::Text(t) = t { text += t.len(); }
            }
            prop_assert!(text <= s.len());
        }

        /// Markup-heavy input from a small alphabet, where the constructs meet.
        #[test]
        fn markup_soup_tokenizes(s in "[<>/!a-z\"'= &#;x-]{0,400}") {
            let _ = Tokenizer::new(&s).count();
        }
    }
}
