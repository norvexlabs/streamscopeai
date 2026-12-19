//! Properties of the whole extraction, read back with an independent
//! CommonMark parser (`pulldown-cmark`), and its boundaries.
//!
//! Not properties: idempotence (the extractor reads HTML and writes markdown;
//! it is never fed its own output) and which block the scorer picks (a
//! heuristic — its examples are in `scorer.rs`).

use super::*;
use proptest::prelude::*;
use pulldown_cmark::{Event, Parser, Tag};
use url::Url;

fn page() -> Url {
    Url::parse("https://site.example/dir/page.html").unwrap()
}

/// HTML-escape raw text so it reaches the tree as that text.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Text from an alphabet heavy in markdown syntax.
fn text_strategy() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 #*_`\\[\\]()<>!&|\\\\=+.~:;'\"é-]{1,40}"
}

/// The words of `s` joined by one space: what whitespace collapsing keeps.
fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The read-back parser's options: GFM's tables and strikethrough on, as a
/// client rendering the result may read it.
fn gfm() -> pulldown_cmark::Options {
    pulldown_cmark::Options::ENABLE_TABLES | pulldown_cmark::Options::ENABLE_STRIKETHROUGH
}

/// Paragraph texts read back from `md`: the concatenated text of each
/// paragraph, and every event that is neither a paragraph nor text.
fn read_back(md: &str) -> (Vec<String>, Vec<String>) {
    let mut paras = Vec::new();
    let mut other = Vec::new();
    let mut cur = String::new();
    for ev in Parser::new_ext(md, gfm()) {
        match ev {
            Event::Start(Tag::Paragraph) => cur.clear(),
            Event::End(pulldown_cmark::TagEnd::Paragraph) => paras.push(std::mem::take(&mut cur)),
            Event::Text(t) => cur.push_str(&t),
            e => other.push(format!("{e:?}")),
        }
    }
    (paras, other)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Page text is never read back as structure: paragraphs of any text
    /// come back as exactly those paragraphs, each its text with whitespace
    /// collapsed, and nothing else.
    #[test]
    fn page_text_reads_back_as_the_same_text(texts in proptest::collection::vec(text_strategy(), 1..6)) {
        let texts: Vec<String> = texts.into_iter().map(|t| collapse(&t)).filter(|t| !t.is_empty()).collect();
        prop_assume!(!texts.is_empty());
        let html: String = texts.iter().map(|t| format!("<p>{}</p>", esc(t))).collect();
        let t = tree::Tree::parse(&html);
        let removed = clean::invisible(&t);
        let md = markdown::render(&t, &[0], &removed, &page(), 1 << 20).markdown;
        let (paras, other) = read_back(&md);
        prop_assert!(other.is_empty(), "structure from text: {other:?}\n{md}");
        prop_assert_eq!(paras, texts, "{}", md);
    }

    /// Table rows of any text come back as lines of their cells (written
    /// `a | b`) and nothing else: no cell's text opens a heading, a list or
    /// a setext underline at the start of its row.
    #[test]
    fn table_cells_read_back_as_the_same_text(
        rows in proptest::collection::vec(proptest::collection::vec(text_strategy(), 1..4), 1..5),
    ) {
        let rows: Vec<Vec<String>> = rows
            .into_iter()
            .map(|r| r.into_iter().map(|c| collapse(&c)).filter(|c| !c.is_empty()).collect::<Vec<_>>())
            .filter(|r| !r.is_empty())
            .collect();
        prop_assume!(!rows.is_empty());
        let html: String = format!(
            "<table>{}</table>",
            rows.iter().map(|r| format!("<tr>{}</tr>", r.iter().map(|c| format!("<td>{}</td>", esc(c))).collect::<String>())).collect::<String>()
        );
        let t = tree::Tree::parse(&html);
        let removed = clean::invisible(&t);
        let md = markdown::render(&t, &[0], &removed, &page(), 1 << 20).markdown;
        let mut lines = vec![String::new()];
        let mut other = Vec::new();
        for ev in Parser::new_ext(&md, gfm()) {
            match ev {
                Event::Text(t) => lines.last_mut().unwrap().push_str(&t),
                Event::SoftBreak | Event::HardBreak => lines.push(String::new()),
                Event::Start(Tag::Paragraph) | Event::End(pulldown_cmark::TagEnd::Paragraph) => {}
                e => other.push(format!("{e:?}")),
            }
        }
        prop_assert!(other.is_empty(), "structure from a cell: {other:?}\n{md}");
        let want: Vec<String> = rows.iter().map(|r| r.join(" | ")).collect();
        prop_assert_eq!(lines, want, "{}", md);
    }

    /// Over documents mixing every region kind, each carrying a unique
    /// sentinel: the output stays in its budget; no sentinel of a script,
    /// style, hidden or attribute region is read; every text sentinel is
    /// read as text; every link target is an http(s)/mailto resolution of an
    /// input href; no image is ever written.
    #[test]
    fn regions_land_where_they_belong(
        regions in proptest::collection::vec((0u8..11, text_strategy(), 0usize..HREFS.len()), 1..24),
    ) {
        let mut html = String::from("<html><body>");
        let mut texts = Vec::new();
        let mut never = Vec::new();
        for (i, (kind, filler, href)) in regions.iter().enumerate() {
            let sentinel = format!("zq{kind}s{i}x");
            let filler = esc(filler);
            match kind {
                0 => { html += &format!("<p>{filler} {sentinel} {filler}</p>"); texts.push(sentinel); }
                1 => { html += &format!("<script>{sentinel} {filler}</script>"); never.push(sentinel); }
                2 => { html += &format!("<style>{sentinel}</style>"); never.push(sentinel); }
                3 => { html += &format!("<div hidden><p>{sentinel}</p></div>"); never.push(sentinel); }
                4 => { html += &format!("<span style='display: none'>{sentinel}</span>"); never.push(sentinel); }
                5 => { html += &format!("<p title='{sentinel}'>t</p>"); never.push(sentinel); }
                6 => { html += &format!("<p><a href='{}'>{filler} {sentinel}</a></p>", esc(HREFS[*href])); texts.push(sentinel); }
                7 => { html += &format!("<p>{filler}!<a href='{}'>{sentinel}</a></p>", esc(HREFS[*href])); texts.push(sentinel); }
                8 => { html += &format!("<blockquote><pre>{filler}![{filler}](https://img.example/{sentinel})&#13;{filler}</pre></blockquote>"); }
                9 => { html += &format!("<p><code>{filler}![x](https://img.example/{sentinel})</code></p>"); }
                _ => { html += &format!("<ul><li><b>{filler}</b> {sentinel}<img src='https://img.example/{sentinel}'></li></ul>"); texts.push(sentinel); }
            }
        }
        html += "</body></html>";
        let t = tree::Tree::parse(&html);
        let removed = clean::invisible(&t);
        let limit = budget(html.len(), 10 << 20);
        let r = markdown::render(&t, &[0], &removed, &page(), limit);
        prop_assert!(r.markdown.len() <= limit);
        // No image syntax anywhere, so no slice of it can start one.
        prop_assert!(!r.markdown.contains("!["), "{}", r.markdown);
        for s in &never {
            prop_assert!(!r.markdown.contains(s.as_str()), "{s} read:\n{}", r.markdown);
        }
        let mut text = String::new();
        let resolutions: Vec<String> = HREFS.iter()
            .filter_map(|h| page().join(h.trim()).ok())
            .filter(|u| matches!(u.scheme(), "http" | "https" | "mailto"))
            // What a reader takes the destination for: the escapes undone.
            .map(|u| markdown::encode_destination(u.as_str()).replace("\\&", "&"))
            .collect();
        for ev in Parser::new_ext(&r.markdown, gfm()) {
            match ev {
                Event::Text(t) => { text.push_str(&t); text.push(' '); }
                Event::Start(Tag::Link { dest_url, .. }) => {
                    prop_assert!(resolutions.iter().any(|r| *r == *dest_url), "link {dest_url} is no input href's resolution\n{}", r.markdown);
                }
                Event::Start(Tag::Image { .. }) => prop_assert!(false, "an image was written\n{}", r.markdown),
                _ => {}
            }
        }
        for s in &texts {
            prop_assert!(text.contains(s.as_str()), "{s} not read as text:\n{}", r.markdown);
        }
    }

    /// Any bytes, any type: extraction never panics and stays in its budget.
    #[test]
    fn any_body_extracts_in_budget(body in proptest::collection::vec(any::<u8>(), 0..4096), html in any::<bool>()) {
        let class = if html { ContentClass::Html } else { ContentClass::Text };
        let decoded = charset::decode(&body, "text/html", html);
        let out = extract(&body, "text/html", class, &page(), 1 << 20);
        prop_assert!(out.text.len() <= budget(decoded.len(), 1 << 20));
    }

    /// Markup soup: never panics, stays in budget.
    #[test]
    fn markup_soup_extracts(s in "[<>/!a-z\"'= &#;x\\-*_\\[\\]()]{0,600}") {
        let out = extract(s.as_bytes(), "text/html", ContentClass::Html, &page(), 1 << 20);
        prop_assert!(out.text.len() <= budget(s.len(), 1 << 20));
    }
}

const HREFS: &[&str] = &[
    "/a",
    "../b(c)",
    "https://x.example/p q",
    "javascript:alert(1)",
    "mailto:a@b.example",
    "#frag",
    "//proto.example/x>y",
    "data:text/html,<b>x</b>",
    "  relative/path?q=a b&c=\"d\"  ",
    "https://x.example/](evil)",
    "http://[::1]:80/",
    "",
];

#[test]
fn content_classes() {
    use ContentClass::*;
    for (ct, want) in [
        ("text/html; charset=utf-8", Html),
        ("TEXT/HTML", Html),
        ("application/xhtml+xml", Html),
        ("text/markdown", Text),
        ("text/plain", Text),
        ("application/json", Text),
        ("application/ld+json", Text),
        ("image/svg+xml", Unsupported("image")),
        ("application/pdf", Unsupported("pdf")),
        ("application/zip", Unsupported("archive")),
        ("application/x-tar", Unsupported("archive")),
        ("application/gzip", Unsupported("archive")),
        ("application/x-7z-compressed", Unsupported("archive")),
        ("audio/mpeg", Unsupported("audio")),
        ("video/mp4", Unsupported("video")),
        ("font/woff2", Unsupported("font")),
        ("application/msword", Unsupported("office document")),
        ("application/vnd.ms-excel", Unsupported("office document")),
        ("application/vnd.ms-powerpoint", Unsupported("office document")),
        ("application/vnd.oasis.opendocument.text", Unsupported("office document")),
        ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", Unsupported("office document")),
        ("application/octet-stream", Unsupported("binary")),
        ("", Unsupported("binary")),
        // A parameter never decides the class.
        ("image/png; x=+json", Unsupported("image")),
        ("application/octet-stream; charset=text/html", Unsupported("binary")),
    ] {
        assert!(classify(ct) == want, "{ct}");
    }
}

#[test]
fn a_whole_page_reads_as_its_content_with_metadata() {
    let html = r#"<!doctype html><html lang="en"><head><title>Example Article</title>
        <meta name="description" content="About things."></head><body>
        <nav><a href="/">Home</a> <a href="/about">About</a></nav>
        <main><h1>Example Article</h1>
        <p>The first paragraph of the article says something useful, with enough words to count as content here.</p>
        <p>A second paragraph links <a href="/more">more reading</a> and keeps going for a while longer, too.</p>
        <p>A third one, also long enough: lorem ipsum dolor sit amet, consectetur adipiscing elit.</p></main>
        <footer>Copyright</footer><script>track()</script></body></html>"#;
    let out = extract(html.as_bytes(), "text/html", ContentClass::Html, &page(), 1 << 20);
    assert_eq!(out.meta.title.as_deref(), Some("Example Article"));
    assert_eq!(out.meta.description.as_deref(), Some("About things."));
    assert_eq!(out.meta.language.as_deref(), Some("en"));
    assert!(out.text.starts_with("# Example Article\n\nThe first paragraph"), "{}", out.text);
    assert!(out.text.contains("[more reading](https://site.example/more)"), "{}", out.text);
    for gone in ["Home", "Copyright", "track"] {
        assert!(!out.text.contains(gone), "{gone}: {}", out.text);
    }
    assert_eq!(out.notice, None);
}

/// A page with an empty app root and fewer than the threshold's characters is
/// said to build its content in the browser; at the threshold it is not.
#[test]
fn the_script_rendered_threshold() {
    for (chars, notice) in [(SCRIPT_RENDERED_BELOW - 1, true), (SCRIPT_RENDERED_BELOW, false)] {
        let html = format!("<body><div id=root></div><p>{}</p><script src=app.js></script></body>", "a".repeat(chars));
        let out = extract(html.as_bytes(), "text/html", ContentClass::Html, &page(), 1 << 20);
        assert_eq!(out.notice.as_deref() == Some(NOTICE_SCRIPT), notice, "{chars}");
    }
    // A pretty-printed app root is empty too.
    let out = extract(b"<body>\n<div id=\"root\">\n  </div>\n<script src=app.js></script></body>", "text/html", ContentClass::Html, &page(), 1 << 20);
    assert_eq!(out.notice.as_deref(), Some(NOTICE_SCRIPT));
    // A short page running a script, with no app root and no `<noscript>`,
    // is just short; the same with a `<noscript>` is not.
    let out = extract(b"<h1>Short</h1><p>page</p><script>x()</script>", "text/html", ContentClass::Html, &page(), 1 << 20);
    assert_eq!(out.notice, None);
    let out = extract(b"<p>page</p><noscript>Enable JavaScript</noscript>", "text/html", ContentClass::Html, &page(), 1 << 20);
    assert_eq!(out.notice.as_deref(), Some(NOTICE_SCRIPT));
}

#[test]
fn a_text_body_is_read_as_it_is_and_cut_at_the_budget() {
    let md = "# Title\n\n- item *x*\n";
    let out = extract(md.as_bytes(), "text/markdown", ContentClass::Text, &page(), 1 << 20);
    assert_eq!((out.text.as_str(), out.notice), (md, None));
    // The site's own markdown is read as it wrote it, its code intact.
    let out = extract(b"```rust\nlet v = vec![1];\n```", "text/markdown", ContentClass::Text, &page(), 1 << 20);
    assert_eq!(out.text, "```rust\nlet v = vec![1];\n```");
    // The budget is twice the fetch cap: a cap of 4 bytes keeps 8.
    let out = extract(b"0123456789", "text/plain", ContentClass::Text, &page(), 4);
    assert_eq!((out.text.as_str(), out.notice.as_deref()), ("01234567", Some(NOTICE_CUT)));
    let out = extract(b"01234567", "text/plain", ContentClass::Text, &page(), 4);
    assert_eq!((out.text.as_str(), out.notice), ("01234567", None));
}

#[test]
fn the_budget() {
    assert_eq!(budget(100, 1 << 20), 400);
    assert_eq!(budget(100, 10), 20);
    assert_eq!(budget(usize::MAX, u64::MAX), usize::MAX);
}

/// A link flood stays in the budget and says it was cut.
#[test]
fn a_link_flood_is_cut() {
    let one = format!("<a href='/{}'>x</a> ", "p".repeat(1000));
    let html = one.repeat(2000);
    let out = extract(html.as_bytes(), "text/html", ContentClass::Html, &page(), 1 << 20);
    assert!(out.text.len() <= budget(html.len(), 1 << 20));
    let out = extract(html.as_bytes(), "text/html", ContentClass::Html, &page(), 100_000);
    assert!(out.text.len() <= 200_000 && out.text.len() > 199_000, "{}", out.text.len());
    assert!(out.notice.as_deref().is_some_and(|n| n.contains(NOTICE_CUT)));
}

/// A depth bomb parses in bounded depth: the page past the cap is missing
/// and the result says so; what came before it is read.
#[test]
fn a_depth_bomb_says_what_it_lost() {
    let html = format!("<p>shallow</p>{}<p>deep</p>{}", "<div>".repeat(100_000), "</div>".repeat(100_000));
    let out = extract(html.as_bytes(), "text/html", ContentClass::Html, &page(), 10 << 20);
    assert_eq!(out.text, "shallow");
    assert!(out.notice.as_deref().is_some_and(|n| n.contains(NOTICE_TOO_DEEP)), "{:?}", out.notice);
}

/// The linearity check refuses a quadratic run and accepts a linear one.
#[test]
fn a_quadratic_run_is_not_linear() {
    let spin = |steps: usize| {
        std::hint::black_box((0..steps).fold(0usize, |sum, i| sum.wrapping_add(std::hint::black_box(i))));
    };
    super::assert_linear(200_000, spin);
    let refused = std::panic::catch_unwind(|| super::assert_linear(500, |n| spin(n * n)));
    assert!(refused.is_err(), "a quadratic run passed as linear");
}
