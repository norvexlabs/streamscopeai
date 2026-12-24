//! A fetched page as the text a model reads: decoded by its charset, and for
//! HTML its main content written as markdown with its metadata.
//!
//! Every parser here reads attacker-chosen bytes and is safe Rust, bounded in
//! time (one forward pass per stage) and in output ([`budget`]).

#![forbid(unsafe_code)]

pub mod charset;
pub mod clean;
pub mod entities;
pub mod markdown;
pub mod meta;
pub mod scorer;
pub mod tokenizer;
pub mod tree;

pub use meta::Metadata;

/// What a response's `Content-Type` makes of its body.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ContentClass {
    Html,
    /// Text read as it is: plain text, markdown, JSON, XML, CSV.
    Text,
    /// Not read; the class names the kind of file (never the raw header).
    Unsupported(&'static str),
}

/// The class of a `Content-Type` header, read from its media type alone
/// (parameters ignored, case-insensitive). A missing header is `binary`.
pub fn classify(content_type: &str) -> ContentClass {
    let essence = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let (top, sub) = essence.split_once('/').unwrap_or((essence.as_str(), ""));
    match (top, sub) {
        ("text", "html") | ("application", "xhtml+xml") => ContentClass::Html,
        ("text", _) => ContentClass::Text,
        ("application", "json" | "xml" | "javascript" | "x-ndjson" | "yaml" | "x-yaml" | "toml") => ContentClass::Text,
        ("application", s) if s.ends_with("+json") || s.ends_with("+xml") => ContentClass::Text,
        ("application", "pdf") => ContentClass::Unsupported("pdf"),
        ("image", _) => ContentClass::Unsupported("image"),
        ("audio", _) => ContentClass::Unsupported("audio"),
        ("video", _) => ContentClass::Unsupported("video"),
        ("font", _) => ContentClass::Unsupported("font"),
        ("application", s) if s.contains("zip") || s.contains("compressed") || s.contains("tar") || s.contains("gzip") => {
            ContentClass::Unsupported("archive")
        }
        ("application", s)
            if s.contains("msword") || s.contains("officedocument") || s.contains("opendocument") || s.contains("ms-excel") || s.contains("ms-powerpoint") =>
        {
            ContentClass::Unsupported("office document")
        }
        _ => ContentClass::Unsupported("binary"),
    }
}

/// The page as the model reads it.
pub struct Extracted {
    /// Markdown for HTML; the decoded text otherwise.
    pub text: String,
    pub meta: Metadata,
    /// What the gateway says about the extraction (cut, rendered by script);
    /// gateway-written, never page text.
    pub notice: Option<String>,
}

/// The most output an extraction writes: four times the decoded document
/// (room for every character escaped and every link encoded) and never past
/// twice the fetch cap.
pub fn budget(decoded_len: usize, fetch_max_bytes: u64) -> usize {
    let cap = usize::try_from(fetch_max_bytes.saturating_mul(2)).unwrap_or(usize::MAX);
    decoded_len.saturating_mul(4).min(cap)
}

/// Below this many non-space characters, a page with a script-only sign (a
/// `<noscript>`, or an empty element with an app root's id) is read as one
/// whose content the browser builds.
pub const SCRIPT_RENDERED_BELOW: usize = 100;

/// The ids single-page apps mount into.
const APP_ROOTS: &[&str] = &["root", "app", "__next", "__nuxt", "svelte", "q-app", "ember-app"];

pub const NOTICE_CUT: &str = "The page's text was cut at the most the gateway extracts from one page.";
pub const NOTICE_SCRIPT: &str =
    "The page builds its content with JavaScript in the browser; the fetched HTML holds little or none of it.";
pub const NOTICE_TOO_MANY_ELEMENTS: &str = "The page has more elements than the gateway reads; its end is missing.";
pub const NOTICE_TOO_DEEP: &str = "The page nests elements deeper than the gateway reads; its end is missing.";

/// Extract `body` (`class` from [`classify`], not `Unsupported`). `page_url`
/// is the final URL, which relative links resolve against.
pub fn extract(body: &[u8], content_type: &str, class: ContentClass, page_url: &url::Url, fetch_max_bytes: u64) -> Extracted {
    let html = class == ContentClass::Html;
    let decoded = charset::decode(body, content_type, html);
    let limit = budget(decoded.len(), fetch_max_bytes);
    if !html {
        // A text body (plain text, the site's own markdown, JSON) is the
        // site's: read as it was served.
        let mut text = decoded;
        let cut = text.len() > limit;
        if cut {
            text.truncate(text.floor_char_boundary(limit));
        }
        return Extracted { text, meta: Metadata::default(), notice: cut.then(|| NOTICE_CUT.to_string()) };
    }
    // HTML's input preprocessing: every CR or CRLF is a LF.
    let decoded = decoded.replace("\r\n", "\n").replace('\r', "\n");
    let xml = content_type.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/xhtml+xml");
    let tree = tree::Tree::parse_as(&decoded, xml);
    drop(decoded);
    let invisible = clean::invisible(&tree);
    let meta = meta::read(&tree, &invisible);
    let choice = scorer::choose(&tree, &invisible);
    let rendered = markdown::render(&tree, &choice.roots, &choice.removed, page_url, limit);
    let mut notices = Vec::new();
    if rendered.cut {
        notices.push(NOTICE_CUT);
    }
    if tree.truncated {
        notices.push(NOTICE_TOO_MANY_ELEMENTS);
    }
    if tree.too_deep {
        notices.push(NOTICE_TOO_DEEP);
    }
    let scripted = tree.nodes.iter().any(|n| {
        n.name() == Some("noscript")
            || (n.attr("id").is_some_and(|id| APP_ROOTS.contains(&id))
                && n.children.iter().all(|&c| matches!(&tree.node(c).kind, tree::NodeKind::Text(t) if t.trim().is_empty())))
    });
    if scripted && rendered.markdown.chars().filter(|c| !c.is_whitespace()).count() < SCRIPT_RENDERED_BELOW {
        notices.push(NOTICE_SCRIPT);
    }
    Extracted { text: rendered.markdown, meta, notice: (!notices.is_empty()).then(|| notices.join(" ")) }
}

/// Asserts that `run(n)`, which works on the thread that calls it, takes time
/// linear in `n`: an input four times larger takes about four times as long,
/// where a quadratic run takes sixteen. The time is this thread's on a CPU, and
/// the best of each size is compared, so the verdict is about the code and not
/// about how busy the machine is, as a deadline would be.
#[cfg(test)]
pub(crate) fn assert_linear(n: usize, run: impl Fn(usize)) {
    let timed = |n| {
        let started = crate::test_clock::thread_cpu_time();
        run(n);
        crate::test_clock::thread_cpu_time() - started
    };
    let (mut small, mut large) = (std::time::Duration::MAX, std::time::Duration::MAX);
    for round in 1..=12 {
        small = small.min(timed(n));
        large = large.min(timed(4 * n));
        // Three rounds at least: one slow reading of the small input must not
        // make a quadratic run look linear.
        if round >= 3 && large < small * 8 {
            return;
        }
    }
    panic!("not linear: {n} took {small:?}, {} took {large:?}", 4 * n);
}

#[cfg(test)]
mod tests;
