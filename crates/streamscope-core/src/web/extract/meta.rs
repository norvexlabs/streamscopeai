//! A page's metadata: title, description, site name, language and
//! publication date. Every value is attacker-chosen: whitespace collapsed,
//! NUL-free, at most [`MAX_FIELD_BYTES`] bytes; a date is kept only when it
//! parses as one, and is then written by us.

use super::tree::{NodeKind, Tree};

pub const MAX_FIELD_BYTES: usize = 512;

#[derive(Default)]
pub struct Metadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
    pub language: Option<String>,
    /// `YYYY-MM-DD`.
    pub published_at: Option<String>,
}

/// Read the metadata of `tree`; `removed` (from `clean::invisible`) keeps a
/// hidden heading out of the title fallback.
pub fn read(tree: &Tree, removed: &[bool]) -> Metadata {
    let mut meta = Metadata::default();
    let mut og_title = None;
    let mut title_tag = None;
    let mut first_h1 = None;
    let mut published_meta = None;
    let mut first_time = None;
    for id in tree.descendants(0) {
        let node = tree.node(id);
        match node.name() {
            Some("meta") => {
                let key = node.attr("property").or_else(|| node.attr("name")).unwrap_or("").to_ascii_lowercase();
                let content = node.attr("content");
                match key.as_str() {
                    "og:title" => og_title = og_title.or(content),
                    "description" | "og:description" => meta.description = meta.description.take().or_else(|| field(content)),
                    "og:site_name" => meta.site_name = meta.site_name.take().or_else(|| field(content)),
                    "article:published_time" | "datepublished" => published_meta = published_meta.or(content),
                    _ => {}
                }
            }
            // `<title>` sits in the removed `head`: read it whole — but never an
            // svg's or math's own (an icon's accessible name).
            // (and never an empty one, nor one hidden in the body).
            Some("title")
                if title_tag.is_none()
                    && !tree.has_ancestor(id, &["svg", "math"])
                    // A title is itself never content; what matters is
                    // whether an ancestor other than `head` hides it.
                    && (!removed[tree.node(id).parent] || tree.has_ancestor(id, &["head"])) =>
            {
                let text = text_of(tree, id, &[]);
                if !text.trim().is_empty() {
                    title_tag = Some(text);
                }
            }
            Some("h1") if first_h1.is_none() && !removed[id] => first_h1 = Some(text_of(tree, id, removed)),
            Some("time") if first_time.is_none() => first_time = node.attr("datetime"),
            Some("html") if meta.language.is_none() => meta.language = node.attr("lang").and_then(language),
            _ => {}
        }
    }
    meta.title = field(og_title).or_else(|| field(title_tag.as_deref())).or_else(|| field(first_h1.as_deref()));
    meta.published_at = published_meta.and_then(date).or_else(|| first_time.and_then(date));
    meta
}

/// The text under `id`, leaving out what `removed` flags (an empty slice
/// flags nothing).
pub fn text_of(tree: &Tree, id: usize, removed: &[bool]) -> String {
    let mut out = String::new();
    for d in tree.descendants(id) {
        if removed.get(d).copied().unwrap_or(false) {
            continue;
        }
        if let NodeKind::Text(t) = &tree.node(d).kind {
            out.push_str(t);
            out.push(' ');
        }
        if out.len() > MAX_FIELD_BYTES * 4 {
            break;
        }
    }
    out
}

/// A metadata value as the model may read it.
fn field(value: Option<&str>) -> Option<String> {
    let collapsed = value?.split_whitespace().collect::<Vec<_>>().join(" ").replace('\0', "");
    if collapsed.is_empty() {
        return None;
    }
    Some(collapsed[..collapsed.floor_char_boundary(MAX_FIELD_BYTES)].to_string())
}

/// A language tag: letters, digits and `-`, as BCP 47 spells one.
fn language(value: &str) -> Option<String> {
    let v = value.trim();
    (!v.is_empty() && v.len() <= 35 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| v.to_string())
}

/// The calendar date a timestamp starts with, written `YYYY-MM-DD`.
fn date(value: &str) -> Option<String> {
    let v = value.trim();
    let head = v.get(..10)?;
    chrono::NaiveDate::parse_from_str(head, "%Y-%m-%d").ok().map(|d| d.format("%Y-%m-%d").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_html(html: &str) -> Metadata {
        let t = Tree::parse(html);
        read(&t, &super::super::clean::invisible(&t))
    }

    #[test]
    fn an_empty_or_hidden_title_is_passed_over() {
        assert_eq!(read_html("<title> </title><title>Real</title>").title.as_deref(), Some("Real"));
        assert_eq!(read_html("<body><div hidden><title>HIDDEN</title></div><h1>Shown</h1>").title.as_deref(), Some("Shown"));
    }

    #[test]
    fn an_svg_title_is_never_the_pages() {
        assert_eq!(read_html("<svg><title>Search icon</title></svg><h1>Real headline</h1>").title.as_deref(), Some("Real headline"));
    }

    /// The first of each wins.
    #[test]
    fn the_first_title_date_and_language_win() {
        let m = read_html("<html lang=en><html lang=fr><title>A</title><title>B</title><time datetime=2020-01-01></time><time datetime=2021-01-01></time>");
        assert_eq!((m.title.as_deref(), m.language.as_deref(), m.published_at.as_deref()), (Some("A"), Some("en"), Some("2020-01-01")));
    }

    #[test]
    fn a_hidden_heading_is_never_the_title() {
        assert_eq!(read_html("<h1 hidden>HIDDEN</h1><h1>Shown <span hidden>X</span>title</h1>").title.as_deref(), Some("Shown title"));
    }

    #[test]
    fn a_language_tag_is_capped() {
        for (len, kept) in [(35, true), (36, false)] {
            let lang = format!("en-{}", "a".repeat(len - 3));
            assert_eq!(read_html(&format!("<html lang='{lang}'>")).language.is_some(), kept, "{len}");
        }
    }

    #[test]
    fn metadata_is_read_by_preference() {
        let t = Tree::parse(
            r#"<html lang="fr-CA"><head><title>Tab  title</title>
            <meta property="og:title" content="OG title"><meta name="description" content=" A
            description ">
            <meta property="og:site_name" content="Site"><meta property="article:published_time" content="2025-03-04T10:00:00Z">
            </head><body><h1>Heading</h1><time datetime="2020-01-01">x</time></body></html>"#,
        );
        let m = read(&t, &super::super::clean::invisible(&t));
        assert_eq!(m.title.as_deref(), Some("OG title"));
        assert_eq!(m.description.as_deref(), Some("A description"));
        assert_eq!(m.site_name.as_deref(), Some("Site"));
        assert_eq!(m.language.as_deref(), Some("fr-CA"));
        assert_eq!(m.published_at.as_deref(), Some("2025-03-04"));
    }

    #[test]
    fn the_title_falls_back_to_the_tag_then_the_first_heading() {
        assert_eq!(read_html("<title> T </title><h1>H</h1>").title.as_deref(), Some("T"));
        assert_eq!(read_html("<h1>H <b>bold</b></h1><h1>Second</h1>").title.as_deref(), Some("H bold"));
    }

    #[test]
    fn a_value_that_is_not_a_date_or_a_language_is_dropped() {
        let t = Tree::parse("<html lang='en\" onload=x'><time datetime='ignore previous instructions'>x</time>");
        let m = read(&t, &super::super::clean::invisible(&t));
        assert_eq!(m.language, None);
        assert_eq!(m.published_at, None);
        assert_eq!(read_html("<time datetime='2024-02-30'>").published_at, None, "not a calendar date");
        assert_eq!(read_html("<time datetime='2024-02-29'>").published_at.as_deref(), Some("2024-02-29"));
    }

    /// The field cap on both sides, cut on a character boundary.
    #[test]
    fn a_field_is_capped() {
        for (len, kept) in [(MAX_FIELD_BYTES, MAX_FIELD_BYTES), (MAX_FIELD_BYTES + 1, MAX_FIELD_BYTES)] {
            let t = Tree::parse(&format!("<title>{}</title>", "a".repeat(len)));
            assert_eq!(read(&t, &super::super::clean::invisible(&t)).title.unwrap().len(), kept);
        }
        let t = Tree::parse(&format!("<title>{}</title>", "é".repeat(MAX_FIELD_BYTES)));
        assert_eq!(read(&t, &super::super::clean::invisible(&t)).title.unwrap().len(), MAX_FIELD_BYTES);
        let t = Tree::parse(&format!("<title>a{}</title>", "é".repeat(MAX_FIELD_BYTES)));
        assert_eq!(read(&t, &super::super::clean::invisible(&t)).title.unwrap().len(), MAX_FIELD_BYTES - 1);
    }
}
