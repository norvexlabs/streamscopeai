//! Which part of a page is its main content (a Readability-style heuristic).
//!
//! 1. Boilerplate is set aside: `nav aside footer`, a `header` outside
//!    `article`/`main`, the landmark roles of the same, and elements whose
//!    class or id read as page furniture unless they also read as content —
//!    never one holding a `main`, an `article` or the page's first `h1`.
//! 2. One `article` (or else one `main`) with at least [`MIN_CONTENT_CHARS`]
//!    characters is the content.
//! 3. Otherwise paragraphs of at least [`MIN_PARAGRAPH_CHARS`] characters
//!    score their parent and grandparent; the best candidate (its score times
//!    one minus its link density) wins, with its siblings scoring at least
//!    max(10, 0.2 × its score).
//! 4. A choice shorter than [`MIN_CONTENT_CHARS`] falls back to the whole
//!    cleaned page; a cleaned page with no text falls back to the visible
//!    page. Text the page shows is never all dropped.
//!
//! A heuristic, not a guarantee: what it sets aside is what the model does
//! not read, so it errs on keeping.

use super::tree::{NodeId, NodeKind, Tree};

pub const MIN_CONTENT_CHARS: usize = 250;
pub const MIN_PARAGRAPH_CHARS: usize = 25;

const UNLIKELY: &[&str] = &[
    "-ad-", "ai2html", "banner", "breadcrumb", "combx", "comment", "community", "cover-wrap", "disqus", "extra",
    "footer", "gdpr", "header", "legends", "menu", "related", "remark", "replies", "rss", "shoutbox", "sidebar",
    "skyscraper", "social", "sponsor", "supplemental", "ad-break", "agegate", "pagination", "pager", "popup",
    "yom-remote", "cookie", "consent", "newsletter", "share", "subscribe", "promo", "navbar", "toolbar", "skip-link",
    "dropdown", "portlet", "interlanguage",
];
const MAYBE: &[&str] = &["and", "article", "body", "column", "content", "main", "shadow"];
const POSITIVE: &[&str] = &["article", "body", "content", "entry", "hentry", "h-entry", "main", "page", "post", "text", "blog", "story"];
const NEGATIVE: &[&str] = &[
    "-ad-", "hidden", "banner", "combx", "comment", "com-", "contact", "footer", "gdpr", "masthead", "media", "meta",
    "outbrain", "promo", "related", "scroll", "share", "shoutbox", "sidebar", "skyscraper", "sponsor", "shopping",
    "tags", "widget",
];
const LANDMARKS: &[&str] = &["navigation", "contentinfo", "complementary", "search", "banner", "menubar", "menu"];

/// What to write: the roots to render (in document order) and the nodes set
/// aside beside the invisible ones.
pub struct Choice {
    pub roots: Vec<NodeId>,
    pub removed: Vec<bool>,
}

/// Per node: visible text length and the part of it inside links.
struct Lengths {
    text: Vec<usize>,
    link: Vec<usize>,
}

fn lengths(tree: &Tree, removed: &[bool]) -> Lengths {
    let n = tree.nodes.len();
    let mut text = vec![0; n];
    let mut link = vec![0; n];
    // Children always follow their parent in the arena: a reverse pass sees
    // every child before its parent.
    for id in (0..n).rev() {
        if removed[id] {
            continue;
        }
        let node = tree.node(id);
        if let NodeKind::Text(t) = &node.kind {
            text[id] = t.split_whitespace().map(|w| w.chars().count() + 1).sum::<usize>().saturating_sub(1);
            continue;
        }
        let mut t = 0;
        let mut l = 0;
        for &c in &node.children {
            if !removed[c] {
                t += text[c];
                l += link[c];
            }
        }
        text[id] = t;
        link[id] = if node.name() == Some("a") { t } else { l };
    }
    Lengths { text, link }
}

fn class_id(tree: &Tree, id: NodeId) -> String {
    let node = tree.node(id);
    format!("{} {}", node.attr("class").unwrap_or(""), node.attr("id").unwrap_or("")).to_ascii_lowercase()
}

fn matches_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| s.contains(w))
}

/// Whether `id` is page furniture.
fn boilerplate(tree: &Tree, id: NodeId) -> bool {
    let node = tree.node(id);
    let Some(name) = node.name() else { return false };
    if matches!(name, "html" | "body" | "main" | "article") {
        return false;
    }
    if matches!(name, "nav" | "aside" | "footer") {
        return true;
    }
    if name == "header" && !tree.has_ancestor(id, &["article", "main"]) {
        return true;
    }
    if let Some(role) = node.attr("role") {
        let role = role.trim().to_ascii_lowercase();
        if LANDMARKS.contains(&role.as_str()) && !(role == "banner" && tree.has_ancestor(id, &["article", "main"])) {
            return true;
        }
    }
    // A class inside a table or code names its cell or token, not furniture
    // (`th.header`, `td.comment`).
    if tree.has_ancestor(id, &["table", "pre", "code"]) {
        return false;
    }
    let ci = class_id(tree, id);
    matches_any(&ci, UNLIKELY) && !matches_any(&ci, MAYBE)
}

/// Choose the content of a page whose invisible nodes `invisible` flags.
pub fn choose(tree: &Tree, invisible: &[bool]) -> Choice {
    let n = tree.nodes.len();
    // Whether a node holds a visible main/article or the page's first visible
    // heading (then it is never set aside: a "header" class around the title
    // is common).
    let first_h1 = tree.descendants(0).find(|&id| !invisible[id] && tree.node(id).name() == Some("h1"));
    let mut holds_content = vec![false; n];
    for id in (1..n).rev() {
        let node = tree.node(id);
        let content = !invisible[id] && (matches!(node.name(), Some("main" | "article")) || Some(id) == first_h1);
        if holds_content[id] || content {
            holds_content[node.parent] = true;
        }
    }
    let mut cleaned = invisible.to_vec();
    for id in 1..n {
        if !cleaned[id] && !holds_content[id] && Some(id) != first_h1 && boilerplate(tree, id) {
            cleaned[id] = true;
        }
    }
    // A set-aside element takes its subtree: nothing under it is a candidate.
    super::clean::propagate(tree, &mut cleaned);
    let len = lengths(tree, &cleaned);
    let body = tree.find("body").unwrap_or(0);
    if len.text[body] == 0 {
        // Everything readable was furniture: the visible page, uncut.
        return Choice { roots: vec![body], removed: invisible.to_vec() };
    }
    match landmark(tree, &cleaned, &len).or_else(|| scored(tree, &cleaned, &len)) {
        Some(roots) if roots.iter().map(|&r| len.text[r]).sum::<usize>() >= MIN_CONTENT_CHARS => {
            Choice { roots, removed: cleaned }
        }
        // Too short to be the content: the whole cleaned page.
        _ => Choice { roots: vec![body], removed: cleaned },
    }
}

/// The one `article`, or else the one `main`, long enough to be the content.
fn landmark(tree: &Tree, cleaned: &[bool], len: &Lengths) -> Option<Vec<NodeId>> {
    for name in ["article", "main"] {
        let found: Vec<NodeId> = tree
            .descendants(0)
            .filter(|&id| !cleaned[id] && tree.node(id).name() == Some(name) && !tree.has_ancestor(id, &[name]))
            .collect();
        if let [one] = found.as_slice()
            && len.text[*one] >= MIN_CONTENT_CHARS
        {
            return Some(vec![*one]);
        }
    }
    None
}

fn tag_weight(name: &str) -> f64 {
    match name {
        "div" | "section" => 5.0,
        "pre" | "td" | "blockquote" => 3.0,
        "address" | "ol" | "ul" | "dl" | "dd" | "dt" | "li" | "form" => -3.0,
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "th" => -5.0,
        _ => 0.0,
    }
}

fn class_weight(tree: &Tree, id: NodeId) -> f64 {
    let ci = class_id(tree, id);
    let mut w = 0.0;
    if matches_any(&ci, NEGATIVE) {
        w -= 25.0;
    }
    if matches_any(&ci, POSITIVE) {
        w += 25.0;
    }
    w
}

/// Each node's final score — `None` for one no paragraph scored: the
/// paragraphs' scores summed into their parent (whole) and grandparent
/// (half) over the node's own tag and class weights, times one minus its
/// link density.
fn final_scores(tree: &Tree, cleaned: &[bool], len: &Lengths) -> Vec<Option<f64>> {
    let n = tree.nodes.len();
    let mut score: Vec<Option<f64>> = vec![None; n];
    let initial = |id: NodeId| tree.node(id).name().map_or(0.0, tag_weight) + class_weight(tree, id);
    for id in 1..n {
        if cleaned[id] || !matches!(tree.node(id).name(), Some("p" | "pre" | "td")) {
            continue;
        }
        let chars = len.text[id];
        if chars < MIN_PARAGRAPH_CHARS {
            continue;
        }
        let commas = text_commas(tree, id, cleaned);
        let s = 1.0 + commas as f64 + (chars / 100).min(3) as f64;
        let parent = tree.node(id).parent;
        if parent == 0 {
            continue;
        }
        *score[parent].get_or_insert_with(|| initial(parent)) += s;
        let grand = tree.node(parent).parent;
        if grand != 0 {
            *score[grand].get_or_insert_with(|| initial(grand)) += s / 2.0;
        }
    }
    (0..n).map(|id| score[id].map(|s| s * (1.0 - density(len, id)))).collect()
}

fn density(len: &Lengths, id: NodeId) -> f64 {
    if len.text[id] == 0 { 1.0 } else { len.link[id] as f64 / len.text[id] as f64 }
}

fn scored(tree: &Tree, cleaned: &[bool], len: &Lengths) -> Option<Vec<NodeId>> {
    let n = tree.nodes.len();
    let scores = final_scores(tree, cleaned, len);
    let final_score = |id: NodeId| scores[id];
    let density = |id: NodeId| density(len, id);
    let top = (1..n).filter_map(|id| final_score(id).map(|s| (id, s))).max_by(|a, b| a.1.total_cmp(&b.1))?;
    let (top, top_score) = top;
    let parent = tree.node(top).parent;
    if parent == 0 {
        return Some(vec![top]);
    }
    let threshold = (top_score * 0.2).max(10.0);
    let roots = tree
        .node(parent)
        .children
        .iter()
        .copied()
        .filter(|&c| !cleaned[c])
        .filter(|&c| {
            c == top
                || final_score(c).is_some_and(|s| s >= threshold)
                || (tree.node(c).name() == Some("p") && len.text[c] > 80 && density(c) < 0.25)
        })
        .collect();
    Some(roots)
}

fn text_commas(tree: &Tree, id: NodeId, cleaned: &[bool]) -> usize {
    tree.descendants(id)
        .filter(|&d| !cleaned[d])
        .map(|d| match &tree.node(d).kind {
            NodeKind::Text(t) => t.matches([',', '，', '、']).count(),
            _ => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::super::{clean, markdown};
    use super::*;

    fn main_text(html: &str) -> String {
        let t = Tree::parse(html);
        let inv = clean::invisible(&t);
        let c = choose(&t, &inv);
        let url = url::Url::parse("https://e.example/").unwrap();
        markdown::render(&t, &c.roots, &c.removed, &url, 1 << 20).markdown
    }

    fn para(marker: &str) -> String {
        format!("<p>{marker} {}</p>", "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod. ".repeat(3))
    }

    /// The furniture is dropped and the article kept — with the same benign
    /// marker placed in the furniture elements asserted absent, and in the
    /// article asserted present (positive control).
    #[test]
    fn furniture_goes_and_the_article_stays() {
        let html = format!(
            "<body><header>SITEHEADER</header><nav><a href=/a>NAVLINK</a></nav>\
             <div class='cookie-banner'>COOKIEBAR</div><article><h1>Title</h1>{}{}</article>\
             <aside>ASIDE</aside><footer>FOOTER</footer></body>",
            para("ARTICLE1"),
            para("ARTICLE2")
        );
        let out = main_text(&html);
        for gone in ["SITEHEADER", "NAVLINK", "COOKIEBAR", "ASIDE", "FOOTER"] {
            assert!(!out.contains(gone), "{gone} kept:\n{out}");
        }
        for kept in ["ARTICLE1", "ARTICLE2", "# Title"] {
            assert!(out.contains(kept), "{kept} dropped:\n{out}");
        }
    }

    /// A furniture-looking wrapper around the page's title stays (positive
    /// control: the same wrapper without the title goes).
    #[test]
    fn a_furniture_class_around_the_first_heading_is_kept() {
        let html = |inner: &str| format!("<main><div class='page-header'>{inner}<p>WRAPPED</p></div>{}{}</main>", para("A"), para("B"));
        let out = main_text(&html("<h1>TITLE</h1>"));
        assert!(out.contains("TITLE") && out.contains("WRAPPED"), "{out}");
        let out = main_text(&html(""));
        assert!(!out.contains("WRAPPED"), "{out}");
    }

    #[test]
    fn the_first_heading_is_never_furniture_itself() {
        let out = main_text(&format!("<article><h1 class='post-header'>RELEASE</h1>{}{}</article>", para("A"), para("B")));
        assert!(out.contains("# RELEASE"), "{out}");
    }

    #[test]
    fn a_header_inside_the_article_is_kept() {
        let out = main_text(&format!("<article><header>BYLINE</header>{}{}</article>", para("A"), para("B")));
        assert!(out.contains("BYLINE"), "{out}");
    }

    #[test]
    fn a_furniture_class_that_also_reads_as_content_is_kept() {
        let out = main_text(&format!("<div class='sidebar main-content'>{}{}</div><div class='sidebar'>SIDE</div>", para("KEEP"), para("K2")));
        assert!(out.contains("KEEP") && !out.contains("SIDE"), "{out}");
    }

    #[test]
    fn scoring_picks_the_text_block_over_link_lists() {
        let links: String = (0..30).map(|i| format!("<li><a href=/{i}>Link number {i} with words</a></li>")).collect();
        let html = format!("<body><div><ul>{links}</ul></div><div class='x'>{}{}{}</div></body>", para("P1"), para("P2"), para("P3"));
        let out = main_text(&html);
        assert!(out.contains("P1") && out.contains("P3"), "{out}");
        assert!(!out.contains("Link number"), "{out}");
    }

    /// A landmark at the content threshold wins, one character short it
    /// does not (and the page falls back to the whole cleaned body).
    #[test]
    fn the_landmark_threshold() {
        for (chars, alone) in [(MIN_CONTENT_CHARS, true), (MIN_CONTENT_CHARS - 1, false)] {
            let html = format!("<body><div>OUTSIDE</div><article>{}</article></body>", "x".repeat(chars));
            let out = main_text(&html);
            assert_eq!(!out.contains("OUTSIDE"), alone, "{chars}: {out}");
        }
    }

    /// A paragraph at the paragraph threshold scores, one short does not.
    #[test]
    fn the_paragraph_threshold() {
        let t = Tree::parse(&format!("<div id=a><p>{}</p></div><div id=b><p>{}</p></div>", "y".repeat(MIN_PARAGRAPH_CHARS), "z".repeat(MIN_PARAGRAPH_CHARS - 1)));
        let inv = clean::invisible(&t);
        let len = lengths(&t, &inv);
        let roots = scored(&t, &inv, &len).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(t.node(roots[0]).attr("id"), Some("a"));
    }

    /// Nothing under a hidden or set-aside element is ever the content: a
    /// hidden article, and a comment thread whose paragraphs outscore the
    /// article, both lose to the visible article (positive control: its text
    /// is read).
    #[test]
    fn a_candidate_under_a_removed_element_is_never_chosen() {
        let hidden = format!("<main>{}</main><div style='display:none'><article>{}{}</article></div>", para("VISIBLE"), para("HIDDEN1"), para("HIDDEN2"));
        let out = main_text(&hidden);
        assert!(out.contains("VISIBLE") && !out.contains("HIDDEN"), "{out}");
        let comments: String = (0..6).map(|i| format!("<div class='text'>{}</div>", para(&format!("COMMENT{i}")))).collect();
        let thread = format!("<article>{}</article><div class='comments'>{comments}</div>", para("ARTICLE"));
        let out = main_text(&thread);
        assert!(out.contains("ARTICLE") && !out.contains("COMMENT"), "{out}");
    }

    /// A furniture-looking class inside a table or code is kept.
    #[test]
    fn a_class_inside_a_table_is_not_furniture() {
        let html = format!("<article>{}<table><tr><th class='header'>HEAD</th></tr><tr><td class='comment'>CELL</td></tr></table></article>", para("A"));
        let out = main_text(&html);
        assert!(out.contains("HEAD") && out.contains("CELL"), "{out}");
        // Positive control: the same class outside a table is set aside.
        let out = main_text(&format!("<article>{}<div class='comment'>OUTSIDE</div></article>", para("A")));
        assert!(!out.contains("OUTSIDE"), "{out}");
    }

    /// A sibling paragraph joins the chosen block when its text is over 80
    /// characters with a link density under 0.25 — each on both sides.
    #[test]
    fn the_sibling_paragraph_thresholds() {
        let page = |sib: &str| format!("<body><div class='x'>{}{}{}</div>{sib}</body>", para("A"), para("B"), para("C"));
        let text = |n: usize| "s".repeat(n);
        assert!(main_text(&page(&format!("<p>SIB{}</p>", text(78)))).contains("SIB"), "81 characters join");
        assert!(!main_text(&page(&format!("<p>SIB{}</p>", text(77)))).contains("SIB"), "80 do not");
        // 100 characters, 24 or 25 of them in a link.
        let linked = |n: usize| format!("<p>SIB{} <a href=/l>{}</a></p>", text(100 - 3 - 1 - n), "l".repeat(n));
        assert!(main_text(&page(&linked(24))).contains("SIB"), "density 0.24 joins");
        assert!(!main_text(&page(&linked(25))).contains("SIB"), "density 0.25 does not");
    }

    fn by_id(t: &Tree, id: &str) -> NodeId {
        t.descendants(0).find(|&n| t.node(n).attr("id") == Some(id)).unwrap()
    }

    /// The score of a paragraph's parent and grandparent, exactly: a 250-
    /// character paragraph with 2 commas scores 1 + 2 + min(250/100, 3) = 5;
    /// its parent `div` starts at 5 (tag) and takes 5, its grandparent `div`
    /// with a positive class starts at 5 + 25 and takes 5/2; a link of 50
    /// characters beside the paragraph makes the parent's density 50/300.
    #[test]
    fn the_scores_are_the_formula() {
        let text = format!(",,{}", "y".repeat(248));
        let t = Tree::parse(&format!("<div id=g class=content><div id=p><p>{text}</p></div></div>"));
        let inv = clean::invisible(&t);
        let scores = final_scores(&t, &inv, &lengths(&t, &inv));
        assert_eq!(scores[by_id(&t, "p")], Some(10.0));
        assert_eq!(scores[by_id(&t, "g")], Some(32.5));
        let t = Tree::parse(&format!("<div id=g><div id=p><p>{text}</p><a href=/l>{}</a></div></div>", "l".repeat(50)));
        let inv = clean::invisible(&t);
        let len = lengths(&t, &inv);
        assert_eq!((len.text[by_id(&t, "p")], len.link[by_id(&t, "p")]), (300, 50));
        let scores = final_scores(&t, &inv, &len);
        assert!((scores[by_id(&t, "p")].unwrap() - 10.0 * (1.0 - 50.0 / 300.0)).abs() < 1e-9);
        assert!((scores[by_id(&t, "g")].unwrap() - (5.0 + 2.5) * (1.0 - 50.0 / 300.0)).abs() < 1e-9);
        // A paragraph's own score caps its length part at 3; CJK commas count.
        let t = Tree::parse(&format!("<div id=g><div id=p><p>{}，、</p></div></div>", "z".repeat(998)));
        let inv = clean::invisible(&t);
        assert_eq!(final_scores(&t, &inv, &lengths(&t, &inv))[by_id(&t, "p")], Some(5.0 + 1.0 + 2.0 + 3.0));
    }

    #[test]
    fn the_tag_and_class_weights() {
        for (tag, w) in [("div", 5.0), ("section", 5.0), ("pre", 3.0), ("td", 3.0), ("blockquote", 3.0), ("ol", -3.0), ("li", -3.0),
            ("form", -3.0), ("dd", -3.0), ("h2", -5.0), ("th", -5.0), ("span", 0.0)] {
            assert_eq!(tag_weight(tag), w, "{tag}");
        }
        let w = |html: &str| {
            let t = Tree::parse(html);
            class_weight(&t, t.find("div").unwrap())
        };
        assert_eq!(w("<div class=post>"), 25.0);
        assert_eq!(w("<div id=sidebar>"), -25.0);
        assert_eq!(w("<div class='post sidebar'>"), 0.0);
        assert_eq!(w("<div class=plain>"), 0.0);
    }

    /// A scored choice shorter than the content threshold falls back to the
    /// whole cleaned page (positive control: at the threshold it stands).
    #[test]
    fn a_short_scored_choice_falls_back_to_the_page() {
        let p = |n: usize| format!("<p>{}</p>", "w".repeat(n));
        let html = |a: usize| format!("<body><div class=x>{}{}</div><div>OUTSIDE</div></body>", p(a), p(125));
        assert!(main_text(&html(124)).contains("OUTSIDE"), "249 characters fall back");
        assert!(!main_text(&html(125)).contains("OUTSIDE"), "250 stand");
    }

    #[test]
    fn landmark_roles_are_furniture_and_a_banner_inside_the_article_is_not() {
        let out = main_text(&format!(
            "<body><div role=' Navigation '>NAVROLE</div><div role=banner>SITEBANNER</div><div role=search>SEARCHROLE</div>\
             <article><div role=banner>ARTICLEHEAD</div>{}{}</article></body>", para("A"), para("B")));
        for gone in ["NAVROLE", "SITEBANNER", "SEARCHROLE"] {
            assert!(!out.contains(gone), "{gone}: {out}");
        }
        assert!(out.contains("ARTICLEHEAD"), "{out}");
    }

    /// A page that is all furniture still says something.
    #[test]
    fn a_page_of_furniture_is_never_empty() {
        assert_eq!(main_text("<body><nav>ONLY NAV</nav></body>"), "ONLY NAV");
        assert!(main_text("<body><nav>N</nav><p>short body</p></body>").contains("short body"));
    }
}
