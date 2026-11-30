//! The element tree of a page: an arena built from the tokenizer in one pass.
//!
//! Not the HTML tree-construction algorithm — enough of it for text: void
//! elements, the common implied end tags (`p li dt dd tr td th option`, a block
//! start closing an open `p`), an end tag with no open match ignored (one with
//! a match closes everything above it; `</body>` and `</html>` are ignored, as
//! a browser ignores them), a new `<a>` taking the open one off the stack (a
//! bare link never holds a link). A self-closing tag is honoured on a void
//! element, inside `svg`/`math`, on a `script`/`style` (opened, it would hold
//! the page) and on every element of an XHTML page — on any other element
//! (`<span hidden/>text</span>`) it opens the element, so what the element
//! hides stays inside it.
//!
//! Bounded: at an element that would sit past [`MAX_DEPTH`], or past
//! [`MAX_NODES`] nodes, the rest of the page is not built ([`Tree::too_deep`],
//! [`Tree::truncated`]) — never joined to a visible ancestor, which could
//! show a script or hidden text it holds.

use super::tokenizer::{Token, Tokenizer};

pub const MAX_DEPTH: usize = 256;
pub const MAX_NODES: usize = 200_000;

pub type NodeId = usize;

pub enum NodeKind {
    /// The document: node 0, the parent of every top-level node.
    Document,
    Element { name: String, attrs: Vec<(String, String)> },
    Text(String),
}

pub struct Node {
    pub kind: NodeKind,
    pub parent: NodeId,
    pub children: Vec<NodeId>,
}

pub struct Tree {
    pub nodes: Vec<Node>,
    /// The node cap stopped the build: the page's tail is not in the tree.
    pub truncated: bool,
    /// The depth cap stopped the build: the page's tail is not in the tree.
    pub too_deep: bool,
}

const VOID: &[&str] = &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];

/// A start tag of one of these closes an open `p` (in button scope).
const CLOSES_P: &[&str] = &[
    "address", "article", "aside", "blockquote", "center", "details", "dialog", "dir", "div", "dl", "fieldset",
    "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "main",
    "menu", "nav", "ol", "p", "pre", "section", "summary", "table", "ul", "li", "dd", "dt",
];

/// Elements an implied end does not look past.
const SCOPE: &[&str] = &["html", "table", "td", "th", "caption", "template", "object", "marquee", "applet", "button"];

impl Node {
    pub fn name(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Element { name, .. } => Some(name),
            _ => None,
        }
    }

    pub fn attr(&self, key: &str) -> Option<&str> {
        match &self.kind {
            NodeKind::Element { attrs, .. } => attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()),
            _ => None,
        }
    }
}

impl Tree {
    pub fn parse(html: &str) -> Self {
        Self::parse_as(html, false)
    }

    /// `xml`: an XHTML document served as XML, where every `/>` closes its
    /// element (in HTML only a void or foreign one).
    pub fn parse_as(html: &str, xml: bool) -> Self {
        let mut tree = Builder {
            nodes: vec![Node { kind: NodeKind::Document, parent: 0, children: Vec::new() }],
            open: vec![0],
            open_names: std::collections::HashMap::new(),
            truncated: false,
            too_deep: false,
            xml,
        };
        for token in Tokenizer::new_as(html, xml) {
            if tree.nodes.len() >= MAX_NODES {
                tree.truncated = true;
                break;
            }
            tree.token(token);
            if tree.too_deep {
                break;
            }
        }
        Tree { nodes: tree.nodes, truncated: tree.truncated, too_deep: tree.too_deep }
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    /// The first element named `name`, in document order.
    pub fn find(&self, name: &str) -> Option<NodeId> {
        self.descendants(0).find(|&id| self.nodes[id].name() == Some(name))
    }

    /// `root` and every node under it, in document order.
    pub fn descendants(&self, root: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        let mut stack = vec![root];
        std::iter::from_fn(move || {
            let id = stack.pop()?;
            stack.extend(self.nodes[id].children.iter().rev());
            Some(id)
        })
    }

    /// Whether `id` lies under an element named in `names`.
    pub fn has_ancestor(&self, mut id: NodeId, names: &[&str]) -> bool {
        while id != 0 {
            id = self.nodes[id].parent;
            if self.nodes[id].name().is_some_and(|n| names.contains(&n)) {
                return true;
            }
        }
        false
    }
}

struct Builder {
    nodes: Vec<Node>,
    open: Vec<NodeId>,
    /// How many of each name the open stack holds: an end tag with none open
    /// is dropped without scanning the stack (a page of unmatched end tags
    /// would otherwise cost a stack scan each).
    open_names: std::collections::HashMap<String, u32>,
    truncated: bool,
    too_deep: bool,
    xml: bool,
}

/// What may stand in an open `head`; anything else directly in it closes
/// it, as the body it starts (`<head><title>T</title><p>text` with no
/// `</head>`).
const IN_HEAD: &[&str] = &["title", "meta", "link", "style", "script", "base", "noscript", "template"];

impl Builder {
    fn current(&self) -> NodeId {
        *self.open.last().unwrap_or(&0)
    }

    fn push(&mut self, id: NodeId) {
        if let Some(name) = self.nodes[id].name() {
            *self.open_names.entry(name.to_string()).or_insert(0) += 1;
        }
        self.open.push(id);
    }

    /// Close every open element from position `pos` up.
    fn truncate(&mut self, pos: usize) {
        for &id in &self.open[pos..] {
            #[cfg(test)]
            tests::STACK_VISITS.with(|n| n.set(n.get() + 1));
            if let Some(name) = self.nodes[id].name()
                && let Some(n) = self.open_names.get_mut(name)
            {
                *n -= 1;
            }
        }
        self.open.truncate(pos);
    }

    fn is_open(&self, name: &str) -> bool {
        self.open_names.get(name).is_some_and(|n| *n > 0)
    }

    /// Close `head` when body content arrives directly in it (text or a tag
    /// of the body; a `<title>`'s own text is not).
    fn leave_head(&mut self) {
        if self.nodes[self.current()].name() == Some("head") {
            self.open.pop();
            if let Some(n) = self.open_names.get_mut("head") {
                *n -= 1;
            }
        }
    }

    fn add(&mut self, kind: NodeKind) -> NodeId {
        let parent = self.current();
        let id = self.nodes.len();
        self.nodes.push(Node { kind, parent, children: Vec::new() });
        self.nodes[parent].children.push(id);
        id
    }

    /// The position in the open stack of the nearest open element named in
    /// `names`, not looking past a scope boundary.
    fn in_scope(&self, names: &[&str], boundary: &[&str]) -> Option<usize> {
        for (pos, &id) in self.open.iter().enumerate().rev().take_while(|(pos, _)| *pos > 0) {
            #[cfg(test)]
            tests::STACK_VISITS.with(|n| n.set(n.get() + 1));
            let name = self.nodes[id].name().unwrap_or("");
            if names.contains(&name) {
                return Some(pos);
            }
            if boundary.contains(&name) {
                return None;
            }
        }
        None
    }

    fn close_implied(&mut self, name: &str) {
        let (targets, boundary): (&[&str], &[&str]) = match name {
            "li" => (&["li"], &["ul", "ol", "html", "table", "td", "th", "template"]),
            "dt" | "dd" => (&["dt", "dd"], &["dl", "html", "table", "td", "th", "template"]),
            "tr" => (&["tr"], &["table", "html", "template"]),
            "td" | "th" => (&["td", "th"], &["tr", "table", "html", "template"]),
            "option" => (&["option"], &["select", "html"]),
            _ => (&[], &[]),
        };
        // A tag that implies no close walks no stack: a page of them at depth
        // would cost a walk each.
        if !targets.is_empty()
            && let Some(pos) = self.in_scope(targets, boundary)
        {
            self.truncate(pos);
        }
        // A new link takes the open one off the stack, and only it: what was
        // opened inside the old link stays open, as the HTML parser keeps it.
        if name == "a"
            && self.is_open("a")
            && let Some(pos) = self.in_scope(&["a"], SCOPE)
        {
            self.open.remove(pos);
            if let Some(n) = self.open_names.get_mut("a") {
                *n -= 1;
            }
        }
        if CLOSES_P.contains(&name)
            && self.is_open("p")
            && let Some(pos) = self.in_scope(&["p"], SCOPE)
        {
            self.truncate(pos);
        }
    }

    fn token(&mut self, token: Token) {
        match token {
            Token::Text(text) => {
                if text.is_empty() {
                    return;
                }
                if !text.trim().is_empty() {
                    self.leave_head();
                }
                let parent = self.current();
                if let Some(&last) = self.nodes[parent].children.last()
                    && let NodeKind::Text(prev) = &mut self.nodes[last].kind
                {
                    prev.push_str(&text);
                    return;
                }
                self.add(NodeKind::Text(text));
            }
            Token::Start { name, attrs, self_closing } => {
                if !IN_HEAD.contains(&name.as_str()) {
                    self.leave_head();
                }
                self.close_implied(&name);
                let void = VOID.contains(&name.as_str());
                let foreign = matches!(name.as_str(), "svg" | "math") || self.is_open("svg") || self.is_open("math");
                // A self-closed `script`/`style` (`<script src=a.js />`, an
                // inline svg's `<style/>`) is a leaf too: opened, it would hold
                // the rest of the page.
                let raw = matches!(name.as_str(), "script" | "style");
                let leaf = void || (self_closing && (foreign || self.xml || raw));
                // The open stack holds the document, so its length is the
                // depth the new element would sit at.
                if !leaf && self.open.len() > MAX_DEPTH {
                    self.too_deep = true;
                    return;
                }
                let id = self.add(NodeKind::Element { name, attrs });
                if !leaf {
                    self.push(id);
                }
            }
            // A browser ignores an early `</body>` or `</html>`: what follows
            // stays in the body.
            Token::End { name } if matches!(name.as_str(), "body" | "html") => {}
            // `</br>` is a line break, as a browser reads it.
            Token::End { name } if name == "br" => {
                self.add(NodeKind::Element { name, attrs: Vec::new() });
            }
            Token::End { name } => {
                if self.is_open(&name)
                    && let Some(pos) = self.in_scope(&[name.as_str()], &[])
                {
                    self.truncate(pos);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A compact rendering: `name(children)`, text quoted.
    fn shape(t: &Tree, id: NodeId) -> String {
        let n = t.node(id);
        let kids: Vec<String> = n.children.iter().map(|&c| shape(t, c)).collect();
        match &n.kind {
            NodeKind::Document => kids.join(","),
            NodeKind::Element { name, .. } => format!("{name}({})", kids.join(",")),
            NodeKind::Text(s) => format!("{s:?}"),
        }
    }

    fn parse(s: &str) -> String {
        let t = Tree::parse(s);
        shape(&t, 0)
    }

    #[test]
    fn implied_ends() {
        assert_eq!(parse("<p>a<p>b"), r#"p("a"),p("b")"#);
        assert_eq!(parse("<p>a<div>b</div>"), r#"p("a"),div("b")"#);
        assert_eq!(parse("<ul><li>a<li>b</ul>"), r#"ul(li("a"),li("b"))"#);
        assert_eq!(parse("<ul><li>a<ul><li>b</ul><li>c</ul>"), r#"ul(li("a",ul(li("b"))),li("c"))"#);
        assert_eq!(parse("<table><tr><td>a<td>b<tr><td>c</table>"), r#"table(tr(td("a"),td("b")),tr(td("c")))"#);
        assert_eq!(parse("<dl><dt>t<dd>d<dt>u</dl>"), r#"dl(dt("t"),dd("d"),dt("u"))"#);
        // A p inside a td is closed by a block in it, not one outside the cell.
        assert_eq!(parse("<p>x<table><tr><td><p>a<div>b</div></td></tr></table>"), r#"p("x"),table(tr(td(p("a"),div("b"))))"#);
    }

    /// `head` and `body` tags are optional: body content closes an open head.
    #[test]
    fn body_content_closes_an_open_head() {
        assert_eq!(parse("<html><head><title>T</title><p>text"), r#"html(head(title("T")),p("text"))"#);
        assert_eq!(parse("<head><meta charset=x>body text"), r#"head(meta()),"body text""#);
        // Positive control: what belongs in a head stays there.
        assert_eq!(parse("<head><title>T</title><style>s</style></head><p>x"), r#"head(title("T"),style("s")),p("x")"#);
    }

    thread_local! {
        /// How many open-stack elements this thread's parses visited
        /// (`Builder::in_scope`, `Builder::truncate`).
        pub(super) static STACK_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// The open-stack elements one parse of `html` visits.
    fn visits(html: &str) -> (Tree, usize) {
        STACK_VISITS.with(|n| n.set(0));
        let t = Tree::parse(html);
        (t, STACK_VISITS.with(std::cell::Cell::get))
    }

    /// A page of end tags matching nothing visits the open stack no more than
    /// a page without them — counted, not timed: a clock bound cannot tell the
    /// two costs apart on a loaded machine. The positive control: an end tag
    /// matching the innermost element visits it twice (found, then closed).
    /// Not claimed: the cost of a path that reads the stack another way —
    /// `is_open` is a map lookup, and a stack walk added elsewhere is review's.
    #[test]
    fn unmatched_end_tags_are_dropped_cheaply() {
        let deep = "<div>".repeat(MAX_DEPTH - 1);
        let (_, base) = visits(&format!("{deep}x"));
        let (t, unmatched) = visits(&format!("{deep}x{}", "</nope>".repeat(100_000)));
        assert_eq!(unmatched, base, "an unmatched end tag visited the open stack");
        assert!(t.descendants(0).any(|id| matches!(&t.node(id).kind, NodeKind::Text(s) if s == "x")));
        let (_, matched) = visits(&format!("{deep}x{}", "</div>".repeat(10)));
        assert_eq!(matched - base, 20);
    }

    /// A start tag that implies no close visits no open element; one that does
    /// walks to what it closes (the positive control: a second `li` closes the
    /// first, found at the top of the stack).
    #[test]
    fn a_start_tag_at_depth_walks_the_stack_only_to_close_something() {
        let deep = "<div>".repeat(MAX_DEPTH - 2);
        let (_, base) = visits(&format!("{deep}<ul>"));
        let (_, siblings) = visits(&format!("{deep}<ul>{}", "<br>".repeat(1_000)));
        assert_eq!(siblings, base);
        let (_, items) = visits(&format!("{deep}<ul><li>a<li>b"));
        assert_eq!(items - base, 1 + 2);
    }

    #[test]
    fn void_and_self_closing() {
        assert_eq!(parse("a<br>b<img src=x>c"), r#""a",br(),"b",img(),"c""#);
        assert_eq!(parse("<svg/><p>kept</p>"), r#"svg(),p("kept")"#);
        assert_eq!(parse("<svg><path/><g/></svg><p>kept</p>"), r#"svg(path(),g()),p("kept")"#);
        // On an HTML element `/>` opens it, as a browser reads it: what it
        // hides stays inside it.
        assert_eq!(parse("<span hidden/>inside</span>after"), r#"span("inside"),"after""#);
    }

    /// Unclosed links: each new one takes the last off the stack, so a
    /// cloud of them never nests (or reaches the depth cap).
    #[test]
    fn unclosed_links_do_not_nest() {
        let cloud = format!("<div>{}</div>", (0..400).map(|i| format!("<a href={i}>t{i}")).collect::<String>());
        let t = Tree::parse(&cloud);
        assert!(!t.too_deep);
        let div = t.find("div").unwrap();
        assert_eq!(t.node(div).children.len(), 400, "every link a child of the div");
        assert_eq!(parse("<a href=1><b>x<a href=2>y</a></b>"), r#"a(b("x",a("y")))"#, "what the old link opened stays open");
    }

    #[test]
    fn a_self_closed_script_never_holds_the_page() {
        assert_eq!(parse("<script src=a.js /><script>var x=1</script><article><p>Real</p></article>"),
            r#"script(),script("var x=1"),article(p("Real"))"#);
    }

    #[test]
    fn an_end_br_is_a_line_break() {
        assert_eq!(parse("a</br>b"), r#""a",br(),"b""#);
    }

    #[test]
    fn in_xhtml_every_self_closed_element_closes() {
        let t = Tree::parse_as("<script src=\"a.js\"/><p>kept</p>", true);
        assert!(t.descendants(0).any(|id| matches!(&t.node(id).kind, NodeKind::Text(s) if s == "kept") && t.node(t.node(id).parent).name() == Some("p")));
        let p = t.find("p").unwrap();
        assert_eq!(t.node(t.node(p).parent).name(), None, "p is no child of the script");
    }

    #[test]
    fn an_early_body_end_keeps_what_follows_in_the_body() {
        assert_eq!(parse("<body><p>a</p></body></html><p>b</p>"), r#"body(p("a"),p("b"))"#);
    }

    #[test]
    fn misnested_end_tags() {
        assert_eq!(parse("<b><i>a</b>c"), r#"b(i("a")),"c""#);
        assert_eq!(parse("a</span>b"), r#""ab""#, "an end tag with nothing open is ignored");
    }

    /// The depth cap on both sides: at the cap an element is built; past it
    /// the build stops there, so nothing it holds joins a visible ancestor.
    #[test]
    fn the_depth_cap() {
        let has_text = |t: &Tree, s: &str| t.descendants(0).any(|id| matches!(&t.node(id).kind, NodeKind::Text(x) if x == s));
        for (depth, built) in [(MAX_DEPTH - 1, true), (MAX_DEPTH, true), (MAX_DEPTH + 1, false)] {
            let html = format!("{}<b>x</b>after", "<div>".repeat(depth - 1));
            let t = Tree::parse(&html);
            assert_eq!(t.find("b").is_some(), built, "depth {depth}");
            assert_eq!((has_text(&t, "x"), has_text(&t, "after"), t.too_deep), (built, built, !built), "depth {depth}");
        }
        let deep = "<div>".repeat(MAX_DEPTH);
        let t = Tree::parse(&format!("{deep}<span hidden>A<span/>B</span>INJECTED</span><script>SECRET</script>"));
        assert!(!has_text(&t, "INJECTED") && !has_text(&t, "SECRET"));
    }

    #[test]
    fn the_node_cap() {
        for (n, truncated) in [(MAX_NODES - 1, false), (MAX_NODES + 1, true)] {
            // `<br>` adds one node per tag; the document is node 0.
            let t = Tree::parse(&"<br>".repeat(n));
            assert_eq!(t.truncated, truncated, "{n}");
            assert!(t.nodes.len() <= MAX_NODES);
        }
    }
}
