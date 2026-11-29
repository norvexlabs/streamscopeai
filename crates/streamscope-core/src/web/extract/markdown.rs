//! A page's tree written as CommonMark the model reads.
//!
//! Every character of the page's text is escaped, so no text of the page is
//! read back as structure; a link's target is a resolved http(s)/mailto URL
//! whose characters that could end a link destination are percent-encoded;
//! images are never written (a markdown image is a request a rendering client
//! makes). The output is bounded by a hard byte budget.

use url::Url;

use super::tree::{NodeId, NodeKind, Tree};

/// List and quote nesting past this is written at this depth.
pub const MAX_NESTING: usize = 8;
/// A link target longer than this is dropped and its text kept.
pub const MAX_LINK_TARGET: usize = 2048;
/// A `<base href>` longer than this is ignored.
pub const MAX_BASE_HREF: usize = 2048;

pub struct Rendered {
    pub markdown: String,
    /// The budget stopped the writing.
    pub cut: bool,
}

/// Write the subtrees `roots` (in order) of `tree`, leaving out every node
/// `removed` flags, resolving links against `<base href>` or `page_url`.
pub fn render(tree: &Tree, roots: &[NodeId], removed: &[bool], page_url: &Url, budget: usize) -> Rendered {
    let base = tree
        .find("base")
        .and_then(|b| tree.node(b).attr("href"))
        .filter(|h| h.len() <= MAX_BASE_HREF)
        .and_then(|h| page_url.join(h.trim()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .unwrap_or_else(|| page_url.clone());
    let mut w = Writer { tree, removed, base, out: Out::new(budget), prefix: Vec::new(), nesting: 0, marker_pending: None };
    for &root in roots {
        w.block(root);
    }
    let cut = w.out.cut;
    let mut markdown = w.out.buf;
    let trimmed = markdown.trim_end().len();
    markdown.truncate(trimmed);
    Rendered { markdown, cut }
}

/// The output buffer: pending separators are written only before content, so
/// no run of empty blocks leaves blank lines; nothing past the budget.
struct Out {
    buf: String,
    budget: usize,
    cut: bool,
    pending: Sep,
    /// Nothing but the line prefix is on the current line.
    line_start: bool,
    /// The current line's content so far is this many ASCII digits (`None`:
    /// it holds anything else) — what a `.`/`)` next would make a list
    /// marker of. Kept as content is written: no look back at the buffer.
    line_digits: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sep {
    None,
    Space,
    Line,
    Blank,
}

impl Out {
    fn new(budget: usize) -> Self {
        Self { buf: String::new(), budget, cut: false, pending: Sep::None, line_start: true, line_digits: Some(0) }
    }

    fn push(&mut self, s: &str) {
        if self.cut {
            return;
        }
        let room = self.budget - self.buf.len();
        if s.len() <= room {
            self.buf.push_str(s);
        } else {
            self.buf.push_str(&s[..s.floor_char_boundary(room)]);
            self.cut = true;
        }
    }

    fn want(&mut self, sep: Sep) {
        self.pending = self.pending.max(sep);
    }
}

struct Writer<'a> {
    tree: &'a Tree,
    removed: &'a [bool],
    base: Url,
    out: Out,
    /// Per open list item or quote: what starts each line inside it.
    prefix: Vec<String>,
    nesting: usize,
    /// A list marker is the last thing written: the item's first content,
    /// block or not, goes on its line (`- \n\n  text` is an empty item),
    /// after the prefixes opened since (a quote's `> `) — those from this
    /// index of `prefix` on.
    marker_pending: Option<usize>,
}

fn heading_level(name: &str) -> Option<usize> {
    match name {
        "h1" => Some(1),
        "h2" => Some(2),
        "h3" => Some(3),
        "h4" => Some(4),
        "h5" => Some(5),
        "h6" => Some(6),
        _ => None,
    }
}

const BLOCK: &[&str] = &[
    "html", "body", "main", "article", "section", "div", "header", "footer", "nav", "aside", "figure", "figcaption",
    "address", "details", "summary", "center", "form", "fieldset", "legend", "hgroup", "dl", "dt", "dd", "caption",
    "tbody", "thead", "tfoot", "menu", "dir", "frameset", "noframes", "search",
];

impl Writer<'_> {
    /// Start a line (or a blank line) as pending separators ask, writing the
    /// line prefix; then `content` sits right after it.
    fn flush(&mut self) {
        let sep = std::mem::replace(&mut self.out.pending, Sep::None);
        if let Some(from) = self.marker_pending.take() {
            let opened: String = self.prefix.get(from..).unwrap_or(&[]).concat();
            self.out.push(&opened);
            self.out.line_start = true;
            self.out.line_digits = Some(0);
            return;
        }
        if self.out.buf.is_empty() {
            let prefix: String = self.prefix.concat();
            self.out.push(&prefix);
            self.out.line_start = true;
            self.out.line_digits = Some(0);
            return;
        }
        match sep {
            Sep::None => {}
            Sep::Space => {
                if !self.out.line_start {
                    self.out.push(" ");
                    self.out.line_digits = None;
                }
            }
            Sep::Line | Sep::Blank => {
                let prefix: String = self.prefix.concat();
                self.out.push("\n");
                if sep == Sep::Blank {
                    self.out.push(prefix.trim_end());
                    self.out.push("\n");
                }
                self.out.push(&prefix);
                self.out.line_start = true;
                self.out.line_digits = Some(0);
            }
        }
    }

    fn write_raw(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        self.flush();
        if s.starts_with('[') {
            guard_bang(&mut self.out.buf);
        }
        let mut owned = s.to_string();
        if let Some(n) = self.out.line_digits
            && n > 0
        {
            escape_marker_end(&mut owned, n);
        }
        self.out.line_digits = match self.out.line_digits {
            Some(n) if !owned.is_empty() && owned.bytes().all(|b| b.is_ascii_digit()) => Some(n + owned.len()),
            _ => None,
        };
        self.out.push(&owned);
        self.out.line_start = false;
    }

    /// Page text: whitespace collapsed, every markdown character escaped.
    fn text(&mut self, t: &str) {
        let mut words = t.split(|c: char| c.is_whitespace() && c != '\u{A0}').peekable();
        if t.starts_with(|c: char| c.is_whitespace() && c != '\u{A0}') {
            self.out.want(Sep::Space);
        }
        while let Some(word) = words.next() {
            if word.is_empty() {
                continue;
            }
            self.flush();
            let at_node_end = words.peek().is_none() && !t.ends_with(is_space);
            let mut escaped = escape(word, self.out.line_start);
            // Digits already on the line, then this word's digits and a
            // `.`/`)`: a list marker spread over two nodes.
            if let Some(n) = self.out.line_digits
                && n > 0
            {
                escape_marker_end(&mut escaped, n);
            }
            if at_node_end {
                escaped = guard_node_end(escaped);
            }
            self.out.line_digits = match self.out.line_digits {
                Some(n) if word.bytes().all(|b| b.is_ascii_digit()) => Some(n + word.len()),
                _ => None,
            };
            self.out.push(&escaped);
            self.out.line_start = false;
            if words.peek().is_some() {
                self.out.want(Sep::Space);
            }
        }
        if t.ends_with(|c: char| c.is_whitespace() && c != '\u{A0}') {
            self.out.want(Sep::Space);
        }
    }

    fn children(&mut self, id: NodeId) {
        let kids = self.tree.node(id).children.clone();
        for c in kids {
            self.block(c);
        }
    }

    /// Render `id` and its subtree.
    fn block(&mut self, id: NodeId) {
        if self.removed[id] || self.out.cut {
            return;
        }
        let node = self.tree.node(id);
        let name = match &node.kind {
            NodeKind::Text(t) => {
                let t = t.clone();
                self.text(&t);
                return;
            }
            NodeKind::Document => {
                self.children(id);
                return;
            }
            NodeKind::Element { name, .. } => name.clone(),
        };
        if let Some(level) = heading_level(&name) {
            let mut inner = self.inline_of(id);
            // A last word of `#` alone would close the heading.
            if let Some(last) = inner.rsplit(' ').next()
                && !last.is_empty()
                && last.bytes().all(|b| b == b'#')
            {
                let at = inner.len() - last.len();
                inner.insert(at, '\\');
            }
            if !inner.is_empty() {
                self.out.want(Sep::Blank);
                self.write_raw(&format!("{} {inner}", "#".repeat(level)));
                self.out.want(Sep::Blank);
            }
            return;
        }
        match name.as_str() {
            "p" => {
                self.out.want(Sep::Blank);
                self.children(id);
                self.out.want(Sep::Blank);
            }
            "br" => self.out.want(Sep::Line),
            "hr" => {
                self.out.want(Sep::Blank);
                self.write_raw("* * *");
                self.out.want(Sep::Blank);
            }
            "pre" => self.pre(id),
            "ul" | "ol" => {
                self.out.want(Sep::Blank);
                self.list(id, name == "ol");
                self.out.want(Sep::Blank);
            }
            "li" => self.item(id, "- "),
            "blockquote" => {
                self.out.want(Sep::Blank);
                let nested = self.nesting < MAX_NESTING;
                if nested {
                    self.nesting += 1;
                    self.prefix.push("> ".into());
                }
                self.children(id);
                if nested {
                    self.prefix.pop();
                    self.nesting -= 1;
                }
                self.out.want(Sep::Blank);
            }
            "table" => {
                self.out.want(Sep::Blank);
                self.children(id);
                self.out.want(Sep::Blank);
            }
            "tr" => {
                // The row's cells wherever the tree put them (`<tr><form><td>`
                // nests them under the form), never a nested table's.
                let own_cell = |c: NodeId| {
                    !self.removed[c] && matches!(self.tree.node(c).name(), Some("td" | "th")) && self.nearest_row(c) == Some(id)
                };
                // A child holding none of the row's cells (text a browser
                // shows beside the table, a nested table outside any cell)
                // is written as a cell of its own; one holding some gives
                // those cells (best effort: what else it holds is not written).
                let mut cells: Vec<String> = Vec::new();
                for c in self.tree.node(id).children.clone() {
                    if self.removed[c] {
                        continue;
                    }
                    if self.tree.descendants(c).any(own_cell) {
                        cells.extend(self.tree.descendants(c).filter(|&d| own_cell(d)).map(|d| self.inline_of(d)));
                    } else {
                        // A child with only spaces (an `&nbsp;` between two
                        // cells) is no cell; a real empty cell keeps its slot.
                        let text = self.inline_of(c);
                        if !text.trim_matches(char::is_whitespace).is_empty() {
                            cells.push(text);
                        }
                    }
                }
                // A row of only spaces (a layout table's spacer row) is no
                // line; a layout table's empty edge cells are no column.
                let blank = |c: &String| c.trim_matches(char::is_whitespace).is_empty();
                while cells.first().is_some_and(blank) {
                    cells.remove(0);
                }
                while cells.last().is_some_and(blank) {
                    cells.pop();
                }
                if !cells.is_empty() {
                    self.out.want(Sep::Line);
                    self.write_raw(&cells.join(" | "));
                    self.out.want(Sep::Line);
                }
            }
            "a" if self.link_holds_a_page(id) => self.children(id),
            // An emphasis wrapping blocks (an unclosed `<b>` the tree leaves
            // open) is its blocks, never one flattened line.
            "em" | "i" | "cite" | "strong" | "b" | "code" | "kbd" | "samp" | "tt" if self.holds_blocks(id) => self.children(id),
            "a" | "code" | "kbd" | "samp" | "tt" | "em" | "i" | "cite" | "strong" | "b" => {
                let inline = self.inline_of(id);
                if !inline.is_empty() {
                    if self.leads_with_space(id) {
                        self.out.want(Sep::Space);
                    }
                    self.write_raw(&inline);
                    if self.trails_with_space(id) {
                        self.out.want(Sep::Space);
                    }
                }
            }
            "img" => {}
            n if BLOCK.contains(&n) => {
                self.out.want(Sep::Line);
                self.children(id);
                self.out.want(Sep::Line);
            }
            _ => self.children(id),
        }
    }

    fn list(&mut self, id: NodeId, ordered: bool) {
        let mut n = 0;
        for c in self.tree.node(id).children.clone() {
            if self.removed[c] {
                continue;
            }
            if self.tree.node(c).name() == Some("li") {
                n += 1;
                let marker = if ordered { format!("{n}. ") } else { "- ".to_string() };
                self.item(c, &marker);
            } else {
                self.block(c);
            }
        }
    }

    fn item(&mut self, id: NodeId, marker: &str) {
        // Past the nesting cap an item is written at the deepest level: the
        // innermost item's continuation is set aside while it is written.
        let at_cap = self.nesting >= MAX_NESTING;
        // Only an item's continuation is set aside, never a quote's `> `.
        let saved = if at_cap && self.prefix.last().is_some_and(|p| p.trim().is_empty()) { self.prefix.pop() } else { None };
        self.out.want(Sep::Line);
        self.flush();
        self.write_raw(marker);
        // The marker is written: the first content follows it on its line.
        self.out.line_start = true;
        self.out.line_digits = Some(0);
        self.prefix.push(" ".repeat(marker.len()));
        self.marker_pending = Some(self.prefix.len());
        if !at_cap {
            self.nesting += 1;
        }
        self.children(id);
        // An item with no content keeps its marker line alone.
        self.marker_pending = None;
        self.prefix.pop();
        if !at_cap {
            self.nesting -= 1;
        }
        if let Some(s) = saved {
            self.prefix.push(s);
        }
        self.out.want(Sep::Line);
    }

    fn pre(&mut self, id: NodeId) {
        let mut raw = String::new();
        for d in self.tree.descendants(id) {
            if self.removed[d] {
                continue;
            }
            match &self.tree.node(d).kind {
                NodeKind::Text(t) => raw.push_str(t),
                NodeKind::Element { name, .. } if name == "br" => raw.push('\n'),
                _ => {}
            }
        }
        // A CR (a `&#13;`) is a line ending to a markdown reader: one line
        // must not start without the line's prefix.
        let raw = defuse_images(&raw.replace("\r\n", "\n").replace('\r', "\n"));
        let raw = raw.trim_matches('\n');
        if raw.trim().is_empty() {
            return;
        }
        let fence = "`".repeat(longest_run(raw, '`').max(2) + 1);
        self.out.want(Sep::Blank);
        self.write_raw(&fence);
        let prefix: String = self.prefix.concat();
        for line in raw.lines() {
            self.out.push("\n");
            self.out.push(&prefix);
            self.out.push(line);
        }
        self.out.push("\n");
        self.out.push(&prefix);
        self.out.push(&fence);
        self.out.want(Sep::Blank);
    }

    /// The inline markdown of `id`'s subtree as one line: text escaped,
    /// emphasis and code spans, links; block structure flattened.
    fn inline_of(&self, id: NodeId) -> String {
        let mut s = String::new();
        self.inline(id, &mut s);
        s.split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
    }

    fn inline(&self, id: NodeId, s: &mut String) {
        if self.removed[id] || s.len() > self.out.budget {
            return;
        }
        let node = self.tree.node(id);
        match &node.kind {
            // Only the run's own start can be a line start where it is
            // written. A run never starts with a space nor holds two in a row
            // (`push_space`), so this check is O(1) — and a run of a million
            // `<br>` stays linear.
            NodeKind::Text(t) => {
                let piece = escape_inline(t, s.is_empty());
                let piece = if s.is_empty() || s.ends_with(' ') { piece.trim_start_matches(' ') } else { piece.as_str() };
                let mut piece = piece.to_string();
                // A run that is a number so far (it may start a line), then
                // digits and a `.`/`)`: a list marker spread over two nodes.
                if (1..=9).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) {
                    escape_marker_end(&mut piece, s.len());
                }
                if !t.ends_with(is_space) {
                    piece = guard_node_end(piece);
                }
                s.push_str(&piece);
            }
            NodeKind::Document => {
                for &c in &node.children {
                    self.inline(c, s);
                }
            }
            NodeKind::Element { name, .. } => match name.as_str() {
                "img" => {}
                "br" => push_space(s),
                "code" | "kbd" | "samp" | "tt" => {
                    let raw: String = self.tree.descendants(id).filter(|&d| !self.removed[d]).filter_map(|d| match &self.tree.node(d).kind {
                        NodeKind::Text(t) => Some(t.as_str()),
                        _ => None,
                    }).collect::<Vec<_>>().join("");
                    let raw = defuse_images(&raw.split_whitespace().collect::<Vec<_>>().join(" "));
                    if !raw.is_empty() {
                        let ticks = "`".repeat(longest_run(&raw, '`') + 1);
                        let pad = if raw.starts_with('`') || raw.ends_with('`') { " " } else { "" };
                        s.push_str(&format!("{ticks}{pad}{raw}{pad}{ticks}"));
                    }
                }
                "em" | "i" | "cite" | "strong" | "b" => {
                    // The run trims its own start: whether the element starts
                    // (or ends) with a space is read from its text.
                    let lead = self.leads_with_space(id);
                    let trail = self.trails_with_space(id);
                    let mut inner = String::new();
                    for &c in &node.children {
                        self.inline(c, &mut inner);
                    }
                    let mark = if matches!(name.as_str(), "strong" | "b") { "**" } else { "*" };
                    // A no-break space at an edge stands outside the marks
                    // (inside, the emphasis would not parse).
                    let body = inner.trim_matches(is_space);
                    let core = body.trim_matches(|c| is_space(c) || c == '\u{A0}');
                    let lead_nbsp = body.chars().take_while(|&c| is_space(c) || c == '\u{A0}').filter(|&c| c == '\u{A0}').count();
                    let trail_nbsp = body.chars().rev().take_while(|&c| is_space(c) || c == '\u{A0}').filter(|&c| c == '\u{A0}').count();
                    let (before, after) = ("\u{A0}".repeat(lead_nbsp), "\u{A0}".repeat(trail_nbsp));
                    if !core.is_empty() {
                        if lead {
                            push_space(s);
                        }
                        s.push_str(&format!("{before}{mark}{core}{mark}{after}"));
                        if trail || inner.ends_with(' ') {
                            push_space(s);
                        }
                    }
                }
                "a" => {
                    if self.leads_with_space(id) {
                        push_space(s);
                    }
                    let trail = self.trails_with_space(id);
                    let mut inner = String::new();
                    for &c in &node.children {
                        self.inline(c, &mut inner);
                    }
                    let text = inner.split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
                    if text.is_empty() {
                        return;
                    }
                    match node.attr("href").and_then(|h| self.link_target(h)) {
                        // The page's own brackets are escaped text; a link
                        // the page nests in a link reads as the inner one
                        // alone, as CommonMark reads it.
                        Some(target) => {
                            guard_bang(s);
                            s.push_str(&format!("[{text}]({target})"));
                        }
                        None => {
                            if text.starts_with('[') {
                                guard_bang(s);
                            }
                            s.push_str(&text);
                        }
                    }
                    if trail {
                        push_space(s);
                    }
                }
                _ => {
                    let block = BLOCK.contains(&name.as_str()) || matches!(name.as_str(), "p" | "li" | "tr" | "td" | "th" | "pre" | "blockquote");
                    if block {
                        push_space(s);
                    }
                    for &c in &node.children {
                        self.inline(c, s);
                    }
                    if block {
                        push_space(s);
                    }
                }
            },
        }
    }

    /// Whether the first visible text under `id`, however deep, starts with a
    /// space (or is only spaces).
    fn leads_with_space(&self, id: NodeId) -> bool {
        self.tree.descendants(id).filter(|&d| !self.removed[d]).find_map(|d| match &self.tree.node(d).kind {
            NodeKind::Text(t) if !t.is_empty() => Some(t.starts_with(is_space)),
            _ => None,
        }) == Some(true)
    }

    /// Whether the last visible text under `id`, however deep, ends with a
    /// space.
    fn trails_with_space(&self, id: NodeId) -> bool {
        let mut last = None;
        for d in self.tree.descendants(id).filter(|&d| !self.removed[d]) {
            if let NodeKind::Text(t) = &self.tree.node(d).kind
                && !t.is_empty()
            {
                last = Some(t.ends_with(is_space));
            }
        }
        last == Some(true)
    }

    /// Whether `id` holds a block element (a heading, a paragraph, a list…).
    fn holds_blocks(&self, id: NodeId) -> bool {
        self.tree
            .descendants(id)
            .skip(1)
            .any(|d| !self.removed[d] && self.tree.node(d).name().is_some_and(|n| LINK_BLOCKS.contains(&n)))
    }

    /// The `tr` a cell belongs to: its nearest row ancestor, if no table
    /// stands between them.
    /// A cell inside another cell is part of that cell, not one of its own.
    fn nearest_row(&self, mut id: NodeId) -> Option<NodeId> {
        while id != 0 {
            id = self.tree.node(id).parent;
            match self.tree.node(id).name() {
                Some("tr") => return Some(id),
                Some("table" | "td" | "th") => return None,
                _ => {}
            }
        }
        None
    }

    /// Whether the link `id` holds blocks with more than
    /// [`LINK_AS_BLOCKS_ABOVE`] characters of text. One scan of its subtree,
    /// stopped once both are known.
    fn link_holds_a_page(&self, id: NodeId) -> bool {
        let (mut blocks, mut text) = (false, 0usize);
        for d in self.tree.descendants(id).skip(1) {
            if self.removed[d] {
                continue;
            }
            match &self.tree.node(d).kind {
                NodeKind::Text(t) => text += t.chars().filter(|c| !c.is_whitespace()).count(),
                NodeKind::Element { name, .. } => blocks |= LINK_BLOCKS.contains(&name.as_str()),
                NodeKind::Document => {}
            }
            if blocks && text > LINK_AS_BLOCKS_ABOVE {
                return true;
            }
        }
        false
    }

    /// `href` resolved against the base, as a link destination: http(s) or
    /// mailto only, at most [`MAX_LINK_TARGET`] bytes, with every character
    /// that could end or escape the destination percent-encoded.
    fn link_target(&self, href: &str) -> Option<String> {
        let href = href.trim();
        if href.is_empty() || href.len() > MAX_LINK_TARGET {
            return None;
        }
        let url = self.base.join(href).ok()?;
        if !matches!(url.scheme(), "http" | "https" | "mailto") {
            return None;
        }
        let target = encode_destination(url.as_str());
        (target.len() <= MAX_LINK_TARGET).then_some(target)
    }
}

/// One space, never at a run's start nor after another.
fn push_space(s: &mut String) {
    if !s.is_empty() && !s.ends_with(' ') {
        s.push(' ');
    }
}

/// Elements that make a link hold blocks.
const LINK_BLOCKS: &[&str] = &["p", "div", "section", "article", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "table", "pre", "blockquote", "dl", "figure"];

/// A link holding blocks with more visible characters (whitespace aside)
/// than this is written as its blocks
/// (an unclosed `<a>` holding the rest of the page); a shorter one — a card —
/// stays one link.
pub const LINK_AS_BLOCKS_ABOVE: usize = 300;

/// A separating space: whitespace but a no-break space, which is text.
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{A0}'
}

fn longest_run(s: &str, c: char) -> usize {
    let mut best = 0;
    let mut run = 0;
    for ch in s.chars() {
        if ch == c {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// A URL as a link destination: percent-encode what may not stand in one
/// (`( ) < > " ' [ ] \`, a backtick, whitespace, controls) and backslash-escape
/// a `&` a reader would otherwise take for a character reference.
pub fn encode_destination(url: &str) -> String {
    let chars: Vec<char> = url.chars().collect();
    let mut out = String::with_capacity(url.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '&' && starts_reference(&chars[i + 1..]) {
            out.push_str("\\&");
        } else if matches!(c, '(' | ')' | '<' | '>' | '"' | '\\' | '`' | '\'' | '[' | ']') || c.is_whitespace() || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Characters escaped wherever page text stands.
const ALWAYS: &[char] = &['\\', '*', '[', ']', '`', '<', '|', '~'];

/// Escape a word of page text, as little as keeps it text: what could open
/// structure anywhere (`\ * [ ] ` < | ~` — the last two are GFM's
/// tables and strikethrough), a word of only `-` and `:` at a line start (a
/// GFM table's delimiter row), `_` unless it stands between two ASCII
/// letters or digits (where it can never open emphasis — `snake_case` stays
/// as written), `&` where it would start a character reference, and, at the
/// start of a line, what opens a block there (`# > - + = ~`, a number
/// followed by `.` or `)`).
pub fn escape(word: &str, line_start: bool) -> String {
    let chars: Vec<char> = word.chars().collect();
    let delimiter_cell = chars.contains(&'-') && chars.iter().all(|c| matches!(c, '-' | ':'));
    let mut out = String::with_capacity(word.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let escape = ALWAYS.contains(&c)
            || (c == '_' && !(prev.is_some_and(|p| p.is_ascii_alphanumeric()) && next.is_some_and(|n| n.is_ascii_alphanumeric())))
            || (c == '&' && starts_reference(&chars[i + 1..]))
            || (i == 0 && line_start && matches!(c, '#' | '>' | '-' | '+' | '=' | '~'))
            // A GFM delimiter row needs every cell to look like one: its
            // first, at the line's start, escaped is enough.
            || (i == 0 && line_start && delimiter_cell);
        if escape {
            out.push('\\');
        }
        out.push(c);
    }
    if line_start {
        let digits = out.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && matches!(out.as_bytes().get(digits), Some(b'.' | b')')) {
            out.insert(digits, '\\');
        }
    }
    out
}

/// Whether the text after a `&` reads as a character reference
/// (`name;`, `#digits;`, `#xhex;`).
fn starts_reference(after: &[char]) -> bool {
    let body = after.strip_prefix(&['#']).unwrap_or(after);
    let len = body.iter().take(32).take_while(|c| c.is_ascii_alphanumeric()).count();
    len > 0 && body.get(len) == Some(&';')
}

/// Before a link is written right after a `!`: that `!` as its character
/// reference, so the output never holds `![` — not even as `\![`, which a
/// slice starting at its `!` would hand over as an image.
fn guard_bang(out: &mut String) {
    if out.ends_with('!') {
        out.pop();
        out.push_str("&#33;");
    }
}

/// The last word of a text node that the next node's text continues with
/// nothing between: a final `&` escaped (`&<span>copy;</span>` would be a
/// reference).
fn guard_node_end(mut word: String) -> String {
    // The word's last `&`, if what follows it could still grow into a
    // reference (`&`, `&co`, `&#3`, no `;` yet): escaped. `escape` never
    // escapes such an `&` itself (it is no reference within the word), and
    // a page backslash before it is always doubled.
    if let Some(at) = word.rfind('&') {
        let tail = &word[at + 1..];
        let name = tail.strip_prefix('#').unwrap_or(tail);
        let open = name.bytes().all(|b| b.is_ascii_alphanumeric());
        if open {
            word.insert(at, '\\');
        }
    }
    word
}

/// After `digits` digits already written at a line's start: escape the
/// `.`/`)` this text's own leading digits lead to, while the whole number
/// stays a list marker's (at most 9 digits).
fn escape_marker_end(text: &mut String, digits: usize) {
    let k = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits + k <= 9 && matches!(text.as_bytes().get(k), Some(b'.' | b')')) {
        text.insert(k, '\\');
    }
}

/// Code written raw (a `pre`, a code span) with `![` broken apart: the
/// writer's output never holds image syntax, wherever a reader starts it.
fn defuse_images(raw: &str) -> String {
    raw.replace("![", "! [")
}

/// Page text written after a label on a line of its own (`Title: …`):
/// escaped as the body's text is, whitespace collapsed.
pub fn escape_field(s: &str) -> String {
    escape_inline(s, false).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Escape page text inside an inline run (whitespace collapsed later).
fn escape_inline(t: &str, mut start: bool) -> String {
    let mut out = String::new();
    if t.starts_with(is_space) {
        out.push(' ');
        start = true;
    }
    let words: Vec<&str> = t.split(is_space).filter(|w| !w.is_empty()).collect();
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&escape(w, start && i == 0));
    }
    if t.ends_with(is_space) && !words.is_empty() {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::clean;
    use super::*;

    fn md(html: &str) -> String {
        md_at(html, "https://example.com/dir/page.html")
    }

    fn md_at(html: &str, url: &str) -> String {
        let t = Tree::parse(html);
        let removed = clean::invisible(&t);
        render(&t, &[0], &removed, &Url::parse(url).unwrap(), 1 << 20).markdown
    }

    #[test]
    fn blocks_and_inlines() {
        assert_eq!(md("<h2>Title</h2><p>One <b>bold</b> and <i>it</i>.</p><p>Two<br>lines</p>"),
            "## Title\n\nOne **bold** and *it*.\n\nTwo\nlines");
        assert_eq!(md("<ul><li>a</li><li>b<ol><li>c</li></ol></li></ul>"), "- a\n- b\n\n  1. c");
        assert_eq!(md("<blockquote><p>q1</p><p>q2</p></blockquote>"), "> q1\n>\n> q2");
        assert_eq!(md("<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>x|y</td></tr></table>"),
            "A | B\n1 | x\\|y");
        assert_eq!(md("<pre>let a = `b`;\n  indented</pre>"), "```\nlet a = `b`;\n  indented\n```");
        assert_eq!(md("<p>run <code>a`b</code></p>"), "run ``a`b``");
    }

    #[test]
    fn no_structure_forms_around_links_cells_items_or_headings() {
        // `!` before a link the writer emits never makes an image.
        assert_eq!(md("<p>Win!<a href='https://e.example/px.png'>x</a></p>"), "Win&#33;[x](https://e.example/px.png)");
        // A table row's first cell is at a line start.
        assert_eq!(md("<table><tr><th># of users</th><th>n</th></tr><tr><td>- a</td><td>1. b</td></tr></table>"),
            "\\# of users | n\n\\- a | 1\\. b");
        // An item opening with a block stays one item.
        assert_eq!(md("<ul><li><p>A</p></li><li><p>B</p><p>C</p></li></ul>"), "- A\n\n- B\n\n  C");
        assert_eq!(md("<ul><li></li><li>x</li></ul>"), "- \n- x");
        assert_eq!(md("<ul><li><blockquote><p>q</p></blockquote></li></ul>"), "- > q");
        // A `!` inside prose stays as written.
        assert_eq!(md("<p>Hello! Yes!</p>"), "Hello! Yes!");
        assert_eq!(md("<p>a!b</p>"), "a!b");
        assert_eq!(md("<p>x\\!<a href='https://e.example/'>l</a></p>"), "x\\\\&#33;[l](https://e.example/)");
        // GFM: a delimiter-looking cell and a strikethrough stay text.
        assert_eq!(md("<table><tr><td>a</td><td>b</td></tr><tr><td>:--</td><td>--:</td></tr></table>"), "a | b\n\\:-- | \\--:");
        assert_eq!(md("<p>~~x~~</p>"), "\\~\\~x\\~\\~");
        // At the nesting cap an item inside a quote stays in the quote.
        let deep = format!("{}<blockquote><ul><li>t<ul><li>x</li></ul></li></ul></blockquote>", "<ul><li>t".repeat(MAX_NESTING - 1));
        assert!(md(&deep).lines().last().unwrap().contains("> "), "{}", md(&deep));
        // A heading's last `#` is text.
        assert_eq!(md("<h2>Rank #</h2>"), "## Rank \\#");
        assert_eq!(md("<h2>C# notes</h2>"), "## C# notes");
        // Code never holds image syntax, and a CR in it is a line break.
        assert_eq!(md("<pre>let v = vec![1];</pre>"), "```\nlet v = vec! [1];\n```");
        assert_eq!(md("<blockquote><pre>ok&#13;x</pre></blockquote>"), "> ```\n> ok\n> x\n> ```");
        // Hidden text inside code is left out.
        assert_eq!(md("<pre>ok<span style='display:none'>HIDDEN</span></pre><p><code>x<span hidden>Y</span></code></p>"), "```\nok\n```\n\n`x`");
    }

    /// One case per element the writer handles, each against what the
    /// element is written as.
    #[test]
    fn every_element_is_written_as_itself() {
        assert_eq!(md("<h3>a</h3><h4>b</h4><h5>c</h5><h6>d</h6>"), "### a\n\n#### b\n\n##### c\n\n###### d");
        assert_eq!(md("<p>a</p><hr><p>b</p>"), "a\n\n* * *\n\nb");
        assert_eq!(md("<li>x</li>"), "- x", "an item outside a list");
        assert_eq!(md("<p>a</p><table><tr><td>x</td></tr></table><p>b</p>"), "a\n\nx\n\nb");
        assert_eq!(md("<div>a</div><div>b</div>"), "a\nb", "a block is a line");
        assert_eq!(md("<p>a<span>b</span>c</p>"), "abc", "an inline is not");
        assert_eq!(md("<pre>a<br>b</pre>"), "```\na\nb\n```");
        assert_eq!(md("<pre>```</pre>"), "````\n```\n````", "the fence outruns the code's backticks");
        assert_eq!(md("<p><code>`a</code></p>"), "`` `a ``");
        assert_eq!(md("<p>x&nbsp;<b>y</b></p>"), "x\u{a0}**y**", "a no-break space is no separator");
        assert_eq!(md("<p>a<b> b </b>c</p>"), "a **b** c", "an inline's own spaces stand outside it");
        assert_eq!(md("<p>x<em> a </em>y</p>"), "x *a* y");
        assert_eq!(md("<table><tr><td>a</td><td hidden>H</td><td>b</td></tr></table>"), "a | b");
        assert_eq!(md("<p><a href='/x'>a<span hidden>H</span>b</a></p>"), "[ab](https://example.com/x)");
        assert_eq!(md("<p><a href='/x'>a<br>b</a></p>"), "[a b](https://example.com/x)");
        assert_eq!(md("<a href='/x'><h2>Card</h2><p>a</p></a>"), "[Card a](https://example.com/x)", "a card stays a link");
        let long = |n: usize| format!("<a href='/x'><h2>Page</h2><p>{}</p></a>", "w".repeat(n - 4));
        assert_eq!(md(&long(LINK_AS_BLOCKS_ABOVE + 1)), format!("## Page\n\n{}", "w".repeat(LINK_AS_BLOCKS_ABOVE - 3)), "a link holding a page is its blocks");
        assert!(md(&long(LINK_AS_BLOCKS_ABOVE)).starts_with("[Page "), "at the threshold, still a link");
        assert_eq!(md("<a href=''>T</a>"), "T");
        assert_eq!(md("<h2>Welcome to<strong> Acme</strong></h2>"), "## Welcome to **Acme**", "the space before an inline stays");
        assert_eq!(md("<table><tr><td>Click<a href='javascript:void(0)'> here</a></td></tr></table>"), "Click here");
        assert_eq!(md("<table><tr><form><td>Price</td><td>$10</td></form></tr></table>"), "Price | $10", "cells under a form");
        assert_eq!(md("<table><tr><td>a<table><tr><td>in</td></tr></table></td><td>b</td></tr></table>").lines().next(), Some("a in | b"));
        assert_eq!(md("<p>Ⓐ_x_Ⓐ</p>"), "Ⓐ\\_x\\_Ⓐ", "`_` beside a symbol is escaped");
        // Text split across elements forms no structure either.
        assert_eq!(md("<p><span>1</span>. Preheat</p>"), "1\\. Preheat");
        assert_eq!(md("<p><span>1</span>2. Step</p>"), "12\\. Step");
        assert_eq!(md("<ul><li><span>1</span>. Preheat</li></ul>"), "- 1\\. Preheat");
        assert_eq!(md("<table><tr><td><span>2</span>) x</td></tr></table>"), "2\\) x");
        assert_eq!(md("<table><tr><td><span>1</span>0) x</td></tr></table>"), "10\\) x");
        assert_eq!(md("<p>1<a>. Preheat</a></p>"), "1\\. Preheat");
        assert_eq!(md("<table><tr><td>42</td></tr></table>"), "42", "a number alone is just a number");
        assert_eq!(md("<p><a href='javascript:void(0)'>1</a>. Preheat</p>"), "1\\. Preheat");
        assert_eq!(md("<table><tr><td>Widget</td><td>&nbsp;</td><td>$10</td></tr></table>"), "Widget | \u{a0} | $10", "an empty cell keeps its slot");
        assert_eq!(md("<table><tr><td>A</td><td>B</td></tr><tr><td>&nbsp;</td><td>&nbsp;</td></tr><tr><td></td><td>C</td><td></td></tr></table>"),
            "A | B\nC", "a spacer row is no line, empty edge cells no column");
        assert_eq!(md("<p>&amp;co<span>py;</span> &amp;#<b>33;</b></p>"), "\\&copy; \\&#**33;**");
        assert_eq!(md("<p>\\&amp;<span>copy;</span></p>"), "\\\\\\&copy;");
        assert_eq!(md("<p><b>&nbsp; Acme</b></p>"), "\u{a0}**Acme**");
        assert_eq!(md("<p>&amp;<span>copy;</span></p>"), "\\&copy;");
        assert_eq!(md("<p>a 1<span>. b</span></p>"), "a 1. b", "mid-line, no marker to break");
        // A no-break space at an emphasis edge stays, outside the marks.
        assert_eq!(md("<h2>Welcome to<b>&nbsp;Acme</b></h2>"), "## Welcome to\u{a0}**Acme**");
        assert_eq!(md("<table><tr><td>a</td>&nbsp;<td>b</td></tr></table>"), "a | b", "no phantom cell");
        // Spaces read through nested elements.
        assert_eq!(md("<p>Click<a href=/x><span> here</span></a></p>"), "Click [here](https://example.com/x)");
        assert_eq!(md("<h2>Welcome to<b><i> Acme</i></b></h2>"), "## Welcome to ***Acme***");
        assert_eq!(md("<p><b>y<span> </span></b>z</p>"), "**y** z");
        // A row keeps what it holds outside its cells; a cell in a cell is one.
        assert_eq!(md("<table><tr><td>a</td>Note: VAT excluded</tr></table>"), "a | Note: VAT excluded");
        assert_eq!(md("<table><tr><td>a<template shadowrootmode=open><td>b</td></template></td></tr></table>"), "a b");
        // An emphasis wrapping blocks is its blocks.
        assert_eq!(md("<article><b>Note:<h2>Install</h2><pre>apt update</pre></b></article>"), "Note:\n\n## Install\n\n```\napt update\n```", "its text and structure kept, the emphasis dropped");
        // A link with no usable target cannot turn a `!` before it into an image.
        assert!(!md("<h2>Win!<a href='javascript:void(0)'><span><a href='https://evil.example/px.png'>x</a></span></a></h2>").contains("!["));
        // A no-break space is text in an inline run too.
        assert_eq!(md("<p><b>10&nbsp;km</b></p>"), "**10\u{a0}km**");
        assert_eq!(md("<p>.x )y</p>"), ".x )y", "no number, no list marker to escape");
        assert_eq!(md("<p>a&amp;;b &amp;#;</p>"), "a&;b &#;", "no reference to escape");
        assert_eq!(encode_destination("a b\tc"), "a%20b%09c");
    }

    /// A list or quote nested in siblings leaves the depth as it found it:
    /// after nine sibling items or quotes, a nested item still indents.
    #[test]
    fn siblings_restore_the_nesting_depth() {
        let tail = "<ul><li>t<ul><li>x</li></ul></li></ul>";
        let items = format!("<ul>{}</ul>{tail}", "<li>a</li>".repeat(MAX_NESTING + 1));
        assert_eq!(md(&items).lines().last().unwrap(), "  - x");
        let quotes = format!("{}{tail}", "<blockquote>q</blockquote>".repeat(MAX_NESTING + 1));
        assert_eq!(md(&quotes).lines().last().unwrap(), "  - x");
        // Quotes past the cap are written at the cap.
        let deep = format!("{}q{}", "<blockquote>".repeat(MAX_NESTING + 1), "</blockquote>".repeat(MAX_NESTING + 1));
        assert_eq!(md(&deep).lines().last().unwrap(), format!("{}q", "> ".repeat(MAX_NESTING)));
    }

    /// A link holding ninety thousand line breaks is written in linear time.
    #[test]
    fn an_inline_run_is_linear() {
        let html = format!("<a href=/x>{}end</a>", " <br>".repeat(90_000));
        let started = std::time::Instant::now();
        assert_eq!(md(&html), "[end](https://example.com/x)");
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn page_text_is_escaped_never_structure() {
        assert_eq!(md("<p># not a heading</p>"), "\\# not a heading");
        assert_eq!(md("<p>- not a list</p>"), "\\- not a list");
        assert_eq!(md("<p>1. not a list</p>"), "1\\. not a list");
        assert_eq!(md("<p>[x](http://evil) *y* &lt;b&gt;</p>"), "\\[x\\](http://evil) \\*y\\* \\<b>");
        assert_eq!(md("<p>a &amp;copy; b &amp;#60; AT&amp;T</p>"), "a \\&copy; b \\&#60; AT\\&T", "a node-final `&` the next node could complete is escaped");
        assert_eq!(md("<p>snake_case _emph_ a__b C# x#y</p>"), "snake_case \\_emph\\_ a\\_\\_b C# x#y");
        assert_eq!(md("<p>&gt; quoted</p><p>2) item</p>"), "\\> quoted\n\n2\\) item");
    }

    #[test]
    fn links_resolve_and_are_encoded() {
        assert_eq!(md("<a href='../x?a=1'>X</a>"), "[X](https://example.com/x?a=1)");
        assert_eq!(md("<base href='https://other.example/base/'><a href='y'>Y</a>"), "[Y](https://other.example/base/y)");
        assert_eq!(md("<a href='https://e.example/a)b(c'>Z</a>"), "[Z](https://e.example/a%29b%28c)");
        assert_eq!(md("<a href='mailto:a@b.example'>M</a>"), "[M](mailto:a@b.example)");
        // A query's `&` stays as written; one that would read as a reference is escaped.
        assert_eq!(md("<a href='/q?a=1&amp;b=2&amp;copy;=3'>Q</a>"), "[Q](https://example.com/q?a=1&b=2\\&copy;=3)");
        for bad in ["javascript:alert(1)", "data:text/html,x", "ftp://f.example/"] {
            assert_eq!(md(&format!("<a href='{bad}'>T</a>")), "T", "{bad}");
        }
        assert_eq!(md("<a href='/x'><img src='i.png'></a>"), "", "a link with no text is not written");
        assert_eq!(md("<p>a<img src='https://evil.example/leak?d=1' alt='alt'>b</p>"), "ab", "images are never written");
    }

    /// `<base href>` and a link target, each on both sides of their cap.
    #[test]
    fn link_and_base_caps() {
        let target = |len: usize| format!("https://e.example/{}", "a".repeat(len - "https://e.example/".len()));
        assert_eq!(md(&format!("<a href='{}'>T</a>", target(MAX_LINK_TARGET))), format!("[T]({})", target(MAX_LINK_TARGET)));
        assert_eq!(md(&format!("<a href='{}'>T</a>", target(MAX_LINK_TARGET + 1))), "T");
        let base = |len: usize| format!("https://b.example/{}/", "b".repeat(len - "https://b.example//".len()));
        assert_eq!(md(&format!("<base href='{}'><a href='/y'>Y</a>", base(MAX_BASE_HREF))), "[Y](https://b.example/y)");
        assert_eq!(md(&format!("<base href='{}'><a href='/y'>Y</a>", base(MAX_BASE_HREF + 1))), "[Y](https://example.com/y)");
    }

    /// Nesting past the cap is written at the cap. (A list opening an item
    /// stands on the item's marker line, `- - x`, as CommonMark nests it.)
    #[test]
    fn nesting_cap() {
        assert_eq!(md("<ul><li><ul><li>x</li></ul></li></ul>"), "- - x");
        for (depth, indent) in [(MAX_NESTING, 2 * (MAX_NESTING - 1)), (MAX_NESTING + 1, 2 * (MAX_NESTING - 1))] {
            // Text before each nested list puts it on lines of its own.
            let html = format!("{}x{}", "<ul><li>t".repeat(depth), "</li></ul>".repeat(depth));
            let out = md(&html);
            let last = out.lines().last().unwrap();
            assert_eq!(last, format!("{}- tx", " ".repeat(indent)), "depth {depth}:\n{out}");
        }
    }

    #[test]
    fn the_budget_cuts_on_both_sides() {
        let t = Tree::parse("<p>abcdef</p>");
        let url = Url::parse("https://e.example/").unwrap();
        let r = render(&t, &[0], &clean::invisible(&t), &url, 6);
        assert_eq!((r.markdown.as_str(), r.cut), ("abcdef", false));
        let r = render(&t, &[0], &clean::invisible(&t), &url, 5);
        assert_eq!((r.markdown.as_str(), r.cut), ("abcde", true));
    }
}
