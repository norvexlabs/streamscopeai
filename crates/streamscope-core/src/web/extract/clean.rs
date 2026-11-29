//! What of a page is never content: elements that do not render as text, form
//! controls, and what the page itself hides. A removed node's whole subtree
//! is left out of the markdown.

use super::tree::{NodeId, NodeKind, Tree};

/// Elements that never render as the page's text (or render only for a
/// browser without scripts, or only as controls). `form` is NOT here: some
/// sites wrap the whole body in one.
const NOT_CONTENT: &[&str] = &[
    "head", "title", "script", "style", "noscript", "template", "svg", "math", "canvas", "iframe", "object", "embed",
    "button", "select", "input", "textarea", "dialog", "noembed", "noframes", "datalist", "map",
];

/// One flag per node, set on every node of a removed subtree — so a reader
/// starting anywhere (a chosen root, a `pre`, a title) never needs to look up
/// its ancestors.
pub fn invisible(tree: &Tree) -> Vec<bool> {
    let mut removed = vec![false; tree.nodes.len()];
    for (id, node) in tree.nodes.iter().enumerate() {
        let NodeKind::Element { name, .. } = &node.kind else { continue };
        let shadow_root = name == "template" && (node.attr("shadowrootmode").is_some() || node.attr("shadowroot").is_some());
        if (NOT_CONTENT.contains(&name.as_str()) && !shadow_root) || hidden(tree, id) {
            removed[id] = true;
        }
    }
    propagate(tree, &mut removed);
    removed
}

/// Flag every descendant of a flagged node. Parents precede their children
/// in the arena, so one forward pass reaches every depth.
pub fn propagate(tree: &Tree, flags: &mut [bool]) {
    for id in 1..tree.nodes.len() {
        if flags[tree.node(id).parent] {
            flags[id] = true;
        }
    }
}

/// Whether the page hides `id` itself: `hidden`, `aria-hidden="true"`, or an
/// inline `display:none` / `visibility:hidden`.
pub fn hidden(tree: &Tree, id: NodeId) -> bool {
    match &tree.node(id).kind {
        NodeKind::Element { attrs, .. } => attrs_hide(attrs),
        _ => false,
    }
}

/// Whether these attributes hide their element (see [`hidden`]).
pub fn attrs_hide(attrs: &[(String, String)]) -> bool {
    attrs.iter().any(|(name, value)| match name.as_str() {
        "hidden" => true,
        "aria-hidden" => value.trim().eq_ignore_ascii_case("true"),
        "style" => style_hides(value),
        _ => false,
    })
}

/// Whether an inline style hides its element: a `display:none` or
/// `visibility:hidden` declaration, spacing, case and `!important` aside.
pub fn style_hides(style: &str) -> bool {
    let compact: String = style.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    compact.split(';').any(|decl| {
        let decl = decl.trim_end_matches("!important");
        decl == "display:none" || decl == "visibility:hidden"
    })
}

/// Elements that are never content — [`invisible`] removes them.
pub fn not_content(name: &str) -> bool {
    NOT_CONTENT.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The removed elements whose parent is not removed (the roots of the
    /// removed subtrees).
    fn removed_names(html: &str) -> Vec<String> {
        let t = Tree::parse(html);
        let r = invisible(&t);
        t.nodes
            .iter()
            .enumerate()
            .filter(|(i, n)| r[*i] && !r[n.parent])
            .filter_map(|(_, n)| n.name().map(String::from))
            .collect()
    }

    #[test]
    fn a_declarative_shadow_root_is_content() {
        assert!(removed_names("<x-a><template shadowrootmode=open><p>t</p></template></x-a><template><p>u</p></template>") == ["template"]);
    }

    #[test]
    fn a_removed_element_takes_its_whole_subtree() {
        let t = Tree::parse("<div hidden><p>a<b>deep</b></p></div><p>shown</p>");
        let r = invisible(&t);
        for id in t.descendants(0) {
            let text = matches!(&t.node(id).kind, NodeKind::Text(s) if s == "deep" || s == "a");
            if text {
                assert!(r[id], "a text deep in a hidden element is flagged");
            }
            if matches!(&t.node(id).kind, NodeKind::Text(s) if s == "shown") {
                assert!(!r[id], "positive control");
            }
        }
    }

    #[test]
    fn what_the_page_hides_is_removed() {
        assert_eq!(removed_names("<p hidden>a</p><p>b</p>"), ["p"]);
        assert_eq!(removed_names("<div aria-hidden=TRUE>a</div><div aria-hidden=false>b</div>"), ["div"]);
        assert_eq!(removed_names("<span style='color:red; DISPLAY : none !important'>a</span>"), ["span"]);
        assert_eq!(removed_names("<span style='visibility:hidden'>a</span>"), ["span"]);
        // Positive controls: a visible style, a display that is not none.
        assert!(removed_names("<span style='display:block'>a</span><span style='color:none'>b</span>").is_empty());
    }

    #[test]
    fn non_content_elements_are_removed_and_a_form_is_kept() {
        assert_eq!(removed_names("<form><input><button>x</button><p>body</p></form><svg></svg>"), ["input", "button", "svg"]);
    }
}
