//! A list a server answers in pages, read to its end.
//!
//! A server may answer `tools/list`, `prompts/list`, `resources/list` and
//! `resources/templates/list` with part of the list and a `nextCursor` naming
//! the rest (MCP § Pagination). The gateway joins several servers' lists into
//! one, so it reads each of them whole and gives its own client no cursor.
//!
//! The number of pages, their size and the time they take are the server's
//! choice, so each is bounded. INVARIANT: a list that was not read to its end
//! keeps the `nextCursor` it stopped at, and only such a list has one.

use std::collections::HashSet;

use serde_json::Value;

/// Pages read of one list.
pub const MAX_LIST_PAGES: usize = 100;

/// The member of its result a paged method's list is in; `None` for a method
/// that answers no pages.
pub fn list_key(method: &str) -> Option<&'static str> {
    match method {
        "tools/list" => Some("tools"),
        "prompts/list" => Some("prompts"),
        "resources/list" => Some("resources"),
        "resources/templates/list" => Some("resourceTemplates"),
        _ => None,
    }
}

/// How the reading of a list ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListEnd {
    /// At the server's last page.
    Whole,
    /// At a bound of ours: asking again would stop at the same place.
    Bound(&'static str),
    /// A page did not come: asking again may read more.
    Failed(String),
}

/// Why a page did not come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageError {
    /// The server answered that it will not give it.
    Refused(String),
    /// No answer, or none that can be read.
    Failed(String),
}

/// Whether `result` was cut before the end of its list.
pub fn is_cut(result: &Value) -> bool {
    next_cursor(result).is_some()
}

/// Any string is a cursor, an empty one too: only its absence ends a list.
fn next_cursor(result: &Value) -> Option<&str> {
    result.get("nextCursor").and_then(Value::as_str)
}

/// What names an entry of the list `key`.
fn identity(key: &str, entry: &Value) -> Option<String> {
    let member = match key {
        "resources" => "uri",
        "resourceTemplates" => "uriTemplate",
        _ => "name",
    };
    entry.get(member).and_then(Value::as_str).map(str::to_string)
}

/// `first`, the result of a list method, with the entries of the pages after it.
/// `ask` sends the same request with the cursor it is given and answers the
/// page's `result`. No page is waited for past `by`, and all of them hold
/// `max_bytes`.
///
/// Some servers mean the end by an empty cursor, though the specification makes
/// it a cursor like any other. Asked for it, they start again, answer nothing
/// under the same cursor, or refuse: each of these ends the list whole.
pub async fn read_to_end<F: Future<Output = Result<Value, PageError>>>(
    key: &str,
    mut first: Value,
    by: tokio::time::Instant,
    max_bytes: u64,
    mut ask: impl FnMut(String) -> F,
) -> (Value, ListEnd) {
    let Some(mut cursor) = next_cursor(&first).map(str::to_string) else { return (first, ListEnd::Whole) };
    let mut entries = first.get_mut(key).and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default();
    let mut listed: HashSet<String> = entries.iter().filter_map(|e| identity(key, e)).collect();
    let mut held = entries.iter().map(json_bytes).sum::<u64>();
    let mut pages = 1;
    let mut asked = HashSet::new();
    let end = loop {
        if pages == MAX_LIST_PAGES {
            break ListEnd::Bound("too many pages");
        }
        if !asked.insert(cursor.clone()) {
            break ListEnd::Bound("a cursor given twice");
        }
        let mut page = match tokio::time::timeout_at(by, ask(cursor.clone())).await {
            Ok(Ok(page)) => page,
            Ok(Err(PageError::Refused(_))) if cursor.is_empty() => break ListEnd::Whole,
            Ok(Err(PageError::Refused(e) | PageError::Failed(e))) => break ListEnd::Failed(e),
            Err(_) => break ListEnd::Failed("the pages took too long".into()),
        };
        pages += 1;
        let more = page.get_mut(key).and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default();
        let nothing_again = more.is_empty() && cursor.is_empty() && next_cursor(&page) == Some("");
        let first_again = !more.is_empty() && entries.starts_with(&more);
        if nothing_again || (first_again && cursor.is_empty()) {
            break ListEnd::Whole;
        }
        // A server that does not read the cursor: what it has more is not known.
        if first_again {
            break ListEnd::Bound("the first page given twice");
        }
        // An entry on two pages is one entry: a client may refuse a name given twice.
        let more: Vec<_> = more.into_iter().filter(|e| identity(key, e).is_none_or(|id| listed.insert(id))).collect();
        held += more.iter().map(json_bytes).sum::<u64>();
        if held > max_bytes {
            break ListEnd::Bound("too large");
        }
        entries.extend(more);
        match next_cursor(&page) {
            Some(next) => cursor = next.to_string(),
            None => break ListEnd::Whole,
        }
    };
    first[key] = Value::Array(entries);
    match (&end, first.as_object_mut()) {
        (ListEnd::Whole, Some(result)) => drop(result.remove("nextCursor")),
        (_, Some(result)) => drop(result.insert("nextCursor".into(), cursor.into())),
        (_, None) => {}
    }
    (first, end)
}

/// The length of `value` as JSON, counted without writing it.
fn json_bytes(value: &Value) -> u64 {
    struct Count(u64);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len() as u64;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => u64::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::time::Duration;

    const LONG: Duration = Duration::from_secs(60);

    fn names(result: &Value) -> Vec<&str> {
        result["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect()
    }

    fn page(names: &[&str], next: Option<&str>) -> Value {
        let tools: Vec<_> = names.iter().map(|n| json!({ "name": n })).collect();
        match next {
            Some(next) => json!({ "tools": tools, "nextCursor": next }),
            None => json!({ "tools": tools }),
        }
    }

    /// Reads from `first`, answering each cursor by `answer`; also the cursors asked.
    async fn read(
        first: Value,
        max_bytes: u64,
        answer: impl Fn(&str) -> Result<Value, PageError>,
    ) -> (Value, ListEnd, Vec<String>) {
        let asked = RefCell::new(Vec::new());
        let (result, end) = read_to_end("tools", first, tokio::time::Instant::now() + LONG, max_bytes, |cursor| {
            let page = answer(&cursor);
            asked.borrow_mut().push(cursor);
            async move { page }
        })
        .await;
        (result, end, asked.into_inner())
    }

    #[tokio::test]
    async fn every_page_is_read_in_order_and_no_cursor_is_left() {
        let (list, end, asked) = read(page(&["a"], Some("2")), u64::MAX, |c| {
            Ok(if c == "2" { page(&["b", "c"], Some("3")) } else { page(&["d"], None) })
        })
        .await;
        assert_eq!((names(&list), end), (vec!["a", "b", "c", "d"], ListEnd::Whole));
        assert_eq!(asked, ["2", "3"]);
        assert!(!is_cut(&list));
    }

    #[tokio::test]
    async fn one_page_asks_for_nothing() {
        for only in [page(&["a"], None), json!({ "tools": [], "nextCursor": null }), json!({})] {
            let (list, end, asked) = read(only.clone(), 0, |_| unreachable!()).await;
            assert_eq!((list, end, asked.len()), (only, ListEnd::Whole, 0));
        }
    }

    #[tokio::test]
    async fn an_empty_page_and_an_empty_cursor_do_not_end_a_list() {
        let (list, end, _) = read(page(&["a"], Some("")), u64::MAX, |c| {
            Ok(if c.is_empty() { page(&[], Some("3")) } else { page(&["b"], None) })
        })
        .await;
        assert_eq!((names(&list), end), (vec!["a", "b"], ListEnd::Whole));
    }

    #[tokio::test]
    async fn a_list_that_starts_again_is_whole_and_read_once() {
        let (list, end, _) = read(page(&["a", "b"], Some("")), u64::MAX, |_| Ok(page(&["a", "b"], Some("")))).await;
        assert_eq!((names(&list), end), (vec!["a", "b"], ListEnd::Whole));
        assert!(!is_cut(&list));
    }

    /// The two other ways of a server that means the end by an empty cursor, for
    /// a list with entries and for an empty one.
    #[tokio::test]
    async fn an_empty_cursor_that_leads_nowhere_ends_the_list() {
        for first in [&["a"][..], &[]] {
            let nothing = |_: &str| Ok(page(&[], Some("")));
            let refused = |_: &str| Err(PageError::Refused("bad cursor".into()));
            let (list, end, asked) = read(page(first, Some("")), u64::MAX, nothing).await;
            assert_eq!((names(&list), end, asked.len(), is_cut(&list)), (first.to_vec(), ListEnd::Whole, 1, false));
            let (list, end, _) = read(page(first, Some("")), u64::MAX, refused).await;
            assert_eq!((names(&list), end, is_cut(&list)), (first.to_vec(), ListEnd::Whole, false));
            // No answer says nothing of the end.
            let (list, end, _) = read(page(first, Some("")), u64::MAX, |_| Err(PageError::Failed("down".into()))).await;
            assert_eq!((end, is_cut(&list)), (ListEnd::Failed("down".into()), true));
        }
    }

    #[tokio::test]
    async fn only_the_whole_first_page_again_is_a_repeat() {
        // One entry at the head of every page is not one, and is listed once.
        let headed = |cursor: &str| Ok(if cursor == "2" { page(&["help", "b"], Some("3")) } else { page(&["help", "c"], None) });
        let (list, end, _) = read(page(&["help", "a"], Some("2")), u64::MAX, headed).await;
        assert_eq!((names(&list), end), (vec!["help", "a", "b", "c"], ListEnd::Whole));
        // A server that ignores the cursor may have more: the list is cut, and says so.
        let ignores = |_: &str| Ok(page(&["a", "b"], Some("2")));
        let (list, end, asked) = read(page(&["a", "b"], Some("2")), u64::MAX, ignores).await;
        assert_eq!((names(&list), asked.len(), is_cut(&list)), (vec!["a", "b"], 1, true));
        assert!(matches!(end, ListEnd::Bound(_)), "{end:?}");
    }

    #[tokio::test]
    async fn a_page_that_fails_leaves_what_was_read_and_the_cursor() {
        let (list, end, _) =
            read(page(&["a"], Some("2")), u64::MAX, |c| if c == "2" { Ok(page(&["b"], Some("3"))) } else { Err(PageError::Refused("down".into())) }).await;
        assert_eq!((names(&list), end), (vec!["a", "b"], ListEnd::Failed("down".into())));
        assert_eq!(list["nextCursor"], "3");
        assert!(is_cut(&list));
    }

    #[tokio::test]
    async fn a_cursor_given_twice_stops() {
        let (list, end, asked) = read(page(&["a"], Some("2")), u64::MAX, |_| Ok(page(&["b"], Some("2")))).await;
        assert_eq!((names(&list), asked.len()), (vec!["a", "b"], 1));
        assert!(matches!(end, ListEnd::Bound(_)) && is_cut(&list), "{end:?}");
    }

    #[tokio::test]
    async fn the_pages_are_counted() {
        let last = |n: usize| {
            move |c: &str| {
                let at: usize = c.parse().unwrap();
                let next = (at < n).then(|| (at + 1).to_string());
                Ok(page(&[c], next.as_deref()))
            }
        };
        let (list, end, _) = read(page(&["1"], Some("2")), u64::MAX, last(MAX_LIST_PAGES)).await;
        assert_eq!((names(&list).len(), end), (MAX_LIST_PAGES, ListEnd::Whole));
        let (list, end, _) = read(page(&["1"], Some("2")), u64::MAX, last(MAX_LIST_PAGES + 1)).await;
        assert_eq!((names(&list).len(), end), (MAX_LIST_PAGES, ListEnd::Bound("too many pages")));
    }

    #[tokio::test]
    async fn the_bytes_are_counted_over_all_pages() {
        let each = json_bytes(&json!({ "name": "a" }));
        let two = |_: &str| Ok(page(&["b"], None));
        assert_eq!(read(page(&["a"], Some("2")), 2 * each, two).await.1, ListEnd::Whole);
        let (list, end, _) = read(page(&["a"], Some("2")), 2 * each - 1, two).await;
        assert_eq!((names(&list), end), (vec!["a"], ListEnd::Bound("too large")));
        assert_eq!(list["nextCursor"], "2");
    }

    #[tokio::test(start_paused = true)]
    async fn the_pages_share_one_time_limit() {
        let (list, end) = read_to_end("tools", page(&["a"], Some("2")), tokio::time::Instant::now() + LONG, u64::MAX, async |cursor: String| {
            tokio::time::sleep(LONG * 2 / 3).await;
            Ok(page(&[&cursor], Some(&format!("{cursor}x"))))
        })
        .await;
        assert_eq!(names(&list), ["a", "2"]);
        assert!(matches!(end, ListEnd::Failed(_)), "{end:?}");
    }
}
