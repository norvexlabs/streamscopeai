//! The text the judge of a tool call is sent.

/// Most characters of the user's words, and of a call.
pub const MOST_REQUEST_CHARS: usize = 3000;
const MOST_CALL_CHARS: usize = 2500;

/// What a cut writes in place of what it leaves out takes no more than this, for
/// less than a million bytes; a digit more for each ten times as many.
const MARK_CHARS: usize = 30;

/// Under this there is no room to say anything of one more message.
const LEAST_CHARS: usize = 40;

/// Between two messages of the user.
const GAP: &str = "\n\n";

/// The text of a call: what the user asked for, then the call; and whether the
/// whole call is in it.
pub(super) fn of(words: &str, tool: &str, arguments: &str) -> (String, bool) {
    let whole = format!("{tool} {arguments}");
    let call = cut(&whole, MOST_CALL_CHARS);
    (format!("USER REQUEST:\n{words}\n\nPROPOSED TOOL CALL:\n{call}"), call == whole)
}

/// The start and the end of `s`, two thirds and one, within `most` characters,
/// and between them the number of bytes left out.
fn cut(s: &str, most: usize) -> String {
    let chars = s.chars().count();
    if chars <= most {
        return s.to_string();
    }
    let kept = most.saturating_sub(MARK_CHARS);
    let head = kept * 2 / 3;
    let at = |n: usize| s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    let (from, to) = (at(head), at(chars - (kept - head)));
    format!("{}[... {} bytes omitted ...]{}", &s[..from], to - from, &s[to..])
}

/// The latest of the user's messages that fit in [`MOST_REQUEST_CHARS`], in the
/// order they were sent. `newest_first` gives them; no more of it is read than
/// is needed. A last message is often a bare "yes": alone it says nothing of
/// what was asked. `None` when there is no word.
pub fn latest_words(newest_first: impl IntoIterator<Item = String>) -> Option<String> {
    let mut kept: Vec<String> = Vec::new();
    let mut left = MOST_REQUEST_CHARS;
    for message in newest_first {
        let message = message.trim();
        if message.is_empty() {
            continue;
        }
        let part = cut(message, left);
        left = left.saturating_sub(part.chars().count() + GAP.len());
        kept.push(part);
        if left < LEAST_CHARS {
            break;
        }
    }
    kept.reverse();
    (!kept.is_empty()).then(|| kept.join(GAP))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn words(newest_first: &[&str]) -> Option<String> {
        latest_words(newest_first.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn a_bare_yes_keeps_the_request_before_it() {
        assert_eq!(words(&["yes", " ", "Fix the date bug."]).as_deref(), Some("Fix the date bug.\n\nyes"));
        assert_eq!(words(&[" ", ""]), None);
        assert_eq!(words(&[]), None);
    }

    #[test]
    fn what_does_not_fit_is_the_oldest() {
        let long = "a".repeat(MOST_REQUEST_CHARS);
        assert_eq!(words(&[&long, "older"]).as_deref(), Some(long.as_str()));
        // Room for the gap and 40 characters more is room for a part of one more.
        let but = |n: usize| "a".repeat(MOST_REQUEST_CHARS - n);
        assert!(words(&[&but(LEAST_CHARS + 2), "older"]).unwrap().starts_with("older\n\n"));
        assert!(!words(&[&but(LEAST_CHARS + 1), "older"]).unwrap().contains("older"));
    }

    #[test]
    fn a_cut_keeps_the_start_and_the_end() {
        assert_eq!(cut("0123456789", 10), "0123456789");
        let text = format!("start{}end", "x".repeat(100));
        let short = cut(&text, 60);
        assert_eq!(short, format!("start{}[... 78 bytes omitted ...]{}end", "x".repeat(15), "x".repeat(7)));
        // The limit is in characters, and what is said to be left out in bytes.
        let text = format!("début{}fin", "é".repeat(100));
        assert_eq!(cut(&text, 60), format!("début{}[... 156 bytes omitted ...]{}fin", "é".repeat(15), "é".repeat(7)));
        let (long, whole) = of("Do it.", "bash", &"y".repeat(5000));
        assert!(long.chars().count() < 2600 && !whole);
        let short = "USER REQUEST:\nDo it.\n\nPROPOSED TOOL CALL:\nbash {\"command\":\"ls\"}";
        assert_eq!(of("Do it.", "bash", r#"{"command":"ls"}"#), (short.to_string(), true));
        // The limit counts the tool's name and the space after it.
        let at = |n: usize| of("Do it.", "bash", &"y".repeat(n)).1;
        assert_eq!((at(MOST_CALL_CHARS - 5), at(MOST_CALL_CHARS - 4)), (true, false));
    }

    proptest! {
        /// The words stay within the limit whatever the user wrote, and the newest
        /// message that says anything is always among them, at least in part. It
        /// claims nothing of what a cut leaves out.
        #[test]
        fn the_words_fit_and_hold_the_newest(messages in proptest::collection::vec("\\PC{0,4000}", 0..5)) {
            let newest = messages.iter().find(|m| !m.trim().is_empty());
            match latest_words(messages.iter().cloned()) {
                None => prop_assert!(newest.is_none()),
                Some(words) => {
                    prop_assert!(words.chars().count() <= MOST_REQUEST_CHARS);
                    let start: String = newest.unwrap().trim().chars().take(1000).collect();
                    prop_assert!(words.contains(&start));
                }
            }
        }
    }
}
