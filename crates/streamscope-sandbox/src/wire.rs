//! Values crossing the sandbox boundary.
//!
//! A value is a tagged tree: `n` null, `t`/`f` booleans, `i` + i64, `s` + length + UTF-8,
//! `a` + count + items, `m` + count + (length + key, value) pairs. Lengths and counts are
//! little-endian `u32`. The input starts with a table of the fixed keys; its `o` is a map whose
//! keys are one-byte places in that table.
//!
//! Input strings of 32 bytes or more are numbered in order. The sandbox answers `r` + number for
//! one that comes back unchanged, so a long conversation a script leaves alone is not copied out.

/// Must be the guest's: both sides number the same strings.
const NUMBERED_FROM: usize = 32;
/// Nesting accepted from the sandbox.
const MAX_DEPTH: usize = 64;
/// What a result may hold beyond its input, once every `r` is written out. An `r` is five bytes
/// that stand for a whole string: without this a small output would expand without bound.
pub const EXTRA_TEXT_BYTES: usize = 8 << 20;
pub const EXTRA_VALUES: usize = 100_000;

/// Builds an input value. Containers are announced with their size, then filled in order.
#[derive(Default)]
pub struct Input<'a> {
    keys: Vec<&'static str>,
    body: Vec<u8>,
    texts: Vec<&'a str>,
    text_bytes: usize,
    values: usize,
}

impl<'a> Input<'a> {
    fn head(&mut self, tag: u8, n: usize) {
        self.values += 1;
        self.body.push(tag);
        self.len(n);
    }

    fn len(&mut self, n: usize) {
        // A length over 4 GiB cannot reach here: request and response bodies are capped far below.
        self.body.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    }

    /// A map of `n` entries, each a [`key`](Self::key) and a value.
    pub fn object(&mut self, n: usize) {
        self.head(b'o', n);
    }

    pub fn key(&mut self, key: &'static str) -> &mut Self {
        let at = self.keys.iter().position(|k| *k == key).unwrap_or_else(|| {
            self.keys.push(key);
            self.keys.len() - 1
        });
        debug_assert!(at < 256 && key.len() < 256, "the key table holds 255 short keys");
        self.body.push(at as u8);
        self
    }

    pub fn list(&mut self, n: usize) {
        self.head(b'a', n);
    }

    /// A map whose keys are data.
    pub fn map<'m>(&mut self, entries: impl ExactSizeIterator<Item = (&'m str, &'a str)>) {
        self.head(b'm', entries.len());
        for (key, value) in entries {
            self.len(key.len());
            self.body.extend_from_slice(key.as_bytes());
            self.text(value);
        }
    }

    pub fn text(&mut self, text: &'a str) {
        self.head(b's', text.len());
        self.body.extend_from_slice(text.as_bytes());
        self.text_bytes += text.len();
        if text.len() >= NUMBERED_FROM {
            self.texts.push(text);
        }
    }

    pub fn optional_text(&mut self, text: Option<&'a str>) {
        match text {
            Some(text) => self.text(text),
            None => self.null(),
        }
    }

    pub fn null(&mut self) {
        self.values += 1;
        self.body.push(b'n');
    }

    pub fn bool(&mut self, value: bool) {
        self.values += 1;
        self.body.push(if value { b't' } else { b'f' });
    }

    pub fn int(&mut self, value: i64) {
        self.values += 1;
        self.body.push(b'i');
        self.body.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn encoded(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 256);
        out.push(self.keys.len() as u8);
        for key in &self.keys {
            out.push(key.len() as u8);
            out.extend_from_slice(key.as_bytes());
        }
        out.extend_from_slice(&self.body);
        out
    }

    /// Reads what the sandbox wrote. `None` for anything malformed or over budget.
    pub(crate) fn decode(&self, output: &[u8]) -> Option<Value> {
        let mut decoder = Decoder {
            rest: output,
            texts: &self.texts,
            text_budget: self.text_bytes + EXTRA_TEXT_BYTES,
            value_budget: self.values + EXTRA_VALUES,
        };
        let value = decoder.value(0)?;
        decoder.rest.is_empty().then_some(value)
    }
}

/// A value a script returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

struct Decoder<'o, 't> {
    rest: &'o [u8],
    texts: &'t [&'t str],
    text_budget: usize,
    value_budget: usize,
}

impl Decoder<'_, '_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let (head, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        Some(head)
    }

    fn len(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }

    fn text(&mut self) -> Option<String> {
        let len = self.len()?;
        self.text_budget = self.text_budget.checked_sub(len)?;
        Some(str::from_utf8(self.take(len)?).ok()?.to_owned())
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.value_budget = self.value_budget.checked_sub(1)?;
        if depth > MAX_DEPTH {
            return None;
        }
        // A count is only a claim: containers grow as their items are read, never ahead of them.
        Some(match self.take(1)?[0] {
            b'n' => Value::Null,
            b't' => Value::Bool(true),
            b'f' => Value::Bool(false),
            b'i' => Value::Int(i64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            b's' => Value::Text(self.text()?),
            b'r' => {
                let number = self.len()?;
                let text = *self.texts.get(number)?;
                self.text_budget = self.text_budget.checked_sub(text.len())?;
                Value::Text(text.to_owned())
            }
            b'a' => {
                let mut items = Vec::new();
                for _ in 0..self.len()? {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            b'm' => {
                let mut entries = Vec::new();
                for _ in 0..self.len()? {
                    let key = self.text()?;
                    entries.push((key, self.value(depth + 1)?));
                }
                Value::Map(entries)
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const LONG: &str = "a string that is long enough to be numbered";

    fn expanded(value: &Value) -> (usize, usize) {
        match value {
            Value::Text(t) => (t.len(), 1),
            Value::List(items) => items.iter().map(expanded).fold((0, 1), |a, b| (a.0 + b.0, a.1 + b.1)),
            Value::Map(entries) => {
                entries.iter().map(|(k, v)| (k.len() + expanded(v).0, expanded(v).1)).fold((0, 1), |a, b| (a.0 + b.0, a.1 + b.1))
            }
            _ => (0, 1),
        }
    }

    fn piece() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            prop::sample::select(vec![b'n', b't', b'f', b'i', b's', b'r', b'a', b'm']).prop_map(|t| vec![t]),
            (0_u32..6).prop_map(|n| n.to_le_bytes().to_vec()),
            any::<Vec<u8>>(),
        ]
    }

    proptest! {
        /// Claims: any bytes decode or are refused, and what decodes stays inside the budget.
        /// Does not claim that a refused output was malformed: it may have been too large.
        #[test]
        fn any_output_is_decoded_within_budget_or_refused(pieces in prop::collection::vec(piece(), 0..60)) {
            let mut input = Input::default();
            input.list(2);
            input.text(LONG);
            input.text(LONG);
            if let Some(value) = input.decode(&pieces.concat()) {
                let (text, values) = expanded(&value);
                prop_assert!(text <= input.text_bytes + EXTRA_TEXT_BYTES);
                prop_assert!(values <= input.values + EXTRA_VALUES);
            }
        }
    }

    /// Each reference is five bytes; a list of them is the cheapest way to expand.
    fn repeated(input: &Input<'_>, times: usize) -> Option<Value> {
        let mut output = vec![b'a'];
        output.extend_from_slice(&u32::try_from(times).unwrap().to_le_bytes());
        for _ in 0..times {
            output.extend_from_slice(b"r\0\0\0\0");
        }
        input.decode(&output)
    }

    #[test]
    fn references_expand_up_to_the_text_budget_and_no_further() {
        let big = "x".repeat(1 << 20);
        let mut input = Input::default();
        input.text(&big);
        assert!(repeated(&input, 9).is_some(), "its own megabyte and the eight allowed beyond it");
        assert!(repeated(&input, 10).is_none());
    }

    #[test]
    fn values_are_counted_up_to_the_budget_and_no_further() {
        let input = Input::default();
        let nulls = |n: usize| {
            let mut output = vec![b'a'];
            output.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
            output.resize(5 + n, b'n');
            input.decode(&output)
        };
        assert!(nulls(EXTRA_VALUES - 1).is_some(), "the list itself is one");
        assert!(nulls(EXTRA_VALUES).is_none());
    }

    #[test]
    fn every_input_value_raises_the_value_budget_by_one() {
        let mut input = Input::default();
        input.list(5);
        input.null();
        input.bool(true);
        input.int(7);
        input.optional_text(None);
        input.object(0);
        let nulls = |n: usize| {
            let mut output = vec![b'a'];
            output.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
            output.resize(5 + n, b'n');
            input.decode(&output)
        };
        assert!(nulls(EXTRA_VALUES + 6 - 1).is_some(), "six input values, and the list itself is one");
        assert!(nulls(EXTRA_VALUES + 6).is_none());
    }

    #[test]
    fn optional_text_is_a_text_or_a_null() {
        let mut input = Input::default();
        input.list(2);
        input.optional_text(Some("ab"));
        input.optional_text(None);
        assert_eq!(input.encoded(), b"\0a\x02\0\0\0s\x02\0\0\0abn");
        assert_eq!(input.text_bytes, 2);
    }

    #[test]
    fn nesting_is_accepted_to_the_limit_and_no_further() {
        let input = Input::default();
        let nested = |lists: usize| {
            let mut output = b"a\x01\0\0\0".repeat(lists);
            output.push(b'n');
            input.decode(&output)
        };
        assert!(nested(MAX_DEPTH).is_some(), "the innermost value is at the limit");
        assert!(nested(MAX_DEPTH + 1).is_none());
        let in_maps = |maps: usize| {
            let mut output = b"m\x01\0\0\0\x01\0\0\0k".repeat(maps);
            output.push(b'n');
            input.decode(&output)
        };
        assert!(in_maps(MAX_DEPTH).is_some());
        assert!(in_maps(MAX_DEPTH + 1).is_none());
    }

    #[test]
    fn bytes_after_the_value_are_refused() {
        let input = Input::default();
        assert_eq!(input.decode(b"n"), Some(Value::Null));
        assert_eq!(input.decode(b"nn"), None);
    }
}
