//! Reading what a script returned.
//!
//! A field of the wrong type is an error that names it: dropping it would let a
//! mistake in a script empty a conversation without a word.

use std::collections::HashMap;

use streamscope_sandbox::Value;

/// A dict a script returned, its entries taken out one by one.
pub struct Returned {
    what: &'static str,
    entries: HashMap<String, Value>,
}

impl Returned {
    /// `what` names the dict in an error (`ctx`, `a message`).
    pub fn new(what: &'static str, value: Value) -> Result<Self, String> {
        match value {
            Value::Map(entries) => Ok(Self { what, entries: entries.into_iter().collect() }),
            Value::Null if what == "ctx" => Err("transform() returned nothing: end it with `return ctx`".to_owned()),
            other => Err(format!("{what} must be a dict, not {}", kind(&other))),
        }
    }

    fn wrong(&self, key: &str, expected: &str, found: &Value) -> String {
        format!("{}['{key}'] must be {expected}, not {}", self.what, kind(found))
    }

    fn missing(&self, key: &str) -> String {
        format!("{}['{key}'] is missing", self.what)
    }

    /// A text that must be there.
    pub fn text(&mut self, key: &str) -> Result<String, String> {
        match self.entries.remove(key) {
            Some(Value::Text(text)) => Ok(text),
            Some(other) => Err(self.wrong(key, "a string", &other)),
            None => Err(self.missing(key)),
        }
    }

    /// A text or `None`; a key that is not there reads as `None`.
    pub fn optional_text(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.entries.remove(key) {
            Some(Value::Text(text)) => Ok(Some(text)),
            Some(Value::Null) | None => Ok(None),
            Some(other) => Err(self.wrong(key, "a string or None", &other)),
        }
    }

    /// A text or `None` under a key that must be there: a script removes the value with `None`.
    pub fn nullable_text(&mut self, key: &str) -> Result<Option<String>, String> {
        if self.entries.contains_key(key) { self.optional_text(key) } else { Err(self.missing(key)) }
    }

    /// A flag; a key that is not there reads as false.
    pub fn flag(&mut self, key: &str) -> Result<bool, String> {
        match self.entries.remove(key) {
            Some(Value::Bool(flag)) => Ok(flag),
            Some(Value::Null) | None => Ok(false),
            Some(other) => Err(self.wrong(key, "a bool", &other)),
        }
    }

    /// A place in a list; anything else reads as none, since a script may build items without one.
    pub fn place(&mut self, key: &str) -> Option<usize> {
        match self.entries.remove(key) {
            Some(Value::Int(place)) => usize::try_from(place).ok(),
            _ => None,
        }
    }

    /// The items under `key`, or `None` when the key is not there.
    pub fn list(&mut self, key: &str) -> Result<Option<Vec<Value>>, String> {
        match self.entries.remove(key) {
            Some(Value::List(items)) => Ok(Some(items)),
            Some(other) => Err(self.wrong(key, "a list", &other)),
            None => Ok(None),
        }
    }

    /// A list that must be there, each item read by `read`.
    pub fn each<T>(&mut self, key: &str, read: impl Fn(Value) -> Result<T, String>) -> Result<Vec<T>, String> {
        self.list(key)?.ok_or_else(|| self.missing(key))?.into_iter().map(read).collect()
    }

    /// `labels`, or `None` when the script took the key out.
    pub fn texts(&mut self, key: &str) -> Result<Option<Vec<String>>, String> {
        let Some(items) = self.list(key)? else { return Ok(None) };
        let read = |item| match item {
            Value::Text(text) => Ok(text),
            other => Err(format!("{}['{key}'] must hold strings, not {}", self.what, kind(&other))),
        };
        items.into_iter().map(read).collect::<Result<_, _>>().map(Some)
    }

    /// `metadata`, or `None` when the script took the key out.
    pub fn text_map(&mut self, key: &str) -> Result<Option<HashMap<String, String>>, String> {
        let entries = match self.entries.remove(key) {
            Some(Value::Map(entries)) => entries,
            Some(other) => return Err(self.wrong(key, "a dict", &other)),
            None => return Ok(None),
        };
        let read = |(name, value)| match value {
            Value::Text(text) => Ok((name, text)),
            other => Err(format!("{}['{key}']['{name}'] must be a string, not {}", self.what, kind(&other))),
        };
        entries.into_iter().map(read).collect::<Result<_, _>>().map(Some)
    }
}

/// The Python name of a value's type.
pub fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "None",
        Value::Bool(_) => "a bool",
        Value::Int(_) => "an int",
        Value::Text(_) => "a string",
        Value::List(_) => "a list",
        Value::Map(_) => "a dict",
    }
}
