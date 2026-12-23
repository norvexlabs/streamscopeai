//! Python values from and to JSON, for the programs that call tools.

use std::fmt::Write as _;

use monty_types::{MontyObject, ObjectRef};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// Nesting a value handed to a tool may have.
const MAX_DEPTH: usize = 64;

/// Reads a tool's answer. The value is built while parsing: no tree of the whole answer in between.
/// A whole number past 64 bits is read as a float, as most JSON readers do.
pub fn read(text: &[u8]) -> Result<MontyObject, String> {
    serde_json::from_slice(text).map(|Python(value)| value).map_err(|e| e.to_string())
}

struct Python(MontyObject);

impl<'de> Deserialize<'de> for Python {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
        source.deserialize_any(Build)
    }
}

struct Build;

impl<'de> Visitor<'de> for Build {
    type Value = Python;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Python, E> {
        Ok(Python(MontyObject::none()))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Python, E> {
        Ok(Python(MontyObject::bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Python, E> {
        Ok(Python(MontyObject::int(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Python, E> {
        Ok(Python(i64::try_from(value).map_or_else(|_| MontyObject::bigint(value.into()), MontyObject::int)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Python, E> {
        Ok(Python(MontyObject::float(value)))
    }

    fn visit_str<E>(self, value: &str) -> Result<Python, E> {
        Ok(Python(MontyObject::string(value)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut source: A) -> Result<Python, A::Error> {
        let mut items = Vec::new();
        while let Some(Python(item)) = source.next_element()? {
            items.push(item);
        }
        Ok(Python(MontyObject::list(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Python, A::Error> {
        let mut pairs = Vec::new();
        while let Some((Python(key), Python(item))) = source.next_entry()? {
            pairs.push((key, item));
        }
        Ok(Python(MontyObject::dict(pairs)))
    }
}

/// Writes `value` as JSON. A value JSON cannot hold is an error that names it, never left out.
pub fn write(value: ObjectRef<'_>) -> Result<String, String> {
    let mut out = String::new();
    any(&mut out, value, 0)?;
    Ok(out)
}

/// Writes an object of named values.
pub fn write_object<'a>(entries: impl Iterator<Item = (ObjectRef<'a>, ObjectRef<'a>)>) -> Result<String, String> {
    let mut out = String::new();
    object(&mut out, entries, 0)?;
    Ok(out)
}

fn object<'a>(out: &mut String, entries: impl Iterator<Item = (ObjectRef<'a>, ObjectRef<'a>)>, depth: usize) -> Result<(), String> {
    out.push('{');
    for (n, (key, item)) in entries.enumerate() {
        if n > 0 {
            out.push(',');
        }
        text(out, key.as_str().ok_or_else(|| format!("a dict key must be a string here, not {}", key.type_name()))?)?;
        out.push(':');
        any(out, item, depth + 1)?;
    }
    out.push('}');
    Ok(())
}

fn text(out: &mut String, value: &str) -> Result<(), String> {
    out.push_str(&serde_json::to_string(value).map_err(|e| e.to_string())?);
    Ok(())
}

fn any(out: &mut String, value: ObjectRef<'_>, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("a value is nested too deeply".to_owned());
    }
    if let Some(string) = value.as_str() {
        return text(out, string);
    }
    if let Some(flag) = value.as_bool() {
        out.push_str(if flag { "true" } else { "false" });
        return Ok(());
    }
    if let Some(pairs) = value.pairs() {
        return object(out, pairs.into_iter(), depth);
    }
    match value.type_name() {
        "NoneType" => out.push_str("null"),
        "list" | "tuple" => {
            out.push('[');
            for (n, item) in value.items().unwrap_or_default().into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                any(out, item, depth + 1)?;
            }
            out.push(']');
        }
        // Of any size: its own digits.
        "int" => write!(out, "{}", value.py_repr()).map_err(|e| e.to_string())?,
        "float" => {
            let number = value.as_float().and_then(serde_json::Number::from_f64);
            let number = number.ok_or("nan and infinity have no JSON form")?;
            write!(out, "{number}").map_err(|e| e.to_string())?;
        }
        other => return Err(format!("a value of type {other} has no JSON form: convert it first, for example with str()")),
    }
    Ok(())
}
