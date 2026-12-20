//! Personal data masked in a session sent to an export destination.
//!
//! The detector is the guardrail's ([`detect_pii`]), with every entity it
//! knows, whatever a workspace's guardrail is set to: what leaves the gateway
//! does not depend on what a workspace chose to be warned about. It finds what
//! it can recognise (numbers with a checksum, addresses, formats); a name or a
//! street in prose is not found, so a masked session is not an anonymous one.
//!
//! Invariant: no text of a masked value, read with the key it stands under,
//! holds anything the detector finds. Masking one span can uncover another
//! (two candidates that overlapped), so a text is read again until nothing is
//! found, and replaced whole if that does not settle.
//!
//! Not text, and never read: an id or an instant — a string that is one
//! entirely ([`is_opaque`]). The document names its turns by them.

use std::sync::LazyLock;

use serde_json::{Map, Value};
use super::export::keyed_pseudonym;
use streamscope_core::guardrail::pii::{detect_pii, redact, PiiFinding};
use streamscope_core::guardrail::settings::PiiSettings;

static DETECTOR: LazyLock<PiiSettings> = LazyLock::new(PiiSettings::default);

/// What a text that does not settle becomes.
const WHOLE: &str = "[REDACTED]";

/// How often one text is read before it is replaced whole.
const PASSES: usize = 8;

/// The shortest whole number that can be personal data by itself (a national
/// id, a card): a shorter one is a count.
const SHORTEST_NUMBER: usize = 9;

/// The fields that hold what a client, a model or a server wrote as JSON: a
/// number in one may be anything. Any other number is the gateway's own count.
const WRITTEN: &[&str] = &[
    "arguments", "params", "result", "extra", "transform_diff", "modifications", "redacted", "request_blocks",
    "response_blocks", "artifacts", "output_structured", "response_format", "raw",
];

/// Mask personal data in every text of `v`, in a JSON document held in a
/// string too, and in every number somebody wrote. Whether anything changed.
///
/// `key` is the destination's: a call's id that reads as personal data becomes
/// the id's pseudonym under it, so a result still names its call.
pub fn mask(v: &mut Value, key: &[u8; 32]) -> bool {
    Mask { key }.under("", v, false)
}

/// The fields that name a tool call, on the call and on its result.
const CALL_IDS: &[&str] = &["id", "tool_call_id", "tool_use_id", "call_id"];

/// The name they are all read under: the one that finds the most (`call` is a
/// word of a phone number's).
const CALL_ID: &str = "tool_call_id";

struct Mask<'a> {
    key: &'a [u8; 32],
}

impl Mask<'_> {
    /// `v` standing under `key`: a key says what its value is (`ssn`),
    /// and the detector weighs the words around a candidate. `written`: inside one
    /// of [`WRITTEN`], or of a document held in a string.
    fn under(&self, key: &str, v: &mut Value, written: bool) -> bool {
        match v {
            Value::String(s) => {
                let t = s.trim_start();
                if (t.starts_with('{') || t.starts_with('['))
                    && let Ok(mut parsed) = serde_json::from_str::<Value>(s)
                {
                    let changed = self.under(key, &mut parsed, true);
                    if changed {
                        *s = parsed.to_string();
                    }
                    return changed;
                }
                // An id is judged alike wherever it stands: the detector weighs the
                // word before it, and a call and its result name it by two.
                let call = CALL_IDS.contains(&key);
                match masked(if call { CALL_ID } else { key }, s) {
                    Some(_) if call => {
                        *s = keyed_pseudonym(self.key, "CALL", s);
                        true
                    }
                    Some(text) => {
                        *s = text;
                        true
                    }
                    None => false,
                }
            }
            Value::Number(_) if !written => false,
            Value::Number(n) => {
                let digits = n.to_string();
                if digits.len() < SHORTEST_NUMBER || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                match masked(key, &digits) {
                    Some(text) => {
                        *v = Value::String(text);
                        true
                    }
                    None => false,
                }
            }
            Value::Array(items) => items.iter_mut().fold(false, |changed, i| self.under(key, i, written) | changed),
            Value::Object(map) => self.object(map, written),
            Value::Null | Value::Bool(_) => false,
        }
    }

    fn object(&self, map: &mut Map<String, Value>, written: bool) -> bool {
        // Personal data used as a key (a map of addresses) is personal data too.
        let mut changed = map.keys().any(|k| masked("", k).is_some());
        if changed {
            for (i, (k, v)) in std::mem::take(map).into_iter().enumerate() {
                let name = masked("", &k).unwrap_or(k);
                // Two keys masked alike both stay.
                let name = if map.contains_key(&name) { format!("{name}#{i}") } else { name };
                map.insert(name, v);
            }
        }
        for (k, v) in map.iter_mut() {
            changed |= self.under(k, v, written || WRITTEN.contains(&k.as_str()));
        }
        changed
    }
}

/// `text` with every finding masked; `None` when there is none.
fn masked(key: &str, text: &str) -> Option<String> {
    if is_opaque(text) {
        return None;
    }
    let mut current: Option<String> = None;
    for _ in 0..PASSES {
        let read = current.as_deref().unwrap_or(text);
        let found = findings(key, read);
        if found.is_empty() {
            return current;
        }
        current = Some(redact(read, &found, &DETECTOR.redaction_placeholder));
    }
    Some(WHOLE.to_string())
}

/// What the detector finds in `text` standing under `key`, as offsets in
/// `text`.
fn findings(key: &str, text: &str) -> Vec<PiiFinding> {
    if key.is_empty() {
        return detect_pii(text, &DETECTOR);
    }
    let lead = format!("{key}: ");
    let skip = lead.chars().count();
    detect_pii(&(lead + text), &DETECTOR)
        .into_iter()
        .filter(|f| f.end > skip)
        .map(|f| PiiFinding { start: f.start.saturating_sub(skip), end: f.end - skip, ..f })
        .collect()
}

/// A string that is an id, a hash or an instant, entirely.
fn is_opaque(s: &str) -> bool {
    uuid::Uuid::try_parse(s).is_ok_and(|_| s.len() == 36)
        || (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

#[cfg(test)]
mod tests;
