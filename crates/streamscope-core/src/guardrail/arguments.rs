//! Payment and identity numbers in the arguments of a tool call.
//!
//! The text of [`Checkpoint::ToolArguments`]. The detector is that of
//! every personal-information check ([`matches`]); whether a word names what it
//! finds is decided here, by a stricter rule than the detector's own.
//!
//! [`Checkpoint::ToolArguments`]: super::checks::Checkpoint::ToolArguments
//!
//! A number counts only when it has a checksum or a fixed structure
//! ([`ARGUMENT_ENTITIES`]) **and** a word that names it stands near it, in its
//! text or in its key. An id, a timestamp or an order number passes a checksum
//! often enough that a call could not be refused on the checksum alone.
//!
//! What is read: every string and every whole number, with the key it stands
//! under. An array item stands under the array's key, and a key that only says
//! "a number" (`{"card": {"number": …}}`) is read with the key around it. A string
//! that holds a JSON object or array is opened and read the same way. Digits after
//! a card number (its expiry date, its security code) do not hide it.
//!
//! What this does NOT claim: that arguments without a finding hold no such
//! number. It is a guard against mistakes. Not found, among others:
//! - a number with no naming word, or with the word only in an outer key whose
//!   inner one says something else, in a sibling, or in another language;
//! - a value split over array items or fields, or encoded (base64, hex);
//! - a card number written in other groups than cards are, that other digits touch
//!   with no space or hyphen, or after four or more digits (`0512 4111 1111 1111 1111`);
//! - a card number under a key that ends in `id`, unless its own text names it;
//! - digits that are not ASCII: the recognizers' checksums read ASCII only;
//! - a number written as an object key, and the first of two equal keys in a
//!   document held in a string;
//! - a spelling the recognizers do not match (an IBAN with spaces or in lower case).
//!
//! A naming word is a whole word here, alone or in a compound ([`TAILS`]). The
//! detector itself takes a substring, and one id in ten passes a card's checksum:
//! those under `account_id` or `success_id` would count, for the `cc` in them. For
//! the same reason a key that ends in `id` never names a card: `card_id` is where a
//! system keeps its own id of one. Letter case and accents do not matter, and a name
//! of several words may be written as one (`codicefiscale`).
//!
//! One number may match as several types (a French NIR in ten passes a card's
//! checksum): each is judged by its own words, before any is preferred.

use serde_json::{Number, Value};

use super::checks::PiiRules;
use super::pii::{matches, CARD, CONTEXT_BOOST, CONTEXT_WINDOW_BYTES};
use super::pii_recognizers::engine;

/// The entities counted in a tool call's arguments: each has a checksum or a
/// fixed structure. A result names them in this order.
pub const ARGUMENT_ENTITIES: &[&str] = &[
    "CREDIT_CARD",
    "US_SSN",
    "IBAN_CODE",
    "FR_NIR",
    "DE_TAX_ID",
    "IT_FISCAL_CODE",
    "ES_NIF",
    "ES_NIE",
    "UK_NINO",
];

/// The last word of a key that names no [`CARD`].
const ID_ENDINGS: &[&str] = &["id", "ids"];

/// Bytes of string read in one call. A string that does not fit in what is left
/// is not read, whole; shorter ones after it still are. A document held in a
/// string counts as that string, then again as the strings inside it.
const MAX_BYTES: usize = 1024 * 1024;

/// Levels below the arguments, where each object, each array and each document
/// opened from a string is one. A value below that is not read.
const MAX_DEPTH: usize = 64;

/// Values visited in one call, objects and arrays included. The values after
/// them are not read.
const MAX_VALUES: usize = 50_000;

/// The shortest text a pattern of [`ARGUMENT_ENTITIES`] matches (a Spanish NIF of
/// seven digits and a letter). A shorter one is not given to the detector.
const SHORTEST: usize = 8;

/// Bytes kept from the end of a key. More than the detector's context window, so
/// the part cut off could not have named the value; a long key over many items
/// costs no more than a short one.
const KEY_BYTES: usize = 64;

/// What may follow a naming word in the same word: `cardnumber`, `creditcards`.
const TAILS: &[&str] = &["number", "account", "card", "code", "num", "no", "nr", "id", "s"];

/// The words of a key that says only that its value is a number, and leaves what
/// it is the number of to the key around it.
const SAYS_NOTHING: &[&str] = &["number", "num", "no", "nr", "value", "code"];

/// Up to here (2^53) a whole `f64` is the number that was written; above it, the
/// float may stand for a neighbour.
const EXACT_FLOAT: f64 = 9_007_199_254_740_992.0;

/// What was found: names of entities only, never a value nor where it stood.
#[derive(Debug, Clone, PartialEq)]
pub struct ArgumentFinding {
    /// Distinct, in the order of [`ARGUMENT_ENTITIES`]; never empty.
    pub entities: Vec<String>,
    pub confidence: f32,
}

/// The reading of one call's arguments.
///
/// `complete` stands beside the finding, not inside it: arguments cut short with
/// nothing found are neither a finding nor clean, and the caller has to see that.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct ArgumentReading {
    pub finding: Option<ArgumentFinding>,
    /// Whether every value was read. `false` when a bound left one out; what was
    /// found in the rest is still reported.
    pub complete: bool,
}

/// Read a tool call's arguments for the `entities` that are also in
/// [`ARGUMENT_ENTITIES`]. No `threshold` lets a finding stand on its checksum
/// alone: it is compared with the score of a number that a word names.
pub fn read_arguments(arguments: &Value, entities: &[String], threshold: f32) -> ArgumentReading {
    let entities: Vec<String> =
        ARGUMENT_ENTITIES.iter().filter(|e| entities.iter().any(|asked| asked == *e)).map(|e| (*e).to_string()).collect();
    if entities.is_empty() {
        return ArgumentReading { finding: None, complete: true };
    }
    let mut reader = Reader::new(entities, threshold);
    let root = reader.stand(None, "");
    reader.walk(&root, arguments, 0);
    reader.finish()
}

/// The detector's rules for `entities`: every number that validates. It looks for
/// the naming words as they are spelled in its table, so its score decides nothing
/// here ([`Reader::is_named`] does).
fn detector(entities: Vec<String>) -> PiiRules {
    PiiRules { entities, threshold: 0.0, ..PiiRules::default() }
}

/// Where a value stands.
struct Stand {
    /// The end of its key ([`KEY_BYTES`]).
    key: String,
    /// What it is read after.
    leads: Vec<String>,
    /// The key says that its value is an id ([`Reader::says_id`]).
    is_id: bool,
}

struct Reader {
    detector: PiiRules,
    threshold: f32,
    /// An entity, and a name of it as [`holds_word`] takes one.
    words: Vec<(&'static str, String)>,
    found: Vec<&'static str>,
    confidence: f32,
    bytes_left: usize,
    values_left: usize,
    complete: bool,
}

impl Reader {
    fn new(entities: Vec<String>, threshold: f32) -> Self {
        let words = engine()
            .recognizers
            .iter()
            .filter_map(|r| {
                let entity = ARGUMENT_ENTITIES.iter().copied().find(|e| *e == r.entity_type)?;
                entities.iter().any(|asked| asked == entity).then_some((entity, &r.context))
            })
            .flat_map(|(entity, context)| context.iter().map(move |w| (entity, name_of(w))))
            .collect();
        Self {
            detector: detector(entities),
            threshold,
            words,
            found: Vec::new(),
            confidence: 0.0,
            bytes_left: MAX_BYTES,
            values_left: MAX_VALUES,
            complete: true,
        }
    }

    /// What a value under `key` is read after: the key as written, then the key
    /// cut into words (`userSsn`), only where that holds a naming word the key as
    /// written does not. Most keys give one, so most values are read once.
    fn stand(&self, outer: Option<&Stand>, key: &str) -> Stand {
        let mut key = end_of(key).to_string();
        let mut parts = key_words(&key);
        let mut is_id = self.says_id(&key, &parts);
        if let Some(outer) = outer.filter(|o| !o.key.is_empty())
            && !parts.is_empty()
            && parts.iter().all(|p| SAYS_NOTHING.contains(&p.to_lowercase().as_str()))
        {
            key = end_of(&format!("{}_{key}", outer.key)).to_string();
            parts = key_words(&key);
            is_id = outer.is_id;
        }
        let written = plain(&key);
        let mut leads = vec![format!("{key}: ")];
        let cut = parts.join(" ");
        let plain_cut = plain(&cut);
        if self.words.iter().any(|(_, w)| holds_word(&plain_cut, w) && !holds_word(&written, w)) {
            leads.push(format!("{cut}: "));
        }
        Stand { key, leads, is_id }
    }

    /// Whether the last word of a key is `id` (`card_id`, `cardId`), alone or
    /// written on to a card's name (`cardid`). No other word that ends so is one:
    /// `card_paid` is not an id.
    fn says_id(&self, key: &str, parts: &[String]) -> bool {
        let written = plain(key);
        let last = written.split(|c: char| !c.is_alphanumeric()).rfind(|w| !w.is_empty());
        let last_part = parts.last().map(|p| plain(p));
        last.into_iter().chain(last_part.as_deref()).any(|word| {
            ID_ENDINGS.iter().filter_map(|end| word.strip_suffix(end)).any(|before| {
                before.is_empty() || self.words.iter().any(|(named, w)| *named == CARD && holds_word(before, w))
            })
        })
    }

    /// Whether a word that names `entity` stands within the detector's window
    /// around `at` (bytes of `text`), and not before `after`.
    fn is_named(&self, entity: &str, text: &str, at: std::ops::Range<usize>, after: usize) -> bool {
        let from = text.floor_char_boundary(at.start.saturating_sub(CONTEXT_WINDOW_BYTES)).max(after);
        let to = text.ceil_char_boundary((at.end + CONTEXT_WINDOW_BYTES).min(text.len()));
        let mut window = &text[from..to];
        // A word the window cuts is not a word.
        if text[..from].ends_with(char::is_alphanumeric) {
            window = window.trim_start_matches(char::is_alphanumeric);
        }
        if text[to..].starts_with(char::is_alphanumeric) {
            window = window.trim_end_matches(char::is_alphanumeric);
        }
        let window = plain(window);
        self.words.iter().any(|(named, w)| *named == entity && holds_word(&window, w))
    }

    fn walk(&mut self, at: &Stand, value: &Value, depth: usize) {
        if depth > MAX_DEPTH || self.values_left == 0 {
            self.complete = false;
            return;
        }
        self.values_left -= 1;
        match value {
            Value::String(text) => self.string(at, text, depth),
            Value::Number(n) => {
                if let Some(n) = whole(n) {
                    self.text(at, &n.to_string());
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.walk(at, item, depth + 1);
                }
            }
            Value::Object(map) => {
                for (key, inner) in map {
                    if self.values_left == 0 {
                        self.complete = false;
                        break;
                    }
                    let inner_at = self.stand(Some(at), key);
                    self.walk(&inner_at, inner, depth + 1);
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }

    /// A string: the document it holds, or its text. The bytes are counted before
    /// the parse, so parsing is bounded with the reading. A document the parser
    /// refuses is read as text.
    fn string(&mut self, at: &Stand, text: &str, depth: usize) {
        if text.len() < SHORTEST {
            return;
        }
        let Some(left) = self.bytes_left.checked_sub(text.len()) else {
            self.complete = false;
            return;
        };
        self.bytes_left = left;
        if text.trim_start().starts_with(['{', '['])
            && let Ok(document) = serde_json::from_str::<Value>(text)
        {
            self.walk(at, &document, depth + 1);
            return;
        }
        self.text(at, text);
    }

    fn text(&mut self, at: &Stand, text: &str) {
        if text.len() < SHORTEST {
            return;
        }
        for lead in &at.leads {
            let read = format!("{lead}{text}");
            let after = |entity: &str| if at.is_id && entity == CARD { lead.len() } else { 0 };
            for (start, end, entity, score) in matches(&read, &self.detector) {
                // One that ends inside the lead is a number in the key.
                if end <= lead.len() || !self.is_named(entity, &read, start..end, after(entity)) {
                    continue;
                }
                let score = (score + CONTEXT_BOOST).min(1.0);
                if score < self.threshold {
                    continue;
                }
                self.confidence = self.confidence.max(score);
                if !self.found.contains(&entity) {
                    self.found.push(entity);
                }
            }
        }
    }

    fn finish(self) -> ArgumentReading {
        let entities: Vec<String> =
            ARGUMENT_ENTITIES.iter().filter(|e| self.found.contains(*e)).map(|e| (*e).to_string()).collect();
        let finding = (!entities.is_empty()).then_some(ArgumentFinding { entities, confidence: self.confidence });
        ArgumentReading { finding, complete: self.complete }
    }
}

/// The last [`KEY_BYTES`] of a key.
fn end_of(key: &str) -> &str {
    &key[key.floor_char_boundary(key.len().saturating_sub(KEY_BYTES))..]
}

/// Whether `c` is an accent written as a character of its own, after its letter.
fn is_accent(c: char) -> bool {
    ('\u{300}'..='\u{36f}').contains(&c)
}

/// `text` in lower case and without the accents the naming words have.
fn plain(text: &str) -> String {
    let lower = text.to_lowercase();
    if lower.is_ascii() {
        return lower;
    }
    lower
        .chars()
        .filter(|c| !is_accent(*c))
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'ç' => 'c',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ñ' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            other => other,
        })
        .collect()
}

/// A name as [`holds_word`] takes it: its words, [`plain`], with one space between.
fn name_of(written: &str) -> String {
    let plain = plain(written);
    plain.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Whether `name` ([`name_of`]) stands in `text` ([`plain`]) as a word: it starts
/// one, and only [`TAILS`] and digits follow it there.
fn holds_word(text: &str, name: &str) -> bool {
    let first = name.split(' ').next().unwrap_or(name);
    text.match_indices(first).any(|(at, _)| {
        if text[..at].ends_with(char::is_alphanumeric) {
            return false;
        }
        let Some(mut rest) = after_name(&text[at..], name) else { return false };
        while rest.starts_with(char::is_alphanumeric) {
            let digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            match TAILS.iter().find_map(|tail| rest.strip_prefix(tail)) {
                Some(after) => rest = after,
                None if digits.len() < rest.len() => rest = digits,
                None => return false,
            }
        }
        true
    })
}

/// What follows `name` at the start of `text`. Its words may be written as one, or
/// stand apart by up to two characters that are no letter and no digit
/// (`social_security`, `cod. fisc.`).
fn after_name<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut words = name.split(' ');
    let mut rest = text.strip_prefix(words.next()?)?;
    for word in words {
        for _ in 0..2 {
            rest = rest.trim_prefix(|c: char| !c.is_alphanumeric());
        }
        rest = rest.strip_prefix(word)?;
    }
    Some(rest)
}

/// The number as a whole one, where it is: `123456789`, `123456789.0` and
/// `1.23456789e8` are the same number to the server that gets it.
fn whole(n: &Number) -> Option<u64> {
    if let Some(n) = n.as_u64() {
        return Some(n);
    }
    let n = n.as_f64()?;
    (n.fract() == 0.0 && (0.0..=EXACT_FLOAT).contains(&n)).then_some(n as u64)
}

/// The words of a key: `card_number`, `cardNumber` and `card-number` are two, and
/// a run of capitals is one (`IBANCode`).
fn key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().filter(|c| !is_accent(*c)).collect();
    let mut words = Vec::new();
    let mut word = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let before = i.checked_sub(1).map(|p| chars[p]);
        let starts = c.is_uppercase()
            && (before.is_some_and(|p| p.is_lowercase() || p.is_numeric())
                || (before.is_some_and(char::is_uppercase)
                    && chars.get(i + 1).is_some_and(|next| next.is_lowercase())));
        if (starts || !c.is_alphanumeric()) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.push(c);
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::super::pii_recognizers::Processor;
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    /// Each entity, a key that names it, and a published test number.
    const SAMPLES: [(&str, &str, &str); 9] = [
        ("CREDIT_CARD", "card_number", "4111 1111 1111 1111"),
        ("US_SSN", "ssn", "123-45-6789"),
        ("IBAN_CODE", "iban", "GB82WEST12345698765432"),
        ("FR_NIR", "nir", "295109912611193"),
        ("DE_TAX_ID", "steuer_id", "36574261809"),
        ("IT_FISCAL_CODE", "codice_fiscale", "RCCMNL83S18D969H"),
        ("ES_NIF", "dni", "12345678Z"),
        ("ES_NIE", "nie", "X2482300W"),
        ("UK_NINO", "national_insurance_number", "AB123456C"),
    ];

    fn all() -> Vec<String> {
        ARGUMENT_ENTITIES.iter().map(|e| (*e).to_string()).collect()
    }

    /// Read with every entity and the profile's own default threshold.
    fn read(v: &Value) -> ArgumentReading {
        read_arguments(v, &all(), 0.5)
    }

    fn found(entities: &[&str]) -> ArgumentReading {
        ArgumentReading {
            finding: Some(ArgumentFinding {
                entities: entities.iter().map(|e| (*e).to_string()).collect(),
                confidence: 1.0,
            }),
            complete: true,
        }
    }

    const CLEAN: ArgumentReading = ArgumentReading { finding: None, complete: true };
    const UNREAD: ArgumentReading = ArgumentReading { finding: None, complete: false };

    fn under(key: &str, value: Value) -> Value {
        Value::Object([(key.to_string(), value)].into_iter().collect())
    }

    /// `v` inside `levels` arrays.
    fn in_arrays(v: Value, levels: usize) -> Value {
        (0..levels).fold(v, |v, _| json!([v]))
    }

    /// `v` as a document held in a string: two levels more.
    fn in_string(v: &Value) -> Value {
        json!({ "body": v.to_string() })
    }

    /// A NIR that passes a card's checksum too, by `account`, whose `cc` the
    /// detector takes for a card's word. No card is numbered like it.
    #[test]
    fn a_number_that_passes_two_checksums_is_what_it_can_be() {
        let nir = "295109912615054";
        assert_eq!(read(&json!({"note": format!("account holder, NIR {nir}")})), found(&["FR_NIR"]));
        assert_eq!(read(&json!({"note": format!("card {nir}")})), CLEAN, "no card starts like it");
        assert_eq!(read(&json!({"note": format!("account holder {nir}")})), CLEAN);
    }

    #[test]
    fn every_entity_needs_its_word() {
        assert_eq!(SAMPLES.map(|s| s.0).as_slice(), ARGUMENT_ENTITIES);
        for (entity, key, value) in SAMPLES {
            let recognizers: Vec<_> = engine().recognizers.iter().filter(|r| r.entity_type == entity).collect();
            assert!(!recognizers.is_empty(), "{entity}");
            for r in recognizers {
                assert!(matches!(r.processor, Processor::Native(_)), "{entity} has no validator");
                assert!(r.patterns.iter().all(|p| p.score + CONTEXT_BOOST >= 1.0), "{entity} is named below 1");
            }
            assert_eq!(read(&under(key, json!(value))), found(&[entity]), "{entity}");
            assert_eq!(read(&under("value", json!(value))), CLEAN, "{entity}");
            // The word in the text does as well as the key.
            let text = format!("{}: {value}", key.replace('_', " "));
            assert_eq!(read(&json!({ "value": text })), found(&[entity]), "{entity}");
        }
    }

    #[test]
    fn only_the_asked_entities_count() {
        let v = json!({"ssn": "123-45-6789", "card": "4111111111111111"});
        assert_eq!(read(&v), found(&["CREDIT_CARD", "US_SSN"]));
        assert_eq!(read_arguments(&v, &["US_SSN".to_string()], 0.5), found(&["US_SSN"]));
        assert_eq!(read_arguments(&v, &[], 0.5), CLEAN);
        // An entity outside the list is not read here, whatever the profile asks.
        let mail = json!({"email": "dana@example.com"});
        assert_eq!(read_arguments(&mail, &["EMAIL_ADDRESS".to_string()], 0.5), CLEAN);
    }

    #[test]
    fn the_threshold_is_never_lowered() {
        let bare = json!({"value": "4111111111111111"});
        let named = json!({"card": "4111111111111111"});
        for threshold in [0.0, 0.85, f32::NAN, 1.0] {
            assert_eq!(read_arguments(&bare, &all(), threshold), CLEAN, "{threshold}");
            assert_eq!(read_arguments(&named, &all(), threshold), found(&["CREDIT_CARD"]), "{threshold}");
        }
    }

    #[test]
    fn ordinary_arguments_are_clean() {
        let mut v = json!({
            "chat_id": 987_654_321,
            "ts": 1_734_567_890_123_u64,
            "created": "2026-12-23T10:15:30.123Z",
            "commit": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "request": "550e8400-e29b-41d4-a716-446655440000",
            "order_number": "4111111111111111",
            "id": 4_111_111_111_111_111_u64,
            "ref": "123-45-6789",
            "phone": ["+33 6 12 34 56 78", "(555) 123-4567"],
            "to": "dana@example.com",
            "host": "192.0.2.17",
            "path": "/srv/data/20261223/000123456789.json",
            "code": "let total: u64 = 4111111111111111; retry(5000000000);",
            // Named, but not such a number: no digits run, and a wrong checksum.
            "card_token": "550e8400-e29b-41d4-a716-446655440000",
            "account_id": "1234567890123456",
            // A right checksum by chance, and a naming word only inside another.
            "accountId": "4111111111111111",
            "success_id": 4_111_111_111_111_111_u64,
            "discovered_at": "4111111111111111",
            "manifest": "12345678Z",
            "midnight_run": "12345678Z",
            // A right checksum, under the key of an id.
            "card_id": 5_500_000_000_000_004_u64,
            // The same, and no card is numbered like it, whatever the key says.
            "id_card": 3_458_764_517_517_818_866_u64,
            "limit": 50,
            "ratio": 0.123_456_789,
            "dry_run": true,
            "cursor": null,
        });
        assert_eq!(read(&v), CLEAN);
        v["ssn"] = json!("123-45-6789");
        assert_eq!(read(&v), found(&["US_SSN"]));
        // The number of `card_id` is a card's where the key says so.
        v["card"] = v["card_id"].clone();
        assert_eq!(read(&v), found(&["CREDIT_CARD", "US_SSN"]));
    }

    #[test]
    fn a_key_that_ends_in_id_names_no_card() {
        let number = json!("4111111111111111");
        for key in ["card_id", "cardId", "cardID", "CARD-ID", "cardid", "creditCardId", "creditcardid", "card_ids", "cardIds", "card_id_"] {
            assert_eq!(read(&under(key, number.clone())), CLEAN, "{key}");
            assert_eq!(read(&under(key, json!([{ "value": number }]))), CLEAN, "{key}");
            // The text beside the number still names it.
            assert_eq!(read(&under(key, json!("visa 4111111111111111"))), found(&["CREDIT_CARD"]), "{key}");
        }
        // `id` is the last word, and a word.
        for key in ["card", "id_card", "card_id_number", "card_paid", "idCard"] {
            assert_eq!(read(&under(key, number.clone())), found(&["CREDIT_CARD"]), "{key}");
        }
        // Only a card: the others are not found in ids by chance.
        assert_eq!(read(&json!({"steuer_id": "36574261809"})), found(&["DE_TAX_ID"]));
        assert_eq!(read(&json!({"ssn_id": "123-45-6789"})), found(&["US_SSN"]));
    }

    #[test]
    fn a_card_is_found_before_its_date_or_its_code() {
        for text in ["card 4111 1111 1111 1111 12/27", "card 4111-1111-1111-1111 123", "4111111111111111 123"] {
            assert_eq!(read(&json!({ "card": text })), found(&["CREDIT_CARD"]), "{text}");
        }
        assert_eq!(read(&json!({"card": "4111111111111112 123"})), CLEAN);
        assert_eq!(read(&json!({"card": "12 4111 1111 1111 1111"})), found(&["CREDIT_CARD"]));
        // A part of these passes the checksum, and is not written as a card is.
        assert_eq!(read(&json!({"text": "Move the card: 2026-12-04 2026-12-05"})), CLEAN);
        // What the module says is not found.
        assert_eq!(read(&json!({"card": "0512 4111 1111 1111 1111"})), CLEAN);
        assert_eq!(read(&json!({"card": "4111111111111111123"})), CLEAN);
    }

    /// Accents and the space between the words of a name do not matter, in a key
    /// or in a text; the start and the end of the name do.
    #[test]
    fn a_name_is_read_without_its_accents_or_its_spaces() {
        let (nir, cf, ssn, nif) = ("295109912611193", "RCCMNL83S18D969H", "123-45-6789", "12345678Z");
        for (key, value, entity) in [
            ("numero_securite_sociale", nir, "FR_NIR"),
            ("numéro_sécurité_sociale", nir, "FR_NIR"),
            ("numeroSécuritéSociale", nir, "FR_NIR"),
            ("nume\u{301}roSe\u{301}curite\u{301}Sociale", nir, "FR_NIR"),
            ("securitesociale", nir, "FR_NIR"),
            ("SÉCURITÉ SOCIALE", nir, "FR_NIR"),
            ("codicefiscale", cf, "IT_FISCAL_CODE"),
            ("cod_fisc", cf, "IT_FISCAL_CODE"),
            ("socialsecuritynumber", ssn, "US_SSN"),
            ("social-security", ssn, "US_SSN"),
            ("identificacion", nif, "ES_NIF"),
            ("identificación", nif, "ES_NIF"),
            ("nationalinsurance", "AB123456C", "UK_NINO"),
        ] {
            assert_eq!(read(&under(key, json!(value))), found(&[entity]), "{key}");
        }
        for (text, value, entity) in [
            ("son numero de securite sociale", nir, "FR_NIR"),
            ("sécurité sociale", nir, "FR_NIR"),
            ("codicefiscale", cf, "IT_FISCAL_CODE"),
            ("Identificacion:", nif, "ES_NIF"),
        ] {
            assert_eq!(read(&json!({ "value": format!("{text} {value}") })), found(&[entity]), "{text}");
        }
        for (key, value) in [
            // Part of the name, its words apart, and the name inside another word.
            ("securite", nir),
            ("sociale", nir),
            ("securite_de_la_sociale", nir),
            ("xcodicefiscale", cf),
            ("codicefiscalex", cf),
            ("antisocialsecurity", ssn),
            ("identificacionx", nif),
        ] {
            assert_eq!(read(&under(key, json!(value))), CLEAN, "{key}");
        }
    }

    #[test]
    fn a_key_names_its_value_however_it_is_spelled() {
        for key in ["card", "cardNumber", "card_number", "CARD-NUMBER", "cardnumber", "creditcardno", "cards2", "customerCreditCard", "ccNumber"] {
            assert_eq!(read(&under(key, json!("4111111111111111"))), found(&["CREDIT_CARD"]), "{key}");
        }
        for key in ["ssn", "SSN", "userSsn", "SSNValue", "social_security_number", "socialSecurityNumber"] {
            assert_eq!(read(&under(key, json!("123-45-6789"))), found(&["US_SSN"]), "{key}");
        }
        for key in ["steuerId", "steuer_id", "SteuerID", "steuer-id"] {
            assert_eq!(read(&under(key, json!("36574261809"))), found(&["DE_TAX_ID"]), "{key}");
        }
        for key in ["codiceFiscale", "codice_fiscale", "CodiceFiscale"] {
            assert_eq!(read(&under(key, json!("RCCMNL83S18D969H"))), found(&["IT_FISCAL_CODE"]), "{key}");
        }
        for key in ["niNumber", "NINumber", "ni_number"] {
            assert_eq!(read(&under(key, json!("AB123456C"))), found(&["UK_NINO"]), "{key}");
        }
    }

    #[test]
    fn a_key_is_cut_into_words() {
        assert_eq!(key_words("cardNumber"), ["card", "Number"]);
        assert_eq!(key_words("__card__number_"), ["card", "number"]);
        assert_eq!(key_words("IBANCode"), ["IBAN", "Code"]);
        assert_eq!(key_words("line2Card"), ["line2", "Card"]);
        assert_eq!(key_words("sécuritéSociale"), ["sécurité", "Sociale"]);
        assert!(key_words("_-").is_empty());
    }

    /// The word is looked for within 48 bytes of the number, on each side; the
    /// key and its `": "` are part of the text before it.
    #[test]
    fn a_word_too_far_from_the_number_does_not_name_it() {
        let before = |gap: String| read(&json!({"ssn": format!("{gap}123-45-6789")}));
        assert_eq!(before(".".repeat(43)), found(&["US_SSN"]));
        assert_eq!(before(".".repeat(44)), CLEAN);
        // Bytes, not characters: `…` is three.
        assert_eq!(before("…".repeat(14)), found(&["US_SSN"]));
        assert_eq!(before("…".repeat(15)), CLEAN);
        let after = |gap: usize| read(&json!({"value": format!("123-45-6789{}ssn", ".".repeat(gap))}));
        assert_eq!(after(45), found(&["US_SSN"]));
        assert_eq!(after(46), CLEAN);
    }

    #[test]
    fn only_the_end_of_a_long_key_names() {
        let long = "é_".repeat(10_000);
        assert_eq!(read(&under(&format!("{long}ssn"), json!("123-45-6789"))), found(&["US_SSN"]));
        assert_eq!(read(&under(&format!("ssn{long}"), json!("123-45-6789"))), CLEAN);
    }

    #[test]
    fn a_whole_number_is_read_however_it_is_written() {
        let parsed = |text: &str| read(&serde_json::from_str(text).unwrap());
        for text in [r#"{"ssn":123456789}"#, r#"{"ssn":123456789.0}"#, r#"{"ssn":1.23456789e8}"#] {
            assert_eq!(parsed(text), found(&["US_SSN"]), "{text}");
        }
        for text in [r#"{"card":4111111111111111}"#, r#"{"card":4.111111111111111e15}"#] {
            assert_eq!(parsed(text), found(&["CREDIT_CARD"]), "{text}");
        }
        for text in [r#"{"ssn":-123456789}"#, r#"{"ssn":123456789.5}"#, r#"{"ssn":1e300}"#] {
            assert_eq!(parsed(text), CLEAN, "{text}");
        }
        assert_eq!(whole(&Number::from_f64(EXACT_FLOAT).unwrap()), Some(9_007_199_254_740_992));
        assert_eq!(whole(&Number::from_f64(EXACT_FLOAT + 2.0).unwrap()), None);
        assert_eq!(whole(&Number::from(u64::MAX)), Some(u64::MAX));
    }

    #[test]
    fn each_item_of_an_array_stands_under_its_key() {
        assert_eq!(read(&json!({"ssn": ["none yet", ["123-45-6789"]]})), found(&["US_SSN"]));
        assert_eq!(read(&json!({"ssn": "[\"123-45-6789\"]"})), found(&["US_SSN"]));
        // Items are not put together.
        assert_eq!(read(&json!({"card": ["4111", "1111", "1111", "1111"]})), CLEAN);
    }

    #[test]
    fn a_key_that_says_only_number_is_read_with_the_one_around_it() {
        for inner in ["number", "Number", "no", "value", "card_code"] {
            let v = json!({"card": under(inner, json!("4111111111111111"))});
            assert_eq!(read(&v), found(&["CREDIT_CARD"]), "{inner}");
        }
        assert_eq!(read(&json!({"card": [{"value": {"number": "4111111111111111"}}]})), found(&["CREDIT_CARD"]));
        assert_eq!(read(&json!({"steuer": {"no": "36574261809"}})), CLEAN);
        // A key that says something else is its own.
        assert_eq!(read(&json!({"card": {"order": "4111111111111111"}})), CLEAN);
        assert_eq!(read(&json!({"card": {"order_number": "4111111111111111"}})), CLEAN);
    }

    #[test]
    fn a_naming_word_is_a_whole_word() {
        for text in ["cc", "my cc:", "_cc_", "ccs", "cc2", "ccnumber", "access cc"] {
            assert!(holds_word(text, "cc"), "{text}");
        }
        for text in ["", "c", "account", "success", "access", "ccx", "écc", "cc2x"] {
            assert!(!holds_word(text, "cc"), "{text}");
        }
        // A name of several words: apart by two characters at most, or written as one.
        for text in ["social security", "social_security", "socialsecurity", "my social. security", "social securityno"] {
            assert!(holds_word(text, "social security"), "{text}");
        }
        for text in ["social", "security", "social - security", "socialxsecurity", "asocial security", "social securityx"] {
            assert!(!holds_word(text, "social security"), "{text}");
        }
        // Cut by the window, a word that starts before it does not count.
        let v = |gap: usize| read(&json!({"value": format!("xcard{}4111111111111111", ".".repeat(gap))}));
        assert_eq!(v(44), CLEAN);
        assert_eq!(read(&json!({"value": format!("x card{}4111111111111111", ".".repeat(44))})), found(&["CREDIT_CARD"]));
    }

    #[test]
    fn a_number_found_twice_is_one_entity() {
        let v = json!({
            "ssn": ["123-45-6789", "123-45-6789"],
            "note": "ssn 123-45-6789, card 5500 0000 0000 0004",
        });
        assert_eq!(read(&v), found(&["CREDIT_CARD", "US_SSN"]));
    }

    /// Each finding is looked at where it stands, after wide characters and
    /// after others that no word names.
    #[test]
    fn the_one_named_number_among_many_is_found() {
        let bare = "é 4111111111111111 ".repeat(50);
        let filler = "… ".repeat(40);
        assert_eq!(read(&json!({"value": format!("{bare}{filler}{bare}")})), CLEAN);
        assert_eq!(
            read(&json!({"value": format!("account {bare}{filler}card 4111111111111111{filler}{bare}")})),
            found(&["CREDIT_CARD"])
        );
    }

    #[test]
    fn a_number_in_a_key_is_not_a_finding() {
        assert_eq!(read(&json!({"card 4111 1111 1111 1111": "on file today"})), CLEAN);
        assert_eq!(read(&json!({"text": "card 4111 1111 1111 1111"})), found(&["CREDIT_CARD"]));
    }

    #[test]
    fn digits_that_are_not_ascii_are_not_found() {
        assert_eq!(read(&json!({"card": "４１１１１１１１１１１１１１１１"})), CLEAN);
        assert_eq!(read(&json!({"card": "٤١١١١١١١١١١١١١١١"})), CLEAN);
        assert_eq!(read(&json!({"card": "4111111111111111"})), found(&["CREDIT_CARD"]));
    }

    #[test]
    fn the_shortest_text_is_read() {
        let shortest = "1234567L";
        assert_eq!(shortest.len(), SHORTEST);
        assert_eq!(read(&json!({"dni": shortest})), found(&["ES_NIF"]));
    }

    /// Every name of the table finds itself, however it is spelled there: no word is
    /// lost when it is brought to its plain form.
    #[test]
    fn every_name_is_held_by_its_own_spellings() {
        let words = Reader::new(all(), 0.5).words;
        assert!(words.iter().any(|(_, w)| w == "securite sociale") && words.iter().any(|(_, w)| w == "cod fisc"));
        for r in engine().recognizers.iter().filter(|r| ARGUMENT_ENTITIES.contains(&r.entity_type.as_str())) {
            for word in &r.context {
                let name = name_of(word);
                assert!(name.is_ascii() && !name.is_empty(), "{word}");
                for spelled in [plain(word), name.replace(' ', "_"), name.replace(' ', "")] {
                    assert!(holds_word(&spelled, &name), "{spelled}");
                    assert!(!holds_word(&format!("x{spelled}"), &name), "x{spelled}");
                }
            }
        }
    }

    #[test]
    fn a_value_below_the_depth_is_unread_and_said_so() {
        let v = json!({"ssn": "123-45-6789"});
        // The value itself is one level below its object.
        assert_eq!(read(&in_arrays(v.clone(), MAX_DEPTH - 1)), found(&["US_SSN"]));
        assert_eq!(read(&in_arrays(v.clone(), MAX_DEPTH)), UNREAD);
        // A document in a string counts in the same depth.
        let held = (0..4).fold(v, |v, _| in_string(&v));
        assert_eq!(read(&in_arrays(held.clone(), MAX_DEPTH - 9)), found(&["US_SSN"]));
        assert_eq!(read(&in_arrays(held, MAX_DEPTH - 8)), UNREAD);
    }

    #[test]
    fn a_value_past_the_count_is_unread_and_said_so() {
        // The object, the list and the number are three more.
        let v = |items: usize| json!({"list": vec![0; items], "ssn": "123-45-6789"});
        assert_eq!(read(&v(MAX_VALUES - 3)), found(&["US_SSN"]));
        assert_eq!(read(&v(MAX_VALUES - 2)), UNREAD);
        // In an array too.
        let v = |items: usize| json!({"ssn": [vec![0; items], "123-45-6789"]});
        assert_eq!(read(&v(MAX_VALUES - 4)), found(&["US_SSN"]));
        assert_eq!(read(&v(MAX_VALUES - 3)), UNREAD);
    }

    #[test]
    fn a_text_past_the_bytes_is_unread_and_said_so() {
        let v = |bytes: usize| json!({"file": " ".repeat(bytes), "ssn": "123-45-6789"});
        let number = "123-45-6789".len();
        assert_eq!(read(&v(MAX_BYTES - number)), found(&["US_SSN"]));
        assert_eq!(read(&v(MAX_BYTES - number + 1)), UNREAD);
        // One text that does not fit hides nothing that does.
        assert_eq!(read(&v(MAX_BYTES + 1)), ArgumentReading { complete: false, ..found(&["US_SSN"]) });
    }

    /// Strings that name, hold, or almost hold a number, and that are cut,
    /// opened or refused on the way.
    fn any_text() -> impl Strategy<Value = String> {
        let sample = prop::sample::select(SAMPLES.to_vec());
        prop_oneof![
            sample.clone().prop_map(|s| s.2.to_string()),
            sample.prop_map(|s| format!("{} {}", s.1, s.2)),
            "\\PC{0,24}",
            "[0-9٠-٩０-９ XZaé.-]{0,40}",
            "[\\[\\]{}\":,0-9 \\\\]{0,24}",
        ]
    }

    fn any_json() -> impl Strategy<Value = Value> {
        let key = prop_oneof![
            prop::sample::select(SAMPLES.to_vec()).prop_map(|s| s.1.to_string()),
            "\\PC{0,12}",
            "[a-zA-Zé_-]{0,100}",
        ];
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<f64>().prop_map(Value::from),
            any_text().prop_map(Value::from),
        ];
        leaf.prop_recursive(6, 48, 5, move |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                prop::collection::vec((key.clone(), inner.clone()), 0..5)
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
                inner.prop_map(|v| Value::String(v.to_string())),
            ]
        })
    }

    proptest! {
        /// Any arguments are read to the end, and what comes back is names from
        /// the closed list: no digit of a value, no text, no key.
        #[test]
        fn a_result_holds_names_only(v in any_json()) {
            let reading = read(&v);
            prop_assert!(reading.complete);
            if let Some(f) = reading.finding {
                prop_assert!(!f.entities.is_empty());
                prop_assert_eq!(f.confidence, 1.0);
                let listed: Vec<&str> =
                    ARGUMENT_ENTITIES.iter().copied().filter(|e| f.entities.iter().any(|x| x == e)).collect();
                prop_assert_eq!(&f.entities, &listed);
                prop_assert!(!f.entities.concat().contains(char::is_numeric));
            }
        }

        /// A finding is the same wherever its object stands: in arrays, in
        /// objects, and in documents held in strings, down to the depth bound.
        #[test]
        fn a_finding_survives_wrapping(
            sample in prop::sample::select(SAMPLES.to_vec()),
            wraps in prop::collection::vec(0u8..3, 0..=MAX_DEPTH - 9),
        ) {
            let mut v = under(sample.1, json!(sample.2));
            // Each string doubles the escapes of the one inside it.
            let mut strings = 0;
            for wrap in wraps {
                v = match wrap {
                    0 if strings < 4 => {
                        strings += 1;
                        in_string(&v)
                    }
                    1 => json!({"note": "see below", "inner": v, "limit": 10}),
                    _ => json!(["first", v]),
                };
            }
            prop_assert_eq!(read(&v), found(&[sample.0]));
        }

        /// The order of keys, and of items, changes nothing. Within the bounds
        /// only: past one, what is left out is what comes last.
        #[test]
        fn the_order_does_not_matter(samples in Just(SAMPLES.to_vec()).prop_shuffle(), taken in 1usize..=9) {
            let taken = &samples[..taken];
            let want: Vec<&str> =
                ARGUMENT_ENTITIES.iter().copied().filter(|e| taken.iter().any(|s| s.0 == *e)).collect();
            let members: Vec<String> = taken.iter().map(|s| format!("{:?}:{:?}", s.1, s.2)).collect();
            let object: Value = serde_json::from_str(&format!("{{{}}}", members.join(","))).unwrap();
            prop_assert_eq!(read(&object), found(&want));
            let list: Vec<Value> = taken.iter().map(|s| under(s.1, json!(s.2))).collect();
            prop_assert_eq!(read(&Value::Array(list)), found(&want));
        }
    }
}
