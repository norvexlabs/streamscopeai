//! The text that names a secret, `secret://<store>/<path>[#<field>]`, and the
//! grant that lets an organisation use it.
//!
//! What is accepted is the canonical form: nothing is repaired, so one secret has
//! one spelling and a grant is a comparison of whole segments. `?`, `#/` and `%`
//! are refused and kept for a later meaning.

use std::fmt;

/// What a reference starts with, in any mix of case.
const SCHEME: &str = "secret://";
/// The longest reference.
const MAX_LEN: usize = 1024;
/// The longest segment, field or name inside one.
const MAX_PART: usize = 255;
/// The longest store name.
const MAX_STORE: usize = 32;

/// Why a text is not a reference, for the administrator who wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReferenceError {
    #[error("a reference is the whole value: secret://store/path#field, with nothing before or after it")]
    NotAlone,
    #[error("a reference has at most 1,024 characters")]
    TooLong,
    #[error("the name of the store is lower-case letters, digits and '-', and starts with a letter")]
    Store,
    #[error("each part of the path is letters, digits, '_', '-' and '.', and does not start with '.'")]
    Path,
    #[error("the field after '#' is one name of letters, digits, '_', '-' and '.'")]
    Field,
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_segment(s: &str) -> bool {
    (1..=MAX_PART).contains(&s.len()) && !s.starts_with('.') && s.bytes().all(is_name_byte)
}

/// The name an operator gave a store. It is permanent: references hold it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StoreName(String);

impl StoreName {
    pub fn parse(s: &str) -> Result<Self, ReferenceError> {
        let ok = s.len() <= MAX_STORE
            && s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok { Ok(Self(s.to_string())) } else { Err(ReferenceError::Store) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a secret is in its store: one or more segments, joined by `/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretPath(String);

impl SecretPath {
    pub fn parse(s: &str) -> Result<Self, ReferenceError> {
        if s.len() <= MAX_LEN && s.split('/').all(is_segment) { Ok(Self(s.to_string())) } else { Err(ReferenceError::Path) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl DoubleEndedIterator<Item = &str> + Clone {
        self.0.split('/')
    }

    /// The one segment, for a store whose names are flat.
    pub fn single(&self) -> Option<&str> {
        (!self.0.contains('/')).then_some(self.0.as_str())
    }
}

/// A reference, parsed. Printing it gives back the text it was parsed from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub store: StoreName,
    pub path: SecretPath,
    /// `None`: the whole value.
    pub field: Option<String>,
}

impl SecretRef {
    pub fn parse(text: &str) -> Result<Self, ReferenceError> {
        if text.len() > MAX_LEN {
            return Err(ReferenceError::TooLong);
        }
        let rest = text.strip_prefix(SCHEME).ok_or(ReferenceError::NotAlone)?;
        let (rest, field) = match rest.split_once('#') {
            Some((rest, field)) => (rest, Some(field)),
            None => (rest, None),
        };
        let (store, path) = rest.split_once('/').ok_or(ReferenceError::Path)?;
        let is_field = |f: &str| (1..=MAX_PART).contains(&f.len()) && f.bytes().all(is_name_byte);
        if field.is_some_and(|f| !is_field(f)) {
            return Err(ReferenceError::Field);
        }
        Ok(Self { store: StoreName::parse(store)?, path: SecretPath::parse(path)?, field: field.map(str::to_string) })
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.store.0, self.path.0)?;
        self.field.as_ref().map_or(Ok(()), |field| write!(f, "#{field}"))
    }
}

/// What a credential column or a form holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored<'a> {
    Reference(SecretRef),
    /// Anything else: a sealed value in a column, a plain one in a form.
    Value(&'a str),
}

impl<'a> Stored<'a> {
    /// A text that holds `secret://` anywhere, in any mix of case, is one whole
    /// reference or an error. It is never a value, so it is never sent as one. A
    /// sealed value is base64, which has no `:`.
    pub fn parse(text: &'a str) -> Result<Self, ReferenceError> {
        let mentions = text.as_bytes().windows(SCHEME.len()).any(|w| w.eq_ignore_ascii_case(SCHEME.as_bytes()));
        if mentions { SecretRef::parse(text).map(Self::Reference) } else { Ok(Self::Value(text)) }
    }
}

/// Which secrets of a store an organisation may use: those whose path starts with
/// these segments. No segment is the whole store.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Grant {
    pub store: StoreName,
    /// `None`: the whole store.
    pub prefix: Option<SecretPath>,
}

impl Grant {
    /// `prefix` as it is stored: canonical, without a slash at the end. Empty is
    /// the whole store.
    pub fn parse(store: &str, prefix: &str) -> Result<Self, ReferenceError> {
        let prefix = (!prefix.is_empty()).then(|| SecretPath::parse(prefix)).transpose()?;
        Ok(Self { store: StoreName::parse(store)?, prefix })
    }

    pub fn covers(&self, reference: &SecretRef) -> bool {
        self.store == reference.store
            && self.prefix.as_ref().is_none_or(|prefix| {
                let mut path = reference.path.segments();
                prefix.segments().all(|segment| path.next() == Some(segment))
            })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_reference_is_a_store_a_path_and_maybe_a_field() {
        let whole = SecretRef::parse("secret://main/acme/openai").unwrap();
        assert_eq!((whole.store.as_str(), whole.path.as_str(), whole.field), ("main", "acme/openai", None));
        let field = SecretRef::parse("secret://main/openai#.docker.config").unwrap();
        assert_eq!(field.field.as_deref(), Some(".docker.config"));
        assert_eq!(field.path.single(), Some("openai"));
        assert_eq!(SecretPath::parse("a/b").unwrap().single(), None);
    }

    #[test]
    fn what_a_store_could_read_in_two_ways_is_refused() {
        for (text, why) in [
            ("secret://main/acme/../other", ReferenceError::Path),
            ("secret://main/acme//openai", ReferenceError::Path),
            ("secret://main/acme/./openai", ReferenceError::Path),
            ("secret://main/acme/openai/", ReferenceError::Path),
            ("secret://main//acme", ReferenceError::Path),
            ("secret://main/", ReferenceError::Path),
            ("secret://main", ReferenceError::Path),
            ("secret://main/acme%2fopenai", ReferenceError::Path),
            ("secret://main/acme\\openai", ReferenceError::Path),
            ("secret://main/acme?version=2", ReferenceError::Path),
            ("secret://main/acme;x", ReferenceError::Path),
            ("secret://main/a b", ReferenceError::Path),
            ("secret://main/é", ReferenceError::Path),
            ("secret://main/a#", ReferenceError::Field),
            ("secret://main/a#/b", ReferenceError::Field),
            ("secret://main/a#b#c", ReferenceError::Field),
            ("secret://Main/a", ReferenceError::Store),
            ("secret://1main/a", ReferenceError::Store),
            ("secret:///a", ReferenceError::Store),
            ("SECRET://main/a", ReferenceError::NotAlone),
        ] {
            assert_eq!(SecretRef::parse(text), Err(why), "{text}");
        }
    }

    #[test]
    fn the_limits_hold_on_both_sides() {
        let long = |n| format!("secret://main/{}", "a".repeat(n));
        assert!(SecretRef::parse(&long(255)).is_ok() && SecretRef::parse(&long(256)).is_err());
        let store = |n| SecretRef::parse(&format!("secret://{}/a", "a".repeat(n)));
        assert!(store(32).is_ok() && store(33).is_err());
        let text = |n: usize| {
            let head = "secret://m/";
            let mut path = "a/".repeat((n - head.len()) / 2);
            if path.len() < n - head.len() { path.push('b') } else { path.replace_range(path.len() - 2.., "bb") }
            format!("{head}{path}")
        };
        for (n, ok) in [(1023, true), (1024, true), (1025, false)] {
            assert_eq!(text(n).len(), n);
            assert_eq!(SecretRef::parse(&text(n)).is_ok(), ok, "{n}");
        }
    }

    #[test]
    fn a_text_around_a_reference_is_an_error_and_never_a_value() {
        for text in ["Bearer secret://main/a#b", " secret://main/a", "SeCrEt://main/a", "secret://", "x secret://"] {
            assert!(Stored::parse(text).is_err(), "{text}");
        }
        for text in ["sk-plain", "", "secret:/main", "https://secret.example.com"] {
            assert_eq!(Stored::parse(text), Ok(Stored::Value(text)));
        }
    }

    #[test]
    fn a_sealed_value_is_never_a_reference_nor_the_other_way_round() {
        let ring = crate::crypto::Ring::for_test([7; 32]);
        let sealed = ring.seal("secret://main/a#b").unwrap();
        assert_eq!(Stored::parse(&sealed), Ok(Stored::Value(sealed.as_str())));
        assert!(ring.open("secret://main/a#b").is_err());
    }

    #[test]
    fn a_grant_covers_whole_segments_of_its_store_only() {
        let reference = |t: &str| SecretRef::parse(t).unwrap();
        let grant = Grant::parse("main", "acme").unwrap();
        for (text, covered) in [
            ("secret://main/acme", true),
            ("secret://main/acme/openai#key", true),
            ("secret://main/acme2/openai", false),
            ("secret://main/Acme/openai", false),
            ("secret://main/other/acme", false),
            ("secret://other/acme/openai", false),
        ] {
            assert_eq!(grant.covers(&reference(text)), covered, "{text}");
        }
        let whole = Grant::parse("main", "").unwrap();
        assert!(whole.covers(&reference("secret://main/x/y")) && !whole.covers(&reference("secret://other/x")));
        for bad in ["acme/", "/acme", "acme//x", "..", "a%"] {
            assert!(Grant::parse("main", bad).is_err(), "{bad}");
        }
    }

    proptest! {
        /// What is accepted prints back to the same bytes.
        #[test]
        fn accepted_text_is_canonical(text in "(secret://)?[a-zA-Z0-9/#.%?_ -]{0,60}") {
            if let Ok(reference) = SecretRef::parse(&text) {
                prop_assert_eq!(reference.to_string(), text);
            }
        }

        /// The path is sent as it is written: an HTTP client makes the same segments of it.
        #[test]
        fn a_url_keeps_the_segments(path in "[a-zA-Z0-9_.-]{1,8}(/[a-zA-Z0-9_.-]{1,8}){0,4}") {
            if let Ok(path) = SecretPath::parse(&path) {
                let url = url::Url::parse(&format!("https://store.example.com/v1/{}", path.as_str())).unwrap();
                let sent: Vec<&str> = url.path_segments().unwrap().skip(1).collect();
                prop_assert_eq!(sent, path.segments().collect::<Vec<_>>());
            }
        }

        #[test]
        fn a_grant_is_a_comparison_of_lists(
            prefix in "[ab]{1,2}(/[ab]{1,2}){0,2}",
            path in "[ab]{1,2}(/[ab]{1,2}){0,3}",
        ) {
            let covered = Grant::parse("s", &prefix).unwrap().covers(&SecretRef::parse(&format!("secret://s/{path}")).unwrap());
            let (prefix, path): (Vec<_>, Vec<_>) = (prefix.split('/').collect(), path.split('/').collect());
            prop_assert_eq!(covered, path.starts_with(&prefix));
        }

        #[test]
        fn nothing_panics_and_a_mention_is_never_a_value(text in any::<String>(), before in ".{0,4}", after in ".{0,20}") {
            let _ = Stored::parse(&text);
            let mention = format!("{before}secret://{after}");
            prop_assert!(!matches!(Stored::parse(&mention), Ok(Stored::Value(_))));
        }
    }
}
