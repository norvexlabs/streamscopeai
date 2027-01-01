//! What a kind of store must answer, whatever its own protocol says.
//!
//! There is no general error: each kind decides which [`Outcome`] each of its
//! answers is, because the consequence differs. "Not there" and "denied" stop a
//! value at once; "unavailable" keeps the last one for a limited time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use tokio::time::Instant;

use super::reference::SecretPath;

/// The longest value used as a credential.
pub const MAX_VALUE: usize = 64 * 1024;

/// Texts that a store or its agent shows in the place of a value. None is ever a
/// credential.
const MASKS: [&str; 3] = ["<no value>", "<hidden-by-infisical>", "*** Not Valid For Display ***"];

/// One kind of store, set up for one declared store.
pub trait Backend: Send + Sync {
    /// Whether the store can hold a secret at `path`, or a grant start with it,
    /// without asking it. The error is a sentence for the administrator. A name is
    /// never changed to fit.
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str>;

    /// Whether a reference must name a field: the store's items have several.
    fn needs_field(&self) -> bool {
        false
    }

    /// Read the secret now. A sign-in that ended is made again inside, once.
    /// `fresh`: the last value was refused, so a cache of the store's own is skipped
    /// where it has one.
    fn read<'a>(&'a self, path: &'a SecretPath, fresh: bool) -> BoxFuture<'a, Outcome>;
}

/// What a read gave.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Value {
        content: Content,
        /// The store's own version, to show. Many have none, so nothing depends on it.
        version: Option<String>,
    },
    /// Absent, deleted, archived or turned off.
    NotFound,
    /// The store knows who asks and refuses.
    Denied,
    /// The store answers both alike.
    NotFoundOrDenied,
    /// It is there and cannot be a credential.
    Unusable(Unusable),
    /// Everything else: no answer, too many reads, a sign-in refused, an answer the
    /// kind does not know.
    Unavailable(Unavailable),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    #[error("the secret is not text")]
    NotText,
    #[error("the secret is longer than 64 KiB")]
    TooLarge,
    #[error("the secret is empty")]
    Empty,
    /// The store shows a text in place of the value.
    #[error("the store hides this value from the gateway")]
    Masked,
    #[error("the reference names a field, but the secret is not a JSON object with fields")]
    NoFields,
    #[error("the secret has several fields: add #field to the reference")]
    FieldNeeded,
    #[error("the secret has no field of this name")]
    NoSuchField,
    #[error("the field is not a text that the gateway can read")]
    FieldNotText,
    #[error("several fields of the secret have this name")]
    FieldNotUnique,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    pub why: Why,
    /// How long the store asks to wait.
    pub retry_after: Option<Duration>,
    /// For the log: a status and the store's own code. **Never its message**, which
    /// can hold what was sent.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    #[error("the platform does not allow the internal address of the store: a platform administrator lists it in Settings, Egress")]
    NotAllowed,
    /// No connection, or no answer in time.
    #[error("the store cannot be reached")]
    Unreachable,
    /// The store answered that it cannot now, or sent us somewhere else.
    #[error("the store answers with an error")]
    Failing,
    #[error("the store received too many reads")]
    Throttled,
    /// It says nothing about this secret.
    #[error("the store refused the gateway's own sign-in")]
    SignInRefused,
    #[error("the store gave an answer that the gateway does not know")]
    Unknown,
}

impl Unavailable {
    pub fn new(why: Why, detail: impl Into<String>) -> Self {
        Self { why, retry_after: None, detail: detail.into() }
    }
}

impl From<Unavailable> for Outcome {
    fn from(u: Unavailable) -> Self {
        Self::Unavailable(u)
    }
}

/// What a secret holds. No `Debug` of a value.
#[derive(Clone, PartialEq)]
pub enum Content {
    /// One text.
    Text(Arc<str>),
    /// An item with named fields.
    Fields(BTreeMap<String, serde_json::Value>),
    /// An item whose fields may share a name: `repeated` holds the names that mean none.
    FieldsAndRepeated { fields: BTreeMap<String, serde_json::Value>, repeated: BTreeSet<String> },
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Fields(fields) | Self::FieldsAndRepeated { fields, .. } => f.debug_set().entries(fields.keys()).finish(),
        }
    }
}

impl Content {
    pub fn text(value: impl Into<Arc<str>>) -> Self {
        Self::Text(value.into())
    }

    /// Whether the text, or a field, holds nothing.
    pub fn has_blank(&self) -> bool {
        match self {
            Self::Text(text) => text.trim().is_empty(),
            Self::Fields(fields) | Self::FieldsAndRepeated { fields, .. } => {
                fields.values().any(|value| value.as_str().is_some_and(|text| text.trim().is_empty()))
            }
        }
    }

    /// The credential that a reference with `field` means. The field is one exact
    /// name; without one, the whole text.
    pub fn credential(&self, field: Option<&str>) -> Result<Arc<str>, Unusable> {
        let value: Arc<str> = match (self, field) {
            (Self::Text(text), None) => text.clone(),
            (Self::Fields(_) | Self::FieldsAndRepeated { .. }, None) => return Err(Unusable::FieldNeeded),
            (Self::FieldsAndRepeated { repeated, .. }, Some(name)) if repeated.contains(name) => return Err(Unusable::FieldNotUnique),
            (Self::Fields(fields) | Self::FieldsAndRepeated { fields, .. }, Some(name)) => text_of(fields.get(name))?,
            (Self::Text(text), Some(name)) => {
                let fields: BTreeMap<String, serde_json::Value> = serde_json::from_str(text).map_err(|_| Unusable::NoFields)?;
                text_of(fields.get(name))?
            }
        };
        // `echo` and an editor add a line end to what they store, and no credential ends
        // with one: a header cannot carry it. One inside, as in a key file, is kept.
        let text = value.trim_suffix('\n').trim_suffix('\r');
        let value = if text.len() == value.len() { value.clone() } else { text.into() };
        if value.trim().is_empty() {
            return Err(Unusable::Empty);
        }
        if value.len() > MAX_VALUE {
            return Err(Unusable::TooLarge);
        }
        if MASKS.contains(&value.trim()) {
            return Err(Unusable::Masked);
        }
        Ok(value)
    }
}

fn text_of(value: Option<&serde_json::Value>) -> Result<Arc<str>, Unusable> {
    match value {
        None => Err(Unusable::NoSuchField),
        Some(serde_json::Value::String(text)) => Ok(text.as_str().into()),
        Some(_) => Err(Unusable::FieldNotText),
    }
}

/// What a store's answer says about the access it was asked with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// It was taken, or the answer says nothing about it.
    Good,
    /// It ended: sign in again.
    Ended,
    /// "Not allowed", which this store says for an ended access too. A new sign-in is
    /// tried only for one older than [`UNCLEAR_AGE`]: else every secret that the store
    /// denies would cost it a sign-in at each read.
    Unclear,
}

/// See [`Access::Unclear`].
const UNCLEAR_AGE: Duration = Duration::from_secs(60);

struct Held<T> {
    access: T,
    since: Instant,
    until: Instant,
}

const LONGEST_LIFE: Duration = Duration::from_secs(24 * 3600);

/// How long a refused sign-in is believed. Every secret of a store asks for the same
/// one, and a store may lock an identity after a few that are wrong.
const REFUSED_PAUSE: Duration = Duration::from_secs(60);

/// The access a sign-in gave, kept until it ends and made again by one caller at a
/// time: the others wait for it.
pub struct SignedIn<T> {
    held: tokio::sync::Mutex<Option<Held<T>>>,
    refused: std::sync::Mutex<Option<(Instant, Unavailable)>>,
}

impl<T> Default for SignedIn<T> {
    fn default() -> Self {
        Self { held: tokio::sync::Mutex::new(None), refused: std::sync::Mutex::new(None) }
    }
}

impl<T: Clone + PartialEq> SignedIn<T> {
    /// The access held, or what `sign_in` gives: it, and how long it lives.
    async fn get(&self, sign_in: impl Future<Output = Result<(T, Duration), Unavailable>>) -> Result<T, Unavailable> {
        let mut held = self.held.lock().await;
        if let Some(held) = &*held
            && Instant::now() < held.until
        {
            return Ok(held.access.clone());
        }
        // A sign-in that fails leaves none: the next caller tries.
        *held = None;
        let refused = || self.refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, why)) = &*refused()
            && at.elapsed() < REFUSED_PAUSE
        {
            return Err(why.clone());
        }
        let since = Instant::now();
        let (access, life) = sign_in.await.inspect_err(|e| {
            if e.why == Why::SignInRefused {
                *refused() = Some((Instant::now(), e.clone()));
            }
        })?;
        // The store says how long: a day at most is believed.
        let life = life.min(LONGEST_LIFE);
        // Renewed before it ends, so that none ends on its way to the store.
        let margin = Duration::from_secs(60).min(life / 5);
        *held = Some(Held { access: access.clone(), since, until: since + (life - margin) });
        Ok(access)
    }

    /// Forget `refused`, unless another caller has replaced it. False: it is too young
    /// for an unclear answer to be about it.
    async fn forget(&self, refused: &T, said: Access) -> bool {
        let mut held = self.held.lock().await;
        match &*held {
            Some(h) if h.access == *refused => {
                let end = said == Access::Ended || h.since.elapsed() > UNCLEAR_AGE;
                if end {
                    *held = None;
                }
                end
            }
            _ => true,
        }
    }
}

/// Read with the access held; when the store no longer takes it, sign in and read once
/// more: what the store says then stands.
pub async fn read_signed_in<T, S, R>(held: &SignedIn<T>, sign_in: impl Fn() -> S, read: impl Fn(T) -> R) -> Outcome
where
    T: Clone + PartialEq,
    S: Future<Output = Result<(T, Duration), Unavailable>>,
    R: Future<Output = (Outcome, Access)>,
{
    let access = match held.get(sign_in()).await {
        Ok(access) => access,
        Err(e) => return e.into(),
    };
    let (outcome, said) = read(access.clone()).await;
    if said == Access::Good || !held.forget(&access, said).await {
        return outcome;
    }
    match held.get(sign_in()).await {
        Ok(access) => read(access).await.0,
        Err(e) => e.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    fn fields(json: serde_json::Value) -> Content {
        Content::Fields(serde_json::from_value(json).unwrap())
    }

    #[test]
    fn a_reference_means_one_text_or_says_why_not() {
        let item = fields(serde_json::json!({ "key": "sk", "a.b": "dot", "n": 5, "o": {"b": "x"}, "e": " " }));
        let whole = Content::text(r#"{"key":"sk","n":5}"#);
        let plain = Content::text("sk-plain");
        for (content, field, expected) in [
            (&item, Some("key"), Ok("sk")),
            // A dot is only a dot.
            (&item, Some("a.b"), Ok("dot")),
            (&item, Some("o.b"), Err(Unusable::NoSuchField)),
            (&item, Some("KEY"), Err(Unusable::NoSuchField)),
            (&item, Some("n"), Err(Unusable::FieldNotText)),
            (&item, Some("o"), Err(Unusable::FieldNotText)),
            (&item, Some("e"), Err(Unusable::Empty)),
            // Never a default field, never a dump of the item.
            (&item, None, Err(Unusable::FieldNeeded)),
            (&whole, None, Ok(r#"{"key":"sk","n":5}"#)),
            (&whole, Some("key"), Ok("sk")),
            (&plain, None, Ok("sk-plain")),
            (&plain, Some("key"), Err(Unusable::NoFields)),
            (&Content::text("[1]"), Some("key"), Err(Unusable::NoFields)),
            (&Content::text(""), None, Err(Unusable::Empty)),
            (&Content::text("sk-1\n"), None, Ok("sk-1")),
            (&Content::text("sk-1\r\n"), None, Ok("sk-1")),
            (&Content::text("-----BEGIN\nabc\n-----END\n"), None, Ok("-----BEGIN\nabc\n-----END")),
            (&fields(serde_json::json!({ "key": "sk-1\n" })), Some("key"), Ok("sk-1")),
            (&Content::text("<no value>"), None, Err(Unusable::Masked)),
            (&Content::text("<hidden-by-infisical>\n"), None, Err(Unusable::Masked)),
        ] {
            assert_eq!(content.credential(field).as_deref(), expected.as_ref().copied(), "{content:?} {field:?}");
        }
        let long = |n| Content::text("a".repeat(n)).credential(None).is_ok();
        assert!(long(MAX_VALUE) && !long(MAX_VALUE + 1));
        assert!(!format!("{item:?}{plain:?}").contains("sk"));
    }

    const LIFE: Duration = Duration::from_secs(600);

    #[tokio::test(start_paused = true)]
    async fn a_burst_signs_in_once_and_an_ended_access_is_made_again_once() {
        let (signed, count) = (SignedIn::default(), AtomicU32::new(0));
        let sign_in = || async {
            tokio::task::yield_now().await;
            Ok((count.fetch_add(1, Ordering::SeqCst), LIFE))
        };
        let read = |access| async move {
            tokio::task::yield_now().await;
            if access == 0 { (Outcome::Denied, Access::Ended) } else { (Outcome::NotFound, Access::Good) }
        };
        let burst = futures::future::join_all((0..20).map(|_| read_signed_in(&signed, sign_in, read))).await;
        assert!(burst.iter().all(|o| *o == Outcome::NotFound));
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // It is renewed before its end, not at it.
        tokio::time::advance(LIFE - Duration::from_secs(61)).await;
        assert_eq!(signed.get(sign_in()).await, Ok(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(signed.get(sign_in()).await, Ok(2));
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_denied_costs_no_sign_in_each_time() {
        let (signed, count) = (SignedIn::default(), AtomicU32::new(0));
        let denied = || {
            read_signed_in(
                &signed,
                || async { Ok((count.fetch_add(1, Ordering::SeqCst), LIFE)) },
                |_| async { (Outcome::Denied, Access::Unclear) },
            )
        };
        for (wait, sign_ins) in [(0, 1), (60, 1), (1, 2), (1, 2)] {
            tokio::time::advance(Duration::from_secs(wait)).await;
            assert_eq!(denied().await, Outcome::Denied);
            assert_eq!(count.load(Ordering::SeqCst), sign_ins);
        }
    }

    #[tokio::test]
    async fn an_access_that_never_works_is_asked_for_twice_and_no_more() {
        let (signed, count) = (SignedIn::default(), AtomicU32::new(0));
        let outcome = read_signed_in(
            &signed,
            || async { Ok((count.fetch_add(1, Ordering::SeqCst), LIFE)) },
            |_| async { (Outcome::Denied, Access::Ended) },
        )
        .await;
        assert_eq!((outcome, count.load(Ordering::SeqCst)), (Outcome::Denied, 2));
    }

    /// Twenty secrets with one wrong sign-in are one attempt, not twenty: the store
    /// would lock the identity.
    #[tokio::test(start_paused = true)]
    async fn a_refused_sign_in_is_the_outcome_and_is_tried_again_after_a_pause() {
        let (signed, count) = (SignedIn::<u32>::default(), AtomicU32::new(0));
        let refused = Unavailable::new(Why::SignInRefused, "400");
        let sign_in = || async {
            count.fetch_add(1, Ordering::SeqCst);
            Err(refused.clone())
        };
        let read = |_| async { (Outcome::NotFound, Access::Good) };
        let burst = futures::future::join_all((0..20).map(|_| read_signed_in(&signed, sign_in, read))).await;
        assert!(burst.iter().all(|o| *o == refused.clone().into()));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        tokio::time::advance(REFUSED_PAUSE - Duration::from_secs(1)).await;
        assert_eq!(signed.get(async { Ok((7, LIFE)) }).await, Err(refused));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(signed.get(async { Ok((7, LIFE)) }).await, Ok(7));
    }

    #[tokio::test(start_paused = true)]
    async fn a_sign_in_that_only_failed_is_tried_by_the_next() {
        let signed = SignedIn::<u32>::default();
        let failing = Unavailable::new(Why::Failing, "503");
        assert_eq!(signed.get(async { Err(failing.clone()) }).await, Err(failing.clone()));
        assert_eq!(signed.get(async { Ok((7, LIFE)) }).await, Ok(7));
    }
}
