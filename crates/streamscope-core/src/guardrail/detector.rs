//! The organisation's **detectors**: who reads a text while a request passes.
//!
//! A detector is a **classifier**, a service called at its address
//! ([`Classifier`]), or a **question** put to a decision model ([`Question`]). The
//! console stores them; they travel to the edge in the tenant's configuration
//! body, a credential still sealed. Each process opens them once per
//! configuration ([`Detectors`]). A profile's check names the one it asks.
//!
//! INVARIANT: opening never fails and never drops one. What this build cannot
//! read (a protocol a later release added, a number out of range), and one a
//! check names that is not there, is a detector that answers nothing, so the
//! check's own on-error decides; a check is never off because its detector is not
//! understood.

use crate::secret_store::credential::Grants;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::classifier::{scan_deadline, ClassifierConfig};
use super::question::{Question, StoredQuestion};
use super::settings::ClassifierProtocol;
use super::vendor_credential::VendorCredential;

/// A classifier as it is stored and as a configuration body carries it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredClassifier {
    pub id: Uuid,
    pub name: String,
    /// A [`ClassifierProtocol`]'s name, or one a later release wrote.
    pub protocol: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Sealed ([`super::vendor_credential`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_credential: Option<String>,
    pub timeout_ms: i64,
    pub max_windows: i64,
    pub max_windows_content: i64,
    /// The score from which what it says is a problem; `None` for a hosted one,
    /// which decides by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_from: Option<f32>,
    /// One more at every change of the row.
    pub revision: i64,
}

impl std::fmt::Debug for StoredClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredClassifier")
            .field("id", &self.id)
            .field("protocol", &self.protocol)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// The limit of a classifier whose creation names none.
pub const DEFAULT_PROBLEM_FROM: f32 = 0.9;

/// A classifier ready to be asked.
#[derive(Debug, Clone, PartialEq)]
pub struct Classifier {
    pub(crate) id: Uuid,
    pub(crate) revision: i64,
    pub(crate) name: String,
    /// Trimmed, with no trailing slash.
    pub(crate) url: String,
    pub(crate) protocol: ClassifierProtocol,
    /// Asked for by name; `None`: what the address answers with.
    pub(crate) model: Option<String>,
    pub(crate) timeout_ms: u64,
    pub(crate) max_windows: u32,
    pub(crate) max_windows_content: u32,
    pub(crate) problem_from: Option<f32>,
    pub(crate) credential: VendorCredential,
    /// It cannot be asked: every scan with it fails.
    pub(crate) unreadable: bool,
}

/// The [`ClassifierProtocol`] stored as `name`; `None` for one this build does
/// not speak.
pub fn protocol_named(name: &str) -> Option<ClassifierProtocol> {
    use serde::de::{value::Error, IntoDeserializer};
    ClassifierProtocol::deserialize(IntoDeserializer::<Error>::into_deserializer(name)).ok()
}

impl Classifier {
    /// The classifier `stored` describes, its credential opened with `key`.
    pub fn open(stored: &StoredClassifier, key: Option<&crate::crypto::Ring>, grants: &Grants) -> Self {
        let read = || {
            let protocol = protocol_named(&stored.protocol)?;
            // One of its own needs a limit, and a hosted one has none.
            match stored.problem_from {
                None if protocol.is_vendor() => {}
                Some(from) if !protocol.is_vendor() && from > 0.0 && from <= 1.0 => {}
                _ => return None,
            }
            Some((
                protocol,
                u64::try_from(stored.timeout_ms).ok()?,
                u32::try_from(stored.max_windows).ok()?,
                u32::try_from(stored.max_windows_content).ok()?,
            ))
        };
        let Some((protocol, timeout_ms, max_windows, max_windows_content)) = read() else {
            tracing::error!(
                classifier = %stored.id,
                "a stored classifier cannot be read: the checks that ask it fail; save it again under Guardrail, Definitions"
            );
            return Self { id: stored.id, revision: stored.revision, name: stored.name.clone(), ..Self::cannot_be_asked() };
        };
        Self {
            id: stored.id,
            revision: stored.revision,
            name: stored.name.clone(),
            url: stored.url.trim().trim_end_matches('/').to_string(),
            protocol,
            model: stored.model.clone(),
            timeout_ms,
            max_windows,
            max_windows_content,
            problem_from: stored.problem_from,
            credential: VendorCredential::open(stored.encrypted_credential.as_deref(), key, protocol, &stored.url, grants),
            unreadable: false,
        }
    }

    /// What stands for a classifier that is not there: it is named by its id.
    fn missing(id: Uuid) -> Self {
        Self { id, name: id.to_string(), ..Self::cannot_be_asked() }
    }

    /// What stands for one this build cannot ask.
    fn cannot_be_asked() -> Self {
        Self {
            id: Uuid::nil(),
            revision: 0,
            name: String::new(),
            url: String::new(),
            protocol: ClassifierProtocol::default(),
            model: None,
            timeout_ms: 1,
            max_windows: 1,
            max_windows_content: 1,
            problem_from: None,
            credential: VendorCredential::default(),
            unreadable: true,
        }
    }

    /// Whether this build can ask it.
    pub fn is_readable(&self) -> bool {
        !self.unreadable
    }

    pub fn protocol(&self) -> ClassifierProtocol {
        self.protocol
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn credential(&self) -> &VendorCredential {
        &self.credential
    }

    /// How to ask it, for a scan that begins now.
    pub fn config(&self) -> ClassifierConfig {
        ClassifierConfig {
            detector: self.id,
            revision: self.revision,
            detector_name: self.name.clone(),
            url: self.url.clone(),
            protocol: self.protocol,
            model: self.model.clone(),
            // A hosted one says by itself what it finds, and never reads it.
            threshold: self.problem_from.unwrap_or(DEFAULT_PROBLEM_FROM),
            timeout_ms: self.timeout_ms,
            deadline: scan_deadline(self.timeout_ms),
            max_windows: self.max_windows,
            max_windows_content: self.max_windows_content,
            credential: self.credential.clone(),
            unreadable: self.unreadable,
        }
    }
}

/// A tenant's detectors, opened: those a configuration body carries.
#[derive(Debug, Clone, Default)]
pub struct Detectors {
    classifiers: Vec<Arc<Classifier>>,
    questions: Vec<Arc<Question>>,
}

impl Detectors {
    pub fn open(classifiers: &[StoredClassifier], questions: &[StoredQuestion], key: Option<&crate::crypto::Ring>, grants: &Grants) -> Self {
        Self {
            classifiers: classifiers.iter().map(|row| Arc::new(Classifier::open(row, key, grants))).collect(),
            questions: questions.iter().map(|row| Arc::new(Question::open(row))).collect(),
        }
    }

    pub(super) fn classifier(&self, id: Uuid) -> Arc<Classifier> {
        self.classifiers.iter().find(|one| one.id == id).cloned().unwrap_or_else(|| Arc::new(Classifier::missing(id)))
    }

    pub(super) fn question(&self, id: Uuid) -> Arc<Question> {
        self.questions.iter().find(|one| one.id() == id).cloned().unwrap_or_else(|| Arc::new(Question::missing(id)))
    }

    #[cfg(test)]
    pub(crate) fn of(classifiers: Vec<Classifier>, questions: &[StoredQuestion]) -> Self {
        Self { classifiers: classifiers.into_iter().map(Arc::new).collect(), ..Self::open(&[], questions, None, &Grants::default()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(protocol: &str) -> StoredClassifier {
        StoredClassifier {
            id: Uuid::new_v4(),
            name: "one".into(),
            protocol: protocol.into(),
            url: " http://c.test:8000/ ".into(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 300,
            max_windows: 8,
            max_windows_content: 24,
            problem_from: Some(0.42),
            revision: 3,
        }
    }

    #[test]
    fn a_protocol_is_named_as_it_is_stored() {
        use ClassifierProtocol::*;
        for p in [GuardrailCheck, OpenaiModerations, LakeraGuard, AzurePromptShields, GoogleModelArmor, AwsBedrockGuardrails] {
            assert_eq!(protocol_named(serde_json::to_value(p).unwrap().as_str().unwrap()), Some(p));
        }
        for unknown in ["", "decision", "unreadable", "webhook", "GuardrailCheck"] {
            assert_eq!(protocol_named(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn a_stored_detector_is_asked_as_it_says() {
        let row = StoredClassifier { model: Some("small".into()), ..stored("openai_moderations") };
        let cfg = Classifier::open(&row, None, &Grants::default()).config();
        assert_eq!((cfg.detector, cfg.revision, cfg.detector_name.as_str()), (row.id, 3, "one"));
        assert_eq!((cfg.url.as_str(), cfg.model.as_deref()), ("http://c.test:8000", Some("small")));
        assert_eq!((cfg.protocol, cfg.threshold), (ClassifierProtocol::OpenaiModerations, 0.42));
        assert_eq!((cfg.timeout_ms, cfg.max_windows, cfg.max_windows_content), (300, 8, 24));
        assert!(!cfg.unreadable);
    }

    #[test]
    fn one_this_build_cannot_read_stays_and_answers_nothing() {
        let good = stored("guardrail_check");
        assert!(Classifier::open(&good, None, &Grants::default()).is_readable());
        // The largest and the smallest that are read, and the first that are not.
        let edges = [
            (StoredClassifier { timeout_ms: 0, ..good.clone() }, true),
            (StoredClassifier { timeout_ms: -1, ..good.clone() }, false),
            (StoredClassifier { max_windows: i64::from(u32::MAX), ..good.clone() }, true),
            (StoredClassifier { max_windows: i64::from(u32::MAX) + 1, ..good.clone() }, false),
            (StoredClassifier { max_windows_content: -1, ..good.clone() }, false),
            (stored("webhook"), false),
            // One of its own has a limit it can reach, and a hosted one has none.
            (StoredClassifier { problem_from: Some(1.0), ..good.clone() }, true),
            (StoredClassifier { problem_from: Some(1.01), ..good.clone() }, false),
            (StoredClassifier { problem_from: Some(0.0), ..good.clone() }, false),
            (StoredClassifier { problem_from: None, ..good.clone() }, false),
            (stored("lakera_guard"), false),
            (StoredClassifier { problem_from: None, ..stored("lakera_guard") }, true),
        ];
        for (row, readable) in edges {
            let opened = Classifier::open(&row, None, &Grants::default());
            assert_eq!(opened.is_readable(), readable, "{row:?}");
            assert_eq!(opened.id, row.id, "it is still that detector");
            assert_eq!(opened.config().unreadable, !readable);
        }
    }

    #[test]
    fn a_detector_that_is_not_there_answers_nothing() {
        let (row, asks) = (stored("guardrail_check"), crate::guardrail::settings::fixture::question(9));
        let all = Detectors::open(std::slice::from_ref(&row), std::slice::from_ref(&asks), None, &Grants::default());
        assert!(all.classifier(row.id).is_readable() && all.question(asks.id).is_readable());
        // Each is looked for among its own kind.
        for gone in [asks.id, Uuid::from_u128(8)] {
            let none = all.classifier(gone);
            assert_eq!((none.is_readable(), none.id, none.name.clone()), (false, gone, gone.to_string()));
            assert!(none.config().unreadable);
        }
        for gone in [row.id, Uuid::from_u128(8)] {
            let none = all.question(gone);
            assert_eq!((none.is_readable(), none.id(), none.name()), (false, gone, &*gone.to_string()));
        }
    }

    #[test]
    fn debug_shows_no_sealed_credential() {
        let row = StoredClassifier { encrypted_credential: Some("sealed-bytes".into()), ..stored("lakera_guard") };
        assert!(!format!("{row:?}").contains("sealed-bytes"));
    }
}
