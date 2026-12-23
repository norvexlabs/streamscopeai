//! Who reads a text for an injection check: one of the tenant's **detectors**.
//!
//! A detector is stored by the console ([`StoredDetector`]) and travels to the
//! edge in the tenant's configuration body, its credential still sealed. Each
//! process opens it once per configuration ([`Detectors::open`]). A check asks
//! the one its profile picked, else the tenant's default.
//!
//! INVARIANT: opening never fails and never drops one. What this build cannot
//! read (a protocol a later release added, a number out of range) is a detector
//! that answers nothing ([`Detector::unreadable`]), so the check's own on-error
//! decides; a check is never off because its detector is not understood.

use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::checks::StoredStep;
use super::classifier::{scan_deadline, ClassifierConfig};
use super::question::Question;
use crate::decision::StoredQuestion;
use super::settings::ClassifierProtocol;
use super::vendor_credential::VendorCredential;

/// A detector as it is stored and as a configuration body carries it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDetector {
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
    /// One more at every change of the row.
    pub revision: i64,
    /// The detector of every check that picks none.
    pub is_guardrail_default: bool,
}

impl std::fmt::Debug for StoredDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredDetector")
            .field("id", &self.id)
            .field("protocol", &self.protocol)
            .field("revision", &self.revision)
            .field("is_guardrail_default", &self.is_guardrail_default)
            .finish_non_exhaustive()
    }
}

/// A detector ready to be asked. It knows nothing of the guardrail: whoever
/// asks brings the threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct Detector {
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

impl Detector {
    /// The detector `stored` describes, its credential opened with `key`.
    pub fn open(stored: &StoredDetector, key: Option<&[u8; 32]>) -> Self {
        let read = || {
            Some((
                protocol_named(&stored.protocol)?,
                u64::try_from(stored.timeout_ms).ok()?,
                u32::try_from(stored.max_windows).ok()?,
                u32::try_from(stored.max_windows_content).ok()?,
            ))
        };
        let Some((protocol, timeout_ms, max_windows, max_windows_content)) = read() else {
            tracing::error!(
                detector = %stored.id,
                "a stored detector cannot be read: the checks that ask it fail; save it again under Settings, Guardrail"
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
            credential: VendorCredential::open(stored.encrypted_credential.as_deref(), key, protocol, &stored.url),
            unreadable: false,
        }
    }

    /// What stands for a detector this build cannot ask.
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

    /// How to ask it, for a scan that begins now and counts a text as an
    /// injection from `threshold` on.
    pub fn config(&self, threshold: f32) -> ClassifierConfig {
        ClassifierConfig {
            detector: self.id,
            revision: self.revision,
            detector_name: self.name.clone(),
            url: self.url.clone(),
            protocol: self.protocol,
            model: self.model.clone(),
            threshold,
            timeout_ms: self.timeout_ms,
            deadline: scan_deadline(self.timeout_ms),
            max_windows: self.max_windows,
            max_windows_content: self.max_windows_content,
            credential: self.credential.clone(),
            unreadable: self.unreadable,
        }
    }
}

static CANNOT_RUN: LazyLock<Arc<Detector>> = LazyLock::new(|| Arc::new(Detector::cannot_be_asked()));

/// Who reads for a check, and the score it says is a finding; `None`: the
/// profile's sensitivity.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Asks {
    pub(super) detector: Arc<Detector>,
    pub(super) flag_from: Option<f32>,
}

impl Asks {
    fn nobody() -> Self {
        Self { detector: CANNOT_RUN.clone(), flag_from: None }
    }
}

/// A tenant's detectors and questions, opened: those a configuration body
/// carries.
#[derive(Debug, Clone, Default)]
pub struct Detectors {
    all: Vec<Arc<Detector>>,
    questions: Vec<(Uuid, Arc<Question>)>,
    /// The one of every check that picks none; `None` when the tenant has none.
    default: Option<Arc<Detector>>,
}

impl Detectors {
    pub fn open(stored: &[StoredDetector], key: Option<&[u8; 32]>) -> Self {
        let mut out = Self::default();
        for row in stored {
            let detector = Arc::new(Detector::open(row, key));
            if row.is_guardrail_default {
                out.default = Some(detector.clone());
            }
            out.all.push(detector);
        }
        out
    }

    /// The same, with the organisation's questions.
    pub fn with_questions(mut self, stored: &[StoredQuestion]) -> Self {
        self.questions = stored.iter().map(|row| (row.id, Arc::new(Question::open(row)))).collect();
        self
    }

    /// One detector, and the default.
    #[cfg(test)]
    pub(crate) fn one(detector: Detector) -> Self {
        Self::several(vec![detector])
    }

    /// The first is the default.
    #[cfg(test)]
    pub(crate) fn several(detectors: Vec<Detector>) -> Self {
        let all: Vec<_> = detectors.into_iter().map(Arc::new).collect();
        Self { default: all.first().cloned(), all, questions: Vec::new() }
    }

    /// Who reads for a check of prompt injection that stores `steps`: with none,
    /// the default.
    ///
    /// This build asks one detector and takes its answer. Steps that say
    /// anything else — a second one, a score to pass on, a detector that is not
    /// there — are not run in part: the check has a detector that cannot be
    /// asked, and its on-error decides. So has one that asks a decision model
    /// and does not say from which probability on an answer is a finding: the
    /// profile's sensitivity is set for a classifier.
    pub(super) fn of_steps(&self, steps: &[StoredStep]) -> Option<Asks> {
        let (detector, flag_from) = match steps {
            [] => (self.default.clone()?, None),
            [StoredStep { step: 1, detector_id, clean_below: None, flag_from }] => {
                (self.all.iter().find(|d| d.id == *detector_id).unwrap_or(&CANNOT_RUN).clone(), *flag_from)
            }
            _ => return Some(Asks::nobody()),
        };
        let states_it = flag_from.is_some_and(|p| (0.0..=1.0).contains(&p));
        let decides = detector.is_readable() && detector.protocol == ClassifierProtocol::Decision;
        let can_run = if decides { states_it } else { flag_from.is_none() };
        Some(if can_run { Asks { detector, flag_from } } else { Asks::nobody() })
    }

    /// Who answers `question` for a check that stores `steps`. Only a decision
    /// model can, and only one the check names: with no step, no detector
    /// answers it, and never the default one.
    pub(super) fn of_question(&self, question: Uuid, steps: &[StoredStep]) -> (Arc<Question>, Asks) {
        let asked = self.questions.iter().find(|(id, _)| *id == question).map(|(_, asked)| asked.clone());
        let asked = asked.unwrap_or_else(|| Arc::new(Question::missing(question)));
        let asks = Some(steps)
            .filter(|steps| !steps.is_empty() && asked.is_readable())
            .and_then(|steps| self.of_steps(steps))
            .filter(|asks| asks.detector.protocol == ClassifierProtocol::Decision)
            .unwrap_or_else(Asks::nobody);
        (asked, asks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(protocol: &str) -> StoredDetector {
        StoredDetector {
            id: Uuid::new_v4(),
            name: "one".into(),
            protocol: protocol.into(),
            url: " http://c.test:8000/ ".into(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 300,
            max_windows: 8,
            max_windows_content: 24,
            revision: 3,
            is_guardrail_default: true,
        }
    }

    #[test]
    fn a_protocol_is_named_as_it_is_stored() {
        use ClassifierProtocol::*;
        for p in [GuardrailCheck, OpenaiModerations, LakeraGuard, AzurePromptShields, GoogleModelArmor, AwsBedrockGuardrails, Decision] {
            assert_eq!(protocol_named(serde_json::to_value(p).unwrap().as_str().unwrap()), Some(p));
        }
        for unknown in ["", "unreadable", "webhook", "GuardrailCheck"] {
            assert_eq!(protocol_named(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn a_stored_detector_is_asked_as_it_says() {
        let row = StoredDetector { model: Some("small".into()), ..stored("openai_moderations") };
        let cfg = Detector::open(&row, None).config(0.42);
        assert_eq!((cfg.detector, cfg.revision, cfg.detector_name.as_str()), (row.id, 3, "one"));
        assert_eq!((cfg.url.as_str(), cfg.model.as_deref()), ("http://c.test:8000", Some("small")));
        assert_eq!((cfg.protocol, cfg.threshold), (ClassifierProtocol::OpenaiModerations, 0.42));
        assert_eq!((cfg.timeout_ms, cfg.max_windows, cfg.max_windows_content), (300, 8, 24));
        assert!(!cfg.unreadable);
    }

    #[test]
    fn one_this_build_cannot_read_stays_and_answers_nothing() {
        let good = stored("guardrail_check");
        assert!(Detector::open(&good, None).is_readable());
        // The largest and the smallest that are read, and the first that are not.
        let edges = [
            (StoredDetector { timeout_ms: 0, ..good.clone() }, true),
            (StoredDetector { timeout_ms: -1, ..good.clone() }, false),
            (StoredDetector { max_windows: i64::from(u32::MAX), ..good.clone() }, true),
            (StoredDetector { max_windows: i64::from(u32::MAX) + 1, ..good.clone() }, false),
            (StoredDetector { max_windows_content: -1, ..good.clone() }, false),
            (stored("webhook"), false),
        ];
        for (row, readable) in edges {
            let opened = Detector::open(&row, None);
            assert_eq!(opened.is_readable(), readable, "{row:?}");
            assert_eq!(opened.id, row.id, "it is still that detector");
            assert_eq!(opened.config(0.9).unreadable, !readable);
        }
    }

    #[test]
    fn a_check_asks_its_pick_else_the_default() {
        let (first, second) = (stored("guardrail_check"), StoredDetector { is_guardrail_default: false, ..stored("guardrail_check") });
        let all = Detectors::open(&[first.clone(), second.clone()], None);
        let pick = |detector_id| StoredStep { step: 1, detector_id, clean_below: None, flag_from: None };
        let asked = |steps: &[StoredStep]| all.of_steps(steps).map(|asks| (asks.detector.id, asks.detector.is_readable()));
        assert_eq!(asked(&[]), Some((first.id, true)));
        assert_eq!(asked(&[pick(second.id)]), Some((second.id, true)));

        // What this build cannot run is never run in part, nor skipped.
        for steps in [
            vec![pick(Uuid::new_v4())],
            vec![pick(first.id), pick(second.id)],
            vec![pick(first.id), StoredStep { step: 2, ..pick(second.id) }],
            vec![StoredStep { step: 2, ..pick(first.id) }],
            vec![StoredStep { clean_below: Some(0.1), ..pick(first.id) }],
            vec![StoredStep { flag_from: Some(0.8), ..pick(first.id) }],
        ] {
            assert_eq!(asked(&steps).map(|(_, readable)| readable), Some(false), "{steps:?}");
        }

        // With no detector a check does not exist — unless it picked one.
        let none = Detectors::default();
        assert!(none.of_steps(&[]).is_none());
        assert!(none.of_steps(&[pick(first.id)]).is_some_and(|asks| !asks.detector.is_readable()));
        // One that is not the default is no one's by default.
        assert!(Detectors::open(&[second], None).of_steps(&[]).is_none());
    }

    /// A decision model answers with a probability, and only the check can say
    /// from which one on it is a finding.
    #[test]
    fn a_decision_model_is_asked_only_with_a_threshold() {
        let (model, classifier) = (stored("decision"), StoredDetector { is_guardrail_default: false, ..stored("guardrail_check") });
        let all = Detectors::open(&[model.clone(), classifier.clone()], None);
        let step = |detector_id, flag_from| vec![StoredStep { step: 1, detector_id, clean_below: None, flag_from }];
        let runs = |steps: &[StoredStep]| all.of_steps(steps).is_some_and(|asks| asks.detector.is_readable());
        for (flag_from, good) in [(Some(0.0), true), (Some(0.08), true), (Some(1.0), true), (Some(1.01), false), (Some(-0.01), false), (Some(f32::NAN), false), (None, false)] {
            assert_eq!(runs(&step(model.id, flag_from)), good, "{flag_from:?}");
        }
        assert!(!runs(&[]), "the default one is a decision model, and nothing states its threshold");
        assert!(runs(&step(classifier.id, None)) && !runs(&step(classifier.id, Some(0.5))));
    }

    #[test]
    fn a_question_is_asked_of_a_decision_model_the_check_names() {
        let (model, classifier) = (stored("decision"), StoredDetector { is_guardrail_default: false, ..stored("guardrail_check") });
        let id = Uuid::from_u128(9);
        let row = StoredQuestion { id, name: "Billing".into(), kind: "noul".into(), instructions: "Is it billing?".into(), criteria: None, counts: None };
        let of = |rows: &[StoredQuestion], steps: &[StoredStep]| {
            let (question, asks) = Detectors::open(&[model.clone(), classifier.clone()], None).with_questions(rows).of_question(id, steps);
            (question.name().to_string(), asks.detector.is_readable(), asks.flag_from)
        };
        let step = |detector_id, flag_from| StoredStep { step: 1, detector_id, clean_below: None, flag_from };
        let good = step(model.id, Some(0.3));
        assert_eq!(of(std::slice::from_ref(&row), std::slice::from_ref(&good)), ("Billing".into(), true, Some(0.3)));
        let nobody = |name: &str| (name.to_string(), false, None);
        for steps in [
            vec![],
            vec![step(classifier.id, None)],
            vec![step(classifier.id, Some(0.3))],
            vec![step(model.id, None)],
            vec![step(Uuid::nil(), Some(0.3))],
            vec![good.clone(), StoredStep { step: 2, ..good.clone() }],
            vec![StoredStep { clean_below: Some(0.1), ..good.clone() }],
        ] {
            assert_eq!(of(std::slice::from_ref(&row), &steps), nobody("Billing"), "{steps:?}");
        }
        assert_eq!(of(&[], std::slice::from_ref(&good)), nobody(&id.to_string()), "a question that is not there");
        assert_eq!(of(&[StoredQuestion { kind: "box".into(), ..row }], &[good]), nobody("Billing"));
    }

    #[test]
    fn debug_shows_no_sealed_credential() {
        let row = StoredDetector { encrypted_credential: Some("sealed-bytes".into()), ..stored("lakera_guard") };
        assert!(!format!("{row:?}").contains("sealed-bytes"));
    }
}
