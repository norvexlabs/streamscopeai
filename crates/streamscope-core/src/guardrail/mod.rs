//! Inline guardrail — the organisation's detectors (classifiers, and questions to
//! a decision model) and the built-in search for personal information, on the
//! texts that cross the gateway. Where a text comes from is its [`Checkpoint`]; whether it is read there, and what is done about a
//! finding, is the pair's own choice.
//!
//! Module layout:
//! - [`checks`] — the checks that exist, and a profile's settled values of each.
//! - [`detector`] — who reads: the tenant's detectors, opened.
//! - [`settings`] — [`GuardrailSettings`], what a request holds: it gives each
//!   site the checks of its checkpoint, and nothing else.
//! - `check` — the `guardrail_check` protocol the classifier extension speaks:
//!   one request per scan, whole texts.
//! - [`classifier`] — which detector a scan calls, the [`Verdict`] type, and the
//!   windowed detectors: the [`GuardrailDetector`] trait, the moderations
//!   adapter ([`HttpClassifier`]) and the cut into windows.
//! - [`question`] — the organisation's questions, who asks them, and what every
//!   detector said of a request.
//! - `decision` — the scan of texts by a decision model ([`crate::decision`]).
//! - [`vendor`] / [`vendor_credential`] — the commercial detectors (Lakera,
//!   Azure Prompt Shields, Model Armor, Bedrock Guardrails) and their sealed,
//!   endpoint-bound credential.
//! - [`scan`] — the surface-agnostic verdict → audit-badge / trace-step fold
//!   (observe + enforce) shared by both hops, parameterized by
//!   [`scan::GuardrailSurface`].
//! - [`arguments`] — payment and identity numbers in a tool call's arguments.
//! - [`call_check`] — what the questions say of the tool calls a model asks for.
//! - `scores` — one reading for one text, however often it crosses the gateway.
//! - [`tool_text`] — the text a tool's definition holds, and the definition
//!   without it.
//! - [`reported`] — the scan of tool definitions, each finding reported once.
//!
//! The *timing* of classification (overlap with the re-forward in observe mode,
//! serial-before-fold in enforce) and the content mutation are each caller's
//! concern at the substitution-loop / request-pipeline layer; this module owns
//! the reusable detector transport, the per-tenant configuration, and the shared
//! fold.

pub mod arguments;
pub mod call_check;
mod check;
pub mod checks;
pub mod classifier;
mod decision;
pub mod detector;
pub mod pii;
pub mod pii_recognizers;
pub mod question;
pub mod reported;
pub mod scan;
mod scores;
pub mod screened;
pub mod settings;
pub mod tool_text;
pub mod vendor;
pub mod vendor_credential;

pub use classifier::{
    classify_texts, classify_with_shared_client, probe_classifier, scan_deadline, windows, ClassifierProbe, SampleScores,
    ClassifierConfig, GuardrailCategory, GuardrailDetector, GuardrailError, HttpClassifier,
    BatchRead, Round, ScanResult, Verdict, WindowPlan,
};
pub use checks::{CheckKind, CheckMode, Checkpoint, PiiRules};
pub use pii::{detect_pii, redact, run_pii, PiiFinding, PiiOutcome};
pub use scan::{
    run_checks, run_checks_by, unread_notice, CheckOutcome, GuardrailInput, GuardrailSurface, Withheld,
    ARGUMENTS_NOTICE, INCOMPLETE_SCAN_REASON,
};
pub use question::{
    DetectorAction, DetectorKind, DetectorResult, DetectorResults, Judge, Question, Reader, ResultKey, StoredQuestion, Unchecked, MOST_IN_A_CALL,
    MOST_RESULTS, PII_DETECTOR, PII_NAME,
};
pub use scores::ToolReading;
#[cfg(test)]
pub(crate) use scores::HeldReading;
pub use detector::{Classifier, Detectors, StoredClassifier};
pub use vendor_credential::{CredentialMiss, VendorCredential, VendorSecret, GUARDRAIL_CREDENTIAL_KEY};
pub use settings::{
    by_mode, ClassifierProtocol, DetectorCheck, GuardrailFailMode, GuardrailSettings, PiiCheck, RequestChecks, PII_ENTITY_TYPES,
};
