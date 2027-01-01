//! The guardrail a workspace runs, and the stored shapes it is made of.
//!
//! [`GuardrailSettings`] is what a request holds: opaque, so a site cannot read
//! a mode, a switch or a detector on its own. It names the [`Checkpoint`] its
//! text comes from and is given that check, or nothing when the text is not to
//! be read ([`GuardrailSettings::reads`], [`GuardrailSettings::pii`]).
//!
//! It is built in one place ([`GuardrailSettings::resolve`]) from the tenant's
//! detectors ([`Detectors`]) and a profile's settled values ([`ProfilePolicy`]).

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::call_check::CallCheck;
use super::checks::{Check, CheckKind, CheckMode, Checkpoint, PiiRules, ProfilePolicy};
use super::classifier::{scan_deadline_from, ClassifierConfig, GuardrailCategory};
use super::classifier::{ByModel, Who};
use super::detector::{Classifier, Detectors};
use super::question::{DetectorAction, DetectorResult, Question, Reader, Unchecked, PII_NAME, WITHIN};
use crate::audit::FindingLevel;

/// How a detector failure (timeout / transport / parse error) is handled. The
/// order is strictness.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailFailMode {
    /// Pass the content through on a detector error and stamp a
    /// `GuardrailError` badge. Availability over strictness — mirrors the
    /// `script_fail_mode` default.
    #[default]
    Open,
    /// Treat a detector error as a block (enforce mode only — in observe mode
    /// there is nothing to block, so the error is still surfaced as a badge).
    Closed,
}

/// Wire protocol a detector speaks. Lets one URL name the classifier extension
/// **or** another service without per-vendor code.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierProtocol {
    /// `POST /v1/guardrails/check`, served by the classifier extension: one
    /// request per scan, whole texts, scores back. The URL is the base URL.
    #[default]
    GuardrailCheck,
    /// OpenAI `/v1/moderations` — the most widely-adopted external guardrail
    /// shape (OpenAI / Azure / various vendors). Unlocks hosted
    /// guardrails with zero per-vendor code.
    OpenaiModerations,
    /// Lakera Guard (`POST …/v2/guard`), API key. The URL is the full guard URL.
    LakeraGuard,
    /// Azure AI Content Safety Prompt Shields, subscription key. The URL is the
    /// resource endpoint; the gateway appends the API path and version.
    AzurePromptShields,
    /// Google Cloud Model Armor (`…/templates/{t}:sanitizeUserPrompt`),
    /// service account. The URL is the full regional sanitize URL.
    GoogleModelArmor,
    /// AWS Bedrock Guardrails (`…/guardrail/{id}/version/{v}/apply`), Bedrock
    /// API key. The URL is the full apply URL.
    AwsBedrockGuardrails,
}

impl ClassifierProtocol {
    /// A third party's hosted detector, called with a stored credential.
    pub fn is_vendor(self) -> bool {
        match self {
            Self::GuardrailCheck | Self::OpenaiModerations => false,
            Self::LakeraGuard | Self::AzurePromptShields | Self::GoogleModelArmor | Self::AwsBedrockGuardrails => true,
        }
    }
}

/// The guardrail of one workspace, every value settled: what a request holds
/// from its start to its end. Every field is private and none is serialized: a
/// site asks for the check of its checkpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardrailSettings {
    /// The detectors that are on: classifiers, then questions, each by name.
    checks: Vec<DetectorCheck>,
    /// Where personal information is looked for.
    pii: Vec<PiiCheck>,
}

/// Who reads for a check.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum By {
    /// A classifier, with the limit of its score.
    Classifier(Arc<Classifier>),
    /// A decision model, asked a question that has its own limit.
    Question(Arc<Question>),
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// A detector that is on for the texts of one place. The only thing a scan takes
/// ([`super::run_checks`]). Cheap to clone.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectorCheck {
    by: By,
    at: Checkpoint,
    value: Check,
}

impl DetectorCheck {
    /// Whether what is found is withheld, else only recorded.
    pub fn enforces(&self) -> bool {
        self.value.mode == CheckMode::Enforce
    }

    /// What becomes of a text the detector did not read, for a caller with no
    /// observe mode of its own (an agent's card is accepted or refused). Any
    /// other asks [`Self::withholds_unread`].
    pub fn on_error(&self) -> GuardrailFailMode {
        self.value.on_error
    }

    /// Whether a text the detector did not read is withheld.
    pub fn withholds_unread(&self) -> bool {
        self.enforces() && self.value.on_error == GuardrailFailMode::Closed
    }

    /// The same check, recording only: the bytes are gone.
    pub fn observed(&self) -> Self {
        Self { value: Check { mode: CheckMode::Observe, ..self.value }, ..self.clone() }
    }

    /// Whether what this check reads is folded between spotlight delimiters. It
    /// comes with the check: a page nobody reads is not wrapped as one that is. A
    /// classifier's alone: it answers an attack, not a rule.
    pub fn spotlight(&self) -> bool {
        self.value.spotlight && self.at == Checkpoint::WebPages && matches!(self.by, By::Classifier(_))
    }

    /// How serious a finding is.
    pub fn level(&self) -> FindingLevel {
        self.value.level
    }

    /// Whether the administrators are told of a finding.
    pub(super) fn notify(&self) -> bool {
        self.value.notify
    }

    /// The limit of a classifier's score; `None` for a hosted one, and for a
    /// question, whose answers have one each.
    pub(super) fn limit(&self) -> Option<f32> {
        match &self.by {
            By::Classifier(classifier) => classifier.problem_from,
            By::Question(_) => None,
        }
    }

    /// How to call the classifier, for a scan that begins now; `None` for a
    /// question.
    pub fn classifier(&self) -> Option<ClassifierConfig> {
        match &self.by {
            By::Classifier(classifier) => Some(classifier.config()),
            By::Question(_) => None,
        }
    }

    pub(crate) fn protocol(&self) -> Option<ClassifierProtocol> {
        match &self.by {
            By::Classifier(classifier) => Some(classifier.protocol),
            By::Question(_) => None,
        }
    }

    /// How long a scan of `reader`'s has: each detector has its own time.
    fn time(&self, reader: &Reader) -> Duration {
        reader.time(match &self.by {
            By::Classifier(classifier) => Duration::from_millis(classifier.timeout_ms),
            By::Question(_) => WITHIN,
        })
    }

    /// When a scan of `reader`'s that began at `began` ends.
    pub(crate) fn deadline_from(&self, began: tokio::time::Instant, reader: &Reader) -> tokio::time::Instant {
        scan_deadline_from(began, millis(self.time(reader)))
    }

    /// Whether both ask the same classifier the same way, or the same decision
    /// model: their texts can go to it in one call.
    pub(crate) fn asks_as(&self, other: &Self) -> bool {
        match (&self.by, &other.by) {
            (By::Classifier(one), By::Classifier(two)) => Arc::ptr_eq(one, two),
            (By::Question(one), By::Question(two)) => one.model() == two.model(),
            _ => false,
        }
    }

    /// Who reads for it, in a scan of `reader`'s that ends at `deadline`.
    pub(super) fn who(&self, reader: &Reader, deadline: tokio::time::Instant) -> Who {
        match &self.by {
            By::Classifier(classifier) => {
                Who::Classifier(ClassifierConfig { deadline, timeout_ms: millis(self.time(reader)), ..classifier.config() })
            }
            By::Question(question) => {
                Who::Model(ByModel { alias: question.model().map(str::to_string), judge: reader.judge().cloned(), within: self.time(reader), deadline })
            }
        }
    }

    pub(super) fn by(&self) -> &By {
        &self.by
    }

    /// Which detector reads.
    pub fn kind(&self) -> CheckKind {
        match &self.by {
            By::Classifier(classifier) => CheckKind::Classifier(classifier.id),
            By::Question(question) => question.kind(),
        }
    }

    /// Its name.
    pub fn name(&self) -> &str {
        match &self.by {
            By::Classifier(classifier) => &classifier.name,
            By::Question(question) => question.name(),
        }
    }

    /// Where the texts it reads come from.
    pub fn at(&self) -> Checkpoint {
        self.at
    }

    /// What is asked; `None`: a classifier reads.
    pub fn question(&self) -> Option<&Question> {
        match &self.by {
            By::Classifier(_) => None,
            By::Question(question) => Some(question),
        }
    }

    /// What is said of `texts` texts when the row leaves before they are read.
    pub fn unread_texts(&self, texts: usize) -> impl Iterator<Item = DetectorResult> {
        let one = self.unread(Unchecked::Timeout);
        (0..).take(texts).map(move |item| DetectorResult { item, ..one.clone() })
    }

    /// What is said of a text that was not read, for `why`.
    pub fn unread(&self, why: Unchecked) -> DetectorResult {
        let result = DetectorResult {
            action: if self.withholds_unread() { DetectorAction::Replaced } else { DetectorAction::NotChecked },
            ..DetectorResult::unread(self.kind(), self.name().to_string(), self.at, &self.value, why)
        };
        match &self.by {
            By::Classifier(_) => result,
            By::Question(question) => DetectorResult {
                question: Some(hex::encode(question.digest())),
                model_alias: question.model().map(str::to_string),
                ..result
            },
        }
    }
}

/// A personal-information check that is on. Cheap to clone. It has no on-error
/// choice: its detector is in process.
#[derive(Debug, Clone, PartialEq)]
pub struct PiiCheck {
    rules: Arc<PiiRules>,
    at: Checkpoint,
    value: Check,
}

impl PiiCheck {
    #[cfg(test)]
    pub(crate) fn new(rules: PiiRules, enforces: bool) -> Self {
        let mode = if enforces { CheckMode::Enforce } else { CheckMode::Observe };
        let at = Checkpoint::UserMessages;
        Self { rules: Arc::new(rules), at, value: Check { mode, ..Check::built_in(CheckKind::Pii, at) } }
    }

    /// Whether what is found is acted on (masked; in the arguments of a tool
    /// call, the call is refused), else only recorded.
    pub fn enforces(&self) -> bool {
        self.value.mode == CheckMode::Enforce
    }

    /// How serious a finding is.
    pub fn level(&self) -> FindingLevel {
        self.value.level
    }

    /// Whether the administrators are told of a finding.
    pub(super) fn notify(&self) -> bool {
        self.value.notify
    }

    /// What is said of one text it found something in, `confidence` sure of it.
    pub fn found(&self, confidence: f32) -> DetectorResult {
        DetectorResult {
            probability: Some(confidence),
            unchecked: None,
            flag_from: Some(self.rules.threshold),
            category: Some(GuardrailCategory::Pii),
            flagged: true,
            action: if self.enforces() { DetectorAction::Replaced } else { DetectorAction::Recorded },
            ..DetectorResult::unread(CheckKind::Pii, PII_NAME.to_string(), self.at, &self.value, Unchecked::Failed)
        }
    }

    /// What is said of one text it did not read, for `why`: nothing is withheld for it.
    pub fn unread(&self, why: Unchecked) -> DetectorResult {
        DetectorResult::unread(CheckKind::Pii, PII_NAME.to_string(), self.at, &self.value, why)
    }

    /// The same check, recording only: the bytes are gone.
    pub fn observed(&self) -> Self {
        Self { value: Check { mode: CheckMode::Observe, ..self.value }, ..self.clone() }
    }

    /// What is looked for, and what is written in its place.
    pub fn rules(&self) -> &PiiRules {
        &self.rules
    }
}

/// `checks` by what they do: those that enforce, which a text waits for, then
/// those that only record.
pub fn by_mode(checks: Vec<DetectorCheck>) -> (Vec<DetectorCheck>, Vec<DetectorCheck>) {
    checks.into_iter().partition(DetectorCheck::enforces)
}

/// The checks a model request's texts go through. Which one a text goes to is
/// its source's to say ([`TextSource::checkpoint`]).
///
/// [`TextSource::checkpoint`]: crate::scripting::context::TextSource::checkpoint
#[derive(Debug, Clone, PartialEq)]
pub struct RequestChecks {
    user: Vec<DetectorCheck>,
    tools: Vec<DetectorCheck>,
    pii: Option<PiiCheck>,
}

impl RequestChecks {
    /// Whether a request is read at all.
    pub fn any(&self) -> bool {
        !self.user.is_empty() || !self.tools.is_empty() || self.pii.is_some()
    }

    /// What detectors read at `at` for ([`GuardrailSettings::reads`]).
    pub fn reads(&self, at: Checkpoint) -> &[DetectorCheck] {
        match at {
            Checkpoint::UserMessages => &self.user,
            Checkpoint::ClientToolResults => &self.tools,
            // Read elsewhere than in a request.
            Checkpoint::McpResults
            | Checkpoint::WebPages
            | Checkpoint::AgentContent
            | Checkpoint::ModelResponses
            | Checkpoint::ToolDescriptions
            | Checkpoint::ToolArguments
            | Checkpoint::ToolCalls => &[],
        }
    }

    pub fn pii(&self) -> Option<&PiiCheck> {
        self.pii.as_ref()
    }

    /// What each check says of a request none of whose texts can be read.
    pub fn unread(&self, why: Unchecked) -> impl Iterator<Item = DetectorResult> {
        let detectors = self.user.iter().chain(&self.tools).map(move |check| check.observed().unread(why));
        detectors.chain(self.pii.iter().map(move |pii| pii.unread(why)))
    }

    /// Whether a request none of whose texts can be read is withheld.
    pub fn withholds_unread(&self) -> bool {
        self.user.iter().chain(&self.tools).any(DetectorCheck::withholds_unread)
    }
}

/// All PII entity types the v1 detector recognizes. The default
/// [`PiiRules::entities`] allowlist; also the closed set
/// the admin UI offers. Keep in sync with `seeds/pii/recognizers.json`.
pub const PII_ENTITY_TYPES: &[&str] = &[
    // Generic / US (country-agnostic high-volume DLP entities).
    "EMAIL_ADDRESS",
    "CREDIT_CARD",
    "US_SSN",
    "IBAN_CODE",
    "PHONE_NUMBER",
    "IP_ADDRESS",
    "CRYPTO",
    "US_BANK_NUMBER",
    // France.
    "FR_NIR",
    "FR_VAT",
    "FR_TAX_NUMBER",
    "FR_PASSPORT",
    "FR_DRIVER_LICENSE",
    "FR_POSTAL_CODE",
    // Germany.
    "DE_TAX_ID",
    "DE_VAT",
    "DE_STEUERNUMMER",
    "DE_ID_CARD",
    "DE_DRIVER_LICENSE",
    "DE_PASSPORT",
    "DE_POSTAL_CODE",
    // Italy.
    "IT_FISCAL_CODE",
    "IT_VAT_CODE",
    "IT_DRIVER_LICENSE",
    "IT_IDENTITY_CARD",
    "IT_PASSPORT",
    "IT_POSTAL_CODE",
    // Spain.
    "ES_NIF",
    "ES_NIE",
    "ES_CIF",
    "ES_PASSPORT",
    "ES_POSTAL_CODE",
    // United Kingdom.
    "UK_NINO",
    "UK_NHS",
    "UK_VAT",
    "UK_UTR",
    "UK_DRIVING_LICENCE",
    "UK_PASSPORT",
    "UK_POSTCODE",
];

pub(super) fn default_pii_entities() -> Vec<String> {
    PII_ENTITY_TYPES.iter().map(|s| s.to_string()).collect()
}

pub(super) fn default_pii_threshold() -> f32 {
    0.5
}

pub(super) fn default_pii_placeholder() -> String {
    "[REDACTED:{entity}]".to_string()
}

impl Default for GuardrailSettings {
    /// The built-in checks and no detector.
    fn default() -> Self {
        Self::resolve(&ProfilePolicy::default(), &Detectors::default())
    }
}

impl GuardrailSettings {
    /// A guardrail that reads nothing, whatever a lock says: the Agent
    /// workspace's, whose analysis traffic quotes attacks and personal data and
    /// must reach its model unchanged.
    pub fn disabled() -> Self {
        Self { checks: Vec::new(), pii: Vec::new() }
    }

    /// Put a profile's settled `policy` and the tenant's `detectors` together:
    /// the only constructor of what a request is screened with, and the only
    /// place where a check is given who reads for it.
    pub fn resolve(policy: &ProfilePolicy, detectors: &Detectors) -> Self {
        let rules = Arc::new(policy.pii.clone());
        let mut settings = Self::disabled();
        for (kind, at, value) in policy.iter().filter(|(.., value)| value.mode != CheckMode::Off) {
            let by = match kind {
                CheckKind::Pii => {
                    settings.pii.push(PiiCheck { rules: rules.clone(), at, value });
                    continue;
                }
                CheckKind::Classifier(id) => By::Classifier(detectors.classifier(id)),
                CheckKind::Question(id) => {
                    let question = detectors.question(id);
                    // Nobody has chosen who answers it: it waits, and no text is held up or
                    // marked as unread. One that is lost is asked in vain, and says so.
                    if question.is_readable() && question.model().is_none() {
                        continue;
                    }
                    By::Question(question)
                }
            };
            settings.checks.push(DetectorCheck { by, at, value });
        }
        settings.checks.sort_by(|a, b| {
            let place = |check: &DetectorCheck| check.question().is_some();
            place(a).cmp(&place(b)).then_with(|| a.name().cmp(b.name())).then_with(|| a.kind().cmp(&b.kind()))
        });
        settings
    }

    /// Everything a text from `at` is read for. Empty when it is not read.
    pub fn reads(&self, at: Checkpoint) -> Vec<DetectorCheck> {
        self.checks.iter().filter(|check| check.at == at).cloned().collect()
    }

    /// Whether any question is on: a request with none needs nobody to ask.
    pub fn has_questions(&self) -> bool {
        self.checks.iter().any(|check| check.question().is_some())
    }

    /// The personal-information check at `at`; `None` when it is off.
    pub fn pii(&self, at: Checkpoint) -> Option<PiiCheck> {
        self.pii.iter().find(|check| check.at == at).cloned()
    }

    /// The check of the tool calls a model asks for; `None` when no question reads
    /// them. It records, whatever is stored: nothing waits for its verdict.
    pub fn tool_calls(&self) -> Option<CallCheck> {
        let checks: Vec<DetectorCheck> = self.reads(Checkpoint::ToolCalls).iter().map(DetectorCheck::observed).collect();
        (!checks.is_empty()).then(|| CallCheck::new(checks))
    }

    /// The checks a model request goes through.
    pub fn request_checks(&self) -> RequestChecks {
        RequestChecks {
            user: self.reads(Checkpoint::UserMessages),
            tools: self.reads(Checkpoint::ClientToolResults),
            pii: self.pii(Checkpoint::UserMessages),
        }
    }

    /// The first classifier of a text from `at`.
    #[cfg(test)]
    pub(crate) fn injection(&self, at: Checkpoint) -> Option<DetectorCheck> {
        self.checks.iter().find(|check| check.at == at && check.question().is_none()).cloned()
    }

    /// How the first check asks its classifier.
    #[cfg(test)]
    pub(crate) fn a_detector(&self) -> Option<ClassifierConfig> {
        self.checks.iter().find_map(DetectorCheck::classifier)
    }
}

/// Settings for a test, said check by check.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::guardrail::checks::{settle, GuardrailProfileOwn, Place, StoredCheck};
    use crate::guardrail::detector::StoredClassifier;
    use crate::guardrail::question::StoredQuestion;

    /// The classifier a test's settings are made with, whichever it is.
    pub(crate) const INJECTION: CheckKind = CheckKind::Classifier(uuid::Uuid::nil());

    pub(crate) type On = (CheckKind, Checkpoint, CheckMode, GuardrailFailMode);

    fn own(on: &[On]) -> GuardrailProfileOwn {
        let row = |kind: CheckKind, at: Checkpoint, mode, on_error| {
            assert!(crate::guardrail::checks::is_check(kind, at), "not a check: {kind:?} {at:?}");
            StoredCheck {
                check: at.as_str().to_string(),
                kind: kind.as_str().to_string(),
                mode: Some(mode),
                on_error: Some(on_error),
                level: (kind != CheckKind::Pii).then_some(FindingLevel::Major),
                spotlight: Some(true),
                ..Default::default()
            }
        };
        let mut checks: Vec<StoredCheck> = on.iter().map(|(kind, at, mode, on_error)| row(*kind, *at, *mode, *on_error)).collect();
        if !on.iter().any(|(kind, at, ..)| (*kind, *at) == (CheckKind::Pii, Checkpoint::UserMessages)) {
            checks.push(row(CheckKind::Pii, Checkpoint::UserMessages, CheckMode::Off, GuardrailFailMode::Open));
        }
        GuardrailProfileOwn { checks, ..Default::default() }
    }

    /// A policy that runs `on` and nothing else.
    pub(crate) fn policy(on: &[On]) -> ProfilePolicy {
        settle(Some(&own(on)), None, Place::Standalone)
    }

    /// A classifier at `url`, with what a new one has. The same address is the
    /// same one.
    pub(crate) fn at(url: &str) -> Classifier {
        let row = StoredClassifier {
            id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, url.as_bytes()),
            name: "Classifier".to_string(),
            protocol: "guardrail_check".to_string(),
            url: url.to_string(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 2000,
            max_windows: 6,
            max_windows_content: 32,
            problem_from: Some(super::super::detector::DEFAULT_PROBLEM_FROM),
            revision: 1,
        };
        Classifier::open(&row, None, &Default::default())
    }

    /// Question `n`: it is "Question n", asks the model `decider` "Is it n?", and
    /// finds from 0.5 on.
    pub(crate) fn question(n: u128) -> StoredQuestion {
        StoredQuestion {
            id: uuid::Uuid::from_u128(n),
            name: format!("Question {n}"),
            kind: "noul".to_string(),
            instructions: format!("Is it {n}?"),
            criteria: serde_json::json!({ "problem_from": 0.5 }),
            model: Some("decider".to_string()),
        }
    }

    /// The check of one question, of `stored` as it is.
    pub(crate) fn asking(stored: &StoredQuestion, at: Checkpoint, mode: CheckMode) -> DetectorCheck {
        let question = Arc::new(Question::open(stored));
        let value = Check { mode, ..Check::built_in(question.kind(), at) };
        DetectorCheck { by: By::Question(question), at, value }
    }

    /// `on` and nothing else: what [`INJECTION`] reads is read by `classifier`, and
    /// the questions are those of [`question`].
    pub(crate) fn only(classifier: &Classifier, on: &[On]) -> GuardrailSettings {
        each(&on.iter().map(|on| (*on, classifier)).collect::<Vec<_>>())
    }

    /// Checks whose classifier is each one of its own.
    pub(crate) fn each(on: &[(On, &Classifier)]) -> GuardrailSettings {
        let mut classifiers: Vec<Classifier> = Vec::new();
        let mut questions: Vec<StoredQuestion> = Vec::new();
        let mut checks: Vec<On> = Vec::new();
        for ((kind, at, mode, on_error), classifier) in on {
            let kind = match kind {
                CheckKind::Classifier(_) => CheckKind::Classifier(classifier.id),
                CheckKind::Question(id) => {
                    if questions.iter().all(|known| known.id != *id) {
                        questions.push(question(id.as_u128()));
                    }
                    *kind
                }
                CheckKind::Pii => *kind,
            };
            if classifiers.iter().all(|known| known.id != classifier.id) {
                classifiers.push((*classifier).clone());
            }
            checks.push((kind, *at, *mode, *on_error));
        }
        GuardrailSettings::resolve(&policy(&checks), &Detectors::of(classifiers, &questions))
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::INJECTION;
    use super::*;
    use CheckKind::Pii;
    use CheckMode::{Enforce, Observe, Off};
    use Checkpoint::{
        AgentContent, ClientToolResults, McpResults, ModelResponses, ToolArguments, ToolCalls, ToolDescriptions, UserMessages, WebPages,
    };
    use GuardrailFailMode::{Closed, Open};

    const EVERY_CHECKPOINT: [Checkpoint; 9] =
        [UserMessages, ClientToolResults, McpResults, WebPages, AgentContent, ModelResponses, ToolDescriptions, ToolArguments, ToolCalls];

    fn asks(n: u128) -> CheckKind {
        CheckKind::Question(uuid::Uuid::from_u128(n))
    }

    #[test]
    fn with_nothing_chosen_personal_information_in_messages_is_noted_and_no_more() {
        let s = GuardrailSettings::default();
        assert!(EVERY_CHECKPOINT.iter().all(|at| s.reads(*at).is_empty()) && !s.has_questions() && s.tool_calls().is_none());
        assert_eq!(EVERY_CHECKPOINT.map(|at| s.pii(at).is_some()), [true, false, false, false, false, false, false, false, false]);
        let pii = s.pii(UserMessages).unwrap();
        assert!(!pii.enforces());
        assert_eq!((pii.rules().threshold, pii.rules().redaction_placeholder.as_str()), (0.5, "[REDACTED:{entity}]"));
        assert_eq!(pii.rules().entities.len(), PII_ENTITY_TYPES.len());
        let none = GuardrailSettings::disabled();
        assert!(!none.request_checks().any() && EVERY_CHECKPOINT.iter().all(|at| none.reads(*at).is_empty() && none.pii(*at).is_none()));
    }

    /// Two classifiers read one text, each its own way.
    #[test]
    fn each_check_asks_its_own_classifier() {
        let (one, two) = (fixture::at("http://one.test"), Classifier { timeout_ms: 100, ..fixture::at("http://two.test") });
        let s = fixture::each(&[
            ((INJECTION, WebPages, Enforce, Closed), &one),
            ((INJECTION, WebPages, Observe, Open), &two),
            ((INJECTION, AgentContent, Observe, Open), &one),
        ]);
        let page = s.reads(WebPages);
        assert_eq!(page.len(), 2);
        let of = |classifier: &Classifier| page.iter().find(|check| check.kind() == CheckKind::Classifier(classifier.id)).unwrap();
        assert_eq!((of(&one).classifier().unwrap().url, of(&two).classifier().unwrap().url), ("http://one.test".into(), "http://two.test".into()));
        assert!(of(&one).enforces() && of(&one).withholds_unread() && !of(&two).enforces());
        assert!(!of(&one).asks_as(of(&two)) && of(&one).asks_as(&s.reads(AgentContent)[0]));
        let began = tokio::time::Instant::now();
        let times = |reader: &Reader| [&one, &two].map(|c| (of(c).deadline_from(began, reader) - began).as_millis());
        let reader = Reader::new(crate::config::TenantId::from_credential(uuid::Uuid::nil()), crate::ids::UserId::new(uuid::Uuid::nil()));
        assert_eq!(times(&reader), [2000, 100]);
        // Nobody waits: the time a person may wait is no limit, and a longer one stays.
        assert_eq!(times(&reader.unhurried()), [30_000, 30_000]);
        let slow = fixture::only(&Classifier { timeout_ms: 40_000, ..fixture::at("http://slow.test") }, &[(INJECTION, WebPages, Observe, Open)]);
        assert_eq!((slow.reads(WebPages)[0].deadline_from(began, &reader.unhurried()) - began).as_millis(), 40_000);
    }

    #[test]
    fn a_classifier_is_asked_with_its_own_limit_wherever_it_reads() {
        let classifier = Classifier { problem_from: Some(0.4), ..fixture::at("http://c:8000/") };
        let s = fixture::only(&classifier, &[(INJECTION, WebPages, Observe, Open), (INJECTION, McpResults, Enforce, Open)]);
        let (page, answer) = (s.reads(WebPages).remove(0), s.reads(McpResults).remove(0));
        assert_eq!([&page, &answer].map(|check| check.classifier().unwrap().threshold), [0.4, 0.4]);
        assert_eq!(page.classifier().unwrap().url, "http://c:8000", "no trailing slash");
        assert!(page.asks_as(&answer), "their texts go in one call");
        assert_eq!((page.unread(Unchecked::Timeout).flag_from, page.level()), (None, FindingLevel::Major));
    }

    #[test]
    fn only_a_page_that_a_classifier_reads_is_marked() {
        let s = fixture::only(&fixture::at("http://c:8000"), &[
            (INJECTION, WebPages, Observe, Open), (asks(1), WebPages, Observe, Open), (INJECTION, McpResults, Observe, Open),
        ]);
        let marks = |at| s.reads(at).iter().map(DetectorCheck::spotlight).collect::<Vec<_>>();
        assert_eq!((marks(WebPages), marks(McpResults)), (vec![true, false], vec![false]));
    }

    #[test]
    fn a_check_whose_bytes_are_gone_only_records() {
        let s = fixture::only(&fixture::at("http://c:8000"), &[(INJECTION, AgentContent, Enforce, Closed), (Pii, AgentContent, Enforce, Open)]);
        let (injection, pii) = (s.injection(AgentContent).unwrap(), s.pii(AgentContent).unwrap());
        assert!(injection.withholds_unread() && pii.enforces());
        assert!(!injection.observed().enforces() && !injection.observed().withholds_unread());
        assert!(!pii.observed().enforces());
        assert_eq!(pii.observed().rules(), pii.rules());
        assert_eq!([pii.found(0.8).action, pii.observed().found(0.8).action], [DetectorAction::Replaced, DetectorAction::Recorded]);
        assert_eq!([&injection, &injection.observed()].map(|c| c.unread(Unchecked::Timeout).action), [DetectorAction::Replaced, DetectorAction::NotChecked]);
        let pii = PiiCheck::new(PiiRules::default(), true).unread(Unchecked::Incomplete);
        assert_eq!((pii.action, pii.unchecked, pii.flagged), (DetectorAction::NotChecked, Some(Unchecked::Incomplete), false), "it withholds nothing unread");
    }

    #[test]
    fn tool_calls_are_read_by_the_questions_that_are_on_there_and_no_other() {
        let on = |n, at, mode| (asks(n), at, mode, Open);
        let reads = |on: &[fixture::On]| fixture::only(&fixture::at("http://c:8000"), on);
        assert!(reads(&[on(1, ToolCalls, Off)]).tool_calls().is_none());
        // Whatever is stored, it is on and records.
        for mode in [Observe, Enforce] {
            assert!(reads(&[on(1, ToolCalls, mode)]).tool_calls().is_some());
        }
        let texts = reads(&[on(1, McpResults, Observe)]);
        assert!(texts.tool_calls().is_none() && texts.has_questions());
        assert!(!reads(&[(INJECTION, McpResults, Observe, Open)]).has_questions());
    }

    /// A question's text goes with that of another of its model, and never to a
    /// classifier.
    #[test]
    fn questions_of_one_model_are_asked_together() {
        let on = |kind| (kind, McpResults, Enforce, Closed);
        let s = fixture::only(&fixture::at("http://c:8000"), &[on(asks(2)), on(INJECTION), on(asks(1))]);
        let [classifier, one, two] = &s.reads(McpResults)[..] else { panic!("three checks") };
        assert!(one.asks_as(two) && !one.asks_as(classifier) && !classifier.asks_as(one));
        assert!(one.classifier().is_none() && classifier.classifier().is_some());
        assert_eq!((one.at(), one.name(), two.name()), (McpResults, "Question 1", "Question 2"));
        let began = tokio::time::Instant::now();
        let reader = Reader::new(crate::config::TenantId::from_credential(uuid::Uuid::nil()), crate::ids::UserId::new(uuid::Uuid::nil()));
        assert_eq!(one.deadline_from(began, &reader) - began, WITHIN);
        assert_eq!(one.deadline_from(began, &reader.unhurried()) - began, crate::guardrail::question::UNHURRIED);
    }

    /// What a later release, or a hand edit, leaves: the check must fail, never
    /// vanish. So does one whose classifier is not there.
    #[tokio::test]
    async fn a_classifier_that_cannot_be_read_fails_every_scan() {
        use crate::guardrail::{run_checks, GuardrailInput, GuardrailSurface};
        let broken = Classifier { unreadable: true, ..fixture::at("http://c:8000") };
        let inputs = [GuardrailInput { id: "0".into(), classifiable: "hello".into(), target: String::new() }];
        let missing = |mode, on_error| {
            let on = [(INJECTION, UserMessages, mode, on_error)];
            GuardrailSettings::resolve(&fixture::policy(&on), &Detectors::default()).reads(UserMessages)
        };
        let unreadable = |mode, on_error| fixture::only(&broken, &[(INJECTION, UserMessages, mode, on_error)]).reads(UserMessages);
        for with in [&missing as &dyn Fn(CheckMode, GuardrailFailMode) -> Vec<DetectorCheck>, &unreadable] {
            for (mode, on_error, withholds) in [(Enforce, Closed, true), (Enforce, Open, false), (Observe, Closed, false)] {
                let reader = Reader::new(crate::config::TenantId::from_credential(uuid::Uuid::nil()), crate::ids::UserId::new(uuid::Uuid::nil()));
                let out = run_checks(&with(mode, on_error), &inputs, GuardrailSurface::Inbound, &reader).await.expect("not inert");
                assert_eq!(out.strips.get("0").is_some_and(|told| told.contains("could not be screened")), withholds, "{mode:?} {on_error:?}");
                assert!(serde_json::to_string(&out.badges).unwrap().contains("\"settings\""), "{:?}", out.badges);
                let said = reader.results().all();
                assert_eq!(said.iter().map(|r| (r.unchecked, r.flagged)).collect::<Vec<_>>(), [(Some(Unchecked::Settings), false)]);
            }
            assert!(with(Off, Closed).is_empty());
        }
    }
}
