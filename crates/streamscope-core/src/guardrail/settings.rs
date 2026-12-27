//! The guardrail a workspace runs, and the stored shapes it is made of.
//!
//! [`GuardrailSettings`] is what a request holds: opaque, so a site cannot read
//! a mode, a switch or a detector on its own. It names the [`Checkpoint`] its
//! text comes from and is given that check, or nothing when the text is not to
//! be read ([`GuardrailSettings::injection`], [`GuardrailSettings::pii`]).
//!
//! It is built in one place ([`GuardrailSettings::resolve`]) from the tenant's
//! detectors ([`Detectors`]), a profile's settled values ([`ProfilePolicy`]) and
//! the tenant-wide switches ([`GuardrailFlags`]). With no detector no injection
//! check exists, whatever the profile asks: a tenant with none has nothing fail.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::call_check::CallCheck;
use super::checks::{place_of, Check, CheckKind, CheckMode, Checkpoint, Checks, PiiRules, ProfilePolicy, CHECKS};
use super::classifier::{scan_deadline_from, ClassifierConfig};
use super::classifier::{ByModel, Who};
use super::detector::{Detector, Detectors};
use super::expert::{Expert, ExpertAction, ExpertResult, Reader, Unchecked, WITHIN};

/// Posture applied to a flagged verdict.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailMode {
    /// Scan, badge, and audit — content is left untouched. The default and the
    /// false-positive bake posture: the operator sees what *would* have been
    /// blocked without risking a legitimate page.
    #[default]
    Observe,
    /// Strip flagged content to a visible human-readable placeholder before the
    /// model ever sees it. Opt-in; lands after the observe bake validates the
    /// false-positive rate.
    Enforce,
}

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
        !matches!(self, Self::GuardrailCheck | Self::OpenaiModerations)
    }
}

/// The guardrail of one workspace, every value settled: what a request holds
/// from its start to its end. Every field is private and none is serialized: a
/// site asks for the check of its checkpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardrailSettings {
    checks: Checks,
    /// Who reads the texts of each entry of [`CHECKS`]. `None`: the tenant has
    /// no detector for it, and that injection check does not exist.
    detectors: [Option<Arc<Detector>>; CHECKS.len()],
    /// The experts that are on, by name, each with where it reads.
    experts: Vec<(Checkpoint, InjectionCheck)>,
    /// Score at or above which a text counts as an injection.
    threshold: f32,
    /// Whether a page that is read is folded between spotlight delimiters.
    spotlight: bool,
    pii: Arc<PiiRules>,
}

/// Who reads for a check.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum By {
    /// A detector, for prompt injection. A finding scores the profile's
    /// sensitivity at least.
    Detector(Arc<Detector>, f32),
    /// An expert, for its own question and from its own limit on.
    Expert(Arc<Expert>),
}

/// A check that is on: prompt injection, which a detector reads for, or an
/// expert's. The only thing a scan takes ([`super::run_checks`]). Cheap to clone.
#[derive(Debug, Clone, PartialEq)]
pub struct InjectionCheck {
    by: By,
    at: Checkpoint,
    value: Check,
    spotlight: bool,
}

impl InjectionCheck {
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
    /// comes with the check: a page nobody reads is not wrapped as one that is.
    pub fn spotlight(&self) -> bool {
        self.spotlight
    }

    /// How to call the detector, for a scan that begins now; `None` for an
    /// expert, which asks no detector.
    pub fn classifier(&self) -> Option<ClassifierConfig> {
        match &self.by {
            By::Detector(detector, threshold) => Some(detector.config(*threshold)),
            By::Expert(_) => None,
        }
    }

    pub(crate) fn protocol(&self) -> Option<ClassifierProtocol> {
        match &self.by {
            By::Detector(detector, _) => Some(detector.protocol),
            By::Expert(_) => None,
        }
    }

    /// When a scan that begins now ends.
    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline_from(tokio::time::Instant::now())
    }

    /// When a scan that began at `began` ends: each detector has its own time.
    pub(crate) fn deadline_from(&self, began: tokio::time::Instant) -> tokio::time::Instant {
        match &self.by {
            By::Detector(detector, _) => scan_deadline_from(began, detector.timeout_ms),
            By::Expert(_) => began + WITHIN,
        }
    }

    /// Whether both ask the same detector the same way, or the same decision
    /// model: their texts can go to it in one call.
    pub(crate) fn asks_as(&self, other: &Self) -> bool {
        match (&self.by, &other.by) {
            (By::Detector(one, from), By::Detector(two, other_from)) => Arc::ptr_eq(one, two) && from == other_from,
            (By::Expert(one), By::Expert(two)) => one.model() == two.model(),
            _ => false,
        }
    }

    /// Who reads for it, in a scan of `reader`'s that ends at `deadline`.
    pub(super) fn who(&self, reader: &Reader, deadline: tokio::time::Instant) -> Who {
        match &self.by {
            By::Detector(detector, threshold) => Who::Detector(ClassifierConfig { deadline, ..detector.config(*threshold) }),
            By::Expert(expert) => {
                Who::Model(ByModel { alias: expert.model().map(str::to_string), judge: reader.judge().cloned(), deadline })
            }
        }
    }

    pub(super) fn by(&self) -> &By {
        &self.by
    }

    /// What is looked for.
    pub fn kind(&self) -> CheckKind {
        self.expert().map_or(CheckKind::Injection, Expert::kind)
    }

    /// Where the texts it reads come from.
    pub fn at(&self) -> Checkpoint {
        self.at
    }

    /// The expert that reads; `None`: a detector does.
    pub fn expert(&self) -> Option<&Expert> {
        match &self.by {
            By::Detector(..) => None,
            By::Expert(expert) => Some(expert),
        }
    }

    /// What its expert says of a text that was not read, for `why`; `None` for a
    /// check that asks a detector.
    pub fn unread(&self, why: Unchecked) -> Option<ExpertResult> {
        let action = if self.withholds_unread() { ExpertAction::Replaced } else { ExpertAction::NotChecked };
        self.expert().map(|expert| ExpertResult { action, ..expert.unread(self.at, why) })
    }

    pub(super) fn shared_expert(&self) -> Option<Arc<Expert>> {
        match &self.by {
            By::Detector(..) => None,
            By::Expert(expert) => Some(expert.clone()),
        }
    }
}

/// A personal-information check that is on. Cheap to clone. It has no on-error
/// choice: its detector is in process.
#[derive(Debug, Clone, PartialEq)]
pub struct PiiCheck {
    rules: Arc<PiiRules>,
    enforces: bool,
}

impl PiiCheck {
    #[cfg(test)]
    pub(crate) fn new(rules: PiiRules, enforces: bool) -> Self {
        Self { rules: Arc::new(rules), enforces }
    }

    /// Whether what is found is acted on (masked; in the arguments of a tool
    /// call, the call is refused), else only recorded.
    pub fn enforces(&self) -> bool {
        self.enforces
    }

    /// The same check, recording only: the bytes are gone.
    pub fn observed(&self) -> Self {
        Self { enforces: false, ..self.clone() }
    }

    /// What is looked for, and what is written in its place.
    pub fn rules(&self) -> &PiiRules {
        &self.rules
    }
}

/// `checks` by what they do: those that enforce, which a text waits for, then
/// those that only record.
pub fn by_mode(checks: Vec<InjectionCheck>) -> (Vec<InjectionCheck>, Vec<InjectionCheck>) {
    checks.into_iter().partition(InjectionCheck::enforces)
}

/// The checks a model request's texts go through. Which one a text goes to is
/// its source's to say ([`TextSource::checkpoint`]).
///
/// [`TextSource::checkpoint`]: crate::scripting::context::TextSource::checkpoint
#[derive(Debug, Clone, PartialEq)]
pub struct RequestChecks {
    user: Vec<InjectionCheck>,
    tools: Vec<InjectionCheck>,
    pii: Option<PiiCheck>,
}

impl RequestChecks {
    /// Whether a request is read at all.
    pub fn any(&self) -> bool {
        !self.user.is_empty() || !self.tools.is_empty() || self.pii.is_some()
    }

    /// What detectors read at `at` for ([`GuardrailSettings::reads`]).
    pub fn reads(&self, at: Checkpoint) -> &[InjectionCheck] {
        match at {
            Checkpoint::UserMessages => &self.user,
            Checkpoint::ClientToolResults => &self.tools,
            _ => &[],
        }
    }

    pub fn pii(&self) -> Option<&PiiCheck> {
        self.pii.as_ref()
    }

    /// Whether a request none of whose texts can be read is withheld.
    pub fn withholds_unread(&self) -> bool {
        self.user.iter().chain(&self.tools).any(InjectionCheck::withholds_unread)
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

/// The personal-information half of a [`GuardrailPolicy`]: the columns the
/// previous release reads, written beside a profile's checks. Nothing here
/// decides what is read ([`PiiRules`] and [`ProfilePolicy::checks`] do).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PiiSettings {
    /// Master toggle. Default **on** (observe) — like the injection classifier.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Observe (default) vs enforce. See [`GuardrailMode`]. Enforce masks each
    /// finding in place (`[REDACTED:US_SSN]`).
    #[serde(default)]
    pub mode: GuardrailMode,

    /// Scan the **inbound** request — the user's own latest message (P5: DLP
    /// egress, stopping PII from leaving for the upstream model). Default **on**.
    #[serde(default = "default_true")]
    pub scan_request: bool,

    /// Scan the **model response** (P3: leakage — PII the model emitted). Opt-in
    /// (the default-on observe covers the inbound request surface only).
    #[serde(default)]
    pub scan_response: bool,

    /// Entity types to detect. Defaults to all of [`PII_ENTITY_TYPES`]. An entity
    /// not in this list is never flagged.
    #[serde(default = "default_pii_entities")]
    pub entities: Vec<String>,

    /// Score at or above which a finding surfaces. Native-validated entities
    /// (card/SSN/IBAN) score high; pattern-only entities lean on a context
    /// boost to clear this.
    #[serde(default = "default_pii_threshold")]
    pub threshold: f32,

    /// Replacement for a masked finding in enforce mode. `{entity}` is
    /// substituted with the entity type.
    #[serde(default = "default_pii_placeholder")]
    pub redaction_placeholder: String,

    /// Reserved for parity with the injection guardrail's fail-mode. The
    /// in-process detector cannot fail as a unit (script errors fail safe
    /// per-candidate), so this is currently unused; kept so the wire shape and
    /// admin surface match the classifier's.
    #[serde(default)]
    pub fail_mode: GuardrailFailMode,
}

pub(super) fn default_pii_entities() -> Vec<String> {
    PII_ENTITY_TYPES.iter().map(|s| s.to_string()).collect()
}

pub(super) fn default_pii_threshold() -> f32 {
    0.5
}

pub(super) fn default_pii_placeholder() -> String {
    "[REDACTED:{entity}]".to_string()
}

impl Default for PiiSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: GuardrailMode::default(),
            scan_request: true,
            scan_response: false,
            entities: default_pii_entities(),
            threshold: default_pii_threshold(),
            redaction_placeholder: default_pii_placeholder(),
            fail_mode: GuardrailFailMode::default(),
        }
    }
}

pub(super) fn default_threshold() -> f32 {
    0.9
}

fn default_true() -> bool {
    true
}

impl Default for GuardrailSettings {
    /// The built-in checks and no detector.
    fn default() -> Self {
        Self::resolve(&GuardrailFlags::default(), &ProfilePolicy::default(), &Detectors::default())
    }
}

impl GuardrailSettings {
    /// A guardrail that reads nothing, whatever a lock says: the Agent
    /// workspace's, whose analysis traffic quotes attacks and personal data and
    /// must reach its model unchanged.
    pub fn disabled() -> Self {
        Self { checks: Checks::ALL_OFF, experts: Vec::new(), ..Self::default() }
    }

    /// Put a profile's settled `policy` and the tenant's `detectors` together:
    /// the only constructor of what a request is screened with, and the only
    /// place where a check is given who reads for it.
    pub fn resolve(flags: &GuardrailFlags, policy: &ProfilePolicy, detectors: &Detectors) -> Self {
        let mut experts: Vec<(Checkpoint, InjectionCheck)> = policy
            .experts()
            .filter(|named| named.value.mode != CheckMode::Off)
            .map(|named| {
                let by = By::Expert(detectors.expert(named.expert));
                // Marking a page as untrusted answers an attack, not a rule.
                (named.at, InjectionCheck { by, at: named.at, value: named.value, spotlight: false })
            })
            .collect();
        experts.sort_by(|(_, a), (_, b)| a.expert().map(Expert::name).cmp(&b.expert().map(Expert::name)));
        Self {
            checks: policy.checks,
            experts,
            detectors: CHECKS.map(|(kind, at, _)| match kind {
                CheckKind::Injection => detectors.of_steps(policy.steps(kind, at)),
                // Personal information is found in process.
                CheckKind::Pii | CheckKind::Expert(_) => None,
            }),
            threshold: policy.threshold,
            spotlight: flags.spotlight,
            pii: Arc::new(policy.pii.clone()),
        }
    }

    /// The injection check at `at`; `None` when a text from there is not read:
    /// the check is off, or the tenant has no detector.
    pub fn injection(&self, at: Checkpoint) -> Option<InjectionCheck> {
        let value = self.checks.get(CheckKind::Injection, at);
        if value.mode == CheckMode::Off {
            return None;
        }
        let detector = self.detectors[place_of(CheckKind::Injection, at)?].clone()?;
        Some(InjectionCheck { by: By::Detector(detector, self.threshold), at, value, spotlight: self.spotlight })
    }

    /// Everything a text from `at` is read for: prompt injection, then the
    /// experts by name. Empty when it is not read.
    pub fn reads(&self, at: Checkpoint) -> Vec<InjectionCheck> {
        self.injection(at).into_iter().chain(self.experts_at(at).cloned()).collect()
    }

    fn experts_at(&self, at: Checkpoint) -> impl Iterator<Item = &InjectionCheck> {
        self.experts.iter().filter(move |(reads_at, _)| *reads_at == at).map(|(_, check)| check)
    }

    /// Whether any expert is on: a request with none needs nobody to ask.
    pub fn has_experts(&self) -> bool {
        !self.experts.is_empty()
    }

    /// The personal-information check at `at`; `None` when it is off.
    pub fn pii(&self, at: Checkpoint) -> Option<PiiCheck> {
        let mode = self.checks.get(CheckKind::Pii, at).mode;
        (mode != CheckMode::Off).then(|| PiiCheck { rules: self.pii.clone(), enforces: mode == CheckMode::Enforce })
    }

    /// The check of the tool calls a model asks for; `None` when no expert reads
    /// them. It records, whatever is stored: nothing waits for its verdict.
    pub fn tool_calls(&self) -> Option<CallCheck> {
        let experts: Vec<Arc<Expert>> = self.experts_at(Checkpoint::ToolCalls).filter_map(InjectionCheck::shared_expert).collect();
        (!experts.is_empty()).then(|| CallCheck::new(experts))
    }

    /// The checks a model request goes through.
    pub fn request_checks(&self) -> RequestChecks {
        RequestChecks {
            user: self.reads(Checkpoint::UserMessages),
            tools: self.reads(Checkpoint::ClientToolResults),
            pii: self.pii(Checkpoint::UserMessages),
        }
    }

    /// How the first check, on or off, asks its detector.
    #[cfg(test)]
    pub(crate) fn a_detector(&self) -> Option<ClassifierConfig> {
        self.detectors.iter().flatten().next().map(|detector| detector.config(self.threshold))
    }
}

/// What the tenant's guardrail does whichever profile a workspace has and
/// whichever detector reads: two switches of `system_settings.guardrail`. The
/// other keys of that row hold the default detector for the previous release;
/// nothing here reads them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GuardrailFlags {
    /// Wrap each fetched tool-result in spotlight datamarking delimiters.
    #[serde(default = "default_true")]
    pub spotlight: bool,
    /// Emit a daily notification when verdicts are flagged in observe mode.
    /// Tenant-wide (the alert producer is leader-elected and tenant-scoped), not
    /// per-profile.
    #[serde(default)]
    pub notify_on_detection: bool,
}

impl GuardrailFlags {
    /// The switches stored in `system_settings.guardrail`, each read by itself:
    /// the built-in value of one that is absent, or that is not a switch.
    pub fn from_stored(stored: Option<&serde_json::Value>) -> Self {
        let mut flags = Self::default();
        for (name, switch) in [("spotlight", &mut flags.spotlight), ("notify_on_detection", &mut flags.notify_on_detection)] {
            match stored.and_then(|s| s.get(name)) {
                None => {}
                Some(serde_json::Value::Bool(on)) => *switch = *on,
                Some(_) => tracing::error!(switch = name, "a stored guardrail switch is not one: the built-in value is used"),
            }
        }
        flags
    }

    /// The switches of `stored` that are none, with the value each is read as.
    /// The previous release reads nothing of a row that holds one.
    pub fn repairs(stored: &serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        let read = Self::from_stored(Some(stored));
        [("spotlight", read.spotlight), ("notify_on_detection", read.notify_on_detection)]
            .into_iter()
            .filter(|(name, _)| stored.get(name).is_some_and(|v| !v.is_boolean()))
            .map(|(name, on)| (name.to_string(), on.into()))
            .collect()
    }
}

impl Default for GuardrailFlags {
    fn default() -> Self {
        Self { spotlight: true, notify_on_detection: false }
    }
}

/// A profile as the previous release stores and reads it: one mode for each
/// kind and a switch for each group of checks. This release only writes it
/// ([`super::checks::previous_release_view`]); no text is read on its word.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GuardrailPolicy {
    /// Master toggle of the injection checks. Default **on** (still inert
    /// without a detector).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Observe (default) vs enforce.
    #[serde(default)]
    pub mode: GuardrailMode,
    /// Also screen the inbound prompt (P1/P2). Opt-in.
    #[serde(default)]
    pub scan_inbound: bool,
    /// Also screen what MCP servers answer. Opt-in.
    #[serde(default)]
    pub scan_mcp_results: bool,
    /// Confidence at or above which a verdict counts as flagged.
    #[serde(default = "default_threshold")]
    pub threshold: f32,
    /// Detector-error handling.
    #[serde(default)]
    pub fail_mode: GuardrailFailMode,
    /// In-process PII detection / redaction (no backend — fully per-profile).
    #[serde(default)]
    pub pii: PiiSettings,
}

impl Default for GuardrailPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: GuardrailMode::default(),
            scan_inbound: false,
            scan_mcp_results: false,
            threshold: default_threshold(),
            fail_mode: GuardrailFailMode::default(),
            pii: PiiSettings::default(),
        }
    }
}

/// Settings for a test, said check by check.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::guardrail::checks::{settle, GuardrailProfileOwn, Place, StoredCheck, StoredStep};
    use crate::guardrail::detector::StoredDetector;
    use crate::guardrail::expert::StoredExpert;

    pub(crate) type On = (CheckKind, Checkpoint, CheckMode, GuardrailFailMode);

    /// A policy that runs `on` and nothing else.
    pub(crate) fn policy(on: &[On]) -> ProfilePolicy {
        asking(on, &|_, _| None)
    }

    /// The same, each check asking the detector `pick` names.
    fn asking(on: &[On], pick: &dyn Fn(CheckKind, Checkpoint) -> Option<uuid::Uuid>) -> ProfilePolicy {
        let asked = |kind, at| on.iter().find(|(k, c, ..)| (*k, *c) == (kind, at));
        assert!(on.iter().all(|(k, c, ..)| CHECKS.iter().any(|(kind, at, _)| (kind, at) == (k, c))), "not a check: {on:?}");
        let checks = CHECKS
            .iter()
            .map(|(kind, at, _)| StoredCheck {
                check: at.as_str().to_string(),
                kind: kind.as_str().to_string(),
                mode: Some(asked(*kind, *at).map_or(CheckMode::Off, |on| on.2)),
                on_error: asked(*kind, *at).map(|on| on.3),
                locked: false,
                steps: pick(*kind, *at)
                    .map(|detector_id| StoredStep { step: 1, detector_id, clean_below: None })
                    .into_iter()
                    .collect(),
            })
            .collect();
        settle(Some(&GuardrailProfileOwn { checks, ..Default::default() }), None, Place::Standalone)
    }

    /// A detector at `url`, with what a new one has. The same address is the
    /// same detector.
    pub(crate) fn at(url: &str) -> Detector {
        let row = StoredDetector {
            id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, url.as_bytes()),
            name: "Classifier".to_string(),
            protocol: "guardrail_check".to_string(),
            url: url.to_string(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 2000,
            max_windows: 6,
            max_windows_content: 32,
            revision: 1,
            is_guardrail_default: true,
        };
        Detector::open(&row, None)
    }

    /// `on` and nothing else, read by `detector`.
    pub(crate) fn only(detector: &Detector, on: &[On]) -> GuardrailSettings {
        GuardrailSettings::resolve(&GuardrailFlags::default(), &policy(on), &Detectors::one(detector.clone()))
    }

    /// Expert `n`: it is "Expert n", asks the model `decider` "Is it n?", and
    /// finds from 0.5 on.
    pub(crate) fn expert(n: u128) -> StoredExpert {
        StoredExpert {
            id: uuid::Uuid::from_u128(n),
            name: format!("Expert {n}"),
            kind: "noul".to_string(),
            instructions: format!("Is it {n}?"),
            criteria: None,
            counts: None,
            flag_from: 0.5,
            level: crate::audit::FindingLevel::Major,
            model: Some("decider".to_string()),
        }
    }

    /// `on` and nothing else: prompt injection read by `detector`, and the
    /// experts of [`expert`].
    pub(crate) fn with_experts(detector: &Detector, on: &[On]) -> GuardrailSettings {
        let row = |kind: CheckKind, at: Checkpoint, mode, on_error| StoredCheck {
            check: at.as_str().to_string(),
            kind: kind.as_str().to_string(),
            mode: Some(mode),
            on_error: Some(on_error),
            locked: false,
            steps: vec![],
        };
        let named = |kind, at| on.iter().any(|(k, c, ..)| (*k, *c) == (kind, at));
        let off = CHECKS.iter().filter(|(kind, at, _)| !named(*kind, *at));
        let mut checks: Vec<StoredCheck> = off.map(|(kind, at, _)| row(*kind, *at, CheckMode::Off, GuardrailFailMode::Open)).collect();
        checks.extend(on.iter().map(|(kind, at, mode, on_error)| row(*kind, *at, *mode, *on_error)));
        let experts: Vec<StoredExpert> = on
            .iter()
            .filter_map(|(kind, ..)| if let CheckKind::Expert(id) = kind { Some(expert(id.as_u128())) } else { None })
            .collect();
        let policy = settle(Some(&GuardrailProfileOwn { checks, ..Default::default() }), None, Place::Standalone);
        let detectors = Detectors::one(detector.clone()).with_experts(&experts);
        GuardrailSettings::resolve(&GuardrailFlags::default(), &policy, &detectors)
    }

    /// Checks that each ask a detector of their own; the first is the default.
    pub(crate) fn each(on: &[(On, &Detector)]) -> GuardrailSettings {
        let pick = |kind, at| on.iter().find(|((k, c, ..), _)| (*k, *c) == (kind, at)).map(|(_, d)| d.id);
        let checks: Vec<On> = on.iter().map(|(on, _)| *on).collect();
        let detectors = Detectors::several(on.iter().map(|(_, d)| (*d).clone()).collect());
        GuardrailSettings::resolve(&GuardrailFlags::default(), &asking(&checks, &pick), &detectors)
    }

    /// `on` and nothing else, in a tenant with no detector.
    pub(crate) fn undetected(on: &[On]) -> GuardrailSettings {
        GuardrailSettings::resolve(&GuardrailFlags::default(), &policy(on), &Detectors::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrail::checks::StoredStep;
    use crate::guardrail::detector::StoredDetector;
    use CheckKind::{Injection, Pii};
    use CheckMode::{Enforce, Observe, Off};
    use Checkpoint::{
        AgentContent, ClientToolResults, McpResults, ModelResponses, ToolArguments, ToolDescriptions, UserMessages, WebPages,
    };
    use GuardrailFailMode::{Closed, Open};

    const EVERY_CHECKPOINT: [Checkpoint; 8] =
        [UserMessages, ClientToolResults, McpResults, WebPages, AgentContent, ModelResponses, ToolDescriptions, ToolArguments];

    fn reads_injection(s: &GuardrailSettings) -> bool {
        EVERY_CHECKPOINT.iter().any(|at| s.injection(*at).is_some())
    }

    fn resolved(detectors: &Detectors) -> GuardrailSettings {
        GuardrailSettings::resolve(&GuardrailFlags::default(), &ProfilePolicy::default(), detectors)
    }

    #[test]
    fn defaults_are_inert() {
        // The web pages and the agents' content are checked by default, but
        // inert without a detector: an admin adding one is what activates
        // them.
        let s = GuardrailSettings::default();
        assert!(!reads_injection(&s));
        // PII observes the inbound request out of the box, changing nothing;
        // what comes back, and enforce, stay opt-in.
        assert_eq!(EVERY_CHECKPOINT.map(|at| s.pii(at).is_some()), [true, false, false, false, false, false, false, false]);
        let pii = s.pii(UserMessages).unwrap();
        assert!(!pii.enforces());
        assert_eq!(pii.rules().threshold, 0.5);
        assert_eq!(pii.rules().redaction_placeholder, "[REDACTED:{entity}]");
        assert_eq!(pii.rules().entities.len(), PII_ENTITY_TYPES.len());

        let s = resolved(&Detectors::one(fixture::at("http://classifier:8000")));
        assert_eq!(EVERY_CHECKPOINT.map(|at| s.injection(at).is_some()), [false, false, false, true, true, false, false, false]);
        let check = s.injection(WebPages).unwrap();
        assert!(!check.enforces());
        assert_eq!(check.on_error(), Open);
        assert!(check.spotlight());
        let cfg = check.classifier().unwrap();
        assert_eq!(cfg.protocol, ClassifierProtocol::GuardrailCheck);
        assert_eq!(cfg.threshold, 0.9);
        assert_eq!(cfg.timeout_ms, 2000);
        assert_eq!(cfg.max_windows, 6);
        // Gateway-fetched third-party content (the P0 surface) gets the wider cap.
        assert_eq!(cfg.max_windows_content, 32);
        assert!(!GuardrailFlags::default().notify_on_detection);
    }

    #[test]
    fn a_detector_is_what_makes_a_check_exist() {
        assert!(!reads_injection(&resolved(&Detectors::default())));
        let one = Detectors::one(fixture::at("http://classifier:8000"));
        assert!(reads_injection(&resolved(&one)));
        // Personal information is found in process, with or without one.
        assert_eq!(resolved(&one).pii(UserMessages), resolved(&Detectors::default()).pii(UserMessages));
        assert!(!reads_injection(&fixture::only(&fixture::at("http://classifier:8000"), &[])));
    }

    /// Two checks of one profile, each with a detector of its own.
    #[test]
    fn each_check_asks_its_own_detector() {
        let row = |n: u128, is_guardrail_default| StoredDetector {
            id: uuid::Uuid::from_u128(n),
            name: format!("d{n}"),
            protocol: "guardrail_check".into(),
            url: format!("http://d{n}.test"),
            model: None,
            encrypted_credential: None,
            timeout_ms: 100 * n as i64,
            max_windows: 6,
            max_windows_content: 32,
            revision: 1,
            is_guardrail_default,
        };
        let detectors = Detectors::open(&[row(1, true), row(2, false)], None);
        let pick = |n: u128| vec![StoredStep { step: 1, detector_id: uuid::Uuid::from_u128(n), clean_below: None }];
        let policy_with = |at: Checkpoint, steps: Vec<StoredStep>| {
            use crate::guardrail::checks::{settle, GuardrailProfileOwn, Place, StoredCheck};
            let row = |c: Checkpoint| StoredCheck {
                check: c.as_str().into(),
                kind: "injection".into(),
                mode: Some(Enforce),
                on_error: Some(Closed),
                locked: false,
                steps: if c == at { steps.clone() } else { vec![] },
            };
            let own = GuardrailProfileOwn { checks: vec![row(WebPages), row(ToolDescriptions)], ..Default::default() };
            settle(Some(&own), None, Place::Standalone)
        };
        let of = |steps| GuardrailSettings::resolve(&GuardrailFlags::default(), &policy_with(ToolDescriptions, steps), &detectors);

        let s = of(pick(2));
        let (page, tool) = (s.injection(WebPages).unwrap(), s.injection(ToolDescriptions).unwrap());
        assert_eq!((page.classifier().unwrap().url, tool.classifier().unwrap().url), ("http://d1.test".into(), "http://d2.test".into()));
        assert!(!page.asks_as(&tool) && page.asks_as(&s.injection(AgentContent).unwrap()));
        let began = tokio::time::Instant::now();
        assert_eq!((page.deadline_from(began) - began).as_millis(), 100);
        assert_eq!((tool.deadline_from(began) - began).as_millis(), 200);

        // Steps this build cannot run fail that check, and no other.
        let chain = [pick(1), vec![StoredStep { step: 2, ..pick(2)[0].clone() }]].concat();
        for steps in [chain, pick(3)] {
            let s = of(steps);
            assert!(s.injection(ToolDescriptions).unwrap().classifier().unwrap().unreadable);
            assert!(!s.injection(WebPages).unwrap().classifier().unwrap().unreadable);
        }
    }

    #[test]
    fn the_stored_shapes_round_trip_through_json() {
        let policy = GuardrailPolicy {
            enabled: true,
            mode: GuardrailMode::Enforce,
            scan_inbound: true,
            scan_mcp_results: true,
            threshold: 0.75,
            fail_mode: GuardrailFailMode::Closed,
            pii: PiiSettings {
                enabled: true,
                mode: GuardrailMode::Enforce,
                scan_request: true,
                scan_response: true,
                entities: vec!["US_SSN".to_string(), "EMAIL_ADDRESS".to_string()],
                threshold: 0.7,
                redaction_placeholder: "<{entity}>".to_string(),
                fail_mode: GuardrailFailMode::Closed,
            },
        };
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<GuardrailPolicy>(&json).unwrap(), policy);
        let flags = GuardrailFlags { spotlight: false, notify_on_detection: true };
        let json = serde_json::to_string(&flags).unwrap();
        assert_eq!(serde_json::from_str::<GuardrailFlags>(&json).unwrap(), flags);
    }

    #[test]
    fn pii_defaults_observe_request_with_full_entity_list() {
        // An empty object fills via serde defaults — PII is observe-on for the
        // inbound request (response scanning + enforce opt-in), all entities.
        let p: PiiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(p, PiiSettings::default());
        assert!(p.enabled);
        assert!(p.scan_request);
        assert!(!p.scan_response);
        assert_eq!(p.mode, GuardrailMode::Observe);
        assert_eq!(p.entities.len(), PII_ENTITY_TYPES.len());
    }

    #[test]
    fn resolve_keeps_the_detector_and_the_policy_apart() {
        let detector = Detector {
            protocol: ClassifierProtocol::OpenaiModerations,
            timeout_ms: 250,
            max_windows: 8,
            max_windows_content: 24,
            ..fixture::at("http://c:8000/")
        };
        let flags = GuardrailFlags { spotlight: false, notify_on_detection: true };
        let mut policy = fixture::policy(&[(Injection, McpResults, Enforce, Closed), (Pii, ModelResponses, Observe, Open)]);
        policy.threshold = 0.42;
        policy.pii.threshold = 0.7;
        let r = GuardrailSettings::resolve(&flags, &policy, &Detectors::one(detector));
        let check = r.injection(McpResults).unwrap();
        // detector half
        let cfg = check.classifier().unwrap();
        assert_eq!(cfg.url, "http://c:8000", "no trailing slash");
        assert_eq!(cfg.protocol, ClassifierProtocol::OpenaiModerations);
        assert_eq!((cfg.timeout_ms, cfg.max_windows, cfg.max_windows_content), (250, 8, 24));
        assert!(!check.spotlight());
        // policy half
        assert!(check.enforces() && check.withholds_unread());
        assert_eq!(cfg.threshold, 0.42);
        assert_eq!(check.on_error(), Closed);
        assert_eq!(r.pii(ModelResponses).unwrap().rules().threshold, 0.7);
        assert!(!r.pii(ModelResponses).unwrap().enforces());
        // What is off stays off with a detector there.
        assert!(r.injection(WebPages).is_none() && r.pii(UserMessages).is_none());
    }

    #[test]
    fn a_check_whose_bytes_are_gone_only_records() {
        let s = fixture::only(&fixture::at("http://c:8000"), &[(Injection, AgentContent, Enforce, Closed), (Pii, AgentContent, Enforce, Open)]);
        let (injection, pii) = (s.injection(AgentContent).unwrap(), s.pii(AgentContent).unwrap());
        assert!(injection.withholds_unread() && pii.enforces());
        assert!(!injection.observed().enforces() && !injection.observed().withholds_unread());
        assert!(!pii.observed().enforces());
        assert_eq!(pii.observed().rules(), pii.rules());
    }

    #[test]
    fn tool_calls_are_read_by_the_experts_that_are_on_there_and_no_other() {
        let expert = |n: u128| CheckKind::Expert(uuid::Uuid::from_u128(n));
        let on = |n, at, mode| (expert(n), at, mode, Open);
        let reads = |on: &[fixture::On]| fixture::with_experts(&fixture::at("http://c:8000"), on);
        assert!(reads(&[on(1, Checkpoint::ToolCalls, Off)]).tool_calls().is_none());
        // Whatever is stored, it is on and records.
        for mode in [Observe, Enforce] {
            assert!(reads(&[on(1, Checkpoint::ToolCalls, mode)]).tool_calls().is_some());
        }
        let texts = reads(&[on(1, McpResults, Observe)]);
        assert!(texts.tool_calls().is_none() && texts.has_experts());
        assert!(!GuardrailSettings::default().has_experts() && !GuardrailSettings::disabled().has_experts());
    }

    /// An expert's text goes with that of another of its model, and never to a
    /// detector.
    #[test]
    fn experts_of_one_model_are_asked_together() {
        let on = |kind| (kind, McpResults, Enforce, Closed);
        let experts = [1, 2].map(|n| on(CheckKind::Expert(uuid::Uuid::from_u128(n))));
        let s = fixture::with_experts(&fixture::at("http://c:8000"), &[on(Injection), experts[0], experts[1]]);
        let [detector, one, two] = &s.reads(McpResults)[..] else { panic!("three checks") };
        assert!(one.asks_as(two) && !one.asks_as(detector) && !detector.asks_as(one));
        assert!(one.classifier().is_none() && detector.classifier().is_some());
        assert_eq!((one.at(), one.expert().map(Expert::name)), (McpResults, Some("Expert 1")));
        assert!(!one.spotlight() && detector.spotlight());
        let began = tokio::time::Instant::now();
        assert_eq!(one.deadline_from(began) - began, WITHIN);
    }

    #[test]
    fn a_check_that_does_not_exist_is_never_on() {
        let mut everything = Vec::new();
        for (kind, at, _) in CHECKS {
            everything.push((kind, at, Enforce, Closed));
        }
        let s = fixture::only(&fixture::at("http://c:8000"), &everything);
        for at in EVERY_CHECKPOINT {
            assert_eq!(s.injection(at).is_some(), ![ModelResponses, ToolArguments].contains(&at), "{at:?}");
            assert_eq!(s.pii(at).is_some(), [UserMessages, AgentContent, ModelResponses, ToolArguments].contains(&at), "{at:?}");
        }
        assert!(!GuardrailSettings::disabled().request_checks().any());
        for at in EVERY_CHECKPOINT {
            assert!(GuardrailSettings::disabled().injection(at).is_none() && GuardrailSettings::disabled().pii(at).is_none());
        }
    }

    /// The checks an upgrade gives a profile (the fill of the migration that
    /// adds them) do what the flags they come from did, for every combination
    /// of those: each site's old predicate is written out here.
    #[test]
    fn the_old_flags_and_the_table_agree() {
        let mut ever_on = [false; 8];
        for bits in 0u32..2048 {
            let b = |i: u32| bits & (1 << i) != 0;
            let mode = |enforce: bool| if enforce { GuardrailMode::Enforce } else { GuardrailMode::Observe };
            let has_url = b(9);
            let unreadable = b(10);
            let old = GuardrailPolicy {
                enabled: b(0),
                mode: mode(b(1)),
                scan_inbound: b(2),
                scan_mcp_results: b(3),
                fail_mode: if b(4) { Closed } else { Open },
                pii: PiiSettings { enabled: b(5), mode: mode(b(6)), scan_request: b(7), scan_response: b(8), ..Default::default() },
                ..Default::default()
            };
            let detector = Detector { unreadable, ..fixture::at("http://c:8000") };

            // The fill.
            let of = |on: bool, m: GuardrailMode| if !on { Off } else if m == GuardrailMode::Enforce { Enforce } else { Observe };
            let inj = |site: bool| of(old.enabled && site, old.mode);
            let pii = |site: bool| of(old.pii.enabled && site, old.pii.mode);
            let on = [
                (Injection, UserMessages, inj(old.scan_inbound), old.fail_mode),
                (Injection, ClientToolResults, inj(old.scan_inbound), old.fail_mode),
                (Injection, McpResults, inj(old.scan_mcp_results), old.fail_mode),
                (Injection, WebPages, inj(true), old.fail_mode),
                (Injection, AgentContent, inj(true), old.fail_mode),
                (Pii, UserMessages, pii(old.pii.scan_request), Open),
                (Pii, AgentContent, pii(old.pii.scan_response), Open),
                (Pii, ModelResponses, pii(old.pii.scan_response), Open),
            ];
            let new = if unreadable || has_url { fixture::only(&detector, &on) } else { fixture::undetected(&on) };

            // What each site asked.
            let is_active = old.enabled && (unreadable || has_url);
            let enforces = matches!(old.mode, GuardrailMode::Enforce);
            let pii_enforces = matches!(old.pii.mode, GuardrailMode::Enforce);
            let request_injection = is_active && old.scan_inbound;
            let request_pii = old.pii.enabled && old.pii.scan_request;
            let screens_mcp = |built_in: bool| is_active && (built_in || old.scan_mcp_results);
            let reads = [
                (Injection, UserMessages, request_injection),
                (Injection, ClientToolResults, request_injection),
                (Injection, McpResults, screens_mcp(false)),
                (Injection, WebPages, screens_mcp(true)),
                (Injection, AgentContent, is_active),
                (Pii, UserMessages, request_pii),
                (Pii, AgentContent, old.pii.enabled && old.pii.scan_response),
                (Pii, ModelResponses, old.pii.enabled && old.pii.scan_response),
            ];
            for (i, (kind, at, read)) in reads.into_iter().enumerate() {
                ever_on[i] |= read;
                match kind {
                    Injection => {
                        let check = new.injection(at);
                        assert_eq!(check.is_some(), read, "{at:?} {old:?}");
                        if let Some(check) = check {
                            assert_eq!(check.enforces(), enforces, "{at:?} {old:?}");
                            assert_eq!(check.on_error(), old.fail_mode, "{at:?} {old:?}");
                            assert_eq!(check.withholds_unread(), enforces && old.fail_mode == Closed, "{at:?} {old:?}");
                        }
                    }
                    CheckKind::Expert(_) => unreachable!("none is listed"),
                    Pii => {
                        let check = new.pii(at);
                        assert_eq!(check.is_some(), read, "{at:?} {old:?}");
                        assert!(check.is_none_or(|c| c.enforces() == pii_enforces), "{at:?} {old:?}");
                    }
                }
            }
            assert_eq!(new.request_checks().any(), request_injection || request_pii, "{old:?}");
        }
        assert_eq!(ever_on, [true; 8]);
    }

    #[test]
    fn policy_empty_json_yields_defaults() {
        let p: GuardrailPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(p, GuardrailPolicy::default());
    }

    /// A protocol this release does not know is what a later release, or a
    /// hand edit, leaves: the check must fail, never vanish.
    #[tokio::test]
    async fn a_detector_that_cannot_be_read_fails_every_scan() {
        use crate::guardrail::{run_checks, GuardrailInput, GuardrailSurface};
        let detector = Detector { unreadable: true, ..fixture::at("http://c:8000") };
        let inputs = [GuardrailInput { id: "0".into(), classifiable: "hello".into(), target: String::new() }];
        let with = |mode, on_error| fixture::only(&detector, &[(Injection, UserMessages, mode, on_error)]).injection(UserMessages);
        let reader = crate::guardrail::Reader::new(uuid::Uuid::nil(), uuid::Uuid::nil());
        let reasons = |badges: &[crate::audit::badge::AuditBadge]| serde_json::to_string(badges).unwrap();

        let closed = with(Enforce, Closed).unwrap();
        let out = run_checks(std::slice::from_ref(&closed), &inputs, GuardrailSurface::Inbound, &reader).await.expect("not inert");
        assert!(out.strips["0"].contains("could not be screened"), "{:?}", out.strips);
        assert!(reasons(&out.badges).contains("\"settings\""), "{}", reasons(&out.badges));
        assert_eq!(crate::guardrail::Withheld::of_step(&out.steps[0]), crate::guardrail::Withheld::Unavailable);

        let open = with(Enforce, Open).unwrap();
        let out = run_checks(std::slice::from_ref(&open), &inputs, GuardrailSurface::Inbound, &reader).await.expect("not inert");
        assert!(out.strips.is_empty() && reasons(&out.badges).contains("\"settings\""));
        let observe = with(Observe, Closed).unwrap();
        let out = run_checks(std::slice::from_ref(&observe), &inputs, GuardrailSurface::Inbound, &reader).await.expect("not inert");
        assert!(out.strips.is_empty() && reasons(&out.badges).contains("\"settings\""));

        // A profile switched off stays off.
        assert!(with(Off, Closed).is_none());
    }

    #[test]
    fn the_switches_are_read_beside_what_the_row_holds_for_the_previous_release() {
        let read = |v: serde_json::Value| GuardrailFlags::from_stored(Some(&v));
        let row = serde_json::json!({ "classifier_url": "http://c:8000", "protocol": "one_day", "spotlight": false });
        assert_eq!(read(row), GuardrailFlags { spotlight: false, notify_on_detection: false });
        for built_in in [serde_json::json!({}), serde_json::json!({ "spotlight": "no" }), serde_json::json!("x")] {
            assert_eq!(read(built_in), GuardrailFlags::default());
        }
        assert_eq!(GuardrailFlags::from_stored(None), GuardrailFlags::default());
    }

    #[test]
    fn a_switch_that_is_none_leaves_the_other_and_is_repaired() {
        for (row, read, repairs) in [
            (serde_json::json!({ "spotlight": "true", "notify_on_detection": true }), (true, true), serde_json::json!({ "spotlight": true })),
            (serde_json::json!({ "spotlight": false, "notify_on_detection": null }), (false, false), serde_json::json!({ "notify_on_detection": false })),
            (serde_json::json!({ "spotlight": false, "timeout_ms": "900" }), (false, false), serde_json::json!({})),
            (serde_json::json!({}), (true, false), serde_json::json!({})),
        ] {
            assert_eq!(GuardrailFlags::from_stored(Some(&row)), GuardrailFlags { spotlight: read.0, notify_on_detection: read.1 }, "{row}");
            assert_eq!(serde_json::Value::Object(GuardrailFlags::repairs(&row)), repairs, "{row}");
        }
    }
}
