//! What a guardrail profile does, check by check.
//!
//! A **check** is a pair: where a text comes from ([`Checkpoint`]) and what is
//! looked for in it ([`CheckKind`]). [`CHECKS`] is the closed list of the pairs
//! this build has of its own, each with its built-in value; an organisation adds
//! its own questions, which can be asked at [`QUESTIONS_AT`] and are off until a
//! profile turns them on. A profile stores only the
//! values it owns ([`GuardrailProfileOwn`]); [`settle`] gives every check its
//! value and is the only place where a lock is applied.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::ToSchema;
use uuid::Uuid;

use super::settings::{
    default_pii_entities, default_pii_placeholder, default_pii_threshold, default_threshold, GuardrailFailMode,
    GuardrailMode, GuardrailPolicy, PiiSettings,
};

/// What is looked for in a text. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckKind {
    /// Instructions that try to take control of the model.
    Injection,
    /// Personal information.
    Pii,
    /// What one of the organisation's own questions asks, by its id.
    Question(Uuid),
}

/// Before a question's id in the name of its kind.
const QUESTION: &str = "question:";

/// Where the organisation's questions can be asked.
pub const QUESTIONS_AT: [Checkpoint; 5] = [
    Checkpoint::UserMessages,
    Checkpoint::ClientToolResults,
    Checkpoint::McpResults,
    Checkpoint::WebPages,
    Checkpoint::AgentContent,
];

/// Where a text comes from. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Checkpoint {
    /// What a user writes, to a model or to an A2A agent.
    UserMessages,
    /// Results of tools that ran at the client, and documents in a message.
    ClientToolResults,
    /// What MCP servers answer: tool results, prompts, resources.
    McpResults,
    /// Pages and search results the gateway reads, `/mcp/web` included.
    WebPages,
    /// What A2A agents answer, and the card of a new agent.
    AgentContent,
    /// What the model answers.
    ModelResponses,
    /// What a tool says of itself: the tools of a model request, and what MCP
    /// servers list.
    ToolDescriptions,
    /// The arguments of a call to an MCP server.
    ToolArguments,
}

/// What a check does. The order is strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckMode {
    /// The text is not read.
    Off,
    /// The text is read and what is found is recorded; it goes on unchanged.
    Observe,
    /// What is found is acted on: refused, replaced or masked.
    Enforce,
}

impl CheckKind {
    /// The name it is stored under: `question:<id>` for a question.
    pub fn as_str(self) -> Cow<'static, str> {
        match self {
            Self::Injection => "injection".into(),
            Self::Pii => "pii".into(),
            Self::Question(id) => format!("{QUESTION}{id}").into(),
        }
    }

    /// The kind stored under `name`, spelled as [`Self::as_str`] spells it.
    pub fn named(name: &str) -> Option<Self> {
        let kind = match name {
            "injection" => Self::Injection,
            "pii" => Self::Pii,
            _ => Self::Question(name.strip_prefix(QUESTION)?.parse().ok()?),
        };
        (kind.as_str() == name).then_some(kind)
    }
}

impl Serialize for CheckKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for CheckKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        Self::named(&name)
            .ok_or_else(|| serde::de::Error::custom("unknown kind of check: `injection`, `pii` or `question:<id>` expected"))
    }
}

impl utoipa::PartialSchema for CheckKind {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::schema::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::new(utoipa::openapi::schema::Type::String))
            .description(Some(
                "What is looked for in a text: `injection` (instructions that try to take control of the model), `pii` \
                 (personal information), or `question:<id>`, one of the organisation's own questions",
            ))
            .into()
    }
}

impl ToSchema for CheckKind {}

impl Checkpoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserMessages => "user_messages",
            Self::ClientToolResults => "client_tool_results",
            Self::McpResults => "mcp_results",
            Self::WebPages => "web_pages",
            Self::AgentContent => "agent_content",
            Self::ModelResponses => "model_responses",
            Self::ToolDescriptions => "tool_descriptions",
            Self::ToolArguments => "tool_arguments",
        }
    }

    /// Whether the release before the checks reads this kind of text.
    fn previous_release_has(self) -> bool {
        !matches!(self, Self::ToolDescriptions | Self::ToolArguments)
    }
}

impl CheckMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

/// The value of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct Check {
    pub mode: CheckMode,
    /// What an enforcing check does with a text its detector did not read. The
    /// personal-information detector is in process and cannot fail as a unit,
    /// so its checks are always `open`.
    pub on_error: GuardrailFailMode,
}

impl Check {
    pub const OFF: Self = Self::built_in(CheckMode::Off);

    const fn built_in(mode: CheckMode) -> Self {
        Self { mode, on_error: GuardrailFailMode::Open }
    }

    /// Never weaker than `floor`, nor than itself.
    fn at_least(self, floor: Self) -> Self {
        Self { mode: self.mode.max(floor.mode), on_error: self.on_error.max(floor.on_error) }
    }

    /// Whether a profile may ask for this under a lock at `floor`.
    pub fn accepted_under(self, floor: Self) -> bool {
        self == self.at_least(floor)
    }
}

/// Every check this build has of its own, in display order, with its built-in value.
pub const CHECKS: [(CheckKind, Checkpoint, Check); 10] = [
    (CheckKind::Injection, Checkpoint::UserMessages, Check::built_in(CheckMode::Off)),
    (CheckKind::Injection, Checkpoint::ClientToolResults, Check::built_in(CheckMode::Off)),
    (CheckKind::Injection, Checkpoint::McpResults, Check::built_in(CheckMode::Off)),
    (CheckKind::Injection, Checkpoint::ToolDescriptions, Check::built_in(CheckMode::Off)),
    (CheckKind::Injection, Checkpoint::WebPages, Check::built_in(CheckMode::Observe)),
    (CheckKind::Injection, Checkpoint::AgentContent, Check::built_in(CheckMode::Observe)),
    (CheckKind::Pii, Checkpoint::UserMessages, Check::built_in(CheckMode::Observe)),
    (CheckKind::Pii, Checkpoint::AgentContent, Check::built_in(CheckMode::Off)),
    (CheckKind::Pii, Checkpoint::ModelResponses, Check::built_in(CheckMode::Off)),
    (CheckKind::Pii, Checkpoint::ToolArguments, Check::built_in(CheckMode::Off)),
];

/// The place in [`CHECKS`] of a pair.
pub(super) fn place_of(kind: CheckKind, at: Checkpoint) -> Option<usize> {
    CHECKS.iter().position(|(k, c, _)| *k == kind && *c == at)
}

/// Whether this build runs a pair.
pub fn is_check(kind: CheckKind, at: Checkpoint) -> bool {
    match kind {
        CheckKind::Question(_) => QUESTIONS_AT.contains(&at),
        CheckKind::Injection | CheckKind::Pii => place_of(kind, at).is_some(),
    }
}

/// One detector a profile picks for a check, as it is stored. A check asks its
/// steps in order; which of them this build can run is
/// [`super::detector::Detectors`]'s to say.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredStep {
    pub step: i32,
    pub detector_id: Uuid,
    /// A score under this is clean, whatever a later step would say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_below: Option<f32>,
    /// A score from this on is a finding, in place of the profile's sensitivity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_from: Option<f32>,
}

/// One check as a profile stores it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredCheck {
    /// A [`Checkpoint`]'s name, or one a newer release wrote.
    pub check: String,
    /// A [`CheckKind`]'s name, or one a newer release wrote.
    pub kind: String,
    /// `None`: no value of its own.
    pub mode: Option<CheckMode>,
    pub on_error: Option<GuardrailFailMode>,
    /// Read from the Default profile's rows alone.
    pub locked: bool,
    /// Who is asked; empty: no pick of its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<StoredStep>,
}

impl StoredCheck {
    /// The pair it is of; `None` for one this build does not know. A newer
    /// release wrote it, and it is not run: what a rollback to this build leaves
    /// undone is that release's to say.
    pub fn known(&self) -> Option<(CheckKind, Checkpoint)> {
        let kind = CheckKind::named(&self.kind)?;
        let at = match kind {
            CheckKind::Question(_) => QUESTIONS_AT.into_iter().find(|at| at.as_str() == self.check)?,
            CheckKind::Injection | CheckKind::Pii => {
                CHECKS.iter().find(|(k, at, _)| *k == kind && at.as_str() == self.check)?.1
            }
        };
        Some((kind, at))
    }

    /// Whether this build runs it.
    pub fn is_known(&self) -> bool {
        self.known().is_some()
    }
}

/// How personal information is found and masked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PiiRules {
    /// The types looked for. A type not listed is never found.
    pub entities: Vec<String>,
    /// Score at or above which a finding counts.
    pub threshold: f32,
    /// Written in place of a masked value; `{entity}` becomes its type.
    pub redaction_placeholder: String,
}

impl Default for PiiRules {
    fn default() -> Self {
        Self {
            entities: default_pii_entities(),
            threshold: default_pii_threshold(),
            redaction_placeholder: default_pii_placeholder(),
        }
    }
}

/// Everything one profile owns: `None`, or no row, is "no value of its own".
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GuardrailProfileOwn {
    pub profile_id: Uuid,
    pub checks: Vec<StoredCheck>,
    pub threshold: Option<f32>,
    pub pii_threshold: Option<f32>,
    pub pii_entities: Option<Vec<String>>,
    pub pii_placeholder: Option<String>,
}

impl GuardrailProfileOwn {
    pub fn owns_nothing(&self) -> bool {
        self.checks.is_empty()
            && self.threshold.is_none()
            && self.pii_threshold.is_none()
            && self.pii_entities.is_none()
            && self.pii_placeholder.is_none()
    }

    /// Whether, as the Default, it locks a check of this kind that this build runs.
    fn locks(&self, kind: CheckKind) -> bool {
        self.checks.iter().any(|c| c.locked && c.kind == kind.as_str() && c.is_known())
    }

    /// Whether, as the Default, it locks any check that this build runs.
    pub fn locks_any(&self) -> bool {
        self.checks.iter().any(|c| c.locked && c.is_known())
    }
}

/// How a profile takes the values it does not own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The tenant's Default: built-in values, and no lock holds it.
    Default,
    /// Built-in values, under the Default's locks.
    Standalone,
    /// The Default's values, under its locks.
    Layered,
    /// A workspace switched off: nothing but the locked checks.
    OffUnderLocks,
}

/// The value of each entry of [`CHECKS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checks([Check; CHECKS.len()]);

impl Checks {
    pub const ALL_OFF: Self = Self([Check::OFF; CHECKS.len()]);

    pub fn built_in() -> Self {
        Self(CHECKS.map(|(_, _, value)| value))
    }

    /// Off for a pair that is not a check.
    pub fn get(&self, kind: CheckKind, at: Checkpoint) -> Check {
        place_of(kind, at).map_or(Check::OFF, |i| self.0[i])
    }

    pub fn iter(&self) -> impl Iterator<Item = (CheckKind, Checkpoint, Check)> + '_ {
        CHECKS.iter().zip(self.0).map(|((kind, at, _), value)| (*kind, *at, value))
    }
}

/// One of the organisation's questions, at one place, as a profile settles it.
#[derive(Debug, Clone, PartialEq)]
pub struct QuestionCheck {
    pub question: Uuid,
    pub at: Checkpoint,
    pub value: Check,
    pub steps: Vec<StoredStep>,
}

/// A profile with every value settled.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfilePolicy {
    pub checks: Checks,
    /// Who each entry of [`CHECKS`] asks, as it is stored; none: the tenant's
    /// default detector.
    steps: [Vec<StoredStep>; CHECKS.len()],
    /// The questions some value is stored for, in the order of their ids. One
    /// that is not here is off.
    questions: Vec<QuestionCheck>,
    /// Score at or above which a text counts as an injection.
    pub threshold: f32,
    pub pii: PiiRules,
}

impl Default for ProfilePolicy {
    fn default() -> Self {
        Self {
            checks: Checks::built_in(),
            steps: Default::default(),
            questions: Vec::new(),
            threshold: default_threshold(),
            pii: PiiRules::default(),
        }
    }
}

impl ProfilePolicy {
    /// The value of a check; off for a pair that is none.
    pub fn value(&self, kind: CheckKind, at: Checkpoint) -> Check {
        match kind {
            CheckKind::Question(id) => self.question(id, at).map_or(Check::OFF, |q| q.value),
            CheckKind::Injection | CheckKind::Pii => self.checks.get(kind, at),
        }
    }

    /// What is picked for a check; empty: the tenant's default detector for
    /// prompt injection, and nobody for a question.
    pub fn steps(&self, kind: CheckKind, at: Checkpoint) -> &[StoredStep] {
        match kind {
            CheckKind::Question(id) => self.question(id, at).map_or(&[], |q| &q.steps),
            CheckKind::Injection | CheckKind::Pii => place_of(kind, at).map_or(&[], |i| &self.steps[i]),
        }
    }

    pub fn questions(&self) -> impl Iterator<Item = &QuestionCheck> {
        self.questions.iter()
    }

    fn question(&self, id: Uuid, at: Checkpoint) -> Option<&QuestionCheck> {
        self.questions.iter().find(|q| q.question == id && q.at == at)
    }

    /// Settle one check.
    fn set(&mut self, kind: CheckKind, at: Checkpoint, value: Check, steps: Vec<StoredStep>) {
        if let CheckKind::Question(question) = kind {
            self.questions.retain(|q| !(q.question == question && q.at == at));
            self.questions.push(QuestionCheck { question, at, value, steps });
            self.questions.sort_by_key(|q| (q.question, q.at.as_str()));
        } else if let Some(i) = place_of(kind, at) {
            self.checks.0[i] = value;
            self.steps[i] = steps;
        }
    }
}

/// A score between 0 and 1, or no value.
fn score(value: Option<f32>) -> Option<f32> {
    value.filter(|v| (0.0..=1.0).contains(v))
}

/// The values a profile runs with, locks aside: its own, else the Default's for
/// a Layered one, else the built-in ones.
pub fn unlocked(own: Option<&GuardrailProfileOwn>, default: Option<&GuardrailProfileOwn>, place: Place) -> ProfilePolicy {
    // Where a check's value is looked for, then where the profile-wide values are.
    let (checks_from, values_from) = match place {
        Place::Default | Place::Standalone => ([own, None], [own, None]),
        Place::Layered => ([own, default], [own, default]),
        // Read only by a locked check, which reads as the Default does.
        Place::OffUnderLocks => ([None, None], [default, None]),
    };
    let sources = || checks_from.into_iter().flatten();
    let settled = |kind: CheckKind, at: Checkpoint, built_in: Check| {
        let rows = || sources().filter_map(|p| p.checks.iter().find(|c| c.known() == Some((kind, at))));
        let value = Check {
            mode: rows().find_map(|c| c.mode).unwrap_or(built_in.mode),
            on_error: rows().find_map(|c| c.on_error).unwrap_or(built_in.on_error),
        };
        // Taken whole from one profile: steps are one decision.
        let steps = rows().map(|c| &c.steps).find(|s| !s.is_empty()).cloned().unwrap_or_default();
        (value, steps)
    };

    let values = || values_from.into_iter().flatten();
    let mut policy = ProfilePolicy {
        checks: if place == Place::OffUnderLocks { Checks::ALL_OFF } else { Checks::built_in() },
        steps: Default::default(),
        questions: Vec::new(),
        threshold: values().find_map(|p| score(p.threshold)).unwrap_or_else(default_threshold),
        pii: PiiRules {
            entities: values().find_map(|p| p.pii_entities.clone()).unwrap_or_else(default_pii_entities),
            threshold: values().find_map(|p| score(p.pii_threshold)).unwrap_or_else(default_pii_threshold),
            redaction_placeholder: values().find_map(|p| p.pii_placeholder.clone()).unwrap_or_else(default_pii_placeholder),
        },
    };
    let own_checks: Vec<(CheckKind, Checkpoint, Check)> = policy.checks.iter().collect();
    let asked = sources().flat_map(|p| p.checks.iter().filter_map(StoredCheck::known));
    let questions = asked.filter(|(kind, _)| matches!(kind, CheckKind::Question(_))).map(|(kind, at)| (kind, at, Check::OFF));
    for (kind, at, built_in) in own_checks.into_iter().chain(questions) {
        let (value, steps) = settled(kind, at, built_in);
        policy.set(kind, at, value, steps);
    }
    policy
}

/// The values a profile runs with. **The only place where a lock is applied**:
/// whatever is stored for a profile, or an Off assignment, a check the Default
/// locks is at least as strict as the Default's, and asks whom the Default asks:
/// a detector of the profile's own could be one that finds nothing. While a check of a kind is
/// locked, every check of that kind reads with the finer sensitivity of the two
/// and, for personal information, looks for the Default's types too: else a
/// threshold of 1, or an empty list, would empty the locked check.
pub fn settle(own: Option<&GuardrailProfileOwn>, default: Option<&GuardrailProfileOwn>, place: Place) -> ProfilePolicy {
    let mut policy = unlocked(own, default, place);
    let Some(floor_of) = default.filter(|_| place != Place::Default) else { return policy };
    if !floor_of.locks_any() {
        return policy;
    }
    let floor = unlocked(Some(floor_of), None, Place::Default);
    for row in floor_of.checks.iter().filter(|c| c.locked) {
        if let Some((kind, at)) = row.known() {
            let value = policy.value(kind, at).at_least(floor.value(kind, at));
            policy.set(kind, at, value, floor.steps(kind, at).to_vec());
        }
    }
    if floor_of.locks(CheckKind::Injection) {
        policy.threshold = policy.threshold.min(floor.threshold);
    }
    if floor_of.locks(CheckKind::Pii) {
        policy.pii.threshold = policy.pii.threshold.min(floor.pii.threshold);
        for entity in floor.pii.entities {
            if !policy.pii.entities.contains(&entity) {
                policy.pii.entities.push(entity);
            }
        }
    }
    policy
}

/// What a profile owns once it is made the Default in place of `old`: the locks
/// move to it, with what they held it to written out as its own, since nothing
/// holds a Default. A Layered profile (`place`: what it was) followed `old`, so it
/// first takes from it the values it does not own. A Standalone one that owns
/// nothing runs the built-in values and goes on doing so. No check a profile was
/// held to gets weaker.
pub fn promoted(own: &GuardrailProfileOwn, old: &GuardrailProfileOwn, place: Place) -> GuardrailProfileOwn {
    let mut new = own.clone();
    new.checks.iter_mut().for_each(|c| c.locked = false);
    if place == Place::Layered {
        for theirs in &old.checks {
            match new.checks.iter_mut().find(|c| c.check == theirs.check && c.kind == theirs.kind) {
                Some(ours) => {
                    ours.mode = ours.mode.or(theirs.mode);
                    ours.on_error = ours.on_error.or(theirs.on_error);
                    if ours.steps.is_empty() {
                        ours.steps.clone_from(&theirs.steps);
                    }
                }
                None => new.checks.push(StoredCheck { locked: false, ..theirs.clone() }),
            }
        }
        new.threshold = score(new.threshold).or(old.threshold);
        new.pii_threshold = score(new.pii_threshold).or(old.pii_threshold);
        new.pii_entities = new.pii_entities.or_else(|| old.pii_entities.clone());
        new.pii_placeholder = new.pii_placeholder.or_else(|| old.pii_placeholder.clone());
    }
    let held = settle(Some(&new), Some(old), Place::Standalone);
    for lock in old.checks.iter().filter(|c| c.locked) {
        let Some((kind, at)) = lock.known() else { continue };
        let Check { mode, on_error } = held.value(kind, at);
        // A personal-information check has no on-error choice to own.
        let on_error = (kind != CheckKind::Pii).then_some(on_error);
        // Its steps are the lock's, as they were.
        let row = StoredCheck { mode: Some(mode), on_error, locked: true, ..lock.clone() };
        match new.checks.iter_mut().find(|c| c.known() == Some((kind, at))) {
            Some(ours) => *ours = row,
            None => new.checks.push(row),
        }
    }
    if old.locks(CheckKind::Injection) {
        new.threshold = Some(held.threshold);
    }
    if old.locks(CheckKind::Pii) {
        new.pii_threshold = Some(held.pii.threshold);
        new.pii_entities = Some(held.pii.entities);
    }
    new
}

/// The policy as the previous release reads it, from the columns that release
/// knows. It has one mode for each kind, and one switch for some pairs of
/// checks, so it takes the strictest of them: it never does less than the
/// profile asks. A check it does not have is left out whole: its mode or its
/// on-error would change what that release does with other texts. It has one
/// detector, the tenant's default, so what a check picks is not told.
pub fn previous_release_view(policy: &ProfilePolicy) -> GuardrailPolicy {
    let on = |kind, at| policy.checks.get(kind, at).mode != CheckMode::Off;
    let of_kind = |kind| {
        policy
            .checks
            .iter()
            .filter(move |(k, at, c)| *k == kind && at.previous_release_has() && c.mode != CheckMode::Off)
    };
    let mode_of = |kind| match of_kind(kind).map(|(_, _, c)| c.mode).max() {
        Some(CheckMode::Enforce) => GuardrailMode::Enforce,
        _ => GuardrailMode::Observe,
    };
    use CheckKind::{Injection, Pii};
    use Checkpoint::{AgentContent, ClientToolResults, McpResults, ModelResponses, UserMessages};
    GuardrailPolicy {
        enabled: of_kind(Injection).next().is_some(),
        mode: mode_of(Injection),
        scan_inbound: on(Injection, UserMessages) || on(Injection, ClientToolResults),
        scan_mcp_results: on(Injection, McpResults),
        threshold: policy.threshold,
        fail_mode: of_kind(Injection).map(|(_, _, c)| c.on_error).max().unwrap_or_default(),
        pii: PiiSettings {
            enabled: of_kind(Pii).next().is_some(),
            mode: mode_of(Pii),
            scan_request: on(Pii, UserMessages),
            scan_response: on(Pii, ModelResponses) || on(Pii, AgentContent),
            entities: policy.pii.entities.clone(),
            threshold: policy.pii.threshold,
            redaction_placeholder: policy.pii.redaction_placeholder.clone(),
            fail_mode: GuardrailFailMode::Open,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CheckKind::{Injection, Pii};
    use CheckMode::{Enforce, Observe, Off};
    use Checkpoint::{
        AgentContent, ClientToolResults, McpResults, ModelResponses, ToolArguments, ToolDescriptions, UserMessages, WebPages,
    };
    use GuardrailFailMode::{Closed, Open};

    const MODES: [CheckMode; 3] = [Off, Observe, Enforce];

    fn row(kind: CheckKind, at: Checkpoint, mode: Option<CheckMode>, on_error: Option<GuardrailFailMode>) -> StoredCheck {
        StoredCheck { check: at.as_str().into(), kind: kind.as_str().into(), mode, on_error, locked: false, steps: vec![] }
    }

    fn locked(mut c: StoredCheck) -> StoredCheck {
        c.locked = true;
        c
    }

    fn own(checks: Vec<StoredCheck>) -> GuardrailProfileOwn {
        GuardrailProfileOwn { checks, ..Default::default() }
    }

    /// The values the previous release's flags gave each check.
    fn from_flags(p: &GuardrailPolicy) -> ProfilePolicy {
        let inj = if !p.enabled { Off } else if p.mode == GuardrailMode::Enforce { Enforce } else { Observe };
        let pii = if !p.pii.enabled { Off } else if p.pii.mode == GuardrailMode::Enforce { Enforce } else { Observe };
        let when = |on: bool, mode| if on { mode } else { Off };
        let cells = [
            row(Injection, UserMessages, Some(when(p.scan_inbound, inj)), Some(p.fail_mode)),
            row(Injection, ClientToolResults, Some(when(p.scan_inbound, inj)), Some(p.fail_mode)),
            row(Injection, McpResults, Some(when(p.scan_mcp_results, inj)), Some(p.fail_mode)),
            row(Injection, WebPages, Some(inj), Some(p.fail_mode)),
            row(Injection, AgentContent, Some(inj), Some(p.fail_mode)),
            row(Pii, UserMessages, Some(when(p.pii.scan_request, pii)), None),
            row(Pii, ModelResponses, Some(when(p.pii.scan_response, pii)), None),
            row(Pii, AgentContent, Some(when(p.pii.scan_response, pii)), None),
        ];
        settle(Some(&own(cells.to_vec())), None, Place::Standalone)
    }

    fn every_flag_combination() -> Vec<GuardrailPolicy> {
        let mut all = Vec::new();
        for bits in 0u32..512 {
            let b = |i: u32| bits & (1 << i) != 0;
            let mode = |i| if b(i) { GuardrailMode::Enforce } else { GuardrailMode::Observe };
            all.push(GuardrailPolicy {
                enabled: b(0),
                mode: mode(1),
                scan_inbound: b(2),
                scan_mcp_results: b(3),
                fail_mode: if b(4) { Closed } else { Open },
                pii: PiiSettings { enabled: b(5), mode: mode(6), scan_request: b(7), scan_response: b(8), ..Default::default() },
                ..Default::default()
            });
        }
        all
    }

    #[test]
    fn a_profile_that_owns_nothing_runs_what_the_flags_default_to() {
        let built_in = settle(None, None, Place::Default);
        assert_eq!(built_in, ProfilePolicy::default());
        assert_eq!(built_in.checks, from_flags(&GuardrailPolicy::default()).checks);
        assert_eq!(previous_release_view(&built_in), GuardrailPolicy::default());
    }

    /// Carried over and projected back, the previous release's flags still do
    /// the same: a rollback right after the upgrade changes nothing.
    #[test]
    fn the_flags_survive_the_way_there_and_back() {
        for before in every_flag_combination() {
            let policy = from_flags(&before);
            let after = previous_release_view(&policy);
            assert_eq!(from_flags(&after).checks.iter().map(|(_, _, c)| c.mode).collect::<Vec<_>>(),
                       policy.checks.iter().map(|(_, _, c)| c.mode).collect::<Vec<_>>(), "{before:?}");
            if policy.checks.iter().any(|(k, _, c)| k == Injection && c.mode != Off) {
                assert_eq!(after.fail_mode, before.fail_mode, "{before:?}");
            }
        }
    }

    #[test]
    fn the_previous_release_never_does_less() {
        // Three checks that share old switches, in every combination.
        for (a, b, c) in every_three_modes() {
            let profile = own(vec![
                row(Injection, UserMessages, Some(a), Some(Closed)),
                row(Injection, ClientToolResults, Some(b), None),
                row(Injection, WebPages, Some(c), None),
                row(Pii, ModelResponses, Some(a), None),
                row(Pii, AgentContent, Some(b), None),
            ]);
            let policy = settle(Some(&profile), None, Place::Standalone);
            let old = from_flags(&previous_release_view(&policy));
            for ((kind, at, asked), (_, _, does)) in policy.checks.iter().zip(old.checks.iter()) {
                assert!(does.mode >= asked.mode, "{kind:?} {at:?}: asked {asked:?}, does {does:?}");
                if asked.mode != Off {
                    assert!(does.on_error >= asked.on_error, "{kind:?} {at:?}: asked {asked:?}, does {does:?}");
                }
            }
        }
    }

    /// It has no such check: turned on by one, its own would read other texts.
    #[test]
    fn the_previous_release_is_told_nothing_of_a_check_it_does_not_have() {
        let described = row(Injection, ToolDescriptions, Some(Enforce), Some(Closed));
        for others in [
            vec![],
            vec![row(Injection, WebPages, Some(Off), None), row(Injection, AgentContent, Some(Off), None)],
            vec![row(Injection, UserMessages, Some(Observe), None)],
        ] {
            let view = |checks| previous_release_view(&settle(Some(&own(checks)), None, Place::Standalone));
            let with = [others.clone(), vec![described.clone()]].concat();
            assert_eq!(settle(Some(&own(with.clone())), None, Place::Standalone).checks.get(Injection, ToolDescriptions).mode, Enforce);
            assert_eq!(view(with), view(others));
        }
    }

    #[test]
    fn the_previous_release_does_not_see_the_check_of_tool_arguments() {
        for others in MODES {
            let view = |at: Checkpoint, mode| {
                let profile = own(vec![
                    row(Pii, UserMessages, Some(others), None),
                    row(Pii, at, Some(mode), None),
                ]);
                previous_release_view(&settle(Some(&profile), None, Place::Standalone))
            };
            for mode in MODES {
                assert_eq!(view(ToolArguments, mode), view(ToolArguments, Off), "{others:?} {mode:?}");
            }
            // A check that release has does change what it reads.
            assert_ne!(view(ModelResponses, Enforce), view(ModelResponses, Off), "{others:?}");
        }
    }

    fn every_three_modes() -> Vec<(CheckMode, CheckMode, CheckMode)> {
        MODES.iter().flat_map(|a| MODES.iter().flat_map(move |b| MODES.iter().map(move |c| (*a, *b, *c)))).collect()
    }

    #[test]
    fn a_layered_profile_follows_the_default_value_by_value() {
        let mut default = own(vec![row(Injection, McpResults, Some(Enforce), Some(Closed))]);
        default.threshold = Some(0.7);
        default.pii_entities = Some(vec!["US_SSN".into()]);
        let mut mine = own(vec![row(Injection, McpResults, Some(Observe), None)]);
        mine.pii_threshold = Some(0.8);
        let layered = settle(Some(&mine), Some(&default), Place::Layered);
        assert_eq!(layered.checks.get(Injection, McpResults), Check { mode: Observe, on_error: Closed });
        assert_eq!((layered.threshold, layered.pii.threshold), (0.7, 0.8));
        assert_eq!(layered.pii.entities, ["US_SSN"]);
        // A Standalone one does not.
        let alone = settle(Some(&mine), Some(&default), Place::Standalone);
        assert_eq!(alone.checks.get(Injection, McpResults), Check { mode: Observe, on_error: Open });
        assert_eq!(alone.threshold, 0.9);
        assert_eq!(alone.pii.entities, default_pii_entities());
    }

    #[test]
    fn a_lock_is_a_floor_for_everyone_but_the_default() {
        for floor in [Observe, Enforce] {
            for floor_error in [Open, Closed] {
                let default = own(vec![locked(row(Injection, McpResults, Some(floor), Some(floor_error)))]);
                for mode in MODES {
                    for on_error in [Open, Closed] {
                        let mine = own(vec![row(Injection, McpResults, Some(mode), Some(on_error))]);
                        for place in [Place::Standalone, Place::Layered] {
                            let got = settle(Some(&mine), Some(&default), place).checks.get(Injection, McpResults);
                            assert_eq!(got, Check { mode: mode.max(floor), on_error: on_error.max(floor_error) });
                            let wanted = Check { mode, on_error };
                            assert_eq!(wanted.accepted_under(Check { mode: floor, on_error: floor_error }), wanted == got);
                        }
                        // The same row with no lock binds nobody.
                        let mut open = default.clone();
                        open.checks[0].locked = false;
                        let free = settle(Some(&mine), Some(&open), Place::Standalone).checks.get(Injection, McpResults);
                        assert_eq!(free, Check { mode, on_error });
                    }
                }
            }
        }
        // A lock stored on another profile than the Default binds nobody.
        let stray = own(vec![locked(row(Injection, McpResults, Some(Enforce), None))]);
        assert_eq!(settle(Some(&stray), None, Place::Default), settle(Some(&stray), Some(&stray), Place::Default));
        assert_eq!(settle(None, None, Place::Standalone).checks.get(Injection, McpResults).mode, Off);
    }

    #[test]
    fn a_workspace_switched_off_runs_the_locked_checks_alone() {
        let mut default = own(vec![
            locked(row(Injection, McpResults, Some(Enforce), Some(Closed))),
            row(Injection, UserMessages, Some(Enforce), None),
        ]);
        default.threshold = Some(0.6);
        let off = settle(None, Some(&default), Place::OffUnderLocks);
        for (kind, at, value) in off.checks.iter() {
            let expected = if (kind, at) == (Injection, McpResults) { Check { mode: Enforce, on_error: Closed } } else { Check::OFF };
            assert_eq!(value, expected, "{kind:?} {at:?}");
        }
        assert_eq!(off.threshold, 0.6);
        default.checks[0].locked = false;
        assert_eq!(settle(None, Some(&default), Place::OffUnderLocks).checks, Checks::ALL_OFF);
    }

    /// A locked check cannot be emptied by what it is read with, and a lock of
    /// one kind says nothing about the other.
    #[test]
    fn a_lock_holds_what_the_check_is_read_with() {
        let mut default = own(vec![locked(row(Pii, UserMessages, Some(Enforce), None))]);
        default.threshold = Some(0.5);
        default.pii_threshold = Some(0.6);
        default.pii_entities = Some(vec!["US_SSN".into(), "CREDIT_CARD".into()]);
        let mut mine = own(vec![]);
        mine.threshold = Some(1.0);
        mine.pii_threshold = Some(1.0);
        mine.pii_entities = Some(vec!["IBAN_CODE".into(), "US_SSN".into()]);
        let got = settle(Some(&mine), Some(&default), Place::Standalone);
        assert_eq!(got.pii.threshold, 0.6);
        assert_eq!(got.pii.entities, ["IBAN_CODE", "US_SSN", "CREDIT_CARD"]);
        assert_eq!(got.threshold, 1.0, "no injection check is locked");
        // A finer sensitivity of its own stays.
        mine.pii_threshold = Some(0.2);
        assert_eq!(settle(Some(&mine), Some(&default), Place::Standalone).pii.threshold, 0.2);
        default.checks[0] = locked(row(Injection, WebPages, Some(Observe), None));
        let got = settle(Some(&mine), Some(&default), Place::Standalone);
        assert_eq!((got.threshold, got.pii.threshold), (0.5, 0.2));
        assert_eq!(got.pii.entities, ["IBAN_CODE", "US_SSN"]);
    }

    #[test]
    fn a_stored_score_that_is_none_is_no_value() {
        for bad in [f32::NAN, -0.1, 1.1, f32::INFINITY] {
            let mut p = own(vec![]);
            (p.threshold, p.pii_threshold) = (Some(bad), Some(bad));
            let got = settle(Some(&p), None, Place::Default);
            assert_eq!((got.threshold, got.pii.threshold), (0.9, 0.5), "{bad}");
        }
        for good in [0.0, 1.0] {
            let mut p = own(vec![]);
            p.threshold = Some(good);
            assert_eq!(settle(Some(&p), None, Place::Default).threshold, good);
        }
    }

    #[test]
    fn a_check_this_build_does_not_know_changes_nothing() {
        let newer = StoredCheck {
            check: "user_messages".into(), kind: "question".into(), mode: Some(Enforce), on_error: Some(Closed), locked: true,
            steps: vec![],
        };
        let default = own(vec![newer]);
        for place in [Place::Default, Place::Standalone, Place::Layered] {
            assert_eq!(settle(Some(&default), Some(&default), place), ProfilePolicy::default());
        }
        assert_eq!(settle(None, Some(&default), Place::OffUnderLocks).checks, Checks::ALL_OFF);
    }

    /// The new Default runs what the locks held it to, and holds the others to
    /// at least what the old one did.
    #[test]
    fn a_promotion_opens_no_gap() {
        let mut old = own(vec![
            locked(row(Injection, McpResults, Some(Observe), Some(Closed))),
            locked(row(Pii, UserMessages, Some(Enforce), None)),
            row(Injection, UserMessages, Some(Observe), None),
        ]);
        old.threshold = Some(0.5);
        old.pii_entities = Some(vec!["US_SSN".into()]);
        for mode in MODES {
            for place in [Place::Standalone, Place::Layered] {
                let mut mine = own(vec![row(Injection, McpResults, Some(mode), None)]);
                mine.threshold = Some(0.99);
                mine.pii_threshold = Some(1.0);
                mine.pii_entities = Some(vec![]);
                let before = settle(Some(&mine), Some(&old), place);
                let new = promoted(&mine, &old, place);
                assert_eq!(settle(Some(&new), None, Place::Default), before, "{mode:?} {place:?}");
                assert_eq!(new.checks.iter().filter(|c| c.locked).count(), 2);
                assert!(new.checks.iter().all(|c| !c.locked || c.mode.is_some()));
                assert!(new.checks.iter().all(|c| c.kind != "pii" || c.on_error.is_none()));
                // Someone else, with nothing of their own.
                let was = settle(None, Some(&old), Place::Standalone);
                let is = settle(None, Some(&new), Place::Standalone);
                for ((_, _, was), (kind, at, is)) in was.checks.iter().zip(is.checks.iter()) {
                    assert!(was.accepted_under(was) && is.accepted_under(was), "{kind:?} {at:?}");
                }
                assert!(is.threshold <= was.threshold);
                assert!(was.pii.entities.iter().all(|e| is.pii.entities.contains(e)));
            }
        }
    }

    fn asking(mut c: StoredCheck, detector: u128) -> StoredCheck {
        c.steps = vec![StoredStep { step: 1, detector_id: uuid::Uuid::from_u128(detector), clean_below: None, flag_from: None }];
        c
    }

    fn asked(policy: &ProfilePolicy, at: Checkpoint) -> Vec<u128> {
        policy.steps(Injection, at).iter().map(|s| s.detector_id.as_u128()).collect()
    }

    #[test]
    fn a_check_asks_the_profiles_pick_then_the_defaults() {
        let default = own(vec![asking(row(Injection, McpResults, None, None), 1), asking(row(Injection, WebPages, None, None), 1)]);
        let mine = own(vec![asking(row(Injection, McpResults, None, None), 2), row(Injection, WebPages, Some(Enforce), None)]);
        let layered = settle(Some(&mine), Some(&default), Place::Layered);
        assert_eq!((asked(&layered, McpResults), asked(&layered, WebPages)), (vec![2], vec![1]));
        assert_eq!(asked(&layered, UserMessages), [0u128; 0]);
        // Another place takes nothing from the Default.
        let alone = settle(Some(&mine), Some(&default), Place::Standalone);
        assert_eq!((asked(&alone, McpResults), asked(&alone, WebPages)), (vec![2], vec![]));
        assert_eq!(asked(&settle(Some(&default), None, Place::Default), McpResults), [1]);
        // A pick is not a mode: the check stays as it was.
        assert_eq!(layered.checks.get(Injection, McpResults), Check::OFF);
        assert_eq!(previous_release_view(&alone), previous_release_view(&settle(
            Some(&own(vec![row(Injection, WebPages, Some(Enforce), None)])), None, Place::Standalone)));
    }

    #[test]
    fn a_locked_check_asks_whom_the_default_asks() {
        let lock = |c: StoredCheck| own(vec![locked(c)]);
        let theirs = row(Injection, McpResults, Some(Observe), None);
        let mine = own(vec![asking(row(Injection, McpResults, Some(Enforce), None), 2), asking(row(Injection, WebPages, None, None), 2)]);
        for place in [Place::Standalone, Place::Layered] {
            let held = settle(Some(&mine), Some(&lock(asking(theirs.clone(), 1))), place);
            assert_eq!((asked(&held, McpResults), asked(&held, WebPages)), (vec![1], vec![2]), "{place:?}");
            assert_eq!(held.checks.get(Injection, McpResults).mode, Enforce);
            // The tenant's default detector is a choice of the Default's too.
            assert!(asked(&settle(Some(&mine), Some(&lock(theirs.clone())), place), McpResults).is_empty());
            // With no lock the profile's own stands.
            assert_eq!(asked(&settle(Some(&mine), Some(&own(vec![asking(theirs.clone(), 1)])), place), McpResults), [2]);
        }
        let off = settle(None, Some(&lock(asking(theirs.clone(), 1))), Place::OffUnderLocks);
        assert_eq!(asked(&off, McpResults), [1]);
        // Steps no build of today can run are kept as they are.
        let mut chain = asking(theirs, 1);
        chain.steps.push(StoredStep { step: 2, clean_below: Some(0.2), ..chain.steps[0].clone() });
        assert_eq!(settle(Some(&mine), Some(&lock(chain.clone())), Place::Standalone).steps(Injection, McpResults), chain.steps);
    }

    #[test]
    fn a_promotion_keeps_whom_each_check_asked() {
        let old = own(vec![
            locked(asking(row(Injection, McpResults, Some(Observe), None), 1)),
            asking(row(Injection, WebPages, None, None), 1),
        ]);
        // The last one states a mode and no detector: it follows the Default's.
        let mine = own(vec![
            asking(row(Injection, McpResults, None, None), 2),
            asking(row(Injection, UserMessages, None, None), 2),
            row(Injection, WebPages, Some(Observe), None),
        ]);
        for place in [Place::Standalone, Place::Layered] {
            let new = promoted(&mine, &old, place);
            assert_eq!(settle(Some(&new), None, Place::Default), settle(Some(&mine), Some(&old), place), "{place:?}");
        }
    }

    #[test]
    fn a_promotion_with_no_lock_keeps_what_the_profile_ran() {
        let mut old = own(vec![row(Injection, McpResults, Some(Enforce), Some(Closed))]);
        old.threshold = Some(0.5);
        let mine = own(vec![row(Injection, WebPages, Some(Off), None)]);
        assert_eq!(promoted(&mine, &old, Place::Standalone), mine);
        // Made from the built-in values: it owns nothing, and follows nothing.
        let built_in = own(vec![]);
        assert_eq!(promoted(&built_in, &old, Place::Standalone), built_in);
        let new = promoted(&mine, &old, Place::Layered);
        assert_eq!(settle(Some(&new), None, Place::Default), settle(Some(&mine), Some(&old), Place::Layered));
        assert!(!new.locks_any());
    }

    const BILLING: CheckKind = CheckKind::Question(Uuid::from_u128(7));

    #[test]
    fn a_question_is_named_by_its_id_in_one_spelling() {
        let name = "question:00000000-0000-0000-0000-000000000007";
        assert_eq!((&*BILLING.as_str(), CheckKind::named(name)), (name, Some(BILLING)));
        assert_eq!(serde_json::from_value::<CheckKind>(name.into()).unwrap(), BILLING);
        assert_eq!(serde_json::to_value(BILLING).unwrap(), name);
        let upper = "question:0000000A-0000-0000-0000-000000000007";
        for bad in ["question", "question:", "question:7", "question:00000000000000000000000000000007", upper, "Injection", ""] {
            assert_eq!(CheckKind::named(bad), None, "{bad}");
            assert!(serde_json::from_value::<CheckKind>(bad.into()).is_err(), "{bad}");
        }
        for at in [UserMessages, ClientToolResults, McpResults, WebPages, AgentContent] {
            assert_eq!(row(BILLING, at, None, None).known(), Some((BILLING, at)));
        }
        for at in [ModelResponses, ToolDescriptions, ToolArguments] {
            assert!(!row(BILLING, at, None, None).is_known() && !is_check(BILLING, at));
        }
    }

    /// A question inherits, is locked and moves with a promotion as every other
    /// check, and no other check changes for it.
    #[test]
    fn a_question_is_settled_as_every_check() {
        let value = |policy: &ProfilePolicy, at| (policy.value(BILLING, at), policy.steps(BILLING, at).iter().map(|s| s.detector_id.as_u128()).collect::<Vec<_>>());
        let theirs = own(vec![asking(row(BILLING, McpResults, Some(Observe), Some(Closed)), 1)]);
        let mine = own(vec![asking(row(BILLING, McpResults, Some(Enforce), None), 2)]);
        let nothing = own(vec![]);
        assert_eq!(value(&settle(Some(&nothing), Some(&theirs), Place::Layered), McpResults), (Check { mode: Observe, on_error: Closed }, vec![1]));
        assert_eq!(value(&settle(Some(&nothing), Some(&theirs), Place::Standalone), McpResults), (Check::OFF, vec![]));
        assert_eq!(value(&settle(Some(&mine), Some(&theirs), Place::Layered), McpResults), (Check { mode: Enforce, on_error: Closed }, vec![2]));
        assert_eq!(value(&settle(Some(&mine), Some(&theirs), Place::Layered), WebPages), (Check::OFF, vec![]));
        // Another question is another check.
        assert_eq!(settle(Some(&mine), None, Place::Standalone).value(CheckKind::Question(Uuid::from_u128(8)), McpResults), Check::OFF);

        let lock = own(vec![locked(theirs.checks[0].clone())]);
        for (own, mode) in [(&nothing, Observe), (&mine, Enforce)] {
            for place in [Place::Standalone, Place::Layered] {
                let held = settle(Some(own), Some(&lock), place);
                assert_eq!(value(&held, McpResults), (Check { mode, on_error: Closed }, vec![1]), "{place:?}");
                assert_eq!(settle(Some(&promoted(own, &lock, place)), None, Place::Default), held, "{place:?}");
            }
        }
        let off = settle(None, Some(&lock), Place::OffUnderLocks);
        assert_eq!((value(&off, McpResults), off.checks), ((Check { mode: Observe, on_error: Closed }, vec![1]), Checks::ALL_OFF));
        assert!(settle(None, Some(&theirs), Place::OffUnderLocks).questions().next().is_none());

        let with = settle(Some(&mine), None, Place::Standalone);
        assert_eq!((with.checks, previous_release_view(&with)), (Checks::built_in(), GuardrailPolicy::default()));
        assert_eq!(with.threshold, ProfilePolicy::default().threshold);
    }

    #[test]
    fn a_name_is_the_one_stored() {
        for (kind, at, _) in CHECKS {
            assert_eq!(serde_json::to_value(kind).unwrap(), serde_json::Value::from(kind.as_str()));
            assert_eq!(serde_json::to_value(at).unwrap(), at.as_str());
        }
        for mode in MODES {
            assert_eq!(serde_json::to_value(mode).unwrap(), mode.as_str());
        }
    }
}
