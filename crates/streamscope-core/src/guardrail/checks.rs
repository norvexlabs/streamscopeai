//! What a guardrail profile does, check by check.
//!
//! A **check** is a pair: where a text comes from ([`Checkpoint`]) and what
//! reads it there ([`CheckKind`]): one of the organisation's detectors, or the
//! gateway's own search for personal information. [`is_check`] says which pairs
//! there are. Each has values of its own ([`Check`]), so several detectors of one
//! text each do their own thing with what they find. A profile stores only the
//! values it owns ([`GuardrailProfileOwn`]); [`settle`] gives every check its
//! value and is the only place where a lock is applied.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::ToSchema;
use uuid::Uuid;

use super::settings::{
    default_pii_entities, default_pii_placeholder, default_pii_threshold, GuardrailFailMode,
};
use crate::audit::FindingLevel;

/// What reads a text. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckKind {
    /// The gateway's own search for personal information.
    Pii,
    /// One of the organisation's classifiers, by its id.
    Classifier(Uuid),
    /// One of the organisation's questions to a decision model, by its id.
    Question(Uuid),
}

/// Before a detector's id in the name of its kind.
const CLASSIFIER: &str = "classifier:";
const QUESTION: &str = "question:";

/// Where personal information is looked for, with the built-in mode.
pub const PII_AT: [(Checkpoint, CheckMode); 4] = [
    (Checkpoint::UserMessages, CheckMode::Observe),
    (Checkpoint::AgentContent, CheckMode::Off),
    (Checkpoint::ModelResponses, CheckMode::Off),
    (Checkpoint::ToolArguments, CheckMode::Off),
];

/// Where a classifier can read. One that is added to a profile is off until
/// the profile gives it a mode.
pub const CLASSIFIERS_AT: [Checkpoint; 6] = [
    Checkpoint::UserMessages,
    Checkpoint::ClientToolResults,
    Checkpoint::McpResults,
    Checkpoint::ToolDescriptions,
    Checkpoint::WebPages,
    Checkpoint::AgentContent,
];

/// Where a question can read. What it says of a tool call is recorded and never
/// acted on.
pub const QUESTIONS_AT: [Checkpoint; 6] = [
    Checkpoint::ToolCalls,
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
    /// The tool calls a model asks for, the client to run them.
    ToolCalls,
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
    /// The name it is stored under: `classifier:<id>`, `question:<id>` or `pii`.
    pub fn as_str(self) -> Cow<'static, str> {
        match self {
            Self::Pii => "pii".into(),
            Self::Classifier(id) => format!("{CLASSIFIER}{id}").into(),
            Self::Question(id) => format!("{QUESTION}{id}").into(),
        }
    }

    /// The kind stored under `name`, spelled as [`Self::as_str`] spells it.
    pub fn named(name: &str) -> Option<Self> {
        let kind = if name == "pii" {
            Self::Pii
        } else if let Some(id) = name.strip_prefix(CLASSIFIER) {
            Self::Classifier(id.parse().ok()?)
        } else {
            Self::Question(name.strip_prefix(QUESTION)?.parse().ok()?)
        };
        (kind.as_str() == name).then_some(kind)
    }

    /// The detector that reads; `None`: the gateway itself.
    pub fn detector(self) -> Option<Uuid> {
        match self {
            Self::Pii => None,
            Self::Classifier(id) | Self::Question(id) => Some(id),
        }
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
        Self::named(&name).ok_or_else(|| {
            serde::de::Error::custom("unknown kind of check: `pii`, `classifier:<id>` or `question:<id>` expected")
        })
    }
}

impl utoipa::PartialSchema for CheckKind {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::schema::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::new(utoipa::openapi::schema::Type::String))
            .description(Some(
                "What reads a text: `pii` (the built-in search for personal information), `classifier:<id>` or \
                 `question:<id>`, one of the organisation's detectors",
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
            Self::ToolCalls => "tool_calls",
        }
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

/// The values of one check.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Check {
    pub mode: CheckMode,
    /// What an enforcing check does with a text that was not read. Personal
    /// information is found in process, which cannot fail as a unit: `open`.
    pub on_error: GuardrailFailMode,
    /// How serious a finding is.
    pub level: FindingLevel,
    /// Whether the administrators are told of a finding.
    pub notify: bool,
    /// Whether the page that is read is marked as one for the model.
    pub spotlight: bool,
}

impl Check {
    /// What a check does with no value stored.
    pub fn built_in(kind: CheckKind, at: Checkpoint) -> Self {
        let mode = match kind {
            CheckKind::Pii => PII_AT.iter().find(|(place, _)| *place == at).map_or(CheckMode::Off, |(_, mode)| *mode),
            CheckKind::Classifier(_) | CheckKind::Question(_) => CheckMode::Off,
        };
        let level = match kind {
            CheckKind::Classifier(_) => FindingLevel::Major,
            CheckKind::Pii | CheckKind::Question(_) => FindingLevel::Minor,
        };
        Self { mode, on_error: GuardrailFailMode::Open, level, notify: false, spotlight: false }
    }

    /// Never weaker than `floor`, nor than itself. Who is told, and how a page is
    /// marked, is no weakness.
    fn at_least(self, floor: Self) -> Self {
        Self {
            mode: self.mode.max(floor.mode),
            on_error: self.on_error.max(floor.on_error),
            level: self.level.max(floor.level),
            ..self
        }
    }

    /// Whether a profile may ask for this under a lock at `floor`.
    pub fn accepted_under(self, floor: Self) -> bool {
        self == self.at_least(floor)
    }
}

/// Whether there is such a check.
pub fn is_check(kind: CheckKind, at: Checkpoint) -> bool {
    match kind {
        CheckKind::Pii => PII_AT.iter().any(|(place, _)| *place == at),
        CheckKind::Classifier(_) => CLASSIFIERS_AT.contains(&at),
        CheckKind::Question(_) => QUESTIONS_AT.contains(&at),
    }
}

/// Whether an unread text needs an answer from the profile there. The search for
/// personal information cannot fail, and a tool call goes on whatever is said of it.
pub fn can_fail(kind: CheckKind, at: Checkpoint) -> bool {
    kind != CheckKind::Pii && can_stop(at)
}

/// Whether a check there can stop the text. What is said of a tool call is only
/// recorded.
pub fn can_stop(at: Checkpoint) -> bool {
    at != Checkpoint::ToolCalls
}

/// Whether the text there is one that can be marked as a page for the model.
pub fn takes_spotlight(kind: CheckKind, at: Checkpoint) -> bool {
    matches!(kind, CheckKind::Classifier(_)) && at == Checkpoint::WebPages
}

/// One check as a profile stores it. `None`: no value of its own.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StoredCheck {
    /// A [`Checkpoint`]'s name, or one a newer release wrote.
    pub check: String,
    /// A [`CheckKind`]'s name, or one a newer release wrote.
    pub kind: String,
    pub mode: Option<CheckMode>,
    pub on_error: Option<GuardrailFailMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<FindingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spotlight: Option<bool>,
    /// Read from the Default profile's rows alone.
    pub locked: bool,
}

impl StoredCheck {
    /// One that owns every value there is for this pair, as `value` has it.
    pub fn stating(kind: CheckKind, at: Checkpoint, value: Check) -> Self {
        Self {
            check: at.as_str().to_string(),
            kind: kind.as_str().into_owned(),
            mode: Some(value.mode),
            on_error: can_fail(kind, at).then_some(value.on_error),
            level: Some(value.level),
            notify: Some(value.notify),
            spotlight: takes_spotlight(kind, at).then_some(value.spotlight),
            locked: false,
        }
    }

    /// Whether it says anything: a profile keeps no row that does not.
    pub fn states_something(&self) -> bool {
        self.locked
            || self.mode.is_some()
            || self.on_error.is_some()
            || self.level.is_some()
            || self.notify.is_some()
            || self.spotlight.is_some()
    }

    /// The pair it is of; `None` for one this build does not know. A newer
    /// release wrote it, and it is not run: what a rollback to this build leaves
    /// undone is that release's to say.
    pub fn known(&self) -> Option<(CheckKind, Checkpoint)> {
        let kind = CheckKind::named(&self.kind)?;
        let at = CLASSIFIERS_AT.into_iter().chain(QUESTIONS_AT).chain(PII_AT.map(|(at, _)| at)).find(|at| at.as_str() == self.check)?;
        is_check(kind, at).then_some((kind, at))
    }

    /// Whether this build runs it.
    pub fn is_known(&self) -> bool {
        self.known().is_some()
    }

    /// Take from `other` each value it does not own.
    fn or(&mut self, other: &Self) {
        self.mode = self.mode.or(other.mode);
        self.on_error = self.on_error.or(other.on_error);
        self.level = self.level.or(other.level);
        self.notify = self.notify.or(other.notify);
        self.spotlight = self.spotlight.or(other.spotlight);
    }

    /// `built_in` with the values it owns in their place.
    fn over(&self, built_in: Check) -> Check {
        Check {
            mode: self.mode.unwrap_or(built_in.mode),
            on_error: self.on_error.unwrap_or(built_in.on_error),
            level: self.level.unwrap_or(built_in.level),
            notify: self.notify.unwrap_or(built_in.notify),
            spotlight: self.spotlight.unwrap_or(built_in.spotlight),
        }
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
    pub pii_threshold: Option<f32>,
    pub pii_entities: Option<Vec<String>>,
    pub pii_placeholder: Option<String>,
}

impl GuardrailProfileOwn {
    pub fn owns_nothing(&self) -> bool {
        self.checks.is_empty() && self.pii_threshold.is_none() && self.pii_entities.is_none() && self.pii_placeholder.is_none()
    }

    fn of(&self, kind: CheckKind, at: Checkpoint) -> Option<&StoredCheck> {
        self.checks.iter().find(|c| c.known() == Some((kind, at)))
    }

    /// Whether, as the Default, it locks a search for personal information.
    fn locks_pii(&self) -> bool {
        self.checks.iter().any(|c| c.locked && matches!(c.known(), Some((CheckKind::Pii, _))))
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

/// A profile with every value settled.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfilePolicy {
    /// The checks some value is stored for, and those of personal information,
    /// by kind and place. One that is not here is off.
    checks: Vec<(CheckKind, Checkpoint, Check)>,
    pub pii: PiiRules,
}

impl Default for ProfilePolicy {
    fn default() -> Self {
        settle(None, None, Place::Default)
    }
}

impl ProfilePolicy {
    /// The value of a check; off when nothing is stored for it.
    pub fn value(&self, kind: CheckKind, at: Checkpoint) -> Check {
        let named = self.checks.iter().find(|(k, place, _)| (*k, *place) == (kind, at));
        named.map_or(Check { mode: CheckMode::Off, ..Check::built_in(kind, at) }, |(_, _, value)| *value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (CheckKind, Checkpoint, Check)> + '_ {
        self.checks.iter().copied()
    }

    /// Give a check other values.
    #[cfg(test)]
    pub(super) fn change(&mut self, kind: CheckKind, at: Checkpoint, change: impl FnOnce(&mut Check)) {
        let value = self.checks.iter_mut().find(|(k, place, _)| (*k, *place) == (kind, at));
        change(&mut value.expect("a check with a value").2);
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
    let mut pairs: Vec<(CheckKind, Checkpoint)> = sources().flat_map(|p| p.checks.iter().filter_map(StoredCheck::known)).collect();
    if place != Place::OffUnderLocks {
        pairs.extend(PII_AT.map(|(at, _)| (CheckKind::Pii, at)));
    }
    pairs.sort_by_key(|(kind, at)| (*kind, at.as_str()));
    pairs.dedup();
    let settled = |(kind, at): (CheckKind, Checkpoint)| {
        let mut stated = StoredCheck::default();
        sources().filter_map(|p| p.of(kind, at)).for_each(|row| stated.or(row));
        (kind, at, stated.over(Check::built_in(kind, at)))
    };
    let values = || values_from.into_iter().flatten();
    ProfilePolicy {
        checks: pairs.into_iter().map(settled).collect(),
        pii: PiiRules {
            entities: values().find_map(|p| p.pii_entities.clone()).unwrap_or_else(default_pii_entities),
            threshold: values().find_map(|p| score(p.pii_threshold)).unwrap_or_else(default_pii_threshold),
            redaction_placeholder: values().find_map(|p| p.pii_placeholder.clone()).unwrap_or_else(default_pii_placeholder),
        },
    }
}

/// The values a profile runs with. **The only place where a lock is applied**:
/// whatever is stored for a profile, or an Off assignment, a check the Default
/// locks is at least as strict as the Default's, and takes from it each value the
/// profile does not own. While a search for personal information is locked, the
/// profile looks with the finer sensitivity of the two and for the Default's
/// types too: else a threshold of 1, or an empty list, would empty the check.
pub fn settle(own: Option<&GuardrailProfileOwn>, default: Option<&GuardrailProfileOwn>, place: Place) -> ProfilePolicy {
    let mut policy = unlocked(own, default, place);
    let Some(floor_of) = default.filter(|_| place != Place::Default) else { return policy };
    let own = own.filter(|_| place != Place::OffUnderLocks);
    for row in floor_of.checks.iter().filter(|c| c.locked) {
        let Some((kind, at)) = row.known() else { continue };
        let floor = row.over(Check::built_in(kind, at));
        let mut stated = own.and_then(|own| own.of(kind, at)).cloned().unwrap_or_default();
        stated.mode = Some(policy.value(kind, at).mode);
        stated.or(row);
        let value = stated.over(Check::built_in(kind, at)).at_least(floor);
        policy.checks.retain(|(k, place, _)| (*k, *place) != (kind, at));
        policy.checks.push((kind, at, value));
    }
    policy.checks.sort_by_key(|(kind, at, _)| (*kind, at.as_str()));
    if floor_of.locks_pii() {
        let floor = unlocked(Some(floor_of), None, Place::Default).pii;
        policy.pii.threshold = policy.pii.threshold.min(floor.threshold);
        for entity in floor.entities {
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
                Some(ours) => ours.or(theirs),
                None => new.checks.push(StoredCheck { locked: false, ..theirs.clone() }),
            }
        }
        new.pii_threshold = score(new.pii_threshold).or(old.pii_threshold);
        new.pii_entities = new.pii_entities.or_else(|| old.pii_entities.clone());
        new.pii_placeholder = new.pii_placeholder.or_else(|| old.pii_placeholder.clone());
    }
    let held = settle(Some(&new), Some(old), Place::Standalone);
    for lock in old.checks.iter().filter(|c| c.locked) {
        let Some((kind, at)) = lock.known() else { continue };
        let row = StoredCheck { locked: true, ..StoredCheck::stating(kind, at, held.value(kind, at)) };
        match new.checks.iter_mut().find(|c| c.known() == Some((kind, at))) {
            Some(ours) => *ours = row,
            None => new.checks.push(row),
        }
    }
    if old.locks_pii() {
        new.pii_threshold = Some(held.pii.threshold);
        new.pii_entities = Some(held.pii.entities);
    }
    new
}

#[cfg(test)]
mod tests {
    use super::*;
    use CheckMode::{Enforce, Observe, Off};
    use Checkpoint::{
        AgentContent, ClientToolResults, McpResults, ModelResponses, ToolArguments, ToolCalls, ToolDescriptions, UserMessages, WebPages,
    };
    use FindingLevel::{Major, Minor};
    use GuardrailFailMode::{Closed, Open};

    const MODES: [CheckMode; 3] = [Off, Observe, Enforce];
    const EVERYWHERE: [Checkpoint; 9] = [
        UserMessages, ClientToolResults, McpResults, WebPages, AgentContent, ModelResponses, ToolDescriptions, ToolArguments, ToolCalls,
    ];
    const ONE: CheckKind = CheckKind::Classifier(Uuid::from_u128(1));
    const TWO: CheckKind = CheckKind::Classifier(Uuid::from_u128(2));
    const ASKS: CheckKind = CheckKind::Question(Uuid::from_u128(7));
    const PII: CheckKind = CheckKind::Pii;

    fn row(kind: CheckKind, at: Checkpoint, mode: Option<CheckMode>) -> StoredCheck {
        StoredCheck { check: at.as_str().into(), kind: kind.as_str().into(), mode, ..Default::default() }
    }

    fn locked(c: StoredCheck) -> StoredCheck {
        StoredCheck { locked: true, ..c }
    }

    fn own(checks: Vec<StoredCheck>) -> GuardrailProfileOwn {
        GuardrailProfileOwn { checks, ..Default::default() }
    }

    /// Every value the check has stated, each unlike the built-in one.
    fn whole(kind: CheckKind, at: Checkpoint) -> StoredCheck {
        let classifier = matches!(kind, CheckKind::Classifier(_));
        StoredCheck {
            on_error: Some(Closed), notify: Some(true),
            spotlight: (classifier && at == WebPages).then_some(true),
            level: Some(if Check::built_in(kind, at).level == Major { Minor } else { Major }),
            ..row(kind, at, Some(Enforce))
        }
    }

    #[test]
    fn a_profile_that_owns_nothing_looks_for_personal_information_in_messages_alone() {
        let on: Vec<_> = ProfilePolicy::default().iter().filter(|(.., value)| value.mode != Off).collect();
        assert_eq!(on, [(PII, UserMessages, Check::built_in(PII, UserMessages))]);
        assert_eq!((on[0].2.mode, on[0].2.level, on[0].2.notify), (Observe, Minor, false));
        for (kind, level) in [(ONE, Major), (ASKS, Minor), (PII, Minor)] {
            assert_eq!(Check::built_in(kind, WebPages).level, level);
        }
        for place in [Place::Standalone, Place::Layered] {
            assert_eq!(settle(None, None, place), ProfilePolicy::default());
        }
    }

    #[test]
    fn each_kind_reads_at_its_places_and_nowhere_else() {
        for at in EVERYWHERE {
            let reads = |kind| (is_check(kind, at), row(kind, at, None).known());
            let is = |kind, there: bool| (there, there.then_some((kind, at)));
            assert_eq!(reads(ONE), is(ONE, !matches!(at, ModelResponses | ToolArguments | ToolCalls)), "{at:?}");
            assert_eq!(reads(ASKS), is(ASKS, !matches!(at, ModelResponses | ToolArguments | ToolDescriptions)), "{at:?}");
            assert_eq!(reads(PII), is(PII, matches!(at, UserMessages | AgentContent | ModelResponses | ToolArguments)), "{at:?}");
        }
        assert!(can_fail(ONE, WebPages) && can_fail(ASKS, WebPages) && !can_fail(ASKS, ToolCalls) && !can_fail(PII, UserMessages));
    }

    /// Two detectors of one text have nothing to do with each other.
    #[test]
    fn two_detectors_of_one_text_keep_their_own_values() {
        let mine = own(vec![whole(ONE, McpResults), row(TWO, McpResults, Some(Observe)), row(ASKS, McpResults, Some(Observe))]);
        let got = settle(Some(&mine), None, Place::Standalone);
        assert_eq!(got.value(ONE, McpResults), Check { mode: Enforce, on_error: Closed, level: Minor, notify: true, spotlight: false });
        assert_eq!(got.value(TWO, McpResults), Check { mode: Observe, ..Check::built_in(TWO, McpResults) });
        assert_eq!(got.value(ASKS, McpResults), Check { mode: Observe, ..Check::built_in(ASKS, McpResults) });
        assert_eq!(got.value(ONE, WebPages).mode, Off);
    }

    type Set = fn(&mut StoredCheck, &StoredCheck);
    const EACH_VALUE: [Set; 5] = [
        |c, from| c.mode = from.mode,
        |c, from| c.on_error = from.on_error,
        |c, from| c.level = from.level,
        |c, from| c.notify = from.notify,
        |c, from| c.spotlight = from.spotlight,
    ];

    #[test]
    fn a_layered_profile_follows_the_default_value_by_value() {
        let theirs = whole(ONE, WebPages);
        let default = own(vec![theirs.clone()]);
        let mine_says = StoredCheck {
            on_error: Some(Open), level: Some(Major), notify: Some(false), spotlight: Some(false),
            ..row(ONE, WebPages, Some(Observe))
        };
        assert_eq!(settle(None, Some(&default), Place::Layered).value(ONE, WebPages), theirs.over(Check::built_in(ONE, WebPages)));
        for set in EACH_VALUE {
            let mut mine = row(ONE, WebPages, None);
            set(&mut mine, &mine_says);
            let mut expected = theirs.clone();
            set(&mut expected, &mine_says);
            let built_in = Check::built_in(ONE, WebPages);
            let mine = own(vec![mine]);
            assert_eq!(settle(Some(&mine), Some(&default), Place::Layered).value(ONE, WebPages), expected.over(built_in));
            // A Standalone one does not follow.
            assert_eq!(settle(Some(&mine), Some(&default), Place::Standalone).value(ONE, WebPages), mine.checks[0].over(built_in));
        }
        // Taken out of a Layered profile, it is off there alone.
        let without = own(vec![row(ONE, WebPages, Some(Off))]);
        assert_eq!(settle(Some(&without), Some(&default), Place::Layered).value(ONE, WebPages).mode, Off);
    }

    #[test]
    fn the_rules_of_personal_information_are_the_profiles() {
        let mut default = own(vec![]);
        default.pii_entities = Some(vec!["US_SSN".into()]);
        let mut mine = own(vec![]);
        mine.pii_threshold = Some(0.8);
        let layered = settle(Some(&mine), Some(&default), Place::Layered);
        assert_eq!((layered.pii.threshold, layered.pii.entities), (0.8, vec!["US_SSN".to_string()]));
        assert_eq!(settle(Some(&mine), Some(&default), Place::Standalone).pii.entities, default_pii_entities());
    }

    #[test]
    fn a_lock_is_a_floor_for_everyone_but_the_default() {
        let all = |mode, on_error, level| StoredCheck {
            on_error: Some(on_error), level: Some(level), ..row(ONE, McpResults, Some(mode))
        };
        for floor in [Observe, Enforce].into_iter().flat_map(|m| [(m, Open, Minor), (m, Closed, Major)]) {
            let default = own(vec![locked(all(floor.0, floor.1, floor.2))]);
            for mode in MODES {
                for (on_error, level) in [(Open, Major), (Closed, Minor), (Open, Minor)] {
                    let mine = own(vec![all(mode, on_error, level)]);
                    let wanted = mine.checks[0].over(Check::built_in(ONE, McpResults));
                    let expected = Check {
                        mode: mode.max(floor.0), on_error: on_error.max(floor.1), level: level.max(floor.2), ..wanted
                    };
                    for place in [Place::Standalone, Place::Layered] {
                        assert_eq!(settle(Some(&mine), Some(&default), place).value(ONE, McpResults), expected);
                    }
                    let at = default.checks[0].over(Check::built_in(ONE, McpResults));
                    assert_eq!(wanted.accepted_under(at), wanted == expected);
                    // The same row with no lock binds nobody.
                    let mut open = default.clone();
                    open.checks[0].locked = false;
                    assert_eq!(settle(Some(&mine), Some(&open), Place::Standalone).value(ONE, McpResults), wanted);
                }
            }
        }
        // A lock stored on another profile than the Default binds nobody.
        let stray = own(vec![locked(whole(ONE, McpResults))]);
        assert_eq!(settle(Some(&stray), None, Place::Default), settle(Some(&stray), Some(&stray), Place::Default));
    }

    /// One detector's lock says nothing of another, there or elsewhere.
    #[test]
    fn a_lock_holds_its_own_detector_on_its_own_text() {
        let default = own(vec![locked(whole(ONE, McpResults)), whole(TWO, McpResults), whole(ONE, WebPages)]);
        let held = settle(None, Some(&default), Place::Standalone);
        let on: Vec<_> = held.iter().filter(|(k, _, value)| *k != PII && value.mode != Off).map(|(k, at, _)| (k, at)).collect();
        assert_eq!(on, [(ONE, McpResults)]);
    }

    /// A profile that says nothing of a locked check runs it as the Default does,
    /// so whoever the Default tells is told.
    #[test]
    fn a_locked_check_takes_from_the_default_what_the_profile_does_not_own() {
        let lock = locked(whole(ONE, WebPages));
        let default = own(vec![lock.clone()]);
        let theirs = lock.over(Check::built_in(ONE, WebPages));
        let off = own(vec![row(ONE, WebPages, Some(Off))]);
        for (mine, place) in [
            (None, Place::Standalone), (None, Place::Layered), (None, Place::OffUnderLocks),
            (Some(&off), Place::Standalone), (Some(&off), Place::Layered), (Some(&off), Place::OffUnderLocks),
        ] {
            assert_eq!(settle(mine, Some(&default), place).value(ONE, WebPages), theirs, "{place:?}");
        }
        let quiet = own(vec![StoredCheck { notify: Some(false), ..row(ONE, WebPages, None) }]);
        assert!(!settle(Some(&quiet), Some(&default), Place::Standalone).value(ONE, WebPages).notify);
    }

    #[test]
    fn a_workspace_switched_off_runs_the_locked_checks_alone() {
        let mut default = own(vec![locked(whole(ONE, McpResults)), whole(ONE, UserMessages), row(PII, UserMessages, Some(Enforce))]);
        let off = settle(None, Some(&default), Place::OffUnderLocks);
        assert_eq!(off.iter().map(|(k, at, _)| (k, at)).collect::<Vec<_>>(), [(ONE, McpResults)]);
        default.checks[0].locked = false;
        assert!(settle(None, Some(&default), Place::OffUnderLocks).iter().next().is_none());
    }

    #[test]
    fn a_lock_on_personal_information_holds_what_is_looked_for() {
        let mut default = own(vec![locked(row(PII, UserMessages, Some(Enforce)))]);
        default.pii_threshold = Some(0.6);
        default.pii_entities = Some(vec!["US_SSN".into(), "CREDIT_CARD".into()]);
        let mut mine = own(vec![]);
        mine.pii_threshold = Some(1.0);
        mine.pii_entities = Some(vec!["IBAN_CODE".into(), "US_SSN".into()]);
        let got = settle(Some(&mine), Some(&default), Place::Standalone);
        assert_eq!((got.pii.threshold, got.pii.entities), (0.6, ["IBAN_CODE", "US_SSN", "CREDIT_CARD"].map(String::from).to_vec()));
        // A finer sensitivity of its own stays.
        mine.pii_threshold = Some(0.2);
        assert_eq!(settle(Some(&mine), Some(&default), Place::Standalone).pii.threshold, 0.2);
        // A lock of a detector says nothing about it.
        default.checks[0] = locked(whole(ONE, WebPages));
        assert_eq!(settle(Some(&mine), Some(&default), Place::Standalone).pii.entities, ["IBAN_CODE", "US_SSN"]);
    }

    #[test]
    fn a_stored_score_that_is_none_is_no_value() {
        let of = |stored| GuardrailProfileOwn { pii_threshold: Some(stored), ..Default::default() };
        for (stored, read) in [(f32::NAN, 0.5), (-0.1, 0.5), (1.1, 0.5), (f32::INFINITY, 0.5), (0.0, 0.0), (1.0, 1.0)] {
            assert_eq!(settle(Some(&of(stored)), None, Place::Default).pii.threshold, read, "{stored}");
        }
        // Nor does it hide the Default's.
        assert_eq!(settle(Some(&of(2.0)), Some(&of(0.7)), Place::Layered).pii.threshold, 0.7);
    }

    #[test]
    fn a_check_this_build_does_not_know_changes_nothing() {
        let newer = locked(StoredCheck { check: "user_messages".into(), kind: "rule".into(), mode: Some(Enforce), ..Default::default() });
        let elsewhere = locked(row(ONE, ToolCalls, Some(Enforce)));
        let default = own(vec![newer, elsewhere]);
        for place in [Place::Default, Place::Standalone, Place::Layered] {
            assert_eq!(settle(Some(&default), Some(&default), place), ProfilePolicy::default());
        }
        assert!(settle(None, Some(&default), Place::OffUnderLocks).iter().next().is_none() && !default.locks_any());
    }

    /// The new Default runs what the locks held it to, and holds the others to
    /// at least what the old one did.
    #[test]
    fn a_promotion_opens_no_gap() {
        let mut old = own(vec![
            locked(StoredCheck { mode: Some(Observe), ..whole(ONE, McpResults) }),
            locked(StoredCheck { mode: Some(Observe), ..whole(ASKS, WebPages) }),
            locked(row(PII, UserMessages, Some(Enforce))),
            whole(TWO, UserMessages),
        ]);
        old.pii_entities = Some(vec!["US_SSN".into()]);
        for mode in MODES {
            for place in [Place::Standalone, Place::Layered] {
                let mut mine = own(vec![
                    row(ONE, McpResults, Some(mode)),
                    row(TWO, UserMessages, Some(mode)),
                ]);
                mine.pii_threshold = Some(1.0);
                mine.pii_entities = Some(vec![]);
                let before = settle(Some(&mine), Some(&old), place);
                let new = promoted(&mine, &old, place);
                assert_eq!(settle(Some(&new), None, Place::Default), before, "{mode:?} {place:?}");
                assert_eq!(new.checks.iter().filter(|c| c.locked).count(), 3);
                assert!(new.checks.iter().all(|c| !c.locked || c.mode.is_some()));
                assert!(new.checks.iter().all(|c| c.kind != "pii" || c.on_error.is_none()));
                // Someone else, with nothing of their own.
                let was = settle(None, Some(&old), Place::Standalone);
                let is = settle(None, Some(&new), Place::Standalone);
                for (kind, at, was) in was.iter() {
                    assert!(is.value(kind, at).accepted_under(was), "{kind:?} {at:?}");
                }
                assert!(was.pii.entities.iter().all(|e| is.pii.entities.contains(e)));
            }
        }
    }

    #[test]
    fn a_promotion_with_no_lock_keeps_what_the_profile_ran() {
        let old = own(vec![whole(ONE, McpResults)]);
        let mine = own(vec![row(ONE, WebPages, Some(Observe))]);
        assert_eq!(promoted(&mine, &old, Place::Standalone), mine);
        assert_eq!(promoted(&own(vec![]), &old, Place::Standalone), own(vec![]));
        let new = promoted(&mine, &old, Place::Layered);
        assert_eq!(settle(Some(&new), None, Place::Default), settle(Some(&mine), Some(&old), Place::Layered));
        assert!(!new.locks_any());
    }

    #[test]
    fn a_kind_has_one_spelling() {
        for (kind, name) in [
            (ONE, "classifier:00000000-0000-0000-0000-000000000001"), (ASKS, "question:00000000-0000-0000-0000-000000000007"), (PII, "pii"),
        ] {
            assert_eq!((&*kind.as_str(), CheckKind::named(name)), (name, Some(kind)));
            assert_eq!(serde_json::from_value::<CheckKind>(name.into()).unwrap(), kind);
            assert_eq!(serde_json::to_value(kind).unwrap(), name);
        }
        let upper = "question:0000000A-0000-0000-0000-000000000007";
        for bad in ["classifier", "question:", "question:7", "classifier:00000000000000000000000000000001", upper, "Pii", "injection", ""] {
            assert_eq!(CheckKind::named(bad), None, "{bad}");
            assert!(serde_json::from_value::<CheckKind>(bad.into()).is_err(), "{bad}");
        }
        for at in EVERYWHERE {
            assert_eq!(serde_json::to_value(at).unwrap(), at.as_str());
        }
        for mode in MODES {
            assert_eq!(serde_json::to_value(mode).unwrap(), mode.as_str());
        }
    }
}
