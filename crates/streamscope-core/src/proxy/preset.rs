//! Model presets: how a route's invocation preset is applied to the upstream
//! request, and what that means for the client.
//!
//! A preset is a partial request body authored in the bound model's own
//! protocol (`settings`) plus a client posture: which tuning PARAMETERS
//! ([`Knob`]) the client may set. Every parameter resolves the same way on
//! every request (the one rule, [`Outcome::of`]):
//!
//! | client may set it | preset states it | result |
//! |---|---|---|
//! | no  | yes | **enforced** — the client's fields are removed, the preset's written |
//! | no  | no  | **removed** — the client's fields are removed, nothing written |
//! | yes | yes | **default** — the preset's fields written only if the client sent none |
//! | yes | no  | **user's** — the client's fields pass |
//!
//! A parameter is a GROUP of fields ([`Knob::fields`], one table per upstream
//! protocol): it is applied whole, never field by field, so a request never
//! leaves with the client's half of a reasoning setting beside the preset's.
//! Fields of the preset outside every parameter (vendor extras) are written as
//! they are; fields of the request outside every parameter pass.
//!
//! The apply runs AFTER protocol translation, on the body in the target's own
//! protocol, so the table is keyed by the upstream protocol only. Every change
//! is recorded as an [`InjectionBlock`]: nothing is changed silently.
//!
//! INVARIANT: [`Knob::fields`] is the ONE statement of which request fields a
//! parameter owns. The apply, the admin validator, the console's form and the
//! client contract ([`Preset::reasoning_control`]) all read it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use serde_json::{Map, Value};

use super::content::InjectionBlock;
use crate::api::sse::ApiVersion;

/// A tuning parameter a preset can state, enforce or leave to the client.
/// Append-only: the names are stored (`model_presets.client_params`) and sent
/// to edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Knob {
    /// Reasoning depth: whether the model thinks and how much.
    Reasoning,
    /// What the response shows of the reasoning (summary, omitted…).
    ReasoningDisplay,
    Temperature,
    TopP,
    TopK,
    MinP,
    FrequencyPenalty,
    PresencePenalty,
    /// The response's output-token cap.
    MaxOutput,
    Seed,
    Verbosity,
    ServiceTier,
}

/// The value one field of a parameter takes, as the validator checks it and
/// the console's form edits it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldKind {
    /// A number within `[min, max]`.
    Number { min: f64, max: f64 },
    /// An integer of at least `min`.
    Integer { min: i64 },
    /// One of a closed list of strings.
    Choice {
        #[schema(value_type = Vec<String>)]
        options: &'static [&'static str],
    },
    Boolean,
}

/// One request field a parameter owns on one protocol.
#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// The field's path from the body's root, one segment per object level.
    pub path: &'static [&'static str],
    pub kind: FieldKind,
}

impl Field {
    /// The dotted path, as the audit and the console name the field.
    pub fn dotted(&self) -> String {
        self.path.join(".")
    }
}

const fn f(path: &'static [&'static str], kind: FieldKind) -> Field {
    Field { path, kind }
}

const ANTHROPIC_EFFORT: &[&str] = &["low", "medium", "high", "xhigh", "max"];
const OPENAI_EFFORT: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh", "max"];
const GEMINI_LEVEL: &[&str] = &["MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"];
const VERBOSITY: &[&str] = &["low", "medium", "high"];
const OPENAI_TIER: &[&str] = &["auto", "default", "flex", "scale", "priority", "fast"];
const ANTHROPIC_TIER: &[&str] = &["auto", "standard_only"];

const PROB: FieldKind = FieldKind::Number { min: 0.0, max: 1.0 };
const PENALTY: FieldKind = FieldKind::Number { min: -2.0, max: 2.0 };
const POSITIVE: FieldKind = FieldKind::Integer { min: 1 };
const ANY_INT: FieldKind = FieldKind::Integer { min: i64::MIN };

// One table row per (parameter, protocol): see `Knob::fields`.
const ANTHROPIC_REASONING: [Field; 3] = [f(&["thinking", "type"], FieldKind::Choice { options: &["adaptive", "enabled", "disabled"] }),
                f(&["thinking", "budget_tokens"], FieldKind::Integer { min: 1024 }),
                f(&["output_config", "effort"], FieldKind::Choice { options: ANTHROPIC_EFFORT })];
const CHAT_REASONING: [Field; 1] = [f(&["reasoning_effort"], FieldKind::Choice { options: OPENAI_EFFORT })];
const RESPONSES_REASONING: [Field; 1] = [f(&["reasoning", "effort"], FieldKind::Choice { options: OPENAI_EFFORT })];
const GEMINI_REASONING: [Field; 2] = [f(&["generationConfig", "thinkingConfig", "thinkingLevel"], FieldKind::Choice { options: GEMINI_LEVEL }),
                f(&["generationConfig", "thinkingConfig", "thinkingBudget"], FieldKind::Integer { min: -1 })];
const ANTHROPIC_DISPLAY: [Field; 1] = [f(&["thinking", "display"], FieldKind::Choice { options: &["summarized", "omitted"] })];
const RESPONSES_DISPLAY: [Field; 1] = [f(&["reasoning", "summary"], FieldKind::Choice { options: &["auto", "concise", "detailed"] })];
const GEMINI_DISPLAY: [Field; 1] = [f(&["generationConfig", "thinkingConfig", "includeThoughts"], FieldKind::Boolean)];
const ANTHROPIC_TEMPERATURE: [Field; 1] = [f(&["temperature"], FieldKind::Number { min: 0.0, max: 1.0 })];
const OPENAI_TEMPERATURE: [Field; 1] = [f(&["temperature"], FieldKind::Number { min: 0.0, max: 2.0 })];
const GEMINI_TEMPERATURE: [Field; 1] = [f(&["generationConfig", "temperature"], FieldKind::Number { min: 0.0, max: 2.0 })];
const TOP_P: [Field; 1] = [f(&["top_p"], PROB)];
const GEMINI_TOP_P: [Field; 1] = [f(&["generationConfig", "topP"], PROB)];
const TOP_K: [Field; 1] = [f(&["top_k"], POSITIVE)];
const GEMINI_TOP_K: [Field; 1] = [f(&["generationConfig", "topK"], POSITIVE)];
const MIN_P: [Field; 1] = [f(&["min_p"], PROB)];
const FREQUENCY_PENALTY: [Field; 1] = [f(&["frequency_penalty"], PENALTY)];
const GEMINI_FREQUENCY_PENALTY: [Field; 1] = [f(&["generationConfig", "frequencyPenalty"], PENALTY)];
const PRESENCE_PENALTY: [Field; 1] = [f(&["presence_penalty"], PENALTY)];
const GEMINI_PRESENCE_PENALTY: [Field; 1] = [f(&["generationConfig", "presencePenalty"], PENALTY)];
const ANTHROPIC_MAX_OUTPUT: [Field; 1] = [f(&["max_tokens"], POSITIVE)];
const CHAT_MAX_OUTPUT: [Field; 2] = [f(&["max_completion_tokens"], POSITIVE), f(&["max_tokens"], POSITIVE)];
const RESPONSES_MAX_OUTPUT: [Field; 1] = [f(&["max_output_tokens"], POSITIVE)];
const GEMINI_MAX_OUTPUT: [Field; 1] = [f(&["generationConfig", "maxOutputTokens"], POSITIVE)];
const SEED: [Field; 1] = [f(&["seed"], ANY_INT)];
const GEMINI_SEED: [Field; 1] = [f(&["generationConfig", "seed"], ANY_INT)];
const CHAT_VERBOSITY: [Field; 1] = [f(&["verbosity"], FieldKind::Choice { options: VERBOSITY })];
const RESPONSES_VERBOSITY: [Field; 1] = [f(&["text", "verbosity"], FieldKind::Choice { options: VERBOSITY })];
const OPENAI_SERVICE_TIER: [Field; 1] = [f(&["service_tier"], FieldKind::Choice { options: OPENAI_TIER })];
const ANTHROPIC_SERVICE_TIER: [Field; 1] = [f(&["service_tier"], FieldKind::Choice { options: ANTHROPIC_TIER })];

impl Knob {
    /// Every parameter, in the order the console lists them.
    pub const ALL: [Knob; 12] = [
        Knob::Reasoning,
        Knob::ReasoningDisplay,
        Knob::Temperature,
        Knob::TopP,
        Knob::TopK,
        Knob::MinP,
        Knob::FrequencyPenalty,
        Knob::PresencePenalty,
        Knob::MaxOutput,
        Knob::Seed,
        Knob::Verbosity,
        Knob::ServiceTier,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Knob::Reasoning => "reasoning",
            Knob::ReasoningDisplay => "reasoning_display",
            Knob::Temperature => "temperature",
            Knob::TopP => "top_p",
            Knob::TopK => "top_k",
            Knob::MinP => "min_p",
            Knob::FrequencyPenalty => "frequency_penalty",
            Knob::PresencePenalty => "presence_penalty",
            Knob::MaxOutput => "max_output",
            Knob::Seed => "seed",
            Knob::Verbosity => "verbosity",
            Knob::ServiceTier => "service_tier",
        }
    }

    pub fn from_name(name: &str) -> Option<Knob> {
        Knob::ALL.into_iter().find(|k| k.as_str() == name)
    }

    /// The request fields this parameter owns on `api` (the upstream
    /// protocol). Empty = the protocol has no such parameter. Written from each
    /// provider's published request reference.
    pub fn fields(self, api: ApiVersion) -> &'static [Field] {
        use ApiVersion::*;
        match (self, api) {
            (Knob::Reasoning, AnthropicMessages) => &ANTHROPIC_REASONING,
            (Knob::Reasoning, ChatCompletions) => &CHAT_REASONING,
            (Knob::Reasoning, Responses) => &RESPONSES_REASONING,
            (Knob::Reasoning, GoogleGemini) => &GEMINI_REASONING,
            (Knob::ReasoningDisplay, AnthropicMessages) => &ANTHROPIC_DISPLAY,
            (Knob::ReasoningDisplay, Responses) => &RESPONSES_DISPLAY,
            (Knob::ReasoningDisplay, GoogleGemini) => &GEMINI_DISPLAY,
            (Knob::ReasoningDisplay, ChatCompletions) => &[],
            (Knob::Temperature, AnthropicMessages) => &ANTHROPIC_TEMPERATURE,
            (Knob::Temperature, ChatCompletions | Responses) => &OPENAI_TEMPERATURE,
            (Knob::Temperature, GoogleGemini) => &GEMINI_TEMPERATURE,
            (Knob::TopP, AnthropicMessages | ChatCompletions | Responses) => &TOP_P,
            (Knob::TopP, GoogleGemini) => &GEMINI_TOP_P,
            (Knob::TopK, AnthropicMessages | ChatCompletions) => &TOP_K,
            (Knob::TopK, GoogleGemini) => &GEMINI_TOP_K,
            (Knob::TopK, Responses) => &[],
            (Knob::MinP, ChatCompletions) => &MIN_P,
            (Knob::MinP, _) => &[],
            (Knob::FrequencyPenalty, ChatCompletions) => &FREQUENCY_PENALTY,
            (Knob::FrequencyPenalty, GoogleGemini) => &GEMINI_FREQUENCY_PENALTY,
            (Knob::FrequencyPenalty, _) => &[],
            (Knob::PresencePenalty, ChatCompletions) => &PRESENCE_PENALTY,
            (Knob::PresencePenalty, GoogleGemini) => &GEMINI_PRESENCE_PENALTY,
            (Knob::PresencePenalty, _) => &[],
            (Knob::MaxOutput, AnthropicMessages) => &ANTHROPIC_MAX_OUTPUT,
            (Knob::MaxOutput, ChatCompletions) => &CHAT_MAX_OUTPUT,
            (Knob::MaxOutput, Responses) => &RESPONSES_MAX_OUTPUT,
            (Knob::MaxOutput, GoogleGemini) => &GEMINI_MAX_OUTPUT,
            (Knob::Seed, ChatCompletions) => &SEED,
            (Knob::Seed, GoogleGemini) => &GEMINI_SEED,
            (Knob::Seed, _) => &[],
            (Knob::Verbosity, ChatCompletions) => &CHAT_VERBOSITY,
            (Knob::Verbosity, Responses) => &RESPONSES_VERBOSITY,
            (Knob::Verbosity, _) => &[],
            (Knob::ServiceTier, ChatCompletions | Responses) => &OPENAI_SERVICE_TIER,
            (Knob::ServiceTier, AnthropicMessages) => &ANTHROPIC_SERVICE_TIER,
            (Knob::ServiceTier, GoogleGemini) => &[],
        }
    }

    /// True when `api`'s request cannot be sent without this parameter: a
    /// preset must then state it or let the client set it (removing it would
    /// turn every request into a 400).
    pub fn required_on(self, api: ApiVersion) -> bool {
        matches!((self, api), (Knob::MaxOutput, ApiVersion::AnthropicMessages))
    }
}

/// Which parameters the client may set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientPosture {
    /// None: the upstream sees only what the preset states.
    Enforced,
    /// Exactly these.
    Listed { knobs: Vec<Knob> },
    /// Every parameter, present and future: the preset's values are defaults.
    All,
}

impl ClientPosture {
    pub fn allows(&self, knob: Knob) -> bool {
        match self {
            ClientPosture::Enforced => false,
            ClientPosture::Listed { knobs } => knobs.contains(&knob),
            ClientPosture::All => true,
        }
    }
}

/// What one parameter becomes on a request — [`Outcome::of`] is the module's
/// one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Enforced,
    Removed,
    Default,
    User,
}

impl Outcome {
    pub fn of(client_may_set: bool, preset_states: bool) -> Outcome {
        match (client_may_set, preset_states) {
            (false, true) => Outcome::Enforced,
            (false, false) => Outcome::Removed,
            (true, true) => Outcome::Default,
            (true, false) => Outcome::User,
        }
    }
}

/// Who decides a route's reasoning — what a client config should offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningControl {
    /// The client's reasoning choice reaches the model.
    Client,
    /// The preset decides; a client's choice is replaced or removed.
    Gateway,
    /// The model does not reason.
    None,
}

impl ReasoningControl {
    /// One value for an alias served by several targets: the client keeps the
    /// choice only if every target honours it.
    pub fn fold(a: ReasoningControl, b: ReasoningControl) -> ReasoningControl {
        match (a, b) {
            (ReasoningControl::None, ReasoningControl::None) => ReasoningControl::None,
            (ReasoningControl::Client, ReasoningControl::Client) => ReasoningControl::Client,
            _ => ReasoningControl::Gateway,
        }
    }
}

/// A route target's resolved preset, as admin bakes it for an edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Preset {
    /// The preset's name, for the audit ("" for none).
    #[serde(default)]
    pub name: String,
    /// The native partial body (an object; `{}` = states nothing).
    #[serde(default = "empty_object")]
    pub settings: Value,
    pub posture: ClientPosture,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

impl Default for Preset {
    fn default() -> Self {
        Preset::passthrough()
    }
}

/// Why a preset could not be applied: the request is refused rather than sent
/// without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyError;

impl Preset {
    /// No preset: every parameter is the client's and nothing is stated. A BYOK
    /// pass-through target, and a model without a preset row, carry this.
    pub fn passthrough() -> Preset {
        Preset { name: String::new(), settings: empty_object(), posture: ClientPosture::All }
    }

    /// The preset as admin bakes it for an edge: `posture` is `None` when the
    /// target has no preset row (passthrough). An unknown posture refuses the
    /// client everything, and an unknown parameter name grants nothing — a
    /// newer admin's preset is applied stricter, never looser.
    pub fn from_parts(name: Option<&str>, settings: Value, posture: Option<&str>, client_params: &[String]) -> Preset {
        let Some(posture) = posture else { return Preset::passthrough() };
        let posture = match posture {
            "all" => ClientPosture::All,
            "listed" => ClientPosture::Listed {
                knobs: client_params.iter().filter_map(|n| Knob::from_name(n)).collect(),
            },
            _ => ClientPosture::Enforced,
        };
        let settings = if settings.is_object() { settings } else { empty_object() };
        Preset { name: name.unwrap_or_default().to_string(), settings, posture }
    }

    /// True when applying would change nothing on any request.
    pub fn is_passthrough(&self) -> bool {
        self.posture == ClientPosture::All && self.settings.as_object().is_none_or(Map::is_empty)
    }

    /// The preset's fields of `knob` on `api`, as `(field, value)`.
    pub fn stated(&self, knob: Knob, api: ApiVersion) -> Vec<(Field, Value)> {
        knob.fields(api)
            .iter()
            .filter_map(|fl| get(&self.settings, fl.path).map(|v| (*fl, v.clone())))
            .collect()
    }

    /// What `knob` becomes on `api`.
    pub fn outcome(&self, knob: Knob, api: ApiVersion) -> Outcome {
        Outcome::of(self.posture.allows(knob), !self.stated(knob, api).is_empty())
    }

    /// What `knob` became when the apply turned `sent` into `applied`, for a
    /// model that does (`model_reasons`) or does not reason: the stated values
    /// the apply used ([`Self::effective_stated`]), and `Removed` wherever the
    /// client sent the parameter or the preset stated it and nothing of it is
    /// left on the request (a give-way took it, whoever set it).
    pub fn outcome_on(&self, knob: Knob, api: ApiVersion, model_reasons: bool, sent: &Value, applied: &Value) -> Outcome {
        let (stated, _) = self.effective_stated(knob, api, model_reasons, applied);
        let present = |body: &Value| knob.fields(api).iter().any(|f| get(body, f.path).is_some_and(|v| !v.is_null()));
        if !present(applied) && (present(sent) || !stated.is_empty()) {
            return Outcome::Removed;
        }
        Outcome::of(self.posture.allows(knob), !stated.is_empty())
    }

    /// The preset's fields of `knob` the apply writes on `body`, and why the
    /// stated ones are withheld when they are: reasoning and its display are
    /// never written to a model that does not reason, and a display never
    /// beside reasoning that is off, whoever turned it off (`Knob::ALL`
    /// settles reasoning first). The ONE place this is decided: the apply and
    /// the console's preview read it.
    fn effective_stated(&self, knob: Knob, api: ApiVersion, model_reasons: bool, body: &Value) -> (Vec<(Field, Value)>, Option<&'static str>) {
        let stated = self.stated(knob, api);
        if stated.is_empty() {
            return (stated, None);
        }
        if matches!(knob, Knob::Reasoning | Knob::ReasoningDisplay) && !model_reasons {
            return (Vec::new(), Some("not written: the model does not reason"));
        }
        if knob == Knob::ReasoningDisplay && reasoning_is_off(body, api) {
            return (Vec::new(), Some("not written: reasoning is off"));
        }
        // Anthropic's display lives on the thinking object, which needs its
        // type: with no thinking on the request there is nothing to display.
        if knob == Knob::ReasoningDisplay
            && api == ApiVersion::AnthropicMessages
            && get(body, &["thinking", "type"]).is_none()
        {
            return (Vec::new(), Some("not written: the request has no thinking to display"));
        }
        (stated, None)
    }

    /// Who decides reasoning on a target of protocol `api` whose model does
    /// (`model_reasons`) or does not reason. A pass-through target is the
    /// client's.
    pub fn reasoning_control(&self, api: ApiVersion, model_reasons: bool) -> ReasoningControl {
        if !model_reasons {
            return ReasoningControl::None;
        }
        match self.outcome(Knob::Reasoning, api) {
            Outcome::Default | Outcome::User => ReasoningControl::Client,
            Outcome::Enforced | Outcome::Removed => ReasoningControl::Gateway,
        }
    }

    /// The output cap the preset enforces on `api`, if any: the per-call
    /// ceiling a client config should advertise. A cap the client may change
    /// is a default, not a ceiling.
    pub fn enforced_max_output(&self, api: ApiVersion) -> Option<i64> {
        if self.outcome(Knob::MaxOutput, api) != Outcome::Enforced {
            return None;
        }
        self.stated(Knob::MaxOutput, api).iter().find_map(|(_, v)| v.as_i64().filter(|&n| n > 0))
    }

    /// Apply the preset to `body`, the request already in `api` (the target's
    /// protocol). `sent` is what the CLIENT sent ([`knobs_sent`] on its own
    /// request, in its own protocol): a field the translator wrote is not the
    /// client's, so a default still replaces it. `model_reasons` is the
    /// target's reasoning gate: reasoning (and its display) the model would
    /// refuse is never written. Returns one block per change.
    pub fn apply(&self, body: &mut Value, api: ApiVersion, model_reasons: bool, sent: &BTreeSet<Knob>) -> Vec<InjectionBlock> {
        let mut out = Applied { name: &self.name, blocks: Vec::new() };
        if self.is_passthrough() || !body.is_object() {
            return out.blocks;
        }
        // What the preset itself put on the request, per parameter — the
        // coherence step settles these against the rest of the request.
        let mut from_preset: Vec<Knob> = Vec::new();
        for knob in Knob::ALL {
            let fields = knob.fields(api);
            if fields.is_empty() {
                continue;
            }
            let (stated, withheld) = self.effective_stated(knob, api, model_reasons, body);
            if let Some(why) = withheld {
                out.push(knob, "—", "removed", "give_way", why);
            }
            match Outcome::of(self.posture.allows(knob), !stated.is_empty()) {
                Outcome::Enforced => {
                    out.remove_group(body, knob, fields, &stated);
                    if out.write_group(body, knob, &stated, "enforced") {
                        from_preset.push(knob);
                    }
                }
                Outcome::Removed => out.remove_group(body, knob, fields, &[]),
                Outcome::Default if !sent.contains(&knob) => {
                    out.remove_group(body, knob, fields, &stated);
                    if out.write_group(body, knob, &stated, "default") {
                        from_preset.push(knob);
                    }
                }
                Outcome::Default | Outcome::User => {}
            }
        }
        // A reasoning setting that turns reasoning off leaves nothing to show.
        if from_preset.contains(&Knob::Reasoning) && reasoning_is_off(body, api) {
            out.remove_group(body, Knob::ReasoningDisplay, Knob::ReasoningDisplay.fields(api), &[]);
        }
        // Vendor fields the preset states outside every parameter.
        let extras = self.extras(api);
        merge_object_into(body, &extras, "", &mut out);
        coherence(body, api, &from_preset, &mut out);
        out.blocks
    }

    /// The preset's settings minus every parameter field of `api`.
    fn extras(&self, api: ApiVersion) -> Map<String, Value> {
        let mut rest = self.settings.clone();
        for knob in Knob::ALL {
            for fl in knob.fields(api) {
                remove(&mut rest, fl.path);
            }
        }
        match rest {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }
}

/// [`Preset::apply`] on a serialised body: the bytes to forward and the
/// blocks, or [`ApplyError`] when the body is not a JSON object — a request the
/// preset cannot be applied to is refused, never forwarded without it.
pub fn apply_to_bytes(
    preset: &Preset,
    body: &[u8],
    api: ApiVersion,
    model_reasons: bool,
    sent: &BTreeSet<Knob>,
) -> Result<(bytes::Bytes, Vec<InjectionBlock>), ApplyError> {
    let mut v: Value = serde_json::from_slice(body).map_err(|_| ApplyError)?;
    if !v.is_object() {
        return Err(ApplyError);
    }
    let blocks = preset.apply(&mut v, api, model_reasons, sent);
    let out = serde_json::to_vec(&v).map_err(|_| ApplyError)?;
    Ok((bytes::Bytes::from(out), blocks))
}

/// The parameters a client request in protocol `api` sets — read from the
/// request as the client sent it, before any translation. Only the top-level
/// members a parameter lives under are parsed; a `null` member is not set (the
/// translator drops it), and a body that is not a JSON object sets none.
pub fn knobs_sent(body: &[u8], api: ApiVersion) -> BTreeSet<Knob> {
    let Ok(top) = serde_json::from_slice::<BTreeMap<String, &serde_json::value::RawValue>>(body) else {
        return BTreeSet::new();
    };
    let mut parsed: BTreeMap<&str, Option<Value>> = BTreeMap::new();
    let mut sent = BTreeSet::new();
    for knob in Knob::ALL {
        let present = knob.fields(api).iter().any(|fl| {
            let Some((head, rest)) = fl.path.split_first() else { return false };
            let Some(raw) = top.get(*head) else { return false };
            if rest.is_empty() {
                return raw.get().trim() != "null";
            }
            let v = parsed.entry(head).or_insert_with(|| serde_json::from_str(raw.get()).ok());
            v.as_ref().is_some_and(|v| get(v, rest).is_some_and(|x| !x.is_null()))
        });
        if present {
            sent.insert(knob);
        }
    }
    sent
}

/// The parameters a request already parsed in protocol `api` sets.
pub fn knobs_in(body: &Value, api: ApiVersion) -> BTreeSet<Knob> {
    Knob::ALL
        .into_iter()
        .filter(|k| k.fields(api).iter().any(|fl| get(body, fl.path).is_some_and(|v| !v.is_null())))
        .collect()
}

/// The blocks of one apply.
struct Applied<'a> {
    name: &'a str,
    blocks: Vec<InjectionBlock>,
}

impl Applied<'_> {
    fn push(&mut self, knob: Knob, from: &str, to: &str, action: &str, why: &str) {
        let preset = if self.name.is_empty() { String::new() } else { format!("preset {}: ", self.name) };
        self.blocks.push(InjectionBlock {
            transform: "preset".to_string(),
            scope: "params".to_string(),
            field: knob.as_str().to_string(),
            action: action.to_string(),
            content: format!("{preset}{from} → {to} ({why})"),
        });
    }

    fn push_field(&mut self, field: &str, from: &str, to: &str, action: &str, why: &str) {
        let preset = if self.name.is_empty() { String::new() } else { format!("preset {}: ", self.name) };
        self.blocks.push(InjectionBlock {
            transform: "preset".to_string(),
            scope: "params".to_string(),
            field: field.to_string(),
            action: action.to_string(),
            content: format!("{preset}{from} → {to} ({why})"),
        });
    }

    /// Remove every field of the group the client sent, except the fields
    /// the preset states (the write that follows replaces those, recording the
    /// client's value it replaces).
    fn remove_group(&mut self, body: &mut Value, knob: Knob, fields: &[Field], stated: &[(Field, Value)]) {
        for fl in fields {
            if stated.iter().any(|(k, _)| k.path == fl.path) {
                continue;
            }
            let Some(sent) = get(body, fl.path).cloned() else { continue };
            remove(body, fl.path);
            self.push_field(&format!("{} ({})", knob.as_str(), fl.dotted()), &summarize(&sent), "removed", "remove", "not the client's to set");
        }
    }

    /// Write the preset's fields of the group; true when one changed the body
    /// (a value equal to the client's is the client's, not the preset's).
    fn write_group(&mut self, body: &mut Value, knob: Knob, stated: &[(Field, Value)], why: &str) -> bool {
        let mut changed = false;
        for (fl, v) in stated {
            let before = get(body, fl.path).cloned();
            if before.as_ref() == Some(v) {
                continue;
            }
            changed = true;
            set(body, fl.path, v.clone());
            let action = if why == "default" { "default" } else if before.is_some() { "replace" } else { "create" };
            let from = before.as_ref().map_or_else(|| "(unset)".to_string(), summarize);
            self.push_field(&format!("{} ({})", knob.as_str(), fl.dotted()), &from, &summarize(v), action, why);
        }
        changed
    }
}

/// True when the request's reasoning, as it now stands, is off.
fn reasoning_is_off(body: &Value, api: ApiVersion) -> bool {
    match api {
        ApiVersion::AnthropicMessages => get(body, &["thinking", "type"]) == Some(&Value::from("disabled")),
        ApiVersion::ChatCompletions => get(body, &["reasoning_effort"]) == Some(&Value::from("none")),
        ApiVersion::Responses => get(body, &["reasoning", "effort"]) == Some(&Value::from("none")),
        ApiVersion::GoogleGemini => {
            get(body, &["generationConfig", "thinkingConfig", "thinkingBudget"]).and_then(Value::as_i64) == Some(0)
        }
    }
}

/// Settle what the preset's parameters make impossible beside the rest of the
/// request, on the protocol that refuses the combination (Anthropic), by the
/// translator's own rules (`DomainRequest::anthropic_reasoning_plan`). Only a
/// conflict the preset took part in is settled — the client's own combination
/// is the client's — and every settlement is named in a block:
///
/// - the preset's manual thinking where the request cannot take it: a forced
///   tool choice (manual thinking accepts only `auto`/`none`; adaptive accepts a
///   forced choice), or a continued turn its model did not seal
///   (`DomainRequest::final_assistant_turn_is_sealed` — a tool loop whose turn
///   opened without thinking, including one where an earlier request of the
///   turn gave the thinking up): the thinking gives way;
/// - thinking beside sampling, either from the preset: `temperature` other
///   than 1, `top_p` outside 0.95–1 and any `top_k` give way;
/// - a manual budget over half the output cap, either from the preset: the
///   budget is lowered to half the cap, or thinking gives way under 2 × 1024
///   (an output cap is never raised for a reasoning budget);
/// - a thinking object left without its type: what is left of it goes.
fn coherence(body: &mut Value, api: ApiVersion, from_preset: &[Knob], out: &mut Applied<'_>) {
    if api != ApiVersion::AnthropicMessages {
        return;
    }
    let preset_reasoning = from_preset.contains(&Knob::Reasoning);
    let drop_thinking = |body: &mut Value, out: &mut Applied<'_>, why: &str| {
        for fl in Knob::Reasoning.fields(api) {
            if fl.path[0] == "thinking" {
                remove(body, fl.path);
            }
        }
        out.push(Knob::Reasoning, "enabled", "removed", "give_way", why);
    };
    if preset_reasoning && thinking_kind(body).as_deref() == Some("enabled") {
        let forced_tool =
            matches!(get(body, &["tool_choice", "type"]).and_then(Value::as_str), Some("any" | "tool"));
        if forced_tool {
            drop_thinking(body, out, "the request forces a tool, which manual thinking does not allow");
        } else if !continued_turn_is_sealed(body) {
            drop_thinking(body, out, "the turn this request continues opened without thinking, which manual thinking refuses");
        }
    }
    // The budget first: where it leaves no room, thinking goes, and the
    // sampling beside it then stands (as in the translator's plan).
    if thinking_kind(body).as_deref() == Some("enabled") && (preset_reasoning || from_preset.contains(&Knob::MaxOutput)) {
        let budget = get(body, &["thinking", "budget_tokens"]).and_then(Value::as_i64);
        let cap = get(body, &["max_tokens"]).and_then(Value::as_i64);
        if let (Some(budget), Some(cap)) = (budget, cap)
            && budget > cap / 2
        {
            if cap / 2 >= 1024 {
                set(body, &["thinking", "budget_tokens"], Value::from(cap / 2));
                out.push(Knob::Reasoning, &budget.to_string(), &(cap / 2).to_string(), "give_way", "the thinking budget may take at most half of max_tokens");
            } else {
                drop_thinking(body, out, "max_tokens leaves no room for the minimum thinking budget beside the answer");
            }
        }
    }
    let thinking_on = matches!(thinking_kind(body).as_deref(), Some("enabled" | "adaptive"));
    const SAMPLING: [Knob; 3] = [Knob::Temperature, Knob::TopP, Knob::TopK];
    if thinking_on && (preset_reasoning || SAMPLING.iter().any(|k| from_preset.contains(k))) {
        let refused = |knob: Knob, v: &Value| match knob {
            Knob::Temperature => v.as_f64() != Some(1.0),
            Knob::TopP => !v.as_f64().is_some_and(|p| (0.95..=1.0).contains(&p)),
            _ => true,
        };
        for knob in SAMPLING {
            for fl in knob.fields(api) {
                if let Some(v) = get(body, fl.path).cloned()
                    && refused(knob, &v)
                {
                    remove(body, fl.path);
                    out.push_field(&format!("{} ({})", knob.as_str(), fl.dotted()), &summarize(&v), "removed", "give_way", "refused beside thinking");
                }
            }
        }
    }
    // Anthropic refuses a thinking object without its type: what is left of
    // it (a display, a budget) goes.
    if get(body, &["thinking"]).is_some() && get(body, &["thinking", "type"]).is_none() {
        out.remove_group(body, Knob::ReasoningDisplay, Knob::ReasoningDisplay.fields(api), &[]);
        let budget: Vec<Field> =
            Knob::Reasoning.fields(api).iter().filter(|f| f.path == ["thinking", "budget_tokens"]).copied().collect();
        out.remove_group(body, Knob::Reasoning, &budget, &[]);
    }
}

fn thinking_kind(body: &Value) -> Option<String> {
    get(body, &["thinking", "type"]).and_then(Value::as_str).map(str::to_string)
}

/// Whether the assistant turn an Anthropic request continues opens with
/// thinking its model sealed — the translator's own predicate, read over the
/// body as it will be sent. A body that does not read as a Messages request
/// is taken as unsealed: manual thinking is then left out, never risked.
fn continued_turn_is_sealed(body: &Value) -> bool {
    // No conversation (the console's preview sample): nothing is continued.
    if get(body, &["messages"]).is_none() {
        return true;
    }
    serde_json::from_value::<crate::api::messages::MessagesRequest>(body.clone())
        .is_ok_and(|req| crate::api::domain_request::DomainRequest::from_anthropic(&req).final_assistant_turn_is_sealed())
}

/// Deep-merge the preset's vendor extras: objects recurse, anything else is
/// overwritten.
fn merge_object_into(body: &mut Value, overlay: &Map<String, Value>, prefix: &str, out: &mut Applied<'_>) {
    let Value::Object(base) = body else { return };
    for (key, ov) in overlay {
        let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
        match base.get_mut(key) {
            Some(bv) if bv.is_object() && ov.is_object() => {
                if let Value::Object(oo) = ov {
                    merge_object_into(bv, oo, &path, out);
                }
            }
            Some(bv) => {
                if bv != ov {
                    out.push_field(&path, &summarize(bv), &summarize(ov), "replace", "vendor field");
                    *bv = ov.clone();
                }
            }
            None => {
                if ov.as_object().is_some_and(Map::is_empty) {
                    continue;
                }
                out.push_field(&path, "(unset)", &summarize(ov), "create", "vendor field");
                base.insert(key.clone(), ov.clone());
            }
        }
    }
}

/// The value at `path`, if every level is an object holding the next key.
pub fn get<'v>(v: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(v, |cur, seg| cur.as_object()?.get(*seg))
}

/// Write `value` at `path`, creating missing object levels. A level that is
/// not an object is replaced by one.
pub fn set(v: &mut Value, path: &[&str], value: Value) {
    let Some((last, parents)) = path.split_last() else { return };
    let mut cur = v;
    for seg in parents {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let Value::Object(m) = cur else { return };
        cur = m.entry((*seg).to_string()).or_insert_with(|| Value::Object(Map::new()));
    }
    if !cur.is_object() {
        *cur = Value::Object(Map::new());
    }
    if let Value::Object(m) = cur {
        m.insert((*last).to_string(), value);
    }
}

/// Remove the field at `path`, then every parent object the removal left
/// empty.
pub fn remove(v: &mut Value, path: &[&str]) {
    fn go(v: &mut Value, path: &[&str]) {
        let Some((first, rest)) = path.split_first() else { return };
        let Value::Object(m) = v else { return };
        if rest.is_empty() {
            m.remove(*first);
            return;
        }
        if let Some(child) = m.get_mut(*first) {
            go(child, rest);
            if child.as_object().is_some_and(Map::is_empty) {
                m.remove(*first);
            }
        }
    }
    go(v, path);
}

/// Compact, length-bounded rendering of a JSON value for an audit block.
fn summarize(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if s.len() > 120 {
        let cut = s.floor_char_boundary(120);
        format!("{}…", &s[..cut])
    } else {
        s
    }
}

#[cfg(test)]
#[path = "preset_tests.rs"]
mod tests;
