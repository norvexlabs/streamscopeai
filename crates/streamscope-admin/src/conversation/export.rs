//! Session export — what a session may leave the gateway with: its redaction.
//!
//! The document itself is written by [`super::otlp`], from what this module
//! made of the session and from nothing else.
//!
//! What is exported is the replay a reader already sees: the session's header as
//! its conversation states it, its [`ConversationEvent`]s exactly as
//! [`super::build_events`] emits them, and the same for each session linked
//! to it (its sub-agents, its continuation). It is built by the session-export
//! routes, session by session through one [`ExportRedactor`] — a pure walk over
//! the finished replay; replay-building code is not touched.
//!
//! Redaction is two mechanisms, each where it cannot miss a field:
//!
//! - **The typed walk** classifies what `metadata` removes and who is
//!   pseudonymised. Every field is classified where it is destructured below,
//!   without `..`, so a field added to an event variant, to [`TurnMetadata`],
//!   to the header or to a request shape does not compile until it is:
//!   **content** (what was said or done — message text, thinking, tool names,
//!   arguments and results, guardrail findings, citations, error details,
//!   request parameters a client wrote) is emptied at `metadata`; an
//!   **identity** (user email, workspace and key names, end user, client IP,
//!   groups, an agent call's caller) is pseudonymised below `full`;
//!   **metadata** (the gateway's own vocabulary) is kept; **raw** (an event's
//!   client-wire shape) is kept at `full` only.
//! - **The generic passes** run over the whole finished document as JSON,
//!   whatever field holds what: [`sanitize`], at every level, masks every
//!   secret-named key and names every media payload by its hash and size —
//!   through a JSON document held in a string too; below `full`, every
//!   credential span ([`find_credentials`], the tool-policy detector's token
//!   shapes) in every string becomes `<CREDENTIAL_n>`. Personal data in the
//!   text is masked only for a destination ([`super::pii_mask`]): a file keeps
//!   it.
//!
//! [`find_credentials`]: streamscope_core::config::tool_rules_detectors::find_credentials
//!
//! The key prefix is not part of the header at all.
//!
//! **Pseudonyms** come from one in-memory map per export, value → `<KIND_n>`,
//! keyed by the value alone and numbered per kind in order of first
//! appearance: the same value reads the same everywhere in one export, as
//! whatever it was first seen as, and nothing links two exports. The map is
//! never stored. For a destination the number is a keyed hash
//! ([`ExportRedactor::for_destination`]).

use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use streamscope_core::api::domain_request::{DomainMediaCall, DomainMediaParams, DomainRequestMeta};
use streamscope_core::audit::AuditBadge;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ConversationEvent, InterceptionInfo, ToolCallBlock, TurnMetadata};
use crate::routes::audit::{ConversationResponse, ConversationSummary, LinkedCounts, SessionLink, SessionLinkKind, TurnParams};



/// The most a serialised export may weigh, linked sessions included. Over it
/// the export is refused (`session_export_too_large`), never truncated. A
/// constant, not a setting: it bounds what one admin-api request holds in
/// memory (the document is built whole, as the conversation endpoint builds
/// its answer).
pub const SESSION_EXPORT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// How deep the linked-session walk goes (a sub-agent's sub-agent is depth 2).
pub const SESSION_EXPORT_MAX_LINK_DEPTH: usize = 8;

/// The most linked sessions one export carries — the `/linked` graph's own
/// bound on one read.
pub const SESSION_EXPORT_MAX_LINKED: usize = crate::routes::audit::LINKED_SESSIONS_MAX_LIMIT as usize;

/// How much of a session an export carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportLevel {
    /// Everything the reader can read in replay (the console adds each
    /// event's client-wire shape, `raw`).
    Full,
    /// Identities (users, workspaces, keys, end users) and credentials found
    /// in the text replaced with stable per-export pseudonyms (`<USER_1>`,
    /// `<CREDENTIAL_1>`), and no raw wire view. Personal data in the text is
    /// kept: not anonymised.
    #[default]
    Redacted,
    /// No content at all: structure, timing, tokens, cost, models, statuses
    /// and badges; identities pseudonymised.
    Metadata,
}

impl ExportLevel {
    /// How much it lets out, to compare two.
    pub fn rank(self) -> u8 {
        match self {
            ExportLevel::Metadata => 0,
            ExportLevel::Redacted => 1,
            ExportLevel::Full => 2,
        }
    }

    /// As the API spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            ExportLevel::Full => "full",
            ExportLevel::Redacted => "redacted",
            ExportLevel::Metadata => "metadata",
        }
    }
}

/// `?level=` of the export routes. Absent = `redacted`, the safe default; an
/// unknown value is a 400.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionExportQuery {
    pub level: Option<ExportLevel>,
}

/// A session's header as its conversation states it.
#[derive(Serialize)]
pub struct SessionExportHeader {
    pub session_id: Uuid,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    /// The end client's address an Inline AI key relayed — gateway-asserted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// The end user an Inline AI key relayed — gateway-asserted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_user: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub end_user_groups: Vec<String>,
    pub summary: ConversationSummary,
    /// The most serious thing found in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<crate::routes::audit::Found>,
    /// What an administrator flagged it as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<crate::routes::session_flag::SessionFlag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_expert_axis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<LinkedCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_session_id: Option<Uuid>,
    /// Each turn's request parameters.
    pub turn_params: Vec<TurnParams>,
}

impl SessionExportHeader {
    /// The header of `conv`, and its events. The key prefix is left out: it
    /// is key material, exported at no level.
    pub fn from_conversation(conv: ConversationResponse) -> (Self, Vec<ConversationEvent>) {
        let ConversationResponse {
            session_id,
            model,
            user_id: _,
            user_email,
            summary,
            format: _,
            events,
            raw_turns: _,
            unanswered_left_out: _,
            gaps: _,
            finding,
            finding_request_id: _,
            flag,
            alert_level,
            alert_expert_axis,
            alert_note,
            link,
            links,
            client_session_id,
            run: _,
            badge_codes: _,
            key_name,
            key_prefix: _,
            workspace_name,
            client_ip,
            end_user,
            end_user_groups,
            turn_params,
        } = conv;
        (
            Self {
                session_id,
                model,
                user_email,
                workspace_name,
                key_name,
                client_ip,
                end_user,
                end_user_groups,
                summary,
                finding,
                flag,
                alert_level,
                alert_expert_axis,
                alert_note,
                link,
                links,
                client_session_id,
                turn_params,
            },
            events.unwrap_or_default(),
        )
    }
}

/// One export's redaction, session by session as the export reads them: each
/// session leaves [`ExportRedactor::session`] as the JSON the document will
/// carry — the level's removals applied, identities pseudonymised, secrets
/// masked and media bytes named ([`sanitize`]), credentials replaced below
/// `full` — so what an export holds and measures is what it sends. One
/// pseudonym map runs across the export's sessions.
pub struct ExportRedactor {
    redactor: Redactor,
    /// The destination's key, where personal data found in the text is masked
    /// too ([`super::pii_mask`]).
    mask_pii: Option<[u8; 32]>,
}

/// One session as the document carries it.
pub struct RedactedSession {
    pub session: Value,
    pub events: Value,
}

impl RedactedSession {
    /// What the session weighs in the document, serialised.
    pub fn json_bytes(&self) -> usize {
        json_len(&self.session) + json_len(&self.events)
    }
}

impl ExportRedactor {
    pub fn new(level: ExportLevel) -> Self {
        Self { redactor: Redactor::new(level), mask_pii: None }
    }

    /// The redactor of a session sent to a destination, which is told the
    /// workspace by name — the organisation's own, and what it files sessions
    /// by: below `full`, the
    /// personal data found in the text is masked as well, and a pseudonym is
    /// the value's keyed hash — `key` is the destination's — so a value reads
    /// the same in every session sent there, and nothing links two
    /// destinations.
    pub fn for_destination(level: ExportLevel, key: [u8; 32]) -> Self {
        let mut redactor = Redactor::new(level);
        redactor.key = Some(key);
        Self { redactor, mask_pii: (level != ExportLevel::Full).then_some(key) }
    }

    /// `header` and `events` redacted for the document. Pure but for the
    /// export's pseudonym map.
    pub fn session(&mut self, mut header: SessionExportHeader, mut events: Vec<ConversationEvent>) -> serde_json::Result<RedactedSession> {
        let r = &mut self.redactor;
        r.header(&mut header);
        r.events(&mut events);
        let mut session = serde_json::to_value(&header)?;
        drop(header);
        let mut events_json = serde_json::to_value(&events)?;
        drop(events);
        for v in [&mut session, &mut events_json] {
            sanitize(v);
            if r.level != ExportLevel::Full {
                r.credentials_everywhere(v);
            }
            if let Some(key) = &self.mask_pii {
                super::pii_mask::mask(v, key);
            }
        }
        Ok(RedactedSession { session, events: events_json })
    }
}

/// One linked session as the document carries it.
pub struct RedactedLinked {
    pub kind: SessionLinkKind,
    pub parent_session_id: Uuid,
    /// The level it was redacted at.
    pub level: ExportLevel,
    /// What every span of it also says.
    pub about: Vec<(&'static str, String)>,
    pub session: RedactedSession,
}

/// The serialised length of `value`, counted without keeping the bytes.
fn json_len(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // A `Value` always serialises.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

// ---------------------------------------------------------------------------
// The typed walk: what `metadata` removes, and who is pseudonymised
// ---------------------------------------------------------------------------

/// Pseudonym kinds of identity fields.
const USER: &str = "USER";
const WORKSPACE: &str = "WORKSPACE";
const KEY: &str = "KEY";
const CLIENT_IP: &str = "CLIENT_IP";
const END_USER: &str = "END_USER";
const GROUP: &str = "GROUP";
/// The request parameters naming the client's end user (OpenAI's `user` and
/// `safety_identifier`), pseudonymised as an [`END_USER`]; Anthropic's is
/// `metadata.user_id`.
const END_USER_PARAMS: &[&str] = &["user", "safety_identifier"];
/// The pseudonym kind of a credential span.
const CREDENTIAL: &str = "CREDENTIAL";

/// `<KIND_hash>`: what `value` reads as to the holder of `key`'s destination.
/// An HMAC-SHA256, cut short: enough to tell people apart, and no one without
/// the key can check a guess against it.
pub(crate) fn keyed_pseudonym(key: &[u8; 32], kind: &str, value: &str) -> String {
    let mac = hmac_sha256(key, &[value.as_bytes()]);
    format!("<{kind}_{}>", &hex::encode(mac)[..12])
}

/// HMAC-SHA256 of `parts`, one after the other.
pub(crate) fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    parts.iter().for_each(|p| mac.update(p));
    mac.finalize().into_bytes().into()
}

/// One export's redaction state: its level and its pseudonym map.
struct Redactor {
    level: ExportLevel,
    /// Value → pseudonym, the first kind it was seen as naming it: a value
    /// reads the same everywhere in the export.
    names: HashMap<String, String>,
    /// How many pseudonyms each kind has handed out.
    counts: HashMap<&'static str, usize>,
    /// Pseudonyms are keyed hashes instead of numbers.
    key: Option<[u8; 32]>,
}

impl Redactor {
    fn new(level: ExportLevel) -> Self {
        Self { level, names: HashMap::new(), counts: HashMap::new(), key: None }
    }

    /// The pseudonym of `value`, minted as a `kind` on its first appearance.
    fn pseudonym(&mut self, kind: &'static str, value: &str) -> String {
        if let Some(name) = self.names.get(value) {
            return name.clone();
        }
        let name = match &self.key {
            Some(key) => keyed_pseudonym(key, kind, value),
            None => {
                let n = self.counts.entry(kind).or_insert(0);
                *n += 1;
                format!("<{kind}_{n}>")
            }
        };
        self.names.insert(value.to_string(), name.clone());
        name
    }

    // --- by class -----------------------------------------------------------

    /// A content string: emptied at `metadata`.
    fn text(&mut self, s: &mut String) {
        if self.level == ExportLevel::Metadata {
            s.clear();
        }
    }

    fn opt_text(&mut self, s: &mut Option<String>) {
        if self.level == ExportLevel::Metadata {
            *s = None;
        }
    }

    /// Content of any other shape: removed at `metadata`.
    fn content<T>(&mut self, v: &mut Vec<T>) {
        if self.level == ExportLevel::Metadata {
            v.clear();
        }
    }

    fn content_opt<T>(&mut self, v: &mut Option<T>) {
        if self.level == ExportLevel::Metadata {
            *v = None;
        }
    }

    /// A tool call's arguments: an empty object at `metadata`, the shape the
    /// event's schema declares.
    fn value(&mut self, v: &mut Value) {
        if self.level == ExportLevel::Metadata {
            *v = Value::Object(serde_json::Map::new());
        }
    }

    fn value_map(&mut self, m: &mut BTreeMap<String, Value>) {
        if self.level == ExportLevel::Metadata {
            m.clear();
        }
    }

    /// A raw client-wire shape: `full` only.
    fn raw(&mut self, v: &mut Option<Value>) {
        if self.level != ExportLevel::Full {
            *v = None;
        }
    }

    /// An identity value: pseudonymised below `full`.
    fn identity(&mut self, kind: &'static str, s: &mut Option<String>) {
        if self.level == ExportLevel::Full {
            return;
        }
        if let Some(v) = s {
            *v = self.pseudonym(kind, v);
        }
    }

    /// A workspace's name: pseudonymised below `full`, but for a destination.
    fn workspace(&mut self, name: &mut Option<String>) {
        if self.key.is_none() {
            self.identity(WORKSPACE, name);
        }
    }

    /// Badges are metadata, but four of them name tools — text the client's
    /// request defined: the names go at `metadata`, as on the portal's
    /// content-less request list.
    fn badges(&mut self, badges: &mut [AuditBadge]) {
        if self.level == ExportLevel::Metadata {
            crate::routes::portal_view::badges_without_content(badges);
        }
    }

    // --- credentials ---------------------------------------------------------

    /// Every credential span in every string of the finished document replaced
    /// by its pseudonym — inside a JSON document held in a string too (a tool
    /// result, a call's arguments), read parsed so an escape (`\n`) before a
    /// token does not hide it, and re-serialised only when something in it
    /// changed. Whether anything changed.
    fn credentials_everywhere(&mut self, v: &mut Value) -> bool {
        use streamscope_core::config::tool_rules_detectors::find_credentials;
        match v {
            Value::String(s) => {
                let t = s.trim_start();
                if (t.starts_with('{') || t.starts_with('['))
                    && let Ok(mut parsed) = serde_json::from_str::<Value>(s)
                {
                    if !self.credentials_everywhere(&mut parsed) {
                        return false;
                    }
                    if let Ok(text) = serde_json::to_string(&parsed) {
                        *s = text;
                        return true;
                    }
                }
                let spans = find_credentials(s);
                if spans.is_empty() {
                    return false;
                }
                *s = self.replace_spans(s, &spans);
                true
            }
            Value::Array(items) => items.iter_mut().fold(false, |changed, i| self.credentials_everywhere(i) | changed),
            Value::Object(map) => {
                // A credential used as a key (a map of tokens) is one too.
                let keyed = map.keys().any(|k| !find_credentials(k).is_empty());
                if keyed {
                    let entries = std::mem::take(map);
                    for (k, v) in entries {
                        let spans = find_credentials(&k);
                        let k = if spans.is_empty() { k } else { self.replace_spans(&k, &spans) };
                        map.insert(k, v);
                    }
                }
                map.values_mut().fold(keyed, |changed, i| self.credentials_everywhere(i) | changed)
            }
            _ => false,
        }
    }

    /// `text` with each of `spans` (sorted, disjoint) replaced by its
    /// credential pseudonym.
    fn replace_spans(&mut self, text: &str, spans: &[std::ops::Range<usize>]) -> String {
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for range in spans {
            out.push_str(&text[at..range.start]);
            let name = self.pseudonym(CREDENTIAL, &text[range.clone()]);
            out.push_str(&name);
            at = range.end;
        }
        out.push_str(&text[at..]);
        out
    }

    // --- by type ------------------------------------------------------------

    fn header(&mut self, h: &mut SessionExportHeader) {
        let SessionExportHeader {
            session_id: _,
            model: _,
            user_email,
            workspace_name,
            key_name,
            client_ip,
            end_user,
            end_user_groups,
            summary,
            finding: _,
            flag,
            alert_level: _,
            alert_expert_axis: _,
            alert_note,
            link,
            links,
            client_session_id: _,
            turn_params,
        } = h;
        // Metadata, every field: the totals and the links.
        let ConversationSummary {
            total_turns: _,
            total_tokens: _,
            total_input_tokens: _,
            total_output_tokens: _,
            total_cache_creation_tokens: _,
            total_cache_read_tokens: _,
            total_reasoning_tokens: _,
            spend,
            duration_ms: _,
            started_at: _,
            ended_at: _,
        } = summary;
        spend.iter().for_each(Self::spend);
        link.iter().for_each(|l| {
            let SessionLink { session_id: _, kind: _, evidence: _, spawned_at: _ } = l;
        });
        links.iter().for_each(|l| {
            let LinkedCounts { sub_agents: _, continued_in: _, sub_agent_finding: _ } = l;
        });
        self.identity(USER, user_email);
        self.workspace(workspace_name);
        self.identity(KEY, key_name);
        self.identity(CLIENT_IP, client_ip);
        self.identity(END_USER, end_user);
        if self.level != ExportLevel::Full {
            for g in end_user_groups.iter_mut() {
                *g = self.pseudonym(GROUP, g);
            }
        }
        // An expert's note quotes the conversation, and an administrator's may.
        self.opt_text(alert_note);
        if let Some(flag) = flag {
            self.identity(USER, &mut flag.by);
            self.opt_text(&mut flag.note);
        }
        for tp in turn_params.iter_mut() {
            let TurnParams { turn: _, params, tools_hash: _, protocol: _ } = tp;
            self.request_meta(params);
        }
    }

    fn request_meta(&mut self, m: &mut DomainRequestMeta) {
        let DomainRequestMeta {
            model: _,
            stream: _,
            max_output_tokens: _,
            temperature: _,
            top_p: _,
            stop_sequences,
            reasoning_effort: _,
            reasoning_budget_tokens: _,
            response_format,
            tool_choice,
            store: _,
            metadata,
            tools,
            system_prompt,
            extra,
        } = m;
        // Who the client says its end user is, by the parameter the API names
        // it with: an identity, not text to scan.
        if self.level != ExportLevel::Full {
            for key in END_USER_PARAMS {
                if let Some(Value::String(v)) = extra.get_mut(*key) {
                    *v = self.pseudonym(END_USER, v);
                }
            }
            if let Some(Value::Object(meta)) = metadata
                && let Some(Value::String(v)) = meta.get_mut("user_id")
            {
                *v = self.pseudonym(END_USER, v);
            }
        }
        self.content_opt(stop_sequences);
        self.content_opt(response_format);
        // A forced choice names a tool.
        self.content_opt(tool_choice);
        self.content_opt(metadata);
        self.content_opt(tools);
        self.opt_text(system_prompt);
        self.value_map(extra);
    }

    fn turn_metadata(&mut self, m: &mut Option<TurnMetadata>) {
        let Some(m) = m else { return };
        let TurnMetadata {
            request_id: _,
            tokens_in: _,
            tokens_out: _,
            cache_creation_tokens: _,
            cache_read_tokens: _,
            reasoning_tokens: _,
            latency_ms: _,
            ttft_ms: _,
            spend,
            finish_reason: _,
            badges,
            transform_diff,
            error_category: _,
            status_code: _,
            error_detail,
            model_used: _,
            model_requested: _,
            provider: _,
            upstream_server_name: _,
            workspace_name,
        } = m;
        spend.iter().for_each(Self::spend);
        self.badges(badges);
        // The transform record keeps the original of what it rewrote.
        self.content_opt(transform_diff);
        self.opt_text(error_detail);
        self.workspace(workspace_name);
    }

    /// A charge: metadata, every field.
    fn spend(spend: &crate::routes::SpendTotal) {
        let crate::routes::SpendTotal { currency: _, amount: _ } = spend;
    }

    /// Guardrail findings: content, every field — the target quotes what was
    /// scanned.
    fn guardrails(&mut self, steps: &mut Vec<streamscope_core::proxy::content::GuardrailStepDiff>) {
        for step in steps.iter() {
            let streamscope_core::proxy::content::GuardrailStepDiff {
                tool_use_id: _,
                name: _,
                detector: _,
                expert: _,
                phase: _,
                target: _,
                category: _,
                confidence: _,
                outcome: _,
                level: _,
                error: _,
                entities: _,
                repeat: _,
                call_id: _,
                found_at: _,
            } = step;
        }
        self.content(steps);
    }

    /// An agent's artifacts: content, every field.
    fn artifacts(&mut self, artifacts: &mut Vec<super::A2aArtifactView>) {
        for a in artifacts.iter() {
            let super::A2aArtifactView { artifact_id: _, name: _, description: _, blocks: _ } = a;
        }
        self.content(artifacts);
    }

    /// A policy block's banner: the rule and its administrator's words —
    /// metadata.
    fn blocked(&mut self, b: &mut Option<Box<ToolCallBlock>>) {
        let Some(b) = b else { return };
        let ToolCallBlock { rule_id: _, rule_title: _, reason: _, phase: _, not_applied: _, record: _ } = &mut **b;
    }

    /// A substitution's banner: the rule is metadata; the name the upstream
    /// saw is the client's tool renamed — content, gone at `metadata` like a
    /// tool name in a badge.
    fn intercepted(&mut self, i: &mut Option<Box<InterceptionInfo>>) {
        let Some(i) = i else { return };
        let InterceptionInfo { rule_id: _, rule_title: _, replaced_name, server_type: _ } = &mut **i;
        self.text(replaced_name);
    }

    fn media_call(&mut self, call: &mut DomainMediaCall) {
        let DomainMediaCall { endpoint: _, model: _, input, output, output_structured, job: _, params, output_units: _ } = call;
        self.content(input);
        self.content(output);
        self.content_opt(output_structured);
        let DomainMediaParams { voice: _, format: _, size: _, n: _, language: _, temperature: _, extra } = params;
        self.value_map(extra);
    }

    fn events(&mut self, events: &mut [ConversationEvent]) {
        for ev in events {
            self.event(ev);
        }
    }

    fn event(&mut self, ev: &mut ConversationEvent) {
        match ev {
            ConversationEvent::SystemPrompt { content, turn: _, raw } => {
                self.text(content);
                self.raw(raw);
            }
            ConversationEvent::Message {
                role: _,
                content,
                client_text: _,
                thinking,
                turn: _,
                is_new: _,
                is_from_history: _,
                metadata,
                raw,
                guardrails,
                citations,
            } => {
                self.text(content);
                self.opt_text(thinking);
                self.turn_metadata(metadata);
                self.raw(raw);
                self.guardrails(guardrails);
                self.content(citations);
            }
            ConversationEvent::ToolCall {
                name,
                arguments,
                id: _,
                turn: _,
                is_new: _,
                metadata,
                raw,
                risk_level: _,
                risk_description: _,
                blocked,
                intercepted,
                modifications,
            } => {
                // A tool's name is text the client's request defined.
                self.text(name);
                self.blocked(blocked);
                self.intercepted(intercepted);
                self.value(arguments);
                self.turn_metadata(metadata);
                self.raw(raw);
                self.content_opt(modifications);
            }
            ConversationEvent::ToolResult { tool_call_id: _, content, is_error: _, turn: _, is_new: _, raw, redacted, guardrails } => {
                self.text(content);
                self.raw(raw);
                self.content_opt(redacted);
                self.guardrails(guardrails);
            }
            ConversationEvent::Compaction { turn: _, messages_before: _, messages_after: _, summary, requested: _ } => {
                self.opt_text(summary);
            }
            ConversationEvent::ContextReset { turn: _, message_count: _ } => {}
            ConversationEvent::TimeGap { gap_ms: _, before_turn: _ } => {}
            ConversationEvent::TurnBoundary { turn: _, timestamp: _, metadata } => {
                if let Some(boxed) = metadata.take() {
                    let mut meta = Some(*boxed);
                    self.turn_metadata(&mut meta);
                    *metadata = meta.map(Box::new);
                }
            }
            ConversationEvent::ToolsChanged { turn: _, kind: _, previous_hash: _, current_hash: _ } => {}
            ConversationEvent::Media {
                role: _,
                media_type: _,
                content_type: _,
                data,
                url,
                title,
                context,
                detail: _,
                size_bytes: _,
                turn: _,
                is_new: _,
                content_hash: _,
                blob_type: _,
                request_id: _,
            } => {
                // Bytes are named by `sanitize` at every level; a text
                // document's prose and a URL are content.
                self.opt_text(data);
                self.opt_text(url);
                self.opt_text(title);
                self.opt_text(context);
            }
            ConversationEvent::MediaApiCall { media_call, turn: _, is_new: _, metadata } => {
                self.media_call(media_call);
                self.turn_metadata(metadata);
            }
            ConversationEvent::FrameworkReminder { role: _, label: _, content, turn: _, is_new: _, raw } => {
                self.text(content);
                self.raw(raw);
            }
            ConversationEvent::McpCall {
                request_id: _,
                timestamp: _,
                method: _,
                tool_id,
                prompt_id,
                resource_uri,
                program_request_id: _,
                virtual_server_slug: _,
                upstream_server_name: _,
                status_code: _,
                error_code: _,
                error_message,
                latency_ms: _,
                transform_diff,
                params,
                result,
                blocked,
                guardrails,
                turn: _,
            } => {
                // An upstream's tool, prompt and resource names are its catalog's
                // text, like a client's tool names.
                self.blocked(blocked);
                self.guardrails(guardrails);
                self.opt_text(tool_id);
                self.opt_text(prompt_id);
                self.opt_text(resource_uri);
                self.opt_text(error_message);
                self.content_opt(transform_diff);
                self.content_opt(params);
                self.content_opt(result);
            }
            ConversationEvent::Web {
                request_id: _,
                timestamp: _,
                operation: _,
                surface: _,
                backend: _,
                query,
                result_count: _,
                status_code: _,
                error_category: _,
                error_detail,
                latency_ms: _,
                parent_request_id: _,
                badges,
                guardrails,
                turn: _,
            } => {
                self.opt_text(query);
                self.opt_text(error_detail);
                self.badges(badges);
                self.guardrails(guardrails);
            }
            ConversationEvent::A2aCall {
                request_id: _,
                timestamp: _,
                method: _,
                agent_slug: _,
                agent_name: _,
                caller_label,
                caller_kind: _,
                context_id: _,
                task_id: _,
                task_state: _,
                request_blocks,
                response_blocks,
                artifacts,
                status_code: _,
                error_code: _,
                error_message,
                latency_ms: _,
                blocked,
                guardrails,
                badges,
                turn: _,
            } => {
                self.identity(USER, caller_label);
                self.blocked(blocked);
                self.content(request_blocks);
                self.content(response_blocks);
                self.artifacts(artifacts);
                self.opt_text(error_message);
                self.guardrails(guardrails);
                self.badges(badges);
            }
            // No export reads one. Its message is content, as on an audit row.
            ConversationEvent::UnansweredRequest {
                request_ids: _,
                timestamp: _,
                until: _,
                error_category: _,
                status_code: _,
                error_detail,
                model_requested: _,
                turn: _,
            } => self.opt_text(error_detail),
        }
    }
}

// ---------------------------------------------------------------------------
// The generic pass: secrets and media bytes, wherever they are
// ---------------------------------------------------------------------------

/// The mask a secret-named key's value is replaced with — the audit's.
const SECRET_MASK: &str = "[REDACTED]";

/// Words that make a key name a secret wherever they are in it
/// (`password_hash`, `x-api-key`, `private_key`).
const SECRET_WORDS: &[&str] =
    &["password", "passwd", "passphrase", "secret", "apikey", "privatekey", "credential", "authorization", "cookie", "bearer", "accesskey", "signingkey", "clientkey"];

/// Words that make a key name a secret when it ends with them (`access_token`,
/// `session_key`) — `input_tokens` and `token_count` do not.
const SECRET_SUFFIXES: &[&str] = &["token", "sessionkey"];

/// A key naming a secret, by the export's own rule: lowercased, `-` and `_`
/// dropped, it holds one of [`SECRET_WORDS`] or ends with one of
/// [`SECRET_SUFFIXES`]. A string under such a key is masked, and every string
/// of a list there: a count is a number, and a schema describing a secret
/// (`password: {type: string}`) is an object the pass walks into.
fn is_secret_key(k: &str) -> bool {
    let key: String = k.chars().filter(|c| *c != '-' && *c != '_').flat_map(char::to_lowercase).collect();
    SECRET_WORDS.iter().any(|w| key.contains(w)) || SECRET_SUFFIXES.iter().any(|w| key.ends_with(w))
}

/// The keys an object names a pair's name and its values by — a header
/// list's `{name, value}`, a recorded argument rewrite's
/// `{field, original, effective}`: a pair named like a secret has its values
/// masked.
const PAIR_NAME_KEYS: &[&str] = &["name", "field"];
const PAIR_VALUE_KEYS: &[&str] = &["value", "original", "effective"];

/// The keys a JSON payload names an inline media part's type by (MCP's
/// `mimeType`, a content block's `media_type`).
const MEDIA_TYPE_KEYS: &[&str] = &["mimeType", "mime_type", "media_type"];

/// The key an inline media part carries its bytes under beside its media
/// type (an MCP image or audio part, an Anthropic or Gemini inline part, a
/// content block).
const MEDIA_BYTES_KEY: &str = "data";

/// The keys that hold base64 media bytes whatever stands beside them: an MCP
/// resource's `blob` (its `mimeType` is optional), an Images API answer's
/// `b64_json`, a Chat or Responses file part's `file_data`.
const ALWAYS_MEDIA_KEYS: &[&str] = &["blob", "b64_json", "file_data"];

/// A Responses `image_generation_call` carries its image in `result`.
const IMAGE_GENERATION_CALL: &str = "image_generation_call";

/// What every named media payload begins with — the marker that replaces it
/// in place: `[media <type> sha256:<hex> <n> bytes]`, the type left out when
/// none is known.
const MEDIA_MARKER: &str = "[media ";

/// The keys a payload holds an audio part under, its bytes in `data` beside
/// a `format` and no media type: Chat's `input_audio` part and an assistant
/// message's `audio`.
const AUDIO_PART_KEYS: &[&str] = &["input_audio", "audio"];

/// The media types the parser marks a block with when its `data` is a URL,
/// not bytes. Markers, never media types: the URL is content.
const URL_SENTINELS: &[&str] = &["image/url", "document/url"];

/// Whether a media type is text — a document whose payload is prose, not
/// bytes.
fn is_text_type(media_type: &str) -> bool {
    media_type.starts_with("text/")
}

/// Whether `map` is an inline media part: it names a media type that is
/// neither text nor a URL sentinel, or it is an audio block.
fn is_media_part(map: &serde_json::Map<String, Value>) -> bool {
    let named = MEDIA_TYPE_KEYS.iter().find_map(|k| map.get(*k).and_then(Value::as_str));
    match named {
        Some(t) => !is_text_type(t) && !URL_SENTINELS.contains(&t),
        None => map.get("type").and_then(Value::as_str) == Some("audio"),
    }
}

/// Every secret masked and every media payload named, through the whole of
/// `v` — a JSON document held in a string included, which is re-serialised
/// only when something in it changed. At every level. Whether anything
/// changed.
fn sanitize(v: &mut Value) -> bool {
    match v {
        Value::Object(map) => sanitize_object(map),
        Value::Array(items) => items.iter_mut().fold(false, |changed, i| sanitize(i) | changed),
        Value::String(s) => {
            if let Some((media_type, bytes)) = data_url(s).filter(|(t, _)| !is_text_type(t)) {
                *s = media_marker(Some(&media_type), &bytes);
                return true;
            }
            sanitize_json_string(s)
        }
        _ => false,
    }
}

fn sanitize_object(map: &mut serde_json::Map<String, Value>) -> bool {
    let mut changed = false;
    let media_type = MEDIA_TYPE_KEYS.iter().find_map(|k| map.get(*k).and_then(Value::as_str)).map(str::to_string);
    if is_media_part(map) {
        changed |= name_bytes_in(map, MEDIA_BYTES_KEY, media_type.as_deref());
    }
    for key in ALWAYS_MEDIA_KEYS {
        changed |= name_bytes_in(map, key, media_type.as_deref());
    }
    if map.get("type").and_then(Value::as_str) == Some(IMAGE_GENERATION_CALL) {
        let format = map.get("output_format").and_then(Value::as_str).map(|f| format!("image/{f}"));
        changed |= name_bytes_in(map, "result", format.as_deref());
    }
    for part in AUDIO_PART_KEYS {
        if let Some(Value::Object(audio)) = map.get_mut(*part) {
            let format = audio.get("format").and_then(Value::as_str).map(|f| format!("audio/{f}"));
            changed |= name_bytes_in(audio, MEDIA_BYTES_KEY, format.as_deref());
        }
    }
    let secret_pair = PAIR_NAME_KEYS.iter().any(|k| map.get(*k).and_then(Value::as_str).is_some_and(is_secret_key));
    for (k, val) in map.iter_mut() {
        let secret = is_secret_key(k) || (secret_pair && PAIR_VALUE_KEYS.contains(&k.as_str()));
        match val {
            _ if secret => changed |= mask_strings(val),
            _ => changed |= sanitize(val),
        }
    }
    changed
}

/// A string holding a JSON object or array (a Chat call's
/// `function.arguments`, a tool result) passed through [`sanitize`] and
/// re-serialised only when something in it changed. Any other string is left
/// as it is.
fn sanitize_json_string(s: &mut String) -> bool {
    let t = s.trim_start();
    if !(t.starts_with('{') || t.starts_with('[')) {
        return false;
    }
    let Ok(mut parsed) = serde_json::from_str::<Value>(s) else {
        return false;
    };
    if !sanitize(&mut parsed) {
        return false;
    }
    match serde_json::to_string(&parsed) {
        Ok(text) => {
            *s = text;
            true
        }
        Err(_) => false,
    }
}

/// What a secret-named key holds, masked: a string replaced by
/// [`SECRET_MASK`], every string of a list (a header's values) too, at any
/// depth of nested lists. An object — a schema describing the secret — gets
/// the ordinary [`sanitize`] pass. Whether anything changed.
fn mask_strings(v: &mut Value) -> bool {
    match v {
        Value::String(text) if text != SECRET_MASK => {
            *text = SECRET_MASK.into();
            true
        }
        Value::Array(items) => items.iter_mut().fold(false, |changed, i| mask_strings(i) | changed),
        Value::Object(_) => sanitize(v),
        _ => false,
    }
}

/// The string `map[key]` holds — a `data:` URL's payload, else base64 decoded
/// however written, else the text itself — replaced in place by its
/// [`media_marker`]: a part tagged as media loses its bytes whether or not
/// they decode. A marker already there is left. Whether it named one.
fn name_bytes_in(map: &mut serde_json::Map<String, Value>, key: &str, media_type: Option<&str>) -> bool {
    let Some(Value::String(text)) = map.get_mut(key) else { return false };
    if text.starts_with(MEDIA_MARKER) {
        return false;
    }
    let (media_type, bytes) = match data_url(text) {
        Some((t, bytes)) => (Some(t), bytes),
        None => (media_type.map(str::to_string), decode_base64(text).unwrap_or_else(|| text.as_bytes().to_vec())),
    };
    *text = media_marker(media_type.as_deref(), &bytes);
    true
}

/// The marker a media payload is replaced with:
/// `[media <type> sha256:<hex> <n> bytes]`, the type left out when unknown.
fn media_marker(media_type: Option<&str>, bytes: &[u8]) -> String {
    match media_type {
        Some(t) => format!("{MEDIA_MARKER}{t} sha256:{} {} bytes]", sha256_hex(bytes), bytes.len()),
        None => format!("{MEDIA_MARKER}sha256:{} {} bytes]", sha256_hex(bytes), bytes.len()),
    }
}

/// A `data:` URL's media type (RFC 2397: `text/plain` when it names none)
/// and its payload's bytes — base64-decoded when it says `;base64`, else as
/// written — when the WHOLE string is one: `data:`, an optional
/// `type/subtype`, `;name=value` parameters, an optional `;base64` last, `,`,
/// a payload with no whitespace. Anything else — prose, an SSE `data: {…}`
/// line — is text, and `None`.
fn data_url(url: &str) -> Option<(String, Vec<u8>)> {
    let (meta, payload) = url.strip_prefix("data:")?.split_once(',')?;
    if payload.chars().any(char::is_whitespace) {
        return None;
    }
    let mut parts = meta.split(';');
    let media_type = parts.next().unwrap_or_default();
    if !media_type.is_empty() {
        let (kind, sub) = media_type.split_once('/')?;
        if !is_token(kind) || !is_token(sub) {
            return None;
        }
    }
    let params: Vec<&str> = parts.collect();
    let base64 = params.last() == Some(&"base64");
    let named = if base64 { &params[..params.len() - 1] } else { &params[..] };
    if !named.iter().all(|p| p.split_once('=').is_some_and(|(k, v)| is_token(k) && is_token(v))) {
        return None;
    }
    let media_type = if media_type.is_empty() { "text/plain".to_string() } else { media_type.to_ascii_lowercase() };
    let bytes = if base64 {
        decode_base64(payload).unwrap_or_else(|| payload.as_bytes().to_vec())
    } else {
        payload.as_bytes().to_vec()
    };
    Some((media_type, bytes))
}

/// An RFC 2045 token: one or more characters, none a space, a control or a
/// `tspecial`.
fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

/// `text` as base64 however a client wrote it: the standard or the URL-safe
/// alphabet, padded or not, wrapped across lines.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(&compact).ok())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
pub(crate) mod tests;
