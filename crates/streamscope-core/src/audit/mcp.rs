//! MCP gateway audit record — child of `gateway_audit` (kind='mcp') with
//! per-request JSON-RPC metadata in `mcp_audit`.
//!
//! Mirrors the SQL shape from migration 034. Two physical rows are written
//! per request:
//!
//! 1. `gateway_audit` — common fields shared with LLM traffic (request_id,
//!    timestamp, tenant_id, user_id, key_id, app_id, session_id, user_agent,
//!    ip, kind='mcp', latency_total_ms, status_code, error_*).
//! 2. `mcp_audit` — JSON-RPC method, params, result, virtual server,
//!    upstream server, optional resolved tool/prompt/resource ID.
//!
//! The proxy emits `McpAuditRecord` to its outbox; the edge ships them in an
//! ingest share. Admin-api fans the JSONB array into both tables in a single
//! round-trip.

use crate::audit::ErrorCategory;
use serde::{Deserialize, Serialize};

use crate::audit::badge::AuditBadge;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuditRecord {
    // ── gateway_audit columns (the parent row) ────────────────────────────
    pub request_id: uuid::Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub tenant_id: uuid::Uuid,
    /// Workspace the MCP key belongs to — written to `gateway_audit.workspace_id`.
    pub workspace_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<uuid::Uuid>,
    /// Where the request came from ([`crate::auth::provenance`]) — written to
    /// `gateway_audit.run_id` and `gateway_audit.attestation`. `None`: its
    /// workspace asks nothing and it named no run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::auth::provenance::RecordedProvenance>,
    /// Whose stream a server-initiated event belongs to when it is not the
    /// user's (`UserContext::mcp_account`). Not stored: the other gateways are
    /// told it with the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_account: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Hashed session id used by `gateway_audit.session_id` — same scheme as
    /// LLM sessions so cross-kind correlation works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_method: Option<String>,

    pub latency_total_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_category: Option<ErrorCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    /// The limit bucket that refused the call (`organisation` | `workspace` |
    /// `member` | `key`) — written to `gateway_audit.limit_bucket`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bucket: Option<String>,

    // ── mcp_audit columns (the child row) ─────────────────────────────────
    pub virtual_server_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_server_id: Option<uuid::Uuid>,
    /// Raw `Mcp-Session-Id` header value — stays human-readable in the audit
    /// row so admin UI can surface it. Different from `session_id` (hashed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_session_id: Option<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
    /// The model's own id for the tool call this request carries out, where the
    /// client states it ([`stated_tool_use_id`]). Written to `mcp_audit.tool_use_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    /// The request that ran the program this call was made by. `None`: a client made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_request_id: Option<uuid::Uuid>,
    /// The JSON-RPC `params`, as JSON text: a record waits in the audit
    /// channel and the outbox writer's batch, where a parsed tree would weigh
    /// several times its text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<JsonText>,
    /// The JSON-RPC `result`, as JSON text (see `params`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<JsonText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default)]
    pub upstream_latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,

    /// Typed audit signal — same `AuditBadge` enum as LLM audit so the UI
    /// consumer is shared.
    #[serde(default)]
    pub badges: Vec<AuditBadge>,

    /// Per-rule diff payload (filled by policy evaluation; empty object when
    /// no rule fired).
    #[serde(default = "default_empty_object")]
    pub transform_diff: serde_json::Value,
    /// What each detector that read a text of the request said of it
    /// (`expert_results`).
    #[serde(default, skip_serializing_if = "crate::guardrail::DetectorResults::is_empty")]
    pub detector_results: crate::guardrail::DetectorResults,
}

/// Where a client's `tools/call` states the id the model gave the call, in
/// `params._meta`: Claude Code's key, then Codex's.
const TOOL_USE_ID_KEYS: [&str; 2] = ["claudecode/toolUseId", "callId"];

/// The longest id kept. A longer one is not an id a model's answer holds.
const TOOL_USE_ID_MAX_BYTES: usize = 256;

/// The model's id for the tool call `params` carries, as the client states it.
/// `None` where it states none, or one that is empty, too long or not storable:
/// a cut or altered id would name another call.
///
/// It is the client's word, for the audit trail alone. Nothing is allowed or
/// refused on it, and a reader joins it only to an answer of the same user.
pub fn stated_tool_use_id(params: Option<&serde_json::Value>) -> Option<String> {
    let meta = params?.get("_meta")?;
    TOOL_USE_ID_KEYS
        .iter()
        .filter_map(|key| meta.get(*key)?.as_str())
        .find(|id| !id.trim().is_empty() && id.len() <= TOOL_USE_ID_MAX_BYTES && !id.contains('\0'))
        .map(str::to_string)
}

/// A JSON value held as its text. It serialises as the value itself, so the
/// wire is the same as a `serde_json::Value`'s, and it deserialises through a
/// `Value`, so any deserializer reads it, a buffering one included (a record
/// read back from a sorted re-serialisation, where `body` comes before `kind`).
#[derive(Debug, Clone)]
pub struct JsonText(Box<serde_json::value::RawValue>);

impl PartialEq for JsonText {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl JsonText {
    /// The text of `value`: serialised once, never parsed again to be held
    /// (any depth the value has).
    pub fn of(value: &serde_json::Value) -> Self {
        // A `Value` always serialises.
        Self(serde_json::value::to_raw_value(value).unwrap_or_else(|_| {
            serde_json::value::RawValue::from_string("null".into()).expect("null is JSON")
        }))
    }

    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    /// The value, parsed again under the edge wire's nesting bound.
    pub fn value(&self) -> serde_json::Value {
        crate::edge_wire::from_str_bounded(self.as_str()).unwrap_or(serde_json::Value::Null)
    }
}

impl serde::Serialize for JsonText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for JsonText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_json::Value::deserialize(deserializer).map(|v| Self::of(&v))
    }
}

fn default_empty_object() -> serde_json::Value {
    serde_json::Value::Object(Default::default())
}

/// Outcome of a sampling-intercept attempt — populates the
/// `transform_diff.sampling_intercept` field on the `mcp_audit` row when an
/// upstream `sampling/createMessage` was handled by the gateway. Two shapes:
///
/// - `Served { … }` — synthetic LLM call succeeded; the linked `llm_audit`
///   row carries the matching badge + cost. Cross-link is via shared
///   `gateway_audit.session_id`.
/// - `Failed { reason }` — interception attempted but the synthetic call
///   could not be served (auth rejection, budget exceeded, capability
///   mismatch). The agent does NOT see the call in this case to avoid
///   double-billing; the upstream receives a JSON-RPC error.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SamplingInterceptOutcome {
    Served {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        latency_ms: u64,
    },
    Failed {
        reason: String,
    },
}

impl SamplingInterceptOutcome {
    /// Encode as the JSON value embedded under
    /// `transform_diff.sampling_intercept` on the `mcp_audit` row.
    pub fn to_diff_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

// Note: the LLM-side counterpart marker for sampling intercept lives in
// `streamscope_core::proxy::content::SyntheticSourceTag` — that's where the
// `TransformDiff` struct it lands on is defined.

/// Trait for forwarding MCP audit records — parallels [`AuditForwarderTrait`]
/// for LLM audit. Implemented on the edge side by `McpAuditSender`.
pub trait McpAuditForwarderTrait: Send + Sync {
    fn forward_batch<'a>(
        &'a self,
        records: &'a [McpAuditRecord],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), anyhow::Error>> + Send + 'a>>;
}

/// Channel pair for the MCP audit pipeline.
pub fn create_mcp_audit_channel() -> (
    crate::audit::AuditSender<McpAuditRecord>,
    crate::audit::AuditReceiver<McpAuditRecord>,
) {
    crate::audit::counted_channel(crate::settings::core_settings().audit_channel_capacity)
}

/// Background task that drains MCP audit records into batches and forwards
/// them via the supplied trait object. Mirrors [`audit_writer_task`] for LLM.
pub async fn mcp_audit_writer_task(
    mut rx: crate::audit::AuditReceiver<McpAuditRecord>,
    forwarder: Box<dyn McpAuditForwarderTrait + Send>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let s = crate::settings::core_settings();
    let max_batch = s.audit_batch_size;
    let deadline_ms = s.audit_batch_deadline_ms;
    let mut batch: Vec<McpAuditRecord> = Vec::with_capacity(max_batch);

    loop {
        let deadline = tokio::time::sleep(std::time::Duration::from_millis(deadline_ms));
        tokio::pin!(deadline);
        let mut sender_dropped = false;

        loop {
            tokio::select! {
                maybe = rx.recv() => match maybe {
                    Some(record) => {
                        batch.push(record);
                        if batch.len() >= max_batch {
                            break;
                        }
                    }
                    None => {
                        // All senders dropped. Flush whatever we have, then exit.
                        sender_dropped = true;
                        break;
                    }
                },
                () = &mut deadline => {
                    break;
                }
                () = shutdown.cancelled() => {
                    // Shutdown requested — exhaustively drain the channel,
                    // flushing in bounded batches, then exit via the tail.
                    while let Ok(record) = rx.try_recv() {
                        batch.push(record);
                        if batch.len() >= max_batch {
                            let records = std::mem::take(&mut batch);
                            let forwarded = forwarder.forward_batch(&records).await;
                            rx.forwarded(records.len());
                            if let Err(e) = forwarded {
                                tracing::error!(count = records.len(), "mcp audit shutdown-drain forward failed: {e}");
                            }
                        }
                    }
                    sender_dropped = true;
                    break;
                }
            }
        }

        if !batch.is_empty() {
            let records = std::mem::take(&mut batch);
            let forwarded = forwarder.forward_batch(&records).await;
            rx.forwarded(records.len());
            if let Err(e) = forwarded {
                tracing::error!(count = records.len(), "mcp audit forward failed: {e}");
            }
        }
        if sender_dropped {
            tracing::info!("mcp audit writer task: draining complete, exiting");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each client's own key is read, and nothing that is not whole and
    /// storable: an altered id would name another call.
    #[test]
    fn a_stated_tool_use_id_is_read_whole_or_not_at_all() {
        let read = |meta: serde_json::Value| stated_tool_use_id(Some(&serde_json::json!({"name": "t", "_meta": meta})));
        assert_eq!(read(serde_json::json!({"claudecode/toolUseId": "toolu_1", "progressToken": 2})).as_deref(), Some("toolu_1"));
        assert_eq!(read(serde_json::json!({"callId": "call_1", "itemId": "fc1"})).as_deref(), Some("call_1"));
        assert_eq!(read(serde_json::json!({"claudecode/toolUseId": "", "callId": "call_1"})).as_deref(), Some("call_1"));
        let longest = "x".repeat(TOOL_USE_ID_MAX_BYTES);
        assert_eq!(read(serde_json::json!({"callId": longest})), Some(longest.clone()));
        assert_eq!(read(serde_json::json!({"callId": format!("{longest}x")})), None);
        for none in [serde_json::json!({}), serde_json::json!({"callId": 7}), serde_json::json!({"callId": " "}),
                     serde_json::json!({"callId": "a\0b"}), serde_json::json!("callId"), serde_json::json!({"progressToken": "p"})] {
            assert_eq!(read(none.clone()), None, "{none}");
        }
        assert_eq!(stated_tool_use_id(None), None);
        assert_eq!(stated_tool_use_id(Some(&serde_json::json!({"callId": "call_1"}))), None, "an argument is not metadata");
    }

    /// A payload held as text is on the wire as the value itself, and reads
    /// back through any deserializer: a buffering one included, as a record
    /// re-read from a sorted re-serialisation is.
    #[test]
    fn a_json_text_is_the_value_on_the_wire_and_reads_back_anywhere() {
        let value = serde_json::json!({"name": "read", "arguments": {"path": "/a", "n": [1, 2.5, null]}});
        let text = JsonText::of(&value);
        assert_eq!(serde_json::to_value(&text).unwrap(), value, "serialised as the value");
        assert_eq!(serde_json::to_string(&text).unwrap(), value.to_string());
        let from_value: JsonText = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(from_value, text, "read from a tree");
        // An adjacently tagged frame whose content comes first is buffered.
        #[derive(serde::Deserialize)]
        #[serde(tag = "kind", content = "body")]
        enum Framed {
            #[serde(rename = "mcp")]
            Mcp { params: JsonText },
        }
        let buffered = format!(r#"{{"body":{{"params":{value}}},"kind":"mcp"}}"#);
        let Framed::Mcp { params } = serde_json::from_str(&buffered).unwrap();
        assert_eq!(params.value(), value);
    }
}
