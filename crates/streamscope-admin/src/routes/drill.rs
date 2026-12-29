//! What a dashboard figure opens: the list, the query that selects exactly the
//! rows the figure counts, and that count.
//!
//! **Invariant**: a figure's [`DrillDown`] is built in the module that holds the
//! figure's SQL, from the same predicate, window and scope. Opened as-is, its
//! list totals `count` rows. The console renders a figure's link only from it,
//! never from filter names of its own.
//!
//! Each target struct mirrors its list's query: every field is a parameter of
//! that query, under the same name, with a value the query parses (locked by
//! the tests below). The window is the figure's resolved `start`/`end`, never a
//! day count, so "now" does not move between the load and the click.

use crate::audit_store::detector_results::DetectorResultIs;
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::analytics::{ToolCallKind, ToolCallOutcome, ToolRiskFilter};
use super::audit::{AuditCacheFilter, AuditCacheMode, AuditKind, LevelFilter};

/// A figure's link: the list it opens and how many rows that list holds.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct DrillDown {
    /// The rows the figure counts — what the list opened by `target` totals.
    pub count: i64,
    pub target: DrillTarget,
}

/// The list a figure opens (`type`), with its query.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DrillTarget {
    /// The console's Audit list (`GET /api/v1/admin/audit`).
    Audit(Box<AuditDrill>),
    /// The console's Sessions list (`GET /api/v1/admin/sessions`).
    Sessions(SessionsDrill),
    /// The console's Tool Calls list (`GET /api/v1/admin/tool-calls`).
    ToolCalls(ToolCallsDrill),
    /// The portal's Requests list, over the caller's own rows
    /// (`GET /api/v1/portal/audit`).
    PortalRequests(PortalRequestsDrill),
}

impl DrillDown {
    pub fn audit(count: i64, filters: AuditDrill) -> Self {
        DrillDown { count, target: DrillTarget::Audit(Box::new(filters)) }
    }
    pub fn sessions(count: i64, filters: SessionsDrill) -> Self {
        DrillDown { count, target: DrillTarget::Sessions(filters) }
    }
    pub fn tool_calls(count: i64, filters: ToolCallsDrill) -> Self {
        DrillDown { count, target: DrillTarget::ToolCalls(filters) }
    }
    pub fn portal_requests(count: i64, filters: PortalRequestsDrill) -> Self {
        DrillDown { count, target: DrillTarget::PortalRequests(filters) }
    }
    /// The `errors` rows among this drill's own that failed for good
    /// (`audit_store::failures::FINAL`): the same list, narrowed to them. `None` when there are none, or on a list without that filter.
    pub fn failed(&self, errors: i64) -> Option<Self> {
        if errors <= 0 {
            return None;
        }
        let lost = || Some(crate::audit_store::failures::FINAL_FILTER.to_owned());
        let target = match self.target.clone() {
            DrillTarget::Audit(d) => DrillTarget::Audit(Box::new(AuditDrill { error_category: lost(), ..*d })),
            DrillTarget::ToolCalls(d) => DrillTarget::ToolCalls(ToolCallsDrill { error_category: lost(), ..d }),
            DrillTarget::Sessions(_) | DrillTarget::PortalRequests(_) => return None,
        };
        Some(DrillDown { count: errors, target })
    }
}

/// The scope a dashboard counted under: its resolved window and the scope
/// filters it took. Every drill of the dashboard starts from it.
///
/// The dashboard's workspace scope is no part of a drill: it is the request's
/// own `workspace_ids`, stated once per request, never per figure. The
/// console's link carries the header selector's pin; with every workspace
/// selected the dashboard was sent the non-Agent workspaces' ids and the link
/// names none, relying on the lists' default — the same set. A change to either
/// default must keep them one set.
#[derive(Debug, Clone, Default)]
pub struct DrillScope {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// The dashboard's own app filter: a piece of the app id or registry name.
    pub app_id: Option<String>,
    pub user_id: Option<Uuid>,
    /// The dashboard's own user filter: a piece of the user's email.
    pub user_email: Option<String>,
}

impl DrillScope {
    pub fn window(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        DrillScope { start, end, app_id: None, user_id: None, user_email: None }
    }

    /// The Audit list over this scope, every other filter unset.
    pub fn audit(&self) -> AuditDrill {
        AuditDrill {
            start: self.start,
            end: self.end,
            app_id: self.app_id.clone(),
            user_id: self.user_id,
            user_email: self.user_email.clone(),
            ..AuditDrill::default()
        }
    }

    /// The Sessions list over this scope, every other filter unset.
    pub fn sessions(&self) -> SessionsDrill {
        SessionsDrill {
            start: self.start,
            end: self.end,
            app_id: self.app_id.clone(),
            user_id: self.user_id,
            user_email: self.user_email.clone(),
            level: None,
            blocked: None,
            expert_found: None,
        }
    }

    /// The Tool Calls list over this scope, every other filter unset.
    pub fn tool_calls(&self, kind: ToolCallKind) -> ToolCallsDrill {
        ToolCallsDrill {
            start: self.start,
            end: self.end,
            app_id: self.app_id.clone(),
            user_id: self.user_id,
            user_email: self.user_email.clone(),
            kind,
            ..ToolCallsDrill::default()
        }
    }
}

/// A query of the console's Audit list. Unset fields are absent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
pub struct AuditDrill {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<AuditKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// A piece of the user's email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_used: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_requested: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_blocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detector_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detector_result: Option<DetectorResultIs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<LevelFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<bool>,
    /// Comma-separated badge codes, any of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badges: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<AuditCacheFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_mode: Option<AuditCacheMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_server_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_server_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_state: Option<String>,
    /// Comma-separated MCP or A2A methods.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<String>,
}

/// A query of the console's Sessions list. Unset fields are absent.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct SessionsDrill {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// A piece of the user's email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<LevelFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expert_found: Option<LevelFilter>,
}

/// A query of the console's Tool Calls list. Unset fields are absent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
pub struct ToolCallsDrill {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub kind: ToolCallKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// A piece of the user's email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<ToolRiskFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ToolCallOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    /// `_final`: the calls that failed for good.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_category: Option<String>,
}

/// A query of the portal's Requests list over the caller's own rows.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct PortalRequestsDrill {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub kind: AuditKind,
}

/// A recorded method as the `methods` filter's value, when that filter states
/// it exactly: it splits on commas, trims, and drops values over 256 bytes, so
/// a method holding a comma, surrounding space or more is none (no drill).
pub fn exact_method(method: &str) -> Option<String> {
    let exact = !method.is_empty() && !method.contains(',') && method.trim() == method && method.len() <= 256;
    exact.then(|| method.to_owned())
}

/// A recorded A2A value (a task state) as its filter's value: the list refuses
/// one over 256 bytes, so such a value is none (no drill).
pub fn exact_value(value: &str) -> Option<String> {
    (!value.is_empty() && value.len() <= 256).then(|| value.to_owned())
}

/// A recorded app id as the exact `app` filter's value: `_none` there means
/// "no app detected", so a row stored under that name (an older release kept
/// one) has no drill.
pub fn exact_app(app: &str) -> Option<String> {
    (app != crate::audit_store::filters::NO_APP).then(|| app.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::IntoParams;

    fn param_names<P: IntoParams>() -> Vec<String> {
        P::into_params(|| None).into_iter().map(|p| p.name).collect()
    }

    /// The JSON object a target serialises to, as a query string the way the
    /// console builds its link: each value as its text.
    fn query_string<T: Serialize>(value: &T) -> String {
        let json = serde_json::to_value(value).expect("a drill serialises");
        let obj = json.as_object().expect("a drill is an object");
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in obj {
            let text = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            q.append_pair(k, &text);
        }
        q.finish()
    }

    fn keys<T: Serialize>(value: &T) -> Vec<String> {
        serde_json::to_value(value).expect("serialises").as_object().expect("object").keys().cloned().collect()
    }

    fn assert_parses_as<Q: IntoParams + serde::de::DeserializeOwned, T: Serialize>(drill: &T, list: &str) {
        let names = param_names::<Q>();
        for k in keys(drill) {
            assert!(names.contains(&k), "{list}: `{k}` is not a parameter of the list's query");
        }
        let qs = query_string(drill);
        let uri: axum::http::Uri = format!("/list?{qs}").parse().expect("a uri");
        let parsed = axum::extract::Query::<Q>::try_from_uri(&uri);
        assert!(parsed.is_ok(), "{list}: the list refuses `{qs}`: {:?}", parsed.err().map(|e| e.body_text()));
    }

    /// A field left unset in a test would escape its check: every property of
    /// the target's schema must be present.
    fn assert_every_field_set<S: utoipa::PartialSchema, T: Serialize>(drill: &T) {
        let schema = serde_json::to_value(S::schema()).expect("a schema serialises");
        let mut props: Vec<String> =
            schema["properties"].as_object().expect("an object schema").keys().cloned().collect();
        let mut set = keys(drill);
        props.sort();
        set.sort();
        assert_eq!(set, props, "set every field of the target in this test");
    }

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().expect("a timestamp")
    }

    fn scope() -> DrillScope {
        DrillScope {
            start: t("2026-12-01T00:00:00Z"),
            end: t("2026-12-08T00:00:00Z"),
            app_id: Some("code".into()),
            user_id: Some(Uuid::from_u128(3)),
            user_email: Some("ali".into()),
        }
    }

    #[test]
    fn every_audit_field_is_a_parameter_the_audit_list_parses() {
        let id = Some(Uuid::from_u128(9));
        let s = |v: &str| Some(v.to_owned());
        let drill = AuditDrill {
            kind: Some(AuditKind::Llm),
            app: s("_none"),
            key_id: id,
            model_used: s("m"),
            model_requested: s("alias"),
            error_category: s("_none"),
            api_version: s("chat"),
            media_type: s("image_input"),
            has_blocked: Some(true),
            detector_id: id,
            detector_result: Some(DetectorResultIs::NotChecked),
            level: Some(LevelFilter::Any),
            blocked: Some(false),
            badges: s("tool_blocked,web_blocked"),
            cache: Some(AuditCacheFilter::LookedUp),
            cache_mode: Some(AuditCacheMode::Semantic),
            upstream_server_id: id,
            virtual_server_id: id,
            operation: s("fetch"),
            host: s("example.com"),
            web_query: s("q"),
            agent_slug: s("agent"),
            task_state: s("completed"),
            methods: s("tools/call"),
            ..scope().audit()
        };
        assert_every_field_set::<AuditDrill, _>(&drill);
        assert_parses_as::<super::super::audit::AuditQuery, _>(&drill, "audit");
    }

    #[test]
    fn every_sessions_field_is_a_parameter_the_sessions_list_parses() {
        let drill = SessionsDrill { level: Some(LevelFilter::Any), expert_found: Some(LevelFilter::Major),
            blocked: Some(true), ..scope().sessions() };
        assert_every_field_set::<SessionsDrill, _>(&drill);
        assert_parses_as::<super::super::audit::SessionListQuery, _>(&drill, "sessions");
    }

    #[test]
    fn every_tool_calls_field_is_a_parameter_the_tool_calls_list_parses() {
        let s = |v: &str| Some(v.to_owned());
        let drill = ToolCallsDrill {
            tool: s("bash"),
            risk: Some(ToolRiskFilter::Blocked),
            outcome: Some(ToolCallOutcome::NotApplied),
            tool_id: s("t"),
            resource: s("file:///x"),
            prompt_id: s("p"),
            error_category: s("_final"),
            ..scope().tool_calls(ToolCallKind::Mcp)
        };
        assert_every_field_set::<ToolCallsDrill, _>(&drill);
        assert_parses_as::<super::super::analytics::ToolCallsQuery, _>(&drill, "tool calls");
    }

    #[test]
    fn the_failed_rows_of_a_figure_are_its_own_list_narrowed() {
        let scope = DrillScope::window(DateTime::UNIX_EPOCH, DateTime::UNIX_EPOCH);
        let calls = DrillDown::audit(9, AuditDrill { kind: Some(AuditKind::Web), ..scope.audit() });
        let failed = calls.failed(2).expect("two failed");
        let expected = AuditDrill { kind: Some(AuditKind::Web), error_category: Some("_final".to_owned()), ..scope.audit() };
        assert_eq!(failed, DrillDown::audit(2, expected));

        let tools = DrillDown::tool_calls(9, scope.tool_calls(ToolCallKind::Mcp));
        let expected = ToolCallsDrill { error_category: Some("_final".to_owned()), ..scope.tool_calls(ToolCallKind::Mcp) };
        assert_eq!(tools.failed(1), Some(DrillDown::tool_calls(1, expected)));

        assert_eq!(calls.failed(0), None);
        assert_eq!(DrillDown::sessions(9, scope.sessions()).failed(2), None, "the sessions list has no such filter");
    }

    #[test]
    fn every_portal_requests_field_is_a_parameter_the_portal_list_parses() {
        let drill = PortalRequestsDrill { start: scope().start, end: scope().end, kind: AuditKind::Llm };
        assert_parses_as::<super::super::portal::PortalAuditQuery, _>(&drill, "portal requests");
    }

    #[test]
    fn a_method_or_app_the_filter_cannot_state_exactly_has_no_value() {
        assert_eq!(exact_method("tools/call").as_deref(), Some("tools/call"));
        assert_eq!(exact_method(&"m".repeat(256)).map(|m| m.len()), Some(256));
        for bad in ["", "foo,bar", " tools/call", "tools/call ", &"m".repeat(257)] {
            assert_eq!(exact_method(bad), None, "{bad:?}");
        }
        assert_eq!(exact_app("claude-code").as_deref(), Some("claude-code"));
        assert_eq!(exact_app("_none"), None);
        assert_eq!(exact_value(&"s".repeat(256)).map(|v| v.len()), Some(256));
        assert_eq!(exact_value(&"s".repeat(257)), None);
    }

    #[test]
    fn the_target_names_its_list_beside_the_query() {
        let d = DrillDown::sessions(4, SessionsDrill { level: Some(LevelFilter::Major), ..scope().sessions() });
        let v = serde_json::to_value(&d).expect("serialises");
        assert_eq!(v["count"], 4);
        assert_eq!(v["target"]["type"], "sessions");
        assert_eq!(v["target"]["level"], "major");
        assert!(v["target"].get("workspace_ids").is_none(), "the workspace scope is the link's, never the drill's");
    }
}
