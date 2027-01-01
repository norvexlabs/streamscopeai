//! Guardrail admin endpoints: what a guardrail profile does with each text. Who
//! reads for it is [`super::detectors`].
//!
//! - **Policy (per-profile)** — `GET/PATCH /api/v1/admin/profiles/{id}/guardrail`:
//!   which detectors read each text, and what each does with what it finds
//!   ([`streamscope_core::guardrail::checks`]). A profile stores only the
//!   values it owns: one `guardrail_checks` row for each detector on each text, and
//!   the `own_*` columns of `guardrail_policies` for how personal information
//!   is found and masked.
//! - **Settings** — `GET/PATCH /api/v1/admin/settings/guardrail`: the decision
//!   model of a question that names none.
//!
//! The proxy folds the tenant's detectors with each reachable profile's policy
//! into one resolved `GuardrailSettings` per profile at snapshot load. A mutation
//! reaches the proxies through the config change triggers.

use std::collections::HashMap;

use axum::extract::Path;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::audit::FindingLevel;
use streamscope_core::guardrail::arguments::ARGUMENT_ENTITIES;
use streamscope_core::guardrail::checks::{
    can_fail, can_stop, is_check, promoted, settle, takes_spotlight, unlocked, Check, CheckKind, CheckMode, Checkpoint, GuardrailProfileOwn,
    PiiRules, Place, ProfilePolicy, StoredCheck, CLASSIFIERS_AT, PII_AT, QUESTIONS_AT,
};
use streamscope_core::guardrail::{DetectorKind, Detectors, GuardrailFailMode, GuardrailSettings, PII_ENTITY_TYPES};
use streamscope_core::ids::ProfileId;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::decision_questions::{refuse_unusable, set_default_model, valid_model, Area, Models};
use super::detectors::{load_known, needs_a_model, Known};
use super::profiles::{DefaultChange, FromTo};
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Locked, TxLock, Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;

// ===========================================================================
// Settings — the default decision model
// ===========================================================================

/// What the guardrail has for the whole organisation.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct GuardrailSettingsResponse {
    /// The decision model of a question that names none; `null`: such a question
    /// needs a model. The experts have a default of their own.
    #[schema(required)]
    pub default_decision_model: Option<String>,
    /// No enabled route of the Agent workspace serves it as a decision model any
    /// more. `false` when none is chosen.
    pub default_unusable: bool,
}

/// Body for `PATCH /api/v1/admin/settings/guardrail`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGuardrailSettingsRequest {
    /// Absent leaves it; `null` clears it. Only a decision model the Agent
    /// workspace may use.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>, nullable)]
    pub default_decision_model: Option<Option<String>>,
}

async fn load_settings(conn: &mut Scoped, tenant_id: TenantId) -> Result<GuardrailSettingsResponse, ApiError> {
    let models = Models::load(conn, tenant_id, Area::Guardrail).await?;
    Ok(GuardrailSettingsResponse { default_unusable: models.default_unusable(), default_decision_model: models.default })
}

#[utoipa::path(
    get,
    path = "/settings/guardrail",
    tag = "Guardrail",
    responses(
        (status = 200, description = "The guardrail's default decision model", body = GuardrailSettingsResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_guardrail_settings(mut db: TenantConn) -> Result<Json<GuardrailSettingsResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    Ok(Json(load_settings(db.conn(), tenant_id).await?))
}

#[utoipa::path(
    patch,
    path = "/settings/guardrail",
    tag = "Guardrail",
    request_body = UpdateGuardrailSettingsRequest,
    responses(
        (status = 200, description = "The settings as they are now", body = GuardrailSettingsResponse),
        (status = 400, description = "The model is not a decision model the Agent workspace can use (`judge_model_not_granted`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 409, description = "Questions that a profile runs ask the default model, which the message names (`detector_in_use`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse, an unknown field among the reasons", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_guardrail_settings(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<UpdateGuardrailSettingsRequest>,
) -> Result<Json<GuardrailSettingsResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let before = load_settings(db.conn(), tenant_id).await?;
    let Some(wanted) = body.default_decision_model else { return Ok(Json(before)) };
    let model = wanted.as_deref().map_or(Ok(None), valid_model)?;
    // Only a change is judged.
    if let Some(alias) = model.as_ref().filter(|m| Some(*m) != before.default_decision_model.as_ref()) {
        refuse_unusable(db.conn(), alias).await?;
    }
    let mut tx = db.conn().begin().await.map_err(write_failed("default decision model (begin)"))?;
    if model.is_none() {
        tx.lock(GuardrailLock(tenant_id)).await?.refuse_while_default_is_asked().await?;
    }
    set_default_model(&mut tx, tenant_id, Area::Guardrail, model.as_deref()).await?;
    tx.commit().await.map_err(write_failed("default decision model (commit)"))?;
    let after = load_settings(db.conn(), tenant_id).await?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

// ===========================================================================
// Policy (per-profile) — guardrail_checks + guardrail_policies.own_*
// ===========================================================================

fn names(types: &[&str]) -> Vec<String> {
    types.iter().map(|s| s.to_string()).collect()
}

/// Response for `GET /api/v1/admin/profiles/{id}/guardrail`: what the profile
/// does with each text.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailPolicyResponse {
    /// The built-in search for personal information on each text it can read, then,
    /// by name, each detector on each text where this profile has it, or takes it
    /// from the Default. A detector that is not here for a text does not read it.
    pub checks: Vec<GuardrailCheckView>,
    /// The Default profile, whose locks hold in every other one, a Standalone included.
    pub default_profile_id: Option<Uuid>,
    /// Every text, with the kinds of detector that can read it.
    pub texts: Vec<GuardrailText>,
    pub pii: PiiSettingsView,
    /// The closed set of PII entity types the in-process detector recognizes —
    /// the options the UI offers in the PII entity allowlist. Server-owned.
    pub pii_entity_types: Vec<String>,
    /// Those of `pii_entity_types` that the `tool_arguments` check looks for. It
    /// finds a type that is here and among the profile's own `entities`.
    pub pii_argument_entity_types: Vec<String>,
}

/// A text a detector can read.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailText {
    pub check: Checkpoint,
    pub readers: Vec<GuardrailReader>,
}

/// A kind of detector on one text: what can be set there, and what a check does
/// with no value set.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailReader {
    pub kind: DetectorKind,
    pub built_in: Check,
    /// `mode` may be `enforce`; false where a finding is only recorded.
    pub can_stop: bool,
    /// `on_error` can be set.
    pub can_fail: bool,
    /// `spotlight` can be set.
    pub takes_spotlight: bool,
}

/// Every text with its readers, from the rules the gateway itself follows.
fn texts() -> Vec<GuardrailText> {
    let mut all: Vec<Checkpoint> = Vec::new();
    for at in CLASSIFIERS_AT.into_iter().chain(QUESTIONS_AT).chain(PII_AT.map(|(at, _)| at)) {
        if !all.contains(&at) {
            all.push(at);
        }
    }
    let kinds = [
        (DetectorKind::Classifier, CheckKind::Classifier(Uuid::nil())),
        (DetectorKind::Question, CheckKind::Question(Uuid::nil())),
        (DetectorKind::Pii, CheckKind::Pii),
    ];
    all.into_iter()
        .map(|check| GuardrailText {
            check,
            readers: kinds
                .into_iter()
                .filter(|(_, kind)| is_check(*kind, check))
                .map(|(named, kind)| GuardrailReader {
                    kind: named,
                    built_in: Check::built_in(kind, check),
                    can_stop: can_stop(check),
                    can_fail: can_fail(kind, check),
                    takes_spotlight: takes_spotlight(kind, check),
                })
                .collect(),
        })
        .collect()
}

/// One detector on one text. Of the profile's own values, `null` is "no value of
/// its own": a Layered profile follows the Default, any other takes the
/// built-in value.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailCheckView {
    /// Where the text comes from.
    pub check: Checkpoint,
    /// What reads it: `pii`, or `classifier:<id>` and `question:<id>` for a
    /// detector of the organisation (`/api/v1/admin/detectors`).
    pub kind: CheckKind,
    /// The detector's name; `null` for `pii`.
    #[schema(required)]
    pub detector: Option<String>,
    #[schema(required)]
    pub mode: Option<CheckMode>,
    /// What Block does with a text that could not be read. Always `null` for
    /// `pii`, whose detector cannot fail, and for `tool_calls`, which only
    /// records.
    #[schema(required)]
    pub on_error: Option<GuardrailFailMode>,
    /// How serious a finding is.
    #[schema(required)]
    pub level: Option<FindingLevel>,
    /// The administrators are told of a finding, at most once a day for each
    /// detector.
    #[schema(required)]
    pub notify: Option<bool>,
    /// The model is told that the text is a web page. Only a classifier on
    /// `web_pages`: `null` anywhere else.
    #[schema(required)]
    pub spotlight: Option<bool>,
    /// What each `null` comes to here, locks aside.
    pub inherited: Check,
    /// The Default profile locks this check: no profile goes below its values.
    pub locked: bool,
    /// The least this profile may choose: the Default's values of a check it
    /// locks. `null` when the check is not locked, and on the Default itself.
    #[schema(required, nullable)]
    pub floor: Option<Check>,
    /// What the gateway runs, the lock included.
    pub effective: Check,
}

/// How personal information is found and masked, on every text of the profile.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PiiSettingsView {
    /// This profile's own list of types.
    #[schema(required)]
    pub entities: Option<Vec<String>>,
    #[schema(required)]
    pub threshold: Option<f32>,
    #[schema(required)]
    pub redaction_placeholder: Option<String>,
    pub inherited: PiiRules,
    /// What the gateway uses. While the Default locks a PII check, the Default's
    /// types are in it and its threshold is never above the Default's.
    pub effective: PiiRules,
}

/// Body for `PATCH /api/v1/admin/profiles/{id}/guardrail`. A field absent is
/// unchanged, `null` removes the profile's own value. An unknown field is
/// refused, so a setting that does not exist is never silently ignored.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGuardrailPolicyRequest {
    /// The checks to change, each named once; the others are unchanged.
    #[serde(default)]
    pub checks: Vec<GuardrailCheckPatch>,
    #[serde(default)]
    pub pii: Option<PiiSettingsPatch>,
}

/// The change of one detector on one text. A detector is added to a text by
/// giving it a value there, and removed by setting every value to `null`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GuardrailCheckPatch {
    pub check: Checkpoint,
    pub kind: CheckKind,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<CheckMode>, nullable)]
    pub mode: Option<Option<CheckMode>>,
    /// Not for `pii`, whose detector cannot fail, nor for `tool_calls`, which only
    /// records.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<GuardrailFailMode>, nullable)]
    pub on_error: Option<Option<GuardrailFailMode>>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<FindingLevel>, nullable)]
    pub level: Option<Option<FindingLevel>>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<bool>, nullable)]
    pub notify: Option<Option<bool>>,
    /// Only for a classifier on `web_pages`.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<bool>, nullable)]
    pub spotlight: Option<Option<bool>>,
    /// On the Default profile only: hold every other profile, and a workspace
    /// turned Off, to at least this check. The check must be on.
    #[serde(default)]
    pub locked: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PiiSettingsPatch {
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<Vec<String>>, nullable)]
    pub entities: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<f32>, nullable)]
    pub threshold: Option<Option<f32>>,
    /// Must contain `{entity}`.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>, nullable)]
    pub redaction_placeholder: Option<Option<String>>,
}

#[utoipa::path(
    get,
    path = "/{id}/guardrail",
    tag = "Guardrail",
    params(("id" = Uuid, Path, description = "Guardrail profile id")),
    responses(
        (status = 200, description = "Profile guardrail policy", body = GuardrailPolicyResponse),
        (status = 404, description = "Profile not found / not a guardrail profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_profile_guardrail_policy(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<GuardrailPolicyResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let profiles = GuardrailProfiles::load(db.conn(), tenant_id).await?;
    let detectors = load_known(db.conn(), tenant_id).await?;
    Ok(Json(profiles.view(profiles.get(id)?, &detectors)))
}

#[utoipa::path(
    patch,
    path = "/{id}/guardrail",
    tag = "Guardrail",
    params(("id" = Uuid, Path, description = "Guardrail profile id")),
    request_body = UpdateGuardrailPolicyRequest,
    responses(
        (status = 200, description = "Updated policy", body = GuardrailPolicyResponse),
        (status = 400, description = "A value the policy does not take (`validation_failed`, `setting_invalid`), or one below the Default's lock (`guardrail_check_locked`); nothing is written", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not a guardrail profile", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse — an unknown field, check or mode among them (`validation_failed`); nothing is written", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_profile_guardrail_policy(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateGuardrailPolicyRequest>,
) -> Result<Json<GuardrailPolicyResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(write_failed("policy (begin)"))?;
    let mut held = tx.lock(GuardrailLock(tenant_id)).await?;
    let before = held.read().clone();
    let profile = before.get(id)?;
    let mut own = profile.own.clone();
    let no_default = GuardrailProfileOwn::default();
    let under = (!profile.is_default).then(|| before.default_own().unwrap_or(&no_default));
    apply_policy_patch(&mut own, under, body)?;
    let detectors = held.change(own).await?;
    let after = GuardrailProfiles::load(&mut tx, tenant_id).await?;
    tx.commit().await.map_err(write_failed("policy (commit)"))?;

    audit_sink.record(before.audit_view(id).as_ref(), after.audit_view(id).as_ref());
    Ok(Json(after.view(after.get(id)?, &detectors)))
}

fn no_such_detector() -> ApiError {
    invalid("a check names a detector this organisation does not have")
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::SettingInvalid)
}

/// Apply a PATCH to what a profile owns. `under` is what the Default owns, for
/// a profile that is not the Default; `None` for the Default itself.
///
/// The refusal of a value below a lock is help for the caller, not the
/// guarantee: `checks::settle` holds the check whatever is stored. So only a
/// value this request changes is judged — one stored before the lock never
/// blocks another edit — and `null` is always taken.
fn apply_policy_patch(
    own: &mut GuardrailProfileOwn,
    under: Option<&GuardrailProfileOwn>,
    body: UpdateGuardrailPolicyRequest,
) -> Result<(), ApiError> {
    for (i, patch) in body.checks.iter().enumerate() {
        if body.checks[..i].iter().any(|p| (p.check, p.kind) == (patch.check, patch.kind)) {
            return Err(ApiError::bad_request("a check is named twice"));
        }
        apply_check_patch(own, under, patch)?;
    }
    let Some(pii) = body.pii else { return Ok(()) };
    if let Some(threshold) = pii.threshold {
        own.pii_threshold = valid_score(threshold, "pii.threshold must be between 0.0 and 1.0")?;
    }
    if let Some(entities) = pii.entities {
        if let Some(bad) = entities.iter().flatten().find(|e| !PII_ENTITY_TYPES.contains(&e.as_str())) {
            return Err(ApiError::bad_request(format!("unknown PII entity type: {bad}")));
        }
        own.pii_entities = entities;
    }
    if let Some(placeholder) = pii.redaction_placeholder {
        let placeholder = placeholder.map(|p| p.trim().to_string());
        // Without the token a mask would not say what it replaced; Postgres
        // stores no NUL.
        if placeholder.as_deref().is_some_and(|p| !p.contains("{entity}") || p.contains('\0')) {
            return Err(ApiError::bad_request(
                "pii.redaction_placeholder must contain the {entity} token and no NUL character",
            ));
        }
        own.pii_placeholder = placeholder;
    }
    Ok(())
}

fn valid_score(value: Option<f32>, message: &'static str) -> Result<Option<f32>, ApiError> {
    if value.is_some_and(|v| !(0.0..=1.0).contains(&v)) {
        return Err(ApiError::bad_request(message));
    }
    Ok(value)
}

/// Refuse a value the check has no use for.
fn refuse_meaningless(patch: &GuardrailCheckPatch, is_default: bool) -> Result<(), ApiError> {
    let (kind, at) = (patch.kind, patch.check);
    if !is_check(kind, at) {
        return Err(invalid("no such check: this kind of detector does not read this text"));
    }
    if matches!(patch.on_error, Some(Some(_))) && !can_fail(kind, at) {
        return Err(invalid(if kind == CheckKind::Pii {
            "a pii check takes no on_error: its detector cannot fail"
        } else {
            "the check of tool calls takes no on_error: a call nobody judged goes through, and is recorded as not checked"
        }));
    }
    if at == Checkpoint::ToolCalls && patch.mode == Some(Some(CheckMode::Enforce)) {
        return Err(invalid("the check of tool calls only records: choose Observe or Off"));
    }
    if matches!(patch.spotlight, Some(Some(_))) && !takes_spotlight(kind, at) {
        return Err(invalid("only a classifier on web_pages takes spotlight"));
    }
    if patch.locked.is_some() && !is_default {
        return Err(invalid("only the Default profile can lock a check"));
    }
    Ok(())
}

fn apply_check_patch(
    own: &mut GuardrailProfileOwn,
    under: Option<&GuardrailProfileOwn>,
    patch: &GuardrailCheckPatch,
) -> Result<(), ApiError> {
    refuse_meaningless(patch, under.is_none())?;
    let of = (patch.kind, patch.check);
    let place = own.checks.iter().position(|c| c.known() == Some(of));
    let before = place.map_or_else(
        || StoredCheck { check: patch.check.as_str().to_string(), kind: patch.kind.as_str().into_owned(), ..Default::default() },
        |i| own.checks[i].clone(),
    );
    let after = StoredCheck {
        mode: patch.mode.unwrap_or(before.mode),
        on_error: patch.on_error.unwrap_or(before.on_error),
        level: patch.level.unwrap_or(before.level),
        notify: patch.notify.unwrap_or(before.notify),
        spotlight: patch.spotlight.unwrap_or(before.spotlight),
        locked: patch.locked.unwrap_or(before.locked),
        ..before.clone()
    };

    match under {
        None if after.locked && !matches!(after.mode, Some(CheckMode::Observe | CheckMode::Enforce)) => {
            return Err(invalid("a locked check must be on: choose Observe or Block, or unlock the check first"));
        }
        Some(default) if default.checks.iter().any(|c| c.locked && c.known() == Some(of)) => {
            let floor = unlocked(Some(default), None, Place::Default).value(patch.kind, patch.check);
            let wanted = Check {
                mode: after.mode.filter(|_| after.mode != before.mode).unwrap_or(floor.mode),
                on_error: after.on_error.filter(|_| after.on_error != before.on_error).unwrap_or(floor.on_error),
                level: after.level.filter(|_| after.level != before.level).unwrap_or(floor.level),
                ..floor
            };
            if !wanted.accepted_under(floor) {
                return Err(ApiError::bad_request(
                    "the Default profile locks this check: a profile can be stricter, never weaker",
                )
                .code(ApiErrorCode::GuardrailCheckLocked));
            }
        }
        _ => {}
    }

    match place {
        Some(i) if after.states_something() => own.checks[i] = after,
        Some(i) => {
            own.checks.remove(i);
        }
        None if after.states_something() => own.checks.push(after),
        None => {}
    }
    Ok(())
}

// ===========================================================================
// helpers
// ===========================================================================

/// The tenant's **default** guardrail profile, with the tenant's detectors.
/// This is the policy that screens tenant-level config
/// artifacts — surfaces where no workspace exists to resolve a per-workspace
/// profile (the A2A agent card at ingestion). A tenant with no Default profile,
/// or one that owns nothing, runs the built-in values, as the proxy does for an
/// unassigned workspace.
pub(crate) async fn load_default_resolved(
    conn: &mut Scoped,
    tenant_id: TenantId,
) -> Result<GuardrailSettings, ApiError> {
    let (classifiers, questions) = super::detectors::load_used(conn, tenant_id).await?;
    let grants = crate::secret_refs::grants(conn).await?;
    let detectors = Detectors::open(&classifiers, &questions, streamscope_core::crypto::ring(), &grants);
    let profiles = GuardrailProfiles::load(conn, tenant_id).await?;
    Ok(GuardrailSettings::resolve(&settle(profiles.default_own(), None, Place::Default), &detectors))
}

/// One guardrail profile of the tenant, with what it owns.
#[derive(Debug, Clone)]
pub(crate) struct ProfileState {
    id: ProfileId,
    is_default: bool,
    standalone: bool,
    own: GuardrailProfileOwn,
}

impl ProfileState {
    fn place(&self) -> Place {
        match (self.is_default, self.standalone) {
            (true, _) => Place::Default,
            (false, true) => Place::Standalone,
            (false, false) => Place::Layered,
        }
    }
}

/// Every guardrail profile of a tenant: what one of them does cannot be told
/// without the Default.
///
/// INVARIANT: the config build loads this, so it reads the tables of
/// `config_builder::BODY_TABLES` and no other.
#[derive(Debug, Clone)]
pub(crate) struct GuardrailProfiles {
    all: Vec<ProfileState>,
}

/// A `guardrail_checks` row.
#[derive(sqlx::FromRow)]
struct CheckRow {
    profile_id: Uuid,
    checkpoint: String,
    kind: String,
    mode: Option<String>,
    on_error: Option<String>,
    level: Option<String>,
    notify: Option<bool>,
    spotlight: Option<bool>,
    locked: bool,
}

/// The `own_*` columns of a `guardrail_policies` row.
#[derive(sqlx::FromRow)]
struct OwnValuesRow {
    profile_id: Uuid,
    own_pii_threshold: Option<f32>,
    own_pii_entities: Option<Vec<String>>,
    own_pii_placeholder: Option<String>,
}

fn load_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("load guardrail {what}: {e}");
        ApiError::internal("failed to load settings")
    }
}

fn write_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("write guardrail {what}: {e}");
        ApiError::internal("failed to update settings")
    }
}

/// A stored name as this build reads it. One it cannot read counts as no value,
/// and is logged: it is never taken for a value nobody stored.
fn stored_name<T: serde::de::DeserializeOwned>(row: &CheckRow, value: Option<&str>) -> Option<T> {
    let value = value?;
    serde_json::from_value(serde_json::Value::String(value.to_string()))
        .inspect_err(|e| {
            tracing::error!(
                profile = %row.profile_id, check = %row.checkpoint, kind = %row.kind, value,
                "a stored guardrail value cannot be read and counts as none: {e}"
            );
        })
        .ok()
}

impl From<CheckRow> for StoredCheck {
    fn from(row: CheckRow) -> Self {
        Self {
            mode: stored_name(&row, row.mode.as_deref()),
            on_error: stored_name(&row, row.on_error.as_deref()),
            level: stored_name(&row, row.level.as_deref()),
            notify: row.notify,
            spotlight: row.spotlight,
            locked: row.locked,
            check: row.checkpoint,
            kind: row.kind,
        }
    }
}

impl GuardrailProfiles {
    /// Tenant bound explicitly (defense-in-depth on top of RLS).
    pub(crate) async fn load(conn: &mut Scoped, tenant_id: TenantId) -> Result<Self, ApiError> {
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as(
            "SELECT id, is_default, standalone FROM profiles \
             WHERE tenant_id = $1 AND kind = 'guardrail' ORDER BY id",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("profiles"))?;
        let checks: Vec<CheckRow> = sqlx::query_as(
            "SELECT profile_id, checkpoint, kind, mode, on_error, level, notify, spotlight, locked \
             FROM guardrail_checks WHERE tenant_id = $1 ORDER BY profile_id, kind, checkpoint",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("checks"))?;
        let values: Vec<OwnValuesRow> = sqlx::query_as(
            "SELECT profile_id, own_pii_threshold, own_pii_entities, own_pii_placeholder \
             FROM guardrail_policies WHERE tenant_id = $1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("values"))?;

        let mut own: HashMap<Uuid, GuardrailProfileOwn> = HashMap::new();
        for row in checks {
            own.entry(row.profile_id).or_default().checks.push(row.into());
        }
        for row in values {
            if let Some(score) = row.own_pii_threshold.filter(|v| !(0.0..=1.0).contains(v)) {
                tracing::error!(profile = %row.profile_id, %score, "a stored guardrail threshold is not between 0 and 1 and counts as none");
            }
            let entry = own.entry(row.profile_id).or_default();
            entry.pii_threshold = row.own_pii_threshold;
            entry.pii_entities = row.own_pii_entities;
            entry.pii_placeholder = row.own_pii_placeholder;
        }
        Ok(Self {
            all: rows
                .into_iter()
                .map(|(id, is_default, standalone)| ProfileState {
                    id: ProfileId::new(id),
                    is_default,
                    standalone,
                    own: GuardrailProfileOwn { profile_id: id, ..own.remove(&id).unwrap_or_default() },
                })
                .collect(),
        })
    }

    fn get(&self, id: ProfileId) -> Result<&ProfileState, ApiError> {
        self.all
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| ApiError::not_found("guardrail profile not found", ApiErrorCode::ProfileNotFound))
    }

    fn default_own(&self) -> Option<&GuardrailProfileOwn> {
        self.all.iter().find(|p| p.is_default).map(|p| &p.own)
    }

    /// Whether the Default locks a check this build runs. A lock on one it does
    /// not know holds nobody, and could not be removed here.
    pub(crate) fn locked(&self) -> bool {
        self.default_own().is_some_and(GuardrailProfileOwn::locks_any)
    }

    /// What each profile owns, for the config body; one that owns nothing is
    /// left out.
    pub(crate) fn into_own(self) -> Vec<GuardrailProfileOwn> {
        self.all.into_iter().map(|p| p.own).filter(|own| !own.owns_nothing()).collect()
    }

    fn view(&self, profile: &ProfileState, detectors: &[Known]) -> GuardrailPolicyResponse {
        let default = self.default_own();
        let (own, place) = (&profile.own, profile.place());
        let inherited = unlocked(None, default, place);
        let effective = settle(Some(own), default, place);
        let floor = unlocked(default, None, Place::Default);
        let row_in = |p: &GuardrailProfileOwn, of| p.checks.iter().find(|c| c.known() == Some(of)).cloned();
        let built_in = PII_AT.iter().map(|(at, _)| (CheckKind::Pii, *at, None));
        let named = detectors.iter().flat_map(|d| {
            let places = if matches!(d.kind, CheckKind::Question(_)) { QUESTIONS_AT } else { CLASSIFIERS_AT };
            places.into_iter().map(|at| (d.kind, at, Some(d.name.clone())))
        });
        let checks = built_in
            .chain(named)
            .filter_map(|(kind, at, detector)| {
                let (mine, base) = (row_in(own, (kind, at)), default.and_then(|p| row_in(p, (kind, at))));
                let locked = base.as_ref().is_some_and(|c| c.locked);
                let follows = base.is_some() && (locked || place == Place::Layered);
                if kind != CheckKind::Pii && mine.is_none() && !follows {
                    return None;
                }
                let mine = mine.unwrap_or_default();
                Some(GuardrailCheckView {
                    check: at,
                    kind,
                    detector,
                    mode: mine.mode,
                    on_error: mine.on_error,
                    level: mine.level,
                    notify: mine.notify,
                    spotlight: mine.spotlight,
                    inherited: inherited.value(kind, at),
                    locked,
                    floor: (locked && place != Place::Default).then(|| floor.value(kind, at)),
                    effective: effective.value(kind, at),
                })
            })
            .collect();
        GuardrailPolicyResponse {
            checks,
            default_profile_id: self.all.iter().find(|p| p.is_default).map(|p| p.id.uuid()),
            texts: texts(),
            pii: PiiSettingsView {
                entities: own.pii_entities.clone(),
                threshold: score(own.pii_threshold),
                redaction_placeholder: own.pii_placeholder.clone(),
                inherited: inherited.pii,
                effective: effective.pii,
            },
            pii_entity_types: names(PII_ENTITY_TYPES),
            pii_argument_entity_types: names(ARGUMENT_ENTITIES),
        }
    }

    /// A profile as an audit diff records it: what it owns, each check under
    /// `<kind>.<check>`, and its place among the others. `None` once deleted.
    pub(crate) fn audit_view(&self, id: ProfileId) -> Option<serde_json::Value> {
        let profile = self.all.iter().find(|p| p.id == id)?;
        let own = &profile.own;
        // As typed: an f32 widened as it is reads 0.30000001192092896 for 0.3.
        let score = |v: Option<f32>| v.map(|v| v.to_string().parse::<f64>().unwrap_or_else(|_| f64::from(v)));
        let mut view = serde_json::Map::new();
        for c in &own.checks {
            view.insert(
                format!("{}.{}", c.kind, c.check),
                serde_json::json!({
                    "mode": c.mode, "on_error": c.on_error, "level": c.level, "notify": c.notify,
                    "spotlight": c.spotlight, "locked": c.locked,
                }),
            );
        }
        view.insert("pii.threshold".into(), serde_json::json!(score(own.pii_threshold)));
        view.insert("pii.entities".into(), serde_json::json!(own.pii_entities));
        view.insert("pii.redaction_placeholder".into(), serde_json::json!(own.pii_placeholder));
        view.insert("is_default".into(), serde_json::json!(profile.is_default));
        view.insert("standalone".into(), serde_json::json!(profile.standalone));
        Some(serde_json::Value::Object(view))
    }
}

/// A stored score, when it is one.
fn score(value: Option<f32>) -> Option<f32> {
    value.filter(|v| (0.0..=1.0).contains(v))
}

/// Refuse a check that is turned on, in a change of what a profile owns from
/// `before` to `after`, when its detector is not there to be asked, or is a
/// question with no model. `detectors` is read under [`GuardrailLock`]
/// ([`Locked::change`]), which every write takes before it takes a question's model
/// or the default away. A model that goes later is no reason to change a profile:
/// the check fails, and its on-error decides.
fn refuse_unasked(detectors: &[Known], before: &GuardrailProfileOwn, after: &GuardrailProfileOwn) -> Result<(), ApiError> {
    let on = |c: &StoredCheck| c.mode.is_some_and(|mode| mode != CheckMode::Off);
    let was_on = |c: &StoredCheck| before.checks.iter().any(|b| (&b.check, &b.kind) == (&c.check, &c.kind) && on(b));
    for c in after.checks.iter().filter(|c| on(c) && !was_on(c)) {
        let Some((kind, _)) = c.known().filter(|(kind, _)| kind.detector().is_some()) else { continue };
        let detector = detectors.iter().find(|d| d.kind == kind).ok_or_else(no_such_detector)?;
        if !detector.has_model {
            return Err(needs_a_model(&detector.name));
        }
    }
    Ok(())
}

/// The lock every write of guardrail content takes before it reads what it
/// replaces: all the tenant's guardrail profiles, in id order. A check's lock and a
/// promotion each read several profiles, so one profile's row would not
/// serialise them. `NO KEY` leaves a workspace's assignment (a foreign-key
/// check) free to go on.
///
/// The writes are the methods of `Locked<'_, GuardrailLock>`.
///
/// Taken once in a transaction: a second time would meet the profiles created since
/// the first, out of id order, and could wait for a writer that waits for this one.
pub(crate) struct GuardrailLock(pub TenantId);

impl TxLock for GuardrailLock {
    type Read = GuardrailProfiles;

    async fn take(&self, conn: &mut Scoped) -> Result<GuardrailProfiles, ApiError> {
        sqlx::query(
            "SELECT id FROM profiles WHERE tenant_id = $1 AND kind = 'guardrail' ORDER BY id FOR NO KEY UPDATE",
        )
        .bind(self.0.as_uuid())
        .execute(&mut *conn)
        .await
        .map_err(write_failed("profiles (lock)"))?;
        GuardrailProfiles::load(conn, self.0).await
    }
}

impl Locked<'_, GuardrailLock> {
    /// Store what `after` says its profile owns.
    async fn store(&mut self, after: GuardrailProfileOwn) -> Result<(), ApiError> {
        let tenant_id = self.held().0;
        let (conn, profiles) = self.parts();
        let id = ProfileId::new(after.profile_id);
        write_own(conn, tenant_id, &profiles.get(id)?.own, &after).await?;
        profiles.all.iter_mut().filter(|p| p.id == id).for_each(|p| p.own = after.clone());
        Ok(())
    }

    /// Store what an administrator made of a profile, unless it turns on a check
    /// nobody can be asked for. Returns the detectors there are.
    async fn change(&mut self, after: GuardrailProfileOwn) -> Result<Vec<Known>, ApiError> {
        let tenant_id = self.held().0;
        let detectors = load_known(self, tenant_id).await?;
        refuse_unasked(&detectors, &self.read().get(ProfileId::new(after.profile_id))?.own, &after)?;
        self.store(after).await?;
        Ok(detectors)
    }

    /// Give a profile the built-in policy (the per-kind seed adapter for
    /// `kind='guardrail'`). On the Default this removes its locks too.
    pub(crate) async fn seed(&mut self, profile_id: ProfileId) -> Result<(), ApiError> {
        let profiles = self.read();
        let own = written_out(profiles.get(profile_id)?, &ProfilePolicy::default(), profiles);
        let tenant_id = self.held().0;
        self.store(own).await?;
        start_finding_numbers(self, tenant_id, profile_id.uuid()).await.map_err(write_failed("supplied policy"))
    }

    /// Copy a profile's policy onto a new profile (the per-kind copy adapter for
    /// `kind='guardrail'`).
    pub(crate) async fn copy(&mut self, copy: FromTo) -> Result<(), ApiError> {
        let profiles = self.read();
        let own = copied(profiles.get(copy.from)?, profiles.get(copy.to)?, profiles);
        self.store(own).await
    }

    /// Move the Default's locks to the profile about to take its place, with what
    /// they held it to. The caller then changes which profile is the Default.
    pub(crate) async fn promote(&mut self, change: DefaultChange) -> Result<(), ApiError> {
        let profiles = self.read();
        let (old, new) = (profiles.get(change.old)?, profiles.get(change.new)?);
        let own = promoted(&new.own, &old.own, new.place());
        let mut released = old.own.clone();
        released.checks.iter_mut().for_each(|c| c.locked = false);
        self.store(own).await?;
        self.store(released).await
    }
}

/// The statements of [`Locked::store`]: the rows that differ from `before`. A row
/// this build cannot read stays as it is unless it is replaced or removed on purpose.
async fn write_own(
    conn: &mut Scoped,
    tenant_id: TenantId,
    before: &GuardrailProfileOwn,
    after: &GuardrailProfileOwn,
) -> Result<(), ApiError> {
    let profile_id = after.profile_id;
    let in_own = |one: &GuardrailProfileOwn, c: &StoredCheck| {
        one.checks.iter().find(|o| (&o.check, &o.kind) == (&c.check, &c.kind)).cloned()
    };
    for c in &after.checks {
        if in_own(before, c).as_ref() == Some(c) {
            continue;
        }
        sqlx::query(
            "INSERT INTO guardrail_checks \
               (tenant_id, profile_id, checkpoint, kind, mode, on_error, level, notify, spotlight, locked) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (tenant_id, profile_id, checkpoint, kind) DO UPDATE SET \
               mode = EXCLUDED.mode, on_error = EXCLUDED.on_error, level = EXCLUDED.level, \
               notify = EXCLUDED.notify, spotlight = EXCLUDED.spotlight, locked = EXCLUDED.locked, updated_at = now()",
        )
        .bind(tenant_id.as_uuid())
        .bind(profile_id)
        .bind(&c.check)
        .bind(&c.kind)
        .bind(c.mode.map(CheckMode::as_str))
        .bind(c.on_error.map(|on_error| match on_error {
            GuardrailFailMode::Open => "open",
            GuardrailFailMode::Closed => "closed",
        }))
        .bind(c.level.map(FindingLevel::as_str))
        .bind(c.notify)
        .bind(c.spotlight)
        .bind(c.locked)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            // Deleted since it was read, or never there: the transaction is
            // lost, and with it the whole change.
            if super::is_foreign_key_violation(&e) { no_such_detector() } else { write_failed("check")(e) }
        })?;
    }
    for c in before.checks.iter().filter(|c| in_own(after, c).is_none()) {
        sqlx::query(
            "DELETE FROM guardrail_checks \
             WHERE tenant_id = $1 AND profile_id = $2 AND checkpoint = $3 AND kind = $4",
        )
        .bind(tenant_id.as_uuid())
        .bind(profile_id)
        .bind(&c.check)
        .bind(&c.kind)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("check (delete)"))?;
    }
    let same_values = before.pii_threshold == after.pii_threshold
        && before.pii_entities == after.pii_entities
        && before.pii_placeholder == after.pii_placeholder;
    if same_values {
        return Ok(());
    }
    if after.pii_threshold.is_none() && after.pii_entities.is_none() && after.pii_placeholder.is_none() {
        sqlx::query("DELETE FROM guardrail_policies WHERE tenant_id = $1 AND profile_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(profile_id)
            .execute(&mut *conn)
            .await
            .map_err(write_failed("values (delete)"))?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO guardrail_policies (tenant_id, profile_id, own_pii_threshold, own_pii_entities, own_pii_placeholder) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
           own_pii_threshold = EXCLUDED.own_pii_threshold, own_pii_entities = EXCLUDED.own_pii_entities, \
           own_pii_placeholder = EXCLUDED.own_pii_placeholder, updated_at = now()",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id)
    .bind(after.pii_threshold)
    .bind(after.pii_entities.as_deref())
    .bind(after.pii_placeholder.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(write_failed("values"))?;
    Ok(())
}

/// A policy as a profile's own values: every one for a Layered profile, which
/// would follow the Default for a value left out, so a detector of the Default's
/// that the policy does not run is written as off. For another, every value of a
/// detector, and of the built-in search only what differs from its usual value.
fn written_out(profile: &ProfileState, policy: &ProfilePolicy, profiles: &GuardrailProfiles) -> GuardrailProfileOwn {
    let every = profile.place() == Place::Layered;
    let built_in = ProfilePolicy::default();
    let followed = unlocked(None, profiles.default_own(), profile.place());
    let mut pairs: Vec<(CheckKind, Checkpoint)> = Vec::new();
    for (kind, at, _) in policy.iter().chain(followed.iter()) {
        if !pairs.contains(&(kind, at)) {
            pairs.push((kind, at));
        }
    }
    let checks = pairs
        .into_iter()
        .map(|(kind, at)| {
            let value = policy.value(kind, at);
            let whole = StoredCheck::stating(kind, at, value);
            if every || kind != CheckKind::Pii {
                return whole;
            }
            let usual = built_in.value(kind, at);
            StoredCheck {
                mode: whole.mode.filter(|v| *v != usual.mode),
                level: whole.level.filter(|v| *v != usual.level),
                notify: whole.notify.filter(|v| *v != usual.notify),
                ..whole
            }
        })
        .filter(StoredCheck::states_something)
        .collect();
    GuardrailProfileOwn {
        profile_id: profile.id.uuid(),
        checks,
        pii_threshold: (every || policy.pii.threshold != built_in.pii.threshold).then_some(policy.pii.threshold),
        pii_entities: (every || policy.pii.entities != built_in.pii.entities).then(|| policy.pii.entities.clone()),
        pii_placeholder: (every || policy.pii.redaction_placeholder != built_in.pii.redaction_placeholder)
            .then(|| policy.pii.redaction_placeholder.clone()),
    }
}

/// The personal numbers a supplied guardrail profile looks for: those whose check digits or
/// structure tell them from any other number, so that a port, an identifier or a hash in
/// code is left alone. An address, an e-mail or a phone number is ordinary work.
const NUMBERS: &[&str] = &["CREDIT_CARD", "IBAN_CODE", "FR_NIR", "IT_FISCAL_CODE"];

/// Record those numbers in what people send, in a profile that says nothing of them.
/// Masking them is the administrator's decision.
pub(crate) async fn start_finding_numbers(conn: &mut Scoped, tenant_id: TenantId, profile_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind, mode) VALUES ($1, $2, $3, 'pii', 'observe') \
         ON CONFLICT (tenant_id, profile_id, checkpoint, kind) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id)
    .bind(Checkpoint::UserMessages.as_str())
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO guardrail_policies (tenant_id, profile_id, own_pii_entities) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET own_pii_entities = EXCLUDED.own_pii_entities, updated_at = now()",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id)
    .bind(NUMBERS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What a copy of `source` owns, for the profile `dest`. A Layered copy of a
/// Layered profile owns the same values and follows the Default for the same
/// others; any other copy runs what the source ran. No lock is copied (only the
/// Default, never Layered, holds one), and none is baked into the values.
fn copied(source: &ProfileState, dest: &ProfileState, profiles: &GuardrailProfiles) -> GuardrailProfileOwn {
    if (source.place(), dest.place()) != (Place::Layered, Place::Layered) {
        return written_out(dest, &unlocked(Some(&source.own), profiles.default_own(), source.place()), profiles);
    }
    let mut own = GuardrailProfileOwn { profile_id: dest.id.uuid(), ..source.own.clone() };
    own.checks.retain(StoredCheck::is_known);
    own
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        // Guardrail — the tenant-wide switches. Who reads is `/detectors`, what
        // each check does is a profile's.
        .routes(routes!(get_guardrail_settings, update_guardrail_settings))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const CLASSIFIER: CheckKind = CheckKind::Classifier(Uuid::from_u128(1));
    const OTHER: CheckKind = CheckKind::Classifier(Uuid::from_u128(2));
    const QUESTION: CheckKind = CheckKind::Question(Uuid::from_u128(7));

    fn state(is_default: bool, standalone: bool, checks: Vec<StoredCheck>) -> ProfileState {
        let id = Uuid::new_v4();
        ProfileState { id: ProfileId::new(id), is_default, standalone, own: GuardrailProfileOwn { profile_id: id, checks, ..Default::default() } }
    }

    fn cell(kind: CheckKind, at: Checkpoint, mode: Option<CheckMode>, on_error: Option<GuardrailFailMode>, locked: bool) -> StoredCheck {
        StoredCheck { check: at.as_str().into(), kind: kind.as_str().into(), mode, on_error, locked, ..Default::default() }
    }

    fn known(kind: CheckKind, name: &str, has_model: bool) -> Known {
        Known { kind, name: name.into(), has_model }
    }

    /// `rest` on one check.
    fn one(kind: CheckKind, at: Checkpoint, rest: Value) -> Value {
        let mut check = json!({ "check": at, "kind": kind });
        check.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        json!({ "checks": [check] })
    }

    fn patch(own: &mut GuardrailProfileOwn, under: Option<&GuardrailProfileOwn>, body: Value) -> Result<(), ApiErrorCode> {
        let body = serde_json::from_value(body).expect("the body parses");
        apply_policy_patch(own, under, body).map_err(|e| {
            assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
            e.code
        })
    }

    #[test]
    fn a_policy_patch_keeps_what_is_absent_and_null_removes_a_value() {
        let mut own = GuardrailProfileOwn::default();
        let page = |rest: Value| one(CLASSIFIER, Checkpoint::WebPages, rest);
        let every = json!({ "mode": "enforce", "on_error": "closed", "level": "minor", "notify": true, "spotlight": true });
        patch(&mut own, None, page(every)).unwrap();
        patch(&mut own, None, page(json!({ "mode": "observe" }))).unwrap();
        let whole = StoredCheck {
            level: Some(FindingLevel::Minor),
            notify: Some(true),
            spotlight: Some(true),
            ..cell(CLASSIFIER, Checkpoint::WebPages, Some(CheckMode::Observe), Some(GuardrailFailMode::Closed), false)
        };
        assert_eq!(own.checks, [whole]);
        for (value, left) in [("mode", 4), ("on_error", 3), ("level", 2), ("notify", 1)] {
            patch(&mut own, None, page(json!({ value: null }))).unwrap();
            let c = &own.checks[0];
            let stated = [
                c.mode.is_some(), c.on_error.is_some(), c.level.is_some(), c.notify.is_some(), c.spotlight.is_some(),
            ];
            assert_eq!(stated.into_iter().filter(|s| *s).count(), left, "{value}");
        }
        // With its last value gone, the detector is off the text.
        patch(&mut own, None, page(json!({ "spotlight": null }))).unwrap();
        assert!(own.owns_nothing());

        patch(&mut own, None, json!({ "pii": { "threshold": 0.4, "entities": ["US_SSN"], "redaction_placeholder": " <{entity}> " } })).unwrap();
        patch(&mut own, None, json!({ "pii": { "entities": null } })).unwrap();
        assert_eq!(own.pii_threshold, Some(0.4));
        assert_eq!((own.pii_entities.as_deref(), own.pii_placeholder.as_deref()), (None, Some("<{entity}>")));
        patch(&mut own, None, json!({ "pii": { "threshold": null, "redaction_placeholder": null } })).unwrap();
        assert!(own.owns_nothing());
    }

    #[test]
    fn a_policy_patch_refuses_what_it_cannot_mean() {
        use Checkpoint::{McpResults, ModelResponses, ToolArguments, ToolCalls, ToolDescriptions, WebPages};
        let other = GuardrailProfileOwn::default();
        let observe = || json!({ "mode": "observe" });
        for (under, body) in [
            // A kind that does not read this text.
            (None, one(CheckKind::Pii, McpResults, observe())),
            (None, one(CLASSIFIER, ToolArguments, observe())),
            (None, one(CLASSIFIER, ToolCalls, observe())),
            (None, one(QUESTION, ToolDescriptions, observe())),
            (None, one(QUESTION, ModelResponses, observe())),
            // A value that says nothing there.
            (None, one(CheckKind::Pii, ToolArguments, json!({ "on_error": "closed" }))),
            (None, one(QUESTION, ToolCalls, json!({ "mode": "enforce" }))),
            (None, one(QUESTION, ToolCalls, json!({ "on_error": "closed" }))),
            (None, one(QUESTION, WebPages, json!({ "spotlight": true }))),
            (None, one(CLASSIFIER, McpResults, json!({ "spotlight": true }))),
            // A lock is the Default's, and of a check that is on.
            (Some(&other), one(CLASSIFIER, McpResults, json!({ "mode": "observe", "locked": true }))),
            (None, one(CLASSIFIER, McpResults, json!({ "mode": "off", "locked": true }))),
            (None, one(CLASSIFIER, McpResults, json!({ "locked": true }))),
        ] {
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), under, body.clone()), Err(ApiErrorCode::SettingInvalid), "{body}");
        }
        let mcp = one(CLASSIFIER, McpResults, observe())["checks"][0].clone();
        for body in [
            json!({ "checks": [mcp, mcp] }),
            json!({ "pii": { "threshold": 1.01 } }),
            json!({ "pii": { "threshold": -0.01 } }),
            json!({ "pii": { "entities": ["US_SSN", "NOPE"] } }),
            json!({ "pii": { "redaction_placeholder": "[REDACTED]" } }),
        ] {
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), None, body.clone()), Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        // The same values where they mean something, and `null` anywhere.
        for body in [
            one(CheckKind::Pii, ToolArguments, json!({ "mode": "enforce", "on_error": null, "level": "major", "notify": true })),
            one(QUESTION, ToolCalls, json!({ "mode": "observe", "level": "major", "notify": true, "spotlight": null })),
            one(CLASSIFIER, WebPages, json!({ "spotlight": false })),
            json!({ "pii": { "threshold": 0.0 } }),
            json!({ "pii": { "threshold": 1.0 } }),
            // Two detectors of one text are two checks.
            json!({ "checks": [mcp, one(OTHER, McpResults, observe())["checks"][0]] }),
        ] {
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), None, body.clone()), Ok(()), "{body}");
        }
        // A field or a kind that does not exist is refused, at each level.
        for body in [
            json!({ "mode": "enforce" }),
            json!({ "injection": { "threshold": 0.5 } }),
            json!({ "pii": { "enabled": false } }),
            json!({ "checks": [{ "check": "mcp_results", "kind": CLASSIFIER, "steps": [] }] }),
            json!({ "checks": [{ "check": "mcp_results", "kind": CLASSIFIER, "level": "huge" }] }),
            // The limit is the detector's.
            json!({ "checks": [{ "check": "mcp_results", "kind": CLASSIFIER, "threshold": 0.5 }] }),
            json!({ "checks": [{ "check": "mcp_results", "kind": "injection", "mode": "observe" }] }),
            json!({ "checks": [{ "check": "mcp_results", "kind": "question:7", "mode": "observe" }] }),
        ] {
            assert!(serde_json::from_value::<UpdateGuardrailPolicyRequest>(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_lock_refuses_only_a_value_the_request_brings_below_it() {
        use CheckMode::{Observe, Off};
        use GuardrailFailMode::{Closed, Open};
        let at = |mode, on_error, level, locked| StoredCheck {
            level: Some(level),
            ..cell(CLASSIFIER, Checkpoint::McpResults, Some(mode), Some(on_error), locked)
        };
        let default = GuardrailProfileOwn { checks: vec![at(Observe, Closed, FindingLevel::Major, true)], ..Default::default() };
        let send = |own: &mut GuardrailProfileOwn, rest: Value| patch(own, Some(&default), one(CLASSIFIER, Checkpoint::McpResults, rest));
        for (body, taken) in [
            (json!({ "mode": "off" }), false),
            (json!({ "mode": "observe" }), true),
            (json!({ "mode": "enforce" }), true),
            (json!({ "on_error": "open" }), false),
            (json!({ "on_error": "closed" }), true),
            (json!({ "level": "minor" }), false),
            (json!({ "level": "major" }), true),
            (json!({ "notify": false }), true),
            (json!({ "mode": "enforce", "on_error": "open" }), false),
            (json!({ "mode": null, "on_error": null, "level": null }), true),
        ] {
            let expected = if taken { Ok(()) } else { Err(ApiErrorCode::GuardrailCheckLocked) };
            assert_eq!(send(&mut GuardrailProfileOwn::default(), body.clone()), expected, "{body}");
        }
        // Stored before the lock: it blocks neither its own removal, nor an
        // edit of another value, nor being sent again.
        let weak = GuardrailProfileOwn { checks: vec![at(Off, Open, FindingLevel::Minor, false)], ..Default::default() };
        for body in [
            json!({ "mode": null }),
            json!({ "on_error": "closed" }),
            json!({ "mode": "off", "on_error": "open", "level": "minor" }),
        ] {
            assert_eq!(send(&mut weak.clone(), body.clone()), Ok(()), "{body}");
        }
        // Another text, another detector and the Default itself are free.
        let off = || json!({ "mode": "off" });
        for (kind, place) in [(CLASSIFIER, Checkpoint::WebPages), (OTHER, Checkpoint::McpResults)] {
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), Some(&default), one(kind, place, off())), Ok(()));
        }
        let unlock = one(CLASSIFIER, Checkpoint::McpResults, json!({ "mode": "off", "locked": false }));
        assert_eq!(patch(&mut default.clone(), None, unlock), Ok(()));
    }

    #[test]
    fn a_profile_shows_its_detectors_those_it_follows_and_those_it_is_held_to() {
        use Checkpoint::{McpResults, WebPages};
        let strict = StoredCheck {
            notify: Some(true),
            ..cell(CLASSIFIER, McpResults, Some(CheckMode::Enforce), Some(GuardrailFailMode::Closed), true)
        };
        let default = state(true, true, vec![strict, cell(QUESTION, WebPages, Some(CheckMode::Observe), None, false)]);
        let (layered, alone) = (state(false, false, vec![]), state(false, true, vec![cell(OTHER, WebPages, Some(CheckMode::Off), None, false)]));
        let profiles = GuardrailProfiles { all: vec![default.clone(), layered.clone(), alone.clone()] };
        let detectors = [known(OTHER, "Backup", true), known(CLASSIFIER, "Main", true), known(QUESTION, "Rude", true)];
        let view = |p: &ProfileState| {
            let checks = profiles.view(p, &detectors).checks;
            assert!(checks[..PII_AT.len()].iter().all(|c| c.kind == CheckKind::Pii && c.detector.is_none()));
            checks[PII_AT.len()..].to_vec()
        };
        let told = |p| view(p).iter().map(|c| (c.detector.clone().unwrap(), c.check, c.mode, c.effective.mode)).collect::<Vec<_>>();
        let (main, rude, backup) = ("Main".to_string(), "Rude".to_string(), "Backup".to_string());
        use CheckMode::{Enforce, Observe, Off};
        assert_eq!(told(&default), [(main.clone(), McpResults, Some(Enforce), Enforce), (rude.clone(), WebPages, Some(Observe), Observe)]);
        assert_eq!(told(&layered), [(main.clone(), McpResults, None, Enforce), (rude, WebPages, None, Observe)]);
        // A Standalone one follows nothing, and is held all the same. One it
        // turned off is still on the text.
        assert_eq!(told(&alone), [(backup, WebPages, Some(Off), Off), (main, McpResults, None, Enforce)]);

        let held = Check {
            mode: Enforce, on_error: GuardrailFailMode::Closed, notify: true, ..Check::built_in(CLASSIFIER, McpResults)
        };
        let [of_default, of_layered, of_alone] = [&default, &layered, &alone].map(|p| view(p).into_iter().find(|c| c.kind == CLASSIFIER).unwrap());
        assert!(of_default.locked && of_layered.locked && of_alone.locked);
        assert_eq!((of_default.floor, of_layered.floor, of_alone.floor), (None, Some(held), Some(held)));
        assert_eq!((of_layered.inherited, of_layered.effective), (held, held));
        assert_eq!((of_alone.inherited.mode, of_alone.effective), (Off, held), "what it follows does not say what the lock accepts");
        assert_eq!(view(&layered).last().map(|c| (c.locked, c.floor)), Some((false, None)));
    }

    #[test]
    fn each_text_names_its_readers_and_what_can_be_set_there() {
        let all = texts();
        let of = |at: Checkpoint| &all.iter().find(|t| t.check == at).unwrap().readers;
        let kinds = |at| of(at).iter().map(|r| r.kind).collect::<Vec<_>>();
        assert_eq!(all.len(), 9);
        assert_eq!(kinds(Checkpoint::UserMessages), [DetectorKind::Classifier, DetectorKind::Question, DetectorKind::Pii]);
        assert_eq!(kinds(Checkpoint::ToolDescriptions), [DetectorKind::Classifier]);
        let [asked] = &of(Checkpoint::ToolCalls)[..] else { panic!("one kind reads a tool call") };
        assert_eq!((asked.kind, asked.can_stop, asked.can_fail, asked.takes_spotlight), (DetectorKind::Question, false, false, false));
        let [page, question] = &of(Checkpoint::WebPages)[..] else { panic!("two kinds read a page") };
        assert!(page.takes_spotlight && !question.takes_spotlight && page.can_fail && question.can_stop);
        assert_eq!((page.built_in.level, question.built_in.level), (FindingLevel::Major, FindingLevel::Minor));
        assert_eq!(of(Checkpoint::UserMessages)[2].built_in.mode, CheckMode::Observe);
        assert!(!of(Checkpoint::UserMessages)[2].can_fail);
    }

    #[test]
    fn a_copy_runs_what_its_source_ran_and_carries_no_lock() {
        use Checkpoint::{McpResults, ToolCalls, UserMessages, WebPages};
        let mut default = state(true, true, vec![
            cell(CLASSIFIER, McpResults, Some(CheckMode::Enforce), None, true),
            cell(QUESTION, ToolCalls, Some(CheckMode::Observe), None, false),
        ]);
        default.own.pii_threshold = Some(0.6);
        let layered = state(false, false, vec![
            cell(CheckKind::Pii, UserMessages, Some(CheckMode::Off), None, false),
            StoredCheck { level: Some(FindingLevel::Minor), ..cell(CLASSIFIER, McpResults, None, None, false) },
        ]);
        let alone = state(false, true, vec![StoredCheck { spotlight: Some(true), ..cell(OTHER, WebPages, Some(CheckMode::Observe), None, false) }]);
        let empty = state(false, true, vec![]);
        let profiles = GuardrailProfiles { all: vec![default.clone(), layered.clone(), alone.clone(), empty.clone()] };
        let places = CLASSIFIERS_AT.into_iter().chain(QUESTIONS_AT).chain(PII_AT.map(|(at, _)| at));
        let pairs: Vec<_> = places.flat_map(|at| [CheckKind::Pii, CLASSIFIER, OTHER, QUESTION].map(|kind| (kind, at))).collect();
        for source in [&default, &layered, &alone, &empty] {
            for dest in [state(false, false, vec![]), state(false, true, vec![])] {
                let own = copied(source, &dest, &profiles);
                assert_eq!(own.profile_id, dest.id.uuid());
                assert!(own.checks.iter().all(|c| !c.locked));
                let runs = unlocked(Some(&own), Some(&default.own), dest.place());
                let ran = unlocked(Some(&source.own), Some(&default.own), source.place());
                for (kind, at) in &pairs {
                    assert_eq!(runs.value(*kind, *at), ran.value(*kind, *at), "{kind:?} {at:?}");
                }
                assert_eq!(runs.pii, ran.pii);
            }
        }
        assert!(copied(&empty, &alone, &profiles).owns_nothing());
        // A Layered copy of a Layered profile goes on following.
        assert_eq!(copied(&layered, &state(false, false, vec![]), &profiles).checks, layered.own.checks);
    }

    /// Only what a change turns on is judged: a profile that names a question
    /// whose model went away can still be edited.
    #[test]
    fn a_check_is_turned_on_only_for_a_detector_that_can_be_asked() {
        let with = |kind, mode| GuardrailProfileOwn { checks: vec![cell(kind, Checkpoint::McpResults, mode, None, false)], ..Default::default() };
        let nothing = GuardrailProfileOwn::default();
        let (on, off) = (with(QUESTION, Some(CheckMode::Observe)), with(QUESTION, Some(CheckMode::Off)));
        let judge = |detectors: &[Known], before: &GuardrailProfileOwn, after: &GuardrailProfileOwn| {
            refuse_unasked(detectors, before, after).map_err(|e| e.code)
        };
        let refused = Err(ApiErrorCode::SettingInvalid);
        assert_eq!(judge(&[known(QUESTION, "Rude", true)], &nothing, &on), Ok(()));
        for detectors in [vec![], vec![known(CheckKind::Question(Uuid::from_u128(8)), "Other", true)], vec![known(QUESTION, "Rude", false)]] {
            assert_eq!(judge(&detectors, &nothing, &on), refused);
            assert_eq!(judge(&detectors, &off, &on), refused);
            assert_eq!(judge(&detectors, &nothing, &off), Ok(()));
            assert_eq!(judge(&detectors, &on, &with(QUESTION, Some(CheckMode::Enforce))), Ok(()), "it was on already");
        }
        // An id names a detector of its kind, and no other.
        let same_id = CheckKind::Classifier(Uuid::from_u128(7));
        assert_eq!(judge(&[known(QUESTION, "Rude", true)], &nothing, &with(same_id, Some(CheckMode::Observe))), refused);
        let pii = GuardrailProfileOwn { checks: vec![cell(CheckKind::Pii, Checkpoint::ToolArguments, Some(CheckMode::Observe), None, false)], ..Default::default() };
        assert_eq!(judge(&[], &nothing, &pii), Ok(()), "the built-in search is always there");
    }
}
