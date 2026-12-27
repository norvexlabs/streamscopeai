//! Guardrail admin endpoints: what the tenant's checks do. Who reads for them is
//! [`super::detectors`].
//!
//! - **Tenant-wide switches** — `GET/PATCH /api/v1/admin/settings/guardrail`
//!   ([`GuardrailFlags`], in `system_settings.guardrail`; the other keys of that
//!   row hold the default detector for the previous release).
//! - **Policy (per-profile)** — `GET/PATCH /api/v1/admin/profiles/{id}/guardrail`
//!   manages what a guardrail profile does at each check
//!   ([`streamscope_core::guardrail::checks`]). A profile stores only the
//!   values it owns: one `guardrail_checks` row per check, one
//!   `guardrail_check_detectors` row per detector it picks, and the `own_*`
//!   columns of `guardrail_policies` for the sensitivity, the types and the
//!   mask text. The other columns of that table restate the policy for the
//!   previous release and are read by nothing else.
//!
//! The proxy folds the tenant's detectors with each reachable profile's policy
//! into one resolved `GuardrailSettings` per profile at snapshot load. A mutation
//! reaches the proxies through the config change triggers.

use std::collections::HashMap;

use axum::extract::Path;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::guardrail::{
    Detectors, GuardrailFailMode, GuardrailFlags, GuardrailPolicy, GuardrailSettings, PII_ENTITY_TYPES,
};
use streamscope_core::guardrail::arguments::ARGUMENT_ENTITIES;
use streamscope_core::guardrail::checks::{
    can_fail, is_check, previous_release_view, promoted, settle, unlocked, Check, CheckKind, CheckMode, Checkpoint, GuardrailProfileOwn,
    PiiRules, Place, ProfilePolicy, StoredCheck, StoredStep, CHECKS,
};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn};

pub(crate) const GUARDRAIL_SETTINGS_KEY: &str = "guardrail";

// ===========================================================================
// Tenant-wide switches — system_settings.guardrail
// ===========================================================================

/// Body for `PATCH /api/v1/admin/settings/guardrail`. An absent field is
/// unchanged; an unknown one is refused, so a detector's setting sent here is
/// never silently ignored.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateGuardrailFlagsRequest {
    #[serde(default)]
    pub spotlight: Option<bool>,
    #[serde(default)]
    pub notify_on_detection: Option<bool>,
}

fn names(types: &[&str]) -> Vec<String> {
    types.iter().map(|s| s.to_string()).collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/settings/guardrail",
    tag = "Guardrail",
    responses(
        (status = 200, description = "The tenant-wide guardrail switches", body = GuardrailFlags),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_guardrail_settings(mut db: TenantConn) -> Result<Json<GuardrailFlags>, ApiError> {
    Ok(Json(load_flags(db.conn()).await?))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/settings/guardrail",
    tag = "Guardrail",
    request_body = UpdateGuardrailFlagsRequest,
    responses(
        (status = 200, description = "Updated switches", body = GuardrailFlags),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse, an unknown field among the reasons", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_guardrail_settings(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Json(body): Json<UpdateGuardrailFlagsRequest>,
) -> Result<Json<GuardrailFlags>, ApiError> {
    let tenant_id = db.tenant_uuid();
    // Only the fields the caller set: the single-statement merge composes them
    // onto the stored value, the previous release's keys beside them included.
    let patch = flags_patch_json(&body);
    let base = super::default_merged::<GuardrailFlags>(&patch);
    let failed = |e| {
        tracing::error!("save the guardrail switches: {e}");
        ApiError::internal("failed to update settings")
    };
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let (old, new) = merge_guardrail_row(&mut tx, tenant_id, &base, &patch).await?;
    tx.commit().await.map_err(failed)?;
    let (before, after) = (GuardrailFlags::from_stored(old.as_ref()), GuardrailFlags::from_stored(Some(&new)));
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

/// Merge `patch` into the tenant's `guardrail` row and return it before and
/// after. A switch in it that is none is written as it is read, or the previous
/// release could read nothing of the row. The caller's transaction holds the
/// row from the first merge to the second.
pub(super) async fn merge_guardrail_row(
    conn: &mut Scoped,
    tenant_id: Uuid,
    base: &serde_json::Value,
    patch: &serde_json::Value,
) -> Result<(Option<serde_json::Value>, serde_json::Value), ApiError> {
    let (old, new) = super::merge_settings_blob(conn, GUARDRAIL_SETTINGS_KEY, tenant_id, base, patch).await?;
    let repairs = GuardrailFlags::repairs(&new);
    if repairs.is_empty() {
        return Ok((old, new));
    }
    let repairs = serde_json::Value::Object(repairs);
    let (_, new) = super::merge_settings_blob(conn, GUARDRAIL_SETTINGS_KEY, tenant_id, &repairs, &repairs).await?;
    Ok((old, new))
}

/// Partial JSON patch of only the switches the caller set. Keys MUST be the
/// serde field names of [`GuardrailFlags`] — the round-trip test guards it.
fn flags_patch_json(body: &UpdateGuardrailFlagsRequest) -> serde_json::Value {
    let mut p = serde_json::Map::new();
    if let Some(v) = body.spotlight {
        p.insert("spotlight".into(), serde_json::json!(v));
    }
    if let Some(v) = body.notify_on_detection {
        p.insert("notify_on_detection".into(), serde_json::json!(v));
    }
    serde_json::Value::Object(p)
}

// ===========================================================================
// Policy (per-profile) — guardrail_checks + guardrail_policies.own_*
// ===========================================================================

/// Response for `GET /api/v1/admin/profiles/{id}/guardrail`: what the profile
/// does at each check, and what each check is read with.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailPolicyResponse {
    /// Every check the gateway runs, in display order: its own, then each
    /// enabled expert that reads while a request passes, at each place it reads.
    pub checks: Vec<GuardrailCheckView>,
    pub injection: InjectionSettingsView,
    pub pii: PiiSettingsView,
    /// The closed set of PII entity types the in-process detector recognizes —
    /// the options the UI offers in the PII entity allowlist. Server-owned.
    pub pii_entity_types: Vec<String>,
    /// Those of `pii_entity_types` that the `tool_arguments` check looks for. It
    /// finds a type that is here and among the profile's own `entities`.
    pub pii_argument_entity_types: Vec<String>,
}

/// One check of a profile. `null` is "no value of its own": a Layered profile
/// follows the Default, any other takes the built-in value.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GuardrailCheckView {
    /// Where the text comes from.
    pub check: Checkpoint,
    /// What is looked for: `injection`, `pii`, or `expert:<id>`, what an expert
    /// is asked (`/api/v1/admin/experts`).
    pub kind: CheckKind,
    /// The expert's name; `null` for the gateway's own checks.
    #[schema(required)]
    pub expert: Option<String>,
    /// This profile's own mode.
    #[schema(required)]
    pub mode: Option<CheckMode>,
    /// This profile's own choice for a text that could not be read; always
    /// `null` for `pii`, whose detector cannot fail, and for `tool_calls`, which
    /// only records.
    #[schema(required)]
    pub on_error: Option<GuardrailFailMode>,
    /// What `null` comes to here, locks aside.
    pub inherited: Check,
    /// The Default profile locks this check: no profile goes below its values.
    pub locked: bool,
    /// The least this profile may choose: the Default's values of a check it
    /// locks. `null` when the check is not locked, and on the Default itself.
    #[schema(required, nullable)]
    pub floor: Option<Check>,
    /// What the gateway runs, the lock included.
    pub effective: Check,
    /// The detectors this profile picks for the check; `null` when it picks
    /// none. Only `injection` has any: `pii` has its own detector, and an expert
    /// asks its model.
    #[schema(required)]
    pub steps: Option<Vec<GuardrailCheckStep>>,
    /// What `null` comes to here, locks aside; empty: the organisation's
    /// default detector.
    pub inherited_steps: Vec<GuardrailCheckStep>,
    /// Who is asked: the Default's choice while it locks the check. Empty: the
    /// organisation's default detector.
    pub effective_steps: Vec<GuardrailCheckStep>,
}

/// One detector a check asks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GuardrailCheckStep {
    /// When it is asked. This version runs one step, `1`, with one detector.
    #[serde(default = "first_step")]
    pub step: i32,
    pub detector_id: Uuid,
    /// A score under this is clean. Not taken by this version: `null`.
    #[serde(default)]
    pub clean_below: Option<f32>,
}

fn first_step() -> i32 {
    1
}

impl From<&StoredStep> for GuardrailCheckStep {
    fn from(s: &StoredStep) -> Self {
        Self { step: s.step, detector_id: s.detector_id, clean_below: s.clean_below }
    }
}

/// The sensitivity of the prompt-injection checks.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InjectionSettingsView {
    /// This profile's own threshold (0 to 1; a lower one finds more).
    #[schema(required)]
    pub threshold: Option<f32>,
    pub inherited_threshold: f32,
    /// What the gateway uses. While the Default locks an injection check it is
    /// never above the Default's.
    pub effective_threshold: f32,
}

/// How personal information is found and masked.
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
    pub injection: Option<InjectionSettingsPatch>,
    #[serde(default)]
    pub pii: Option<PiiSettingsPatch>,
}

/// The change of one check.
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
    /// On the Default profile only: hold every other profile, and a workspace
    /// turned Off, to at least this check. The check must be on.
    #[serde(default)]
    pub locked: Option<bool>,
    /// The detectors the check asks. This version takes one: one step, `1`, with
    /// one detector. `null` or an empty list: no pick of its own. Only for
    /// `injection`.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<Vec<GuardrailCheckStep>>, nullable)]
    pub steps: Option<Option<Vec<GuardrailCheckStep>>>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InjectionSettingsPatch {
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<f32>, nullable)]
    pub threshold: Option<Option<f32>>,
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
    path = "/api/v1/admin/profiles/{id}/guardrail",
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
    let tenant_id = db.tenant_uuid();
    let profiles = GuardrailProfiles::load(db.conn(), tenant_id).await?;
    let experts = super::expert_questions::live_experts(db.conn(), tenant_id).await?;
    Ok(Json(profiles.view(profiles.get(id)?, &experts)))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/profiles/{id}/guardrail",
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
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateGuardrailPolicyRequest>,
) -> Result<Json<GuardrailPolicyResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("begin guardrail policy tx: {e}");
        ApiError::internal("failed to update settings")
    })?;
    let before = lock_profiles(&mut tx, tenant_id).await?;
    let experts = super::expert_questions::live_experts(&mut tx, tenant_id).await?;
    let profile = before.get(id)?;
    let mut own = profile.own.clone();
    let no_default = GuardrailProfileOwn::default();
    let under = (!profile.is_default).then(|| before.default_own().unwrap_or(&no_default));
    apply_policy_patch(&mut own, under, body)?;
    refuse_unasked(&experts, &profile.own, &own)?;
    store_own(&mut tx, tenant_id, &profile.own, &own).await?;
    let after = project_previous_release(&mut tx, tenant_id).await?;
    tx.commit().await.map_err(|e| {
        tracing::error!("commit guardrail policy tx: {e}");
        ApiError::internal("failed to update settings")
    })?;

    audit_sink.record(before.audit_view(id).as_ref(), after.audit_view(id).as_ref());
    Ok(Json(after.view(after.get(id)?, &experts)))
}

fn expert_of(c: &StoredCheck) -> Option<Uuid> {
    match CheckKind::named(&c.kind) {
        Some(CheckKind::Expert(id)) => Some(id),
        _ => None,
    }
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
    if let Some(threshold) = body.injection.and_then(|p| p.threshold) {
        own.threshold = valid_score(threshold, "injection.threshold must be between 0.0 and 1.0")?;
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

fn apply_check_patch(
    own: &mut GuardrailProfileOwn,
    under: Option<&GuardrailProfileOwn>,
    patch: &GuardrailCheckPatch,
) -> Result<(), ApiError> {
    if !is_check(patch.kind, patch.check) {
        return Err(invalid("no such check: this kind is not looked for in this text"));
    }
    let has_steps = patch.steps.iter().flatten().any(|steps| !steps.is_empty());
    if matches!(patch.on_error, Some(Some(_))) && !can_fail(patch.kind, patch.check) {
        return Err(invalid(if patch.kind == CheckKind::Pii {
            "a pii check takes no on_error: its detector cannot fail"
        } else {
            "the check of tool calls takes no on_error: a call nobody judged goes through, and is recorded as not checked"
        }));
    }
    if patch.check == Checkpoint::ToolCalls && patch.mode == Some(Some(CheckMode::Enforce)) {
        return Err(invalid("the check of tool calls only records: choose Observe or Off"));
    }
    if patch.locked.is_some() && under.is_some() {
        return Err(invalid("only the Default profile can lock a check"));
    }
    if has_steps && patch.kind == CheckKind::Pii {
        return Err(invalid("a pii check takes no steps: it has its own detector"));
    }
    if has_steps && matches!(patch.kind, CheckKind::Expert(_)) {
        return Err(invalid("an expert's check takes no steps: the expert has its model"));
    }
    let names = |c: &StoredCheck| c.check == patch.check.as_str() && c.kind == patch.kind.as_str();
    let place = own.checks.iter().position(names);
    let before = place.map_or_else(
        || StoredCheck {
            check: patch.check.as_str().to_string(),
            kind: patch.kind.as_str().to_string(),
            mode: None,
            on_error: None,
            locked: false,
            steps: Vec::new(),
        },
        |i| own.checks[i].clone(),
    );
    let mut after = before.clone();
    after.mode = patch.mode.unwrap_or(after.mode);
    after.on_error = patch.on_error.unwrap_or(after.on_error);
    after.locked = patch.locked.unwrap_or(after.locked);
    if let Some(steps) = &patch.steps {
        after.steps = accepted_steps(steps.as_deref().unwrap_or_default(), &before.steps)?;
    }

    match under {
        None if after.locked && !matches!(after.mode, Some(CheckMode::Observe | CheckMode::Enforce)) => {
            return Err(invalid("a locked check must be on: choose Observe or Block, or unlock the check first"));
        }
        Some(default) if default.checks.iter().any(|c| c.locked && names(c)) => {
            let floor = unlocked(Some(default), None, Place::Default).value(patch.kind, patch.check);
            let wanted = Check {
                mode: after.mode.filter(|_| after.mode != before.mode).unwrap_or(floor.mode),
                on_error: after.on_error.filter(|_| after.on_error != before.on_error).unwrap_or(floor.on_error),
            };
            if !wanted.accepted_under(floor) {
                return Err(ApiError::bad_request(
                    "the Default profile locks this check: a profile can be stricter, never weaker",
                )
                .code(ApiErrorCode::GuardrailCheckLocked));
            }
            // Two detectors cannot be told stricter from weaker: the lock's are
            // the ones asked.
            let asked = default.checks.iter().find(|c| names(c)).map_or(&[] as &[StoredStep], |c| c.steps.as_slice());
            if !after.steps.is_empty() && after.steps != before.steps && after.steps != asked {
                return Err(ApiError::bad_request(
                    "the Default profile locks this check: it asks the Default's detector",
                )
                .code(ApiErrorCode::GuardrailCheckLocked));
            }
        }
        _ => {}
    }

    match place {
        Some(i) if states_something(&after) => own.checks[i] = after,
        Some(i) => {
            own.checks.remove(i);
        }
        None if states_something(&after) => own.checks.push(after),
        None => {}
    }
    Ok(())
}

/// The steps a request asks for, when this build can run them. Those stored are
/// taken back as they are, a later release's included: a client may send the
/// whole check again.
fn accepted_steps(asked: &[GuardrailCheckStep], stored: &[StoredStep]) -> Result<Vec<StoredStep>, ApiError> {
    let steps: Vec<StoredStep> = asked
        .iter()
        .map(|s| StoredStep { step: s.step, detector_id: s.detector_id, clean_below: s.clean_below })
        .collect();
    if steps == stored {
        return Ok(steps);
    }
    match steps.as_slice() {
        [] | [StoredStep { step: 1, clean_below: None, .. }] => Ok(steps),
        [_] => Err(invalid("steps: this version runs step 1 only, with no clean_below")),
        _ => Err(invalid("steps: this version asks one detector per check")),
    }
}

/// Whether a stored check says anything: one that does not is not kept.
fn states_something(c: &StoredCheck) -> bool {
    has_row(c) || !c.steps.is_empty()
}

/// Whether a stored check has a `guardrail_checks` row: a pick alone has none.
fn has_row(c: &StoredCheck) -> bool {
    c.mode.is_some() || c.on_error.is_some() || c.locked
}

// ===========================================================================
// helpers
// ===========================================================================

/// The tenant-wide switches (the built-in ones when nothing is stored). The
/// connection must be tenant-scoped (RLS). Shared with the alert producer
/// (`crate::alerts`), which reads `notify_on_detection`.
pub(crate) async fn load_flags(conn: &mut Scoped) -> Result<GuardrailFlags, ApiError> {
    let raw: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = $1")
            .bind(GUARDRAIL_SETTINGS_KEY)
            .fetch_optional(&mut *conn)
            .await
            .map_err(load_failed("switches"))?;
    Ok(GuardrailFlags::from_stored(raw.as_ref()))
}

/// The score from which the Default profile counts a text as an injection.
pub(crate) async fn default_threshold(conn: &mut Scoped, tenant_id: Uuid) -> Result<f32, ApiError> {
    let profiles = GuardrailProfiles::load(conn, tenant_id).await?;
    Ok(settle(profiles.default_own(), None, Place::Default).threshold)
}

/// The tenant's **default** guardrail profile, with the tenant's detectors.
/// This is the policy that screens tenant-level config
/// artifacts — surfaces where no workspace exists to resolve a per-workspace
/// profile (the A2A agent card at ingestion). A tenant with no Default profile,
/// or one that owns nothing, runs the built-in values, as the proxy does for an
/// unassigned workspace.
pub(crate) async fn load_default_resolved(
    conn: &mut Scoped,
    tenant_id: Uuid,
) -> Result<GuardrailSettings, ApiError> {
    let flags = load_flags(conn).await?;
    let stored = super::detectors::load_used(conn, tenant_id).await?;
    // A card is read for prompt injection alone: the experts are not loaded.
    let detectors = Detectors::open(&stored, streamscope_core::crypto::get_encryption_key().as_ref());
    let profiles = GuardrailProfiles::load(conn, tenant_id).await?;
    let policy = settle(profiles.default_own(), None, Place::Default);
    Ok(GuardrailSettings::resolve(&flags, &policy, &detectors))
}

/// One guardrail profile of the tenant, with what it owns.
#[derive(Debug, Clone)]
pub(crate) struct ProfileState {
    id: Uuid,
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

/// An expert a check can name: one that is on, and reads while a request passes.
#[derive(Debug, Clone)]
pub(crate) struct LiveExpert {
    pub id: Uuid,
    pub name: String,
    pub reads: Vec<Checkpoint>,
    /// It has a model of its own, or the organisation has a default one.
    pub has_model: bool,
}

/// Every guardrail profile of a tenant: what one of them does cannot be told
/// without the Default.
///
/// INVARIANT: the config build loads this, so it reads the tables of
/// `config_builder::BODY_TABLES` and no other. The experts a check can name are
/// asked for beside it (`expert_questions::live_experts`): whether one is on is
/// told by `agent_experts`, whose rows every analysis changes.
#[derive(Debug, Clone)]
pub(crate) struct GuardrailProfiles {
    all: Vec<ProfileState>,
    /// The tenant's default detector.
    default_detector: Option<Uuid>,
}

/// A `guardrail_checks` row.
#[derive(sqlx::FromRow)]
struct CheckRow {
    profile_id: Uuid,
    checkpoint: String,
    kind: String,
    mode: Option<String>,
    on_error: Option<String>,
    locked: bool,
}

/// A `guardrail_check_detectors` row.
#[derive(sqlx::FromRow)]
struct StepRow {
    profile_id: Uuid,
    checkpoint: String,
    kind: String,
    step: i32,
    detector_id: Uuid,
    clean_below: Option<f32>,
}

/// The `own_*` columns of a `guardrail_policies` row.
#[derive(sqlx::FromRow)]
struct OwnValuesRow {
    profile_id: Uuid,
    own_threshold: Option<f32>,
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
    parse_enum(value)
        .inspect_err(|e| {
            tracing::error!(
                profile = %row.profile_id, check = %row.checkpoint, kind = %row.kind, value,
                "a stored guardrail value cannot be read and counts as none: {e}"
            );
        })
        .ok()
}

impl GuardrailProfiles {
    /// Tenant bound explicitly (defense-in-depth on top of RLS).
    pub(crate) async fn load(conn: &mut Scoped, tenant_id: Uuid) -> Result<Self, ApiError> {
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as(
            "SELECT id, is_default, standalone FROM profiles \
             WHERE tenant_id = $1 AND kind = 'guardrail' ORDER BY id",
        )
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("profiles"))?;
        let checks: Vec<CheckRow> = sqlx::query_as(
            "SELECT profile_id, checkpoint, kind, mode, on_error, locked FROM guardrail_checks \
             WHERE tenant_id = $1 ORDER BY profile_id, kind, checkpoint",
        )
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("checks"))?;
        let steps: Vec<StepRow> = sqlx::query_as(
            "SELECT profile_id, checkpoint, kind, step, detector_id, clean_below \
             FROM guardrail_check_detectors WHERE tenant_id = $1 ORDER BY profile_id, kind, checkpoint, step, detector_id",
        )
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("detectors of the checks"))?;
        let default_detector: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM detectors WHERE tenant_id = $1 AND is_guardrail_default")
                .bind(tenant_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(load_failed("default detector"))?;
        let values: Vec<OwnValuesRow> = sqlx::query_as(
            "SELECT profile_id, own_threshold, own_pii_threshold, own_pii_entities, own_pii_placeholder \
             FROM guardrail_policies WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(load_failed("values"))?;

        let mut own: HashMap<Uuid, GuardrailProfileOwn> = HashMap::new();
        for row in checks {
            let stored = StoredCheck {
                mode: stored_name(&row, row.mode.as_deref()),
                on_error: stored_name(&row, row.on_error.as_deref()),
                locked: row.locked,
                check: row.checkpoint,
                kind: row.kind,
                steps: Vec::new(),
            };
            own.entry(row.profile_id).or_default().checks.push(stored);
        }
        for row in steps {
            let step = StoredStep { step: row.step, detector_id: row.detector_id, clean_below: row.clean_below };
            let checks = &mut own.entry(row.profile_id).or_default().checks;
            match checks.iter_mut().find(|c| c.check == row.checkpoint && c.kind == row.kind) {
                Some(check) => check.steps.push(step),
                None => checks.push(StoredCheck {
                    check: row.checkpoint,
                    kind: row.kind,
                    mode: None,
                    on_error: None,
                    locked: false,
                    steps: vec![step],
                }),
            }
        }
        for row in values {
            for score in [row.own_threshold, row.own_pii_threshold].into_iter().flatten() {
                if !(0.0..=1.0).contains(&score) {
                    tracing::error!(profile = %row.profile_id, %score, "a stored guardrail threshold is not between 0 and 1 and counts as none");
                }
            }
            let entry = own.entry(row.profile_id).or_default();
            entry.threshold = row.own_threshold;
            entry.pii_threshold = row.own_pii_threshold;
            entry.pii_entities = row.own_pii_entities;
            entry.pii_placeholder = row.own_pii_placeholder;
        }
        Ok(Self {
            default_detector,
            all: rows
                .into_iter()
                .map(|(id, is_default, standalone)| ProfileState {
                    id,
                    is_default,
                    standalone,
                    own: GuardrailProfileOwn { profile_id: id, ..own.remove(&id).unwrap_or_default() },
                })
                .collect(),
        })
    }

    fn get(&self, id: Uuid) -> Result<&ProfileState, ApiError> {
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
        self.default_own().is_some_and(|d| d.checks.iter().any(|c| c.locked && c.is_known()))
    }

    /// What each profile owns, for the config body; one that owns nothing is
    /// left out.
    pub(crate) fn into_own(self) -> Vec<GuardrailProfileOwn> {
        self.all.into_iter().map(|p| p.own).filter(|own| !own.owns_nothing()).collect()
    }

    fn view(&self, profile: &ProfileState, experts: &[LiveExpert]) -> GuardrailPolicyResponse {
        let default = self.default_own();
        let (own, place) = (&profile.own, profile.place());
        let inherited = unlocked(None, default, place);
        let effective = settle(Some(own), default, place);
        let floor = unlocked(default, None, Place::Default);
        let built_in = CHECKS.iter().map(|(kind, at, _)| (*kind, *at, None));
        let asked = experts.iter().flat_map(|e| e.reads.iter().map(|at| (CheckKind::Expert(e.id), *at, Some(e.name.clone()))));
        let checks = built_in
            .chain(asked)
            .map(|(kind, at, expert)| {
                let row_in = |p: &GuardrailProfileOwn| {
                    p.checks.iter().find(|c| c.kind == kind.as_str() && c.check == at.as_str()).cloned()
                };
                let mine = row_in(own);
                let locked = default.and_then(row_in).is_some_and(|c| c.locked);
                let shown = |steps: &[StoredStep]| steps.iter().map(GuardrailCheckStep::from).collect::<Vec<_>>();
                GuardrailCheckView {
                    check: at,
                    kind,
                    expert,
                    mode: mine.as_ref().and_then(|c| c.mode),
                    on_error: mine.as_ref().and_then(|c| c.on_error),
                    inherited: inherited.value(kind, at),
                    locked,
                    floor: (locked && place != Place::Default).then(|| floor.value(kind, at)),
                    effective: effective.value(kind, at),
                    steps: mine.as_ref().filter(|c| !c.steps.is_empty()).map(|c| shown(&c.steps)),
                    inherited_steps: shown(inherited.steps(kind, at)),
                    effective_steps: shown(effective.steps(kind, at)),
                }
            })
            .collect();
        let score = |v: Option<f32>| v.filter(|v| (0.0..=1.0).contains(v));
        GuardrailPolicyResponse {
            checks,
            injection: InjectionSettingsView {
                threshold: score(own.threshold),
                inherited_threshold: inherited.threshold,
                effective_threshold: effective.threshold,
            },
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
    pub(crate) fn audit_view(&self, id: Uuid) -> Option<serde_json::Value> {
        let profile = self.all.iter().find(|p| p.id == id)?;
        let own = &profile.own;
        // As typed: an f32 widened as it is reads 0.30000001192092896 for 0.3.
        let score = |v: Option<f32>| v.map(|v| v.to_string().parse::<f64>().unwrap_or_else(|_| f64::from(v)));
        let mut view = serde_json::Map::new();
        for c in &own.checks {
            view.insert(
                format!("{}.{}", c.kind, c.check),
                serde_json::json!({ "mode": c.mode, "on_error": c.on_error, "locked": c.locked, "steps": c.steps }),
            );
        }
        view.insert("injection.threshold".into(), serde_json::json!(score(own.threshold)));
        view.insert("pii.threshold".into(), serde_json::json!(score(own.pii_threshold)));
        view.insert("pii.entities".into(), serde_json::json!(own.pii_entities));
        view.insert("pii.redaction_placeholder".into(), serde_json::json!(own.pii_placeholder));
        view.insert("is_default".into(), serde_json::json!(profile.is_default));
        view.insert("standalone".into(), serde_json::json!(profile.standalone));
        Some(serde_json::Value::Object(view))
    }
}

/// Refuse a check that is turned on, in a change of what a profile owns from
/// `before` to `after`, when its expert is not there to be asked, or has no
/// model. INVARIANT: the caller read `experts` under [`lock_profiles`], which every
/// write takes before it deletes an expert, switches it off, or stops it reading
/// somewhere. A model that goes later is no reason to change a profile: the check
/// fails, and its on-error decides.
fn refuse_unasked(experts: &[LiveExpert], before: &GuardrailProfileOwn, after: &GuardrailProfileOwn) -> Result<(), ApiError> {
    let on = |c: &StoredCheck| c.mode.is_some_and(|mode| mode != CheckMode::Off);
    let was_on = |c: &StoredCheck| before.checks.iter().any(|b| (&b.check, &b.kind) == (&c.check, &c.kind) && on(b));
    for c in after.checks.iter().filter(|c| on(c) && !was_on(c)) {
        let Some(id) = expert_of(c) else { continue };
        let expert = experts.iter().find(|e| e.id == id && e.reads.iter().any(|at| at.as_str() == c.check));
        let Some(expert) = expert else {
            return Err(invalid("a check names an expert this organisation does not have, that is switched off, or that does not read there"));
        };
        if !expert.has_model {
            return Err(super::expert_questions::needs_a_model(&expert.name));
        }
    }
    Ok(())
}

/// Take the lock every write of guardrail content takes before it reads what it
/// replaces: all the tenant's guardrail profiles, in id order. A lock, a
/// promotion and the projection each read several profiles, so one profile's
/// row would not serialise them. `NO KEY` leaves a workspace's assignment (a
/// foreign-key check) free to go on.
///
/// A writer then calls [`store_own`] for each profile it changes and
/// [`project_previous_release`] last.
pub(crate) async fn lock_profiles(conn: &mut Scoped, tenant_id: Uuid) -> Result<GuardrailProfiles, ApiError> {
    sqlx::query(
        "SELECT id FROM profiles WHERE tenant_id = $1 AND kind = 'guardrail' ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await
    .map_err(write_failed("profiles (lock)"))?;
    // A statement of its own: it sees what the holders before this one left.
    GuardrailProfiles::load(conn, tenant_id).await
}

/// Write what a profile owns: the rows that differ from `before`, which the
/// caller read under [`lock_profiles`]. A row this build cannot read stays as it
/// is unless it is replaced or removed on purpose.
async fn store_own(
    conn: &mut Scoped,
    tenant_id: Uuid,
    before: &GuardrailProfileOwn,
    after: &GuardrailProfileOwn,
) -> Result<(), ApiError> {
    let profile_id = after.profile_id;
    let same = |a: &StoredCheck, b: &StoredCheck| a.check == b.check && a.kind == b.kind;
    // What `one` says of the check `c`, and nothing when it does not name it.
    let in_own = |one: &GuardrailProfileOwn, c: &StoredCheck| one.checks.iter().find(|o| same(o, c)).cloned();
    for c in after.checks.iter().filter(|c| has_row(c)) {
        if in_own(before, c).is_some_and(|b| (b.mode, b.on_error, b.locked) == (c.mode, c.on_error, c.locked)) {
            continue;
        }
        sqlx::query(
            "INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind, mode, on_error, locked) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (tenant_id, profile_id, checkpoint, kind) DO UPDATE SET \
               mode = EXCLUDED.mode, on_error = EXCLUDED.on_error, locked = EXCLUDED.locked, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(profile_id)
        .bind(&c.check)
        .bind(&c.kind)
        .bind(c.mode.map(CheckMode::as_str))
        .bind(c.on_error.as_ref().map(enum_str))
        .bind(c.locked)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("check"))?;
    }
    for c in &before.checks {
        // A row whose values this build cannot read looks like none: it goes
        // only with its check.
        let left = in_own(after, c);
        if left.as_ref().is_some_and(|a| has_row(a) || !has_row(c)) {
            continue;
        }
        sqlx::query(
            "DELETE FROM guardrail_checks \
             WHERE tenant_id = $1 AND profile_id = $2 AND checkpoint = $3 AND kind = $4",
        )
        .bind(tenant_id)
        .bind(profile_id)
        .bind(&c.check)
        .bind(&c.kind)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("check (delete)"))?;
    }
    store_steps(conn, tenant_id, before, after).await?;
    let same_values = before.threshold == after.threshold
        && before.pii_threshold == after.pii_threshold
        && before.pii_entities == after.pii_entities
        && before.pii_placeholder == after.pii_placeholder;
    if same_values {
        return Ok(());
    }
    // The other columns take their defaults until the projection writes them.
    sqlx::query(
        "INSERT INTO guardrail_policies \
           (tenant_id, profile_id, own_threshold, own_pii_threshold, own_pii_entities, own_pii_placeholder) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
           own_threshold = EXCLUDED.own_threshold, own_pii_threshold = EXCLUDED.own_pii_threshold, \
           own_pii_entities = EXCLUDED.own_pii_entities, own_pii_placeholder = EXCLUDED.own_pii_placeholder, \
           updated_at = now()",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(after.threshold)
    .bind(after.pii_threshold)
    .bind(after.pii_entities.as_deref())
    .bind(after.pii_placeholder.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(write_failed("values"))?;
    Ok(())
}

/// The picks of [`store_own`]: a check's steps are one decision, replaced whole.
async fn store_steps(
    conn: &mut Scoped,
    tenant_id: Uuid,
    before: &GuardrailProfileOwn,
    after: &GuardrailProfileOwn,
) -> Result<(), ApiError> {
    let of = |own: &GuardrailProfileOwn, c: &StoredCheck| {
        own.checks.iter().find(|o| o.check == c.check && o.kind == c.kind).map(|o| o.steps.clone()).unwrap_or_default()
    };
    for c in before.checks.iter().filter(|c| !c.steps.is_empty() && of(after, c) != c.steps) {
        sqlx::query(
            "DELETE FROM guardrail_check_detectors \
             WHERE tenant_id = $1 AND profile_id = $2 AND checkpoint = $3 AND kind = $4",
        )
        .bind(tenant_id)
        .bind(after.profile_id)
        .bind(&c.check)
        .bind(&c.kind)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("detectors of a check (delete)"))?;
    }
    let changed: Vec<&StoredCheck> = after.checks.iter().filter(|c| of(before, c) != c.steps).collect();
    let picked: Vec<Uuid> = changed.iter().flat_map(|c| c.steps.iter().map(|s| s.detector_id)).collect();
    if !picked.is_empty() {
        // The lock each insert takes, for all of them and in the order in which
        // a detector's writer locks: in another, the two could wait for each other.
        sqlx::query("SELECT id FROM detectors WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id FOR KEY SHARE")
            .bind(tenant_id)
            .bind(&picked)
            .execute(&mut *conn)
            .await
            .map_err(write_failed("detectors of a check (lock)"))?;
    }
    for c in changed {
        for s in &c.steps {
            sqlx::query(
                "INSERT INTO guardrail_check_detectors \
                   (tenant_id, profile_id, checkpoint, kind, step, detector_id, clean_below) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(tenant_id)
            .bind(after.profile_id)
            .bind(&c.check)
            .bind(&c.kind)
            .bind(s.step)
            .bind(s.detector_id)
            .bind(s.clean_below)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                // Deleted since it was read: the transaction is lost, and with
                // it the whole change.
                if super::is_foreign_key_violation(&e) { no_such_detector() } else { write_failed("detectors of a check")(e) }
            })?;
        }
    }
    Ok(())
}

/// Write the columns the previous release reads, for every profile whose policy
/// they no longer state: **the last step of every write of guardrail content**,
/// a change of the Default included, since a Layered profile's columns hold the
/// values it follows. Locks are not in them: that release has none.
///
/// A profile that owns nothing has no row, which that release reads as "follow
/// the Default" on a Layered profile and as the built-in values on any other.
/// Returns the profiles as the transaction leaves them.
pub(crate) async fn project_previous_release(
    conn: &mut Scoped,
    tenant_id: Uuid,
) -> Result<GuardrailProfiles, ApiError> {
    let profiles = GuardrailProfiles::load(conn, tenant_id).await?;
    let mut stored: HashMap<Uuid, PolicyRow> =
        load_policy_rows(conn, tenant_id).await?.into_iter().map(|r| (r.profile_id, r.policy)).collect();
    for p in &profiles.all {
        let current = stored.remove(&p.id).map(PolicyRow::into_policy);
        if let Some(Err(e)) = &current {
            tracing::warn!(profile = %p.id, "the previous release's guardrail columns could not be read and are replaced: {e}");
        }
        if p.own.owns_nothing() {
            if current.is_some() {
                sqlx::query("DELETE FROM guardrail_policies WHERE tenant_id = $1 AND profile_id = $2")
                    .bind(tenant_id)
                    .bind(p.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(write_failed("policy (delete)"))?;
            }
            continue;
        }
        let view = previous_release_view(&unlocked(Some(&p.own), profiles.default_own(), p.place()));
        if !matches!(&current, Some(Ok(c)) if *c == view) {
            write_projection(conn, tenant_id, p.id, &view).await?;
        }
    }
    Ok(profiles)
}

/// A policy as a profile's own values: every one for a Layered profile, which
/// would follow the Default for a value left out; for another, only what
/// differs from the built-in value. A check that asks the tenant's default
/// detector names it (`profiles` knows which it is) only where the profile would
/// otherwise follow another pick of the Default.
fn written_out(profile: &ProfileState, policy: &ProfilePolicy, profiles: &GuardrailProfiles) -> GuardrailProfileOwn {
    let every = profile.place() == Place::Layered;
    let built_in = ProfilePolicy::default();
    let followed = unlocked(None, profiles.default_own(), profile.place());
    let steps = |kind, at| {
        let mine = policy.steps(kind, at);
        if !mine.is_empty() || followed.steps(kind, at).is_empty() {
            return mine.to_vec();
        }
        let default = profiles.default_detector.iter();
        default.map(|id| StoredStep { step: 1, detector_id: *id, clean_below: None }).collect()
    };
    let mut asked: Vec<(CheckKind, Checkpoint)> = Vec::new();
    for e in policy.experts().chain(followed.experts()) {
        let one = (CheckKind::Expert(e.expert), e.at);
        if !asked.contains(&one) {
            asked.push(one);
        }
    }
    let checks = CHECKS
        .iter()
        .map(|(kind, at, _)| (*kind, *at))
        .chain(asked)
        .map(|(kind, at)| {
            let (value, usual) = (policy.value(kind, at), built_in.value(kind, at));
            StoredCheck {
                check: at.as_str().to_string(),
                kind: kind.as_str().to_string(),
                mode: (every || value.mode != usual.mode).then_some(value.mode),
                on_error: (can_fail(kind, at) && (every || value.on_error != usual.on_error))
                    .then_some(value.on_error),
                locked: false,
                steps: steps(kind, at),
            }
        })
        .filter(states_something)
        .collect();
    GuardrailProfileOwn {
        profile_id: profile.id,
        checks,
        threshold: (every || policy.threshold != built_in.threshold).then_some(policy.threshold),
        pii_threshold: (every || policy.pii.threshold != built_in.pii.threshold).then_some(policy.pii.threshold),
        pii_entities: (every || policy.pii.entities != built_in.pii.entities).then(|| policy.pii.entities.clone()),
        pii_placeholder: (every || policy.pii.redaction_placeholder != built_in.pii.redaction_placeholder)
            .then(|| policy.pii.redaction_placeholder.clone()),
    }
}

/// Take an expert out of every profile, before it is deleted: the values of the
/// checks that name it, all off. The caller holds [`lock_profiles`], which gave it
/// `profiles`.
pub(crate) async fn forget_expert(
    conn: &mut Scoped,
    tenant_id: Uuid,
    profiles: &GuardrailProfiles,
    expert: Uuid,
) -> Result<(), ApiError> {
    for p in &profiles.all {
        let mut own = p.own.clone();
        own.checks.retain(|c| expert_of(c) != Some(expert));
        store_own(conn, tenant_id, &p.own, &own).await?;
    }
    project_previous_release(conn, tenant_id).await?;
    Ok(())
}

/// Give a profile the built-in policy (the per-kind seed adapter for
/// `kind='guardrail'`). On the Default this removes its locks too.
pub(crate) async fn apply_seed(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid) -> Result<(), ApiError> {
    let profiles = lock_profiles(conn, tenant_id).await?;
    let profile = profiles.get(profile_id)?;
    store_own(conn, tenant_id, &profile.own, &written_out(profile, &ProfilePolicy::default(), &profiles)).await?;
    project_previous_release(conn, tenant_id).await?;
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
    let mut own = GuardrailProfileOwn { profile_id: dest.id, ..source.own.clone() };
    own.checks.retain(StoredCheck::is_known);
    own
}

/// Copy a guardrail profile's policy onto a new profile (the per-kind copy
/// adapter for `kind='guardrail'`).
pub(crate) async fn copy_policy(
    conn: &mut Scoped,
    tenant_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
) -> Result<(), ApiError> {
    let profiles = lock_profiles(conn, tenant_id).await?;
    let (source, dest) = (profiles.get(source_id)?, profiles.get(dest_id)?);
    store_own(conn, tenant_id, &dest.own, &copied(source, dest, &profiles)).await?;
    project_previous_release(conn, tenant_id).await?;
    Ok(())
}

/// Move the Default's locks to the profile about to take its place, with what
/// they held it to. The caller holds [`lock_profiles`], then changes which
/// profile is the Default, then calls [`project_previous_release`].
pub(crate) async fn promote(conn: &mut Scoped, tenant_id: Uuid, old_id: Uuid, new_id: Uuid) -> Result<(), ApiError> {
    let profiles = GuardrailProfiles::load(conn, tenant_id).await?;
    let (old, new) = (profiles.get(old_id)?, profiles.get(new_id)?);
    let own = promoted(&new.own, &old.own, new.place());
    store_own(conn, tenant_id, &new.own, &own).await?;
    let mut released = old.own.clone();
    released.checks.iter_mut().for_each(|c| c.locked = false);
    store_own(conn, tenant_id, &old.own, &released).await
}

/// The columns the previous release reads, as a [`GuardrailPolicy`] row (the
/// `mode`/`fail_mode` enums as snake_case TEXT, `pii` as JSONB). Written by
/// [`project_previous_release`] alone.
#[derive(sqlx::FromRow)]
struct PolicyRow {
    enabled: bool,
    mode: String,
    scan_inbound: bool,
    scan_mcp_results: bool,
    threshold: f32,
    fail_mode: String,
    pii: serde_json::Value,
}

impl PolicyRow {
    fn into_policy(self) -> Result<GuardrailPolicy, serde_json::Error> {
        Ok(GuardrailPolicy {
            enabled: self.enabled,
            mode: parse_enum(&self.mode)?,
            scan_inbound: self.scan_inbound,
            scan_mcp_results: self.scan_mcp_results,
            threshold: self.threshold,
            fail_mode: parse_enum(&self.fail_mode)?,
            pii: serde_json::from_value(self.pii)?,
        })
    }
}

/// `(profile_id, policy)` row.
#[derive(sqlx::FromRow)]
struct ProfilePolicyRow {
    profile_id: Uuid,
    #[sqlx(flatten)]
    policy: PolicyRow,
}

/// Serialize a snake_case serde enum to its string discriminant for a TEXT column.
fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Parse a TEXT column back into a snake_case serde enum.
fn parse_enum<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, serde_json::Error> {
    serde_json::from_value(serde_json::Value::String(s.to_string()))
}

async fn load_policy_rows(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<ProfilePolicyRow>, ApiError> {
    sqlx::query_as(
        "SELECT profile_id, enabled, mode, scan_inbound, scan_mcp_results, threshold, fail_mode, pii \
         FROM guardrail_policies WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(load_failed("policies"))
}

/// Every profile's policy as the previous release reads it, for the part of the
/// config body an edge of that release takes. A row that does not read is
/// dropped with a warning rather than failing the whole tenant.
pub(crate) async fn load_all_policies(
    conn: &mut Scoped,
    tenant_id: Uuid,
) -> Result<Vec<(Uuid, GuardrailPolicy)>, ApiError> {
    Ok(load_policy_rows(conn, tenant_id)
        .await?
        .into_iter()
        .filter_map(|r| {
            let pid = r.profile_id;
            match r.policy.into_policy() {
                Ok(p) => Some((pid, p)),
                Err(e) => {
                    tracing::warn!(profile = %pid, error = %e, "skipping malformed guardrail policy");
                    None
                }
            }
        })
        .collect())
}

async fn write_projection(
    conn: &mut Scoped,
    tenant_id: Uuid,
    profile_id: Uuid,
    p: &GuardrailPolicy,
) -> Result<(), ApiError> {
    let pii = serde_json::to_value(&p.pii).map_err(|e| {
        tracing::error!("serialize guardrail pii: {e}");
        ApiError::internal("failed to update settings")
    })?;
    sqlx::query(
        "INSERT INTO guardrail_policies \
           (tenant_id, profile_id, enabled, mode, scan_inbound, scan_mcp_results, threshold, fail_mode, pii, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now()) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
           enabled = EXCLUDED.enabled, mode = EXCLUDED.mode, scan_inbound = EXCLUDED.scan_inbound, \
           scan_mcp_results = EXCLUDED.scan_mcp_results, \
           threshold = EXCLUDED.threshold, fail_mode = EXCLUDED.fail_mode, pii = EXCLUDED.pii, \
           updated_at = now()",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(p.enabled)
    .bind(enum_str(&p.mode))
    .bind(p.scan_inbound)
    .bind(p.scan_mcp_results)
    .bind(p.threshold)
    .bind(enum_str(&p.fail_mode))
    .bind(&pii)
    .execute(&mut *conn)
    .await
    .map_err(write_failed("policy"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use streamscope_core::guardrail::checks::EXPERTS_AT;

    use super::*;

    // A typo'd JSON key would silently no-op the SQL `value || patch` merge:
    // every switch set to the opposite of its default survives a round trip.
    #[test]
    fn a_switch_patch_round_trips_and_holds_only_what_was_set() {
        let body = UpdateGuardrailFlagsRequest { spotlight: Some(false), notify_on_detection: Some(true) };
        let merged = super::super::default_merged::<GuardrailFlags>(&flags_patch_json(&body));
        assert_eq!(GuardrailFlags::from_stored(Some(&merged)), GuardrailFlags { spotlight: false, notify_on_detection: true });
        assert_eq!(flags_patch_json(&UpdateGuardrailFlagsRequest::default()), serde_json::json!({}));
        // A detector's setting is refused here, not ignored.
        let old = serde_json::json!({ "classifier_url": "http://c.test" });
        assert!(serde_json::from_value::<UpdateGuardrailFlagsRequest>(old).is_err());
    }

    fn state(is_default: bool, standalone: bool, checks: Vec<StoredCheck>) -> ProfileState {
        let id = Uuid::new_v4();
        ProfileState { id, is_default, standalone, own: GuardrailProfileOwn { profile_id: id, checks, ..Default::default() } }
    }

    fn cell(kind: CheckKind, at: Checkpoint, mode: Option<CheckMode>, on_error: Option<GuardrailFailMode>, locked: bool) -> StoredCheck {
        StoredCheck { check: at.as_str().into(), kind: kind.as_str().into(), mode, on_error, locked, steps: vec![] }
    }

    fn pick(detector: u128) -> Vec<StoredStep> {
        vec![StoredStep { step: 1, detector_id: Uuid::from_u128(detector), clean_below: None }]
    }

    fn of(all: Vec<ProfileState>) -> GuardrailProfiles {
        GuardrailProfiles { all, default_detector: Some(Uuid::from_u128(99)) }
    }

    fn patch(own: &mut GuardrailProfileOwn, under: Option<&GuardrailProfileOwn>, body: serde_json::Value) -> Result<(), ApiErrorCode> {
        let body = serde_json::from_value(body).expect("the body parses");
        apply_policy_patch(own, under, body).map_err(|e| {
            assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
            e.code
        })
    }

    #[test]
    fn a_policy_patch_keeps_what_is_absent_and_null_removes_a_value() {
        let mut own = GuardrailProfileOwn::default();
        let mcp = |rest: serde_json::Value| {
            let mut check = serde_json::json!({ "check": "mcp_results", "kind": "injection" });
            check.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
            serde_json::json!({ "checks": [check] })
        };
        patch(&mut own, None, mcp(serde_json::json!({ "mode": "enforce", "on_error": "closed" }))).unwrap();
        patch(&mut own, None, mcp(serde_json::json!({ "mode": "observe" }))).unwrap();
        let row = |mode, on_error| cell(CheckKind::Injection, Checkpoint::McpResults, mode, on_error, false);
        assert_eq!(own.checks, [row(Some(CheckMode::Observe), Some(GuardrailFailMode::Closed))]);
        patch(&mut own, None, mcp(serde_json::json!({ "mode": null }))).unwrap();
        assert_eq!(own.checks, [row(None, Some(GuardrailFailMode::Closed))]);
        // With its last value gone, the row is.
        patch(&mut own, None, mcp(serde_json::json!({ "on_error": null }))).unwrap();
        assert!(own.owns_nothing());

        patch(&mut own, None, serde_json::json!({
            "injection": { "threshold": 0.8 },
            "pii": { "threshold": 0.4, "entities": ["US_SSN"], "redaction_placeholder": " <{entity}> " },
        })).unwrap();
        patch(&mut own, None, serde_json::json!({ "pii": { "entities": null } })).unwrap();
        assert_eq!((own.threshold, own.pii_threshold), (Some(0.8), Some(0.4)));
        assert_eq!((own.pii_entities.as_deref(), own.pii_placeholder.as_deref()), (None, Some("<{entity}>")));
        patch(&mut own, None, serde_json::json!({
            "injection": { "threshold": null }, "pii": { "threshold": null, "redaction_placeholder": null },
        })).unwrap();
        assert!(own.owns_nothing());
    }

    #[test]
    fn a_policy_patch_refuses_what_it_cannot_mean() {
        let other = GuardrailProfileOwn::default();
        let check = |c: serde_json::Value| serde_json::json!({ "checks": [c] });
        let mcp = serde_json::json!({ "check": "mcp_results", "kind": "injection", "mode": "observe" });
        for (under, body, code) in [
            (None, check(serde_json::json!({ "check": "mcp_results", "kind": "pii", "mode": "observe" })), ApiErrorCode::SettingInvalid),
            (None, check(serde_json::json!({ "check": "tool_arguments", "kind": "injection", "mode": "observe" })), ApiErrorCode::SettingInvalid),
            (None, check(serde_json::json!({ "check": "tool_arguments", "kind": "pii", "on_error": "closed" })), ApiErrorCode::SettingInvalid),
            (None, check(serde_json::json!({ "check": "user_messages", "kind": "pii", "on_error": "closed" })), ApiErrorCode::SettingInvalid),
            (Some(&other), check(serde_json::json!({ "check": "mcp_results", "kind": "injection", "mode": "observe", "locked": true })), ApiErrorCode::SettingInvalid),
            (None, check(serde_json::json!({ "check": "mcp_results", "kind": "injection", "mode": "off", "locked": true })), ApiErrorCode::SettingInvalid),
            (None, check(serde_json::json!({ "check": "mcp_results", "kind": "injection", "locked": true })), ApiErrorCode::SettingInvalid),
            (None, serde_json::json!({ "checks": [mcp, mcp] }), ApiErrorCode::ValidationFailed),
            (None, serde_json::json!({ "injection": { "threshold": 1.01 } }), ApiErrorCode::ValidationFailed),
            (None, serde_json::json!({ "pii": { "threshold": -0.01 } }), ApiErrorCode::ValidationFailed),
            (None, serde_json::json!({ "pii": { "entities": ["US_SSN", "NOPE"] } }), ApiErrorCode::ValidationFailed),
            (None, serde_json::json!({ "pii": { "redaction_placeholder": "[REDACTED]" } }), ApiErrorCode::ValidationFailed),
        ] {
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), under, body.clone()), Err(code), "{body}");
        }
        assert_eq!(patch(&mut GuardrailProfileOwn::default(), None,
            check(serde_json::json!({ "check": "tool_arguments", "kind": "pii", "mode": "enforce" }))), Ok(()));
        for edge in [0.0, 1.0] {
            let body = serde_json::json!({ "injection": { "threshold": edge }, "pii": { "threshold": edge } });
            assert_eq!(patch(&mut GuardrailProfileOwn::default(), None, body), Ok(()));
        }
        // A field that does not exist is refused, at each level.
        for body in [
            serde_json::json!({ "mode": "enforce" }),
            serde_json::json!({ "scan_inbound": true }),
            serde_json::json!({ "pii": { "enabled": false } }),
            serde_json::json!({ "injection": { "fail_mode": "open" } }),
            serde_json::json!({ "checks": [{ "check": "mcp_results", "kind": "injection", "enabled": true }] }),
        ] {
            assert!(serde_json::from_value::<UpdateGuardrailPolicyRequest>(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_lock_refuses_only_a_value_the_request_brings_below_it() {
        use CheckMode::{Observe, Off};
        use GuardrailFailMode::{Closed, Open};
        let at = |mode, on_error, locked| cell(CheckKind::Injection, Checkpoint::McpResults, mode, on_error, locked);
        let default = GuardrailProfileOwn { checks: vec![at(Some(Observe), Some(Closed), true)], ..Default::default() };
        let send = |own: &mut GuardrailProfileOwn, rest: serde_json::Value| {
            let mut check = serde_json::json!({ "check": "mcp_results", "kind": "injection" });
            check.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
            patch(own, Some(&default), serde_json::json!({ "checks": [check] }))
        };
        for (body, taken) in [
            (serde_json::json!({ "mode": "off" }), false),
            (serde_json::json!({ "mode": "observe" }), true),
            (serde_json::json!({ "mode": "enforce" }), true),
            (serde_json::json!({ "on_error": "open" }), false),
            (serde_json::json!({ "on_error": "closed" }), true),
            (serde_json::json!({ "mode": "enforce", "on_error": "open" }), false),
            (serde_json::json!({ "mode": null, "on_error": null }), true),
        ] {
            let expected = if taken { Ok(()) } else { Err(ApiErrorCode::GuardrailCheckLocked) };
            assert_eq!(send(&mut GuardrailProfileOwn::default(), body.clone()), expected, "{body}");
        }
        // Stored before the lock: it blocks neither its own removal, nor an
        // edit of the other half, nor being sent again.
        let weak = GuardrailProfileOwn { checks: vec![at(Some(Off), Some(Open), false)], ..Default::default() };
        for body in [
            serde_json::json!({ "mode": null }),
            serde_json::json!({ "on_error": "closed" }),
            serde_json::json!({ "mode": "off", "on_error": "open" }),
        ] {
            assert_eq!(send(&mut weak.clone(), body.clone()), Ok(()), "{body}");
        }
        // Another check of the kind is free, and so is the Default itself.
        let page = serde_json::json!({ "checks": [{ "check": "web_pages", "kind": "injection", "mode": "off" }] });
        assert_eq!(patch(&mut GuardrailProfileOwn::default(), Some(&default), page), Ok(()));
        let unlock = serde_json::json!({ "checks": [{ "check": "mcp_results", "kind": "injection", "mode": "off", "locked": false }] });
        assert_eq!(patch(&mut default.clone(), None, unlock), Ok(()));
    }

    #[test]
    fn a_layered_profile_shows_what_it_follows() {
        let default = state(true, true, vec![cell(
            CheckKind::Injection, Checkpoint::McpResults, Some(CheckMode::Enforce), Some(GuardrailFailMode::Closed), true,
        )]);
        let (layered, alone) = (state(false, false, vec![]), state(false, true, vec![]));
        let profiles = of(vec![default.clone(), layered.clone(), alone.clone()]);
        let mcp = |p: &ProfileState| {
            let view = profiles.view(p, &[]);
            assert_eq!(view.checks.len(), CHECKS.len());
            view.checks.into_iter().find(|c| c.check == Checkpoint::McpResults).unwrap()
        };
        let strict = Check { mode: CheckMode::Enforce, on_error: GuardrailFailMode::Closed };
        let got = mcp(&layered);
        assert_eq!((got.mode, got.on_error, got.inherited, got.effective, got.locked), (None, None, strict, strict, true));
        assert_eq!(got.floor, Some(strict));
        // A Standalone one follows nothing, and is held all the same.
        let got = mcp(&alone);
        assert_eq!((got.mode, got.inherited, got.effective, got.locked), (None, Check::OFF, strict, true));
        assert_eq!(got.floor, Some(strict), "what it follows does not say what the lock accepts");
        let got = mcp(&default);
        assert_eq!((got.mode, got.inherited, got.effective, got.locked), (Some(CheckMode::Enforce), Check::OFF, strict, true));
        assert_eq!(got.floor, None);
        let free = profiles.view(&alone, &[]).checks.into_iter().find(|c| c.check == Checkpoint::WebPages).unwrap();
        assert_eq!((free.locked, free.floor), (false, None));
    }

    #[test]
    fn a_copy_runs_what_its_source_ran_and_carries_no_lock() {
        let enforce = |locked| cell(CheckKind::Injection, Checkpoint::McpResults, Some(CheckMode::Enforce), None, locked);
        let mut default = state(true, true, vec![enforce(true)]);
        default.own.threshold = Some(0.7);
        let layered = state(false, false, vec![cell(CheckKind::Pii, Checkpoint::UserMessages, Some(CheckMode::Off), None, false)]);
        let alone = state(false, true, vec![]);
        let profiles = of(vec![default.clone(), layered.clone(), alone.clone()]);
        for source in [&default, &layered, &alone] {
            for dest in [state(false, false, vec![]), state(false, true, vec![])] {
                let own = copied(source, &dest, &profiles);
                assert_eq!(own.profile_id, dest.id);
                assert!(own.checks.iter().all(|c| !c.locked));
                assert_eq!(
                    unlocked(Some(&own), Some(&default.own), dest.place()),
                    unlocked(Some(&source.own), Some(&default.own), source.place()),
                );
            }
        }
        // A Standalone source has no lock in what is copied from it.
        assert!(copied(&alone, &alone, &profiles).owns_nothing());
        // A Layered copy of a Layered profile goes on following.
        assert_eq!(copied(&layered, &state(false, false, vec![]), &profiles).checks, layered.own.checks);
    }

    #[test]
    fn a_copy_asks_who_its_source_asked() {
        let picks = |detector| StoredCheck { steps: pick(detector), ..cell(CheckKind::Injection, Checkpoint::McpResults, None, None, false) };
        let default = state(true, true, vec![picks(1)]);
        let (alone, chosen) = (state(false, true, vec![]), state(false, true, vec![picks(2)]));
        let profiles = of(vec![default.clone(), alone.clone(), chosen.clone()]);
        let asks = |source: &ProfileState, standalone| {
            let dest = state(false, standalone, vec![]);
            let own = copied(source, &dest, &profiles);
            let policy = unlocked(Some(&own), Some(&default.own), dest.place());
            policy.steps(CheckKind::Injection, Checkpoint::McpResults).iter().map(|s| s.detector_id.as_u128()).collect::<Vec<_>>()
        };
        for standalone in [true, false] {
            assert_eq!(asks(&default, standalone), [1]);
            assert_eq!(asks(&chosen, standalone), [2]);
        }
        // It asks the tenant's default detector: named only for a copy that
        // would follow the Default's pick instead.
        assert_eq!(asks(&alone, true), Vec::<u128>::new());
        assert_eq!(asks(&alone, false), [99]);
    }

    #[test]
    fn a_pick_is_one_detector_at_step_one() {
        let send = |own: &mut GuardrailProfileOwn, under: Option<&GuardrailProfileOwn>, kind: &str, steps: serde_json::Value| {
            patch(own, under, serde_json::json!({ "checks": [{ "check": "user_messages", "kind": kind, "steps": steps }] }))
        };
        let id = |n: u128| Uuid::from_u128(n);
        let mut own = GuardrailProfileOwn::default();
        send(&mut own, None, "injection", serde_json::json!([{ "detector_id": id(1) }])).unwrap();
        assert_eq!(own.checks[0].steps, pick(1));
        assert!(!has_row(&own.checks[0]), "a pick alone turns nothing on or off");
        // Absent keeps it; `null` and an empty list take it away.
        patch(&mut own, None, serde_json::json!({ "checks": [{ "check": "user_messages", "kind": "injection", "mode": "observe" }] })).unwrap();
        assert_eq!(own.checks[0].steps, pick(1));
        for none in [serde_json::Value::Null, serde_json::json!([])] {
            let mut own = GuardrailProfileOwn { checks: own.checks.clone(), ..Default::default() };
            send(&mut own, None, "injection", none).unwrap();
            assert!(own.checks[0].steps.is_empty());
        }
        for steps in [
            serde_json::json!([{ "detector_id": id(1) }, { "detector_id": id(2) }]),
            serde_json::json!([{ "detector_id": id(1) }, { "step": 2, "detector_id": id(2) }]),
            serde_json::json!([{ "step": 2, "detector_id": id(1) }]),
            serde_json::json!([{ "step": 0, "detector_id": id(1) }]),
            serde_json::json!([{ "detector_id": id(1), "clean_below": 0.1 }]),
        ] {
            assert_eq!(send(&mut own.clone(), None, "injection", steps.clone()), Err(ApiErrorCode::SettingInvalid), "{steps}");
        }
        assert_eq!(send(&mut own.clone(), None, "pii", serde_json::json!([{ "detector_id": id(1) }])), Err(ApiErrorCode::SettingInvalid));
        assert_eq!(send(&mut own.clone(), None, "pii", serde_json::Value::Null), Ok(()));
        // What a later release stored may be sent back, and nothing near it.
        own.checks[0].steps[0].clean_below = Some(0.25);
        assert_eq!(send(&mut own.clone(), None, "injection", serde_json::json!([{ "detector_id": id(1), "clean_below": 0.25 }])), Ok(()));
        assert_eq!(
            send(&mut own.clone(), None, "injection", serde_json::json!([{ "detector_id": id(1), "clean_below": 0.5 }])),
            Err(ApiErrorCode::SettingInvalid),
        );

        // Under a lock only the Default's own pick is taken.
        let locked = StoredCheck {
            steps: pick(1),
            ..cell(CheckKind::Injection, Checkpoint::UserMessages, Some(CheckMode::Observe), None, true)
        };
        let default = GuardrailProfileOwn { checks: vec![locked], ..Default::default() };
        let pick_under = |steps| send(&mut GuardrailProfileOwn::default(), Some(&default), "injection", steps);
        assert_eq!(pick_under(serde_json::json!([{ "detector_id": id(1) }])), Ok(()));
        assert_eq!(pick_under(serde_json::json!([{ "detector_id": id(2) }])), Err(ApiErrorCode::GuardrailCheckLocked));
        assert_eq!(pick_under(serde_json::Value::Null), Ok(()));
        // One made before the lock blocks no other edit, nor its own removal.
        let earlier = StoredCheck { steps: pick(2), ..cell(CheckKind::Injection, Checkpoint::UserMessages, None, None, false) };
        let mut own = GuardrailProfileOwn { checks: vec![earlier], ..Default::default() };
        let stricter = serde_json::json!({ "checks": [{ "check": "user_messages", "kind": "injection", "mode": "enforce" }] });
        assert_eq!(patch(&mut own, Some(&default), stricter), Ok(()));
        assert_eq!(send(&mut own, Some(&default), "injection", serde_json::Value::Null), Ok(()));
    }

    #[test]
    fn a_view_tells_who_is_picked_followed_and_asked() {
        let at = |detector, locked| StoredCheck {
            steps: pick(detector),
            ..cell(CheckKind::Injection, Checkpoint::McpResults, Some(CheckMode::Observe), None, locked)
        };
        let look = |default: &ProfileState, p: &ProfileState| {
            let view = of(vec![default.clone(), p.clone()]).view(p, &[]);
            let check = view.checks.into_iter().find(|c| c.kind == CheckKind::Injection && c.check == Checkpoint::McpResults).unwrap();
            let ids = |steps: Vec<GuardrailCheckStep>| steps.iter().map(|s| s.detector_id.as_u128()).collect::<Vec<_>>();
            (check.steps.map(ids), ids(check.inherited_steps), ids(check.effective_steps))
        };
        let (free, locked) = (state(true, true, vec![at(1, false)]), state(true, true, vec![at(1, true)]));
        let (follows, picks) = (state(false, false, vec![]), state(false, false, vec![at(2, false)]));
        assert_eq!(look(&free, &follows), (None, vec![1], vec![1]));
        assert_eq!(look(&free, &picks), (Some(vec![2]), vec![1], vec![2]));
        assert_eq!(look(&locked, &picks), (Some(vec![2]), vec![1], vec![1]));
        assert_eq!(look(&free, &state(false, true, vec![])), (None, vec![], vec![]));
    }

    const ASKED: CheckKind = CheckKind::Expert(Uuid::from_u128(7));

    fn live(id: u128, reads: &[Checkpoint], has_model: bool) -> LiveExpert {
        LiveExpert { id: Uuid::from_u128(id), name: format!("expert {id}"), reads: reads.to_vec(), has_model }
    }

    #[test]
    fn an_expert_is_a_check_of_the_places_an_expert_can_read() {
        let send = |at: Checkpoint, rest: serde_json::Value| {
            let mut check = serde_json::json!({ "check": at, "kind": ASKED.as_str() });
            check.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
            patch(&mut GuardrailProfileOwn::default(), None, serde_json::json!({ "checks": [check] }))
        };
        let observe = || serde_json::json!({ "mode": "observe" });
        let refused = Err(ApiErrorCode::SettingInvalid);
        for at in EXPERTS_AT {
            assert_eq!(send(at, observe()), Ok(()));
            // A tool call is recorded, never acted on, so there is nothing to
            // decide about one that was not read.
            let acts = if at == Checkpoint::ToolCalls { refused } else { Ok(()) };
            assert_eq!(send(at, serde_json::json!({ "mode": "enforce" })), acts, "{at:?}");
            assert_eq!(send(at, serde_json::json!({ "on_error": "closed" })), acts, "{at:?}");
            assert_eq!(send(at, serde_json::json!({ "steps": [{ "detector_id": Uuid::from_u128(1) }] })), refused);
        }
        for at in [Checkpoint::ModelResponses, Checkpoint::ToolDescriptions, Checkpoint::ToolArguments] {
            assert_eq!(send(at, observe()), refused, "{at:?}");
        }
        for body in [
            serde_json::json!({ "check": "mcp_results", "kind": "expert:7", "mode": "observe" }),
            serde_json::json!({ "check": "mcp_results", "kind": "expert:", "mode": "observe" }),
            serde_json::json!({ "check": "mcp_results", "kind": "injection", "steps": [{ "detector_id": Uuid::nil(), "flag_from": 0.5 }] }),
        ] {
            let body = serde_json::json!({ "checks": [body] });
            assert!(serde_json::from_value::<UpdateGuardrailPolicyRequest>(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_view_lists_every_expert_where_it_reads() {
        let on = cell(ASKED, Checkpoint::WebPages, Some(CheckMode::Observe), None, true);
        let (default, follows) = (state(true, true, vec![on]), state(false, false, vec![]));
        let experts = vec![live(8, &[Checkpoint::ToolCalls], true), live(7, &[Checkpoint::UserMessages, Checkpoint::WebPages], true)];
        let profiles = of(vec![default, follows.clone()]);
        let checks = profiles.view(&follows, &experts).checks;
        assert!(checks[..CHECKS.len()].iter().all(|c| c.expert.is_none()));
        let shown: Vec<_> = checks[CHECKS.len()..].iter().map(|c| (c.expert.as_deref().unwrap(), c.check, c.effective.mode, c.locked, c.floor.is_some())).collect();
        assert_eq!(shown, [
            ("expert 8", Checkpoint::ToolCalls, CheckMode::Off, false, false),
            ("expert 7", Checkpoint::UserMessages, CheckMode::Off, false, false),
            ("expert 7", Checkpoint::WebPages, CheckMode::Observe, true, true),
        ]);
    }

    /// Only what a change turns on is judged: a profile that names an expert
    /// whose model went away can still be edited.
    #[test]
    fn a_check_is_turned_on_only_for_an_expert_that_can_be_asked_there() {
        let at = Checkpoint::McpResults;
        let with = |mode| GuardrailProfileOwn { checks: vec![cell(ASKED, at, mode, None, false)], ..Default::default() };
        let (nothing, on, off) = (GuardrailProfileOwn::default(), with(Some(CheckMode::Observe)), with(Some(CheckMode::Off)));
        let judge = |experts: Vec<LiveExpert>, before: &GuardrailProfileOwn, after: &GuardrailProfileOwn| {
            refuse_unasked(&experts, before, after).map_err(|e| e.code)
        };
        let refused = Err(ApiErrorCode::SettingInvalid);
        assert_eq!(judge(vec![live(7, &[at], true)], &nothing, &on), Ok(()));
        for experts in [vec![], vec![live(8, &[at], true)], vec![live(7, &[Checkpoint::WebPages], true)], vec![live(7, &[at], false)]] {
            assert_eq!(judge(experts.clone(), &nothing, &on), refused);
            assert_eq!(judge(experts.clone(), &off, &on), refused);
            assert_eq!(judge(experts.clone(), &nothing, &off), Ok(()));
            assert_eq!(judge(experts, &on, &with(Some(CheckMode::Enforce))), Ok(()), "it was on already");
        }
        let injection = GuardrailProfileOwn { checks: vec![cell(CheckKind::Injection, at, Some(CheckMode::Observe), None, false)], ..Default::default() };
        assert_eq!(judge(vec![], &nothing, &injection), Ok(()));
    }

    #[test]
    fn a_copy_asks_what_its_source_asked() {
        let asks = |mode| cell(ASKED, Checkpoint::McpResults, mode, Some(GuardrailFailMode::Closed), false);
        let calls = cell(ASKED, Checkpoint::ToolCalls, Some(CheckMode::Observe), None, false);
        let default = state(true, true, vec![asks(Some(CheckMode::Enforce)), calls]);
        let (alone, other) = (state(false, true, vec![]), state(false, true, vec![asks(Some(CheckMode::Observe))]));
        let profiles = of(vec![default.clone(), alone.clone(), other.clone()]);
        for source in [&default, &alone, &other] {
            let ran = unlocked(Some(&source.own), None, Place::Standalone);
            for standalone in [true, false] {
                let dest = state(false, standalone, vec![]);
                let own = copied(source, &dest, &profiles);
                assert!(own.checks.iter().filter(|c| c.check == "tool_calls").all(|c| c.on_error.is_none()));
                let runs = unlocked(Some(&own), Some(&default.own), dest.place());
                for at in [Checkpoint::McpResults, Checkpoint::ToolCalls] {
                    assert_eq!(runs.value(ASKED, at).mode, ran.value(ASKED, at).mode);
                }
                if ran.value(ASKED, Checkpoint::McpResults).mode != CheckMode::Off {
                    assert_eq!(runs.value(ASKED, Checkpoint::McpResults), ran.value(ASKED, Checkpoint::McpResults));
                }
            }
        }
    }
}
