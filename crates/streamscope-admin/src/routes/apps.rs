//! The registry of client applications: what the gateway calls the program a
//! request comes from, read from its User-Agent, its Referer or the opening of
//! its prompt.
//!
//! Each app is one row of `apps`, seeded from `seeds/apps/`. A change of a
//! shipped app makes it the administrator's (`is_builtin = false`), so the
//! start-up sync leaves it alone; a deleted one stays hidden until a reset.

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::middleware::attribution::MIN_PROMPT_PATTERN_CHARS;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, PageQuery, ResetImpact, TotalPage};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::audit_common::AuditDiffSink;

/// The longest id of an app.
const MAX_APP_ID_CHARS: usize = 64;

/// A client application the gateway recognises.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, ToSchema)]
pub struct AppInfo {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub url: String,
    /// Shipped with the product and not changed (true), or the administrator's
    /// own (false).
    #[serde(default)]
    pub builtin: bool,
    /// User-Agent substrings used for detection (case-insensitive).
    #[serde(default)]
    pub ua_patterns: Vec<String>,
    /// Referer domain substrings used for detection (case-insensitive).
    #[serde(default)]
    pub referer_patterns: Vec<String>,
    /// Substrings of the opening of the system prompt (case-insensitive), tried
    /// only when no header named the app. Each is at least 12 characters: it is
    /// tried against every request no header named, so a short one would claim
    /// other clients' traffic.
    #[serde(default)]
    pub prompt_patterns: Vec<String>,
}

/// Body of `POST /apps`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApp {
    /// Letters, digits, `.`, `_` and `-`, at most 64. Requests are recorded
    /// under it; it never changes.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub ua_patterns: Vec<String>,
    #[serde(default)]
    pub referer_patterns: Vec<String>,
    #[serde(default)]
    pub prompt_patterns: Vec<String>,
}

/// Body of `PATCH /apps/{id}`. An absent field stays as it is; an empty text or
/// list clears it.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateApp {
    pub name: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub ua_patterns: Option<Vec<String>>,
    pub referer_patterns: Option<Vec<String>>,
    pub prompt_patterns: Option<Vec<String>>,
}

/// One `apps` row (the storage projection of [`AppInfo`]).
#[derive(sqlx::FromRow)]
struct AppRow {
    app_key: String,
    name: String,
    description: String,
    url: String,
    is_builtin: bool,
    ua_patterns: Vec<String>,
    referer_patterns: Vec<String>,
    prompt_patterns: Vec<String>,
}

impl From<AppRow> for AppInfo {
    fn from(r: AppRow) -> Self {
        AppInfo {
            id: r.app_key,
            name: r.name,
            description: r.description,
            url: r.url,
            builtin: r.is_builtin,
            ua_patterns: r.ua_patterns,
            referer_patterns: r.referer_patterns,
            prompt_patterns: r.prompt_patterns,
        }
    }
}

/// The organisation's apps, deleted ones left out. The tenant is bound besides
/// RLS.
pub(crate) async fn load_apps(conn: &mut Scoped, tenant_id: TenantId) -> Result<Vec<AppInfo>, sqlx::Error> {
    let rows: Vec<AppRow> = sqlx::query_as(
        "SELECT app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns \
         FROM apps WHERE tenant_id = $1 AND NOT suppressed ORDER BY app_key",
    )
    .bind(tenant_id.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(AppInfo::from).collect())
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("apps: {what}: {e}");
        ApiError::internal(what)
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("app not found", ApiErrorCode::AppNotFound)
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_APP_ID_CHARS).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Trim every text and drop the empty patterns. A pattern that is only spaces
/// would otherwise be stored as one that never matches.
fn normalize(app: &mut AppInfo) {
    for text in [&mut app.name, &mut app.description, &mut app.url] {
        *text = text.trim().to_string();
    }
    for list in [&mut app.ua_patterns, &mut app.referer_patterns, &mut app.prompt_patterns] {
        *list = list.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    }
}

/// Refuse an app with no name, and a prompt pattern shorter than
/// `MIN_PROMPT_PATTERN_CHARS`: "you are" would name every other client's
/// traffic after this app.
fn validate(app: &AppInfo) -> Result<(), ApiError> {
    if app.name.is_empty() {
        return Err(ApiError::bad_request("Give the app a name."));
    }
    if let Some(p) = app.prompt_patterns.iter().find(|p| p.chars().count() < MIN_PROMPT_PATTERN_CHARS) {
        return Err(ApiError::bad_request(format!(
            "The prompt pattern {p:?} is too short: use at least {MIN_PROMPT_PATTERN_CHARS} characters."
        )));
    }
    Ok(())
}

/// The app that already has one of `app`'s patterns in the same place, and the
/// pattern. A pattern `before` had is not looked at: an app that shares one
/// since before this rule can still be edited.
fn taken_pattern<'a>(app: &'a AppInfo, before: Option<&AppInfo>, all: &'a [AppInfo]) -> Option<(&'a AppInfo, &'a str)> {
    let lists: [fn(&AppInfo) -> &[String]; 3] =
        [|a| &a.ua_patterns, |a| &a.referer_patterns, |a| &a.prompt_patterns];
    let has = |list: &[String], p: &str| list.iter().any(|q| q.to_lowercase() == p.to_lowercase());
    lists.iter().find_map(|of| {
        of(app)
            .iter()
            .filter(|p| !before.is_some_and(|b| has(of(b), p)))
            .find_map(|p| {
                all.iter()
                    .find(|other| other.id != app.id && has(of(other), p))
                    .map(|other| (other, p.as_str()))
            })
    })
}

fn refuse_taken(app: &AppInfo, before: Option<&AppInfo>, all: &[AppInfo]) -> Result<(), ApiError> {
    match taken_pattern(app, before, all) {
        None => Ok(()),
        Some((other, pattern)) => {
            let name = if other.name.is_empty() { &other.id } else { &other.name };
            Err(ApiError::conflict(
                format!("The app \"{name}\" already has the pattern {pattern:?}. Change it there, or use another one."),
                ApiErrorCode::AppPatternTaken,
            ))
        }
    }
}

#[utoipa::path(
    get,
    path = "/apps",
    tag = "Apps",
    params(PageQuery),
    responses(
        (status = 200, description = "The client applications the gateway recognises", body = TotalPage<AppInfo>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_apps(
    mut db: TenantConn,
    Query(page): Query<PageQuery>,
) -> Result<Json<TotalPage<AppInfo>>, ApiError> {
    let tenant_id = db.tenant_id();
    let all = load_apps(db.conn(), tenant_id).await.map_err(failed("failed to read the apps"))?;
    let total = all.len() as i64;
    let (limit, offset) = page.resolve();
    let items = all.into_iter().skip(offset.max(0) as usize).take(limit as usize).collect();
    Ok(Json(TotalPage::new(items, limit, offset, total)))
}

#[utoipa::path(
    post,
    path = "/apps",
    tag = "Apps",
    request_body = CreateApp,
    responses(
        (status = 201, description = "App created", body = AppInfo),
        (status = 400, description = "Validation failed", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 409, description = "The id, or a pattern, belongs to another app", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_app(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<CreateApp>,
) -> Result<(StatusCode, Json<AppInfo>), ApiError> {
    let tenant_id = db.tenant_id();
    let mut app = AppInfo {
        id: body.id.trim().to_string(),
        name: body.name,
        description: body.description,
        url: body.url,
        builtin: false,
        ua_patterns: body.ua_patterns,
        referer_patterns: body.referer_patterns,
        prompt_patterns: body.prompt_patterns,
    };
    if !valid_id(&app.id) {
        return Err(ApiError::bad_request(format!(
            "The id of an app is 1 to {MAX_APP_ID_CHARS} letters, digits, '.', '_' or '-'."
        )));
    }
    normalize(&mut app);
    validate(&app)?;
    let all = load_apps(db.conn(), tenant_id).await.map_err(failed("failed to read the apps"))?;
    if !all.iter().any(|a| a.id == app.id) {
        refuse_taken(&app, None, &all)?;
    }

    // A deleted app of this id comes back as the administrator's; a live one
    // is a conflict, decided by the statement.
    let written = sqlx::query(
        "INSERT INTO apps \
           (tenant_id, app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns, suppressed) \
         VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8, false) \
         ON CONFLICT (tenant_id, app_key) DO UPDATE SET \
           name = EXCLUDED.name, description = EXCLUDED.description, url = EXCLUDED.url, is_builtin = false, \
           ua_patterns = EXCLUDED.ua_patterns, referer_patterns = EXCLUDED.referer_patterns, \
           prompt_patterns = EXCLUDED.prompt_patterns, suppressed = false, updated_at = now() \
         WHERE apps.suppressed",
    )
    .bind(tenant_id.as_uuid())
    .bind(&app.id)
    .bind(&app.name)
    .bind(&app.description)
    .bind(&app.url)
    .bind(&app.ua_patterns)
    .bind(&app.referer_patterns)
    .bind(&app.prompt_patterns)
    .execute(db.conn())
    .await
    .map_err(failed("failed to create the app"))?
    .rows_affected();
    if written == 0 {
        return Err(ApiError::conflict(
            format!("There is an app with the id \"{}\" already.", app.id),
            ApiErrorCode::AppIdTaken,
        ));
    }
    audit_sink.record(None::<&AppInfo>, Some(&app));
    Ok((StatusCode::CREATED, Json(app)))
}

#[utoipa::path(
    patch,
    path = "/apps/{id}",
    tag = "Apps",
    params(("id" = String, Path, description = "The app's id")),
    request_body = UpdateApp,
    responses(
        (status = 200, description = "App changed", body = AppInfo),
        (status = 400, description = "Validation failed", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "App not found", body = ApiErrorResponse),
        (status = 409, description = "A pattern belongs to another app", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_app(
    mut db: TenantConn,
    Path(id): Path<String>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<UpdateApp>,
) -> Result<Json<AppInfo>, ApiError> {
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed("failed to change the app"))?;
    // The row is held from the read to the write: two changes of one app take
    // turns, and each keeps the fields it does not name.
    let row: Option<AppRow> = sqlx::query_as(
        "SELECT app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns \
         FROM apps WHERE tenant_id = $1 AND app_key = $2 AND NOT suppressed FOR UPDATE",
    )
    .bind(tenant_id.as_uuid())
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("failed to change the app"))?;
    let before = AppInfo::from(row.ok_or_else(not_found)?);
    let mut app = before.clone();
    let texts = [(&mut app.name, body.name), (&mut app.description, body.description), (&mut app.url, body.url)];
    for (field, new) in texts {
        if let Some(new) = new {
            *field = new;
        }
    }
    let lists = [
        (&mut app.ua_patterns, body.ua_patterns),
        (&mut app.referer_patterns, body.referer_patterns),
        (&mut app.prompt_patterns, body.prompt_patterns),
    ];
    for (field, new) in lists {
        if let Some(new) = new {
            *field = new;
        }
    }
    normalize(&mut app);
    if app != before {
        app.builtin = false;
        validate(&app)?;
        let all = load_apps(&mut tx, tenant_id).await.map_err(failed("failed to read the apps"))?;
        refuse_taken(&app, Some(&before), &all)?;
        sqlx::query(
            "UPDATE apps SET name = $3, description = $4, url = $5, is_builtin = false, ua_patterns = $6, \
                    referer_patterns = $7, prompt_patterns = $8, updated_at = now() \
             WHERE tenant_id = $1 AND app_key = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(&id)
        .bind(&app.name)
        .bind(&app.description)
        .bind(&app.url)
        .bind(&app.ua_patterns)
        .bind(&app.referer_patterns)
        .bind(&app.prompt_patterns)
        .execute(&mut *tx)
        .await
        .map_err(failed("failed to change the app"))?;
    }
    tx.commit().await.map_err(failed("failed to change the app"))?;
    audit_sink.record(Some(&before), Some(&app));
    Ok(Json(app))
}

#[utoipa::path(
    delete,
    path = "/apps/{id}",
    tag = "Apps",
    params(("id" = String, Path, description = "The app's id")),
    responses(
        (status = 200, description = "App deleted", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "App not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_app(
    mut db: TenantConn,
    Path(id): Path<String>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    // A shipped app, changed or not, is hidden so that the start-up sync does
    // not bring it back; the administrator's own is removed. The row decides,
    // in the one statement that acts on it.
    let removed: Option<AppRow> = sqlx::query_as(
        "WITH hidden AS ( \
           UPDATE apps SET suppressed = true, updated_at = now() \
           WHERE tenant_id = $1 AND app_key = $2 AND NOT suppressed AND seeded \
           RETURNING app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns), \
         removed AS ( \
           DELETE FROM apps WHERE tenant_id = $1 AND app_key = $2 AND NOT suppressed AND NOT seeded \
           RETURNING app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns) \
         SELECT * FROM hidden UNION ALL SELECT * FROM removed",
    )
    .bind(tenant_id)
    .bind(&id)
    .fetch_optional(db.conn())
    .await
    .map_err(failed("failed to delete the app"))?;
    let removed = AppInfo::from(removed.ok_or_else(not_found)?);
    audit_sink.record(Some(&removed), None::<&AppInfo>);
    Ok(Json(ActionResponse::ok()))
}

/// Bring every shipped app back as it was shipped: a deleted one returns, a
/// changed one loses its changes. The administrator's own apps stay.
#[utoipa::path(
    post,
    path = "/apps/actions/reset",
    tag = "Apps",
    responses(
        (status = 200, description = "Shipped apps restored", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reset_apps(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let shipped = crate::seed_loader::SeedLoader::new().load_apps();
    if shipped.is_empty() {
        tracing::error!("apps reset: no shipped app on disk");
        return Err(ApiError::internal("the shipped apps were not found on this server"));
    }
    let tenant_id = db.tenant_uuid();
    let keys: Vec<&str> = shipped.iter().map(|a| a.id.as_str()).collect();
    let mut tx = db.conn().begin().await.map_err(failed("failed to reset the apps"))?;
    // Counted before the writes, which change them.
    let (cleared, own): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE suppressed AND app_key = ANY($2)), \
                COUNT(*) FILTER (WHERE NOT suppressed AND NOT is_builtin AND app_key <> ALL($2)) \
         FROM apps WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(&keys)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed("failed to reset the apps"))?;
    for a in &shipped {
        sqlx::query(
            "INSERT INTO apps \
               (tenant_id, app_key, name, description, url, is_builtin, ua_patterns, referer_patterns, prompt_patterns, suppressed) \
             VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8, false) \
             ON CONFLICT (tenant_id, app_key) DO UPDATE SET \
               name = EXCLUDED.name, description = EXCLUDED.description, url = EXCLUDED.url, is_builtin = true, \
               ua_patterns = EXCLUDED.ua_patterns, referer_patterns = EXCLUDED.referer_patterns, \
               prompt_patterns = EXCLUDED.prompt_patterns, suppressed = false, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(&a.id)
        .bind(&a.name)
        .bind(&a.description)
        .bind(&a.url)
        .bind(&a.ua_patterns)
        .bind(&a.referer_patterns)
        .bind(&a.prompt_patterns)
        .execute(&mut *tx)
        .await
        .map_err(failed("failed to reset the apps"))?;
    }
    tx.commit().await.map_err(failed("failed to reset the apps"))?;
    let impact = ResetImpact {
        builtins_restored: shipped.len(),
        custom_preserved: own as usize,
        deleted_builtins_cleared: cleared as usize,
    };
    audit_sink.record(None::<&ResetImpact>, Some(&impact));
    Ok(Json(ActionResponse::ok().with_impact(impact)))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_apps, create_app))
        .routes(routes!(reset_apps))
        .routes(routes!(update_app, delete_app))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str) -> AppInfo {
        AppInfo {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            url: String::new(),
            builtin: false,
            ua_patterns: vec![],
            referer_patterns: vec![],
            prompt_patterns: vec![],
        }
    }

    #[test]
    fn a_prompt_pattern_shorter_than_the_minimum_is_refused() {
        let with = |pattern: String| {
            let mut a = app("custom");
            a.prompt_patterns = vec![pattern];
            normalize(&mut a);
            a
        };
        let at = "é".repeat(MIN_PROMPT_PATTERN_CHARS);
        let below = "é".repeat(MIN_PROMPT_PATTERN_CHARS - 1);
        assert!(validate(&with(at)).is_ok());
        // Surrounding spaces are not part of the pattern.
        assert!(validate(&with(format!("  {below}  "))).is_err());
        // One of spaces only is no pattern at all.
        assert!(with("   ".into()).prompt_patterns.is_empty());
    }

    #[test]
    fn an_id_is_short_and_fits_a_path() {
        assert!(valid_id("claude-code_2.0"));
        assert!(valid_id(&"a".repeat(MAX_APP_ID_CHARS)));
        for bad in ["", "a b", "a/b", "é", "a?b"] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        assert!(!valid_id(&"a".repeat(MAX_APP_ID_CHARS + 1)));
    }

    #[test]
    fn a_new_pattern_of_another_app_is_named_and_an_old_one_is_kept() {
        let mut cursor = app("cursor");
        cursor.ua_patterns = vec!["Cursor/".into()];
        let mut mine = app("mine");
        mine.ua_patterns = vec!["other/".into(), "cursor/".into()];
        let all = [cursor.clone(), app("mine")];
        let (other, pattern) = taken_pattern(&mine, None, &all).expect("taken");
        assert_eq!((other.id.as_str(), pattern), ("cursor", "cursor/"));
        // It had this pattern before the change.
        assert!(taken_pattern(&mine, Some(&mine), &all).is_none());
        // Its own row is not another app, and a Referer is not a User-Agent.
        assert!(taken_pattern(&cursor, None, &all).is_none());
        let mut referer = app("mine");
        referer.referer_patterns = vec!["cursor/".into()];
        assert!(taken_pattern(&referer, None, &all).is_none());
    }

    #[test]
    fn a_seed_needs_only_an_id() {
        let info: AppInfo = serde_json::from_value(serde_json::json!({"id": "x"})).unwrap();
        assert_eq!((info.name.as_str(), info.builtin, info.ua_patterns.len()), ("", false, 0));
        assert!(serde_json::from_value::<AppInfo>(serde_json::json!({"name": "no id"})).is_err());
    }
}
