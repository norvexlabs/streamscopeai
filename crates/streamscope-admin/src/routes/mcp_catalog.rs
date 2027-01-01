//! MCP server catalog — a curated, browsable list of MCP servers, each entry
//! a canonical `server.json` document (MCP Registry schema 2025-12-11).
//!
//! Tenant-scoped seed data (mirrors `model_catalog`): every tenant gets the
//! shipped catalog seeded as builtins; an admin browses it here, pastes a
//! `server.json` to add one (no server-side fetch), and adopts one of an
//! entry's remotes: the real upstream, virtual server, route and workspace
//! grants. A package an entry declares becomes a local server in
//! [`super::mcp_local`], never here.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::is_unique_violation;

use serde::{Deserialize, Serialize};
use streamscope_core::config::mcp::McpAuthMode;
use streamscope_core::mcp::header_inputs::{self as hi, Filler, InputsMeta, Remote, RemoteMeta, ServerJson};
use streamscope_core::mcp::local_server::{self as local, LocalLaunch};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::mcp_inputs;
use super::mcp_local;
use super::{ActionImpact, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, PageQuery, TotalPage};
use crate::AdminState;
use crate::db::tenant::{Scoped, TenantConn};
use crate::routes::mcp::{is_valid_slug, stored_mcp_credential};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;

/// SELECT column list shared by every read and RETURNING.
const CATALOG_SELECT_COLS: &str = r#"
    id, source, source_name, server_json, is_builtin, enabled, created_at, updated_at
"#;

/// The list order: featured entries first, then by display name.
const CATALOG_ORDER: &str = r#"
    (server_json->'_meta'->'ai.streamscope/catalog'->>'featured')::boolean DESC NULLS LAST,
    lower(COALESCE(server_json->>'title', server_json->>'name')), id
"#;

#[derive(sqlx::FromRow)]
struct CatalogRow {
    id: Uuid,
    source: Option<String>,
    source_name: String,
    server_json: sqlx::types::Json<ServerJson>,
    is_builtin: bool,
    enabled: bool,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

/// A catalog entry as returned to the admin UI.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalogEntry {
    pub id: Uuid,
    pub source: Option<String>,
    /// The per-tenant seed key; unique in the tenant.
    pub source_name: String,
    /// The whole `server.json` document. The gateway's own facts (category,
    /// featured, liveness, tools, OAuth hints) are in its
    /// `_meta["ai.streamscope/catalog"]`.
    /// A `server.json` document: its keys are the MCP Registry schema's own
    /// camelCase (`websiteUrl`, `_meta`), unlike the rest of this body.
    pub server_json: ServerJson,
    pub is_builtin: bool,
    pub enabled: bool,
    /// The upstreams adopted from this entry (each upstream records the entry
    /// it was adopted from), by name. Empty when none is.
    pub adopted_upstreams: Vec<McpCatalogAdoptedUpstream>,
    /// The document's `packages[]`, each as adopting it would start the
    /// local-server form. Empty for a document that declares none.
    pub packages: Vec<McpCatalogPackage>,
    /// How the first remote signs in.
    pub auth_kind: McpCatalogAuthKind,
    /// The slug adopting the entry gives its endpoint when none is sent.
    pub suggested_slug: String,
    /// For each of the document's `remotes[]`, who fills each input it declares
    /// when adopting it without `fillers`.
    pub default_fillers: Vec<BTreeMap<String, Filler>>,
    /// The local servers adopted from this entry, by name. Empty when none is.
    pub adopted_local_servers: Vec<McpCatalogAdoptedLocalServer>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// How a catalog entry's first remote signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpCatalogAuthKind {
    /// Each user signs in with OAuth.
    Oauth,
    /// A secret goes in a header.
    Key,
    /// Headers with no secret among them.
    Headers,
    None,
}

fn auth_kind(doc: &ServerJson) -> McpCatalogAuthKind {
    if doc.catalog_meta().oauth.is_some() {
        return McpCatalogAuthKind::Oauth;
    }
    let Some(remote) = doc.remotes.first() else { return McpCatalogAuthKind::None };
    let inputs = declared(remote);
    if inputs.is_empty() {
        McpCatalogAuthKind::None
    } else if inputs.iter().any(|d| remote.headers.iter().any(|h| h.name == d.header && d.is_secret(h))) {
        McpCatalogAuthKind::Key
    } else {
        McpCatalogAuthKind::Headers
    }
}

/// The inputs of a catalog document's remote. A stored document validated on
/// save, so one that does not read declares nothing.
fn declared(remote: &Remote) -> Vec<hi::DeclaredInput> {
    hi::declared_inputs(remote).unwrap_or_default()
}

/// The slug of the endpoint adopted from a document: its title, else the last
/// part of its name.
fn suggested_slug(doc: &ServerJson) -> String {
    slugify(doc.title.as_deref().filter(|t| !t.is_empty()).unwrap_or_else(|| {
        doc.name.rsplit('/').next().unwrap_or(&doc.name)
    }))
}

/// One upstream adopted from a catalog entry.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalogAdoptedUpstream {
    pub id: Uuid,
    pub name: String,
}

/// One local server adopted from a catalog entry.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalogAdoptedLocalServer {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
}

/// One package of a catalog document, as adopting it starts the local-server
/// form.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalogPackage {
    /// The package's position in the document's `packages[]`: the `package_index`
    /// that creating a local server from it takes.
    pub index: usize,
    pub registry_type: String,
    pub identifier: String,
    pub version: Option<String>,
    /// The package's transport type (`stdio`, `streamable-http`, `sse`).
    pub transport: String,
    /// The command line derived from the package. Its `command` is empty and
    /// it has no argument when none is derived; its `env` is the package's
    /// either way.
    pub launch: LocalLaunch,
    /// The derived launch as one line, for display (the administrator-set
    /// environment as `NAME=value`, then the command and its arguments).
    /// Absent when no command was derived.
    pub command_line: Option<String>,
    /// Why no command was derived (`registry_type`, `transport`, `no_version`,
    /// `invalid_version`, `invalid_identifier`, `runtime_hint`,
    /// `runtime_arguments`, `argument`, `interpolation`). Absent when one was.
    pub underived_reason: Option<String>,
    /// The same, for a person to read.
    pub underived_message: Option<String>,
}

/// The document's packages as the console lists them. An entry that does not
/// read as a package is left out (a document with a remote keeps whatever its
/// `packages` holds).
fn packages_of(doc: &ServerJson) -> Vec<McpCatalogPackage> {
    doc.package_views()
        .into_iter()
        .enumerate()
        .filter_map(|(index, view)| {
            let view = view?;
            let prefill = local::prefill(&view);
            Some(McpCatalogPackage {
                index,
                registry_type: view.registry_type,
                identifier: view.identifier,
                version: view.version,
                transport: view.transport.kind,
                command_line: prefill.underived.is_none().then(|| prefill.launch.command_line()),
                launch: prefill.launch,
                underived_reason: prefill.underived.as_ref().map(|u| u.code().to_string()),
                underived_message: prefill.underived.as_ref().map(ToString::to_string),
            })
        })
        .collect()
}

impl From<CatalogRow> for McpCatalogEntry {
    fn from(r: CatalogRow) -> Self {
        Self {
            packages: packages_of(&r.server_json.0),
            auth_kind: auth_kind(&r.server_json.0),
            suggested_slug: suggested_slug(&r.server_json.0),
            default_fillers: r.server_json.0.remotes.iter().map(|m| hi::default_fillers(&declared(m))).collect(),
            adopted_local_servers: Vec::new(),
            id: r.id,
            source: r.source,
            source_name: r.source_name,
            server_json: r.server_json.0,
            is_builtin: r.is_builtin,
            enabled: r.enabled,
            adopted_upstreams: Vec::new(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

/// Fill each entry's `adopted_upstreams` and `adopted_local_servers`, in one
/// read each.
async fn with_adopted(conn: &mut Scoped, entries: &mut [McpCatalogEntry]) -> Result<(), ApiError> {
    if entries.is_empty() {
        return Ok(());
    }
    #[derive(sqlx::FromRow)]
    struct Adopted {
        catalog_entry_id: Uuid,
        id: Uuid,
        name: String,
    }
    let ids: Vec<Uuid> = entries.iter().map(|e| e.id).collect();
    let rows = sqlx::query_as::<_, Adopted>(
        "SELECT catalog_entry_id, id, name FROM mcp_upstream_servers \
         WHERE catalog_entry_id = ANY($1) ORDER BY name, id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load catalog entries' adopted upstreams");
        ApiError::internal("failed to list mcp catalog")
    })?;
    let mut by_entry: HashMap<Uuid, Vec<McpCatalogAdoptedUpstream>> = HashMap::new();
    for r in rows {
        by_entry.entry(r.catalog_entry_id).or_default().push(McpCatalogAdoptedUpstream { id: r.id, name: r.name });
    }
    #[derive(sqlx::FromRow)]
    struct AdoptedLocal {
        catalog_entry_id: Uuid,
        id: Uuid,
        name: String,
        slug: String,
    }
    let rows = sqlx::query_as::<_, AdoptedLocal>(
        "SELECT catalog_entry_id, id, name, slug FROM mcp_local_servers \
         WHERE catalog_entry_id = ANY($1) ORDER BY name, id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load catalog entries' adopted local servers");
        ApiError::internal("failed to list mcp catalog")
    })?;
    let mut local_by_entry: HashMap<Uuid, Vec<McpCatalogAdoptedLocalServer>> = HashMap::new();
    for r in rows {
        local_by_entry
            .entry(r.catalog_entry_id)
            .or_default()
            .push(McpCatalogAdoptedLocalServer { id: r.id, name: r.name, slug: r.slug });
    }
    for e in entries {
        e.adopted_upstreams = by_entry.remove(&e.id).unwrap_or_default();
        e.adopted_local_servers = local_by_entry.remove(&e.id).unwrap_or_default();
    }
    Ok(())
}

/// Validate a document an admin saves.
fn validate_server_json(doc: &ServerJson) -> Result<(), ApiError> {
    doc.validate().map_err(|e| mcp_inputs::remote_error(&e))
}

/// Static per-provider OAuth-setup guides for the upstream-server modal.
#[derive(Debug, Serialize, ToSchema)]
pub struct OauthProviderRecipesResponse {
    pub recipes: Vec<crate::seed_loader::OauthProviderRecipe>,
}

#[utoipa::path(
    get,
    path = "/mcp/oauth-provider-recipes",
    tag = "MCP Catalog",
    responses(
        (status = 200, description = "Provider OAuth-app setup guides", body = OauthProviderRecipesResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_oauth_provider_recipes(
    _db: TenantConn,
) -> Result<Json<OauthProviderRecipesResponse>, ApiError> {
    Ok(Json(OauthProviderRecipesResponse {
        recipes: crate::seed_loader::load_oauth_provider_recipes().to_vec(),
    }))
}

/// Where the servers of an entry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogRuns {
    /// At an address: the document declares a remote.
    Remote,
    /// On the developer's machine: the document declares a package.
    Local,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CatalogQuery {
    /// Only the entries with a server that runs there; every entry when absent.
    pub runs: Option<CatalogRuns>,
    /// Maximum number of items to return. Default 50.
    pub limit: Option<i64>,
    /// Number of items to skip from the beginning. Default 0.
    pub offset: Option<i64>,
}

/// The listed entries: `$1` asks for a declared remote, `$2` for a package.
/// `packages` is stored as the document gave it, whatever it holds, so nothing
/// here may raise on a value that is not an array.
const CATALOG_LISTED: &str = "NOT suppressed \
     AND (NOT $1 OR (jsonb_typeof(server_json->'remotes') = 'array' AND server_json->'remotes' <> '[]')) \
     AND (NOT $2 OR (jsonb_typeof(server_json->'packages') = 'array' AND server_json->'packages' <> '[]'))";

#[utoipa::path(
    get,
    path = "/mcp/catalog",
    tag = "MCP Catalog",
    params(CatalogQuery),
    responses(
        (status = 200, description = "Paginated list of catalog entries", body = TotalPage<McpCatalogEntry>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_mcp_catalog(
    mut db: TenantConn,
    Query(q): Query<CatalogQuery>,
) -> Result<Json<TotalPage<McpCatalogEntry>>, ApiError> {
    let (limit, offset) = PageQuery { limit: q.limit, offset: q.offset }.resolve();
    let (remote, local) = (q.runs == Some(CatalogRuns::Remote), q.runs == Some(CatalogRuns::Local));
    let count = format!("SELECT COUNT(*) FROM mcp_catalog WHERE {CATALOG_LISTED}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count))
        .bind(remote)
        .bind(local)
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to count mcp catalog");
            ApiError::internal("failed to list mcp catalog")
        })?;

    let sql = format!(
        r#"SELECT {CATALOG_SELECT_COLS}
           FROM mcp_catalog
           WHERE {CATALOG_LISTED}
           ORDER BY {CATALOG_ORDER}
           LIMIT $3 OFFSET $4"#
    );
    let rows = sqlx::query_as::<_, CatalogRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(remote)
        .bind(local)
        .bind(limit)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to list mcp catalog");
            ApiError::internal("failed to list mcp catalog")
        })?;

    let mut rows: Vec<McpCatalogEntry> = rows.into_iter().map(McpCatalogEntry::from).collect();
    with_adopted(db.conn(), &mut rows).await?;
    Ok(Json(TotalPage::new(rows, limit, offset, total)))
}

#[utoipa::path(
    get,
    path = "/mcp/catalog/{id}",
    tag = "MCP Catalog",
    params(("id" = Uuid, Path, description = "Catalog entry ID")),
    responses(
        (status = 200, description = "Catalog entry", body = McpCatalogEntry),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_mcp_catalog_entry(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<McpCatalogEntry>, ApiError> {
    let sql = format!(
        r#"SELECT {CATALOG_SELECT_COLS} FROM mcp_catalog WHERE id = $1 AND NOT suppressed"#
    );
    let row = sqlx::query_as::<_, CatalogRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to get mcp catalog entry");
            ApiError::internal("failed to get mcp catalog entry")
        })?
        .ok_or(
            ApiError::not_found("catalog entry not found", ApiErrorCode::McpCatalogEntryNotFound),
        )?;

    let mut entries = [McpCatalogEntry::from(row)];
    with_adopted(db.conn(), &mut entries).await?;
    let [entry] = entries;
    Ok(Json(entry))
}

// ── Adopt: provision the full MCP chain from a catalog entry ────────────────

/// One listed entry, for what is made from it.
pub(super) async fn load_entry(conn: &mut Scoped, id: Uuid) -> Result<McpCatalogEntry, ApiError> {
    let sql = format!(r#"SELECT {CATALOG_SELECT_COLS} FROM mcp_catalog WHERE id = $1 AND NOT suppressed"#);
    sqlx::query_as::<_, CatalogRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load catalog entry");
            ApiError::internal("failed to load the catalog entry")
        })?
        .map(McpCatalogEntry::from)
        .ok_or(ApiError::not_found("catalog entry not found", ApiErrorCode::McpCatalogEntryNotFound))
}

/// Request body for adopting a catalog entry's remote, which the gateway
/// connects to.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdoptCatalogEntry {
    /// Slug for the new `/mcp/<slug>` endpoint. Defaults to a slugified name;
    /// a numeric suffix is appended on collision.
    #[serde(default)]
    pub slug: Option<String>,
    /// Which of the document's `remotes[]` to adopt: the first by default.
    #[serde(default)]
    pub remote_index: Option<usize>,
    /// Values of the remote URL's `{variables}` (a variable's default fills
    /// an absent one). Never secret. Stored, with the defaults used, as the
    /// upstream's `url_variables`.
    #[serde(default)]
    pub url_variables: HashMap<String, String>,
    /// `headers` or `per_user_oauth`. Defaults to `per_user_oauth` when the
    /// entry carries OAuth hints, else `headers`.
    #[serde(default)]
    pub auth_mode: Option<String>,
    /// Who fills each input the remote declares: input id → `admin` | `user`
    /// | `client`. Every declared input needs one. Absent: the entry's
    /// `default_fillers`.
    #[serde(default)]
    pub fillers: Option<BTreeMap<String, Filler>>,
    /// Values of the NON-secret admin-filled inputs: input id → value.
    #[serde(default)]
    pub inputs: HashMap<String, String>,
    /// Values of the secret admin-filled inputs: input id → value. Encrypted
    /// at rest, never echoed.
    #[serde(default)]
    pub secret_inputs: HashMap<String, String>,
    /// OAuth client id/secret to register on the upstream (per_user_oauth).
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
    /// Workspaces to grant the new endpoint to.
    #[serde(default)]
    pub workspace_ids: Vec<Uuid>,
}

/// Result of an adopt action: the upstream and the endpoint it created.
#[derive(Debug, Serialize, ToSchema)]
pub struct AdoptResult {
    pub upstream_id: Uuid,
    pub virtual_server_id: Uuid,
    pub slug: String,
    pub workspaces_granted: i64,
}

/// Turn an arbitrary display name into a valid `/mcp/<slug>` slug
/// (`^[a-z][a-z0-9-]{0,30}$`): lowercase, non-alnum → `-`, collapse repeats,
/// trim, ensure a leading letter, cap length. Returns `"server"` as a fallback.
fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        return "server".to_string();
    }
    let mut slug: String = trimmed.chars().take(31).collect();
    // Guarantee a leading ascii letter.
    if !slug.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        slug = format!("s{slug}");
        slug.truncate(31);
    }
    let slug = slug.trim_end_matches('-').to_string();
    if slug.is_empty() { "server".to_string() } else { slug }
}

/// The OAuth endpoints an adopted per-user-OAuth upstream is stored with.
struct OauthEndpoints {
    issuer_url: Option<String>,
    authorization_url: Option<String>,
    token_url: Option<String>,
    revocation_url: Option<String>,
    default_scopes: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/mcp/catalog/{id}/actions/adopt",
    tag = "MCP Catalog",
    params(("id" = Uuid, Path, description = "Catalog entry ID")),
    request_body = AdoptCatalogEntry,
    responses(
        (status = 200, description = "Catalog entry adopted", body = AdoptResult),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Name or slug taken", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
// The action is audited by the admin middleware (actor + path + request body,
// `secret_inputs` and the OAuth client secret redacted). The generic
// change-diff registry maps this route to `mcp_catalog`, whose row adopt never
// mutates, so the before/after diff is intentionally empty — the provisioned
// upstream/endpoint ids ride the response, not a row diff.
pub async fn adopt_mcp_catalog_entry(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<AdoptCatalogEntry>,
) -> Result<Json<AdoptResult>, ApiError> {
    let tenant_id = db.tenant_uuid();

    let entry = load_entry(db.conn(), id).await?;
    let doc = &entry.server_json;
    let remote_index = req.remote_index.unwrap_or(0);
    let hints = doc.catalog_meta().oauth;

    let auth_mode = match req.auth_mode.as_deref() {
        None if hints.is_some() => McpAuthMode::PerUserOauth,
        None => McpAuthMode::Headers,
        Some(m) => McpAuthMode::parse(m).ok_or_else(|| {
            ApiError::bad_request("auth_mode must be one of: headers, per_user_oauth")
        })?,
    };
    let oauth = auth_mode == McpAuthMode::PerUserOauth;

    // The chosen remote, with the admin's fillers, validated and finished.
    let mut remote = doc.remotes.get(remote_index).cloned().ok_or_else(|| {
        ApiError::bad_request(format!(
            "remote_index {remote_index} is out of range: the server declares {} remote(s)",
            doc.remotes.len()
        ))
        .code(ApiErrorCode::McpRemoteInvalid)
    })?;
    // The admin's fillers; the remote's other `_meta` namespaces are kept.
    let other = remote.meta.take().map(|m| m.other).unwrap_or_default();
    let fillers = req.fillers.clone().unwrap_or_else(|| hi::default_fillers(&declared(&remote)));
    remote.meta = Some(RemoteMeta { inputs: InputsMeta { fillers }, other });
    let specs = mcp_inputs::specs_of(&remote, auth_mode.as_str())?;
    let upstream_url =
        hi::finish_url(&remote, &req.url_variables).map_err(|e| mcp_inputs::remote_error(&e))?;
    let url_variables = mcp_inputs::url_values_used(&remote, &req.url_variables);
    super::mcp::validate_outbound_urls(Some(&upstream_url), None, None, None, None, super::mcp::MCP_EGRESS)?;

    // The admin's values: only admin-filled ids, every required one present.
    let ops = mcp_inputs::plan_value_patch(
        &remote,
        &specs,
        Filler::Admin,
        &mcp_inputs::as_patch(&req.inputs),
        &mcp_inputs::as_patch(&req.secret_inputs),
    )
    .map_err(mcp_inputs::PatchRefusal::into_api)?;
    let grants = mcp_inputs::grants_for_ops(db.conn(), &ops).await?;
    let (admin_values, _) = mcp_inputs::encrypt_ops(&ops, &grants)?;
    mcp_inputs::require_filled(&specs, Filler::Admin, &admin_values)?;
    let required_user_input_ids = hi::required_user_input_ids(&specs);

    let oauth_client_secret = req.oauth_client_secret.as_deref().filter(|c| !c.is_empty());
    let oauth_client_id = req.oauth_client_id.as_deref().filter(|c| !c.is_empty());
    if !oauth && (oauth_client_id.is_some() || oauth_client_secret.is_some()) {
        return Err(ApiError::bad_request(
            "oauth_client_id and oauth_client_secret are only valid when auth_mode = per_user_oauth",
        )
        .code(ApiErrorCode::McpUpstreamOauthClientNotAllowed));
    }
    let encrypted_oauth_secret = stored_mcp_credential(db.conn(), oauth_client_secret).await?;

    // A per-user-OAuth upstream needs its endpoints: the entry's hints, else
    // what the server publishes (RFC 9728 → 8414).
    let endpoints = if !oauth {
        None
    } else {
        let hints = hints.unwrap_or_default();
        let hinted = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
        if hinted(&hints.authorization_url) && hinted(&hints.token_url) {
            Some(OauthEndpoints {
                issuer_url: hints.issuer_url,
                authorization_url: hints.authorization_url,
                token_url: hints.token_url,
                revocation_url: hints.revocation_url,
                default_scopes: hints.default_scopes,
            })
        } else {
            crate::custom_ca::refresh_from_conn(db.conn()).await;
            let asked = super::mcp_discovery::discover_oauth_endpoints(&upstream_url);
            let (held, found) = db.released_for(&state.db, asked).await?;
            db = held;
            let found = found?;
            Some(OauthEndpoints {
                issuer_url: Some(found.issuer_url),
                authorization_url: Some(found.authorization_url),
                token_url: Some(found.token_url),
                revocation_url: found.revocation_url,
                default_scopes: if hints.default_scopes.is_empty() {
                    found.default_scopes
                } else {
                    hints.default_scopes
                },
            })
        }
    };
    if let Some(ep) = &endpoints {
        super::mcp::validate_outbound_urls(
            None,
            ep.issuer_url.as_deref(),
            ep.authorization_url.as_deref(),
            ep.token_url.as_deref(),
            ep.revocation_url.as_deref(),
            super::mcp::MCP_EGRESS,
        )?;
    }

    // A per_user_oauth endpoint can't be granted to a workspace until its
    // shared OAuth-App client is set — granting one would yield an endpoint
    // that fails every portal connect. Adopting *without* a workspace stays
    // allowed so the operator can configure the client and grant later. The
    // required-field set mirrors `ensure_endpoint_oauth_grantable` and the
    // portal connect path (client_id, secret, authorization_url, token_url).
    if let Some(ep) = &endpoints
        && !req.workspace_ids.is_empty()
    {
        let missing = super::mcp::oauth_client_missing_fields(
            oauth_client_id,
            encrypted_oauth_secret.is_some(),
            ep.authorization_url.as_deref(),
            ep.token_url.as_deref(),
        );
        if !missing.is_empty() {
            return Err(ApiError::bad_request(format!(
                "to give this server to a workspace, enter its OAuth client ID and secret \
                 (missing: {}). Or adopt it without a workspace, and set the OAuth client later",
                missing.join(", ")
            ))
            .code(ApiErrorCode::McpUpstreamOauthClientIncomplete));
        }
    }

    // Resolve a unique, valid slug.
    let display_name = doc.display_name().to_string();
    let base_slug = match req.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            if !is_valid_slug(s) {
                return Err(ApiError::bad_request(
                    "slug must be 1–31 chars, start with a letter, and contain only a–z, 0–9, and -",
                )
                .code(ApiErrorCode::McpVirtualServerSlugInvalid));
            }
            s.to_string()
        }
        None => suggested_slug(doc),
    };
    let slug = unique_slug(&mut db, &base_slug).await?;
    // Upstream names are UNIQUE per tenant — adopting the same entry twice must
    // not collide, so resolve a free name the same way as the slug.
    let upstream_name = unique_upstream_name(&mut db, &display_name).await?;

    let (issuer, authz, token, revocation, scopes) = match endpoints {
        Some(ep) => (ep.issuer_url, ep.authorization_url, ep.token_url, ep.revocation_url, ep.default_scopes),
        None => (None, None, None, None, Vec::new()),
    };

    // Provision upstream + virtual server + route + workspace grants atomically.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!(error = %e, "adopt: begin tx");
        ApiError::internal("failed to adopt catalog entry")
    })?;

    let upstream_id: Uuid = sqlx::query_scalar(
        "INSERT INTO mcp_upstream_servers \
           (tenant_id, name, description, upstream_url, transport, auth_mode, enabled, \
            remote, encrypted_admin_inputs, required_user_input_ids, \
            oauth_issuer_url, oauth_authorization_url, oauth_token_url, \
            oauth_revocation_url, oauth_client_id, encrypted_oauth_client_secret, oauth_default_scopes, \
            url_variables, catalog_entry_id) \
         VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
         RETURNING id",
    )
    .bind(tenant_id)
    .bind(&upstream_name)
    .bind(&doc.description)
    .bind(&upstream_url)
    .bind(remote.kind.transport_str())
    .bind(auth_mode.as_str())
    .bind(sqlx::types::Json(&remote))
    .bind(sqlx::types::Json(&admin_values))
    .bind(&required_user_input_ids)
    .bind(&issuer)
    .bind(&authz)
    .bind(&token)
    .bind(&revocation)
    .bind(oauth_client_id)
    .bind(&encrypted_oauth_secret)
    .bind(if scopes.is_empty() { None } else { Some(&scopes) })
    .bind(sqlx::types::Json(&url_variables))
    .bind(entry.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        // The pre-resolved name only collides under a concurrent adopt race.
        if is_unique_violation(&e) {
            return ApiError::conflict("an upstream server with this name already exists", ApiErrorCode::McpUpstreamServerNameTaken);
        }
        tracing::error!(error = %e, "adopt: insert upstream");
        ApiError::internal("failed to create upstream server").code(ApiErrorCode::McpCatalogAdoptFailed)
    })?;

    let virtual_server_id: Uuid = sqlx::query_scalar(
        "INSERT INTO mcp_virtual_servers (tenant_id, slug, name, description, enabled) \
         VALUES ($1, $2, $3, $4, true) RETURNING id",
    )
    .bind(tenant_id)
    .bind(&slug)
    .bind(&upstream_name)
    .bind(&doc.description)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            return ApiError::conflict("an endpoint with this slug already exists", ApiErrorCode::McpVirtualServerSlugTaken);
        }
        tracing::error!(error = %e, "adopt: insert virtual server");
        ApiError::internal("failed to create endpoint").code(ApiErrorCode::McpCatalogAdoptFailed)
    })?;

    // Single route, empty prefix (only route on the endpoint), so the
    // client-header collision rule has nothing to compare against.
    sqlx::query(
        "INSERT INTO mcp_virtual_routes \
           (tenant_id, virtual_server_id, upstream_server_id, prefix, enabled, position) \
         VALUES ($1, $2, $3, '', true, 0)",
    )
    .bind(tenant_id)
    .bind(virtual_server_id)
    .bind(upstream_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "adopt: insert route");
        ApiError::internal("failed to attach upstream").code(ApiErrorCode::McpCatalogAdoptFailed)
    })?;

    let mut workspaces_granted = 0i64;
    for ws_id in &req.workspace_ids {
        let res = sqlx::query(
            "INSERT INTO workspace_mcp_access (workspace_id, virtual_server_id, tenant_id) \
             SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM workspaces WHERE id = $1) \
             ON CONFLICT DO NOTHING",
        )
        .bind(ws_id)
        .bind(virtual_server_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "adopt: grant workspace");
            ApiError::internal("failed to grant workspace").code(ApiErrorCode::McpCatalogAdoptFailed)
        })?;
        workspaces_granted += res.rows_affected() as i64;
    }

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "adopt: commit tx");
        ApiError::internal("failed to adopt catalog entry")
    })?;

    Ok(Json(AdoptResult {
        upstream_id,
        virtual_server_id,
        slug,
        workspaces_granted,
    }))
}

/// `base`, then `base-2`, `base-3`, … (capped at the 31-char slug length):
/// the first one [`mcp_local::slug_is_taken`] says is free, if any of fifty is.
async fn first_free_slug(conn: &mut Scoped, base: &str) -> Result<Option<String>, ApiError> {
    for n in 1..=50 {
        let candidate = if n == 1 {
            base.to_string()
        } else {
            let suffix = format!("-{n}");
            let head: String = base.chars().take(31 - suffix.len()).collect();
            format!("{}{suffix}", head.trim_end_matches('-'))
        };
        if !mcp_local::slug_is_taken(conn, &candidate).await? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// A free slug for a new endpoint, from `base`.
async fn unique_slug(db: &mut TenantConn, base: &str) -> Result<String, ApiError> {
    first_free_slug(db.conn(), base).await?.ok_or_else(|| {
        ApiError::bad_request("no free slug was found for this server: enter a slug yourself")
            .code(ApiErrorCode::McpVirtualServerSlugTaken)
    })
}

/// A free slug for a new local server called `name`.
pub(super) async fn free_slug(conn: &mut Scoped, name: &str) -> Result<String, ApiError> {
    first_free_slug(conn, &slugify(name))
        .await?
        .ok_or_else(|| mcp_local::slug_taken("no free slug was found for the local server: add it by hand first"))
}

/// Find a free upstream name from `base`, appending ` (2)`, ` (3)`, … on
/// collision with the per-tenant UNIQUE(name) constraint.
async fn unique_upstream_name(db: &mut TenantConn, base: &str) -> Result<String, ApiError> {
    for n in 1..=50 {
        let candidate = if n == 1 { base.to_string() } else { format!("{base} ({n})") };
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM mcp_upstream_servers WHERE name = $1)",
        )
        .bind(&candidate)
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "adopt: upstream-name uniqueness check");
            ApiError::internal("failed to adopt catalog entry")
        })?;
        if !taken {
            return Ok(candidate);
        }
    }
    Err(ApiError::bad_request("no free name was found for the upstream: too many upstreams have this name")
        .code(ApiErrorCode::McpCatalogAdoptFailed))
}

// ── Curation: delete / reset builtins ──────────────────────────────────────

#[utoipa::path(
    delete,
    path = "/mcp/catalog/{id}",
    tag = "MCP Catalog",
    params(("id" = Uuid, Path, description = "Catalog entry ID")),
    responses(
        (status = 200, description = "Catalog entry deleted", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_mcp_catalog_entry(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    // A row that came from the seed — edited or not — is soft-deleted
    // (suppressed) so seed-sync won't resurrect it on restart; a user-created
    // entry is hard-deleted. An already-deleted row answers 404, as a read does
    // — including the loser of two concurrent deletes, which waits on the row
    // lock and then finds it suppressed or gone.
    let fail = |e: sqlx::Error| {
        tracing::error!(error = %e, "delete catalog entry");
        ApiError::internal("failed to delete catalog entry")
    };
    let mut tx = db.conn().begin().await.map_err(fail)?;
    let seeded: Option<bool> = sqlx::query_scalar(
        "SELECT seeded FROM mcp_catalog WHERE id = $1 AND NOT suppressed FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(fail)?;
    let Some(seeded) = seeded else {
        return Err(ApiError::not_found("catalog entry not found", ApiErrorCode::McpCatalogEntryNotFound));
    };
    let stmt = if seeded {
        "UPDATE mcp_catalog SET suppressed = true, updated_at = NOW() WHERE id = $1"
    } else {
        "DELETE FROM mcp_catalog WHERE id = $1"
    };
    sqlx::query(stmt).bind(id).execute(&mut *tx).await.map_err(fail)?;
    tx.commit().await.map_err(fail)?;

    Ok(Json(ActionResponse::ok()))
}

#[utoipa::path(
    post,
    path = "/mcp/catalog/actions/reset",
    tag = "MCP Catalog",
    responses(
        (status = 200, description = "Catalog reset and reseeded", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reset_mcp_catalog(
    mut db: TenantConn,
) -> Result<Json<ActionResponse>, ApiError> {
    let tid = db.tenant_id();

    // The seed is read before anything is deleted: a seed that does not parse
    // or validate must leave the tenant's catalog as it is.
    let entries = crate::seed_loader::SeedLoader::new().load_mcp_catalog().map_err(|e| {
        tracing::error!(error = %e, "reset catalog: seed unusable");
        ApiError::internal("failed to reset catalog")
    })?;

    // Reset wipes the catalog then re-seeds builtins fresh, atomically. Dropping
    // every row clears any suppressed soft-deletes, so re-seed restores the full
    // builtin set.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!(error = %e, "reset catalog: begin tx");
        ApiError::internal("failed to reset catalog")
    })?;

    // The upstreams and local servers adopted from a seeded entry are linked
    // to it again once it is re-seeded (its seed key is the same, its id is new); a link to an
    // entry the seed does not carry is forgotten with that entry.
    let links: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT u.id, c.source_name FROM mcp_upstream_servers u \
         JOIN mcp_catalog c ON c.tenant_id = u.tenant_id AND c.id = u.catalog_entry_id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "reset catalog: read adopted links");
        ApiError::internal("failed to reset catalog")
    })?;

    let local_links: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT l.id, c.source_name FROM mcp_local_servers l \
         JOIN mcp_catalog c ON c.tenant_id = l.tenant_id AND c.id = l.catalog_entry_id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "reset catalog: read adopted local links");
        ApiError::internal("failed to reset catalog")
    })?;

    sqlx::query("DELETE FROM mcp_catalog")
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reset catalog: delete");
            ApiError::internal("failed to reset catalog")
        })?;

    // A failed re-seed aborts the whole reset: `tx` is dropped without a commit,
    // so the DELETE above rolls back too and the caller keeps its catalog rather
    // than being left with a partially re-seeded one.
    let reseeded = crate::seed_scripts::sync_mcp_catalog_entries(tid, &mut tx, &entries)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reset catalog: reseed");
            ApiError::internal("failed to reset catalog")
        })?;

    if !links.is_empty() {
        let (upstream_ids, source_names): (Vec<Uuid>, Vec<String>) = links.into_iter().unzip();
        sqlx::query(
            "UPDATE mcp_upstream_servers u SET catalog_entry_id = c.id \
             FROM unnest($1::uuid[], $2::text[]) AS l(upstream_id, source_name), mcp_catalog c \
             WHERE u.id = l.upstream_id AND c.tenant_id = u.tenant_id AND c.source_name = l.source_name",
        )
        .bind(&upstream_ids)
        .bind(&source_names)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reset catalog: relink adopted upstreams");
            ApiError::internal("failed to reset catalog")
        })?;
    }

    if !local_links.is_empty() {
        let (server_ids, source_names): (Vec<Uuid>, Vec<String>) = local_links.into_iter().unzip();
        sqlx::query(
            "UPDATE mcp_local_servers l SET catalog_entry_id = c.id \
             FROM unnest($1::uuid[], $2::text[]) AS k(server_id, source_name), mcp_catalog c \
             WHERE l.id = k.server_id AND c.tenant_id = l.tenant_id AND c.source_name = k.source_name",
        )
        .bind(&server_ids)
        .bind(&source_names)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reset catalog: relink adopted local servers");
            ApiError::internal("failed to reset catalog")
        })?;
    }

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "reset catalog: commit tx");
        ApiError::internal("failed to reset catalog")
    })?;

    Ok(Json(
        ActionResponse::ok()
            .with_message(format!("Reseeded {reseeded} catalog entries"))
            .with_impact(ActionImpact { items_restored: Some(reseeded as i64), ..ActionImpact::default() }),
    ))
}

// ── Create / edit custom entries ────────────────────────────────────────────

/// Request body for creating a custom catalog entry: a pasted `server.json`
/// document (the gateway fetches nothing).
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateMcpCatalogEntry {
    /// A `server.json` document: its keys are the MCP Registry schema's own
    /// camelCase (`websiteUrl`, `_meta`), unlike the rest of this body.
    pub server_json: ServerJson,
    /// Seed-sync dedupe key, unique in the tenant. Defaults to
    /// `server_json.name`.
    #[serde(default)]
    pub source_name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[utoipa::path(
    post,
    path = "/mcp/catalog",
    tag = "MCP Catalog",
    request_body = CreateMcpCatalogEntry,
    responses(
        (status = 201, description = "Catalog entry created", body = McpCatalogEntry),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 409, description = "An entry with this source_name exists", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_mcp_catalog_entry(
    mut db: TenantConn,
    Json(req): Json<CreateMcpCatalogEntry>,
) -> Result<(StatusCode, Json<McpCatalogEntry>), ApiError> {
    validate_server_json(&req.server_json)?;
    let source_name = req
        .source_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&req.server_json.name)
        .to_string();

    let tenant_id = db.tenant_uuid();
    let sql = format!(
        r#"INSERT INTO mcp_catalog (tenant_id, source, source_name, server_json, is_builtin, enabled)
           VALUES ($1, 'custom', $2, $3, false, $4)
           RETURNING {CATALOG_SELECT_COLS}"#
    );
    let row = sqlx::query_as::<_, CatalogRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(&source_name)
        .bind(sqlx::types::Json(&req.server_json))
        .bind(req.enabled.unwrap_or(true))
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                return ApiError::conflict(
                    "a catalog entry with this source_name already exists",
                    ApiErrorCode::McpCatalogSourceNameTaken,
                );
            }
            tracing::error!(error = %e, "create catalog entry");
            ApiError::internal("failed to create catalog entry")
        })?;

    Ok((StatusCode::CREATED, Json(row.into())))
}

/// Request body for editing a catalog entry. Omitted fields are unchanged;
/// `server_json` replaces the whole document. Editing a built-in flips it to
/// a user entry so seed-sync stops overwriting it.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMcpCatalogEntry {
    #[serde(default)]
    /// A `server.json` document: its keys are the MCP Registry schema's own
    /// camelCase (`websiteUrl`, `_meta`), unlike the rest of this body.
    pub server_json: Option<ServerJson>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[utoipa::path(
    patch,
    path = "/mcp/catalog/{id}",
    tag = "MCP Catalog",
    params(("id" = Uuid, Path, description = "Catalog entry ID")),
    request_body = UpdateMcpCatalogEntry,
    responses(
        (status = 200, description = "Catalog entry updated", body = McpCatalogEntry),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_mcp_catalog_entry(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateMcpCatalogEntry>,
) -> Result<Json<McpCatalogEntry>, ApiError> {
    if let Some(doc) = &req.server_json {
        validate_server_json(doc)?;
    }
    let sql = format!(
        r#"UPDATE mcp_catalog SET
             server_json = COALESCE($2, server_json),
             enabled     = COALESCE($3, enabled),
             is_builtin  = false,
             updated_at  = NOW()
           WHERE id = $1 AND NOT suppressed
           RETURNING {CATALOG_SELECT_COLS}"#
    );
    let row = sqlx::query_as::<_, CatalogRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(req.server_json.as_ref().map(sqlx::types::Json))
        .bind(req.enabled)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update catalog entry");
            ApiError::internal("failed to update catalog entry")
        })?
        .ok_or(
            ApiError::not_found("catalog entry not found", ApiErrorCode::McpCatalogEntryNotFound),
        )?;

    let mut entries = [McpCatalogEntry::from(row)];
    with_adopted(db.conn(), &mut entries).await?;
    let [entry] = entries;
    Ok(Json(entry))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        // MCP server catalog — browse `server.json` entries; adopt a remote.
        .routes(routes!(list_mcp_catalog, create_mcp_catalog_entry))
        // Read-only, sourced from `seeds/mcp_servers/oauth_provider_recipes.json`.
        // The upstream-server modal uses these to guide OAuth-app registration.
        .routes(routes!(list_oauth_provider_recipes))
        .routes(routes!(reset_mcp_catalog))
        .routes(routes!(get_mcp_catalog_entry, update_mcp_catalog_entry, delete_mcp_catalog_entry))
        .routes(routes!(adopt_mcp_catalog_entry))
}

#[cfg(test)]
mod tests {
    use super::{McpCatalogAuthKind, ServerJson, auth_kind, slugify, suggested_slug};
    use crate::routes::mcp::is_valid_slug;

    /// Every `slugify` output must satisfy `is_valid_slug` (1–31 chars, leading
    /// `a–z`, only `a–z0–9-`) — adopt binds it straight into a slug column.
    #[test]
    fn slugify_always_valid() {
        let cases = [
            "Airtable",
            "Notion (official)",
            "  GitHub  ",
            "123 numbers first",
            "!!!",
            "",
            "café-déjà",                       // non-ascii dropped
            "a-----b",                          // collapsed dashes
            &"x".repeat(80),                    // over length cap
            "ALLCAPS NAME WITH SPACES",
            "trailing-dashes---",
        ];
        for c in cases {
            let s = slugify(c);
            assert!(
                is_valid_slug(&s),
                "slugify({c:?}) = {s:?} is not a valid slug",
            );
        }
    }

    fn doc(extra: serde_json::Value) -> ServerJson {
        let mut doc = serde_json::json!({ "name": "io.acme/jira-tools", "description": "d", "version": "1" });
        for (key, value) in extra.as_object().expect("an object") {
            doc[key] = value.clone();
        }
        serde_json::from_value(doc).expect("a server.json")
    }

    #[test]
    fn a_document_is_offered_under_its_title_else_the_last_part_of_its_name() {
        assert_eq!(suggested_slug(&doc(serde_json::json!({ "title": "Jira Cloud" }))), "jira-cloud");
        assert_eq!(suggested_slug(&doc(serde_json::json!({}))), "jira-tools");
        assert_eq!(suggested_slug(&doc(serde_json::json!({ "title": "" }))), "jira-tools");
    }

    #[test]
    fn an_entry_says_how_its_first_remote_signs_in() {
        let with = |headers: serde_json::Value| {
            auth_kind(&doc(serde_json::json!({
                "remotes": [{ "type": "streamable-http", "url": "https://x.example/mcp", "headers": headers }]
            })))
        };
        let token = serde_json::json!({ "t": { "isSecret": true } });
        assert_eq!(
            with(serde_json::json!([{ "name": "X-Key", "value": "Key {t}", "variables": token }])),
            McpCatalogAuthKind::Key
        );
        assert_eq!(with(serde_json::json!([{ "name": "X-Org" }])), McpCatalogAuthKind::Headers);
        assert_eq!(with(serde_json::json!([{ "name": "X-Fixed", "value": "v" }])), McpCatalogAuthKind::None);
        assert_eq!(auth_kind(&doc(serde_json::json!({}))), McpCatalogAuthKind::None);
        assert_eq!(
            auth_kind(&doc(serde_json::json!({ "_meta": { "ai.streamscope/catalog": { "oauth": {} } } }))),
            McpCatalogAuthKind::Oauth
        );
    }

    #[test]
    fn slugify_known_outputs() {
        assert_eq!(slugify("Airtable"), "airtable");
        assert_eq!(slugify("Notion (official)"), "notion-official");
        assert_eq!(slugify("123 first"), "s123-first");
        assert_eq!(slugify(""), "server");
        assert_eq!(slugify("!!!"), "server");
    }

    #[test]
    fn slugify_caps_length_at_31() {
        assert!(slugify(&"word ".repeat(20)).len() <= 31);
    }
}
