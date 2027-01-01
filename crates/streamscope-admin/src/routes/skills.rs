//! The skill library: the skills an organisation knows, each with the exact
//! contents (*versions*) an administrator can read and approve.
//!
//! Knowing a skill approves nothing: a profile does
//! ([`super::skills_mcp_profiles`]). A version is named by the hash the CLI
//! computes ([`skill_hash`]), so what an administrator read is what runs. One
//! that is known by its source alone is fetched when an administrator opens
//! it, and refused when what comes is not what the hash names.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_client_templates::skill::{self, SkillError, SkillFact, SkillFileReview, SkillFiles};
use streamscope_client_templates::trust::{is_skill_hash, skill_hash};
use streamscope_mcp_auth::ssrf::Egress;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::AdminState;
use crate::db::tenant::{AdminTenantCtx, Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;

/// The largest repository archive read: the largest official one is 40 MB.
const REPOSITORY_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// How long a repository's archive may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest text shown of one file.
const SHOWN_MAX_BYTES: usize = 256 * 1024;
const MAX_REASON_CHARS: usize = 500;

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("skills: {what}: {e}");
        ApiError::internal(what)
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("skill not found", ApiErrorCode::SkillNotFound)
}

/// The refusal of an archive or a folder: its `Display` is the message.
fn refused(e: &SkillError) -> ApiError {
    ApiError::bad_request(format!("this is not a valid skill: {e}")).code(ApiErrorCode::SkillInvalid)
}

/// One content of a skill.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct SkillVersion {
    pub id: Uuid,
    pub hash: String,
    /// Where it was fetched from; `null` for one sent as a file, whose origin
    /// nobody checked.
    pub source_url: Option<String>,
    pub source_commit: Option<String>,
    /// Its files are here. `false`: known by its source alone, until it is
    /// fetched (`actions/fetch`).
    pub fetched: bool,
    pub file_count: Option<i32>,
    pub has_scripts: Option<bool>,
    pub created_at: DateTime<Utc>,
}

/// A profile that approves a version of a skill.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkillApproval {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub version_id: Uuid,
    pub installed: bool,
}

/// A skill of the library.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LibrarySkill {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub publisher: String,
    pub licence: String,
    /// The repository it comes from; empty for one sent as a file.
    pub source: String,
    pub warning: String,
    /// It came with the product.
    pub seeded: bool,
    /// Newest first.
    pub versions: Vec<SkillVersion>,
    pub approved_in: Vec<SkillApproval>,
}

/// A skill just brought in.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AddedSkill {
    #[serde(flatten)]
    pub skill: LibrarySkill,
    /// The version that was sent, which the library may have known already.
    pub version_id: Uuid,
}

/// What a version changes against another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SkillChange {
    Added,
    Changed,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SkillFileChange {
    pub path: String,
    pub change: SkillChange,
}

/// What an administrator reads before they decide on a version.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkillReview {
    pub version: SkillVersion,
    pub files: Vec<SkillFileReview>,
    /// The version compared with: the one `against` names.
    pub against: Option<Uuid>,
    pub changes: Vec<SkillFileChange>,
}

/// One file of a version, as text.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkillFileText {
    pub path: String,
    /// `null` for a file that is not text.
    pub text: Option<String>,
    /// The text goes on: only its first part is here.
    pub cut: bool,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportSkillRequest {
    /// The skill's folder on GitHub, as its page's address says it:
    /// `https://github.com/<owner>/<repository>/tree/<branch, tag or commit>/<folder>`.
    pub url: String,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SkillsQuery {
    /// Only the skills whose name, description or publisher holds this text.
    pub search: Option<String>,
    /// Maximum number of items to return. Default 50.
    pub limit: Option<i64>,
    /// Number of items to skip from the beginning. Default 0.
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SkillReviewQuery {
    /// Say what changes against this version, of any skill.
    pub against: Option<Uuid>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SkillFileQuery {
    /// The file's path, as the review lists it.
    pub path: String,
}

/// What a block names: exactly one of the two.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateSkillBlock {
    /// Every version of a name.
    #[serde(default)]
    pub name: Option<String>,
    /// One content, under any name.
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub reason: String,
}

/// A skill no run starts with.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct SkillBlock {
    pub id: Uuid,
    pub name: Option<String>,
    pub hash: Option<String>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct SkillRow {
    id: Uuid,
    name: String,
    description: String,
    publisher: String,
    licence: String,
    source: String,
    warning: String,
    seeded: bool,
}

/// The skills with their versions and approvals; one read each, whatever the
/// number of skills.
async fn with_versions(conn: &mut Scoped, rows: Vec<SkillRow>) -> Result<Vec<LibrarySkill>, ApiError> {
    let what = "failed to load the skills";
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    #[derive(sqlx::FromRow)]
    struct OfSkill {
        skill_id: Uuid,
        #[sqlx(flatten)]
        version: SkillVersion,
    }
    let versions: Vec<OfSkill> = sqlx::query_as(
        "SELECT skill_id, id, hash, source_url, source_commit, archive IS NOT NULL AS fetched, file_count, has_scripts, created_at \
           FROM skill_versions WHERE skill_id = ANY($1) AND NOT requested ORDER BY created_at DESC, id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let approvals: Vec<(Uuid, Uuid, String, Uuid, bool)> = sqlx::query_as(
        "SELECT m.skill_id, p.id, p.name, m.version_id, m.installed FROM skills_mcp_skills m \
           JOIN profiles p ON p.id = m.profile_id WHERE m.skill_id = ANY($1) ORDER BY p.is_default DESC, lower(p.name), p.id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok(rows
        .into_iter()
        .map(|r| LibrarySkill {
            versions: versions.iter().filter(|v| v.skill_id == r.id).map(|v| v.version.clone()).collect(),
            approved_in: approvals
                .iter()
                .filter(|a| a.0 == r.id)
                .map(|(_, profile_id, name, version_id, installed)| SkillApproval {
                    profile_id: *profile_id,
                    profile_name: name.clone(),
                    version_id: *version_id,
                    installed: *installed,
                })
                .collect(),
            id: r.id,
            name: r.name,
            description: r.description,
            publisher: r.publisher,
            licence: r.licence,
            source: r.source,
            warning: r.warning,
            seeded: r.seeded,
        })
        .collect())
}

async fn load_skill(conn: &mut Scoped, id: Uuid) -> Result<LibrarySkill, ApiError> {
    let row: Option<SkillRow> = sqlx::query_as(
        "SELECT id, name, description, publisher, licence, source, warning, seeded FROM skill_library WHERE id = $1 AND NOT suppressed",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the skill"))?;
    with_versions(conn, vec![row.ok_or_else(not_found)?]).await?.pop().ok_or_else(not_found)
}

#[utoipa::path(
    get,
    operation_id = "list_skills",
    path = "/skills",
    tag = "Skills",
    params(SkillsQuery),
    responses(
        (status = 200, description = "The library, by name", body = OffsetPage<LibrarySkill>),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// The skills the organisation knows, and where each is approved.
pub async fn list(mut db: TenantConn, Query(q): Query<SkillsQuery>) -> Result<Json<OffsetPage<LibrarySkill>>, ApiError> {
    let (limit, offset) = PageQuery { limit: q.limit, offset: q.offset }.resolve();
    // A skill known only through a request nobody approved is in no list.
    let rows: Vec<SkillRow> = sqlx::query_as(
        "SELECT id, name, description, publisher, licence, source, warning, seeded FROM skill_library l \
          WHERE NOT suppressed \
            AND EXISTS (SELECT 1 FROM skill_versions v WHERE v.skill_id = l.id AND NOT v.requested) \
            AND ($1::text IS NULL OR strpos(lower(name || ' ' || description || ' ' || publisher), lower($1)) > 0) \
          ORDER BY name, source, id LIMIT $2 OFFSET $3",
    )
    .bind(q.search.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to load the skills"))?;
    let page = OffsetPage::from_overfetched(with_versions(db.conn(), rows).await?, limit, offset);
    Ok(Json(page))
}

#[utoipa::path(
    get,
    operation_id = "get_skill",
    path = "/skills/{id}",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The skill")),
    responses(
        (status = 200, description = "The skill, its versions and where they are approved", body = LibrarySkill),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_one(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<LibrarySkill>, ApiError> {
    Ok(Json(load_skill(db.conn(), id).await?))
}

/// Unpacking, hashing and reading a skill's files, off the runtime's threads: up to
/// 10 MB of them.
static READING: crate::off_runtime::Lane = crate::off_runtime::Lane::new();

/// Run `work` on a skill's files in its lane. The caller holds no connection.
async fn reading<T: Send + 'static>(work: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    READING.run_off_runtime(work).await.unwrap_or_else(|e| {
        tracing::error!("skills: read the files: {e}");
        Err(ApiError::internal("failed to read the skill's files"))
    })
}

/// The archive of a stored version. Never the source's: only what the hash names.
async fn archive_of(conn: &mut Scoped, version: Uuid) -> Result<Vec<u8>, ApiError> {
    let archive: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT archive FROM skill_versions WHERE id = $1")
        .bind(version)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the skill's files"))?;
    archive.ok_or_else(not_found)?.ok_or_else(not_fetched)
}

/// The files of a stored archive. Slow: called in [`reading`].
fn stored_files(archive: &[u8]) -> Result<SkillFiles, ApiError> {
    skill::unpack(archive).map_err(|e| {
        tracing::error!("skills: a stored archive does not read: {e}");
        ApiError::internal("failed to read the skill's files")
    })
}

pub(super) fn not_fetched() -> ApiError {
    ApiError::conflict("the files of this version are not here yet: open it first", ApiErrorCode::SkillNotFetched)
}

fn changes(old: &SkillFiles, new: &SkillFiles) -> Vec<SkillFileChange> {
    let mut paths: Vec<&String> = old.keys().chain(new.keys()).collect();
    paths.sort_unstable();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| {
            let change = match (old.get(path), new.get(path)) {
                (None, _) => SkillChange::Added,
                (_, None) => SkillChange::Removed,
                (Some(a), Some(b)) if a != b => SkillChange::Changed,
                _ => return None,
            };
            Some(SkillFileChange { path: path.clone(), change })
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/skill-versions/{id}",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The version"), SkillReviewQuery),
    responses(
        (status = 200, description = "Its files, and what deserves a look in each", body = SkillReview),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Its files are not here yet (`skill_not_fetched`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// What is in one version of a skill. It says what is there, never that it is
/// safe.
pub async fn review(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(q): Query<SkillReviewQuery>,
) -> Result<Json<SkillReview>, ApiError> {
    let version = load_version(db.conn(), id).await?;
    let archive = archive_of(db.conn(), id).await?;
    let other = match q.against {
        Some(other) => Some(archive_of(db.conn(), other).await?),
        None => None,
    };
    drop(db);
    let (files, changes) = reading(move || {
        let files = stored_files(&archive)?;
        let changes = match other {
            Some(other) => changes(&stored_files(&other)?, &files),
            None => Vec::new(),
        };
        Ok((skill::review(&files), changes))
    })
    .await?;
    Ok(Json(SkillReview { version, files, against: q.against, changes }))
}

async fn load_version(conn: &mut Scoped, id: Uuid) -> Result<SkillVersion, ApiError> {
    sqlx::query_as(
        "SELECT id, hash, source_url, source_commit, archive IS NOT NULL AS fetched, file_count, has_scripts, created_at \
           FROM skill_versions WHERE id = $1",
    )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the skill"))?
        .ok_or_else(not_found)
}

#[utoipa::path(
    get,
    path = "/skill-versions/{id}/file",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The version"), SkillFileQuery),
    responses(
        (status = 200, description = "The file's text", body = SkillFileText),
        (status = 404, description = "No such version, or no such file in it", body = ApiErrorResponse),
        (status = 409, description = "Its files are not here yet (`skill_not_fetched`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// One file of a version, to read before deciding.
pub async fn file(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(q): Query<SkillFileQuery>,
) -> Result<Json<SkillFileText>, ApiError> {
    let archive = archive_of(db.conn(), id).await?;
    drop(db);
    let path = q.path.clone();
    let (text, cut) = reading(move || Ok(shown(stored_files(&archive)?.remove(&path).ok_or_else(not_found)?))).await?;
    Ok(Json(SkillFileText { path: q.path, text, cut }))
}

/// A file's text and whether it was cut; no text for one that is not.
fn shown(content: Vec<u8>) -> (Option<String>, bool) {
    match String::from_utf8(content) {
        Ok(mut text) if !text.contains('\0') => {
            let cut = text.len() > SHOWN_MAX_BYTES;
            text.truncate(text.floor_char_boundary(SHOWN_MAX_BYTES));
            (Some(text), cut)
        }
        _ => (None, false),
    }
}

// ---------------------------------------------------------------------------
// Bringing a skill in
// ---------------------------------------------------------------------------

/// A skill's folder in a GitHub repository.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GithubFolder {
    owner: String,
    repository: String,
    /// A branch, a tag or a commit: one part, so a branch named with a `/` is
    /// not read (its commit is).
    reference: String,
    folder: String,
}

impl GithubFolder {
    /// Read the address of a folder's page. Each part is checked against the
    /// characters GitHub gives it, so nothing in it can change the address
    /// that is fetched.
    fn parse(url: &str) -> Option<Self> {
        let rest = url.trim().strip_prefix("https://github.com/")?;
        let rest = rest.split(['?', '#']).next()?.trim_end_matches('/');
        let mut parts = rest.split('/');
        let (owner, repository) = (parts.next()?, parts.next()?);
        let word = |s: &str| {
            !s.is_empty() && s.len() <= 200 && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        let (reference, folder) = match parts.next() {
            None => ("HEAD", String::new()),
            // A link to the skill's file means its folder.
            Some("tree" | "blob") => (parts.next()?, parts.collect::<Vec<_>>().join("/")),
            Some(_) => return None,
        };
        let folder = folder.trim_suffix(skill::SKILL_FILE).trim_end_matches('/').to_string();
        let folder_ok = folder.is_empty() || (folder.len() <= 400 && folder.split('/').all(|p| word(p) || (p.starts_with('.') && word(&p[1..]))));
        (word(owner) && word(repository) && word(reference) && folder_ok).then(|| Self {
            owner: owner.to_ascii_lowercase(),
            repository: repository.to_ascii_lowercase(),
            reference: reference.to_string(),
            folder,
        })
    }

    fn source(&self) -> String {
        format!("github.com/{}/{}", self.owner, self.repository)
    }

    fn page(&self, commit: &str) -> String {
        let folder = if self.folder.is_empty() { String::new() } else { format!("/{}", self.folder) };
        format!("https://{}/tree/{commit}{folder}", self.source())
    }

    fn archive_url(&self) -> String {
        format!("https://codeload.github.com/{}/{}/zip/{}", self.owner, self.repository, self.reference)
    }
}

/// Whether a seed's address is one a version is fetched from: the folder of
/// `source` at `commit`.
pub(crate) fn is_fetchable(url: &str, source: &str, commit: &str) -> bool {
    GithubFolder::parse(url).is_some_and(|f| f.source() == source && f.reference == commit && f.page(commit) == url)
}

/// A connection of the caller's organisation. Taken after a fetch, never held
/// during one: GitHub may take a minute, and connections are few.
async fn connect(state: &AdminState, ctx: &AdminTenantCtx) -> Result<TenantConn, ApiError> {
    TenantConn::acquire(&state.db, ctx.tenant_id).await.map_err(failed("failed to load the skills"))
}

/// One repository archive is held in memory at a time.
static ONE_FETCH: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| tokio::sync::Semaphore::new(1));

/// The skill in `folder`, and the commit it is of.
async fn fetch(folder: &GithubFolder) -> Result<(Checked, String), ApiError> {
    let unreachable = |why: String| {
        tracing::warn!(source = folder.source(), "skills: fetch: {why}");
        ApiError::bad_gateway("GitHub did not give this repository: check the address, and that this server reaches codeload.github.com")
            .code(ApiErrorCode::SkillSourceUnreachable)
    };
    let _one = ONE_FETCH.acquire().await.map_err(|_| ApiError::internal("failed to fetch the skill"))?;
    // The address is of one public host; no private address is ever dialled.
    let (resolver, _handle) = streamscope_mcp_auth::ssrf::GuardedResolver::pair(Egress::PublicOnly);
    let builder = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("streamscope")
        .dns_resolver(resolver);
    let client = streamscope_core::tls::add_custom_roots(builder, crate::custom_ca::current().as_deref())
        .build()
        .map_err(|e| unreachable(e.to_string()))?;
    let answer = client.get(folder.archive_url()).send().await.map_err(|e| unreachable(e.without_url().to_string()))?;
    if answer.status() == StatusCode::NOT_FOUND {
        return Err(ApiError::bad_request("GitHub has no such public repository, branch or commit").code(ApiErrorCode::SkillInvalid));
    }
    if !answer.status().is_success() {
        return Err(unreachable(format!("status {}", answer.status())));
    }
    let archive = streamscope_core::http_body::read_body_capped(answer, REPOSITORY_MAX_BYTES).await.map_err(|e| match e {
        streamscope_core::http_body::CappedReadError::Oversized { .. } => {
            ApiError::bad_request(format!("the repository is over {} MB: send the skill's folder as a ZIP", REPOSITORY_MAX_BYTES / (1024 * 1024)))
                .code(ApiErrorCode::SkillInvalid)
        }
        e @ streamscope_core::http_body::CappedReadError::Transport(_) => unreachable(e.to_string()),
    })?;
    let path = folder.folder.clone();
    let (checked, commit) = reading(move || {
        let files = skill::unpack_from_repository(&archive, &path).map_err(|e| refused(&e))?;
        Ok((check(&files)?, skill::repository_commit(&archive)))
    })
    .await?;
    let commit = commit.ok_or_else(|| unreachable("the archive names no commit".into()))?;
    Ok((checked, commit))
}

/// A skill's content, checked: what is stored of it.
#[derive(Debug)]
pub(super) struct Checked {
    pub header: skill::SkillHeader,
    pub hash: String,
    pub archive: Vec<u8>,
    pub file_count: i32,
    pub has_scripts: bool,
}

/// [`check`] of a ZIP somebody sent. The caller holds no connection.
pub(super) async fn check_archive(zip: Bytes) -> Result<Checked, ApiError> {
    reading(move || check(&skill::unpack(&zip).map_err(|e| refused(&e))?)).await
}

/// Slow: called in [`reading`].
fn check(files: &SkillFiles) -> Result<Checked, ApiError> {
    let header = skill::header(files).map_err(|e| refused(&e))?;
    let hash = skill_hash(files).map_err(|e| refused(&e.into()))?;
    let archive = skill::pack(files).map_err(|e| refused(&e))?;
    let has_scripts = skill::review(files).iter().any(|f| f.facts.contains(&SkillFact::Script));
    Ok(Checked { header, hash, archive, file_count: i32::try_from(files.len()).unwrap_or(i32::MAX), has_scripts })
}

/// Where a stored version came from, checked by the server.
pub(super) struct Source {
    pub source: String,
    pub url: String,
    pub commit: String,
    pub publisher: String,
}

/// Store a checked skill: the library's skill of that name from that source,
/// and the version its hash names, each made when it is not there. `requested`:
/// it comes with an access request, and is in no list until it is approved.
/// Returns the skill's id and the version's.
pub(super) async fn store(
    conn: &mut Scoped,
    tenant_id: TenantId,
    checked: &Checked,
    source: Option<&Source>,
    requested: bool,
) -> Result<(Uuid, Uuid), ApiError> {
    let what = "failed to store the skill";
    let from = source.map_or("", |s| s.source.as_str());
    let text = |s: &str, max: usize| super::mcp_local::one_line(s, max);
    // The conflict arm writes nothing new: it locks the row and returns its id.
    let skill_id: Uuid = sqlx::query_scalar(
        "INSERT INTO skill_library (tenant_id, name, description, publisher, licence, source) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id, name, source) WHERE NOT suppressed DO UPDATE SET updated_at = now() RETURNING id",
    )
    .bind(tenant_id.as_uuid())
    .bind(&checked.header.name)
    .bind(text(&checked.header.description, 1024))
    .bind(source.map_or("", |s| s.publisher.as_str()))
    .bind(text(&checked.header.licence, 200))
    .bind(from)
    .fetch_one(&mut *conn)
    .await
    .map_err(failed(what))?;
    // A version already known keeps its place: what was asked for is listed
    // once an administrator brings it in, and never leaves the list again.
    let version_id: Uuid = sqlx::query_scalar(
        "INSERT INTO skill_versions (tenant_id, skill_id, hash, archive, file_count, has_scripts, source_url, source_commit, requested) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, skill_id, hash) DO UPDATE SET \
           archive = COALESCE(skill_versions.archive, EXCLUDED.archive), file_count = EXCLUDED.file_count, \
           has_scripts = EXCLUDED.has_scripts, \
           source_url = COALESCE(skill_versions.source_url, EXCLUDED.source_url), \
           source_commit = COALESCE(skill_versions.source_commit, EXCLUDED.source_commit), \
           requested = skill_versions.requested AND EXCLUDED.requested \
         RETURNING id",
    )
    .bind(tenant_id.as_uuid())
    .bind(skill_id)
    .bind(&checked.hash)
    .bind(&checked.archive)
    .bind(checked.file_count)
    .bind(checked.has_scripts)
    .bind(source.map(|s| s.url.as_str()))
    .bind(source.map(|s| s.commit.as_str()))
    .bind(requested)
    .fetch_one(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok((skill_id, version_id))
}

#[utoipa::path(
    post,
    path = "/skills/actions/import",
    tag = "Skills",
    request_body = ImportSkillRequest,
    responses(
        (status = 201, description = "In the library; nothing is approved by it", body = AddedSkill),
        (status = 400, description = "Not the address of a folder on GitHub, or not a skill (`skill_invalid`)", body = ApiErrorResponse),
        (status = 502, description = "GitHub did not answer (`skill_source_unreachable`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Bring in a skill from its folder on GitHub, at the commit its address says
/// now.
pub async fn import(
    State(state): State<Arc<AdminState>>,
    Extension(ctx): Extension<AdminTenantCtx>,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Json(req): Json<ImportSkillRequest>,
) -> Result<(StatusCode, Json<AddedSkill>), ApiError> {
    let folder = GithubFolder::parse(&req.url).ok_or_else(|| {
        ApiError::bad_request("give the address of the skill's folder: https://github.com/<owner>/<repository>/tree/<branch>/<folder>")
            .code(ApiErrorCode::SkillInvalid)
    })?;
    let (checked, commit) = fetch(&folder).await?;
    let source = Source { source: folder.source(), url: folder.page(&commit), commit, publisher: folder.owner.clone() };
    bring_in(&mut connect(&state, &ctx).await?, &audit_sink, &checked, Some(&source)).await
}

#[utoipa::path(
    post,
    path = "/skills/actions/upload",
    tag = "Skills",
    request_body(content = Vec<u8>, content_type = "application/zip", description = "The skill's folder as a ZIP, under 2 MB"),
    responses(
        (status = 201, description = "In the library; nothing is approved by it", body = AddedSkill),
        (status = 400, description = "Not a skill (`skill_invalid`)", body = ApiErrorResponse),
        (status = 413, description = "Over the size limit", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Bring in a skill from a ZIP. Its origin is not checked, and the library says
/// so.
pub async fn upload(
    State(state): State<Arc<AdminState>>,
    Extension(ctx): Extension<AdminTenantCtx>,
    Extension(audit_sink): Extension<AuditDiffSink>,
    body: Bytes,
) -> Result<(StatusCode, Json<AddedSkill>), ApiError> {
    let checked = check_archive(body).await?;
    bring_in(&mut connect(&state, &ctx).await?, &audit_sink, &checked, None).await
}

async fn bring_in(
    db: &mut TenantConn,
    audit_sink: &AuditDiffSink,
    checked: &Checked,
    source: Option<&Source>,
) -> Result<(StatusCode, Json<AddedSkill>), ApiError> {
    let what = "failed to store the skill";
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let (id, version_id) = store(&mut tx, tenant_id, checked, source, false).await?;
    let skill = load_skill(&mut tx, id).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(None::<&()>, Some(&serde_json::json!({ "skill": skill.name, "hash": checked.hash, "source": skill.source })));
    Ok((StatusCode::CREATED, Json(AddedSkill { skill, version_id })))
}

#[utoipa::path(
    post,
    path = "/skill-versions/{id}/actions/fetch",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The version")),
    responses(
        (status = 200, description = "Its files are here", body = SkillVersion),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "What the source gives is not what the hash names (`skill_source_changed`); nothing is stored", body = ApiErrorResponse),
        (status = 502, description = "GitHub did not answer (`skill_source_unreachable`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Fetch the files of a version known by its source alone.
pub async fn fetch_version(
    State(state): State<Arc<AdminState>>,
    Extension(ctx): Extension<AdminTenantCtx>,
    Path(id): Path<Uuid>,
) -> Result<Json<SkillVersion>, ApiError> {
    let version = load_version(connect(&state, &ctx).await?.conn(), id).await?;
    if version.fetched {
        return Ok(Json(version));
    }
    let folder = version.source_url.as_deref().and_then(GithubFolder::parse).ok_or_else(not_fetched)?;
    let (checked, _) = fetch(&folder).await?;
    if checked.hash != version.hash {
        return Err(ApiError::conflict(
            "GitHub gives other files than the ones listed: this version cannot be reviewed",
            ApiErrorCode::SkillSourceChanged,
        ));
    }
    let mut db = connect(&state, &ctx).await?;
    sqlx::query("UPDATE skill_versions SET archive = $2, file_count = $3, has_scripts = $4 WHERE id = $1 AND archive IS NULL")
        .bind(id)
        .bind(&checked.archive)
        .bind(checked.file_count)
        .bind(checked.has_scripts)
        .execute(db.conn())
        .await
        .map_err(failed("failed to store the skill's files"))?;
    Ok(Json(load_version(db.conn(), id).await?))
}

#[utoipa::path(
    delete,
    operation_id = "delete_skill",
    path = "/skills/{id}",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The skill")),
    responses(
        (status = 200, description = "Removed from the library, and from every profile that approved it", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Remove a skill. One that came with the product is hidden for good: an
/// update does not bring it back. A version a developer waits an answer for
/// stays with the request, in no list and approved nowhere.
pub async fn delete(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to remove the skill";
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let seeded: Option<bool> = sqlx::query_scalar("SELECT seeded FROM skill_library WHERE id = $1 AND NOT suppressed FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(what))?;
    if seeded.ok_or_else(not_found)? {
        // Its versions go, and with them its approvals.
        sqlx::query("DELETE FROM skill_versions WHERE skill_id = $1").bind(id).execute(&mut *tx).await.map_err(failed(what))?;
        sqlx::query("UPDATE skill_library SET suppressed = true, updated_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed(what))?;
    } else {
        // Its row is locked, so no request for it comes or is answered meanwhile.
        for sql in [
            "UPDATE skill_versions v SET requested = true WHERE v.skill_id = $1 \
                AND EXISTS (SELECT 1 FROM access_requests r WHERE r.skill_version_id = v.id AND r.status = 'open')",
            "DELETE FROM skill_versions v WHERE v.skill_id = $1 \
                AND NOT EXISTS (SELECT 1 FROM access_requests r WHERE r.skill_version_id = v.id AND r.status = 'open')",
            "DELETE FROM skills_mcp_skills WHERE skill_id = $1",
            "DELETE FROM skill_library l WHERE l.id = $1 AND NOT EXISTS (SELECT 1 FROM skill_versions v WHERE v.skill_id = l.id)",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await.map_err(failed(what))?;
        }
    }
    tx.commit().await.map_err(failed(what))?;
    Ok(Json(ActionResponse::ok()))
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/skill-blocks",
    tag = "Skills",
    params(PageQuery),
    responses(
        (status = 200, description = "What no run starts with, in every workspace", body = OffsetPage<SkillBlock>),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_blocks(mut db: TenantConn, Query(q): Query<PageQuery>) -> Result<Json<OffsetPage<SkillBlock>>, ApiError> {
    let (limit, offset) = q.resolve();
    let rows: Vec<SkillBlock> = sqlx::query_as(
        "SELECT id, name, hash, reason, created_at FROM skill_blocks ORDER BY created_at DESC, id LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to load the blocked skills"))?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/skill-blocks",
    tag = "Skills",
    request_body = CreateSkillBlock,
    responses(
        (status = 201, description = "Blocked in every workspace, whatever its profile approves", body = SkillBlock),
        (status = 400, description = "Not exactly one of `name` and `hash`, or one that does not read (`skill_invalid`)", body = ApiErrorResponse),
        (status = 409, description = "Blocked already (`skill_block_exists`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Block a skill by its name or by one content of it.
pub async fn create_block(
    mut db: TenantConn,
    Json(req): Json<CreateSkillBlock>,
) -> Result<(StatusCode, Json<SkillBlock>), ApiError> {
    let invalid = |m: &str| ApiError::bad_request(m).code(ApiErrorCode::SkillInvalid);
    match (&req.name, &req.hash) {
        // Any folder name can carry a bad skill, one no approval takes too.
        (Some(name), None) if !name.trim().is_empty() && name.len() <= 200 && !name.contains(['/', '\\', '\0']) => {}
        (None, Some(hash)) if is_skill_hash(hash) => {}
        _ => return Err(invalid("give either the name of a skill or the hash of one version")),
    }
    let reason = block_reason(&req.reason)?;
    let row: SkillBlock = sqlx::query_as(
        "INSERT INTO skill_blocks (tenant_id, name, hash, reason) VALUES ($1, $2, $3, $4) RETURNING id, name, hash, reason, created_at",
    )
    .bind(db.tenant_uuid())
    .bind(req.name.as_deref().map(str::trim))
    .bind(&req.hash)
    .bind(reason)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        if super::is_unique_violation(&e) {
            return ApiError::conflict("this is blocked already", ApiErrorCode::SkillBlockExists);
        }
        failed("failed to block the skill")(e)
    })?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// Why something is blocked: one line, which the developer reads.
pub(super) fn block_reason(reason: &str) -> Result<&str, ApiError> {
    let reason = reason.trim();
    if reason.chars().count() > MAX_REASON_CHARS || !streamscope_core::mcp::local_server::is_display_text(reason) {
        return Err(ApiError::bad_request(format!("a reason is one line of at most {MAX_REASON_CHARS} characters")));
    }
    Ok(reason)
}

#[utoipa::path(
    delete,
    path = "/skill-blocks/{id}",
    tag = "Skills",
    params(("id" = Uuid, Path, description = "The block")),
    responses(
        (status = 200, description = "Not blocked any more", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_block(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let gone = sqlx::query("DELETE FROM skill_blocks WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(failed("failed to remove the block"))?
        .rows_affected();
    if gone == 0 {
        return Err(ApiError::not_found("block not found", ApiErrorCode::SkillNotFound));
    }
    Ok(Json(ActionResponse::ok()))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(import))
        .routes(routes!(upload))
        .routes(routes!(get_one, delete))
        .routes(routes!(review))
        .routes(routes!(file))
        .routes(routes!(fetch_version))
        .routes(routes!(list_blocks, create_block))
        .routes(routes!(delete_block))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_of_a_folder_is_read_whole() {
        let read = |url: &str| GithubFolder::parse(url);
        let f = read("https://github.com/Anthropics/Skills/tree/main/skills/pdf/").unwrap();
        assert_eq!((f.source().as_str(), f.folder.as_str()), ("github.com/anthropics/skills", "skills/pdf"));
        assert_eq!(f.archive_url(), "https://codeload.github.com/anthropics/skills/zip/main");
        assert_eq!(f.page("abc"), "https://github.com/anthropics/skills/tree/abc/skills/pdf");
        assert_eq!(read("https://github.com/a/b/blob/main/x/SKILL.md?plain=1").unwrap().folder, "x");
        assert_eq!(read("https://github.com/a/b/tree/main/.claude/skills/x").unwrap().folder, ".claude/skills/x");
        let root = read("https://github.com/a/b").unwrap();
        assert_eq!((root.reference.as_str(), root.folder.as_str()), ("HEAD", ""));
        assert_eq!(read(&root.page("abc")).unwrap().reference, "abc", "what is stored is read again");
    }

    #[test]
    fn nothing_in_an_address_changes_the_host_or_the_repository() {
        for bad in [
            "http://github.com/a/b",
            "https://github.com.evil.example/a/b",
            "https://github.com@evil.example/a/b",
            "https://gitlab.com/a/b",
            "https://github.com/a",
            "https://github.com/../b",
            "https://github.com/a/b/tree/../../c/d",
            "https://github.com/a/b/tree/main/../x",
            "https://github.com/a/b/tree/ma%2fin/x",
            "https://github.com/a/b/issues/1",
            "https://github.com/a b/c",
            "https://github.com/a/b/tree/main/x\ny",
        ] {
            assert_eq!(GithubFolder::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_change_is_named_once_and_what_stays_is_not() {
        let of = |list: &[(&str, &str)]| list.iter().map(|(p, c)| (p.to_string(), c.as_bytes().to_vec())).collect::<SkillFiles>();
        let got = changes(&of(&[("a", "1"), ("b", "1"), ("c", "1")]), &of(&[("a", "1"), ("b", "2"), ("d", "1")]));
        let got: Vec<(&str, SkillChange)> = got.iter().map(|c| (c.path.as_str(), c.change)).collect();
        assert_eq!(got, [("b", SkillChange::Changed), ("c", SkillChange::Removed), ("d", SkillChange::Added)]);
    }

    #[test]
    fn a_long_text_is_cut_at_a_character_and_a_binary_has_none() {
        assert_eq!(shown(b"abc".to_vec()), (Some("abc".into()), false));
        assert!(!shown(vec![b'a'; SHOWN_MAX_BYTES]).1);
        let mut long = vec![b'a'; SHOWN_MAX_BYTES - 1];
        long.extend("é".as_bytes());
        let (text, cut) = shown(long);
        assert_eq!((text.map(|t| t.len()), cut), (Some(SHOWN_MAX_BYTES - 1), true));
        assert_eq!(shown(vec![0, 1]), (None, false));
        assert_eq!(shown(vec![0xff]), (None, false));
    }
}
