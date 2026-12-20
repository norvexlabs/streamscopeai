//! The person an app's token names: added to the app's workspace, or refused.
//!
//! A gateway that does not list the person sends the token here and nothing it
//! concluded from it. Everything is derived again: the organisation and the app
//! from the audience, the person from the verified claims, the account by the same
//! provisioning as a portal sign-in ([`identity::provision_portal_user`]), so an
//! app opens no account a sign-in would not.
//!
//! Invariants:
//! - Nobody is created, linked or added before the token is verified here.
//! - An account linked to one identifier is never opened by another. An app's
//!   client id is not the sign-in's, and the provisioning reads "linked as another
//!   client" as "not linked", so the link is always made as the sign-in's client.
//! - People join the app's own workspace and no other, and never one that asks
//!   them for a sandbox, nor the Agent or Inline AI workspace.
//! - The company directory decides who may come: a person it no longer gives
//!   tokens to cannot come back, and there is no second list here.
//! - The token is never stored, logged or audited.
//!
//! Each step may be repeated: the requests of one person that arrive before the
//! gateways list them all ask, and get the same answer.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};
use streamscope_core::auth::apps::{
    self as core_apps, AppMember, AppMode, Claims, Issuer, PersonLink, ProviderKind, audience_prefix,
};
use streamscope_core::auth::email_assurance::EmailAssurance;
use streamscope_core::auth::provenance::SandboxRequirement;
use utoipa::ToSchema;
use uuid::Uuid;

use super::apps::{APP_SELECT, AppProblem, AppRow, SignIn, StoredIssuer, issuer_spec};
use super::identity::{self, PersonId, PortalSubject, linked_to_sql, sid_refuses_sql};
use crate::db::Db;
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::routes::ApiError;
use crate::tenant_public_url::{PublicUrlKey, try_resolve_public_url};

/// The admin service's answer.
pub enum Admission {
    /// Into this app, as this member of its workspace.
    Admitted { app_id: Uuid, member: AppMember },
    Refused(String),
}

/// An app ready to judge a token with.
struct Judge {
    app: AppRow,
    mode: AppMode,
    kind: ProviderKind,
    issuer: Issuer,
    spec: core_apps::AppSpec,
    sign_in: SignIn,
    tenant: TenantId,
}

/// A verified person, before any account is looked at.
struct Person {
    link: PersonLink,
    /// The address an account can be opened by, or why the token gives none. Who is
    /// linked already needs none.
    address: Result<String, String>,
    display_name: Option<String>,
    assurance: EmailAssurance,
}

impl Person {
    /// The person as a sign-in's identity. An account must hold a subject to count as
    /// linked; the SID stands in for it, as an AD FS token for an app carries none and
    /// one that did would carry another than the sign-in's. So a subject equal to the
    /// SID says that no sign-in has brought the SID yet.
    fn id<'a>(&'a self, issuer: &'a str) -> PersonId<'a> {
        match &self.link {
            PersonLink::Sid(sid) => PersonId { issuer, subject: sid, sid: Some(sid) },
            PersonLink::Subject(subject) => PersonId { issuer, subject, sid: None },
        }
    }

    fn stated_address(&self) -> Option<&str> {
        self.address.as_deref().ok()
    }
}

fn db_error(e: sqlx::Error) -> ApiError {
    tracing::error!("app admission: {e}");
    crate::routes::db_read_error(&e, "the app could not be checked")
}

/// The organisation and the app name an audience carries
/// (`<proxy public URL>/t/<tenant id>/<audience name>`). Only a way to the app:
/// the whole audience is compared when the token is verified.
fn route_of(audience: &str) -> Option<(Uuid, &str)> {
    let (rest, name) = audience.rsplit_once('/')?;
    let (_, tenant) = rest.rsplit_once("/t/")?;
    (!name.is_empty()).then_some((tenant.parse().ok()?, name))
}

impl Judge {
    /// The app ready to judge, or what keeps it from serving anybody.
    async fn new(
        conn: &mut Scoped,
        tenant: TenantId,
        app: AppRow,
        proxy_url: Option<&str>,
    ) -> Result<Result<Self, AppProblem>, ApiError> {
        let sign_in = SignIn::load(conn).await.map_err(db_error)?;
        let stored = StoredIssuer::load(conn).await.map_err(db_error)?;
        let issuer = match issuer_spec(&sign_in, stored.as_ref()) {
            Ok(issuer) => issuer,
            Err(problem) => return Ok(Err(problem)),
        };
        let Some(proxy_url) = proxy_url else { return Ok(Err(AppProblem::ProxyUrlUnset)) };
        let mode = app.mode().ok_or_else(|| ApiError::internal("the app's mode is not a known value"))?;
        let kind = issuer.provider_kind;
        if let Some(problem) = app.problem(mode, kind, &sign_in) {
            return Ok(Err(problem));
        }
        // Not read by `verify`, which judges the token alone.
        let context = serde_json::from_value(json!({
            "user_id": Uuid::nil(), "tenant_id": tenant.as_uuid(), "workspace_id": app.workspace_id,
            "model_map": { "mappings": {} }, "rate_limit": streamscope_core::auth::RateLimitConfig::unlimited(),
        }))
        .map_err(|_| ApiError::internal("the app could not be read"))?;
        let spec = app.spec(mode, &audience_prefix(proxy_url, tenant.as_uuid()), context);
        Ok(Ok(Self { mode, kind, issuer: Issuer::compile(issuer), spec, sign_in, app, tenant }))
    }

    /// The person verified `claims` name, or why they name nobody here.
    fn person(&self, claims: &Claims) -> Result<Person, String> {
        let link = core_apps::person_of(self.kind, claims).map_err(|e| e.to_string())?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let PersonLink::Subject(subject) = &link {
            identity::require_usable_subject(subject).map_err(|e| e.message)?;
        }
        let rules = &self.issuer.addresses;
        let claim = &rules.account_claim;
        let address = match rules.stated(claims) {
            None => Err(format!(
                "the token has no `{claim}` claim, which your organisation's accounts are named by: have the identity \
                 provider send it to this app"
            )),
            Some(a) if crate::routes::require_address(&a).is_err() => {
                Err(format!("the token's `{claim}` claim is “{a}”, which is not an email address"))
            }
            Some(a) => Ok(a),
        };
        Ok(Person {
            link,
            address,
            display_name: text("name").map(str::to_string),
            assurance: rules.assurance(claims),
        })
    }
}

const NOT_ADDED: &str = "you are not a member of this app's workspace, and it does not add people by itself: ask your administrator";

/// The most organisations one token may name. A provider's client names one per
/// gateway it has tokens for.
const MAX_TENANTS: usize = 8;

/// What a token's audiences lead to on this gateway.
struct Selection {
    /// Every app whose whole audience the token carries and that can serve: the ones
    /// the edge has.
    serving: Vec<Judge>,
    /// Why one more does not serve.
    problem: Option<AppProblem>,
}

/// Find the apps `token` names, as the edge does: by its issuer and the whole audience,
/// over every organisation. A token may also name other gateways, the apps of an
/// organisation with another provider, or the clients its person holds a role on.
async fn select(pool: &Db, token: &str) -> Result<Selection, ApiError> {
    let (token_issuer, audiences) = core_apps::unverified_route(token).unwrap_or_default();
    let mut routes: BTreeMap<Uuid, Vec<&str>> = BTreeMap::new();
    for (tenant, name) in audiences.iter().filter_map(|a| route_of(a)) {
        if tenant != TenantId::SYSTEM.as_uuid() && (routes.len() < MAX_TENANTS || routes.contains_key(&tenant)) {
            routes.entry(tenant).or_default().push(name);
        }
    }
    let mut selection = Selection { serving: Vec::new(), problem: None };
    for (tenant_id, names) in routes {
        let tenant = TenantId::from_edge(tenant_id);
        // Takes connections of its own, so before the tenant's is taken.
        let proxy_url = try_resolve_public_url(pool, tenant_id, PublicUrlKey::Proxy).await?;
        let mut db = pool.tenant(tenant).await.map_err(db_error)?;
        let apps: Vec<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
            "{APP_SELECT} JOIN tenants t ON t.id = a.tenant_id AND t.is_active \
             WHERE a.tenant_id = $1 AND a.audience_name = ANY($2) AND a.enabled ORDER BY a.id"
        )))
        .bind(tenant_id)
        .bind(names)
        .fetch_all(db.conn())
        .await
        .map_err(db_error)?;
        for app in apps {
            match Judge::new(db.conn(), tenant, app, proxy_url.as_deref()).await? {
                Ok(judge) if judge.issuer.token_issuer == token_issuer && audiences.contains(&judge.spec.audience) => {
                    selection.serving.push(judge);
                }
                // Another provider's, or the same name on another gateway's address.
                Ok(_) => {}
                Err(problem) => selection.problem = Some(problem),
            }
        }
    }
    Ok(selection)
}

const SEVERAL_APPS: &str = "the token names several apps, so the gateway cannot tell which one it is for: give each app \
     an application of its own at the identity provider";

/// Answer a gateway about `token`.
pub async fn admit(pool: &Db, token: &str) -> Result<Admission, ApiError> {
    let refused = |why: &str| Ok(Admission::Refused(why.to_string()));
    let Selection { mut serving, problem } = select(pool, token).await?;
    let Some(judge) = serving.pop() else {
        return refused(problem.map_or("this app is not set up on the gateway, or is turned off", AppProblem::message));
    };
    if !serving.is_empty() {
        return refused(SEVERAL_APPS);
    }
    // Not audited: whoever sent it has shown nothing.
    let claims = match core_apps::verify(token, &judge.issuer, &judge.spec) {
        Ok(claims) if judge.mode == AppMode::EachUser => claims,
        Ok(_) => return refused("this app acts on its own account, not for the people using it"),
        Err(defect) => return refused(&format!("the token is not accepted: {defect}")),
    };

    let mut db = pool.tenant(judge.tenant).await.map_err(db_error)?;
    let person = judge.person(&claims);
    let decided = match &person {
        Ok(person) => decide(&mut db, &judge, &claims, person).await?,
        Err(why) => Err(why.clone()),
    };
    match decided {
        Ok(member) => Ok(Admission::Admitted { app_id: judge.app.id, member }),
        Err(why) => {
            tracing::info!(app_id = %judge.app.id, "app admission refused: {why}");
            let address = person.as_ref().ok().and_then(Person::stated_address);
            audit(db.conn(), &judge, None, address, Some(&why)).await.map_err(db_error)?;
            Ok(Admission::Refused(why))
        }
    }
}

/// Add a verified person, or say why not.
async fn decide(
    db: &mut TenantConn,
    judge: &Judge,
    claims: &Claims,
    person: &Person,
) -> Result<Result<AppMember, String>, ApiError> {
    let tenant_id = judge.tenant.as_uuid();
    if !core_apps::has_required_role(judge.kind, &judge.spec, claims) {
        return Ok(Err(core_apps::missing_role(&judge.spec)));
    }
    let workspace_id = judge.app.workspace_id;
    let asks = crate::routes::client_access_profiles::sandbox_requirement_of(db.conn(), workspace_id).await.map_err(db_error)?;
    if asks == SandboxRequirement::Enforce {
        return Ok(Err(AppProblem::SandboxRequired.message().to_string()));
    }
    let found = account_of(db.conn(), judge, person).await.map_err(db_error)?;
    let user = match found {
        // What the gateway serves by itself once its configuration lists them.
        Found::Linked(a) if a.is_served(judge, claims) => a,
        found if !judge.app.add_people && !found.is_member() => return Ok(Err(NOT_ADDED.to_string())),
        _ => match open_account(db, judge, person).await? {
            Ok(account) => account,
            Err(why) => return Ok(Err(why)),
        },
    };
    // Joined only while the app is as it was judged: an administrator may have
    // turned it off, or moved its switch, since. A join and its record land together.
    let mut tx = db.conn().begin().await.map_err(db_error)?;
    let joined = sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, tenant_id, role) \
         SELECT a.workspace_id, $3, a.tenant_id, 'member' FROM oidc_apps a \
         WHERE a.tenant_id = $1 AND a.id = $2 AND a.enabled AND a.add_people \
         ON CONFLICT (tenant_id, workspace_id, user_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(judge.app.id)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected()
        > 0;
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_members WHERE tenant_id = $1 AND workspace_id = $2 AND user_id = $3)",
    )
    .bind(tenant_id)
    .bind(workspace_id)
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    // Somebody who was a member before is recorded at their first use of the app too:
    // it linked their account, or opened one. Read from what is recorded, not from
    // what this request did: an attempt cut short after the account leaves its record
    // to the next.
    if member && (joined || !recorded(&mut tx, judge, user.id).await.map_err(db_error)?) {
        audit(&mut tx, judge, Some(user.id), person.stated_address(), None).await.map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    if !member {
        return Ok(Err(NOT_ADDED.to_string()));
    }
    let defaults = crate::limits::load_defaults(db.conn()).await.map_err(db_error)?;
    let exceptions = crate::limits::load_exceptions(db.conn()).await.map_err(db_error)?;
    Ok(Ok(AppMember {
        link: person.link.clone(),
        user_id: user.id,
        email: Some(user.email),
        display_name: user.display_name,
        user_rate_override: streamscope_core::auth::member_limits::resolve_member_limit(
            defaults.get(&workspace_id),
            exceptions.get(&(workspace_id, user.id)),
            streamscope_core::auth::member_limits::MemberKind::Person,
        ),
    }))
}

/// Open, link or sign in to the account of a verified person as the portal does, or say
/// why not.
async fn open_account(db: &mut TenantConn, judge: &Judge, person: &Person) -> Result<Result<Account, String>, ApiError> {
    let address = match &person.address {
        Ok(address) => address,
        Err(why) => return Ok(Err(why.clone())),
    };
    let Some(issuer) = judge.sign_in.oidc_issuer() else {
        return Ok(Err(AppProblem::SignInNotOidc.message().to_string()));
    };
    let user = identity::provision_portal_user(
        db,
        judge.tenant.as_uuid(),
        address,
        person.display_name.as_deref(),
        // A token for an app carries no groups the workspace rules were written for.
        &Default::default(),
        Some(PortalSubject { person: person.id(issuer), client_id: judge.sign_in.client_id.as_deref().unwrap_or_default() }),
        person.assurance,
    )
    .await;
    match user {
        Ok(_) => {}
        // A decision about this person; anything else is ours to retry.
        Err(e) if e.status.is_client_error() => return Ok(Err(e.message)),
        Err(e) => return Err(e),
    }
    match account_of(db.conn(), judge, person).await.map_err(db_error)? {
        Found::Linked(account) => Ok(Ok(account)),
        // Unlinked or removed at this very moment.
        _ => Ok(Err(NOT_ADDED.to_string())),
    }
}

/// Whether the person's use of this app is in the audit trail already.
async fn recorded(conn: &mut Scoped, judge: &Judge, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM portal_audit \
          WHERE tenant_id = $1 AND actor_id = $2 AND resource_kind = 'oidc_app' AND resource_id = $3)",
    )
    .bind(judge.tenant.as_uuid())
    .bind(user_id)
    .bind(judge.app.id.to_string())
    .fetch_one(conn)
    .await
}

/// Record that a person joined or first used an app, or was refused: an administrator
/// must be able to see who came in this way, and why somebody did not.
async fn audit(
    conn: &mut Scoped,
    judge: &Judge,
    user_id: Option<Uuid>,
    address: Option<&str>,
    refused: Option<&str>,
) -> Result<(), sqlx::Error> {
    let app = &judge.app;
    use streamscope_core::pg_text::{storable_json, storable_str};
    let error = refused.map(|why| json!({ "error": { "message": why } }));
    let body = json!({ "app": app.name, "client_id": app.client_id });
    sqlx::query(
        "INSERT INTO portal_audit \
           (tenant_id, actor_id, actor_email, actor_kind, workspace_id, target_user_id, method, path, route_template, \
            action, resource_kind, resource_id, request_body, response_error, status_code, request_id) \
         VALUES ($1, $2, $3, 'human', $4, $2, 'POST', '/api/v2/edge/admit', '/api/v2/edge/admit', \
                 'oidc_app.join', 'oidc_app', $5, $6, $7, $8, gen_random_uuid())",
    )
    .bind(judge.tenant.as_uuid())
    .bind(user_id)
    .bind(address.map(storable_str).as_deref())
    .bind(app.workspace_id)
    .bind(app.id.to_string())
    .bind(&*storable_json(&body))
    .bind(error.as_ref().map(storable_json).as_deref())
    .bind(if refused.is_some() { 403_i16 } else { 200 })
    .execute(conn)
    .await
    .map(|_| ())
}

/// What one check of a pasted token looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenCheckKind {
    /// The app itself can serve.
    App,
    /// Signature, issuer, audience, life, application.
    Token,
    Role,
    /// The identifier the account is linked to.
    Person,
    /// The address the account is named by, and whether the provider vouches.
    Address,
    /// The account, and whether the person can use the app.
    Account,
}

/// One line of a token check.
#[derive(Debug, Serialize, ToSchema)]
pub struct TokenCheck {
    pub check: TokenCheckKind,
    pub ok: bool,
    /// What was found, or what is wrong and what to change.
    pub detail: String,
}

/// Judge a token an administrator pasted as [`admit`] would, and change nothing.
/// Stops at the first failing check.
pub async fn examine(pool: &Db, tenant: TenantId, app: AppRow, token: &str) -> Result<Vec<TokenCheck>, ApiError> {
    let mut checks = Vec::new();
    let mut say = |check, ok, detail: String| {
        checks.push(TokenCheck { check, ok, detail });
        ok
    };
    macro_rules! stop {
        ($check:ident, $why:expr) => {{
            say(TokenCheckKind::$check, false, $why);
            return Ok(checks);
        }};
    }
    let token = token.trim().strip_prefix("Bearer ").unwrap_or(token.trim()).trim();
    let proxy_url = try_resolve_public_url(pool, tenant.as_uuid(), PublicUrlKey::Proxy).await?;
    let mut db = pool.tenant(tenant).await.map_err(db_error)?;
    if !app.enabled {
        stop!(App, "the app is turned off".to_string());
    }
    let judge = match Judge::new(db.conn(), tenant, app, proxy_url.as_deref()).await? {
        Ok(judge) => judge,
        Err(problem) => stop!(App, problem.message().to_string()),
    };
    say(TokenCheckKind::App, true, format!("“{}” is on, in the workspace “{}”", judge.app.name, judge.app.workspace_name));
    let claims = match core_apps::verify(token, &judge.issuer, &judge.spec) {
        Ok(claims) => claims,
        Err(defect) => stop!(Token, token_advice(&judge, token, &defect)),
    };
    // No connection is held while the other apps are looked up.
    drop(db);
    if select(pool, token).await?.serving.len() > 1 {
        stop!(Token, SEVERAL_APPS.to_string());
    }
    let mut db = pool.tenant(tenant).await.map_err(db_error)?;
    say(TokenCheckKind::Token, true, "signed by your identity provider, for this app, and still valid".to_string());
    if let Some(role) = judge.spec.required_role.as_deref() {
        if !core_apps::has_required_role(judge.kind, &judge.spec, &claims) {
            stop!(Role, core_apps::missing_role(&judge.spec));
        }
        say(TokenCheckKind::Role, true, format!("it carries the role “{role}”"));
    }
    if judge.mode == AppMode::App {
        let account = judge.app.sa_display_name.as_deref().or(judge.app.sa_email.as_deref()).unwrap_or("its service account");
        say(TokenCheckKind::Account, true, format!("requests are made as {account}"));
        return Ok(checks);
    }
    let person = match judge.person(&claims) {
        Ok(person) => person,
        Err(why) => stop!(Person, why),
    };
    let identifier = match &person.link {
        PersonLink::Sid(sid) => format!("the person is the Windows account {sid}"),
        PersonLink::Subject(subject) => format!("the person is the subject {subject}"),
    };
    say(TokenCheckKind::Person, true, identifier);
    let asks = crate::routes::client_access_profiles::sandbox_requirement_of(db.conn(), judge.app.workspace_id).await.map_err(db_error)?;
    if asks == SandboxRequirement::Enforce {
        stop!(Account, AppProblem::SandboxRequired.message().to_string());
    }
    let found = account_of(db.conn(), &judge, &person).await.map_err(db_error)?;
    if let Found::Linked(a) = &found
        && a.is_served(&judge, &claims)
    {
        say(TokenCheckKind::Account, true, format!("the person uses the account {}", a.email));
        return Ok(checks);
    }
    let address = match &person.address {
        Ok(address) => address,
        Err(why) => stop!(Address, why.clone()),
    };
    let allowed = match &found {
        Found::Linked(a) => judge.issuer.addresses.lets_in(&claims, &a.email),
        _ => crate::routes::domain_allowed(address, judge.sign_in.allowed_domains.as_deref()),
    };
    if !allowed {
        stop!(Address, format!("the domain of {address} is not one your organisation allows"));
    }
    if !matches!(found, Found::Linked(_)) && !person.assurance.vouched_for() {
        stop!(Address, format!("the identity provider does not say that {address} is verified, so no account is opened by it"));
    }
    say(TokenCheckKind::Address, true, address.clone());
    let joins = judge.app.add_people || found.is_member();
    let (ok, detail) = match found {
        Found::Linked(a) | Found::Free(a) if !a.is_active => (false, format!("the account {} is disabled", a.email)),
        Found::Free(a) if a.is_service => (false, format!("{} is a service account", a.email)),
        Found::OfSomebodyElse => (
            false,
            format!(
                "the account {address} is linked to somebody else's sign-in. If it is the same person, use Unlink on the \
                 account; if the address was given to a new person, remove the old account"
            ),
        ),
        _ if !joins => (false, NOT_ADDED.to_string()),
        Found::Linked(a) | Found::Free(a) => (true, format!("the person uses the account {}", a.email)),
        Found::None => (true, format!("the account {address} is created on their first request")),
    };
    say(TokenCheckKind::Account, ok, detail);
    Ok(checks)
}

/// The account a person would get, read without changing anything.
enum Found {
    /// Linked to them.
    Linked(Account),
    /// Named by their address and linked to nobody.
    Free(Account),
    /// Named by their address and linked to another person.
    OfSomebodyElse,
    None,
}

impl Found {
    /// Whether the account the person would get is in the app's workspace already.
    fn is_member(&self) -> bool {
        matches!(self, Self::Linked(a) | Self::Free(a) if a.is_member)
    }
}

#[derive(sqlx::FromRow)]
struct Account {
    id: Uuid,
    email: String,
    display_name: Option<String>,
    is_active: bool,
    is_service: bool,
    is_member: bool,
    linked: bool,
    held: bool,
}

impl Account {
    /// Whether the linked holder of this account is served as it is: what the config
    /// build lists and the gateway then judges.
    fn is_served(&self, judge: &Judge, claims: &Claims) -> bool {
        self.linked && self.is_active && !self.is_service && self.is_member && judge.issuer.addresses.lets_in(claims, &self.email)
    }
}

async fn account_of(conn: &mut Scoped, judge: &Judge, person: &Person) -> Result<Found, sqlx::Error> {
    let issuer = judge.sign_in.oidc_issuer().unwrap_or_default();
    let id = person.id(issuer);
    // `held` mirrors what `sign_in_by_address` refuses to relink.
    let rows: Vec<Account> = sqlx::query_as(concat!(
        "SELECT * FROM (SELECT id, email, display_name, is_active, auth_source IS NOT DISTINCT FROM 'service' AS is_service, \
                EXISTS (SELECT 1 FROM workspace_members m WHERE m.tenant_id = users.tenant_id \
                          AND m.user_id = users.id AND m.workspace_id = $6) AS is_member, \
                COALESCE(", linked_to_sql!("users", "oidc_issuer = $1", "$2", "$3"), ", false) AS linked, \
                oidc_sub IS NOT NULL AND ((oidc_issuer IS NOT DISTINCT FROM $1 \
                  AND (oidc_sid IS NOT NULL OR oidc_client_id IS NOT DISTINCT FROM $5)) \
                  OR ", sid_refuses_sql!("users", "$1", "$3"), ") AS held \
         FROM users WHERE tenant_id = current_tenant_id() \
           AND (email = $4 OR ", linked_to_sql!("users", "oidc_issuer = $1", "$2", "$3"), ")) a \
         ORDER BY linked DESC LIMIT 1"
    ))
    .bind(id.issuer)
    .bind(id.subject)
    .bind(id.sid)
    .bind(person.stated_address())
    .bind(judge.sign_in.client_id.as_deref().unwrap_or_default())
    .bind(judge.app.workspace_id)
    .fetch_all(conn)
    .await?;
    Ok(match rows.into_iter().next() {
        Some(a) if a.linked => Found::Linked(a),
        Some(a) if a.held => Found::OfSomebodyElse,
        Some(a) => Found::Free(a),
        None => Found::None,
    })
}

/// What is wrong with a token, with what it states and what to change.
fn token_advice(judge: &Judge, token: &str, defect: &core_apps::TokenDefect) -> String {
    use core_apps::TokenDefect as D;
    let (issuer, audiences) = core_apps::unverified_route(token).unwrap_or_default();
    match defect {
        D::WrongAudience => format!(
            "its audience is {}, not {}: {}",
            if audiences.is_empty() { "empty".to_string() } else { audiences.join(", ") },
            judge.spec.audience,
            match judge.kind {
                ProviderKind::Adfs => "the app must ask for the scope of this Web API",
                ProviderKind::Keycloak => "add the audience mapper to the application's client",
            }
        ),
        D::WrongIssuer => format!("it was issued by {issuer}, not by {}", judge.issuer.token_issuer),
        D::UnknownKey => "it is signed with a key your identity provider does not publish: use Refresh keys, then try again".to_string(),
        D::WrongClient(client) => format!("it was issued to the application {client}, not to {}", judge.spec.client_id),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_audience_leads_to_one_organisation_and_one_app() {
        let t = Uuid::from_u128(7);
        assert_eq!(route_of(&format!("https://ai.example.com/t/{t}/chat")), Some((t, "chat")));
        assert_eq!(route_of(&format!("https://ai.example.com/t/x/t/{t}/chat")), Some((t, "chat")));
        for nowhere in [
            "account".to_string(),
            format!("https://ai.example.com/t/{t}/"),
            format!("https://ai.example.com/t/{t}"),
            format!("https://ai.example.com/t/{t}/a/b"),
            "https://ai.example.com/t/acme/chat".to_string(),
            String::new(),
        ] {
            assert_eq!(route_of(&nowhere), None, "{nowhere}");
        }
    }

    /// An account with a SID and no subject would count as never linked, and open
    /// to the next person who brings its address.
    #[test]
    fn a_person_always_has_a_subject_to_be_linked_by() {
        let person = |link| Person {
            link,
            address: Ok("dana@example.com".into()),
            display_name: None,
            assurance: EmailAssurance::TenantAcceptsUnstated,
        };
        let sid = "S-1-5-21-1-2-3-1104";
        let windows = person(PersonLink::Sid(sid.into()));
        assert_eq!((windows.id("i").subject, windows.id("i").sid), (sid, Some(sid)));
        let keycloak = person(PersonLink::Subject("s".into()));
        assert_eq!((keycloak.id("i").subject, keycloak.id("i").sid), ("s", None));
    }
}
