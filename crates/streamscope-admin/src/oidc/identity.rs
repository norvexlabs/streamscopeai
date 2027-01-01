//! Turning an authenticated identity into a console or portal account.
//!
//! After a login something has vouched for who someone is — an identity
//! provider's signature, or a reverse proxy in front of the deployment. What
//! remains is whether they get an account here and with what role. That answer
//! involves account linking, group-derived roles, two lockout guards and a
//! domain restriction, and getting any of it subtly wrong is a security bug.
//!
//! Invariant for new code: a plane that provisions from an authenticated
//! identity goes through this module, and a new identity *source* is a new
//! [`IdentitySource`] arm, not a new provisioning path. Never add a parallel
//! copy of these decisions — they are the kind that drift apart silently.
//!
//! A source may differ only in the three places it genuinely must: which tenant
//! auth mode admits it, which account the identity resolves to, and the shape of
//! the final write. Everything else is shared, deliberately.

use std::collections::BTreeMap;

pub use streamscope_core::auth::email_assurance::{EmailAssurance, STANDARD_EMAIL_CLAIM, oidc_email_assurance};
use uuid::Uuid;

use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::routes::admin_auth::{
    admin_account_columns,
    counts_as_console_admin, derive_console_role, lock_tenant_admins, other_active_admins,
    AdminAccountResponse,
};
use crate::routes::{check_allowed_domains, ApiError, ApiErrorCode};
use crate::authz::AdminRole;

/// An identity the provider has vouched for.
///
/// Every field is taken from a verified ID token. The address's assurance is
/// carried deliberately: it is the difference between "the provider says this
/// address belongs to them" and "the provider passed along an address they
/// typed", and account linking turns on it. Build it with [`oidc_email_assurance`].
#[derive(Debug, Clone)]
pub struct VerifiedOidcIdentity {
    pub email: String,
    pub assurance: EmailAssurance,
    pub subject: String,
    /// The person's Windows SID, when the provider states it ([`primary_sid`]).
    pub sid: Option<String>,
    pub issuer: String,
    /// The client the provider named the person to; `None` when the caller that
    /// states the identity does not say, which keeps the one stored with the link.
    pub client_id: Option<String>,
    /// When this sign-in began, which its session is issued at: a link that moves to
    /// this person ends the sessions from before it.
    pub signed_in_at: chrono::DateTime<chrono::Utc>,
    pub groups: Vec<String>,
}

/// Who a provider says is signing in, as an account stores it.
///
/// `subject` alone does not name one person at every provider: AD FS derives it
/// from the user name, so whoever is given a former colleague's name gets their
/// subject too. `sid` is what Windows gives one person and never again, so an
/// account that has one is recognised by it alone ([`linked_to_sql`]).
#[derive(Debug, Clone, Copy)]
pub struct PersonId<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub sid: Option<&'a str>,
}

/// Whether the row of `$table` is linked to the person with this subject and SID
/// (NULL when the sign-in carried none).
///
/// An account with a SID is recognised by it alone, under any issuer: Windows
/// gives it to one account of one domain, whatever AD FS is called. It never falls
/// back to the subject, also for a sign-in that carries no SID: that is what keeps
/// the next holder of the name out. An account without one is recognised by issuer
/// and subject until [`store_sid`] gives it one.
macro_rules! linked_to_sql {
    ($table:literal, $same_issuer:literal, $sub:literal, $sid:literal) => {
        concat!(
            "(", $table, ".oidc_sid = ", $sid, " OR (", $table, ".oidc_sid IS NULL AND ",
            $same_issuer, " AND ", $table, ".oidc_sub = ", $sub, "))"
        )
    };
}
pub(crate) use linked_to_sql;

/// Whether the SID on the row of `$table` shows that the sign-in of `$sid` at `$issuer`
/// is not its holder's, whatever the issuer was called when it was linked:
///
/// - it brings another account of the same Windows domain. Another domain's says
///   nothing: a company that moved its people to a new one gave everybody a new SID;
/// - it brings none, at AD FS. Nothing then tells its holder from the next person who
///   was given the name, and the claim rule that would is the administrator's to add.
///
/// False where the row has no SID, or the provider is one that has none.
macro_rules! sid_refuses_sql {
    ($table:literal, $issuer:literal, $sid:literal) => {
        concat!(
            "COALESCE(CASE WHEN ", $table, ".oidc_sid IS NULL THEN false \
             WHEN ", $sid, " IS NULL THEN lower(rtrim(", $issuer, ", '/')) LIKE '%/adfs' \
             ELSE ", $table, ".oidc_sid <> ", $sid, " AND regexp_replace(", $table, ".oidc_sid, '-[0-9]+$', '') = \
             regexp_replace(", $sid, ", '-[0-9]+$', '') END, false)"
        )
    };
}
pub(crate) use sid_refuses_sql;

/// Whether the link on the row of `admin_accounts` was made at another provider
/// than `$issuer`, or by subject as another client than `$client`: an
/// administrator changed the provider, or registered the gateway there again, and
/// a provider may name everybody anew to each client (OpenID Connect Core 8.1).
/// Such a link says nothing about who signs in now, so it counts as none.
///
/// A client that is not known, on the row or (NULL) at the sign-in, is no sign of
/// a change. A SID is the same for every client, and may still show that this is
/// somebody else at a provider that was only renamed ([`sid_refuses_sql`]).
macro_rules! console_link_is_stale_sql {
    ($issuer:literal, $client:literal, $sid:literal) => {
        concat!(
            "COALESCE((rtrim(admin_accounts.oidc_issuer, '/') <> rtrim(", $issuer, ", '/') AND NOT ",
            $crate::oidc::identity::sid_refuses_sql!("admin_accounts", $issuer, $sid), ") \
             OR (admin_accounts.oidc_sid IS NULL AND admin_accounts.oidc_client_id <> ", $client, "), false)"
        )
    };
}

/// What `sessions_valid_after` becomes when a sign-in links the row to a person: `$at`
/// where the row was linked to somebody else, whose sessions must not go on in an
/// account that is another person's now. As it was for the person it is linked to.
macro_rules! sessions_after_link_sql {
    ($same_issuer:literal, $sub:literal, $sid:literal, $at:literal) => {
        concat!(
            "CASE WHEN admin_accounts.oidc_sub <> '' AND NOT COALESCE(",
            $crate::oidc::identity::linked_to_sql!("admin_accounts", $same_issuer, $sub, $sid),
            ", false) THEN GREATEST(admin_accounts.sessions_valid_after, ", $at, ") \
             ELSE admin_accounts.sessions_valid_after END"
        )
    };
}

/// The latest second whose sessions end when one that began at `signed_in_at` takes
/// the account over: the one before, as `session_is_revoked` includes its bound.
fn last_revoked_at(signed_in_at: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    signed_in_at - chrono::Duration::seconds(1)
}

pub use streamscope_core::auth::apps::PRIMARY_SID_CLAIM;

/// The person's Windows SID, from the raw [`PRIMARY_SID_CLAIM`]; `None` when `issuer`
/// is not AD FS's or sends no such claim. One rule with an app's token
/// ([`streamscope_core::auth::apps::primary_sid`]): a claim that is there and is
/// not exactly one account SID refuses the sign-in.
pub fn primary_sid(issuer: &str, claim: Option<&serde_json::Value>) -> Result<Option<String>, ApiError> {
    use streamscope_core::auth::apps::{ProviderKind, primary_sid};
    primary_sid(ProviderKind::of_issuer(issuer), claim).map_err(|_| {
        tracing::warn!("oidc provisioning: refused a `primarysid` claim that is not one account SID");
        ApiError::bad_request(
            "you cannot sign in: the `primarysid` claim from the identity provider is not the SID of one account. Ask your administrator",
        )
        .code(ApiErrorCode::OidcExchangeFailed)
    })
}

/// Give the accounts that are recognised by this person's subject their SID, so
/// that they stop being recognised by the subject.
///
/// Both planes at any sign-in, since somebody who uses only the portal may hold a
/// console account too. And committed before the sign-in is decided: a refused one
/// (out of the group, disabled, a domain no longer allowed) proves who the account
/// belongs to as well as any. An account left on the subject opens to the next
/// person who is given the user name.
///
/// `NOT EXISTS`: a person who has an account by SID never takes over one that a
/// former holder of their name left on the same subject.
async fn store_sid(conn: &mut Scoped, person: PersonId<'_>) -> Result<(), ApiError> {
    let Some(sid) = person.sid else { return Ok(()) };
    for sql in [
        "UPDATE users a SET oidc_sid = $3 \
         WHERE a.oidc_issuer = rtrim($1, '/') AND a.oidc_sub = $2 AND a.oidc_sid IS NULL \
           AND NOT EXISTS (SELECT 1 FROM users b WHERE b.oidc_sid = $3)",
        "UPDATE admin_accounts a SET oidc_sid = $3 \
         WHERE rtrim(a.oidc_issuer, '/') = rtrim($1, '/') AND a.oidc_sub = $2 AND a.oidc_sid IS NULL \
           AND NOT EXISTS (SELECT 1 FROM admin_accounts b WHERE b.oidc_sid = $3)",
    ] {
        match sqlx::query(sql).bind(person.issuer).bind(person.subject).bind(sid).execute(&mut *conn).await {
            Ok(_) => {}
            // Another sign-in of this person stored it at the same moment.
            Err(e) if crate::routes::is_unique_violation(&e) => {}
            Err(e) => {
                tracing::error!("sign-in (store sid): {e}");
                return Err(crate::routes::db_read_error(&e, "account could not be checked"));
            }
        }
    }
    Ok(())
}

/// How this process came to believe an identity, and what that lets it do.
///
/// The two arms differ only where the *source* genuinely differs — which
/// account an identity resolves to, and which tenant auth mode admits it.
/// Everything downstream of that (group-derived role, revocation, both lockout
/// guards, the domain restriction) is the same decision either way, which is
/// exactly why it must not be written twice.
#[derive(Debug, Clone, Copy)]
pub enum IdentitySource<'a> {
    /// An ID token this process verified against the tenant's configured
    /// issuer. The account is linked to the person on first sign-in and is
    /// recognised by [`PersonId`] afterwards.
    Oidc {
        person: PersonId<'a>,
        /// See [`VerifiedOidcIdentity::client_id`].
        client_id: Option<&'a str>,
        /// See [`VerifiedOidcIdentity::signed_in_at`].
        signed_in_at: chrono::DateTime<chrono::Utc>,
    },
    /// A reverse proxy in front of the deployment authenticated the request
    /// before it arrived (`AUTH_MODE=header`). There is no subject to bind to,
    /// so the account is found by email — the proxy is the authentication.
    ProxyHeader,
}

impl IdentitySource<'_> {
    /// The tenant auth mode that admits this source, when the tenant gets a say.
    ///
    /// `tenant_auth_configs.auth_mode` is `internal | oidc` — it says how *this
    /// tenant's* users sign in. Proxy-header auth is not one of its values and
    /// cannot be: it is a property of the **deployment** (`AUTH_MODE=header`),
    /// which turns the whole instance over to a reverse proxy. Its gate is the
    /// `AuthMode::Header` arm the caller is already inside, so there is nothing
    /// per-tenant to check — and checking for a value the column's CHECK
    /// forbids would refuse every header login on every deployment.
    fn required_auth_mode(self) -> Option<&'static str> {
        match self {
            Self::Oidc { .. } => Some("oidc"),
            Self::ProxyHeader => None,
        }
    }

    fn auth_source_column(self) -> &'static str {
        match self {
            Self::Oidc { .. } => "oidc",
            Self::ProxyHeader => "header",
        }
    }
}

/// An identity that has been authenticated, and the questions provisioning
/// needs to ask about it.
pub struct ConsoleIdentity<'a> {
    pub email: &'a str,
    pub groups: &'a [String],
    pub source: IdentitySource<'a>,
    pub assurance: EmailAssurance,
}

impl<'a> VerifiedOidcIdentity {
    /// View this ID-token identity as a console-provisioning input.
    pub fn console(&'a self) -> ConsoleIdentity<'a> {
        ConsoleIdentity {
            email: &self.email,
            groups: &self.groups,
            source: IdentitySource::Oidc {
                person: PersonId {
                    // As stated: the previous release compares it with the setting as
                    // typed. The lookups here ignore a trailing slash instead.
                    issuer: &self.issuer,
                    subject: &self.subject,
                    sid: self.sid.as_deref(),
                },
                client_id: self.client_id.as_deref(),
                signed_in_at: self.signed_in_at,
            },
            assurance: self.assurance,
        }
    }
}

/// A console account found by its link, switched off or not.
#[derive(sqlx::FromRow)]
struct LinkedAdmin {
    #[sqlx(flatten)]
    account: AdminAccountResponse,
    revoked_by_group: bool,
}

/// Resolve an authenticated identity to a console account, creating or linking
/// it as the tenant's configuration allows.
///
/// Refuses rather than provisions when the tenant's auth mode does not admit
/// this identity source, the issuer is not the configured one, no console group
/// matched, the email domain is not allowed, or the account is already bound to
/// a different identity.
pub async fn provision_admin(
    db: &mut TenantConn,
    tenant_uuid: TenantId,
    tenant_slug: &str,
    identity: &ConsoleIdentity<'_>,
) -> Result<AdminAccountResponse, ApiError> {
    let ConsoleIdentity { email, groups, source, assurance } = *identity;
    if let IdentitySource::Oidc { person, .. } = source {
        require_usable_subject(person.subject)?;
    }

    // --- Reject a login the tenant's auth mode does not admit. ---
    if let Some(required) = source.required_auth_mode() {
        let tenant_auth_mode: Option<String> = sqlx::query_scalar(
            "SELECT auth_mode FROM tenant_auth_configs WHERE tenant_id = $1",
        )
        .bind(tenant_uuid.as_uuid())
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("console provisioning auth config read: {e}");
            crate::routes::db_read_error(&e, "account could not be checked")
        })?
        .flatten();

        if tenant_auth_mode.as_deref() != Some(required) {
            tracing::warn!(
                tenant = %tenant_slug,
                auth_mode = ?tenant_auth_mode,
                required,
                "console provisioning: rejected — tenant auth mode does not admit this identity source"
            );
            return Err(ApiError::forbidden("this login method is not enabled for this tenant")
                .code(ApiErrorCode::AuthModeMismatch));
        }
    }

    // --- Validate issuer against tenant's configured OIDC issuer URL. ---
    if let IdentitySource::Oidc { person: PersonId { issuer, .. }, .. } = source {
        let configured_issuer: Option<String> = sqlx::query_scalar(
            "SELECT oidc_issuer_url FROM tenant_auth_configs WHERE tenant_id = $1",
        )
        .bind(tenant_uuid.as_uuid())
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("console provisioning auth config read: {e}");
            crate::routes::db_read_error(&e, "account could not be checked")
        })?
        .flatten();

        if let Some(configured) = &configured_issuer {
            let normalized_configured = configured.trim_end_matches('/');
            let normalized_request = issuer.trim_end_matches('/');
            if !configured.is_empty() && normalized_configured != normalized_request {
                tracing::warn!(
                    configured = %configured,
                    received = %issuer,
                    "oidc provisioning: issuer mismatch with tenant config"
                );
                return Err(ApiError::forbidden("this sign-in does not come from the identity provider set up for this tenant")
                    .code(ApiErrorCode::OidcExchangeFailed));
            }
        }
    }

    // Addresses are stored normalized (`routes::normalize_email`), so an IdP
    // that capitalises differently still names the same account.
    let normalized = crate::routes::normalize_email(email);
    let email = normalized.as_str();
    crate::routes::require_address(email)?;

    if let IdentitySource::Oidc { person, .. } = source {
        store_sid(db.conn(), person).await?;
    }

    // From here on, one transaction under the tenant's admin-row lock: the
    // account lookups, the last-admin guards and the role write or revoke they
    // decide must all read and write as one, or a sign-in's group sync racing a
    // console demotion of the tenant's other admin passes both guards and
    // leaves the tenant with no active admin (the console's update and delete
    // take the same lock). Every write below propagates with `?`, and a
    // refusal that wrote nothing rolls back on drop.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("console provisioning (begin): {e}");
        crate::routes::db_read_error(&e, "account could not be checked")
    })?;
    lock_tenant_admins(&mut tx, tenant_uuid).await?;

    // --- Step 1: Find the account this person is linked to. ---
    //
    // One that is switched off counts too: looked past, an administrator's
    // Disable would end when the person came back under an address that names no
    // account, which creates one.
    let linked = match source {
        IdentitySource::Oidc { person, .. } => sqlx::query_as::<_, LinkedAdmin>(concat!(
            "SELECT ", admin_account_columns!(), ", revoked_by_group FROM admin_accounts \
             WHERE ", linked_to_sql!("admin_accounts", "rtrim(oidc_issuer, '/') = rtrim($1, '/')", "$2", "$3"),
            " ORDER BY oidc_sid NULLS LAST, oidc_issuer = $1 DESC LIMIT 1"
        ))
        .bind(person.issuer)
        .bind(person.subject)
        .bind(person.sid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("oidc provisioning lookup: {e}");
            crate::routes::db_read_error(&e, "account could not be checked")
        })?,
        // Header mode has no subject to bind, so email is the identity on every
        // login and there is no separate "link" step to have happened already.
        IdentitySource::ProxyHeader => None,
    };
    let was_already_linked = linked.is_some();
    // The group sync revoked the linked account: a console group switches it back
    // on below, under its own address whatever the provider states now.
    let mut revoked_email: Option<String> = None;
    let linked_account = match linked {
        Some(l) if l.account.is_active => Some(l.account),
        Some(l) if l.revoked_by_group => {
            revoked_email = Some(l.account.email);
            None
        }
        Some(l) => {
            tracing::warn!(email = %l.account.email, "console provisioning: refused — the account was disabled by an admin");
            return Err(ApiError::forbidden("account disabled").code(ApiErrorCode::PermissionDenied));
        }
        None => None,
    };

    // --- Step 2: If not linked, find the account this email names. ---
    //
    // Under OIDC this is the one-time auto-link, guarded twice: the provider
    // must have verified the address, and the account must not be linked yet — so
    // an account that belongs to somebody else cannot be reached by asserting
    // its address. A link made at another provider, or as another client, is none
    // (`console_link_is_stale_sql`).
    //
    // Header mode has **no** such guard, deliberately. There is no subject to
    // compare against: the proxy authenticated the request and email is the only
    // identifier it supplies, so "linked to a different identity" is not a
    // distinction this source can express. Applying the OIDC guard here would
    // lock out every previously-linked admin the moment a tenant switched from
    // OIDC to header auth — refusing a legitimate operator with a message about
    // an identity mismatch that never happened.
    let existing_account = match linked_account {
        Some(acct) => Some(acct),
        None if was_already_linked => None,
        None if assurance.vouched_for() => match source {
            IdentitySource::Oidc { person, client_id, .. } => sqlx::query_as::<_, AdminAccountResponse>(concat!(
                "SELECT ", admin_account_columns!(), " FROM admin_accounts \
                 WHERE email = $1 AND is_active = true AND (oidc_sub IS NULL OR oidc_sub = '' OR ",
                console_link_is_stale_sql!("$2", "$3", "$4"), ")"
            ))
            .bind(email)
            .bind(person.issuer)
            .bind(client_id)
            .bind(person.sid),
            IdentitySource::ProxyHeader => sqlx::query_as::<_, AdminAccountResponse>(concat!(
                "SELECT ", admin_account_columns!(), " FROM admin_accounts WHERE email = $1 AND is_active = true"
            ))
            .bind(email),
        }
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("console provisioning email lookup: {e}");
                crate::routes::db_read_error(&e, "account could not be checked")
            })?,
        _ => None,
    };

    // The address must be one the provider vouched for. Creation needs it most
    // directly — email is the login identifier, so an unverified address mints
    // an account under a name nobody proved they hold — and linking requires it
    // for the same reason. A provider that omits the claim entirely is treated
    // as not having vouched. Linked accounts are past this: the person, not the
    // address, is what identified them. Decided
    // BEFORE the role: an unvouched address with no console group would
    // otherwise be refused as "no console access", pointing the operator at
    // groups when what is missing is the address.
    if existing_account.is_none() && !assurance.vouched_for() {
        tracing::warn!(
            %email,
            assurance = ?assurance,
            "console provisioning: refused to create an account for an unverified email"
        );
        return Err(
            ApiError::forbidden("the identity provider did not verify this email address")
                .code(ApiErrorCode::OidcEmailNotVerified),
        );
    }

    // --- Step 3: console role from IdP groups (authoritative when configured). ---
    // When the tenant configures at least one console group (`admin_group` →
    // Admin, `readonly_group` → ReadOnly), the role is recomputed on EVERY login:
    // an existing account that matches no console group is revoked (falls through
    // to portal), and a ReadOnly-group member is synced down from Admin. When
    // NEITHER group is configured the tenant isn't using group-based role
    // management, so existing accounts keep their role (the pre-created-admin /
    // personal-Gmail pattern) and new accounts stay fail-closed. A change that
    // would remove the last active Admin is skipped (kept as it is) — on the
    // platform tenant the last active super-admin, the grant every platform
    // capability is (`other_active_admins`).
    // On the platform tenant with groups configured, a super-admin IS group-managed:
    // every platform capability is the super-admin grant, so it follows the admin
    // group like a role does elsewhere (`super_admin_to_apply`); the last-admin
    // guard still applies. Genuine-lockout recovery stays the emergency-invite path.
    let (admin_group, readonly_group): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT admin_group, readonly_group FROM tenant_auth_configs WHERE tenant_id = $1",
    )
    .bind(tenant_uuid.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("console provisioning auth config read: {e}");
        crate::routes::db_read_error(&e, "account could not be checked")
    })?
    .unwrap_or((None, None));

    let groups_configured = admin_group.as_deref().is_some_and(|s| !s.is_empty())
        || readonly_group.as_deref().is_some_and(|s| !s.is_empty());
    let desired_role = derive_console_role(
        groups,
        admin_group.as_deref(),
        readonly_group.as_deref(),
    );
    // The address alone never moves a link: the provider must also say, by a console
    // group, that this person belongs here, and the account gives them no more than
    // that group does. So the last-administrator guard, which keeps a role the groups
    // do not give, protects the link's owner and never whoever takes it over: refused,
    // the account left as it is.
    let moves_a_link = if let (IdentitySource::Oidc { .. }, false, Some(acct)) = (source, was_already_linked, &existing_account) {
        sqlx::query_scalar::<_, bool>("SELECT COALESCE(oidc_sub, '') <> '' FROM admin_accounts WHERE id = $1")
            .bind(acct.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("console provisioning link read: {e}");
                crate::routes::db_read_error(&e, "account could not be checked")
            })?
    } else {
        false
    };
    let link_held = || {
        tracing::warn!(%email, "console provisioning: account linked at another provider or client, and the console groups do not give its role");
        ApiError::forbidden("this account is linked to another sign-in: an administrator can unlink it").code(ApiErrorCode::OidcIdentityConflict)
    };
    if moves_a_link && desired_role.is_none() {
        return Err(link_held());
    }
    let is_super = existing_account.as_ref().map(|a| a.is_super_admin).unwrap_or(false);
    let is_system = tenant_uuid == TenantId::SYSTEM;
    // The last-admin guard protects only an account the count includes — on the
    // platform tenant one holding the grant — so it never keeps (and so grants)
    // what an account did not hold.
    let guarded = |acct: &AdminAccountResponse| counts_as_console_admin(acct, tenant_uuid);

    // Resolve the role to persist (and handle revoke / fail-closed block).
    let role_to_apply = if let Some(acct) = &existing_account {
        if !groups_configured {
            // No group-based management: keep the current role.
            AdminRole::parse(&acct.role)
        } else {
            match desired_role {
                // Demotion lockout guard: a ReadOnly sync that would remove the
                // last active Admin is skipped (kept as Admin).
                Some(r)
                    if r != AdminRole::Admin
                        && guarded(acct)
                        && other_active_admins(&mut tx, tenant_uuid, acct.id).await? == 0 =>
                {
                    if moves_a_link {
                        return Err(link_held());
                    }
                    tracing::warn!(email = %acct.email, "oidc provisioning: keeping last active admin as Admin despite readonly group (lockout guard)");
                    AdminRole::Admin
                }
                Some(r) => r,
                None => {
                    // No console group matched → revoke, unless this is the last
                    // active Admin (kept to avoid lockout).
                    if guarded(acct)
                        && other_active_admins(&mut tx, tenant_uuid, acct.id).await? == 0
                    {
                        tracing::warn!(email = %acct.email, "oidc provisioning: keeping last active admin despite no matching console group (lockout guard)");
                        AdminRole::Admin
                    } else {
                        // Recorded as the group sync's revoke, so a sign-in that
                        // matches a console group again switches it back on —
                        // unlike an admin's Disable, which holds.
                        sqlx::query(
                            "UPDATE admin_accounts SET is_active = false, revoked_by_group = true \
                             WHERE id = $1",
                        )
                            .bind(acct.id)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| {
                                tracing::error!("oidc provisioning revoke: {e}");
                                crate::routes::db_read_error(&e, "account could not be checked")
                            })?;
                        // The revoke is the outcome, not a failed attempt:
                        // commit it before answering the refusal.
                        commit_provisioning(tx).await?;
                        tracing::info!(email = %acct.email, "oidc provisioning: revoked console access — no matching console group");
                        return Err(ApiError::forbidden(
                            "you no longer have access to the console: you are in none of the groups that give it. Ask your administrator",
                        ));
                    }
                }
            }
        }
    } else {
        // New account: provision only when a console group matched.
        match desired_role {
            Some(r) => r,
            None => {
                tracing::warn!(%email, "console provisioning: admin auto-provisioning blocked — no matching console group");
                return Err(ApiError::forbidden(
                    "you have no access to the console: ask an administrator to create an account for you, or to add you to a group that gives access (admin_group or readonly_group)",
                ));
            }
        }
    };

    // The domain restriction applies on **every** login, not only the one that
    // creates the account. It answers "whose addresses may sign in here", and an
    // answer that only ever applied at creation would let somebody keep signing
    // in from a domain the tenant has since withdrawn. Empty (the default) admits
    // everyone, so this only bites tenants that deliberately set an allowlist —
    // where it is precisely the intent. An admin who removes their own domain
    // locks themselves out at their next login; the emergency-invite path is the
    // documented recovery, as it is for the console-group guards above.
    let allowed_domains: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT allowed_domains FROM tenant_auth_configs WHERE tenant_id = $1",
    )
    .bind(tenant_uuid.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("console provisioning auth config read: {e}");
        crate::routes::db_read_error(&e, "account could not be checked")
    })?
    .flatten();
    // Judged by the stated address where it is vouched for, else by the account's:
    // a linked account signs in without one, and anybody may claim an address.
    let judged = existing_account.as_ref().filter(|_| !assurance.vouched_for()).map_or(email, |a| a.email.as_str());
    check_allowed_domains(judged, &allowed_domains)?;

    // The write is the one place the two sources genuinely diverge: OIDC binds
    // the account to a subject, header auth has none to bind. Both clear
    // `password_hash`, so a tenant switched back to internal auth cannot be
    // entered with a credential that predates the switch. Only the OIDC arm
    // carries the link guard — see Step 2 for why the header arm must not.
    let auth_source = source.auth_source_column();
    let super_to_apply = super_admin_to_apply(is_system, groups_configured, role_to_apply, is_super);
    let account = if let Some(acct) = existing_account {
        let result = match source {
            IdentitySource::Oidc { person, client_id, signed_in_at } => sqlx::query(concat!(
                "UPDATE admin_accounts SET last_login = NOW(), oidc_sub = $2, oidc_sid = $3, oidc_issuer = $4, \
                 auth_source = 'oidc', password_hash = NULL, role = $5, is_super_admin = $6, \
                 oidc_client_id = CASE WHEN rtrim(oidc_issuer, '/') = rtrim($4, '/') THEN COALESCE($7, oidc_client_id) ELSE $7 END, \
                 sessions_valid_after = ", sessions_after_link_sql!("rtrim(admin_accounts.oidc_issuer, '/') = rtrim($4, '/')", "$2", "$3", "$8"), " \
                 WHERE id = $1 AND (oidc_sub IS NULL OR oidc_sub = '' OR ",
                console_link_is_stale_sql!("$4", "$7", "$3"), " OR ",
                linked_to_sql!("admin_accounts", "rtrim(admin_accounts.oidc_issuer, '/') = rtrim($4, '/')", "$2", "$3"), ")"
            ))
            .bind(acct.id)
            .bind(person.subject)
            .bind(person.sid)
            .bind(person.issuer)
            .bind(role_to_apply.as_str())
            .bind(super_to_apply)
            .bind(client_id)
            .bind(last_revoked_at(signed_in_at)),
            IdentitySource::ProxyHeader => sqlx::query(
                "UPDATE admin_accounts SET last_login = NOW(), \
                 auth_source = 'header', password_hash = NULL, role = $2, is_super_admin = $3 \
                 WHERE id = $1",
            )
            .bind(acct.id)
            .bind(role_to_apply.as_str())
            .bind(super_to_apply),
        }
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if crate::routes::is_unique_violation(&e) {
                tracing::warn!("console provisioning update: {e}");
                return ApiError::forbidden("another account already uses this email address or this sign-in: ask your administrator").code(ApiErrorCode::OidcIdentityConflict);
            }
            tracing::error!("console provisioning update: {e}");
            crate::routes::db_read_error(&e, "account could not be checked")
        })?;
        if result.rows_affected() == 0 {
            // WHERE clause rejected: the account is bound to a different
            // identity (a race, or an attempt to reach a linked account).
            tracing::warn!(email = %acct.email, "console provisioning: account already linked to a different identity");
            return Err(ApiError::forbidden("this account is linked to another sign-in: an administrator can unlink it").code(ApiErrorCode::OidcIdentityConflict));
        }
        if !was_already_linked && matches!(source, IdentitySource::Oidc { .. }) {
            tracing::info!(email = %acct.email, "oidc provisioning: auto-linked OIDC identity to existing admin account");
        }
        Some(AdminAccountResponse {
            last_login: Some(chrono::Utc::now()),
            role: role_to_apply.as_str().to_string(),
            is_super_admin: super_to_apply,
            sso_linked: acct.sso_linked || matches!(source, IdentitySource::Oidc { .. }),
            ..acct
        })
    } else {
        // Auto-provision with the derived role. Both arms re-activate an account
        // the group sync revoked (`revoked_by_group`) and that has since regained
        // a console group; neither touches an account an admin disabled — the
        // DO UPDATE skips it and returns nothing, and the read-back below says
        // why. The OIDC arm's guard additionally refuses an account that is
        // linked to somebody else.
        let email = revoked_email.as_deref().unwrap_or(email);
        match source {
            IdentitySource::Oidc { person, client_id, signed_in_at } => sqlx::query_as::<_, AdminAccountResponse>(concat!(
                "INSERT INTO admin_accounts (email, auth_source, oidc_sub, oidc_sid, oidc_issuer, role, tenant_id, last_login, is_super_admin, oidc_client_id, last_seen_version) \
                 VALUES ($1, 'oidc', $2, $3, $4, $5, $6, NOW(), $7, $8, $10) \
                 ON CONFLICT (tenant_id, email) DO UPDATE SET \
                    last_login = NOW(), oidc_sub = EXCLUDED.oidc_sub, oidc_sid = EXCLUDED.oidc_sid, \
                    oidc_issuer = EXCLUDED.oidc_issuer, \
                    oidc_client_id = CASE WHEN rtrim(admin_accounts.oidc_issuer, '/') = rtrim(EXCLUDED.oidc_issuer, '/') \
                        THEN COALESCE(EXCLUDED.oidc_client_id, admin_accounts.oidc_client_id) ELSE EXCLUDED.oidc_client_id END, \
                    auth_source = 'oidc', password_hash = NULL, role = EXCLUDED.role, is_super_admin = EXCLUDED.is_super_admin, \
                    is_active = true, revoked_by_group = false, \
                    sessions_valid_after = ", sessions_after_link_sql!("rtrim(admin_accounts.oidc_issuer, '/') = rtrim(EXCLUDED.oidc_issuer, '/')",
                        "EXCLUDED.oidc_sub", "EXCLUDED.oidc_sid", "$9"), " \
                 WHERE (admin_accounts.oidc_sub IS NULL OR admin_accounts.oidc_sub = '' OR ",
                console_link_is_stale_sql!("EXCLUDED.oidc_issuer", "EXCLUDED.oidc_client_id", "EXCLUDED.oidc_sid"), " OR ",
                linked_to_sql!("admin_accounts", "rtrim(admin_accounts.oidc_issuer, '/') = rtrim(EXCLUDED.oidc_issuer, '/')",
                    "EXCLUDED.oidc_sub", "EXCLUDED.oidc_sid"), ") \
                   AND (admin_accounts.is_active OR admin_accounts.revoked_by_group) \
                 RETURNING ", admin_account_columns!()
            ))
            .bind(email)
            .bind(person.subject)
            .bind(person.sid)
            .bind(person.issuer)
            .bind(role_to_apply.as_str())
            .bind(tenant_uuid.as_uuid())
            .bind(super_to_apply)
            .bind(client_id)
            .bind(last_revoked_at(signed_in_at))
            .bind(crate::routes::changelog::APP_VERSION),
            IdentitySource::ProxyHeader => sqlx::query_as::<_, AdminAccountResponse>(concat!(
                "INSERT INTO admin_accounts (email, auth_source, role, tenant_id, last_login, is_super_admin, last_seen_version) \
                 VALUES ($1, 'header', $2, $3, NOW(), $4, $5) \
                 ON CONFLICT (tenant_id, email) DO UPDATE SET \
                    last_login = NOW(), auth_source = 'header', password_hash = NULL, \
                    role = EXCLUDED.role, is_super_admin = EXCLUDED.is_super_admin, \
                    is_active = true, revoked_by_group = false \
                 WHERE admin_accounts.is_active OR admin_accounts.revoked_by_group \
                 RETURNING ", admin_account_columns!()
            ))
            .bind(email)
            .bind(role_to_apply.as_str())
            .bind(tenant_uuid.as_uuid())
            .bind(super_to_apply)
            .bind(crate::routes::changelog::APP_VERSION),
        }
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            if crate::routes::is_unique_violation(&e) {
                tracing::warn!("console provisioning: {e}");
                ApiError::forbidden("another account already uses this email address or this sign-in: ask your administrator").code(ApiErrorCode::OidcIdentityConflict)
            } else {
                tracing::error!("console provisioning: {e}");
                crate::routes::db_read_error(&e, "account could not be checked")
            }
        })?
    };
    let Some(account) = account else {
        // The DO UPDATE's WHERE skipped the row: either an admin disabled the
        // account, or it is bound to a different identity. Read back which, so
        // the refusal names the right cause; a group-revoked row was skipped by
        // the identity guard, never by the disable.
        let disabled: bool = sqlx::query_scalar(
            "SELECT NOT is_active AND NOT revoked_by_group FROM admin_accounts WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("console provisioning read-back: {e}");
            crate::routes::db_read_error(&e, "account could not be checked")
        })?
        .unwrap_or(false);
        if disabled {
            tracing::warn!(%email, auth_source, "console provisioning: refused — the account was disabled by an admin");
            return Err(ApiError::forbidden("account disabled").code(ApiErrorCode::PermissionDenied));
        }
        tracing::warn!(%email, auth_source, "console provisioning: account exists with a different identity");
        return Err(ApiError::forbidden("this account is linked to another sign-in: an administrator can unlink it")
            .code(ApiErrorCode::OidcIdentityConflict));
    };

    commit_provisioning(tx).await?;
    Ok(account)
}

/// The super-admin grant an identity-provisioned console account is written with.
/// On the platform tenant every console capability is that grant, so with console
/// groups configured the account holds it exactly while its groups make it an
/// Admin — joining the admin group grants it, the read-only group withdraws it,
/// like a role elsewhere. Anywhere else, or without group management, the stored
/// grant is kept (a new account starts without it).
fn super_admin_to_apply(is_system: bool, groups_configured: bool, role: AdminRole, current: bool) -> bool {
    if is_system && groups_configured { role == AdminRole::Admin } else { current }
}

async fn commit_provisioning(tx: crate::db::tenant::TenantTx<'_>) -> Result<(), ApiError> {
    tx.commit().await.map_err(|e| {
        tracing::error!("console provisioning (commit): {e}");
        crate::routes::db_read_error(&e, "account could not be checked")
    })
}

/// Refuse a subject an account cannot be bound to: empty, or carrying a
/// control character (Postgres cannot store U+0000, and no conforming provider
/// issues one). The provider's answer is refused as unusable rather than
/// failing the login on the write.
pub(crate) fn require_usable_subject(subject: &str) -> Result<(), ApiError> {
    if subject.is_empty() || subject.chars().any(char::is_control) {
        tracing::warn!("oidc provisioning: refused a subject that is empty or carries a control character");
        return Err(ApiError::bad_request("you cannot sign in: the identity provider sent no user ID (`sub`) that can be used. Ask your administrator")
            .code(ApiErrorCode::OidcExchangeFailed));
    }
    Ok(())
}

/// Who is signing in to the portal, and the client the provider named them to: a
/// subject may be another one for another client.
#[derive(Debug, Clone, Copy)]
pub struct PortalSubject<'a> {
    pub person: PersonId<'a>,
    pub client_id: &'a str,
}

/// A portal user resolved from an authenticated identity.
#[derive(sqlx::FromRow)]
pub struct ProvisionedPortalUser {
    pub id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub is_active: bool,
}

/// Resolve an authenticated identity to a portal user, creating it on first
/// sight and syncing the workspace memberships its claims entitle it to.
///
/// `claims` is every claim the identity carries, name → values. Each workspace
/// names the claim its rule reads (`oidc_claim_name`), so the whole map travels
/// rather than one pre-chosen list.
///
/// `identity` decides which account this is. Single sign-on is recognised by the
/// provider's identifier of the person ([`sign_in_linked`]); the address links
/// an account once. `None` is a reverse proxy, which supplies an address and nothing
/// else, so there the address is the identity.
///
/// The portal has no role model to derive — every portal user is a user — so
/// this is smaller than [`provision_admin`]: a domain check, an upsert, and the
/// group-driven workspace join.
pub async fn provision_portal_user(
    db: &mut TenantConn,
    tenant_id: TenantId,
    email: &str,
    display_name: Option<&str>,
    claims: &BTreeMap<String, Vec<String>>,
    identity: Option<PortalSubject<'_>>,
    assurance: EmailAssurance,
) -> Result<ProvisionedPortalUser, ApiError> {
    if let Some(identity) = identity {
        require_usable_subject(identity.person.subject)?;
    }
    // The platform tenant holds no workload — no users, keys or sessions — so no
    // identity source may mint a portal user in it. Refused here, the one door
    // every portal provisioning path goes through, rather than per caller.
    if tenant_id == TenantId::SYSTEM {
        tracing::warn!(%email, "portal provisioning: refused — the platform tenant has no portal users");
        return Err(ApiError::forbidden("the platform tenant has no portal")
            .code(ApiErrorCode::SystemTenantForbidden));
    }

    // Stored normalized — see `provision_admin`.
    let normalized = crate::routes::normalize_email(email);
    let email = normalized.as_str();
    crate::routes::require_address(email)?;

    let allowed_domains: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT allowed_domains FROM tenant_auth_configs WHERE tenant_id = $1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("portal provisioning auth config read: {e}");
        crate::routes::db_read_error(&e, "account could not be checked")
    })?
    .flatten();

    // A display name is shown, never matched, so a U+0000 the provider put in
    // it is kept visible as U+FFFD rather than failing the login.
    let display_name = display_name.map(|n| streamscope_core::pg_text::storable_str(n).into_owned());
    let linked = match identity {
        Some(identity) => sign_in_linked(db, tenant_id, identity, email, &allowed_domains, assurance).await?,
        None => None,
    };
    let user = match linked {
        Some(user) => user,
        None => {
            check_allowed_domains(email, &allowed_domains)?;
            require_vouched(email, assurance)?;
            match sign_in_by_address(db.conn(), tenant_id, identity, email, display_name.as_deref()).await? {
                Some(user) => user,
                // Another sign-in linked this identity at the same moment: theirs,
                // if it was this person's (two tabs), is the account.
                None => match identity {
                    Some(identity) => sign_in_linked(db, tenant_id, identity, email, &allowed_domains, assurance).await?,
                    None => None,
                }
                .ok_or_else(not_this_identity)?,
            }
        }
    };

    // Add the user to every workspace whose OIDC rule matches: the workspace
    // names a claim (`oidc_claim_name`) and a POSIX regex (`oidc_claim_pattern`)
    // that must match one of that claim's values WHOLE (`oidc_whole_value_sql!`).
    // The claim is read by the name the workspace stores — AD FS sends `group`,
    // others `groups` or `roles` — and a claim this login did not carry matches
    // nothing. Additive only — memberships are never removed here, so an
    // operator's manual grant survives a login that no longer carries the value.
    //
    // One statement per rule, each its own autocommit: a stored pattern
    // Postgres refuses once anchored (a leading `(?i)`, say) fails that
    // workspace alone, never the others. Each statement binds only the values
    // of the claim its rule reads, NUL-scrubbed and trimmed — edge whitespace
    // never decides a match, as the pattern is trimmed at save and the header
    // path's groups are; another claim this login carries never reaches it —
    // and re-reads the rule from the row, so a workspace edited or deleted
    // since the list was read joins by its current rule or not at all. Only
    // rules on a claim this login carries are read: any other matches nothing.
    //
    // A failed sync must not fail the login: the user is authenticated
    // either way, and a missing membership is visible and recoverable
    // where a refused login is neither.
    let carried: Vec<String> = claims
        .iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(name, _)| streamscope_core::pg_text::storable_str(name).into_owned())
        .collect();
    let rules: Result<Vec<(Uuid, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT id, oidc_claim_name FROM workspaces \
         WHERE tenant_id = $1 AND oidc_claim_name = ANY($2) AND oidc_claim_pattern IS NOT NULL",
    )
    .bind(tenant_id.as_uuid())
    .bind(&carried)
    .fetch_all(db.conn())
    .await;
    match rules {
        Err(e) => {
            tracing::warn!(email = %user.email, "OIDC workspace membership sync failed: {e}");
        }
        Ok(rules) => {
            for (workspace_id, claim_name) in rules {
                let Some(values) = claims.get(&claim_name).filter(|v| !v.is_empty()) else {
                    continue;
                };
                let values: Vec<String> = values
                    .iter()
                    .map(|v| streamscope_core::pg_text::storable_str(v.trim()).into_owned())
                    .collect();
                let joined = sqlx::query(concat!(
                    "INSERT INTO workspace_members (workspace_id, user_id, tenant_id, role) \
                     SELECT w.id, $1, $2, 'member' \
                     FROM workspaces w \
                     WHERE w.tenant_id = $2 AND w.id = $3 \
                       AND w.oidc_claim_name = $4 \
                       AND w.oidc_claim_pattern IS NOT NULL \
                       AND EXISTS ( \
                           SELECT 1 FROM unnest($5::text[]) AS g \
                           WHERE g ~ ",
                    oidc_whole_value_sql!("w.oidc_claim_pattern"),
                    ") \
                     ON CONFLICT (tenant_id, workspace_id, user_id) DO NOTHING"
                ))
                .bind(user.id)
                .bind(tenant_id.as_uuid())
                .bind(workspace_id)
                .bind(&claim_name)
                .bind(&values)
                .execute(db.conn())
                .await;
                if let Err(e) = joined {
                    tracing::warn!(
                        email = %user.email,
                        %workspace_id,
                        "OIDC workspace membership sync failed for this workspace: {e}"
                    );
                }
            }
        }
    }

    Ok(user)
}

/// Refuse an address nobody vouched for. Wherever an address decides which
/// account a sign-in gets, an unconfirmed one would hand over a colleague's,
/// with its keys, sessions and budget.
fn require_vouched(email: &str, assurance: EmailAssurance) -> Result<(), ApiError> {
    if assurance.vouched_for() {
        return Ok(());
    }
    tracing::warn!(%email, ?assurance, "portal provisioning: refused an unverified email");
    Err(ApiError::forbidden("the identity provider did not verify this email address")
        .code(ApiErrorCode::OidcEmailNotVerified))
}

/// Sign in to the portal user `identity` is linked to; `None` when there is none.
///
/// The account keeps its address whatever the provider states now, as a console
/// account does: changing it is an administrator's edit, which moves both planes.
/// The allowed domains judge the stated address where the provider vouches for
/// it, else the account's own, since anybody may claim one.
async fn sign_in_linked(
    db: &mut TenantConn,
    tenant_id: TenantId,
    identity: PortalSubject<'_>,
    email: &str,
    allowed_domains: &Option<Vec<String>>,
    assurance: EmailAssurance,
) -> Result<Option<ProvisionedPortalUser>, ApiError> {
    let PortalSubject { person, client_id } = identity;
    store_sid(db.conn(), person).await?;
    let linked: Option<ProvisionedPortalUser> = sqlx::query_as(concat!(
        "SELECT id, email, display_name, is_active FROM users \
         WHERE tenant_id = $1 AND ", linked_to_sql!("users", "oidc_issuer = $2", "$3", "$4"),
        " ORDER BY oidc_sid NULLS LAST LIMIT 1"
    ))
    .bind(tenant_id.as_uuid())
    .bind(person.issuer)
    .bind(person.subject)
    .bind(person.sid)
    .fetch_optional(db.conn())
    .await
    .map_err(portal_db_err)?;
    let Some(user) = linked else { return Ok(None) };
    if !user.is_active {
        // Named, since it may stand under another address than the stated one.
        tracing::warn!(email = %user.email, stated = %email, "portal provisioning: refused — the linked account is disabled");
        return Err(ApiError::forbidden("account disabled"));
    }
    check_allowed_domains(if assurance.vouched_for() { email } else { &user.email }, allowed_domains)?;
    // Linked still: an administrator may have unlinked or disabled it since. An app's
    // token brings the SID as the subject: it never replaces the sign-in's own.
    let signed_in = sqlx::query(concat!(
        "UPDATE users SET last_login_at = NOW(), oidc_issuer = $3, oidc_sid = $5, oidc_client_id = $6, \
             oidc_sub = CASE WHEN $4 = $5 THEN oidc_sub ELSE $4 END \
         WHERE tenant_id = $1 AND id = $2 AND is_active AND ",
        linked_to_sql!("users", "oidc_issuer = $3", "$4", "$5")
    ))
    .bind(tenant_id.as_uuid())
    .bind(user.id)
    .bind(person.issuer)
    .bind(person.subject)
    .bind(person.sid)
    .bind(client_id)
    .execute(db.conn())
    .await
    .map_err(|e| {
        // Another account was linked to this SID at the same moment.
        if crate::routes::is_unique_violation(&e) { not_this_identity() } else { portal_db_err(e) }
    })?;
    if signed_in.rows_affected() == 0 {
        return Err(not_this_identity());
    }
    Ok(Some(user))
}

/// Create the portal user `email` names, or sign in to the one it names. `None`
/// when another account was linked to `identity` meanwhile.
///
/// With an `identity` (single sign-on) this links the account to it, and is
/// refused where the account is linked to somebody else at this provider: the
/// address was given to another person, or the same one was created again there.
/// An administrator's **Unlink** clears the link, so the next sign-in sets it
/// anew. An account linked under another issuer counts as not linked — unless its SID
/// shows that this is somebody else ([`sid_refuses_sql`]) — and so does
/// one linked by subject as another client: an administrator changed the provider
/// or registered the gateway there again, and those subjects say nothing of
/// these. A SID is the same for every client, so there the link holds.
async fn sign_in_by_address(
    conn: &mut Scoped,
    tenant_id: TenantId,
    identity: Option<PortalSubject<'_>>,
    email: &str,
    display_name: Option<&str>,
) -> Result<Option<ProvisionedPortalUser>, ApiError> {
    // Atomic upsert: ON CONFLICT rather than check-then-insert, so concurrent
    // logins cannot race on the address. On the identity they can (`idx_users_oidc`
    // is not the conflict target): that is `None`, for the caller to look again.
    //
    // Two kinds of existing row are never touched: a service account
    // (`auth_source='service'`) — adopting it would hand the sign-in that
    // account's session, keys and workspace authority — and a disabled account,
    // which a refused sign-in must leave exactly as it was (its password, its
    // last login). The conditional DO UPDATE skips those and a refused link,
    // and RETURNS NOTHING; which it was is read back below only to say why.
    let upserted: Result<Option<ProvisionedPortalUser>, sqlx::Error> = sqlx::query_as(concat!(
        "INSERT INTO users (id, tenant_id, email, display_name, auth_source, is_active, created_at, last_login_at, oidc_issuer, oidc_sub, oidc_client_id, oidc_sid) \
         VALUES ($1, $2, $3, $4, 'oidc', true, NOW(), NOW(), $5, $6, $7, $8) \
         ON CONFLICT (tenant_id, email) DO UPDATE \
           SET auth_source = 'oidc', \
               password_hash = CASE WHEN users.auth_source = 'oidc' THEN users.password_hash ELSE NULL END, \
               last_login_at = NOW(), \
               oidc_issuer = COALESCE($5, users.oidc_issuer), \
               oidc_sub = COALESCE($6, users.oidc_sub), \
               oidc_client_id = COALESCE($7, users.oidc_client_id), \
               oidc_sid = CASE WHEN $6::text IS NULL THEN users.oidc_sid ELSE $8 END \
           WHERE users.auth_source IS DISTINCT FROM 'service' AND users.is_active \
             AND ($6::text IS NULL \
                  OR users.oidc_sub IS NULL \
                  OR (users.oidc_issuer IS DISTINCT FROM $5 AND NOT ", sid_refuses_sql!("users", "$5", "$8"), ") \
                  OR (users.oidc_sid IS NULL AND users.oidc_client_id IS DISTINCT FROM $7) \
                  OR ", linked_to_sql!("users", "users.oidc_issuer = $5", "$6", "$8"), ") \
         RETURNING id, email, display_name, is_active"
    ))
    .bind(Uuid::new_v4())
    .bind(tenant_id.as_uuid())
    .bind(email)
    .bind(display_name)
    .bind(identity.map(|i| i.person.issuer))
    .bind(identity.map(|i| i.person.subject))
    .bind(identity.map(|i| i.client_id))
    .bind(identity.and_then(|i| i.person.sid))
    .fetch_optional(&mut *conn)
    .await;
    match upserted {
        Ok(Some(user)) => return Ok(Some(user)),
        Ok(None) => {}
        Err(e) if crate::routes::is_unique_violation(&e) => return Ok(None),
        Err(e) => return Err(portal_db_err(e)),
    }
    let existing: Option<(bool, bool)> = sqlx::query_as(
        "SELECT auth_source IS NOT DISTINCT FROM 'service', is_active FROM users WHERE tenant_id = $1 AND email = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(email)
    .fetch_optional(&mut *conn)
    .await
    .map_err(portal_db_err)?;
    Err(match existing {
        Some((true, _)) => {
            tracing::warn!(%email, "portal provisioning: refused — the address belongs to a service account");
            ApiError::forbidden("this address belongs to a service account")
        }
        Some((_, true)) => {
            tracing::warn!(%email, "portal provisioning: refused — the account is linked to another identity");
            not_this_identity()
        }
        _ => ApiError::forbidden("account disabled"),
    })
}

fn portal_db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("portal provisioning: {e}");
    crate::routes::db_read_error(&e, "account could not be checked")
}

fn not_this_identity() -> ApiError {
    ApiError::forbidden(
        "this address belongs to an account linked to another sign-in: \
         an administrator can unlink it",
    )
    .code(ApiErrorCode::OidcIdentityConflict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vouched(a: EmailAssurance) -> bool {
        a.vouched_for()
    }

    #[test]
    fn on_the_platform_tenant_the_admin_group_is_the_super_admin_grant() {
        // Platform tenant, groups configured: the grant follows the role both ways.
        assert!(super_admin_to_apply(true, true, AdminRole::Admin, false));
        assert!(!super_admin_to_apply(true, true, AdminRole::ReadOnly, true));
        // Without group management, or on any other tenant, the stored grant stands.
        assert!(super_admin_to_apply(true, false, AdminRole::ReadOnly, true));
        assert!(!super_admin_to_apply(true, false, AdminRole::Admin, false));
        assert!(!super_admin_to_apply(false, true, AdminRole::Admin, false));
        assert!(super_admin_to_apply(false, true, AdminRole::ReadOnly, true));
    }

    #[test]
    fn a_subject_with_a_control_character_is_refused_before_any_write() {
        for bad in ["", "abc\0def", "\0", "line\nbreak", "tab\there"] {
            assert!(require_usable_subject(bad).is_err(), "{bad:?}");
        }
        // Positive control: the subjects providers actually issue.
        for good in ["248289761001", "00u1abcdEFGH", "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ", "user@corp|x"] {
            assert!(require_usable_subject(good).is_ok(), "{good:?}");
        }
    }

    /// Default tenant: only an explicit `true` on the standard claim vouches.
    #[test]
    fn without_the_opt_in_only_an_explicit_true_vouches() {
        assert!(vouched(oidc_email_assurance("email", Some(true), false)));
        assert!(!vouched(oidc_email_assurance("email", Some(false), false)));
        assert!(!vouched(oidc_email_assurance("email", None, false)));
    }

    /// The opt-in accepts an address the provider said nothing about.
    #[test]
    fn the_opt_in_accepts_an_unstated_address() {
        assert!(vouched(oidc_email_assurance("email", None, true)));
        assert!(vouched(oidc_email_assurance("email", Some(true), true)));
    }

    /// …and never one the provider explicitly called unverified.
    #[test]
    fn the_opt_in_never_overrides_an_explicit_false() {
        assert!(!vouched(oidc_email_assurance("email", Some(false), true)));
    }

    /// `email_verified` describes the `email` claim only: keyed on `upn`, a
    /// `true` there proves nothing about the address actually used.
    #[test]
    fn email_verified_does_not_vouch_for_another_claim() {
        assert!(!vouched(oidc_email_assurance("upn", Some(true), false)));
        assert!(!vouched(oidc_email_assurance("upn", None, false)));
        assert!(vouched(oidc_email_assurance("upn", None, true)));
        // An explicit `false` on `email` says nothing about `upn` either.
        assert!(vouched(oidc_email_assurance("upn", Some(false), true)));
    }
}
