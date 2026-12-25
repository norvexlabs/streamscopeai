//! Who made a key, and whether they may still hold it.
//!
//! The person who makes a key sees its value. A key of a service account, and a
//! key made for somebody else, keeps working when that person leaves, on
//! purpose: jobs do not stop. So a live key whose maker could no longer make it
//! is shown to the administrators until it is rotated or revoked.
//!
//! **Read, never recorded**: [`gateway_maker_left`] and [`automation_maker_left`]
//! compare the maker with the accounts and memberships as they stand, so every
//! way of losing a role counts (by hand, by the group sync, a deleted account)
//! without any of them knowing of keys. Never store the answer.

use uuid::Uuid;

use crate::db::tenant::{AdminTenantCtx, Scoped};

/// The person behind a new key, as its row records them; empty when an
/// automation key made it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Maker {
    /// `admin`, or `manager` where a rotation keeps the maker of a manager's key.
    #[sqlx(rename = "minted_by")]
    pub kind: String,
    #[sqlx(rename = "minted_by_id")]
    pub id: Option<Uuid>,
    #[sqlx(rename = "minted_by_email")]
    pub email: Option<String>,
}

impl Default for Maker {
    fn default() -> Self {
        Self { kind: "admin".to_string(), id: None, email: None }
    }
}

impl Maker {
    /// The administrator of a console request.
    pub(crate) async fn administrator(conn: &mut Scoped, ctx: &AdminTenantCtx) -> Result<Self, sqlx::Error> {
        if ctx.actor_key_id.is_some() {
            return Ok(Self::default());
        }
        let email = sqlx::query_scalar("SELECT email FROM admin_accounts WHERE id = $1")
            .bind(ctx.admin_account_id)
            .fetch_optional(&mut *conn)
            .await?;
        Ok(Self { id: Some(ctx.admin_account_id), email, ..Self::default() })
    }

    /// Whoever the rotation of `replaced` hands the new value to: the
    /// administrator, or the maker of the automation key that rotates. A person
    /// who left and kept that key would otherwise clear their own name from a
    /// key, or leave a colleague's on it. Where that automation key records no
    /// maker, the replaced key's stays: **a rotation never erases a recorded
    /// maker**. Read before the rotation, as a key can rotate itself.
    pub(crate) async fn rotating(conn: &mut Scoped, ctx: &AdminTenantCtx, replaced: Uuid) -> Result<Self, sqlx::Error> {
        let Some(key) = ctx.actor_key_id else {
            return Self::administrator(conn, ctx).await;
        };
        let maker = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT minted_by, minted_by_id, minted_by_email FROM ( \
                SELECT 1 AS choice, minted_by, minted_by_id, minted_by_email FROM automation_keys WHERE id = $1 \
                UNION ALL \
                SELECT 2, minted_by, minted_by_id, minted_by_email FROM automation_keys WHERE id = $2 \
                UNION ALL \
                SELECT 2, {GATEWAY_KEY_MAKER_KIND}, COALESCE(k.minted_by_id, (SELECT b.id {OLDER_MANAGER})), {email} \
                  FROM api_keys k WHERE k.id = $2) makers \
             WHERE minted_by IN ('manager', 'admin') AND minted_by_id IS NOT NULL ORDER BY choice LIMIT 1",
            email = gateway_maker_email(),
        )))
        .bind(key)
        .bind(replaced)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(maker.unwrap_or_default())
    }
}

/// The active administrator account of the maker.
const ADMIN_IS_LIVE: &str = "SELECT 1 FROM admin_accounts a \
     WHERE a.tenant_id = k.tenant_id AND a.id = k.minted_by_id AND a.is_active";

/// Who made a gateway key for somebody else: rows written before the kind was
/// recorded name their manager alone. Takes the alias `k`.
pub(crate) const GATEWAY_KEY_MAKER_KIND: &str = "COALESCE(k.minted_by, \
     CASE WHEN k.minted_by_user_id IS NOT NULL THEN 'manager' END)";

/// Whether a gateway key (`api_keys k`) works while the person who made it for
/// somebody else is no longer a manager of its workspace, or an administrator.
/// A key with no account recorded is older than the record, or was made by an
/// automation key: its maker is unknown, which is not "left".
pub(crate) fn gateway_maker_left() -> String {
    format!(
        "(k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
          AND EXISTS (SELECT 1 FROM users o WHERE o.tenant_id = k.tenant_id AND o.id = k.user_id AND o.is_active) \
          AND CASE {GATEWAY_KEY_MAKER_KIND} \
              WHEN 'manager' THEN COALESCE(COALESCE(k.minted_by_id, (SELECT b.id {OLDER_MANAGER})) <> k.user_id, false) \
                   AND NOT EXISTS ({manager}) \
              WHEN 'admin' THEN k.minted_by_id IS NOT NULL AND NOT EXISTS ({ADMIN_IS_LIVE} AND a.role = 'admin') \
              ELSE false END)",
        manager = live_manager("COALESCE(k.minted_by_id, k.minted_by_user_id)"),
    )
}

/// Whether an automation key (`automation_keys k`) works while the person who
/// made it could no longer make it: a manager of its workspace, the member who
/// asked for it, or an administrator whose role covers the key's scope.
pub(crate) fn automation_maker_left() -> String {
    format!(
        "(k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > NOW()) \
          AND EXISTS (SELECT 1 FROM users o WHERE o.tenant_id = k.tenant_id AND o.id = k.service_account_id AND o.is_active) \
          AND CASE k.minted_by \
              WHEN 'manager' THEN NOT EXISTS ({manager}) \
              WHEN 'member' THEN NOT EXISTS ({member}) \
              WHEN 'admin' THEN k.minted_by_id IS NOT NULL AND NOT EXISTS ({ADMIN_IS_LIVE} \
                   AND a.role = 'admin' \
                   AND (k.admin_scope IS DISTINCT FROM 'super_admin' OR a.is_super_admin)) \
              ELSE false END)",
        manager = live_manager("k.minted_by_id"),
        member = live_member("k.minted_by_id"),
    )
}

/// The manager of a gateway key (`api_keys k`) that records none but the
/// reference: a person, as a service account is there when its `ak-` made the key.
/// Deleting that person writes the record before the reference goes
/// (`routes::users::delete_user`).
const OLDER_MANAGER: &str = "FROM users b WHERE b.tenant_id = k.tenant_id AND b.id = k.minted_by_user_id \
     AND b.auth_source IS DISTINCT FROM 'service'";

/// The address of who made a gateway key, as far as it is known.
pub(crate) fn gateway_maker_email() -> String {
    format!("COALESCE(k.minted_by_email, (SELECT b.email {OLDER_MANAGER} AND k.minted_by_user_id <> k.user_id))")
}

/// A person who manages the key's workspace now.
fn live_manager(maker_id: &'static str) -> String {
    format!("{} AND m.role = 'manager'", live_member(maker_id))
}

/// A person who is in the key's workspace now.
fn live_member(maker_id: &'static str) -> String {
    format!(
        "SELECT 1 FROM workspace_members m JOIN users u2 ON u2.tenant_id = m.tenant_id AND u2.id = m.user_id \
          WHERE m.tenant_id = k.tenant_id AND m.workspace_id = k.workspace_id AND m.user_id = {maker_id} \
            AND u2.is_active"
    )
}

/// The keys whose maker left, of both tables: `key_id`, `maker_id`, `maker_email`.
/// `$1` is the tenant.
pub(crate) fn keys_of_left_makers() -> String {
    format!(
        "SELECT k.id AS key_id, COALESCE(k.minted_by_id, k.minted_by_user_id) AS maker_id, \
                {} AS maker_email \
           FROM api_keys k WHERE k.tenant_id = $1 AND {} \
         UNION ALL \
         SELECT k.id, k.minted_by_id, k.minted_by_email \
           FROM automation_keys k WHERE k.tenant_id = $1 AND {}",
        gateway_maker_email(),
        gateway_maker_left(),
        automation_maker_left(),
    )
}
