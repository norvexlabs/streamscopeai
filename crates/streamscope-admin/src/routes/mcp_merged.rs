//! A workspace's merged MCP connection: one address whose `search` and `call`
//! reach the servers granted to it in `search` mode.
//!
//! It is a row of `mcp_virtual_servers` with `workspace_id` set, so a sign-in,
//! a token and its revocation work on it as on any server. The gateway makes
//! it; an administrator never edits, routes, grants or deletes it, so **every
//! query that lists or writes the servers of an administrator says
//! `workspace_id IS NULL`**.
//!
//! It is made with the first grant in `search` mode, with the workspace's grant
//! on it, and both stay: what it reaches is read from the grants on each
//! request, so an empty one reaches nothing, and no writer has to notice that
//! it removed the last.

use std::collections::HashMap;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use streamscope_core::ids::WorkspaceId;
use utoipa::ToSchema;
use uuid::Uuid;

use super::quickstart::McpServerSelection;
use super::{ApiError, ApiErrorCode, is_unique_violation};
use crate::db::tenant::{Scoped, TenantId};

/// How a workspace's clients reach a server granted to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum McpAccessMode {
    /// The server's own connection, listing every tool.
    #[default]
    All,
    /// The workspace's merged connection: tools are searched, then called.
    Search,
}

/// Put a granted server in `mode`, inside the caller's transaction, and answer
/// the mode it had. `None` when the workspace has no grant on the server: the
/// caller then commits nothing.
///
/// The server's row is locked first, as route and upstream writers do
/// ([`super::mcp_inputs::lock_and_check_route_binding`]): one of them and this
/// can then not each miss what the other is about to write.
pub(crate) async fn set_mode(
    tx: &mut Scoped,
    tenant_id: TenantId,
    workspace_id: WorkspaceId,
    server_id: Uuid,
    mode: McpAccessMode,
) -> Result<Option<McpAccessMode>, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("set mcp access mode: {e}");
        ApiError::internal("failed to change how the MCP server is reached")
    };
    let slug: Option<String> = sqlx::query_scalar(
        "SELECT slug FROM mcp_virtual_servers WHERE id = $1 AND workspace_id IS NULL FOR UPDATE",
    )
    .bind(server_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let Some(slug) = slug else { return Ok(None) };
    let before: Option<McpAccessMode> = sqlx::query_scalar(
        "SELECT mode FROM workspace_mcp_access WHERE workspace_id = $1 AND virtual_server_id = $2 FOR UPDATE",
    )
    .bind(workspace_id.uuid())
    .bind(server_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let Some(before) = before else { return Ok(None) };
    if mode == McpAccessMode::Search {
        super::mcp_inputs::check_search_bindings(tx, server_id, &slug).await?;
        ensure_connection(tx, tenant_id, workspace_id).await?;
    }
    sqlx::query("UPDATE workspace_mcp_access SET mode = $3 WHERE workspace_id = $1 AND virtual_server_id = $2")
        .bind(workspace_id.uuid())
        .bind(server_id)
        .bind(mode)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    Ok(Some(before))
}

/// A selected server the workspace reaches in `search` mode.
struct Searched {
    connection: Uuid,
    slug: String,
    oauth_enabled: bool,
}

/// A client's selection as the entries its config gets, with the selected
/// servers that are not in it as asked, each by id and slug.
#[derive(Default)]
pub(crate) struct Merged {
    pub entries: Vec<McpServerSelection>,
    /// Left out: a sign-in setup, and a server without OAuth sign-in, which the
    /// connection keeps from a signed-in client.
    pub not_signed_in: Vec<(Uuid, String)>,
    /// Selected off, and reached all the same: the entry is one for all, and on.
    pub on_with_others: Vec<(Uuid, String)>,
}

/// The ones the workspace reaches in `search` mode become one entry, the merged
/// connection, where the first of them stood. It is written on while any of
/// them is. `signs_in`: the client signs in by itself instead of using a key.
///
/// A server the workspace does not grant stays as it is, for the caller to refuse.
pub(crate) async fn merge_selection(
    tx: &mut Scoped,
    workspace_id: Uuid,
    selected: &[McpServerSelection],
    signs_in: bool,
) -> Result<Merged, ApiError> {
    let searched: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as(
        "SELECT a.virtual_server_id, m.id, s.slug, s.oauth_enabled FROM workspace_mcp_access a \
           JOIN mcp_virtual_servers s ON s.id = a.virtual_server_id AND s.enabled \
           JOIN mcp_virtual_servers m ON m.workspace_id = a.workspace_id \
          WHERE a.workspace_id = $1 AND a.mode = 'search'",
    )
    .bind(workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("read the servers reached by search: {e}");
        ApiError::internal("internal error")
    })?;
    let searched = searched
        .into_iter()
        .map(|(id, connection, slug, oauth_enabled)| (id, Searched { connection, slug, oauth_enabled }))
        .collect();
    Ok(merge(selected, &searched, signs_in))
}

/// [`merge_selection`] over the servers reached by search.
fn merge(selected: &[McpServerSelection], searched: &HashMap<Uuid, Searched>, signs_in: bool) -> Merged {
    let mut merged = Merged::default();
    let mut off: Vec<(Uuid, String)> = Vec::new();
    let mut at: Option<usize> = None;
    for s in selected {
        let Some(server) = searched.get(&s.virtual_server_id) else {
            merged.entries.push(s.clone());
            continue;
        };
        let named = (s.virtual_server_id, server.slug.clone());
        if signs_in && !server.oauth_enabled {
            merged.not_signed_in.push(named);
            continue;
        }
        if !s.enabled {
            off.push(named);
        }
        match at {
            Some(i) => merged.entries[i].enabled |= s.enabled,
            None => {
                at = Some(merged.entries.len());
                merged.entries.push(McpServerSelection { virtual_server_id: server.connection, enabled: s.enabled });
            }
        }
    }
    if at.is_some_and(|i| merged.entries[i].enabled) {
        merged.on_with_others = off;
    }
    merged
}

/// The names of the servers a sign-in on `workspace_id`'s merged connection
/// reaches now, for the person approving it.
pub(crate) async fn sign_in_servers(conn: &mut Scoped, workspace_id: Uuid) -> Result<Vec<String>, ApiError> {
    sqlx::query_scalar(
        "SELECT s.name FROM workspace_mcp_access a \
           JOIN mcp_virtual_servers s ON s.id = a.virtual_server_id \
          WHERE a.workspace_id = $1 AND a.mode = 'search' \
            AND s.workspace_id IS NULL AND s.enabled AND s.oauth_enabled \
          ORDER BY s.name",
    )
    .bind(workspace_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("read a merged connection's servers: {e}");
        ApiError::internal("failed to read the connection's MCP servers")
    })
}

/// The workspace's merged connection and its grant on it, made when missing.
async fn ensure_connection(tx: &mut Scoped, tenant_id: TenantId, workspace_id: WorkspaceId) -> Result<(), ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("make merged mcp connection: {e}");
        ApiError::internal("failed to make the workspace's merged MCP connection")
    };
    let name: String = sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
        .bind(workspace_id.uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?
        .ok_or_else(|| ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound))?;
    sqlx::query(
        "INSERT INTO mcp_virtual_servers (tenant_id, workspace_id, slug, name, enabled, oauth_enabled) \
         VALUES ($1, $2, $3, $4, true, true) \
         ON CONFLICT (tenant_id, workspace_id) WHERE workspace_id IS NOT NULL DO NOTHING",
    )
    .bind(tenant_id.as_uuid())
    .bind(workspace_id.uuid())
    .bind(connection_slug(&name))
    .bind(format!("{name}: tools"))
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        // The random part met one in use, in this tenant or another: once in
        // millions, and the next try draws again.
        if is_unique_violation(&e) {
            return ApiError::conflict("the connection's address is taken, try again", ApiErrorCode::McpVirtualServerSlugTaken);
        }
        failed(e)
    })?;
    sqlx::query(
        "INSERT INTO workspace_mcp_access (workspace_id, virtual_server_id, tenant_id) \
         SELECT $1, id, tenant_id FROM mcp_virtual_servers WHERE workspace_id = $1 \
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id.uuid())
    .execute(&mut *tx)
    .await
    .map_err(failed)?;
    Ok(())
}

/// `<workspace>-tools-<random>`, within what a server's address allows (31
/// characters, a letter first). It names the workspace as it was called then:
/// a client keeps the address, so a later rename does not change it. The random
/// part is needed because the address is unique across tenants.
fn connection_slug(workspace: &str) -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut rng = rand::rng();
    let random: String = (0..6).map(|_| char::from(LETTERS[rng.random_range(0..LETTERS.len())])).collect();
    let name: String = crate::service_account::slugify(workspace)
        .trim_start_matches(|c: char| !c.is_ascii_lowercase())
        .chars()
        .take(18)
        .collect();
    let name = name.trim_end_matches('-');
    if name.is_empty() { format!("tools-{random}") } else { format!("{name}-tools-{random}") }
}

#[cfg(test)]
mod tests {
    use super::{McpServerSelection, Merged, Searched, connection_slug, merge};
    use uuid::Uuid;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn pick(n: u128, enabled: bool) -> McpServerSelection {
        McpServerSelection { virtual_server_id: id(n), enabled }
    }

    /// Servers 2 (OAuth on) and 3 (off) are reached by search, on connection 9.
    fn merged(selected: &[McpServerSelection], signs_in: bool) -> Merged {
        let on = |slug: &str, oauth_enabled| Searched { connection: id(9), slug: slug.into(), oauth_enabled };
        merge(selected, &[(id(2), on("two", true)), (id(3), on("three", false))].into(), signs_in)
    }

    fn entries(m: &Merged) -> Vec<(Uuid, bool)> {
        m.entries.iter().map(|s| (s.virtual_server_id, s.enabled)).collect()
    }

    #[test]
    fn the_servers_reached_by_search_become_one_entry() {
        let some_on = merged(&[pick(1, true), pick(2, false), pick(4, false), pick(3, true)], false);
        assert_eq!(entries(&some_on), [(id(1), true), (id(9), true), (id(4), false)]);
        // The one selected off is reached with the others, and is named.
        assert_eq!(some_on.on_with_others, [(id(2), "two".to_string())]);
        assert!(some_on.not_signed_in.is_empty());
        let all_off = merged(&[pick(2, false), pick(3, false)], false);
        assert_eq!(entries(&all_off), [(id(9), false)]);
        assert!(all_off.on_with_others.is_empty());
    }

    #[test]
    fn a_sign_in_setup_leaves_out_the_servers_its_sign_in_does_not_reach() {
        let both = merged(&[pick(2, true), pick(3, true)], true);
        assert_eq!(entries(&both), [(id(9), true)]);
        assert_eq!(both.not_signed_in, [(id(3), "three".to_string())]);
        // None left: no entry for a connection that would refuse the sign-in.
        let none = merged(&[pick(3, true)], true);
        assert!(none.entries.is_empty() && none.not_signed_in.len() == 1);
    }

    #[test]
    fn a_connections_address_is_a_valid_one_for_any_workspace_name() {
        for (name, start) in [
            ("Engineering", "engineering-tools-"),
            ("R&D / Paris", "r-d-paris-tools-"),
            ("2026 interns", "interns-tools-"),
            ("a name with exactly many words", "a-name-with-exactl-tools-"),
            ("a name with a long-word", "a-name-with-a-long-tools-"),
            ("設計", "tools-"),
            ("", "tools-"),
        ] {
            let slug = connection_slug(name);
            assert!(slug.starts_with(start), "{name}: {slug}");
            assert!(crate::routes::mcp::is_valid_slug(&slug), "{name}: {slug}");
        }
        assert_ne!(connection_slug("x"), connection_slug("x"));
    }
}
