//! `POST /api/v2/edge/a2a-owner`: whose the tasks and contexts of an A2A agent are.
//!
//! Invariant to preserve: an id has one owner from its first claim on. A row is
//! inserted and never changes hands; two edges that claim one id at once both read the
//! row that was kept. Ids belong to the address a call goes to, which the edge names,
//! whichever registration it came through.

use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use streamscope_core::a2a::ownership::agent_key;
use streamscope_core::ids::{A2aAccount, WorkspaceId};
use streamscope_edge_api::a2a_owner::{OWNER_MAX_IDS, OWNER_REQUEST_MAX_BYTES, OwnedId, OwnedKind, OwnerRequest, OwnerResponse};

use crate::AdminState;
use crate::db::Db;
use crate::db::tenant::{Scoped, TenantId};
use crate::leader::LOCK_A2A_NAMED;
use crate::routes::{ApiError, ApiErrorCode, ApiErrorResponse};

#[utoipa::path(
    post,
    path = "/api/v2/edge/a2a-owner",
    request_body = streamscope_edge_api::a2a_owner::OwnerRequest,
    responses(
        (status = 200, description = "For each id, whether it is the caller's", body = streamscope_edge_api::a2a_owner::OwnerResponse),
        (status = 400, description = "Malformed request", body = ApiErrorResponse),
        (status = 401, description = "Missing or unknown edge token", body = ApiErrorResponse),
        (status = 404, description = "No such agent, so no one can say", body = ApiErrorResponse),
        (status = 413, description = "Request larger than the maximum", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = [])),
    tag = "Edge Nodes"
)]
pub(crate) async fn owner_handler(State(state): State<Arc<AdminState>>, request: axum::extract::Request) -> Response {
    let (node_id, body) = match super::auth::authenticated_body(request, &state.db, OWNER_REQUEST_MAX_BYTES).await {
        Ok(parts) => parts,
        Err(refused) => return refused,
    };
    let malformed = || ApiError::bad_request("Malformed owner request").into_response();
    let Ok(request) = serde_json::from_slice::<OwnerRequest>(&body) else { return malformed() };
    let Some(ids) = request.ids.iter().map(read).collect::<Option<Vec<Id>>>().filter(|ids| ids.len() <= OWNER_MAX_IDS)
    else {
        return malformed();
    };
    let Some(called) = hex::decode(&request.agent_key).ok().filter(|k| k.len() == 32) else { return malformed() };
    match owned(&state.db, &request, called, &ids).await {
        Ok(Some(owned)) => Json(OwnerResponse { owned }).into_response(),
        // The agent, or the organisation, was deleted since the edge read its
        // configuration. No answer: a message must not reach the agent.
        Ok(None) => ApiError::not_found("A2A agent not found", ApiErrorCode::A2aAgentNotFound).into_response(),
        Err(e) => {
            tracing::error!(%node_id, tenant_id = %request.tenant_id, "a2a owner: {e}");
            ApiError::internal("Failed to read whose the task is").into_response()
        }
    }
}

type Key = (&'static str, Vec<u8>);

struct Id {
    key: Key,
    claim: bool,
    named: bool,
}

fn read(id: &OwnedId) -> Option<Id> {
    let kind = match id.kind {
        OwnedKind::Task => TASK,
        OwnedKind::Context => CONTEXT,
    };
    let key = hex::decode(&id.id_key).ok().filter(|k| k.len() == 32)?;
    Some(Id { key: (kind, key), claim: id.claim, named: id.named })
}

const TASK: &str = "task";
const CONTEXT: &str = "context";

/// The caller, at one agent.
struct Caller {
    tenant_id: TenantId,
    agent_key: Vec<u8>,
    workspace_id: WorkspaceId,
    account_id: A2aAccount,
}

/// `None` when there is no such agent.
async fn owned(db: &Db, request: &OwnerRequest, called: Vec<u8>, ids: &[Id]) -> Result<Option<Vec<bool>>, sqlx::Error> {
    let tenant_id = TenantId::from_edge(request.tenant_id);
    let mut tx = db.begin_tenant(tenant_id).await?;
    let present: Option<i32> = sqlx::query_scalar("SELECT 1 FROM a2a_upstream_agents WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id.as_uuid())
        .bind(request.agent_id)
        .fetch_optional(&mut *tx)
        .await?;
    if present.is_none() {
        return Ok(None);
    }
    let (workspace_id, account_id) = (WorkspaceId::new(request.workspace_id), A2aAccount::new(request.account_id));
    let caller = Caller { tenant_id, agent_key: called, workspace_id, account_id };
    let mut mine = of_the_caller(&mut tx, &caller, &ids.iter().collect::<Vec<_>>()).await?;
    let (claimed, others): (Vec<&Id>, Vec<&Id>) =
        ids.iter().filter(|i| !mine.contains(&i.key)).partition(|i| i.claim);
    let named: Vec<&Id> = claimed.iter().copied().filter(|i| i.named).collect();
    if others.is_empty() && !claimed.is_empty() && !someone_elses(&mut tx, &caller, &named).await? {
        claim(&mut tx, &caller, &claimed).await?;
        // A statement of its own: it sees the row another transaction inserted
        // while the claim waited for it.
        let taken = of_the_caller(&mut tx, &caller, &claimed).await?;
        if !claimed.iter().all(|i| taken.contains(&i.key)) {
            // A task made in someone else's conversation is not the caller's either.
            tx.rollback().await?;
            return Ok(Some(answer(ids, &mine)));
        }
        mine.extend(taken);
    }
    if !mine.is_empty() {
        mark_used(&mut tx, &caller, &mine).await?;
    }
    tx.commit().await?;
    Ok(Some(answer(ids, &mine)))
}

fn answer(ids: &[Id], mine: &HashSet<Key>) -> Vec<bool> {
    ids.iter().map(|i| mine.contains(&i.key)).collect()
}

/// Each once, in one order whatever the caller's: two claims of the same ids never
/// wait for each other.
fn columns(ids: &[&Id]) -> (Vec<&'static str>, Vec<Vec<u8>>) {
    ids.iter().map(|i| i.key.clone()).collect::<std::collections::BTreeSet<Key>>().into_iter().unzip()
}

async fn claim(conn: &mut Scoped, caller: &Caller, ids: &[&Id]) -> Result<(), sqlx::Error> {
    let (kinds, keys) = columns(ids);
    sqlx::query(
        "INSERT INTO a2a_owned_ids (tenant_id, agent_key, kind, id_key, workspace_id, account_id) \
         SELECT $1, $2, u.kind, u.id_key, $3, $4 FROM unnest($5::text[], $6::bytea[]) AS u(kind, id_key) \
         ORDER BY u.kind, u.id_key \
         ON CONFLICT (tenant_id, kind, id_key, agent_key) DO NOTHING",
    )
    .bind(caller.tenant_id.as_uuid())
    .bind(&caller.agent_key)
    .bind(caller.workspace_id.uuid())
    .bind(caller.account_id.uuid())
    .bind(&kinds)
    .bind(&keys)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Whether another person has one of `ids` at any agent.
async fn someone_elses(conn: &mut Scoped, caller: &Caller, ids: &[&Id]) -> Result<bool, sqlx::Error> {
    if ids.is_empty() {
        return Ok(false);
    }
    let (kinds, keys) = columns(ids);
    // Two people who name one at once, at two addresses: the second waits, then finds it.
    for key in &keys {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(encode($2, 'hex')))")
            .bind(LOCK_A2A_NAMED)
            .bind(key)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM a2a_owned_ids o \
            JOIN unnest($4::text[], $5::bytea[]) AS u(kind, id_key) ON o.kind = u.kind AND o.id_key = u.id_key \
           WHERE o.tenant_id = $1 AND (o.workspace_id, o.account_id) <> ($2, $3))",
    )
    .bind(caller.tenant_id.as_uuid())
    .bind(caller.workspace_id.uuid())
    .bind(caller.account_id.uuid())
    .bind(&kinds)
    .bind(&keys)
    .fetch_one(&mut *conn)
    .await
}

/// Those of `ids` that are the caller's.
async fn of_the_caller(conn: &mut Scoped, caller: &Caller, ids: &[&Id]) -> Result<HashSet<Key>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Default::default());
    }
    let (kinds, keys) = columns(ids);
    let mine: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT o.kind, o.id_key FROM a2a_owned_ids o \
           JOIN unnest($5::text[], $6::bytea[]) AS u(kind, id_key) ON o.kind = u.kind AND o.id_key = u.id_key \
          WHERE o.tenant_id = $1 AND o.agent_key = $2 AND o.workspace_id = $3 AND o.account_id = $4",
    )
    .bind(caller.tenant_id.as_uuid())
    .bind(&caller.agent_key)
    .bind(caller.workspace_id.uuid())
    .bind(caller.account_id.uuid())
    .bind(&kinds)
    .bind(&keys)
    .fetch_all(&mut *conn)
    .await?;
    Ok(mine.into_iter().map(|(kind, k)| (if kind == TASK { TASK } else { CONTEXT }, k)).collect())
}

/// Mark what the caller owns as used, once a day. After the claim, which locks the
/// organisation: a delete of it takes these rows after it.
async fn mark_used(conn: &mut Scoped, caller: &Caller, mine: &HashSet<Key>) -> Result<(), sqlx::Error> {
    let (kinds, keys): (Vec<&str>, Vec<&[u8]>) = mine.iter().map(|(kind, k)| (*kind, k.as_slice())).unzip();
    // Left where another request is at it: it writes the same.
    sqlx::query(
        "UPDATE a2a_owned_ids SET last_used_at = NOW() WHERE (tenant_id, kind, id_key, agent_key) IN \
         (SELECT o.tenant_id, o.kind, o.id_key, o.agent_key FROM a2a_owned_ids o \
            JOIN unnest($3::text[], $4::bytea[]) AS u(kind, id_key) ON o.kind = u.kind AND o.id_key = u.id_key \
           WHERE o.tenant_id = $1 AND o.agent_key = $2 AND o.last_used_at < NOW() - INTERVAL '1 day' \
             FOR UPDATE OF o SKIP LOCKED)",
    )
    .bind(caller.tenant_id.as_uuid())
    .bind(&caller.agent_key)
    .bind(&kinds)
    .bind(&keys)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Forget what nobody used since `cutoff`: a task, and a context where no agent has the
/// address. One that an agent may still hold stays: free, it could be taken by another person.
pub(crate) async fn purge(
    conn: &mut Scoped,
    cutoff: chrono::DateTime<chrono::Utc>,
    batch: i64,
    pause: std::time::Duration,
) -> Result<(), sqlx::Error> {
    let agents: Vec<(String, serde_json::Value)> =
        sqlx::query_as("SELECT agent_url, agent_card FROM a2a_upstream_agents").fetch_all(&mut *conn).await?;
    let present: HashSet<Vec<u8>> = agents.iter().map(|(url, card)| agent_key(url, card).to_vec()).collect();
    for kind in [TASK, CONTEXT] {
        for agent in agents_of(&mut *conn, kind).await? {
            if kind == CONTEXT && present.contains(&agent) {
                continue;
            }
            loop {
                let deleted = sqlx::query(
                    "DELETE FROM a2a_owned_ids WHERE last_used_at < $3 AND (tenant_id, kind, id_key, agent_key) IN \
                     (SELECT tenant_id, kind, id_key, agent_key FROM a2a_owned_ids \
                       WHERE kind = $1 AND agent_key = $2 AND last_used_at < $3 LIMIT $4)",
                )
                .bind(kind)
                .bind(&agent)
                .bind(cutoff)
                .bind(batch.max(1))
                .execute(&mut *conn)
                .await?
                .rows_affected();
                if deleted < batch.max(1).unsigned_abs() {
                    break;
                }
                tokio::time::sleep(pause).await;
            }
        }
    }
    Ok(())
}

/// The agents that have ids of this kind, from one to the next through the index: their
/// rows are not read.
async fn agents_of(conn: &mut Scoped, kind: &str) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH RECURSIVE s AS ( \
            SELECT (SELECT agent_key FROM a2a_owned_ids WHERE kind = $1 ORDER BY tenant_id, kind, agent_key LIMIT 1) AS k \
            UNION ALL \
            SELECT (SELECT o.agent_key FROM a2a_owned_ids o WHERE o.kind = $1 AND o.agent_key > s.k \
                     ORDER BY o.tenant_id, o.kind, o.agent_key LIMIT 1) \
              FROM s WHERE s.k IS NOT NULL) \
         SELECT k FROM s WHERE k IS NOT NULL",
    )
    .bind(kind)
    .fetch_all(&mut *conn)
    .await
}
