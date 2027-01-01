//! The change of `ENCRYPTION_KEY`: every stored value sealed with the key that
//! only opens is sealed again with the active one ([`WorkerLock::Reseal`]).
//!
//! Invariant: a value is replaced only while it is still the one that was read
//! (the `UPDATE` compares it), so an edit or a renewed token written meanwhile
//! wins, and two leaders for a moment do no harm. A value neither key opens was
//! unreadable before: it is counted and left as it is.
//!
//! Only a process that is past the swap writes ([`Step::Swapped`]). During a rolling
//! restart one from before it is still there: to it the new key is the other one,
//! and sealing again with its own would bring the old key back.
//!
//! It repeats until the previous key is gone: a process from before the swap still
//! seals with it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use streamscope_core::crypto::{ring, Ring, Standing, Step};
use streamscope_core::secret_store::reference::Stored;
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

use crate::db::tenant::{for_each_tenant, TenantConn};
use crate::db::Db;
use crate::leader::{self, WorkerLock};

/// Between two passes while a rotation is under way.
const INTERVAL: Duration = Duration::from_secs(20);
/// Rows read at a time.
const PAGE: i64 = 500;

/// How a column holds what is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    /// The text's bytes, in a `BYTEA`.
    Bytes,
    /// A JSON string.
    JsonText,
    /// A JSON object whose every value is sealed.
    Map,
}

/// A column that holds sealed values.
#[derive(Debug)]
struct Sealed {
    table: &'static str,
    column: &'static str,
    shape: Shape,
    /// With `tenant_id`, the row's key, and its type.
    key: &'static str,
    key_type: &'static str,
    /// Which rows, where the table holds others.
    only: &'static str,
}

const fn column(table: &'static str, column: &'static str, shape: Shape) -> Sealed {
    Sealed { table, column, shape, key: "id", key_type: "uuid", only: "" }
}

/// Every place a sealed value is stored. **A new one is added here**, or a change
/// of the key loses it (`every_sealed_column_of_the_schema_is_sealed_again`).
const SEALED: &[Sealed] = &[
    column("upstream_servers", "encrypted_key", Shape::Text),
    Sealed { key: "tenant_id", ..column("tenant_auth_configs", "encrypted_oidc_client_secret", Shape::Text) },
    column("mcp_upstream_servers", "encrypted_credential", Shape::Bytes),
    column("mcp_upstream_servers", "encrypted_oauth_client_secret", Shape::Bytes),
    column("mcp_virtual_servers", "sampling_credential", Shape::Bytes),
    column("mcp_upstream_servers", "encrypted_admin_inputs", Shape::Map),
    column("mcp_user_credentials", "encrypted_access_token", Shape::Bytes),
    column("mcp_user_credentials", "encrypted_refresh_token", Shape::Bytes),
    column("mcp_user_inputs", "encrypted_values", Shape::Map),
    column("a2a_upstream_agents", "encrypted_credential", Shape::Bytes),
    column("export_destinations", "encrypted_headers", Shape::Text),
    column("export_destinations", "encrypted_pseudonym_key", Shape::Text),
    column("detectors", "encrypted_credential", Shape::Text),
    column("notification_channels", "encrypted_url", Shape::Text),
    column("notification_channels", "encrypted_signing_secret", Shape::Text),
    Sealed {
        key: "key",
        key_type: "text",
        only: "AND key IN ('agent_api_key', 'inline_ai_api_key')",
        ..column("system_settings", "value", Shape::JsonText)
    },
];

impl Sealed {
    /// The next page of rows after the key `$2`: the key and the value, as text. The
    /// order names the table: alone, `id` would be the text of the first column.
    fn read_sql(&self) -> String {
        let Self { table, column, key, key_type, only, .. } = self;
        let value = match self.shape {
            Shape::Text => column.to_string(),
            Shape::Bytes => format!("convert_from({column}, 'UTF8')"),
            Shape::JsonText => format!("{column} #>> '{{}}'"),
            Shape::Map => format!("{column}::text"),
        };
        format!(
            "SELECT {key}::text, {value} FROM {table} \
             WHERE tenant_id = $1 AND ($2::text IS NULL OR {key} > $2::{key_type}) AND {column} IS NOT NULL {only} \
             ORDER BY {table}.{key} LIMIT {PAGE}"
        )
    }

    /// Write `$3` where the row `$2` still holds `$4`.
    fn write_sql(&self) -> String {
        let Self { table, column, key, key_type, .. } = self;
        let stored = |bind: &'static str| match self.shape {
            Shape::Text => format!("{bind}::text"),
            Shape::Bytes => format!("convert_to({bind}::text, 'UTF8')"),
            Shape::JsonText => format!("to_jsonb({bind}::text)"),
            Shape::Map => format!("{bind}::jsonb"),
        };
        format!(
            "UPDATE {table} SET {column} = {} WHERE tenant_id = $1 AND {key} = $2::{key_type} AND {column} = {}",
            stored("$3"),
            stored("$4"),
        )
    }
}

/// How many stored values stand where.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct Tally {
    /// Sealed with the newest key: the next one while a change is staged.
    pub current: u64,
    /// Sealed with the key that the change removes: they are lost without it.
    pub left: u64,
    /// Neither key opens them. They were unreadable before; give them again.
    pub unreadable: u64,
}

/// What a stored value becomes, and how many sealed values it holds of each kind.
/// `None`: there is nothing to write, which before the swap is always so.
fn resealed(ring: &Ring, shape: Shape, stored: &str) -> Result<(Option<String>, Tally), String> {
    let mut tally = Tally::default();
    let mut one = |sealed: &str| -> Result<Option<String>, String> {
        match ring.standing(sealed) {
            // A setting that was never given.
            _ if sealed.is_empty() => {}
            // A secret that stays in its store: nothing is sealed here.
            _ if matches!(Stored::parse(sealed), Ok(Stored::Reference(_))) => {}
            Standing::Active if ring.step() == Some(Step::Staged) => tally.left += 1,
            Standing::Secondary(_) if ring.step() == Some(Step::Staged) => tally.current += 1,
            Standing::Active => tally.current += 1,
            Standing::Unreadable => tally.unreadable += 1,
            Standing::Secondary(plaintext) => {
                tally.left += 1;
                return ring.seal(&plaintext).map(Some);
            }
        }
        Ok(None)
    };
    if shape != Shape::Map {
        let new = one(stored)?;
        return Ok((new, tally));
    }
    let mut map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(stored).map_err(|e| e.to_string())?;
    let mut changed = false;
    for value in map.values_mut() {
        if let Some(new) = value.as_str().map(&mut one).transpose()?.flatten() {
            *value = new.into();
            changed = true;
        }
    }
    let new = changed.then(|| serde_json::Value::Object(map).to_string());
    Ok((new, tally))
}

/// What a pass is for.
#[derive(Clone, Copy)]
enum Pass<'a> {
    Count,
    /// Seal again what the previous key sealed, until the process stops.
    Reseal(&'a CancellationToken),
}

/// Read one organisation's sealed values and, with [`Pass::Reseal`], seal again
/// what the previous key sealed.
async fn tenant_pass(db: &mut TenantConn, ring: &Ring, what: Pass<'_>) -> anyhow::Result<Tally> {
    let tenant = db.tenant_id();
    let mut total = Tally::default();
    for place in SEALED {
        let (read, update) = (place.read_sql(), place.write_sql());
        let mut after: Option<String> = None;
        loop {
            if let Pass::Reseal(stop) = what && stop.is_cancelled() {
                return Ok(total);
            }
            let rows: Vec<(String, String)> =
                sqlx::query_as(sqlx::AssertSqlSafe(read.as_str())).bind(tenant.as_uuid()).bind(&after).fetch_all(db.conn()).await?;
            let full = rows.len() as i64 == PAGE;
            for (key, stored) in &rows {
                let (new, mut tally) = resealed(ring, place.shape, stored)
                    .map_err(|e| anyhow::anyhow!("{}.{}: {e}", place.table, place.column))?;
                if let Some(new) = new.filter(|_| matches!(what, Pass::Reseal(_))) {
                    let written = sqlx::query(sqlx::AssertSqlSafe(update.as_str()))
                        .bind(tenant.as_uuid())
                        .bind(key)
                        .bind(new)
                        .bind(stored)
                        .execute(db.conn())
                        .await?
                        .rows_affected();
                    // Changed meanwhile: the next pass reads what it became.
                    if written > 0 {
                        tally.current += std::mem::take(&mut tally.left);
                    }
                }
                total.current += tally.current;
                total.left += tally.left;
                total.unreadable += tally.unreadable;
            }
            after = rows.into_iter().next_back().map(|(key, _)| key);
            if !full {
                break;
            }
        }
    }
    Ok(total)
}

/// Every organisation's values, and whether each could be read.
async fn pass(pool: &Db, ring: &'static Ring, what: Pass<'_>) -> Result<(Tally, bool), sqlx::Error> {
    let total = Arc::new(Mutex::new(Tally::default()));
    let failed = for_each_tenant(pool, |mut db| {
        let total = total.clone();
        async move {
            let one = tenant_pass(&mut db, ring, what).await?;
            let mut total = total.lock().unwrap_or_else(|e| e.into_inner());
            total.current += one.current;
            total.left += one.left;
            total.unreadable += one.unreadable;
            Ok(())
        }
    })
    .await?;
    let total = *total.lock().unwrap_or_else(|e| e.into_inner());
    Ok((total, failed == 0))
}

/// Where the stored values stand now, read from the database. `None` when one
/// organisation's could not be read: a number that leaves some out would say
/// that the old key can go.
pub async fn standing(pool: &Db, ring: &'static Ring) -> Result<Option<Tally>, sqlx::Error> {
    pass(pool, ring, Pass::Count).await.map(|(tally, complete)| complete.then_some(tally))
}

/// Give each destination from before the column the pseudonym key it had, which
/// was derived from the key before the change.
async fn fill_pseudonym_keys(pool: &Db, ring: &'static Ring) -> Result<bool, sqlx::Error> {
    let failed = for_each_tenant(pool, |mut db| async move {
        let tenant = db.tenant_id();
        let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM export_destinations WHERE tenant_id = $1 AND encrypted_pseudonym_key IS NULL",
        )
        .bind(tenant.as_uuid())
        .fetch_all(db.conn())
        .await?;
        for id in ids {
            let sealed = crate::export::build::sealed_first_pseudonym_key(ring, id).map_err(anyhow::Error::msg)?;
            sqlx::query(
                "UPDATE export_destinations SET encrypted_pseudonym_key = $3 \
                 WHERE tenant_id = $1 AND id = $2 AND encrypted_pseudonym_key IS NULL",
            )
            .bind(tenant.as_uuid())
            .bind(id)
            .bind(sealed)
            .execute(db.conn())
            .await?;
        }
        Ok(())
    })
    .await?;
    Ok(failed == 0)
}

/// Fill the pseudonym keys once, then seal again for as long as there is a
/// previous key. Without one it ends after the first part.
pub async fn run(pool: Db, stop: CancellationToken) {
    let Some(ring) = ring() else { return };
    let swapped = ring.step() == Some(Step::Swapped);
    let mut filled = false;
    let mut last = None;
    loop {
        if let Some(lock) = leader::try_acquire_leader(&pool, WorkerLock::Reseal).await {
            if !filled {
                filled = fill_pseudonym_keys(&pool, ring).await.unwrap_or_else(|e| {
                    tracing::error!("encryption key: the pseudonym keys: {e}");
                    false
                });
            }
            let mut succeeded = filled;
            if swapped {
                match pass(&pool, ring, Pass::Reseal(&stop)).await {
                    // It ended early: its numbers say nothing.
                    Ok(_) if stop.is_cancelled() => {}
                    Ok((tally, complete)) => {
                        succeeded &= complete;
                        if last != Some(tally) {
                            tracing::info!(current = tally.current, left = tally.left, unreadable = tally.unreadable, complete, "encryption key: stored values");
                        }
                        last = Some(tally);
                    }
                    Err(e) => {
                        succeeded = false;
                        tracing::error!("encryption key: seal again: {e}");
                    }
                }
            }
            leader::release_leader(lock, succeeded).await;
        }
        if filled && !swapped {
            return;
        }
        // A worker that has a cadence and stops is reported as failing: without a
        // previous key this one ends.
        if swapped {
            leader::WORKER_METRICS.set_interval(WorkerLock::Reseal, INTERVAL);
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Ring = Ring::for_test([1; 32]);
    const RING: Ring = Ring::for_test_swapped([2; 32], [1; 32]);
    const NEW: Ring = Ring::for_test([2; 32]);

    /// Every column of the migrations whose name says that it holds a sealed value
    /// is in the list, and the list names no other.
    #[test]
    fn every_sealed_column_of_the_schema_is_sealed_again() {
        let mut found = std::collections::BTreeSet::new();
        for migration in sqlx::migrate!("../../migrations").iter() {
            let mut table = "";
            for line in migration.sql.as_str().lines().map(str::trim).filter(|l| !l.starts_with("--")) {
                for head in ["CREATE TABLE IF NOT EXISTS ", "CREATE TABLE ", "ALTER TABLE "] {
                    if let Some(rest) = line.strip_prefix(head) {
                        table = rest.split([' ', '(']).next().unwrap_or("");
                        break;
                    }
                }
                let definition = line.split_once("ADD COLUMN ").map_or(line, |(_, rest)| rest);
                let mut words = definition.trim_start_matches("IF NOT EXISTS ").split_whitespace();
                let (Some(column), Some(kind)) = (words.next(), words.next()) else { continue };
                let sealed = column.starts_with("encrypted_") || column.ends_with("_credential");
                if sealed && ["TEXT", "BYTEA", "JSONB"].contains(&kind.trim_end_matches([',', ';'])) {
                    found.insert((table.to_string(), column.to_string()));
                }
            }
        }
        let listed: std::collections::BTreeSet<_> = SEALED
            .iter()
            .filter(|place| place.table != "system_settings")
            .map(|place| (place.table.to_string(), place.column.to_string()))
            .collect();
        assert_eq!(found, listed);
    }

    /// What an administrator or a gateway wrote after the read is never replaced.
    #[test]
    fn a_write_compares_the_whole_value_that_was_read() {
        for place in SEALED {
            let sql = place.write_sql();
            let (_, conditions) = sql.split_once(" WHERE ").unwrap();
            assert!(conditions.starts_with("tenant_id = $1 AND "), "{sql}");
            let compared = conditions.rsplit(" AND ").next().unwrap();
            assert!(compared.starts_with(&format!("{} = ", place.column)) && compared.contains("$4"), "{sql}");
        }
    }

    #[test]
    fn only_what_the_other_key_sealed_is_sealed_again() {
        let (new, tally) = resealed(&RING, Shape::Text, &OLD.seal("sk").unwrap()).unwrap();
        assert_eq!(NEW.open(&new.unwrap()).as_deref(), Ok("sk"));
        assert_eq!(tally, Tally { left: 1, ..Tally::default() });

        let current = NEW.seal("sk").unwrap();
        assert_eq!(resealed(&RING, Shape::Text, &current).unwrap(), (None, Tally { current: 1, ..Tally::default() }));
        let foreign = Ring::for_test([3; 32]).seal("sk").unwrap();
        assert_eq!(resealed(&RING, Shape::Bytes, &foreign).unwrap(), (None, Tally { unreadable: 1, ..Tally::default() }));
        assert_eq!(resealed(&RING, Shape::JsonText, "").unwrap(), (None, Tally::default()));
    }

    /// A process from before the swap, still there during a rolling restart, writes
    /// nothing: what the others sealed again would go back under the old key. And
    /// it counts what still needs that key as they do.
    #[test]
    fn before_the_swap_nothing_is_written_and_everything_is_left() {
        let staged = Ring::for_test_staged([1; 32], [2; 32]);
        let (old, new) = (OLD.seal("a").unwrap(), NEW.seal("b").unwrap());
        for (value, tally) in [
            (&old, Tally { left: 1, ..Tally::default() }),
            (&new, Tally { current: 1, ..Tally::default() }),
        ] {
            assert_eq!(resealed(&staged, Shape::Text, value).unwrap(), (None, tally));
            assert_eq!(resealed(&RING, Shape::Text, value).unwrap().1, tally);
        }
        let map = serde_json::json!({ "A": old, "B": new }).to_string();
        assert_eq!(
            resealed(&staged, Shape::Map, &map).unwrap(),
            (None, Tally { current: 1, left: 1, unreadable: 0 })
        );
    }

    #[test]
    fn a_map_keeps_what_needs_nothing_and_what_cannot_be_read() {
        let (current, foreign) = (NEW.seal("b").unwrap(), Ring::for_test([3; 32]).seal("c").unwrap());
        let stored = serde_json::json!({ "A": OLD.seal("a").unwrap(), "B": current, "C": foreign }).to_string();
        let (new, tally) = resealed(&RING, Shape::Map, &stored).unwrap();
        assert_eq!(tally, Tally { current: 1, left: 1, unreadable: 1 });
        let new: std::collections::HashMap<String, String> = serde_json::from_str(&new.unwrap()).unwrap();
        assert_eq!(NEW.open(&new["A"]).as_deref(), Ok("a"));
        assert_eq!((&new["B"], &new["C"]), (&current, &foreign));
        assert_eq!(resealed(&RING, Shape::Map, "{}").unwrap(), (None, Tally::default()));
        assert!(resealed(&RING, Shape::Map, "[]").is_err());
    }
}
