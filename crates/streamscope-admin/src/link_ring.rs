//! The check every writer of a link between two sessions makes first: that the
//! link closes no ring.
//!
//! A session is linked to at most one other (the one-link index), so its links
//! up form one chain: a sub-agent to its parent, a continuation to what it
//! continues. In a ring every session has a parent on the list, and the list
//! that folds sub-agents under their parents shows none of them.

use sqlx::Postgres;
use sqlx::postgres::PgArguments;
use sqlx::query::QueryScalar;
use uuid::Uuid;

use crate::db::tenant::TenantId;

/// How many links up are followed. A longer chain is not read to its end, so
/// what it leads to is unknown and the link is refused: a missed link is
/// acceptable, a ring is not. Far above a run's depth or a conversation's
/// compactions.
const MAX_HOPS: i32 = 256;

/// `$1` tenant, `$2` the session the link would name, `$3` the session it would
/// link, `$4` [`MAX_HOPS`]. One row a hop, each hop two index probes; the walk
/// ends at the linked session, so a ring through it is not walked twice, and at
/// the bound in one stored before this check. Every hop binds the tenant: the
/// ingest's role reads every tenant's rows.
const CLOSES_A_RING_SQL: &str = "WITH RECURSIVE up (session_id, hops) AS ( \
         SELECT $2::uuid, 0 \
         UNION ALL \
         SELECT other.session_id, up.hops + 1 \
           FROM up \
           JOIN cross_session_relation_members own ON own.tenant_id = $1 AND own.session_id = up.session_id \
                AND own.role IN ('child', 'successor') \
           JOIN cross_session_relation_members other ON other.tenant_id = $1 AND other.relation_id = own.relation_id \
                AND other.role IN ('parent', 'predecessor') \
          WHERE up.session_id <> $3 AND up.hops < $4) \
     SELECT EXISTS (SELECT 1 FROM up WHERE session_id = $3 OR hops >= $4)";

/// A link to write between two sessions.
#[derive(Debug, Clone, Copy)]
pub struct Link {
    /// The one that gets the link up: a child, or a successor.
    pub linked: Uuid,
    /// The one it is linked to: its parent, or its predecessor.
    pub to: Uuid,
}

/// Whether writing `link` would close a ring: `to` is `linked`, or its own links
/// up lead there, or go on past [`MAX_HOPS`]. The query, for the
/// writer to run on its own connection, in the transaction that writes the link.
/// It answers for the links committed when it runs; what keeps the answer true
/// until the link is written is the writer's to say.
pub fn closes_a_ring(tenant: TenantId, link: Link) -> QueryScalar<'static, Postgres, bool, PgArguments> {
    sqlx::query_scalar(CLOSES_A_RING_SQL).bind(tenant.as_uuid()).bind(link.to).bind(link.linked).bind(MAX_HOPS)
}
