-- When the engine behind an endpoint became the one it is now, as far as the
-- gateway is told: stamped when the endpoint's URL changes and by the
-- server's Relearn action. What was learned about an engine before its stamp
-- — a gateway's learned in-flight limit, the queueing peak the engine probe
-- and the server dashboard read — is about another engine and is not used.
-- The load history itself is kept. NULL = never stamped.
--
-- The previous release neither reads nor writes the column, and still fits
-- the database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive nullable column on upstream_server_endpoints (001) — the previous release neither reads it nor names it in a write
ALTER TABLE upstream_server_endpoints
    ADD COLUMN engine_since TIMESTAMPTZ;
