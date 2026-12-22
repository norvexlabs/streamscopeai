-- The model's own id for the tool call an MCP request carries out, as the
-- client states it with the call. The model answer that asked for the call holds
-- the same id, so the two are joined on it instead of by their times.
-- NULL: the client states none, or the request is not a tool call.
--
-- It is the client's word: a reader trusts it only where an answer given to the
-- same user holds that id.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive nullable column on mcp_audit (001) — the previous release neither reads it nor names it in a write
ALTER TABLE mcp_audit ADD COLUMN tool_use_id TEXT;
