-- Whether a guardrail profile has the answers of MCP servers screened: a tool's
-- result, a prompt, a resource. Off for every profile that exists.
--
-- The previous release neither reads nor writes the column, and still fits the
-- database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on guardrail_policies (001) — the previous release neither reads it nor names it in a write
ALTER TABLE guardrail_policies
    ADD COLUMN scan_mcp_results BOOLEAN NOT NULL DEFAULT false;
