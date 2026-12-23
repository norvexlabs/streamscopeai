-- Programs that call MCP tools, on a workspace's merged connection.
--
--   workspaces.mcp_run_code       true = the connection also offers `run_code`:
--                                 a model writes a program that calls the
--                                 connection's tools. Off for every workspace
--                                 that exists.
--   mcp_audit.program_request_id  set = the call was made by a program: the
--                                 request that ran it. Always in the same
--                                 workspace, by the same person.
--
-- The previous release neither reads nor writes the columns, and still fits the
-- database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on workspaces (001) — the previous release neither reads it nor names it in a write
ALTER TABLE workspaces
    ADD COLUMN mcp_run_code BOOLEAN NOT NULL DEFAULT false;

-- migration-lint: allow cross_migration, an additive nullable column on mcp_audit (001) — the previous release neither reads it nor names it in a write
ALTER TABLE mcp_audit
    ADD COLUMN program_request_id UUID;
