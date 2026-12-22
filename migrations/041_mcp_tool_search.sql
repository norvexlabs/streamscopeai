-- One MCP connection per workspace that finds and calls tools, in place of the
-- list of every tool of every server.
--
--   workspace_mcp_access.mode     'all' = the workspace's clients get the server's
--                                 own connection and its whole tool list;
--                                 'search' = its tools are found and called
--                                 through the workspace's merged connection.
--   mcp_virtual_servers.workspace_id
--                                 set = this row IS that workspace's merged
--                                 connection: the gateway makes it and it has no
--                                 routes. What it reaches is read from the grants
--                                 above, never stored on it. NULL = a server an
--                                 administrator made.
--
-- The previous release neither reads nor writes the columns, and still fits the
-- database: it answers a merged connection as a server with no routes.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on workspace_mcp_access (001) — the previous release neither reads it nor names it in a write
ALTER TABLE workspace_mcp_access
    ADD COLUMN mode TEXT NOT NULL DEFAULT 'all' CHECK (mode IN ('all', 'search'));

-- migration-lint: allow cross_migration, an additive nullable column on mcp_virtual_servers (001) — the previous release neither reads it nor names it in a write
ALTER TABLE mcp_virtual_servers
    ADD COLUMN workspace_id UUID,
    ADD FOREIGN KEY (tenant_id, workspace_id) REFERENCES workspaces(tenant_id, id) ON DELETE CASCADE;

-- migration-lint: allow cross_migration, a partial unique index over a column this migration adds — no existing row is in it
CREATE UNIQUE INDEX mcp_virtual_servers_merged_unique
    ON mcp_virtual_servers (tenant_id, workspace_id) WHERE workspace_id IS NOT NULL;
