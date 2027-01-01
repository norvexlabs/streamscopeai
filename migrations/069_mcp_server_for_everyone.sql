-- An MCP server of the gateway that a workspace gives to everyone: `ssai provision` and
-- `ssai sync` write it in each tool that can use one, and ask nobody. The previous
-- release neither reads nor writes the column.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on workspace_mcp_access (001) — the previous release neither reads it nor names it in a write
ALTER TABLE workspace_mcp_access
    ADD COLUMN installed BOOLEAN NOT NULL DEFAULT false;
