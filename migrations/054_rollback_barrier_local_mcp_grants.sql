-- A workspace's local MCP servers are the ones its Skills & local MCP profile
-- approves (053). The grants of 007 are dropped with their rows, not carried over.
--
-- A rollback barrier: the previous release reads this table for every Quickstart and
-- every `ssai provision`, so it cannot run on this schema. The way back is the backup
-- taken before the upgrade.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow drop_table, replaced by skills_mcp_servers (053) and read by no code of this release
DROP TABLE workspace_mcp_local_access;
