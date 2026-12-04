-- Whether the `ssai` CLI of the members of the workspaces on a Portal & clients
-- profile updates itself, unasked, whenever the gateway ships a newer one. On
-- for a member only when every workspace they act in is on a profile that
-- turns it on.
-- NOT NULL DEFAULT false: every profile, existing or new, leaves the update to
-- the developer until an administrator turns it on.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a constant default on client_access_portal (008) — the previous release neither reads it nor names it in a write
ALTER TABLE client_access_portal ADD COLUMN cli_auto_update BOOLEAN NOT NULL DEFAULT false;
