-- Whether a Portal & clients profile hides the activity explorer from the
-- members of the workspaces on it, as `hide_sessions` and `hide_requests` hide
-- their pages: for a member only when every workspace they act in hides it.
-- NOT NULL DEFAULT false: shown, on every profile, until an administrator hides
-- it. A member who does not see the Sessions or the Requests page does not see
-- it either, whatever this says.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a constant default on client_access_portal (008) — the previous release neither reads it nor names it in a write
ALTER TABLE client_access_portal ADD COLUMN hide_activity BOOLEAN NOT NULL DEFAULT false;
