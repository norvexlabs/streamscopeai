-- Whether the members of the workspaces on a Portal & clients profile may
-- export their sessions from the portal. Allowed for a member only when every
-- workspace they act in is on a profile that allows it.
-- NOT NULL DEFAULT false: every profile, existing or new, refuses it until an
-- administrator allows it.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a constant default on client_access_portal (008) — the previous release neither reads it nor names it in a write, and offers no session export
ALTER TABLE client_access_portal ADD COLUMN allow_session_export BOOLEAN NOT NULL DEFAULT false;
