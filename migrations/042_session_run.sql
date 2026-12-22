-- The run of `ssai run` a session's latest turn was sent from, on the session
-- itself: what the Sessions list groups by.
--
--   sessions.run_id           the run; NULL when the latest turn was sent
--                             outside one. It follows the latest LLM turn, as
--                             `model_used` does; a session with no turn follows
--                             its latest call. A run is a person and a run id:
--                             the id is the developer's `ssai`'s own choice.
--   sessions.run_attestation  the sandbox that run stated, as
--                             `gateway_audit.attestation` stores it.
--
-- No backfill: a session no turn has landed on since is listed by itself.
--
-- The previous release neither reads nor writes the columns, and still fits the
-- database. A turn it lands leaves them as they were.

-- Metadata-only changes, but they need the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on sessions (001) — the previous release neither reads them nor names them in a write
ALTER TABLE sessions
    ADD COLUMN run_id          UUID,
    ADD COLUMN run_attestation JSONB;

-- A run's sessions, the newest first: which of them stands for the run in the
-- list, and what the run adds up to. Partial, so the build writes no entry.
-- migration-lint: allow cross_migration, a new partial index on sessions (001) over a column the previous release never writes
CREATE INDEX idx_sessions_run ON sessions (tenant_id, user_id, run_id, updated_at DESC)
    WHERE run_id IS NOT NULL;

-- Whether a run has a conversation: asked for each of its sessions with no
-- turn. By itself, so a run of nothing but calls answers at once and not by
-- reading every one of them for each.
-- migration-lint: allow cross_migration, a new partial index on sessions (001) over a column the previous release never writes
CREATE INDEX idx_sessions_run_turns ON sessions (tenant_id, user_id, run_id, updated_at DESC)
    WHERE run_id IS NOT NULL AND turn_count > 0;
