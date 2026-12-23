-- The conversation a failed model request belongs to, on a row that records no
-- turn of it (a limit or a budget refused it, no provider could be reached): the
-- session id its next turn, or the same request sent again, has in
-- `conversation_turns`. It tells a failure the client got past from one that
-- ended the work.
-- NULL: the request was served, or its turn is recorded and names the session,
-- or it was refused unread.
--
-- No foreign key: the session has a row only once one of its turns is served.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive nullable column on llm_audit (001) — the previous release neither reads it nor names it in a write
ALTER TABLE llm_audit ADD COLUMN conversation_id UUID;
