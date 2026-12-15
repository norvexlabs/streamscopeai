-- An upstream server may be carried by the `chatgpt_codex` transport: the
-- ChatGPT backend a client signs in to with its own ChatGPT account, held only
-- by a pass-through (no stored credential). The closed `transport` set widens
-- by that one value.
--
-- The previous release never writes `chatgpt_codex` and still fits the wider
-- set. After a rollback it reads a row holding it as `default` (an unknown
-- transport name falls back, with a warning): the server's URL is then joined
-- as an ordinary endpoint on the same ChatGPT host, which answers 404 — no
-- request reaches another host, and the row is kept for the roll forward. Not
-- a rollback barrier.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- One statement: no moment without a CHECK. NOT VALID skips the scan of the
-- existing rows, every one of which the narrower CHECK held to a subset of
-- this set; every new or updated row is checked.
-- migration-lint: allow cross_migration, widening the transport CHECK of upstream_servers (001) — the previous release writes only values the new set holds, and reads the new one as default (not a rollback barrier)
ALTER TABLE upstream_servers
    DROP CONSTRAINT upstream_servers_transport_check,
    ADD CONSTRAINT upstream_servers_transport_check
        CHECK (transport IN ('default', 'azure_openai', 'azure_openai_entra',
                             'aws_bedrock', 'google_vertex', 'chatgpt_codex')) NOT VALID;
