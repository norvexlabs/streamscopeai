-- What a workspace's LLM requests over a rate limit do.
--
--   workspaces.use_spare_capacity  true = a request over its requests or tokens
--                                  per minute is served when its model's server
--                                  is managed by the gateway and has capacity
--                                  nobody within their limit wants; false = it
--                                  is refused.
--
-- The previous release neither reads nor writes the column, and still fits the
-- database. It refuses every request over a limit: stricter, never looser.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on workspaces (001) — the previous release neither reads it nor names it in a write
ALTER TABLE workspaces
    ADD COLUMN use_spare_capacity BOOLEAN NOT NULL DEFAULT false;
