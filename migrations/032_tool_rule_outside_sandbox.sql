-- A tool rule may act only on a request sent from outside the sandbox.
--
--   tool_policy_rules.outside_sandbox_only  true = the rule is left out for a
--                                           request whose workspace did not ask
--                                           for a sandboxed run, or that came
--                                           from one. false = any request.
--
-- The previous release neither reads nor writes the column, and still fits the
-- database. It applies such a rule to every request: stricter, never looser.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on tool_policy_rules (001) — the previous release neither reads it nor names it in a write
ALTER TABLE tool_policy_rules
    ADD COLUMN outside_sandbox_only BOOLEAN NOT NULL DEFAULT false;
