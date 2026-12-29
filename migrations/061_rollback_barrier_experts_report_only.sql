-- An expert reports what it found and links sessions; it keeps no notes and proposes
-- nothing.
--   agent_experts.input_types    `session` or `session_cluster`, or `session_question`
--                                for an expert that asks a decision model.
--   agent_experts.output_types   `alert`, `session_label`; none for an expert that asks.
--   prompt_snippets              the texts of what is gone are deleted.
--
-- An expert an administrator wrote or changed keeps its prompt. One left with nothing to
-- report reports alerts; one left with nothing to read reads sessions and is switched off:
-- it was written for something else. An expert that names no texts has those of its types,
-- so an empty `prompt_snippets` stays empty.
--
-- A rollback barrier: the previous release reads the columns and the tables dropped here.
-- The way back is the backup taken before the upgrade.

SET LOCAL lock_timeout = '15s';

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        UPDATE agent_experts SET
            input_types = ARRAY(SELECT i FROM unnest(input_types) WITH ORDINALITY u(i, n)
                                 WHERE i IN ('session', 'session_cluster') ORDER BY n),
            output_types = ARRAY(SELECT o FROM unnest(output_types) WITH ORDINALITY u(o, n)
                                  WHERE o IN ('alert', 'session_label') ORDER BY n),
            prompt_snippets = ARRAY(SELECT s FROM unnest(prompt_snippets) WITH ORDINALITY u(s, n)
                                     WHERE s NOT IN ('memory', 'transform_suggestion', 'tool_rules',
                                                     'field_profile_suggestion', 'tool_inventory') ORDER BY n)
         WHERE tenant_id = t AND NOT 'session_question' = ANY(input_types);

        UPDATE agent_experts SET output_types = '{alert}',
               prompt_snippets = CASE WHEN prompt_snippets = '{}' THEN '{}'
                    ELSE array_append(array_remove(prompt_snippets, 'alert'), 'alert') END
         WHERE tenant_id = t AND output_types = '{}' AND NOT 'session_question' = ANY(input_types);
        UPDATE agent_experts SET input_types = '{session}', enabled = false,
               prompt_snippets = CASE WHEN prompt_snippets = '{}' THEN '{}'
                    ELSE array_prepend('session', array_remove(prompt_snippets, 'session')) END
         WHERE tenant_id = t AND input_types = '{}';

        DELETE FROM prompt_snippets
         WHERE tenant_id = t
           AND snippet_key IN ('memory', 'transform_suggestion', 'tool_rules', 'field_profile_suggestion', 'tool_inventory');
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;

-- migration-lint: allow cross_migration, a new expert reports alerts
ALTER TABLE agent_experts ALTER COLUMN output_types SET DEFAULT '{alert}';
-- migration-lint: allow drop_column, an expert keeps no notes
ALTER TABLE agent_experts DROP COLUMN memory;

-- migration-lint: allow drop_table, an expert proposes no transform
DROP TABLE program_suggestions;
-- migration-lint: allow drop_table, an expert proposes no tool rule
DROP TABLE tool_rule_suggestions;
-- migration-lint: allow drop_table, an expert proposes no field profile
DROP TABLE field_profile_suggestions;
