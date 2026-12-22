-- Transform scripts are Python. Rhai scripts no longer run, and none is converted.
--
--   transform_programs   An organisation's own scripts are deleted. A supplied script
--                        is handed back to the seed, which writes its Python source at
--                        startup; whether it is on, its profile and an organisation's
--                        deletion of it are kept. Until the seed writes it, which can be
--                        after the gateways are served, it is a script that changes
--                        nothing: never the old source, which no gateway can run. One no
--                        longer supplied is deleted, and so is a copy of one on a
--                        Standalone profile: Reset to seed makes it again.
--   program_suggestions  The experts' pending scripts are deleted.
--   prompt_snippets      The text that teaches the experts to write a script goes back
--                        to the seed, an organisation's edits with it.
--   agent_experts        An edited prompt keeps its edits and names Python.
--   system_settings      What happens when a script fails is read as `script_fail_mode`.
--
-- A rollback barrier: the scripts written from here on are Python, which the previous
-- release cannot run. It would skip them (their protection lost) or refuse every
-- request they apply to, so no release before this one may start on this database.

SET LOCAL lock_timeout = '15s';

-- Every table here is FORCE RLS: on a managed PostgreSQL the migrator is not a
-- superuser and sees a tenant's rows only under that tenant's GUC. The assertion
-- reads through the same RLS.
DO $$
DECLARE
    t UUID;
    left_over BIGINT;
    supplied CONSTANT TEXT[] := ARRAY[
        'compression', 'email_anonymizer_request', 'email_anonymizer_response', 'language_enforcer',
        'safety_policy', 'secure_coding_guardrails', 'server_tool_filter', 'thinking_redactor',
        'tool_call_repair'];
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- `seeded`, not `is_builtin`: switching a supplied script on or off already
        -- clears the latter.
        -- migration-lint: allow incompatible_rows, the remaining scripts are Python, which no earlier release runs
        DELETE FROM transform_programs
         WHERE tenant_id = t AND NOT (seeded AND name = ANY (supplied));
        UPDATE transform_programs SET is_builtin = true
         WHERE tenant_id = t AND NOT is_builtin;
        UPDATE transform_programs
           SET source = CASE WHEN match_mode = 'span'
                             THEN E'def transform(m):\n    return None\n'
                             ELSE E'def transform(ctx):\n    return ctx\n' END
         WHERE tenant_id = t;

        DELETE FROM program_suggestions WHERE tenant_id = t AND status = 'pending';

        UPDATE prompt_snippets SET is_builtin = true
         WHERE tenant_id = t AND snippet_key = 'transform_suggestion' AND NOT is_builtin;

        UPDATE agent_experts SET prompt = replace(prompt, 'Rhai', 'Python')
         WHERE tenant_id = t AND prompt LIKE '%Rhai%';

        INSERT INTO system_settings (tenant_id, key, value)
        SELECT tenant_id, 'script_fail_mode', value
          FROM system_settings WHERE tenant_id = t AND key = 'rhai_fail_mode'
        ON CONFLICT (tenant_id, key) DO NOTHING;
        DELETE FROM system_settings WHERE tenant_id = t AND key = 'rhai_fail_mode';

        SELECT count(*) INTO left_over FROM transform_programs
         WHERE tenant_id = t AND NOT is_builtin;
        IF left_over > 0 THEN
            RAISE EXCEPTION 'tenant % keeps % scripts the new engine cannot run', t, left_over;
        END IF;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;
