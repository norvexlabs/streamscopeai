-- An export rule on alerts named its experts and its guardrail questions by name
-- (`trigger.experts`), so one of each with the same name could not be told apart, and one
-- that was deleted stayed as a name that matches nothing. It names them by id
-- (`trigger.raisers`), with the name beside it for what no longer exists. A name that both an
-- expert and a question have becomes both, which is what it matched.

SET LOCAL lock_timeout = '15s';

DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- migration-lint: allow incompatible_rows, the previous release reads `experts` and refuses `raisers`
        UPDATE export_rules r SET trigger = (r.trigger - 'experts') || jsonb_build_object('raisers', COALESCE((
            SELECT jsonb_agg(jsonb_build_object('kind', f.kind, 'id', f.id, 'name', n.name) ORDER BY n.place, f.kind)
              FROM jsonb_array_elements_text(r.trigger->'experts') WITH ORDINALITY AS n(name, place)
              CROSS JOIN LATERAL (
                  SELECT 'expert' AS kind, e.id FROM agent_experts e WHERE e.tenant_id = t AND e.axis = n.name
                  UNION ALL
                  SELECT 'question', d.id FROM detectors d WHERE d.tenant_id = t AND d.name = n.name AND d.kind = 'question'
                  UNION ALL
                  SELECT 'expert', gen_random_uuid()
                   WHERE NOT EXISTS (SELECT 1 FROM agent_experts e WHERE e.tenant_id = t AND e.axis = n.name)
                     AND NOT EXISTS (SELECT 1 FROM detectors d WHERE d.tenant_id = t AND d.name = n.name AND d.kind = 'question')
              ) f), '[]'::jsonb))
         WHERE r.tenant_id = t AND r.trigger->>'type' = 'alert';
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;
