-- An expert runs where a profile switches it on, and nowhere else.
--
--   agent_experts.enabled           Goes: a second switch, over all the profiles. An expert
--                                   that was off runs in no profile, as it did.
--   expert_profile_members.enabled  What the profile says of the expert, on or off. No row: a
--                                   Layered profile follows the Default, any other does not
--                                   run it. So a Layered profile can leave one out.
--   agent_backlog                   Reads what a profile runs by that rule.
--
-- Every profile runs what it ran.
--
-- A rollback barrier: the previous release reads `agent_experts.enabled`, and would take a
-- row that says off for an expert to run.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive column with a default on expert_profile_members (001)
ALTER TABLE expert_profile_members ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT true;

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        -- migration-lint: allow incompatible_rows, an expert that was off leaves the profiles it was in
        DELETE FROM expert_profile_members m USING agent_experts e
         WHERE m.tenant_id = t AND e.tenant_id = t AND e.id = m.expert_id AND (NOT e.enabled OR e.suppressed);
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;

-- migration-lint: allow drop_column, the switch is the profile's (expert_profile_members)
ALTER TABLE agent_experts DROP COLUMN enabled;

CREATE OR REPLACE FUNCTION agent_backlog(p_cap bigint)
RETURNS TABLE (sessions bigint, oldest timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH cfg AS (
        SELECT s.tenant_id,
               bool_or(s.key = 'agent_enabled' AND s.value IN ('true'::jsonb, '"true"'::jsonb)) AS enabled,
               bool_or(s.key = 'agent_api_key' AND COALESCE(s.value #>> '{}', '') <> '') AS keyed,
               bool_or(s.key = 'agent_run_window_enabled'
                       AND s.value IN ('true'::jsonb, '"true"'::jsonb)) AS windowed,
               max(CASE WHEN s.key = 'agent_run_window_start_hour_utc' AND s.value #>> '{}' ~ '^-?[0-9]{1,9}$'
                        THEN (s.value #>> '{}')::int END) AS w_start,
               max(CASE WHEN s.key = 'agent_run_window_end_hour_utc' AND s.value #>> '{}' ~ '^-?[0-9]{1,9}$'
                        THEN (s.value #>> '{}')::int END) AS w_end
        FROM public.system_settings s
        WHERE s.key LIKE 'agent\_%'
        GROUP BY s.tenant_id
    ), win AS (
        SELECT c.*, extract(hour FROM now() AT TIME ZONE 'UTC')::int AS h,
               COALESCE(c.w_start, 22) AS ws, COALESCE(c.w_end, 6) AS we
        FROM cfg c
        WHERE c.enabled AND c.keyed
    ), enabled AS (
        -- The organisations the agent cycle runs now: the agent on, its key
        -- set, inside its run window when a valid one is on (a window of no
        -- hours runs nothing; an hour outside 0-23 is no window).
        SELECT w.tenant_id
        FROM win w
        WHERE NOT (w.windowed AND w.ws BETWEEN 0 AND 23 AND w.we BETWEEN 0 AND 23)
           OR (w.ws < w.we AND w.h >= w.ws AND w.h < w.we)
           OR (w.ws > w.we AND (w.h >= w.ws OR w.h < w.we))
    ), live AS (
        SELECT w.tenant_id, e.input_types,
               w.session_xid, w.session_sid, w.cluster_xid, w.cluster_sid, w.starts_after
        FROM enabled en
        JOIN public.expert_profile_watermarks w ON w.tenant_id = en.tenant_id
        JOIN public.agent_experts e ON e.tenant_id = w.tenant_id AND e.id = w.expert_id
        JOIN public.profiles p ON p.tenant_id = w.tenant_id AND p.id = w.profile_id AND p.kind = 'expert'
        WHERE NOT e.suppressed AND e.input_types && ARRAY['session', 'session_cluster', 'session_question']
          AND (p.is_default OR EXISTS (SELECT 1 FROM public.workspace_profile_assignments a
                                       WHERE a.tenant_id = p.tenant_id AND a.kind = 'expert' AND a.profile_id = p.id))
          AND COALESCE(
                  (SELECT m.enabled FROM public.expert_profile_members m
                   WHERE m.tenant_id = p.tenant_id AND m.profile_id = p.id AND m.expert_id = e.id),
                  (SELECT m.enabled FROM public.expert_profile_members m
                   JOIN public.profiles d ON d.tenant_id = m.tenant_id AND d.id = m.profile_id
                   WHERE NOT p.is_default AND NOT p.standalone
                     AND m.tenant_id = p.tenant_id AND d.kind = 'expert' AND d.is_default AND m.expert_id = e.id),
                  false)
    ), pos AS (
        -- Each path the expert reads, at the position the cycle reads it from
        -- (the session path at the session position, the cluster path at the
        -- cluster position, else the session one: a single-path expert's
        -- advance writes the session pair alone), or from the start when it
        -- has none; a path it does not read is no position.
        SELECT tenant_id, starts_after,
               CASE WHEN session_xid IS NOT NULL AND session_sid IS NOT NULL THEN session_xid ELSE 0 END AS xid,
               CASE WHEN session_xid IS NOT NULL AND session_sid IS NOT NULL THEN session_sid
                    ELSE '00000000-0000-0000-0000-000000000000'::uuid END AS sid
        FROM live WHERE input_types && ARRAY['session', 'session_question']
        UNION ALL
        SELECT tenant_id, starts_after,
               CASE WHEN cluster_xid IS NOT NULL AND cluster_sid IS NOT NULL THEN cluster_xid
                    WHEN session_xid IS NOT NULL AND session_sid IS NOT NULL THEN session_xid ELSE 0 END,
               CASE WHEN cluster_xid IS NOT NULL AND cluster_sid IS NOT NULL THEN cluster_sid
                    WHEN session_xid IS NOT NULL AND session_sid IS NOT NULL THEN session_sid
                    ELSE '00000000-0000-0000-0000-000000000000'::uuid END
        FROM live WHERE 'session_cluster' = ANY(input_types)
    ), slowest AS (
        SELECT DISTINCT ON (tenant_id) tenant_id, xid, sid, starts_after
        FROM pos ORDER BY tenant_id, xid, sid
    ), waiting AS (
        SELECT w.n, w.oldest
        FROM slowest sl
        CROSS JOIN LATERAL (
            SELECT count(*) AS n, min(q.updated_at) AS oldest FROM (
                SELECT s.updated_at FROM public.sessions s
                WHERE s.tenant_id = sl.tenant_id AND s.landed_xid IS NOT NULL
                  AND (s.landed_xid, s.session_id) > (sl.xid, sl.sid)
                  AND s.landed_xid < pg_snapshot_xmin(pg_current_snapshot())::text::bigint
                  AND s.source <> 'agent'
                  AND (sl.starts_after IS NULL OR s.updated_at > sl.starts_after)
                ORDER BY s.landed_xid, s.session_id LIMIT p_cap) q
        ) w
    )
    SELECT COALESCE(sum(n), 0)::bigint, min(oldest) FROM waiting
$$;
