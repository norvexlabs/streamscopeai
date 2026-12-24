-- A question asked about each finished session: an expert that asks a decision model
-- one question of the organisation instead of running a prompt.
--   agent_experts.question_*  what such an expert asks, whom, from which probability on
--                             the answer is a finding, how many bytes of a session it
--                             sends at most, and the alert a finding raises (NULL: none).
--                             All NULL for an expert that runs a prompt. Its input type
--                             is `session_question`, alone: the previous release forms
--                             no group for one it does not know, so it asks nothing and
--                             moves no position.
--   session_answers           the answer on a session, one for each expert, replaced when
--                             the session is read again. It holds the question as it was
--                             asked: one is edited in place, and an old answer would
--                             otherwise lose its labels.
--     status    flagged, clean, partly_read (not flagged, and only part of the session
--               was read), not_judged (`cause` says why), waiting (no answer in time yet)
--     attempts  how many times in a row no answer came in time
--     shares    [[answer, probability], …], in the question's order
--
-- The previous release neither reads the new table nor names the new columns in a write.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns and their keys on agent_experts (001): the previous release neither reads them nor names them in a write
ALTER TABLE agent_experts
    ADD COLUMN question_id           UUID,
    ADD COLUMN question_detector_id  UUID,
    ADD COLUMN question_flag_from    REAL CHECK (question_flag_from > 0 AND question_flag_from <= 1),
    ADD COLUMN question_max_bytes    INTEGER CHECK (question_max_bytes > 0),
    ADD COLUMN question_alert        TEXT,
    ADD CONSTRAINT agent_experts_question_whole CHECK (
        num_nulls(question_id, question_detector_id, question_flag_from, question_max_bytes) IN (0, 4)
        AND (question_alert IS NULL OR question_id IS NOT NULL)),
    -- No cascade: what an expert asks, and whom, is not deleted. Not RESTRICT, which
    -- would refuse the deletion of a tenant, where the tables go together.
    ADD CONSTRAINT agent_experts_question FOREIGN KEY (tenant_id, question_id) REFERENCES detector_questions(tenant_id, id),
    ADD CONSTRAINT agent_experts_question_detector FOREIGN KEY (tenant_id, question_detector_id) REFERENCES detectors(tenant_id, id);

CREATE TABLE session_answers (
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    session_id       UUID NOT NULL,
    expert_id        UUID NOT NULL,
    status           TEXT NOT NULL,
    cause            TEXT,
    attempts         INTEGER NOT NULL DEFAULT 0,
    probability      REAL,
    shares           JSONB,
    flag_from        REAL NOT NULL,
    share_read       REAL,
    question_digest  TEXT NOT NULL,
    question_name    TEXT NOT NULL,
    question         JSONB NOT NULL,
    detector_name    TEXT NOT NULL,
    model            TEXT,
    input_tokens     BIGINT,
    duration_ms      BIGINT,
    session_last_at  TIMESTAMPTZ,
    judged_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, session_id, expert_id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, expert_id) REFERENCES agent_experts(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX session_answers_by_expert ON session_answers (tenant_id, expert_id, judged_at DESC, session_id);
-- The few that are asked again, among all of an expert's.
CREATE INDEX session_answers_again ON session_answers (tenant_id, expert_id) WHERE attempts > 0;

ALTER TABLE session_answers ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_answers FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON session_answers TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE session_answers OWNER TO streamscope_app;

-- The backlog counts what such an expert has yet to read: it stands at the session
-- position, as one that runs a prompt over sessions.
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
        WHERE e.enabled AND NOT e.suppressed AND e.input_types && ARRAY['session', 'session_cluster', 'session_question']
          AND (p.is_default OR EXISTS (SELECT 1 FROM public.workspace_profile_assignments a
                                       WHERE a.tenant_id = p.tenant_id AND a.kind = 'expert' AND a.profile_id = p.id))
          AND (EXISTS (SELECT 1 FROM public.expert_profile_members m
                       WHERE m.tenant_id = p.tenant_id AND m.profile_id = p.id AND m.expert_id = e.id)
               OR (NOT p.is_default AND NOT p.standalone AND EXISTS (
                   SELECT 1 FROM public.expert_profile_members m
                   JOIN public.profiles d ON d.tenant_id = m.tenant_id AND d.id = m.profile_id
                   WHERE m.tenant_id = p.tenant_id AND d.kind = 'expert' AND d.is_default AND m.expert_id = e.id)))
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
