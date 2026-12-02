-- What a gateway replica learns about an engine and its learned limit
-- beyond what `upstream_load_samples` stored: the inter-token histogram the
-- limit's median time between tokens is read from, the finished requests'
-- token counters, the KV cache's size and the engine's data-parallel ranks,
-- and the learned limit's restarts after idle.
--
-- Additive and nullable: the previous release neither reads these columns
-- nor names them in its insert, and a row it writes leaves them NULL.
--
-- `engine_itl_bounds_key` / `engine_itl_bucket_counts` are the engine's
-- inter-token latency histogram as read: the key of its finite bucket bounds
-- in `engine_itl_bounds`, and the CUMULATIVE count of gaps at or below each
-- bound — then the count at +Inf, so the counts hold one more element than
-- the bounds. A reader differences consecutive samples of one replica bucket
-- by bucket (skipping an interval whose bounds key changed or whose counts
-- fell — a restart) and takes the MEDIAN gap of the summed rises: the figure
-- a learned limit's token-latency target is held against, where
-- `engine_itl_sum / engine_itl_count` is the mean, which a few prefill stalls
-- dominate. NULL = the engine publishes no histogram, or a gateway that does
-- not report it.
--
-- `engine_itl_bounds` holds each distinct bounds array once per
-- organisation, keyed by `hashtextextended(bounds::text, 0)` — an engine's
-- bounds change only with its version, so every beat of a fleet names the
-- same few arrays, which stored per row would be ~170 bytes of every
-- sample. The load-sample writer inserts a missing one in the statement
-- that writes the samples naming it, and restamps `last_referenced_at` at
-- most once a day; the retention purge deletes a stamp older than the
-- samples' horizon plus two days, so no retained sample names a deleted
-- array. A sample is not a foreign key to it: a reader joins, and a key
-- with no row reads as no histogram.
--
-- `engine_finished_prompt_tokens` / `engine_finished_generation_tokens` are
-- the prompt and answer tokens of the requests that FINISHED, each counted
-- once its request ended, and `adaptive_idle_restarts` the times the learned
-- limit went back to its starting size after a spell unused (no cut). All
-- three are CUMULATIVE, read like the other engine and decision counters: a
-- reader differences consecutive samples of one replica and skips an interval
-- over which one fell.
--
-- `engine_kv_capacity_tokens` (the tokens the engine's KV cache holds) and
-- `engine_ranks` (data-parallel ranks reporting requests running, >= 1) are
-- the engine's own, as gauges: a reader takes the freshest. NULL = not
-- published by the engine, or a gateway that does not report it.
--
-- What a gateway replica says about its own audit trail, beside its other
-- `edge_stats_samples` counters: `audit_held_total` (requests that waited for
-- room in a full audit channel), `audit_dropped_total` (records dropped on a
-- full channel) and `outbox_evicted_total` (records its outbox evicted at its
-- size cap before admin-api answered for them). All three are CUMULATIVE since
-- the gateway process started: a reader differences consecutive samples of one
-- instance and counts the value itself across a restart (a new process epoch,
-- or a fall). The last two are audit records that never reach the database.
-- NULL = a row the previous release wrote.
--
-- `upstream_endpoint_stands.breaker` is where the stating gateway's breaker
-- for the endpoint stands: `closed`, `open`, or `half_open` (one trial request
-- claimed). `out_of_rotation` stays the one fact that decides whether a server
-- is down — written as `breaker <> 'closed'` — and `breaker` only details it.
-- A pass-through target's stand lands on its server's one endpoint, matched by
-- URL. NULL = a stand the previous release wrote.

-- Give up rather than queue behind a long transaction for the table's lock.
-- A failed migration rolls back whole and the previous release still fits
-- the database.
SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on upstream_load_samples (001) — the previous release neither reads them nor names them in its insert
ALTER TABLE upstream_load_samples
    ADD COLUMN engine_itl_bounds_key             BIGINT,
    ADD COLUMN engine_itl_bucket_counts          DOUBLE PRECISION[],
    ADD COLUMN engine_finished_prompt_tokens     DOUBLE PRECISION,
    ADD COLUMN engine_finished_generation_tokens DOUBLE PRECISION,
    ADD COLUMN engine_kv_capacity_tokens         BIGINT,
    ADD COLUMN engine_ranks                      INTEGER,
    ADD COLUMN adaptive_idle_restarts            BIGINT;

CREATE TABLE engine_itl_bounds (
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    bounds_key         BIGINT NOT NULL,
    bounds             DOUBLE PRECISION[] NOT NULL,
    last_referenced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, bounds_key)
);
CREATE INDEX idx_engine_itl_bounds_stamp ON engine_itl_bounds (tenant_id, last_referenced_at);

ALTER TABLE engine_itl_bounds ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_itl_bounds FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON engine_itl_bounds TO streamscope_app
    USING (tenant_id = current_tenant_id());
ALTER TABLE engine_itl_bounds OWNER TO streamscope_app;

-- migration-lint: allow cross_migration, additive nullable columns on edge_stats_samples (001) — the previous release neither reads them nor names them in its insert
ALTER TABLE edge_stats_samples
    ADD COLUMN audit_held_total     BIGINT,
    ADD COLUMN audit_dropped_total  BIGINT,
    ADD COLUMN outbox_evicted_total BIGINT;

-- migration-lint: allow cross_migration, an additive nullable column on upstream_endpoint_stands (001) — the previous release neither reads it nor names it in its upsert
ALTER TABLE upstream_endpoint_stands
    ADD COLUMN breaker TEXT CHECK (breaker IN ('closed', 'open', 'half_open'));

-- The analysis agent's backlog across organisations, for the metrics scrape:
-- one read where a read per organisation, each through its own scoped
-- connection, takes seconds at a few thousand organisations. `agent_backlog`
-- is a lookup function (runs as `streamscope_lookup`, search path pinned,
-- not executable by PUBLIC) that answers ONLY the two aggregate figures —
-- no organisation, session or expert leaves it. Its one parameter is the
-- cap on the sessions counted per organisation. It reads only the
-- organisations the agent cycle runs now — the agent on, its key set, inside
-- its run window when it has one — and per organisation applies the reading `agent::metrics` documents: the
-- slowest position of a (profile, expert) pair the cycle runs, on each path
-- the expert reads, then the sessions that landed after it and before every
-- transaction still running, the agent's own excepted, and the oldest
-- activity among them. The
-- tables it reads beyond `system_settings` and `sessions` (granted in 001)
-- are granted to the lookup role here, each with the lookup role's one
-- policy shape.

-- migration-lint: allow cross_migration, a SELECT grant's policy for the lookup role only; the previous release neither has nor needs it
CREATE POLICY lookup_read ON expert_profile_watermarks FOR SELECT TO streamscope_lookup USING (true);
-- migration-lint: allow cross_migration, a SELECT grant's policy for the lookup role only; the previous release neither has nor needs it
CREATE POLICY lookup_read ON agent_experts FOR SELECT TO streamscope_lookup USING (true);
-- migration-lint: allow cross_migration, a SELECT grant's policy for the lookup role only; the previous release neither has nor needs it
CREATE POLICY lookup_read ON profiles FOR SELECT TO streamscope_lookup USING (true);
-- migration-lint: allow cross_migration, a SELECT grant's policy for the lookup role only; the previous release neither has nor needs it
CREATE POLICY lookup_read ON workspace_profile_assignments FOR SELECT TO streamscope_lookup USING (true);
-- migration-lint: allow cross_migration, a SELECT grant's policy for the lookup role only; the previous release neither has nor needs it
CREATE POLICY lookup_read ON expert_profile_members FOR SELECT TO streamscope_lookup USING (true);
GRANT SELECT ON expert_profile_watermarks, agent_experts, profiles, workspace_profile_assignments,
    expert_profile_members TO streamscope_lookup;

CREATE FUNCTION agent_backlog(p_cap bigint)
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
        WHERE e.enabled AND NOT e.suppressed AND e.input_types && ARRAY['session', 'session_cluster']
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
        FROM live WHERE 'session' = ANY(input_types)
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
ALTER FUNCTION agent_backlog(bigint) OWNER TO streamscope_lookup;
REVOKE EXECUTE ON FUNCTION agent_backlog(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent_backlog(bigint) TO streamscope_global;
