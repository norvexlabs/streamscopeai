-- A tenant's detectors: who reads a text for a guardrail check, and which of them
-- each check asks.
--   detectors.protocol         a name, not constrained: a release that adds one adds no
--                              constraint swap, and one that does not know a name fails
--                              the checks that read with it, never skips them.
--   detectors.model            what is asked for by name at an address that serves
--                              several models; NULL = the address decides.
--   detectors.revision         one more at every change of the row.
--   is_guardrail_default       the detector of every check that picks none.
--   guardrail_check_detectors  what a profile picks for a check; no row = no pick of its
--                              own. `step`, `clean_below` and `flag_from` are for checks
--                              that ask more than one detector: a release that cannot run
--                              what is stored treats the check as one whose detector did
--                              not answer.
--
-- `system_settings` (`guardrail`, `guardrail_credential`) goes on holding the default
-- detector for the previous release, which reads only that and still fits the database.

SET LOCAL lock_timeout = '15s';

CREATE TABLE detectors (
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id                    UUID NOT NULL DEFAULT gen_random_uuid(),
    name                  TEXT NOT NULL CHECK (btrim(name) <> ''),
    protocol              TEXT NOT NULL,
    url                   TEXT NOT NULL CHECK (btrim(url) <> ''),
    model                 TEXT CHECK (btrim(model) <> ''),
    encrypted_credential  TEXT,
    timeout_ms            BIGINT NOT NULL DEFAULT 2000 CHECK (timeout_ms >= 0),
    max_windows           BIGINT NOT NULL DEFAULT 6 CHECK (max_windows >= 0),
    max_windows_content   BIGINT NOT NULL DEFAULT 32 CHECK (max_windows_content >= 0),
    revision              BIGINT NOT NULL DEFAULT 1,
    is_guardrail_default  BOOLEAN NOT NULL DEFAULT false,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT detectors_name_taken UNIQUE (tenant_id, name)
);

CREATE UNIQUE INDEX detectors_one_default ON detectors (tenant_id) WHERE is_guardrail_default;

ALTER TABLE detectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE detectors FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detectors TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE detectors OWNER TO streamscope_app;

CREATE TABLE guardrail_check_detectors (
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id   UUID NOT NULL,
    -- As in `guardrail_checks`, which need not have a row for the pair.
    checkpoint   TEXT NOT NULL,
    kind         TEXT NOT NULL,
    step         INTEGER NOT NULL DEFAULT 1 CHECK (step >= 1),
    detector_id  UUID NOT NULL,
    clean_below  REAL,
    flag_from    REAL,
    PRIMARY KEY (tenant_id, profile_id, checkpoint, kind, step, detector_id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    -- No cascade: a detector that a check picks is not deleted. Not RESTRICT either,
    -- which would refuse the deletion of a tenant, where both tables go together.
    CONSTRAINT guardrail_check_detectors_detector FOREIGN KEY (tenant_id, detector_id) REFERENCES detectors(tenant_id, id)
);

CREATE INDEX guardrail_check_detectors_by_detector ON guardrail_check_detectors (tenant_id, detector_id);

ALTER TABLE guardrail_check_detectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrail_check_detectors FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON guardrail_check_detectors TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE guardrail_check_detectors OWNER TO streamscope_app;

-- The classifier each tenant has becomes its default detector, tenant by tenant under
-- its GUC (see 048). A credential is copied as it is sealed: it stays bound to the host
-- and the protocol it was entered for. Settings the previous release could not read
-- failed every check, with an address or without: they become a detector that cannot be
-- read, and fail them still. Settings it could read, with no address, checked nothing:
-- there is no detector.
--
-- What it could read: each field absent or of its type, a JSON null being an absent
-- address and no other field's value; a whole number of 64 bits for the timeout, of 32
-- for each cap; one of the six protocols. `shaped` is all of it but the protocol's name,
-- which is kept as it is stored: a release that does not know it cannot read it.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        INSERT INTO detectors (tenant_id, name, protocol, url, encrypted_credential,
                               timeout_ms, max_windows, max_windows_content, is_guardrail_default)
        SELECT t, 'Classifier',
               CASE WHEN x.shaped THEN x.protocol ELSE 'unreadable' END,
               COALESCE(x.url, 'unreadable'),
               x.sealed,
               -- The column is signed: what is past it is a wait nobody sees the end of.
               CASE WHEN x.shaped THEN LEAST(COALESCE(x.timeout_ms, 2000), 9223372036854775807)::bigint ELSE 2000 END,
               CASE WHEN x.shaped THEN COALESCE(x.max_windows, 6)::bigint ELSE 6 END,
               CASE WHEN x.shaped THEN COALESCE(x.max_windows_content, 32)::bigint ELSE 32 END,
               true
          FROM (
            SELECT CASE WHEN jsonb_typeof(n.v->'classifier_url') = 'string'
                        THEN NULLIF(btrim(n.v->>'classifier_url', E' \t\r\n'), '') END AS url,
                   COALESCE(n.v->>'protocol', 'guardrail_check') AS protocol,
                   n.timeout_ms, n.max_windows, n.max_windows_content,
                   jsonb_typeof(n.v) = 'object'
                     AND COALESCE(jsonb_typeof(n.v->'classifier_url'), 'null') IN ('string', 'null')
                     AND COALESCE(jsonb_typeof(n.v->'protocol'), 'string') = 'string'
                     AND COALESCE(jsonb_typeof(n.v->'timeout_ms'), 'number') = 'number'
                     AND COALESCE(jsonb_typeof(n.v->'max_windows'), 'number') = 'number'
                     AND COALESCE(jsonb_typeof(n.v->'max_windows_content'), 'number') = 'number'
                     AND COALESCE(jsonb_typeof(n.v->'spotlight'), 'boolean') = 'boolean'
                     AND COALESCE(jsonb_typeof(n.v->'notify_on_detection'), 'boolean') = 'boolean'
                     AND COALESCE(scale(n.timeout_ms) = 0 AND n.timeout_ms BETWEEN 0 AND 18446744073709551615, true)
                     AND COALESCE(scale(n.max_windows) = 0 AND n.max_windows BETWEEN 0 AND 4294967295, true)
                     AND COALESCE(scale(n.max_windows_content) = 0 AND n.max_windows_content BETWEEN 0 AND 4294967295, true)
                     AS shaped,
                   (SELECT CASE WHEN jsonb_typeof(c.value->'sealed') = 'string' THEN c.value->>'sealed' END
                      FROM system_settings c
                     WHERE c.tenant_id = t AND c.key = 'guardrail_credential') AS sealed
              FROM (
                -- A JSON number is a `numeric` already: this cast fails on none.
                SELECT s.value AS v,
                       CASE WHEN jsonb_typeof(s.value->'timeout_ms') = 'number'
                            THEN (s.value->>'timeout_ms')::numeric END AS timeout_ms,
                       CASE WHEN jsonb_typeof(s.value->'max_windows') = 'number'
                            THEN (s.value->>'max_windows')::numeric END AS max_windows,
                       CASE WHEN jsonb_typeof(s.value->'max_windows_content') = 'number'
                            THEN (s.value->>'max_windows_content')::numeric END AS max_windows_content
                  FROM system_settings s
                 WHERE s.tenant_id = t AND s.key = 'guardrail'
              ) n
          ) x
         WHERE x.url IS NOT NULL
            OR NOT x.shaped
            OR x.protocol NOT IN ('guardrail_check', 'openai_moderations', 'lakera_guard', 'azure_prompt_shields',
                                  'google_model_armor', 'aws_bedrock_guardrails');
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;

-- A change of a detector, or of a check's pick, is a change of the tenant's
-- configuration body.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'detectors',
        'guardrail_check_detectors'
    ];
    t text;
BEGIN
    FOREACH t IN ARRAY config_body_tables LOOP
        EXECUTE format(
            'CREATE TRIGGER config_bump_ins AFTER INSERT ON %I REFERENCING NEW TABLE AS new_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_upd AFTER UPDATE ON %I REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_del AFTER DELETE ON %I REFERENCING OLD TABLE AS old_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_trunc AFTER TRUNCATE ON %I '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
    END LOOP;
END
$$;
