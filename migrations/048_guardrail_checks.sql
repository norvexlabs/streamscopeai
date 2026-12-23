-- What a guardrail profile does at each check: where a text comes from (`checkpoint`)
-- and what is looked for in it (`kind`).
--   mode, on_error             NULL = no value of its own: a Layered profile follows the
--                              Default, any other takes the built-in value.
--   locked                     on the Default profile only: no workspace goes below this
--                              check. Read from the Default's rows alone.
--   guardrail_policies.own_*   the profile's own sensitivity, types and mask text; NULL
--                              as above.
--
-- The older columns of guardrail_policies are written beside these, for the previous
-- release: it reads only them, and still fits the database.

SET LOCAL lock_timeout = '15s';

CREATE TABLE guardrail_checks (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id  UUID NOT NULL,
    -- Names, not constrained: a release that adds a check adds no constraint swap,
    -- and one that does not know a name leaves the row alone.
    checkpoint  TEXT NOT NULL,
    kind        TEXT NOT NULL,
    mode        TEXT CHECK (mode IN ('off', 'observe', 'enforce')),
    on_error    TEXT CHECK (on_error IN ('open', 'closed')),
    locked      BOOLEAN NOT NULL DEFAULT false,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, profile_id, checkpoint, kind),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    -- `mode IS NOT NULL` is needed: a CHECK that is NULL passes.
    CONSTRAINT guardrail_checks_lock_states_a_mode CHECK (NOT locked OR (mode IS NOT NULL AND mode <> 'off'))
);

ALTER TABLE guardrail_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrail_checks FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON guardrail_checks TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE guardrail_checks OWNER TO streamscope_app;

-- migration-lint: allow cross_migration, additive nullable columns on guardrail_policies (001) — the previous release neither reads them nor names them in a write
ALTER TABLE guardrail_policies
    ADD COLUMN own_threshold       REAL,
    ADD COLUMN own_pii_threshold   REAL,
    ADD COLUMN own_pii_entities    TEXT[],
    ADD COLUMN own_pii_placeholder TEXT;

-- The checks of the profiles that exist, tenant by tenant under its GUC: both tables
-- are FORCE RLS, and on a managed PostgreSQL the migrator is not a superuser.
--
-- A Layered profile with a row owned every value of it: all are written out, or it
-- would start to follow the Default. The Default and a Standalone profile keep only
-- what differs from the built-in value. A row the previous release could not read, and
-- passed over, owns nothing.
DO $$
DECLARE
    t UUID;
    readable UUID[];
    every_type CONSTANT TEXT[] := ARRAY[
        'EMAIL_ADDRESS', 'CREDIT_CARD', 'US_SSN', 'IBAN_CODE', 'PHONE_NUMBER', 'IP_ADDRESS',
        'CRYPTO', 'US_BANK_NUMBER', 'FR_NIR', 'FR_VAT', 'FR_TAX_NUMBER', 'FR_PASSPORT',
        'FR_DRIVER_LICENSE', 'FR_POSTAL_CODE', 'DE_TAX_ID', 'DE_VAT', 'DE_STEUERNUMMER', 'DE_ID_CARD',
        'DE_DRIVER_LICENSE', 'DE_PASSPORT', 'DE_POSTAL_CODE', 'IT_FISCAL_CODE', 'IT_VAT_CODE', 'IT_DRIVER_LICENSE',
        'IT_IDENTITY_CARD', 'IT_PASSPORT', 'IT_POSTAL_CODE', 'ES_NIF', 'ES_NIE', 'ES_CIF',
        'ES_PASSPORT', 'ES_POSTAL_CODE', 'UK_NINO', 'UK_NHS', 'UK_VAT', 'UK_UTR',
        'UK_DRIVING_LICENCE', 'UK_PASSPORT', 'UK_POSTCODE'
    ];
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        SELECT COALESCE(array_agg(g.profile_id), '{}') INTO readable
          FROM guardrail_policies g
         WHERE g.tenant_id = t
           AND g.mode IN ('observe', 'enforce')
           AND g.fail_mode IN ('open', 'closed')
           AND jsonb_typeof(g.pii) = 'object'
           AND COALESCE(jsonb_typeof(g.pii->'enabled'), 'boolean') = 'boolean'
           AND COALESCE(jsonb_typeof(g.pii->'scan_request'), 'boolean') = 'boolean'
           AND COALESCE(jsonb_typeof(g.pii->'scan_response'), 'boolean') = 'boolean'
           AND COALESCE(jsonb_typeof(g.pii->'threshold'), 'number') = 'number'
           AND COALESCE(jsonb_typeof(g.pii->'redaction_placeholder'), 'string') = 'string'
           AND COALESCE(jsonb_typeof(g.pii->'entities'), 'array') = 'array'
           AND NOT jsonb_path_exists(g.pii, '$.entities[*] ? (@.type() != "string")')
           AND COALESCE(g.pii->'mode', '"observe"') IN ('"observe"', '"enforce"')
           AND COALESCE(g.pii->'fail_mode', '"open"') IN ('"open"', '"closed"');

        INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind, mode, on_error)
        SELECT x.tenant_id, x.profile_id, x.checkpoint, x.kind, x.mode, x.on_error
          FROM (
            SELECT s.tenant_id, s.profile_id, c.checkpoint, c.kind,
                   CASE WHEN s.layered OR c.mode <> c.built_in THEN c.mode END AS mode,
                   CASE WHEN c.kind = 'injection' AND (s.layered OR s.on_error <> 'open') THEN s.on_error END AS on_error
              FROM (
                SELECT g.tenant_id, g.profile_id,
                       NOT p.is_default AND NOT p.standalone AS layered,
                       CASE WHEN g.enabled THEN g.mode ELSE 'off' END AS inj,
                       g.scan_inbound, g.scan_mcp_results,
                       g.fail_mode AS on_error,
                       CASE WHEN COALESCE((g.pii->>'enabled')::boolean, true)
                            THEN COALESCE(g.pii->>'mode', 'observe') ELSE 'off' END AS pii,
                       COALESCE((g.pii->>'scan_request')::boolean, true)   AS pii_in,
                       COALESCE((g.pii->>'scan_response')::boolean, false) AS pii_out
                  FROM guardrail_policies g
                  JOIN profiles p ON p.tenant_id = g.tenant_id AND p.id = g.profile_id
                 WHERE g.tenant_id = t AND g.profile_id = ANY (readable)
              ) s
             CROSS JOIN LATERAL (VALUES
                ('user_messages',       'injection', CASE WHEN s.scan_inbound     THEN s.inj ELSE 'off' END, 'off'),
                ('client_tool_results', 'injection', CASE WHEN s.scan_inbound     THEN s.inj ELSE 'off' END, 'off'),
                ('mcp_results',         'injection', CASE WHEN s.scan_mcp_results THEN s.inj ELSE 'off' END, 'off'),
                ('web_pages',           'injection', s.inj, 'observe'),
                ('agent_content',       'injection', s.inj, 'observe'),
                ('user_messages',       'pii', CASE WHEN s.pii_in  THEN s.pii ELSE 'off' END, 'observe'),
                ('model_responses',     'pii', CASE WHEN s.pii_out THEN s.pii ELSE 'off' END, 'off'),
                ('agent_content',       'pii', CASE WHEN s.pii_out THEN s.pii ELSE 'off' END, 'off')
             ) AS c(checkpoint, kind, mode, built_in)
          ) x
         WHERE x.mode IS NOT NULL OR x.on_error IS NOT NULL;

        UPDATE guardrail_policies g
           SET own_threshold       = CASE WHEN l.layered OR g.threshold <> 0.9::real THEN g.threshold END,
               own_pii_threshold   = CASE WHEN g.pii ? 'threshold' AND (l.layered OR (g.pii->'threshold')::numeric <> 0.5)
                                          THEN LEAST(GREATEST((g.pii->'threshold')::numeric, 0), 1)::real
                                          WHEN l.layered THEN 0.5 END,
               own_pii_entities    = CASE WHEN g.pii ? 'entities'
                                          THEN ARRAY(SELECT jsonb_array_elements_text(g.pii->'entities'))
                                          WHEN l.layered THEN every_type END,
               own_pii_placeholder = CASE WHEN l.layered OR g.pii->>'redaction_placeholder' <> '[REDACTED:{entity}]'
                                          THEN COALESCE(g.pii->>'redaction_placeholder', '[REDACTED:{entity}]') END
          FROM (SELECT p.id, NOT p.is_default AND NOT p.standalone AS layered FROM profiles p WHERE p.tenant_id = t) l
         WHERE g.tenant_id = t AND l.id = g.profile_id AND g.profile_id = ANY (readable);
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;

-- A change of a check is a change of the tenant's configuration body.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'guardrail_checks'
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
