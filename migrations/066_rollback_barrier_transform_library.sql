-- Transform scripts are a catalog: a script belongs to no profile, and each transform
-- profile says which ones it runs.
--
--   transform_programs          An organisation's own scripts are deleted, and a supplied one
--                               goes back to the seed, which writes its source at startup:
--                               edited or deleted ones too. One that was given another name
--                               is no longer the seed's, and goes with the organisation's own.
--                               `profile_id` and `enabled` go.
--   transform_profile_programs  What a profile says of a script: on or off. No row: a Layered
--                               profile follows the Default, any other does not run it. It
--                               starts empty, so no script runs until it is switched on.
--   profiles                    Every transform profile but the Default is deleted, and its
--                               workspaces follow the Default. A workspace that is Off stays Off.
--   workspace_profile_assignments  A row that names the Default of its kind says what no row
--                               says, and would hold the workspace to that profile after another
--                               one becomes the Default. Such rows go, for every kind.
--   tool_policy_rules           `origin_id`: the rule that a copy was made from.
--
-- A rollback barrier: the previous release reads the two columns that go.

SET LOCAL lock_timeout = '15s';

CREATE TABLE transform_profile_programs (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    program_id UUID NOT NULL,
    enabled    BOOLEAN NOT NULL,
    PRIMARY KEY (tenant_id, profile_id, program_id),
    -- migration-lint: allow cross_migration, references to profiles and transform_programs (001) from a new table
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    -- No cascade: a script that a profile runs is not deleted under it.
    FOREIGN KEY (tenant_id, program_id) REFERENCES transform_programs(tenant_id, id)
);

CREATE INDEX idx_transform_profile_programs_program ON transform_profile_programs (tenant_id, program_id);

ALTER TABLE transform_profile_programs ENABLE ROW LEVEL SECURITY;
ALTER TABLE transform_profile_programs FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON transform_profile_programs TO streamscope_app
    USING (tenant_id = current_tenant_id());

-- The first of a line of copies, by `rule_id`; NULL on a rule that is no copy. A Layered
-- profile's version of a rule (`forked_from`) stands in for every rule of that line on the
-- Default: a profile that takes the Default's place brings copies, not the same rows.
-- migration-lint: allow cross_migration, an additive nullable column on tool_policy_rules (001)
ALTER TABLE tool_policy_rules ADD COLUMN origin_id TEXT;

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- migration-lint: allow incompatible_rows, no script keeps the profile the previous release runs it for
        DELETE FROM transform_programs WHERE tenant_id = t AND (NOT seeded OR name NOT IN (
            'compression', 'email_anonymizer_request', 'email_anonymizer_response', 'language_enforcer', 'safety_policy',
            'secure_coding_guardrails', 'server_tool_filter', 'thinking_redactor', 'tool_call_repair'));
        UPDATE transform_programs SET is_builtin = true, suppressed = false WHERE tenant_id = t;

        -- A shipped rule that was moved to another profile, beside that profile's version of
        -- it: the version hides nothing there, so it is a rule of the profile's own.
        UPDATE tool_policy_rules v SET forked_from = NULL FROM tool_policy_rules r
         WHERE v.tenant_id = t AND r.tenant_id = t AND r.rule_id = v.forked_from AND r.profile_id = v.profile_id;

        -- The copies that a Standalone profile already has of the shipped rules. The first of
        -- several equal ones: a profile holds one rule of a line. A ready-made profile has
        -- rules of its own.
        UPDATE tool_policy_rules c SET origin_id = p.line
          FROM (SELECT DISTINCT ON (o.profile_id, s.rule_id) o.id, s.rule_id AS line
                  FROM tool_policy_rules s
                  JOIN profiles base ON base.tenant_id = t AND base.id = s.profile_id AND base.is_default
                  JOIN tool_policy_rules o ON o.tenant_id = t AND NOT o.seeded AND NOT o.suppressed AND o.forked_from IS NULL
                   AND (o.title, o.description, o.risk, o.phase, o.scope, o.conditions, o.action, o.priority, o.model_filter,
                        o.app_filter, o.mcp_server_filter, o.a2a_agent_filter, o.framework_refs, o.outside_sandbox_only)
                       IS NOT DISTINCT FROM
                       (s.title, s.description, s.risk, s.phase, s.scope, s.conditions, s.action, s.priority, s.model_filter,
                        s.app_filter, s.mcp_server_filter, s.a2a_agent_filter, s.framework_refs, s.outside_sandbox_only)
                  JOIN profiles own ON own.tenant_id = t AND own.id = o.profile_id AND own.standalone AND NOT own.is_default
                 WHERE s.tenant_id = t AND s.seeded
                   AND NOT EXISTS (SELECT 1 FROM seeded_profiles r WHERE r.tenant_id = t AND r.profile_id = o.profile_id)
                 ORDER BY o.profile_id, s.rule_id, o.seq, o.id) p
         WHERE c.tenant_id = t AND c.id = p.id;

        DELETE FROM workspace_profile_assignments a USING profiles p
         WHERE a.tenant_id = t AND p.tenant_id = t AND p.id = a.profile_id AND p.is_default;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;

-- Their indexes and the foreign key to the profile go with them, before the profiles do:
-- that key would take the scripts along.
-- migration-lint: allow drop_column, a script belongs to no profile
ALTER TABLE transform_programs DROP COLUMN profile_id;
-- migration-lint: allow drop_column, the switch is the profile's (transform_profile_programs)
ALTER TABLE transform_programs DROP COLUMN enabled;

DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        DELETE FROM profiles WHERE tenant_id = t AND kind = 'transform' AND NOT is_default;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;

ALTER TABLE transform_profile_programs OWNER TO streamscope_app;

-- A switch is a change of the tenant's configuration body.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'transform_profile_programs'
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
