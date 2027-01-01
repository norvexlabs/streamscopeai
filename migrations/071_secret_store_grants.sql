-- Which secrets of the operator's secret stores an organisation may use: those of
-- `store` whose path starts with `prefix`. The stores themselves are declared in a
-- file of the deployment, so a name here may be one that is not declared (now): it
-- then gives nothing.

SET LOCAL lock_timeout = '15s';

CREATE TABLE secret_store_grants (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         UUID NOT NULL DEFAULT gen_random_uuid(),
    store      TEXT NOT NULL CHECK (store <> ''),
    -- Whole path segments, with no '/' at the end. Empty: the whole store.
    prefix     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, store, prefix)
);

ALTER TABLE secret_store_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_store_grants FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON secret_store_grants TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE secret_store_grants OWNER TO streamscope_app;

-- The config body ships these to every edge, so a change bumps the tenant
-- (`config_builder::BODY_TABLES` lists them).
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'secret_store_grants'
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
