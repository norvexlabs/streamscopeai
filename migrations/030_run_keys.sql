-- Run keys: what a workspace asks of where its people's requests come from, and
-- what each recorded request answered.
--
--   client_access_sandbox.requirement    'off', 'observe' or 'enforce', checked
--                                        by the gateway on every request. NULL =
--                                        never chosen: 'observe' on a profile
--                                        with `require_sandbox`, else 'off'.
--                                        `require_sandbox` stays what `ssai run`
--                                        itself refuses.
--   client_access_sandbox.run_key_hours  how long a run key lives for a client
--                                        that reads its key once at start. NULL
--                                        = 12.
--   client_access_sandbox.sign_in_hours  how old the sign-in behind a run key
--                                        may be. NULL = 24.
--   gateway_audit.run_id                 the run a request was sent from.
--   gateway_audit.attestation            the sandbox that run stated, or that the
--                                        workspace asked for one and the request
--                                        named none. NULL = nothing was asked.
--
-- So a profile that required the sandbox starts at 'observe' with no row
-- rewritten: its requests gain a mark, and none is refused that was not before.
--
-- The previous release neither reads nor writes the columns, and still fits the
-- database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on client_access_sandbox (001) — the previous release neither reads them nor names them in a write
ALTER TABLE client_access_sandbox
    ADD COLUMN requirement   TEXT CHECK (requirement IN ('off', 'observe', 'enforce')),
    ADD COLUMN run_key_hours INTEGER CHECK (run_key_hours BETWEEN 1 AND 12),
    ADD COLUMN sign_in_hours INTEGER CHECK (sign_in_hours BETWEEN 1 AND 720);

-- migration-lint: allow cross_migration, additive nullable columns on gateway_audit (001) — the previous release neither reads them nor names them in a write
ALTER TABLE gateway_audit
    ADD COLUMN run_id      UUID,
    ADD COLUMN attestation JSONB;

-- The requirement rides the config body (`config_builder::BODY_TABLES`), so a
-- change bumps the tenant.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'client_access_sandbox'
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
