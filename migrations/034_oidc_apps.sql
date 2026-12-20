-- Apps: applications that forward the access token the organisation's identity
-- provider gave the person using them. They replace the app connections of 028.
--
--   oidc_apps            one row per application: its workspace, its client id at
--                        the provider, who its requests are.
--   oidc_app_issuers     the provider, one row per organisation: every app takes
--                        the tokens of the provider the organisation signs in with.
--   oidc_app_keys        the provider's public signing keys.
--   oidc_app_key_fetches the outcome of the last read of them.
--
-- Nothing is carried over from the app connections, which nobody used: an app is set
-- up anew in one short page. Their tables are dropped by the next migration.

SET LOCAL lock_timeout = '15s';

CREATE TABLE oidc_apps (
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    name            TEXT NOT NULL CHECK (btrim(name) <> ''),
    -- The application's client id at the provider.
    client_id       TEXT NOT NULL CHECK (client_id <> ''),
    -- The last part of the audience the provider puts in tokens for this app:
    -- `<proxy public URL>/t/<tenant id>/<audience_name>`. The rest is derived, so
    -- it follows a changed proxy public URL, and carries the tenant's id, so no
    -- organisation can claim another's.
    audience_name   TEXT NOT NULL CHECK (audience_name ~ '^[a-z0-9-]+$'),
    mode            TEXT NOT NULL CHECK (mode IN ('each_user', 'app')),
    -- Who an `app`-mode app is. Deleting the service account leaves the app
    -- without one (it then serves nothing), so only `each_user` must hold none.
    service_account_user_id UUID,
    -- A role every token must carry, if any.
    required_role   TEXT,
    -- Whether a person is added to the workspace on their first request.
    add_people      BOOLEAN NOT NULL DEFAULT true,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, audience_name),
    CONSTRAINT oidc_apps_account_mode CHECK (mode = 'app' OR service_account_user_id IS NULL),
    FOREIGN KEY (tenant_id, workspace_id) REFERENCES workspaces(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, service_account_user_id) REFERENCES users(tenant_id, id)
        ON DELETE SET NULL (service_account_user_id)
);

CREATE INDEX idx_oidc_apps_workspace ON oidc_apps (tenant_id, workspace_id);
CREATE INDEX idx_oidc_apps_service_account ON oidc_apps (tenant_id, service_account_user_id)
    WHERE service_account_user_id IS NOT NULL;

ALTER TABLE oidc_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_apps FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_apps TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE oidc_apps OWNER TO streamscope_app;

CREATE TABLE oidc_app_issuers (
    tenant_id        UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    provider_kind    TEXT NOT NULL CHECK (provider_kind IN ('adfs', 'keycloak')),
    -- The sign-in's issuer this was read from. Apps serve only while it is still
    -- the organisation's.
    discovery_issuer TEXT NOT NULL,
    -- The `iss` an access token carries: the discovery document's
    -- `access_token_issuer` when it states one (AD FS), else its `issuer`.
    token_issuer     TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE oidc_app_issuers ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_app_issuers FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_app_issuers TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE oidc_app_issuers OWNER TO streamscope_app;

-- One row per key id: only signing keys of an accepted type and size, public
-- members only. Rewritten only when the provider's key set changes.
CREATE TABLE oidc_app_keys (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kid        TEXT NOT NULL CHECK (kid <> ''),
    jwk        JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, kid)
);

ALTER TABLE oidc_app_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_app_keys FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_app_keys TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE oidc_app_keys OWNER TO streamscope_app;

-- Its own table, outside the config body: the read runs every few minutes, and a
-- write to a body table would rebuild the tenant's config each time.
CREATE TABLE oidc_app_key_fetches (
    tenant_id    UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    -- The last read that succeeded.
    fetched_at   TIMESTAMPTZ,
    -- Why the last attempt failed, in words safe to show; NULL after a success.
    error        TEXT,
    attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE oidc_app_key_fetches ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_app_key_fetches FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_app_key_fetches TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE oidc_app_key_fetches OWNER TO streamscope_app;

-- The config body ships these to every edge, so a change bumps the tenant
-- (`config_builder::BODY_TABLES` lists them).
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'oidc_app_issuers',
        'oidc_app_keys',
        'oidc_apps'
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

-- The Windows SID (033) is read from AD FS alone. 2026.12.49 took it from any provider
-- that sent the claim, and an account that has one is recognised by it alone, so those
-- people would be shut out: they are recognised by the provider's subject again. A row
-- whose subject another row holds too keeps its SID, as two rows may share one only so.
--
-- Once per tenant under its GUC: both tables are FORCE RLS, and a migrator that is no
-- superuser sees no row without it.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        UPDATE users a SET oidc_sid = NULL
         WHERE a.tenant_id = t AND a.oidc_sid IS NOT NULL AND lower(rtrim(a.oidc_issuer, '/')) NOT LIKE '%/adfs'
           AND NOT EXISTS (SELECT 1 FROM users b WHERE b.tenant_id = t AND b.id <> a.id
                              AND b.oidc_issuer = a.oidc_issuer AND b.oidc_sub = a.oidc_sub);
        UPDATE admin_accounts a SET oidc_sid = NULL
         WHERE a.tenant_id = t AND a.oidc_sid IS NOT NULL AND lower(rtrim(a.oidc_issuer, '/')) NOT LIKE '%/adfs'
           AND NOT EXISTS (SELECT 1 FROM admin_accounts b WHERE b.tenant_id = t AND b.id <> a.id
                              AND b.oidc_issuer = a.oidc_issuer AND b.oidc_sub = a.oidc_sub);
    END LOOP;
END
$$;
