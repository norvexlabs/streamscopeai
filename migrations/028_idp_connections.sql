-- App connections: an application forwards the access token the company's
-- identity provider gave it, and the gateway accepts that token as the
-- application's credential. Each connection belongs to one workspace and names
-- the provider (its issuer and the keys it signs with), the audience the
-- provider puts in tokens for the gateway, the applications (client ids) it
-- accepts, and who the requests are: each signed-in user, or the application
-- itself as a service account.
--
-- New tables only, and config-change triggers on `workspace_members` (the
-- members of a workspace are part of the config body once a connection names
-- them) and `tenant_auth_configs` (its account claim names the person in a
-- token). The previous release neither reads nor writes any of it: not a
-- rollback barrier.

SET LOCAL lock_timeout = '15s';

CREATE TABLE idp_connections (
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     UUID NOT NULL,
    name             TEXT NOT NULL CHECK (btrim(name) <> ''),
    provider_kind    TEXT NOT NULL CHECK (provider_kind IN ('adfs', 'entra', 'okta', 'keycloak')),
    -- The OIDC issuer whose `/.well-known/openid-configuration` is fetched.
    discovery_issuer TEXT NOT NULL,
    -- The `iss` an access token must carry: the discovery document's
    -- `access_token_issuer` when it states one (AD FS), else its `issuer`.
    -- Set from the document, never typed by an administrator.
    token_issuer     TEXT NOT NULL,
    jwks_uri         TEXT NOT NULL,
    -- The audience the provider emits for the gateway. Under the tenant's own
    -- prefix (`<proxy public URL>/t/<tenant id>/…`, checked at save; the id,
    -- which never changes, not the slug), so no tenant can claim another
    -- organisation's (issuer, audience) pair.
    audience         TEXT NOT NULL CHECK (audience <> ''),
    client_ids       TEXT[] NOT NULL CHECK (cardinality(client_ids) > 0),
    mode             TEXT NOT NULL CHECK (mode IN ('each_user', 'app')),
    -- The principal of an `app` connection. Deleting the service account
    -- leaves the connection without one (it then serves nothing), so only an
    -- `each_user` connection is required to hold none.
    service_account_user_id UUID,
    required_role    TEXT,
    enabled          BOOLEAN NOT NULL DEFAULT true,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT idp_connections_account_mode CHECK (mode = 'app' OR service_account_user_id IS NULL),
    FOREIGN KEY (tenant_id, workspace_id) REFERENCES workspaces(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, service_account_user_id) REFERENCES users(tenant_id, id)
        ON DELETE SET NULL (service_account_user_id)
);

-- Global by design: the edge finds a token's tenant from its issuer and
-- audience before anything else, so one pair names one connection across
-- every tenant. The audience carries its tenant's prefix, so a collision is
-- only ever within one tenant.
CREATE UNIQUE INDEX idx_idp_connections_issuer_audience ON idp_connections (token_issuer, audience);
CREATE INDEX idx_idp_connections_workspace ON idp_connections (tenant_id, workspace_id);
CREATE INDEX idx_idp_connections_service_account ON idp_connections (tenant_id, service_account_user_id)
    WHERE service_account_user_id IS NOT NULL;

ALTER TABLE idp_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE idp_connections FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON idp_connections TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE idp_connections OWNER TO streamscope_app;

-- The provider's public signing keys, one row per key id, as fetched from its
-- JWKS: only signing keys of an accepted type and size, public members only.
-- Rewritten only when the provider's key set changes.
CREATE TABLE idp_issuer_keys (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    kid           TEXT NOT NULL CHECK (kid <> ''),
    jwk           JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, connection_id, kid),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES idp_connections(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE idp_issuer_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idp_issuer_keys FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON idp_issuer_keys TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE idp_issuer_keys OWNER TO streamscope_app;

-- The outcome of the last key fetch per connection. Its own table, outside the
-- config body: the fetch runs every few minutes, and a write to a body table
-- would rebuild the tenant's config each time.
CREATE TABLE idp_key_fetches (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    -- The last fetch that succeeded.
    fetched_at    TIMESTAMPTZ,
    -- Why the last attempt failed, in words safe to show; NULL after a success.
    error         TEXT,
    attempted_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, connection_id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES idp_connections(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE idp_key_fetches ENABLE ROW LEVEL SECURITY;
ALTER TABLE idp_key_fetches FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON idp_key_fetches TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE idp_key_fetches OWNER TO streamscope_app;

-- The config body ships the connections, their keys, the members of their
-- workspaces and the tenant's account claim to every edge, so a change bumps
-- the tenant
-- (`config_builder::BODY_TABLES` lists them).
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'idp_connections',
        'idp_issuer_keys',
        'tenant_auth_configs',
        'workspace_members'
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
