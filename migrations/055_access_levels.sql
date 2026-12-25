-- What the three access levels of a workspace add to its Portal & clients
-- profile. No level is stored: it is read from these settings, the profile's
-- others and the workspace's grants.
--
--   client_access_sandbox.no_personal_keys    a person makes no API key of their
--                                             own in the profile's workspaces.
--                                             NULL = they may. It counts only
--                                             while `requirement` is 'enforce',
--                                             and no CHECK says so: the previous
--                                             release can lower `requirement`
--                                             without knowing this column.
--   client_access_sandbox.own_profiles_shown  the administrator is shown the
--                                             network profiles developers make
--                                             for themselves. NULL = shown.
--   client_access_portal.names_shown          the portal names what a workspace
--                                             is not granted. Off: a name can
--                                             reveal a project.
--
-- And what a developer can ask for beyond a destination, a skill and a local
-- MCP server.
--
--   access_requests.kind             a kind the previous release does not know
--                                    is listed by it like any other, and
--                                    refused when it is reviewed.
--   access_requests.made_account_id  the service account an approved
--                                    `automation_key` made.
--   access_requests.collected_at     when the developer took that account's one
--                                    key. Its value is nowhere: a second one is
--                                    never given for the same request.
--   automation_keys.minted_by        'member': the person who asked for the key
--                                    and collected it.
--
-- No value is written, so an upgrade changes nobody's rights.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on client_access_sandbox (001) — the previous release neither reads them nor names them in a write
ALTER TABLE client_access_sandbox
    ADD COLUMN no_personal_keys   BOOLEAN,
    ADD COLUMN own_profiles_shown BOOLEAN;

-- migration-lint: allow cross_migration, an additive column with a constant default on client_access_portal (008) — the previous release neither reads it nor names it in a write
ALTER TABLE client_access_portal ADD COLUMN names_shown BOOLEAN NOT NULL DEFAULT false;

-- migration-lint: allow cross_migration, a wider list of kinds on access_requests (053) — the previous release writes only its own and reads any other as `other`
ALTER TABLE access_requests
    DROP CONSTRAINT access_requests_kind_check,
    ADD CONSTRAINT access_requests_kind_check CHECK (kind IN (
        'network', 'skill', 'local_server', 'model', 'mcp_server', 'client', 'network_profile', 'limit', 'automation_key'
    ));

-- migration-lint: allow cross_migration, additive nullable columns on access_requests (053) — the previous release neither reads them nor names them in a write
ALTER TABLE access_requests
    ADD COLUMN made_account_id UUID,
    ADD COLUMN collected_at    TIMESTAMPTZ,
    ADD CONSTRAINT access_requests_made_account_fkey
        FOREIGN KEY (tenant_id, made_account_id) REFERENCES users(tenant_id, id) ON DELETE SET NULL (made_account_id);

-- migration-lint: allow cross_migration, an index on a new column of access_requests (053) — the previous release is unaffected
CREATE INDEX idx_access_requests_made_account ON access_requests (tenant_id, made_account_id) WHERE made_account_id IS NOT NULL;

-- migration-lint: allow cross_migration, a wider list of makers on automation_keys (038) — the previous release writes only its own and names no maker for any other
ALTER TABLE automation_keys
    DROP CONSTRAINT automation_keys_minted_by_check,
    ADD CONSTRAINT automation_keys_minted_by_check CHECK (minted_by IN ('manager', 'admin', 'member'));
