-- Sandbox network profiles: a destination list's handle, the presets a
-- client-access profile offers its developers beside its own lists, and
-- whether its developers may add profiles of their own.
--
-- Schema only. admin-api gives every list a handle and turns each stored
-- `network_posture` into attachments at boot, after the seeded lists are
-- written. Additive: the previous release neither reads nor writes the new
-- table or columns.

-- Give up rather than queue behind a long transaction for the exclusive
-- locks below. A failed migration rolls back whole and the previous release
-- still fits the database.
SET LOCAL lock_timeout = '15s';

-- slug-justified: developers' network profile files name a list by it
-- migration-lint: allow cross_migration, an additive nullable column on destination_lists (001) — the previous release neither reads it nor names it in a write
ALTER TABLE destination_lists ADD COLUMN handle TEXT
    CHECK (handle ~ '^[a-z0-9][a-z0-9-]{0,62}$');

-- Unique over every row of the tenant, a hidden seeded list included: a
-- deleted seeded list keeps its handle, so a developer's file naming it
-- never comes to mean another list. A list an admin created and deleted is
-- removed, freeing its handle. The table holds a few dozen rows per tenant.
-- migration-lint: allow cross_migration, a unique index on the new column of destination_lists (001), a few dozen rows per tenant
CREATE UNIQUE INDEX destination_lists_handle ON destination_lists (tenant_id, handle);

-- Whether the developers of the workspaces on a client-access profile may
-- add network profiles of their own. NULL = allowed.
-- migration-lint: allow cross_migration, an additive nullable column on client_access_sandbox (001) — the previous release neither reads it nor names it in a write
ALTER TABLE client_access_sandbox ADD COLUMN local_profiles BOOLEAN;

-- The named network profiles (presets) a client-access profile offers, each
-- a profile document validated by the application: the lists it allows and
-- blocks by handle, its own entries, and what it extends.
CREATE TABLE client_access_presets (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    name       TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    document   JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, profile_id, name),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE client_access_presets ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_access_presets FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_access_presets TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE client_access_presets OWNER TO streamscope_app;
