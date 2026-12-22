-- Who made a key, and which service accounts a workspace's managers made.
--
--   automation_keys.minted_by, api_keys.minted_by_id, *.minted_by_email
--                             the person who made the key and saw its value: the
--                             kind ('manager' or 'admin'), their account
--                             (`users.id` or `admin_accounts.id`) and its address
--                             at the time. No reference: the keys of somebody
--                             whose account is deleted are the ones to look at.
--                             NULL = made before this, by the previous release,
--                             or by an automation key.
--   users.made_in_workspace_id
--                             the workspace whose manager made this service
--                             account in the portal. NULL = a person, or an
--                             account an administrator made. No reference: the
--                             account stays what it is when the workspace goes.
--
-- The previous release neither reads nor writes the columns, and still fits
-- the database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on automation_keys (001) — the previous release neither reads them nor names them in a write
ALTER TABLE automation_keys
    ADD COLUMN minted_by       TEXT CHECK (minted_by IN ('manager', 'admin')),
    ADD COLUMN minted_by_id    UUID,
    ADD COLUMN minted_by_email TEXT;

-- migration-lint: allow cross_migration, additive nullable columns on api_keys (001) — the previous release neither reads them nor names them in a write
ALTER TABLE api_keys
    ADD COLUMN minted_by_id    UUID,
    ADD COLUMN minted_by_email TEXT;

-- migration-lint: allow cross_migration, an additive nullable column on users (001) — the previous release neither reads it nor names it in a write
ALTER TABLE users
    ADD COLUMN made_in_workspace_id UUID;

-- The accounts managers already made, told by the address the portal derives from
-- the workspace. Nothing else proves it: a manager could make a portal key on an
-- administrator's account, and an administrator can give theirs the manager role.
-- An account with an address a manager typed is left to the administrators.
--
-- Once per tenant under its GUC: the tables are FORCE RLS, and a migrator that is
-- no superuser sees no row without it.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        UPDATE users u SET made_in_workspace_id = m.workspace_id
          FROM workspace_members m
         WHERE u.tenant_id = t AND m.tenant_id = t AND m.user_id = u.id
           AND u.auth_source = 'service' AND m.role = 'manager'
           AND u.email LIKE 'svc-%-' || left(replace(m.workspace_id::text, '-', ''), 8) || '@%.service';
    END LOOP;
END
$$;
