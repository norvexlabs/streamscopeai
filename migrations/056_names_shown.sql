-- My access names what a member can ask for, unless the administrator turns it
-- off: a member cannot ask by name for what no page names.
--
--   client_access_portal.names_shown  on by default, and on for every profile.
--                                     A row is written for any of the portal's
--                                     switches, so an 'off' in it does not say
--                                     that somebody chose it.
--
-- A profile without a row gets one, its other switches at their defaults: the
-- previous release reads no row as off, and would turn the names on when it
-- writes the row for another switch.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, a new constant default of a column of client_access_portal (055) — the previous release reads either value, and its writes may leave the column out
ALTER TABLE client_access_portal ALTER COLUMN names_shown SET DEFAULT true;

DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        UPDATE client_access_portal SET names_shown = true, updated_at = now()
        WHERE tenant_id = t AND NOT names_shown;
        INSERT INTO client_access_portal (tenant_id, profile_id)
        SELECT tenant_id, id FROM profiles WHERE tenant_id = t AND kind = 'client_access'
        ON CONFLICT (tenant_id, profile_id) DO NOTHING;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;
