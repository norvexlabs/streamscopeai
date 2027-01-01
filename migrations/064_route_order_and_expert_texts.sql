-- mcp_virtual_routes.position   Two routes of one virtual server could hold the same place, so
--                               moving one past the other did nothing. Each server's routes are
--                               numbered from 0 in the order they already had.
-- agent_experts.prompt_snippets  A copy of what an expert's inputs and outputs already say, which
--                               a change of these left behind. It is worked out at each run; an
--                               empty list says so to the previous release too.

SET LOCAL lock_timeout = '15s';

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        UPDATE mcp_virtual_routes r SET position = o.place
          FROM (SELECT id, row_number() OVER (PARTITION BY virtual_server_id ORDER BY position, prefix)::int - 1 AS place
                  FROM mcp_virtual_routes WHERE tenant_id = t) o
         WHERE r.tenant_id = t AND r.id = o.id AND r.position <> o.place;

        UPDATE agent_experts SET prompt_snippets = '{}' WHERE tenant_id = t AND prompt_snippets <> '{}';
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;
