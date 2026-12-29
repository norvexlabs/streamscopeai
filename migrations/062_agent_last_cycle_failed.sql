-- `agent_last_cycle_failed`: whether the organisation's last analysis cycle failed on
-- the installation's own database, kept beside the time it ended. Every admin-api replica
-- reads it, so one that finds the organisation not due does not take the pass for a success.
--
-- Only admin-api reads it, so it joins the settings no gateway holds: writing it bumps
-- nothing and changes no body. The previous release neither writes nor reads the key.
CREATE OR REPLACE FUNCTION config_admin_only_setting(k text) RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
    SELECT k = ANY (ARRAY[
        'agent_api_key',
        'agent_last_cycle_at',
        'agent_last_cycle_failed',
        'auth_secret',
        'encryption_key',
        'inline_ai_api_key',
        'internal_service_secret',
        'seed_stamp'
    ])
$$;
