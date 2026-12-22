-- The guardrail's `hf_text_classification` protocol is replaced by `guardrail_check`:
-- the classifier extension takes whole texts and cuts them itself. A stored setting
-- that names the old protocol names the new one, and the label it was read by goes;
-- the address is kept, so the classifier behind it must serve the new protocol.
--
-- A rollback barrier: an earlier release does not know `guardrail_check`. It would
-- read the row as no setting at all and screen nothing, without an error, so no
-- release before this one may start on this database.

SET LOCAL lock_timeout = '15s';

-- `system_settings` is FORCE RLS: on a managed PostgreSQL the migrator is not a
-- superuser and sees a tenant's rows only under that tenant's GUC. The assertion
-- reads through the same RLS.
DO $$
DECLARE
    t UUID;
    left_over BIGINT;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- migration-lint: allow incompatible_rows, no earlier release knows the protocol these rows name
        UPDATE system_settings
           SET value = (value - 'positive_label') || '{"protocol": "guardrail_check"}'::jsonb,
               updated_at = now()
         WHERE tenant_id = t AND key = 'guardrail' AND value->>'protocol' = 'hf_text_classification';

        SELECT count(*) INTO left_over FROM system_settings
         WHERE tenant_id = t AND key = 'guardrail' AND value->>'protocol' = 'hf_text_classification';
        IF left_over > 0 THEN
            RAISE EXCEPTION 'tenant % keeps a guardrail setting this release cannot read', t;
        END IF;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;
