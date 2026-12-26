-- The client a console account's single sign-on link was made as, beside the
-- provider and the subject. A provider may name one person differently to each
-- client (OpenID Connect Core 8.1, pairwise subjects), so a link made as another
-- client says nothing about a sign-in as this one.
--
--   admin_accounts.oidc_client_id
--       set by every single sign-on. NULL = not known, which is no sign of a
--       change: the account stays held to its provider and subject.
--
-- An account linked at the provider the organisation signs in with now was, as
-- far as anything stored says, linked as the client it signs in with now.
--
-- The previous release neither reads nor writes the column, and still fits the
-- database: it goes on recognising everybody by provider and subject. Its Unlink
-- clears the subject alone; the trigger then clears the client with it, or the
-- account it links next would look like one linked as the client of before.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive nullable column on admin_accounts (001) — the previous release neither reads it nor names it in a write
ALTER TABLE admin_accounts ADD COLUMN oidc_client_id TEXT;

DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        UPDATE admin_accounts a SET oidc_client_id = c.oidc_client_id
        FROM tenant_auth_configs c
        WHERE a.tenant_id = t AND c.tenant_id = t
          AND a.oidc_sub <> '' AND c.oidc_client_id <> ''
          AND rtrim(a.oidc_issuer, '/') = rtrim(c.oidc_issuer_url, '/');
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END $$;

-- Owned by the migration role, like the other trigger functions.
CREATE FUNCTION clear_client_of_unlinked_admin() RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    NEW.oidc_client_id := NULL;
    RETURN NEW;
END
$$;

CREATE TRIGGER clear_client_of_unlinked_admin BEFORE UPDATE OF oidc_sub ON admin_accounts
    FOR EACH ROW WHEN (NEW.oidc_sub IS NULL) EXECUTE FUNCTION clear_client_of_unlinked_admin();
