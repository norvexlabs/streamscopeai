-- The Windows account identifier (SID) a person signs in with, beside the
-- provider's subject. AD FS derives its subject from the user name, so a new
-- person given a former one's name gets the same subject; Windows never issues
-- a SID twice.
--
--   users.oidc_sid, admin_accounts.oidc_sid
--       set by a sign-in whose ID token carries the `primarysid` claim. Once
--       set, the account is recognised by it and no longer by `oidc_sub`.
--       NULL = recognised by `oidc_sub`.
--
-- So a subject is unique only among the accounts recognised by it: two people
-- who were given one user name in turn share it.
--
-- The previous release neither reads nor writes the column, and still fits the
-- database: it goes on recognising everybody by `oidc_sub`, which stays stored,
-- and so cannot tell apart two people who share one.
-- Its Unlink clears the subject alone; the trigger then clears the SID with it,
-- or the former holder would come back by SID once this release returns.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, an additive nullable column on users (001) — the previous release neither reads it nor names it in a write
ALTER TABLE users ADD COLUMN oidc_sid TEXT;

-- migration-lint: allow cross_migration, an additive nullable column on admin_accounts (001) — the previous release neither reads it nor names it in a write
ALTER TABLE admin_accounts ADD COLUMN oidc_sid TEXT;

-- The same indexes over fewer rows. No statement of any release names one: a
-- sign-in's `ON CONFLICT` is on the address.
DROP INDEX idx_users_oidc;
-- migration-lint: allow cross_migration, replaces the index above on the same columns — the previous release writes only rows it already covered
CREATE UNIQUE INDEX idx_users_oidc ON users(tenant_id, oidc_issuer, oidc_sub)
    WHERE oidc_sub IS NOT NULL AND oidc_sid IS NULL;
-- migration-lint: allow cross_migration, a partial unique index over a column this migration adds — no existing row is in it
CREATE UNIQUE INDEX idx_users_oidc_sid ON users(tenant_id, oidc_sid)
    WHERE oidc_sid IS NOT NULL;

DROP INDEX idx_admin_accounts_oidc;
-- migration-lint: allow cross_migration, replaces the index above on the same columns — the previous release writes only rows it already covered
CREATE UNIQUE INDEX idx_admin_accounts_oidc ON admin_accounts(tenant_id, oidc_issuer, oidc_sub)
    WHERE oidc_sub IS NOT NULL AND oidc_sid IS NULL;
-- No such index on the console's SIDs: the previous release could give one person
-- a second account after a trailing slash in the issuer, and both take the SID.

-- Owned by the migration role, like the other trigger functions.
CREATE FUNCTION clear_sid_of_unlinked_user() RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    NEW.oidc_sid := NULL;
    RETURN NEW;
END
$$;

CREATE TRIGGER clear_sid_of_unlinked_user BEFORE UPDATE OF oidc_sub ON users
    FOR EACH ROW WHEN (NEW.oidc_sub IS NULL) EXECUTE FUNCTION clear_sid_of_unlinked_user();
