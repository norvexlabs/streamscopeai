-- The app connections (028) are gone: `oidc_apps` (034) replaced them, and nobody used
-- them. Their rows are dropped with the tables, not carried over.
--
-- A rollback barrier: the previous release reads these tables when it builds the
-- configuration of an organisation, so it cannot run on this schema. The way back is
-- the backup taken before the upgrade.

SET LOCAL lock_timeout = '15s';

-- Children first. Their change triggers go with them.
-- migration-lint: allow drop_table, replaced by oidc_app_key_fetches (034) and read by no code of this release
DROP TABLE idp_key_fetches;
-- migration-lint: allow drop_table, replaced by oidc_app_keys (034) and read by no code of this release
DROP TABLE idp_issuer_keys;
-- migration-lint: allow drop_table, replaced by oidc_apps (034) and read by no code of this release
DROP TABLE idp_connections;
