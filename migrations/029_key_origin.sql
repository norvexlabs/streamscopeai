-- Where a gateway key came from, and when a CLI device really signed in.
--
--   api_keys.minted_by        who made the key: its 'owner', a workspace
--                             'manager' or an 'admin'. NULL = made before this
--                             column, or by the previous release. The manager's
--                             own id stays in `minted_by_user_id`, which goes
--                             NULL with the manager's account; this does not.
--   api_keys.cli_login_chain  the `ssai login` whose CLI made the key, so
--                             revoking a device reaches the keys it left in its
--                             tools. No reference: a login's rows are purged
--                             while its keys live on.
--   api_keys.cli_device_name  that device's name at the time, kept for the same
--                             reason.
--   oauth_issued_tokens.signed_in_at
--                             when the sign-in began, carried through every
--                             rotation: the oldest rows of a chain are purged,
--                             so its first `issued_at` is not the sign-in. NULL
--                             on rows written before.
--
-- The previous release neither reads nor writes the columns, and still fits
-- the database.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on api_keys (001) — the previous release neither reads them nor names them in a write
ALTER TABLE api_keys
    ADD COLUMN minted_by       TEXT CHECK (minted_by IN ('owner', 'manager', 'admin')),
    ADD COLUMN cli_login_chain UUID,
    ADD COLUMN cli_device_name TEXT;

-- migration-lint: allow cross_migration, an additive nullable column on oauth_issued_tokens (001) — the previous release neither reads it nor names it in a write
ALTER TABLE oauth_issued_tokens
    ADD COLUMN signed_in_at TIMESTAMPTZ;
