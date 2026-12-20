-- The identity a portal user signs in with: the provider and the subject it
-- names them by, which OpenID Connect Core 5.7 makes the only identifier that
-- is never handed to another person. An address can be.
--
--   users.oidc_issuer, oidc_sub   set by the first single sign-on after this
--                                 migration, then what that sign-in is looked
--                                 up by. NULL = not linked yet.
--   users.oidc_client_id          the client the subject was given to: a provider
--                                 may name one person differently to each client
--                                 (pairwise subjects, 8.1), so a link made as
--                                 another client says nothing about this one.
--
-- The previous release neither reads nor writes the columns, and still fits the
-- database: it goes on finding a user by address.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, additive nullable columns on users (001) — the previous release neither reads them nor names them in a write
ALTER TABLE users
    ADD COLUMN oidc_issuer    TEXT,
    ADD COLUMN oidc_client_id TEXT,
    ADD COLUMN oidc_sub       TEXT;

-- migration-lint: allow cross_migration, a partial unique index on users (001) over columns this migration adds — no existing row is in it
CREATE UNIQUE INDEX idx_users_oidc ON users(tenant_id, oidc_issuer, oidc_sub)
    WHERE oidc_sub IS NOT NULL;
