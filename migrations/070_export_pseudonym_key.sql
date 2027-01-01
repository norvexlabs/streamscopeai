-- The key of a destination's pseudonyms, stored (encrypted) instead of derived
-- from the deployment's encryption key at each send: changing that key must not
-- rename everybody at every destination. NULL on a row from before, which the
-- admin API fills at its next start with the value it had.
-- migration-lint: allow cross_migration, an additive nullable column on export_destinations (037): the previous release neither reads it nor names it in a write
ALTER TABLE export_destinations ADD COLUMN encrypted_pseudonym_key TEXT;
