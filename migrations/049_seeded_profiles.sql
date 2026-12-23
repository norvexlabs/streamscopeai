-- The ready-made profiles an organisation was given.
--
--   One row per profile the seeds ship, written when it is delivered and kept
--   for good. profile_id is where its rules are refreshed; NULL = the
--   administrator deleted the profile, and it is never created again,
--   or a release without this table made it the Default, and it is an ordinary one.
--
-- The previous release does not read the table, and still fits the database: it
-- keeps the delivered profiles as profiles an administrator made.

SET LOCAL lock_timeout = '15s';

CREATE TABLE seeded_profiles (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    seed_key   TEXT NOT NULL,
    profile_id UUID,
    PRIMARY KEY (tenant_id, seed_key),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE SET NULL (profile_id)
);

-- FK cascade target, and one seed per profile.
CREATE UNIQUE INDEX seeded_profiles_profile
    ON seeded_profiles (tenant_id, profile_id) WHERE profile_id IS NOT NULL;

ALTER TABLE seeded_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE seeded_profiles FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON seeded_profiles TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE seeded_profiles OWNER TO streamscope_app;
