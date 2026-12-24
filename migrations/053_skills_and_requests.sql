-- Skills and local MCP servers a workspace trusts, and what developers ask
-- their administrator for.
--
--   The trust is a profile kind (`profiles.kind = 'skills_mcp'`): a mode for
--   skills and one for local MCP servers (`skills_mcp_settings`; no row =
--   guided), and what is approved in it (`skills_mcp_skills`,
--   `skills_mcp_servers`). The skills an organisation knows are its library
--   (`skill_library`), each with its versions. A block holds in every profile.
--
-- Additive: new tables the previous release neither reads nor writes. It lists
-- no profile of a kind it does not know. No edge reads any of them: they are not
-- config body tables.

SET LOCAL lock_timeout = '15s';

-- A skill the organisation knows: offered by the seed, imported, or sent by a
-- developer. Knowing one approves nothing. A seeded collection: a delete of a
-- seeded row only hides it. `seed_key` is the seed's stable handle.
CREATE TABLE skill_library (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id          UUID NOT NULL DEFAULT gen_random_uuid(),
    seed_key    TEXT,
    -- The folder's name, which a client shows and loads the skill by.
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    publisher   TEXT NOT NULL DEFAULT '',
    licence     TEXT NOT NULL DEFAULT '',
    -- The repository it comes from (`github.com/<owner>/<name>`); '' for one
    -- sent as a file, whose origin nobody checked. Two skills of one name from
    -- two places are two skills.
    source      TEXT NOT NULL DEFAULT '',
    -- What an administrator should know before anything else.
    warning     TEXT NOT NULL DEFAULT '',
    is_builtin  BOOLEAN NOT NULL DEFAULT false,
    seeded      BOOLEAN NOT NULL DEFAULT false,
    suppressed  BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, seed_key)
);

CREATE UNIQUE INDEX skill_library_live_name ON skill_library (tenant_id, name, source) WHERE NOT suppressed;

CREATE TRIGGER skill_library_keep_seeded BEFORE INSERT OR UPDATE ON skill_library
    FOR EACH ROW EXECUTE FUNCTION keep_seeded();

ALTER TABLE skill_library ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill_library FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skill_library TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skill_library OWNER TO streamscope_app;

-- One exact content of a skill, named by the hash the CLI computes too. The
-- folder is held as one archive with its row, so nothing that purges by age can
-- take an approved skill away. NULL: known by its source alone, not fetched yet.
CREATE TABLE skill_versions (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    skill_id      UUID NOT NULL,
    hash          TEXT NOT NULL,
    archive       BYTEA,
    file_count    INTEGER,
    has_scripts   BOOLEAN,
    -- Sent with an access request nobody approved: in no list, and deleted with
    -- the request's refusal.
    requested     BOOLEAN NOT NULL DEFAULT false,
    -- Where it came from: the repository folder's address and its commit.
    source_url    TEXT,
    source_commit TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, skill_id, hash),
    -- What a profile's choice references, so it names a version of its skill.
    UNIQUE (tenant_id, skill_id, id),
    FOREIGN KEY (tenant_id, skill_id) REFERENCES skill_library(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_skill_versions_hash ON skill_versions (tenant_id, hash);

ALTER TABLE skill_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill_versions FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skill_versions TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skill_versions OWNER TO streamscope_app;

-- A skill no run starts with, whatever the mode or the developer's own trust:
-- every version of a name, or one content under any name.
CREATE TABLE skill_blocks (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         UUID NOT NULL DEFAULT gen_random_uuid(),
    name       TEXT,
    hash       TEXT,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CHECK (num_nonnulls(name, hash) = 1),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, hash)
);

ALTER TABLE skill_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill_blocks FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skill_blocks TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skill_blocks OWNER TO streamscope_app;

-- A local MCP server no run starts with: a registry package at any version, or
-- one whole command line (a JSON array: the program, then its arguments).
CREATE TABLE mcp_local_blocks (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         UUID NOT NULL DEFAULT gen_random_uuid(),
    package    TEXT,
    command    JSONB,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CHECK (num_nonnulls(package, command) = 1),
    UNIQUE (tenant_id, package),
    UNIQUE (tenant_id, command)
);

ALTER TABLE mcp_local_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_local_blocks FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_local_blocks TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE mcp_local_blocks OWNER TO streamscope_app;

-- What a profile does with a skill or a local MCP server nobody approved.
-- No row: guided for both.
CREATE TABLE skills_mcp_settings (
    tenant_id      UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id     UUID NOT NULL,
    skills_mode    TEXT NOT NULL DEFAULT 'guided' CHECK (skills_mode IN ('open', 'guided', 'locked')),
    local_mcp_mode TEXT NOT NULL DEFAULT 'guided' CHECK (local_mcp_mode IN ('open', 'guided', 'locked')),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, profile_id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE skills_mcp_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE skills_mcp_settings FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skills_mcp_settings TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skills_mcp_settings OWNER TO streamscope_app;

-- A skill approved in a profile: one version of it. `installed`: written on
-- every developer's machine; otherwise the developer chooses it.
CREATE TABLE skills_mcp_skills (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    skill_id   UUID NOT NULL,
    version_id UUID NOT NULL,
    installed  BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, profile_id, skill_id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, skill_id, version_id) REFERENCES skill_versions(tenant_id, skill_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_skills_mcp_skills_version ON skills_mcp_skills (tenant_id, skill_id, version_id);

ALTER TABLE skills_mcp_skills ENABLE ROW LEVEL SECURITY;
ALTER TABLE skills_mcp_skills FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skills_mcp_skills TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skills_mcp_skills OWNER TO streamscope_app;

-- A local MCP server approved in a profile. `installed` as for a skill.
CREATE TABLE skills_mcp_servers (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    server_id  UUID NOT NULL,
    installed  BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, profile_id, server_id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, server_id) REFERENCES mcp_local_servers(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_skills_mcp_servers_server ON skills_mcp_servers (tenant_id, server_id);

ALTER TABLE skills_mcp_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE skills_mcp_servers FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON skills_mcp_servers TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE skills_mcp_servers OWNER TO streamscope_app;

-- What a developer asked their administrator for, and the answer.
-- `content` is typed by `kind`; `content_key` is the SHA-256 of the same question in
-- one form, so one person has one open request for it in a workspace.
CREATE TABLE access_requests (
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     UUID NOT NULL,
    user_id          UUID NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('network', 'skill', 'local_server')),
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'approved', 'declined', 'withdrawn')),
    content          JSONB NOT NULL,
    content_key      TEXT NOT NULL,
    reason           TEXT NOT NULL DEFAULT '',
    -- The line the developer reads with the decision.
    answer           TEXT NOT NULL DEFAULT '',
    decided_at       TIMESTAMPTZ,
    -- When the person who asked was shown the answer; NULL: not yet.
    answer_seen_at   TIMESTAMPTZ,
    -- What was sent for a skill; dropped with a refusal.
    skill_version_id UUID,
    -- The destination list a network approval made: a second one adds to it.
    list_id          UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CHECK ((status IN ('approved', 'declined')) = (decided_at IS NOT NULL)),
    CHECK (answer_seen_at IS NULL OR decided_at IS NOT NULL),
    FOREIGN KEY (tenant_id, workspace_id) REFERENCES workspaces(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, skill_version_id) REFERENCES skill_versions(tenant_id, id) ON DELETE SET NULL (skill_version_id),
    FOREIGN KEY (tenant_id, list_id) REFERENCES destination_lists(tenant_id, id) ON DELETE SET NULL (list_id)
);

CREATE UNIQUE INDEX access_requests_one_open
    ON access_requests (tenant_id, user_id, workspace_id, kind, content_key) WHERE status = 'open';
CREATE INDEX idx_access_requests_status    ON access_requests (tenant_id, status, created_at DESC);
CREATE INDEX idx_access_requests_user      ON access_requests (tenant_id, user_id, created_at DESC);
CREATE INDEX idx_access_requests_workspace ON access_requests (tenant_id, workspace_id);
CREATE INDEX idx_access_requests_version   ON access_requests (tenant_id, skill_version_id) WHERE skill_version_id IS NOT NULL;
CREATE INDEX idx_access_requests_list      ON access_requests (tenant_id, list_id) WHERE list_id IS NOT NULL;

ALTER TABLE access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_requests FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON access_requests TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE access_requests OWNER TO streamscope_app;
