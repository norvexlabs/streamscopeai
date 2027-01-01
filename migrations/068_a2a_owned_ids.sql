-- Whose each task and conversation of an A2A agent is.
--
-- An agent has one caller, the gateway, and keeps the tasks of everyone who goes
-- through it together: this table is what tells them apart. The previous release
-- does not read it.

SET LOCAL lock_timeout = '15s';

CREATE TABLE a2a_owned_ids (
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- SHA-256 of the address of the agent, with the `tenant` of its card. Not its
    -- registration: an agent registered twice, or again after a delete, keeps one store
    -- of tasks behind every one of them.
    agent_key    BYTEA NOT NULL CHECK (octet_length(agent_key) = 32),
    kind         TEXT NOT NULL CHECK (kind IN ('task', 'context')),
    -- SHA-256 of the id: the agent chooses it, and its length.
    id_key       BYTEA NOT NULL CHECK (octet_length(id_key) = 32),
    -- The owner is an account in a workspace. No reference to either: a row that went
    -- with its owner would leave the id free for the next person to take, while the
    -- agent still holds the conversation.
    workspace_id UUID NOT NULL,
    account_id   UUID NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Moved at most once a day. A task not used for the retention period is
    -- forgotten, and then no one's; a context only once no agent has the address.
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- The agent last: a conversation is also looked for at every agent.
    PRIMARY KEY (tenant_id, kind, id_key, agent_key)
);

-- What the purge reads.
CREATE INDEX idx_a2a_owned_ids_last_used ON a2a_owned_ids (tenant_id, kind, agent_key, last_used_at);

ALTER TABLE a2a_owned_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE a2a_owned_ids FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON a2a_owned_ids TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE a2a_owned_ids OWNER TO streamscope_app;
