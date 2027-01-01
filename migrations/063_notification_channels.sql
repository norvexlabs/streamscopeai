-- Notifications sent to a chat channel or a webhook.
--
--   notification_channels    where an organisation has its notifications sent.
--   notification_deliveries  what is to be sent there, and what was: one row per
--                            notification and channel.
--
-- The previous release reads neither.

SET LOCAL lock_timeout = '15s';

CREATE TABLE notification_channels (
    tenant_id                UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id                       UUID NOT NULL DEFAULT gen_random_uuid(),
    name                     TEXT NOT NULL CHECK (btrim(name) <> ''),
    kind                     TEXT NOT NULL CHECK (kind IN ('slack', 'mattermost', 'webhook')),
    -- The whole address is a credential: who has it can post. Only its host is in clear.
    encrypted_url            TEXT NOT NULL,
    url_host                 TEXT NOT NULL,
    -- What a webhook's messages are signed with.
    encrypted_signing_secret TEXT,
    -- The kinds it takes; NULL = every kind, the ones to come included.
    notification_kinds       TEXT[],
    min_severity             SMALLINT NOT NULL DEFAULT 0 CHECK (min_severity BETWEEN 0 AND 2),
    -- The workspaces it takes; NULL = all. The id of a deleted one stays and matches
    -- nothing, so a deletion never widens what a channel is sent.
    workspace_ids            UUID[],
    -- Whether it also takes what concerns no single workspace.
    organisation_wide        BOOLEAN NOT NULL DEFAULT true,
    enabled                  BOOLEAN NOT NULL DEFAULT true,
    -- The last exchange with it: when one succeeded, and why the latest failed, in
    -- words of ours. NULL after a success.
    last_success_at          TIMESTAMPTZ,
    last_error               TEXT,
    last_error_at            TIMESTAMPTZ,
    -- After a failure nothing is sent to it before this.
    retry_at                 TIMESTAMPTZ,
    failures                 INTEGER NOT NULL DEFAULT 0,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name),
    CHECK ((kind = 'webhook') = (encrypted_signing_secret IS NOT NULL))
);

ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_channels FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notification_channels TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE notification_channels OWNER TO streamscope_app;

CREATE TABLE notification_deliveries (
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel_id      UUID NOT NULL,
    notification_id UUID NOT NULL,
    state           TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'sent', 'failed')),
    -- Moved when the notification grows. A send marks the row sent only while this is
    -- still what it read, so a growth that came during the send is not lost.
    revision        BIGINT NOT NULL DEFAULT 1,
    due_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Since when it waits: it is given up after a day.
    waiting_since   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error      TEXT,
    sent_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, channel_id, notification_id),
    FOREIGN KEY (tenant_id, channel_id) REFERENCES notification_channels(tenant_id, id) ON DELETE CASCADE,
    -- migration-lint: allow cross_migration, a reference to notifications (001) from a new table — the previous release deletes notifications and the rows cascade
    FOREIGN KEY (tenant_id, notification_id) REFERENCES notifications(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_notification_deliveries_due          ON notification_deliveries (tenant_id, due_at) WHERE state = 'waiting';
CREATE INDEX idx_notification_deliveries_notification ON notification_deliveries (tenant_id, notification_id);

ALTER TABLE notification_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_deliveries FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notification_deliveries TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE notification_deliveries OWNER TO streamscope_app;

-- The day an upstream server's credential ends, as its administrator entered it.
-- migration-lint: allow cross_migration, an additive nullable column on upstream_servers (001) — the previous release neither reads it nor names it in a write
ALTER TABLE upstream_servers ADD COLUMN credential_expires_at TIMESTAMPTZ;
