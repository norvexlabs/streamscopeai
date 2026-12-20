-- Sending sessions to a destination (OpenTelemetry), by hand or when a rule of the
-- workspace's export profile matches.
--
--   export_destinations  where an organisation may send its sessions.
--   export_rules         what an export profile (`profiles.kind = 'export'`) sends
--                        where: the rules of a profile, each with its trigger.
--   export_deliveries    what is to be sent, and what was. One row per destination
--                        and session, and one per security event.
--   export_cursors       how far the sessions' landing order (`sessions.landed_xid`)
--                        was read for rules.
--
-- The previous release reads none of them, and leaves a profile of a kind it does not
-- know out of the configuration it builds.

SET LOCAL lock_timeout = '15s';

CREATE TABLE export_destinations (
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id                UUID NOT NULL DEFAULT gen_random_uuid(),
    name              TEXT NOT NULL CHECK (btrim(name) <> ''),
    -- The OTLP/HTTP base address: `/v1/traces` and `/v1/logs` are appended.
    url               TEXT NOT NULL CHECK (url <> ''),
    -- The request headers, a JSON object encrypted whole, and their names in clear.
    encrypted_headers TEXT,
    header_names      TEXT[] NOT NULL DEFAULT '{}',
    enabled           BOOLEAN NOT NULL DEFAULT true,
    -- Whether it takes OTLP logs, which security events are.
    accepts_events    BOOLEAN NOT NULL DEFAULT false,
    -- The last exchange with it: when one succeeded, and why the latest failed, in
    -- words of ours (never the destination's answer). NULL after a success.
    last_success_at   TIMESTAMPTZ,
    last_error        TEXT,
    last_error_at     TIMESTAMPTZ,
    -- After a failure nothing is sent to it before this.
    retry_at          TIMESTAMPTZ,
    failures          INTEGER NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

ALTER TABLE export_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_destinations FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_destinations TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE export_destinations OWNER TO streamscope_app;

CREATE TABLE export_rules (
    tenant_id      UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id             UUID NOT NULL DEFAULT gen_random_uuid(),
    profile_id     UUID NOT NULL,
    destination_id UUID NOT NULL,
    position       INTEGER NOT NULL DEFAULT 0,
    -- What it sends on, tagged by `type`, with that trigger's own settings.
    trigger        JSONB NOT NULL,
    sends          TEXT NOT NULL CHECK (sends IN ('session', 'event', 'both')),
    content_level  TEXT NOT NULL CHECK (content_level IN ('metadata', 'redacted', 'full')),
    -- The first send of a session does not wait for it to go quiet.
    at_once        BOOLEAN NOT NULL DEFAULT false,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, destination_id) REFERENCES export_destinations(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_export_rules_profile     ON export_rules (tenant_id, profile_id, position);
CREATE INDEX idx_export_rules_destination ON export_rules (tenant_id, destination_id);

ALTER TABLE export_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_rules FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_rules TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE export_rules OWNER TO streamscope_app;

CREATE TABLE export_deliveries (
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id                 UUID NOT NULL DEFAULT gen_random_uuid(),
    destination_id     UUID NOT NULL,
    session_id         UUID NOT NULL,
    -- '' = the session itself; else the security event's stable name.
    event_key          TEXT NOT NULL DEFAULT '',
    event              JSONB,
    -- The rules that asked for it. Not what it is sent at: the level is worked out
    -- from the rules as they stand when it is sent.
    rule_ids           UUID[] NOT NULL DEFAULT '{}',
    -- An administrator asked for it; cleared once it was sent.
    manual             BOOLEAN NOT NULL DEFAULT false,
    -- The request_number the last such ask was made at: a send that read it, or a
    -- later one, has answered it.
    manual_number      BIGINT NOT NULL DEFAULT 0,
    at_once            BOOLEAN NOT NULL DEFAULT false,
    state              TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'sent', 'failed')),
    -- Moved by every request for it. A send marks the row sent only while this is
    -- still what it read, so a request that came during the send is not lost.
    request_number     BIGINT NOT NULL DEFAULT 1,
    first_requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    due_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts           INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT,
    sent_at            TIMESTAMPTZ,
    -- The spans the destination holds (8 bytes each, only ever added to), and the
    -- highest level it was sent at.
    sent_spans         BYTEA NOT NULL DEFAULT ''::bytea,
    sent_level         TEXT CHECK (sent_level IN ('metadata', 'redacted', 'full')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, destination_id, session_id, event_key),
    CHECK ((event_key = '') = (event IS NULL)),
    FOREIGN KEY (tenant_id, destination_id) REFERENCES export_destinations(tenant_id, id) ON DELETE CASCADE,
    -- A delivery goes with its session.
    -- migration-lint: allow cross_migration, a reference to sessions (001) from a new table — the previous release deletes sessions and the rows cascade
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE
);

CREATE INDEX idx_export_deliveries_due     ON export_deliveries (tenant_id, due_at) WHERE state = 'waiting';
CREATE INDEX idx_export_deliveries_session ON export_deliveries (tenant_id, session_id);
CREATE INDEX idx_export_deliveries_created ON export_deliveries (tenant_id, created_at DESC);

ALTER TABLE export_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_deliveries FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_deliveries TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE export_deliveries OWNER TO streamscope_app;

-- There only while the organisation has a rule that sends by itself, so a rule added
-- later starts from then.
CREATE TABLE export_cursors (
    tenant_id  UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    landed_xid BIGINT NOT NULL,
    session_id UUID NOT NULL,
    -- When everything that had landed was last read.
    read_at    TIMESTAMPTZ NOT NULL
);

ALTER TABLE export_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_cursors FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON export_cursors TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE export_cursors OWNER TO streamscope_app;
