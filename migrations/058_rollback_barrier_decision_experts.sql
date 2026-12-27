-- An expert that asks a decision model one question: about each finished session, or
-- about each text or tool call as it passes.
--   expert_questions  what such an expert asks, one row for it. `reads` names what is
--                     read: `session` alone, `tool_calls` alone, or the places of
--                     texts. `model` is an alias the Agent workspace may use; NULL:
--                     the organisation's default decision model. `name` is the
--                     expert's own, held equal by its key, so that a new name is a
--                     change of the configuration body.
--     type, criteria, counts  as they were in `detector_questions` (051).
--   guardrail_checks  a check of the kind `expert:<id>` runs one while it happens.
--   expert_results    what came of each reading while it happens: one row for each
--                     expert and each text or call, those found clean and those not
--                     checked too. `probability` is NULL when there is no answer and
--                     `unchecked` says why: such a row is never counted as clean.
--                     `flagged` is what the gateway decided with `flag_from`, never
--                     decided again. `action` is what became of what was read.
--                     `question` is the digest of what was asked: rows of two are not
--                     comparable. `decision_*` name the audit row of the call to the
--                     model; NULL when none was made. No word that was read is here.
--   session_answers   the answer on a session, as in 052, with the same link.
--
-- `expert_results` is a fact, by week like the others. No foreign key to
-- `gateway_audit`: either row can be purged first.
--
-- A rollback barrier: decision models were detectors, asked the questions of
-- `detector_questions`. Those detectors, the questions, the checks and the experts that
-- asked them are deleted, not carried over, and the previous release reads what is
-- dropped here for every configuration body. The way back is the backup taken before
-- the upgrade.

SET LOCAL lock_timeout = '15s';

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser. The answers go with their experts.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        -- migration-lint: allow incompatible_rows, this release asks a decision model through an expert alone
        DELETE FROM agent_experts WHERE tenant_id = t AND 'session_question' = ANY(input_types);
        DELETE FROM guardrail_check_detectors p
         WHERE p.tenant_id = t
           AND (p.kind LIKE 'question:%'
                OR EXISTS (SELECT 1 FROM detectors d WHERE d.tenant_id = t AND d.id = p.detector_id AND d.protocol = 'decision'));
        DELETE FROM guardrail_checks WHERE tenant_id = t AND kind LIKE 'question:%';
        DELETE FROM detectors WHERE tenant_id = t AND protocol = 'decision';
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;

-- migration-lint: allow cross_migration, replaced by expert_questions; and the key that holds `expert_questions.name` equal
ALTER TABLE agent_experts
    DROP CONSTRAINT agent_experts_question_whole,
    DROP CONSTRAINT agent_experts_question,
    DROP CONSTRAINT agent_experts_question_detector,
    ADD CONSTRAINT agent_experts_id_axis UNIQUE (tenant_id, id, axis);
-- migration-lint: allow cross_migration, replaced by expert_questions
-- migration-lint: allow drop_column, replaced by expert_questions
ALTER TABLE agent_experts DROP COLUMN question_id;
-- migration-lint: allow cross_migration, replaced by expert_questions
-- migration-lint: allow drop_column, replaced by expert_questions
ALTER TABLE agent_experts DROP COLUMN question_detector_id;
-- migration-lint: allow cross_migration, replaced by expert_questions
-- migration-lint: allow drop_column, replaced by expert_questions
ALTER TABLE agent_experts DROP COLUMN question_flag_from;
-- migration-lint: allow cross_migration, replaced by expert_questions
-- migration-lint: allow drop_column, replaced by expert_questions
ALTER TABLE agent_experts DROP COLUMN question_max_bytes;
-- migration-lint: allow cross_migration, replaced by expert_questions
-- migration-lint: allow drop_column, replaced by expert_questions
ALTER TABLE agent_experts DROP COLUMN question_alert;

-- migration-lint: allow cross_migration, a check names no question
-- migration-lint: allow drop_column, a check names no question
ALTER TABLE guardrail_check_detectors DROP COLUMN question_id;
-- migration-lint: allow cross_migration, a detector decides with the profile's own threshold
-- migration-lint: allow drop_column, a detector decides with the profile's own threshold
ALTER TABLE guardrail_check_detectors DROP COLUMN flag_from;
-- migration-lint: allow cross_migration, a check names an expert
-- migration-lint: allow drop_column, a check names an expert
ALTER TABLE guardrail_checks DROP COLUMN question_id;
-- migration-lint: allow drop_table, replaced by expert_questions
DROP TABLE detector_questions;

CREATE TABLE expert_questions (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    expert_id     UUID NOT NULL,
    name          TEXT NOT NULL,
    reads         TEXT[] NOT NULL CHECK (cardinality(reads) > 0),
    type          TEXT NOT NULL,
    instructions  TEXT NOT NULL CHECK (btrim(instructions) <> ''),
    criteria      JSONB,
    counts        JSONB,
    flag_from     REAL NOT NULL CHECK (flag_from > 0 AND flag_from <= 1),
    model         TEXT CHECK (btrim(model) <> ''),
    -- How serious what it finds is.
    level         TEXT NOT NULL,
    -- The most of a session that is sent.
    max_bytes     INTEGER CHECK (max_bytes > 0),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, expert_id),
    FOREIGN KEY (tenant_id, expert_id, name) REFERENCES agent_experts(tenant_id, id, axis) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT expert_questions_read_one_moment CHECK (
        cardinality(reads) = 1 OR NOT reads && ARRAY['session', 'tool_calls']),
    CONSTRAINT expert_questions_of_a_session CHECK (
        (max_bytes IS NOT NULL) = ('session' = ANY(reads)))
);

ALTER TABLE expert_questions ENABLE ROW LEVEL SECURITY;
ALTER TABLE expert_questions FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON expert_questions TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE expert_questions OWNER TO streamscope_app;

-- No cascade: an expert a check still names is not deleted. A deletion says first what
-- becomes of its checks.
-- migration-lint: allow cross_migration, an additive generated column and its key on guardrail_checks (048)
ALTER TABLE guardrail_checks
    ADD COLUMN expert_id UUID GENERATED ALWAYS AS
        (CASE WHEN kind LIKE 'expert:%' THEN substr(kind, 8)::uuid END) STORED,
    ADD CONSTRAINT guardrail_checks_expert FOREIGN KEY (tenant_id, expert_id) REFERENCES expert_questions(tenant_id, expert_id);

-- Empty: every expert that had answers is deleted above.
-- migration-lint: allow cross_migration, who answered is a model by its alias
-- migration-lint: allow drop_column, who answered is a model by its alias
ALTER TABLE session_answers DROP COLUMN detector_name;
-- migration-lint: allow cross_migration, what is asked has the name of its expert
-- migration-lint: allow drop_column, what is asked has the name of its expert
ALTER TABLE session_answers DROP COLUMN question_name;
-- migration-lint: allow cross_migration, the table is empty
-- migration-lint: allow add_not_null, the table is empty
ALTER TABLE session_answers
    ADD COLUMN model_alias          TEXT NOT NULL,
    ADD COLUMN decision_request_id  UUID,
    ADD COLUMN decision_at          TIMESTAMPTZ;
-- From a Decision row back to the session it was asked about.
-- migration-lint: allow cross_migration, the table is empty
CREATE INDEX session_answers_decision ON session_answers (tenant_id, decision_request_id) WHERE decision_request_id IS NOT NULL;

CREATE TABLE expert_results (
    tenant_id            UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    request_id           UUID NOT NULL,
    timestamp            TIMESTAMPTZ NOT NULL,
    expert_id            UUID NOT NULL,
    -- Where what was read came from, and its place among those of the request.
    place                TEXT NOT NULL,
    item                 INTEGER NOT NULL,
    expert               TEXT NOT NULL,
    workspace_id         UUID NOT NULL,
    user_id              UUID NOT NULL,
    session_id           UUID,
    tool_use_id          TEXT,
    tool                 TEXT,
    probability          REAL,
    unchecked            TEXT,
    flag_from            REAL NOT NULL,
    level                TEXT NOT NULL,
    flagged              BOOLEAN NOT NULL,
    action               TEXT NOT NULL,
    question             TEXT NOT NULL,
    model_alias          TEXT,
    model                TEXT,
    duration_ms          INTEGER,
    decision_request_id  UUID,
    decision_at          TIMESTAMPTZ,
    -- What it comes to, as `gateway_audit.finding`; NULL: nothing was found, nothing stopped.
    finding              SMALLINT,
    PRIMARY KEY (tenant_id, request_id, timestamp, expert_id, place, item),
    CONSTRAINT expert_results_read_or_why CHECK ((probability IS NULL) = (unchecked IS NOT NULL)),
    CONSTRAINT expert_results_unread_is_no_flag CHECK (NOT flagged OR probability IS NOT NULL)
) PARTITION BY RANGE (timestamp);

CREATE TABLE expert_results_default PARTITION OF expert_results DEFAULT;

CREATE INDEX idx_expert_results_expert  ON expert_results (tenant_id, expert_id, timestamp DESC);
CREATE INDEX idx_expert_results_finding ON expert_results (tenant_id, timestamp DESC, request_id) WHERE finding IS NOT NULL;
CREATE INDEX idx_expert_results_session ON expert_results (tenant_id, session_id, timestamp) WHERE session_id IS NOT NULL;
-- From a Decision row back to what was read.
CREATE INDEX idx_expert_results_decision ON expert_results (tenant_id, decision_request_id) WHERE decision_request_id IS NOT NULL;

ALTER TABLE expert_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE expert_results FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON expert_results TO streamscope_app
    USING (tenant_id = current_tenant_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON expert_results TO streamscope_ingest;
CREATE POLICY ingest_all ON expert_results TO streamscope_ingest USING (true) WITH CHECK (true);

ALTER TABLE expert_results         OWNER TO streamscope_app;
ALTER TABLE expert_results_default OWNER TO streamscope_app;

-- The worst thing the checks of a request found, and of a session: 1 minor, 2 minor and
-- blocked, 3 major, 4 major and blocked. NULL: nothing, or a row from before this release.
-- migration-lint: allow cross_migration, an additive nullable column on gateway_audit (001)
ALTER TABLE gateway_audit
    ADD COLUMN finding      SMALLINT,
    -- The same without what an expert only recorded: what a member is shown.
    ADD COLUMN rule_finding SMALLINT;
-- Few requests have one: the lists that ask for them read this, not every request.
-- migration-lint: allow cross_migration, no stored row has a finding yet, so the index is built empty (001)
CREATE INDEX idx_gateway_audit_finding ON gateway_audit (tenant_id, timestamp DESC) WHERE finding IS NOT NULL;
-- migration-lint: allow cross_migration, an additive nullable column on sessions (001)
ALTER TABLE sessions
    ADD COLUMN finding            SMALLINT,
    -- The request it is in; NULL when it is of the whole session.
    ADD COLUMN finding_request_id UUID,
    ADD COLUMN finding_at         TIMESTAMPTZ,
    -- As on gateway_audit: what a member is shown where experts' alerts are not, and
    -- the request it is in.
    ADD COLUMN rule_finding            SMALLINT,
    ADD COLUMN rule_finding_request_id UUID,
    ADD COLUMN rule_finding_at         TIMESTAMPTZ,
    -- What an administrator flagged it as, which no check changes: 1 minor, 3 major.
    ADD COLUMN flag               SMALLINT CHECK (flag IN (1, 3)),
    ADD COLUMN flag_note          TEXT,
    ADD COLUMN flagged_by         TEXT,
    ADD COLUMN flagged_at         TIMESTAMPTZ,
    -- What every list, filter and count reads: the worse of the two.
    ADD COLUMN signal             SMALLINT GENERATED ALWAYS AS (GREATEST(finding, flag)) VIRTUAL,
    ADD CONSTRAINT sessions_flag_is_someones CHECK ((flag IS NULL) = (flagged_by IS NULL) AND (flag IS NOT NULL OR flag_note IS NULL));

-- What the experts found in a session that was over, one row for each thing. `score`
-- is that of the answer it was found by, whatever a later answer says.
CREATE TABLE session_findings (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id          UUID NOT NULL DEFAULT gen_random_uuid(),
    session_id  UUID NOT NULL,
    expert      TEXT NOT NULL,
    finding     SMALLINT NOT NULL,
    note        TEXT,
    score       REAL,
    flag_from   REAL,
    found_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE
);
CREATE INDEX session_findings_session ON session_findings (tenant_id, session_id);

ALTER TABLE session_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_findings FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON session_findings TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE session_findings OWNER TO streamscope_app;

-- A change of what an expert asks is a change of the tenant's configuration body.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'expert_questions'
    ];
    t text;
BEGIN
    FOREACH t IN ARRAY config_body_tables LOOP
        EXECUTE format(
            'CREATE TRIGGER config_bump_ins AFTER INSERT ON %I REFERENCING NEW TABLE AS new_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_upd AFTER UPDATE ON %I REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_del AFTER DELETE ON %I REFERENCING OLD TABLE AS old_rows '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
        EXECUTE format(
            'CREATE TRIGGER config_bump_trunc AFTER TRUNCATE ON %I '
            'FOR EACH STATEMENT EXECUTE FUNCTION config_bump(%L)', t, 'tenant_id');
    END LOOP;
END
$$;
