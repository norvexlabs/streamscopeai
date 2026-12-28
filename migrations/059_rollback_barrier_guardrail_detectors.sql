-- A guardrail runs detectors on each text; an expert reads finished sessions.
--   detectors                a classifier, called at an address, or a question put to a
--                            decision model: `kind`. A question's `model` is an alias
--                            the Agent workspace may use; NULL: the guardrail's default
--                            decision model (`system_settings`, key
--                            `guardrail_decision_model`).
--   guardrail_checks         one row for each detector on each text of a profile, of the
--                            kind `classifier:<id>`, `question:<id>` or `pii`. NULL = no value of its own:
--                            a Layered profile follows the Default's row of the same
--                            text and kind, any other takes the built-in value; under
--                            a lock of the Default's, every profile follows its row.
--     threshold              a classifier's score from which it is a finding.
--     level                  how serious a finding is.
--     notify                 whether a finding is told to the administrators.
--     spotlight              the page read is marked as one (`web_pages`, a classifier).
--   expert_questions         what an expert asks about finished sessions, and only those.
--   expert_results           what came of what the detectors read: the questions since
--                            058, the classifiers and personal information from here on.
--     detector_kind          `question`, `classifier` or `pii`. `question` is the digest
--                            of what was asked; NULL for the other two.
--     times                  how many texts the row is about.
--
-- A rollback barrier: the previous release reads the default detector, the picks and the
-- profile columns dropped here for every configuration body. The way back is the backup
-- taken before the upgrade.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, one list of detectors
ALTER TABLE detectors
    ADD COLUMN kind          TEXT NOT NULL DEFAULT 'classifier' CHECK (kind IN ('classifier', 'question')),
    ADD COLUMN type          TEXT,
    ADD COLUMN instructions  TEXT CHECK (btrim(instructions) <> ''),
    ADD COLUMN criteria      JSONB,
    ADD COLUMN counts        JSONB,
    ADD COLUMN flag_from     REAL CHECK (flag_from > 0 AND flag_from <= 1),
    ALTER COLUMN protocol DROP NOT NULL,
    ALTER COLUMN url DROP NOT NULL,
    ADD CONSTRAINT detectors_whole CHECK (
        CASE kind
            WHEN 'classifier' THEN protocol IS NOT NULL AND url IS NOT NULL
                 AND num_nonnulls(type, instructions, criteria, counts, flag_from) = 0
            ELSE type IS NOT NULL AND instructions IS NOT NULL AND flag_from IS NOT NULL
                 AND num_nonnulls(protocol, url, encrypted_credential) = 0
        END),
    -- What a check's key names: a question is never used as a classifier.
    ADD CONSTRAINT detectors_id_kind UNIQUE (tenant_id, id, kind);
-- migration-lint: allow cross_migration, every row says what it is
ALTER TABLE detectors ALTER COLUMN kind DROP DEFAULT;

-- migration-lint: allow cross_migration, a check has its own values for each detector
ALTER TABLE guardrail_checks
    ADD COLUMN threshold  REAL CHECK (threshold >= 0 AND threshold <= 1),
    ADD COLUMN level      TEXT CHECK (level IN ('minor', 'major')),
    ADD COLUMN notify     BOOLEAN,
    ADD COLUMN spotlight  BOOLEAN,
    DROP CONSTRAINT guardrail_checks_expert;
-- migration-lint: allow drop_column, a check names a detector, not an expert
ALTER TABLE guardrail_checks DROP COLUMN expert_id;

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser. What ran before runs after, with the same values.
--
-- INVARIANT: who read for prompt injection was the detector the profile picked, else the
-- one its Default picked, else the tenant's default; under a lock, the Default's. With
-- none of them nothing ran, and nothing is written.
DO $$
DECLARE
    t UUID;
    d UUID;           -- the tenant's default detector
    base RECORD;      -- the Default profile's sensitivity
    marks BOOLEAN;    -- the two tenant-wide switches
    tells BOOLEAN;
    any_lock BOOLEAN; -- the Default locks a check of prompt injection
    x RECORD;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- 1. The questions asked while a request passes, under their own ids: what they
        -- found stays theirs. An export rule names a question, so where two have one
        -- name it is the classifier that gets another.
        FOR x IN SELECT c.id, c.name FROM detectors c
                  WHERE c.tenant_id = t
                    AND EXISTS (SELECT 1 FROM expert_questions q WHERE q.tenant_id = t AND q.name = c.name AND NOT 'session' = ANY(q.reads))
        LOOP
            UPDATE detectors c SET name = free.name, revision = c.revision + 1
              FROM (SELECT n.name FROM (
                        SELECT i, x.name || ' (classifier' || CASE WHEN i > 1 THEN ' ' || i ELSE '' END || ')' AS name
                          FROM generate_series(1, 1000) i) n
                     WHERE NOT EXISTS (SELECT 1 FROM detectors o WHERE o.tenant_id = t AND o.name = n.name)
                       AND NOT EXISTS (SELECT 1 FROM expert_questions o WHERE o.tenant_id = t AND o.name = n.name)
                     ORDER BY n.i LIMIT 1) free
             WHERE c.tenant_id = t AND c.id = x.id;
        END LOOP;
        INSERT INTO detectors (tenant_id, id, name, kind, model, type, instructions, criteria, counts, flag_from, updated_at)
        SELECT t, q.expert_id, q.name, 'question', q.model, q.type, q.instructions, q.criteria, q.counts, q.flag_from, q.updated_at
          FROM expert_questions q JOIN agent_experts e ON e.tenant_id = t AND e.id = q.expert_id
         WHERE q.tenant_id = t AND NOT 'session' = ANY(q.reads) AND NOT e.suppressed;

        SELECT c.id INTO d FROM detectors c WHERE c.tenant_id = t AND c.is_guardrail_default;
        SELECT p.id, COALESCE(CASE WHEN g.own_threshold BETWEEN 0 AND 1 THEN g.own_threshold END, 0.9)::real AS threshold INTO base
          FROM profiles p LEFT JOIN guardrail_policies g ON g.tenant_id = t AND g.profile_id = p.id
         WHERE p.tenant_id = t AND p.kind = 'guardrail' AND p.is_default;
        SELECT COALESCE(bool_or(s.value->'spotlight' = 'true'), true) AND NOT COALESCE(bool_or(s.value->'spotlight' = 'false'), false),
               COALESCE(bool_or(s.value->'notify_on_detection' = 'true'), false)
          INTO marks, tells
          FROM system_settings s WHERE s.tenant_id = t AND s.key = 'guardrail';
        SELECT EXISTS (SELECT 1 FROM guardrail_checks c
                        WHERE c.tenant_id = t AND c.profile_id = base.id AND c.kind = 'injection' AND c.locked) INTO any_lock;

        -- 2. The kind of a question's check, and how serious it said a finding is.
        UPDATE guardrail_checks c
           SET kind = 'question:' || substr(c.kind, 8), level = q.level
          FROM expert_questions q
         WHERE c.tenant_id = t AND c.kind LIKE 'expert:%' AND q.tenant_id = t AND q.expert_id = substr(c.kind, 8)::uuid;

        -- 3. Prompt injection. `whole` states every value, so that nothing is followed;
        -- `own` is what a Layered profile says on the detector it shares with the Default.
        INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind, mode, on_error, threshold, locked, notify, spotlight)
        WITH places(checkpoint, built_in) AS (VALUES
                ('user_messages', 'off'), ('client_tool_results', 'off'), ('mcp_results', 'off'),
                ('tool_descriptions', 'off'), ('web_pages', 'observe'), ('agent_content', 'observe')),
        picks AS (
            SELECT DISTINCT ON (k.profile_id, k.checkpoint) k.profile_id, k.checkpoint, k.detector_id
              FROM guardrail_check_detectors k
             WHERE k.tenant_id = t AND k.kind = 'injection'
             ORDER BY k.profile_id, k.checkpoint, k.step, k.detector_id),
        said AS (
            SELECT p.id AS profile_id, p.is_default, NOT p.is_default AND NOT p.standalone AS layered, l.checkpoint, l.built_in,
                   c.mode, c.on_error, COALESCE(c.locked, false) AS locked, k.detector_id AS pick,
                   CASE WHEN g.own_threshold BETWEEN 0 AND 1 THEN g.own_threshold END AS threshold
              FROM profiles p CROSS JOIN places l
              LEFT JOIN guardrail_policies g ON g.tenant_id = t AND g.profile_id = p.id
              LEFT JOIN guardrail_checks c ON c.tenant_id = t AND c.profile_id = p.id AND c.checkpoint = l.checkpoint AND c.kind = 'injection'
              LEFT JOIN picks k ON k.profile_id = p.id AND k.checkpoint = l.checkpoint
             WHERE p.tenant_id = t AND p.kind = 'guardrail'),
        settled AS (
            SELECT s.profile_id, s.is_default, s.layered, s.checkpoint,
                   s.mode AS own_mode, s.on_error AS own_on_error,
                   CASE WHEN any_lock AND s.threshold IS NOT NULL THEN LEAST(s.threshold, base.threshold) ELSE s.threshold END AS own_threshold,
                   b.locked,
                   COALESCE(b.pick, d) AS base_detector,
                   COALESCE(b.mode, b.built_in) AS base_mode,
                   CASE WHEN b.locked THEN COALESCE(b.pick, d)
                        WHEN s.layered THEN COALESCE(s.pick, b.pick, d)
                        ELSE COALESCE(s.pick, d) END AS detector,
                   COALESCE(s.mode, CASE WHEN s.layered THEN b.mode END, s.built_in) AS mode,
                   COALESCE(s.on_error, CASE WHEN s.layered THEN b.on_error END, 'open') AS on_error,
                   LEAST(COALESCE(s.threshold, CASE WHEN s.layered THEN base.threshold ELSE 0.9 END),
                         CASE WHEN any_lock THEN base.threshold END)::real AS threshold
              FROM said s JOIN said b ON b.is_default AND b.checkpoint = s.checkpoint),
        whole AS (
            SELECT profile_id, checkpoint, detector, mode, on_error, threshold, is_default AND locked AS locked, tells AS notify,
                   CASE WHEN checkpoint = 'web_pages' THEN marks END AS spotlight
              FROM settled
             -- One the Default locks runs whatever the profile says: its values count.
             WHERE detector IS NOT NULL AND (mode <> 'off' OR (locked AND NOT layered))
               AND NOT (layered AND detector IS NOT DISTINCT FROM base_detector AND base_mode <> 'off')),
        own AS (
            SELECT profile_id, checkpoint, detector, own_mode, own_on_error, own_threshold::real, false, NULL::boolean, NULL::boolean
              FROM settled
             WHERE layered AND detector = base_detector AND base_mode <> 'off'
               AND num_nonnulls(own_mode, own_on_error, own_threshold) > 0),
        -- The Default's detector, where a Layered profile has another in its place.
        instead AS (
            SELECT profile_id, checkpoint, base_detector, 'off', NULL::text, NULL::real, false, NULL::boolean, NULL::boolean
              FROM settled
             WHERE layered AND base_detector IS NOT NULL AND detector <> base_detector AND base_mode <> 'off')
        SELECT t, r.profile_id, r.checkpoint, 'classifier:' || r.detector, r.mode, r.on_error, r.threshold, r.locked, r.notify, r.spotlight
          FROM (SELECT * FROM whole UNION ALL SELECT * FROM own UNION ALL SELECT * FROM instead) r;

        DELETE FROM guardrail_checks WHERE tenant_id = t AND kind = 'injection';

        -- 4. Who was told of a finding: of each check, or of none. The built-in check of
        -- personal information has a row only to say so.
        IF tells THEN
            INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind)
            SELECT t, p.id, 'user_messages', 'pii' FROM profiles p
             WHERE p.tenant_id = t AND p.kind = 'guardrail' AND (p.is_default OR p.standalone)
            ON CONFLICT DO NOTHING;
            UPDATE guardrail_checks SET notify = true
             WHERE tenant_id = t AND notify IS NULL
               AND mode IS DISTINCT FROM 'off';
        END IF;

        -- 5. The default decision model of each area is its own from here on.
        INSERT INTO system_settings (tenant_id, key, value)
        SELECT t, 'guardrail_decision_model', s.value FROM system_settings s WHERE s.tenant_id = t AND s.key = 'decision_models';
        DELETE FROM system_settings WHERE tenant_id = t AND key IN ('guardrail', 'guardrail_credential');

        -- migration-lint: allow incompatible_rows, a question asked while a request passes is a detector, no expert
        DELETE FROM agent_experts e USING expert_questions q
         WHERE e.tenant_id = t AND q.tenant_id = t AND q.expert_id = e.id AND NOT 'session' = ANY(q.reads);
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;

-- No cascade: a detector that a profile uses is not deleted. Not RESTRICT either, which
-- would refuse the deletion of a tenant, where both tables go together.
-- migration-lint: allow cross_migration, a check names a detector
ALTER TABLE guardrail_checks
    ADD COLUMN detector_id UUID GENERATED ALWAYS AS
        (CASE WHEN kind LIKE '%:%' THEN split_part(kind, ':', 2)::uuid END) STORED,
    ADD COLUMN detector_kind TEXT GENERATED ALWAYS AS
        (CASE WHEN kind LIKE '%:%' THEN split_part(kind, ':', 1) END) STORED,
    ADD CONSTRAINT guardrail_checks_detector FOREIGN KEY (tenant_id, detector_id, detector_kind) REFERENCES detectors(tenant_id, id, kind);
-- migration-lint: allow cross_migration, who uses a detector, asked before it is deleted
CREATE INDEX guardrail_checks_by_detector ON guardrail_checks (tenant_id, detector_id) WHERE detector_id IS NOT NULL;

-- migration-lint: allow drop_table, each check names its detector
DROP TABLE guardrail_check_detectors;
-- migration-lint: allow drop_column, there is no default detector
ALTER TABLE detectors DROP COLUMN is_guardrail_default;

-- What is left is how a profile finds and masks personal information.
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN enabled;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN mode;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN scan_inbound;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN scan_mcp_results;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN threshold;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN fail_mode;
-- migration-lint: allow drop_column, written for the release before 048
ALTER TABLE guardrail_policies DROP COLUMN pii;
-- migration-lint: allow drop_column, each check has its own
ALTER TABLE guardrail_policies DROP COLUMN own_threshold;

-- An expert reads finished sessions: the two checks on `reads` go with it.
-- migration-lint: allow drop_column, an expert reads finished sessions alone
ALTER TABLE expert_questions DROP COLUMN reads;
-- migration-lint: allow set_not_null, only the questions about sessions are left, and each has one
ALTER TABLE expert_questions ALTER COLUMN max_bytes SET NOT NULL;
-- No configuration body holds it any more.
DROP TRIGGER config_bump_ins   ON expert_questions;
DROP TRIGGER config_bump_upd   ON expert_questions;
DROP TRIGGER config_bump_del   ON expert_questions;
DROP TRIGGER config_bump_trunc ON expert_questions;

-- migration-lint: allow cross_migration, the results of every detector
ALTER TABLE expert_results
    ADD COLUMN detector_kind  TEXT NOT NULL DEFAULT 'question',
    ADD COLUMN category       TEXT,
    ADD COLUMN notify         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN times          INTEGER NOT NULL DEFAULT 1 CHECK (times > 0),
    ALTER COLUMN question DROP NOT NULL;
