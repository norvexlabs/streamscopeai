-- The questions an organisation asks a decision model about a text. A guardrail check
-- of the kind `question:<id>` asks one; who answers it, and from which probability on
-- the answer is a finding, is that check's to say (`guardrail_check_detectors`).
--   type          how it is answered: yes or no (`noul`), one of several options
--                 (`choice`), one of several ordered levels (`score`). The API
--                 checks it; a reader that does not know one does not ask it.
--   criteria      the options `[{name, description}]`, or the levels `[text, …]`; an
--                 array, because their order is part of the question. NULL for `noul`.
--   counts        which answers are a finding, a list: names of options, or places of
--                 levels from 0. The lowest level can be the one that counts.
--   question_id   the question a check's kind names, held by a key: another tenant's
--                 is refused, and one a check still names is not deleted. No cascade:
--                 a deletion says first what becomes of its checks.
--
-- The previous release neither reads the new table nor names the new columns in a
-- write. It does not run a check of a kind it does not know.

SET LOCAL lock_timeout = '15s';

CREATE TABLE detector_questions (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL CHECK (btrim(name) <> ''),
    type          TEXT NOT NULL,
    instructions  TEXT NOT NULL CHECK (btrim(instructions) <> ''),
    criteria      JSONB,
    counts        JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT detector_questions_name_taken UNIQUE (tenant_id, name)
);

ALTER TABLE detector_questions ENABLE ROW LEVEL SECURITY;
ALTER TABLE detector_questions FORCE  ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detector_questions TO streamscope_app
    USING (tenant_id = current_tenant_id());

ALTER TABLE detector_questions OWNER TO streamscope_app;

-- migration-lint: allow cross_migration, an additive generated column and its key on guardrail_checks (048) — the previous release neither reads it nor names it in a write
ALTER TABLE guardrail_checks
    ADD COLUMN question_id UUID GENERATED ALWAYS AS
        (CASE WHEN kind LIKE 'question:%' THEN substr(kind, 10)::uuid END) STORED,
    ADD CONSTRAINT guardrail_checks_question FOREIGN KEY (tenant_id, question_id) REFERENCES detector_questions(tenant_id, id);

-- A check's detectors are stored without a row of the check itself, so they hold the
-- question too.
-- migration-lint: allow cross_migration, an additive generated column and its key on guardrail_check_detectors (050) — the previous release neither reads it nor names it in a write
ALTER TABLE guardrail_check_detectors
    ADD COLUMN question_id UUID GENERATED ALWAYS AS
        (CASE WHEN kind LIKE 'question:%' THEN substr(kind, 10)::uuid END) STORED,
    ADD CONSTRAINT guardrail_check_detectors_question FOREIGN KEY (tenant_id, question_id) REFERENCES detector_questions(tenant_id, id);

-- A change of a question is a change of the tenant's configuration body.
DO $$
DECLARE
    config_body_tables text[] := ARRAY[
        'detector_questions'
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
