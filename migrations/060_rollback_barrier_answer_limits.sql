-- Each answer of a question has its own limit, and so has each classifier.
--   criteria       of a question: its answers, each that is a problem with the probability
--                  from which it is one. `noul`: `{"problem_from": p}`; `choice`:
--                  `[{"name", "description"?, "problem_from"?}, …]`; `score`:
--                  `[{"text", "problem_from"?}, …]`. Nothing is added up.
--   detectors.problem_from
--                  the score from which what a classifier says is a problem; NULL for a
--                  hosted one, which decides by the policy set at its vendor.
--   answer         of a result: the answer that decided, in the question's words, and
--                  `probability` and `flag_from` are that answer's. NULL for a detector
--                  that is not a question, when nothing was read, and on the rows from
--                  before. `flag_from` is NULL where nothing was held against a limit.
--
-- A rollback barrier: the previous release reads `counts`, `flag_from` and a check's
-- `threshold` for every configuration body. The way back is the backup taken before the
-- upgrade.

SET LOCAL lock_timeout = '15s';

-- The answers of a question stored as `kind`, `was` and `counted`, each of those counted
-- with the limit `at_least`. One this release cannot read stays as it is.
CREATE FUNCTION answers_with_limits(kind TEXT, was JSONB, counted JSONB, at_least REAL) RETURNS JSONB
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN kind = 'noul' THEN jsonb_build_object('problem_from', at_least)
        WHEN kind = 'choice' AND jsonb_typeof(was) = 'array' THEN (
            SELECT jsonb_agg(CASE WHEN counted @> jsonb_build_array(o.value -> 'name')
                                  THEN o.value || jsonb_build_object('problem_from', at_least) ELSE o.value END ORDER BY o.ordinality)
              FROM jsonb_array_elements(was) WITH ORDINALITY o)
        WHEN kind = 'score' AND jsonb_typeof(was) = 'array' THEN (
            SELECT jsonb_agg(CASE WHEN counted @> jsonb_build_array(l.ordinality - 1)
                                  THEN jsonb_build_object('text', l.value, 'problem_from', at_least)
                                  ELSE jsonb_build_object('text', l.value) END ORDER BY l.ordinality)
              FROM jsonb_array_elements(was) WITH ORDINALITY l)
        ELSE was
    END
$$;

-- migration-lint: allow cross_migration, each answer and each classifier has its own limit
ALTER TABLE detectors
    ADD COLUMN problem_from REAL CHECK (problem_from > 0 AND problem_from <= 1),
    DROP CONSTRAINT detectors_whole;
-- migration-lint: allow cross_migration, the answer that decided
ALTER TABLE expert_results ADD COLUMN answer TEXT, ALTER COLUMN flag_from DROP NOT NULL;
-- migration-lint: allow cross_migration, the answer that decided
ALTER TABLE session_answers ADD COLUMN answer TEXT, ALTER COLUMN flag_from DROP NOT NULL;
-- migration-lint: allow cross_migration, the answer that decided
ALTER TABLE session_findings ADD COLUMN answer TEXT;

-- Tenant by tenant under its GUC: the tables are FORCE RLS, and on a managed PostgreSQL
-- the migrator is not a superuser.
DO $$
DECLARE
    t UUID;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        -- migration-lint: allow incompatible_rows, the previous release cannot read these answers
        UPDATE detectors SET criteria = answers_with_limits(type, criteria, counts, flag_from), revision = revision + 1
         WHERE tenant_id = t AND kind = 'question';
        UPDATE expert_questions SET criteria = answers_with_limits(type, criteria, counts, flag_from) WHERE tenant_id = t;
        -- An answer keeps the question as it was asked. What decided is known where one
        -- answer alone was a problem: `probability` is its own.
        UPDATE session_answers a
           SET question = (a.question - 'counts')
                   || jsonb_build_object('criteria', answers_with_limits(a.question ->> 'type', NULLIF(a.question -> 'criteria', 'null'),
                                                                         a.question -> 'counts', a.flag_from)),
               answer = CASE WHEN a.probability IS NULL THEN NULL
                             WHEN a.question ->> 'type' = 'noul' THEN 'yes'
                             WHEN jsonb_typeof(a.question -> 'counts') <> 'array' OR jsonb_array_length(a.question -> 'counts') <> 1 THEN NULL
                             WHEN a.question ->> 'type' = 'choice' THEN a.question -> 'counts' ->> 0
                             WHEN a.question ->> 'type' = 'score' THEN a.question -> 'criteria' ->> (a.question -> 'counts' ->> 0)::int END,
               flag_from = CASE WHEN a.probability IS NOT NULL THEN a.flag_from END
         WHERE a.tenant_id = t;

        -- Every classifier begins with the usual limit, whatever the profiles had.
        UPDATE detectors SET problem_from = 0.9, revision = revision + 1
         WHERE tenant_id = t AND kind = 'classifier' AND protocol IN ('guardrail_check', 'openai_moderations');
        -- A profile's row that said nothing else than a sensitivity says nothing now.
        DELETE FROM guardrail_checks
         WHERE tenant_id = t AND threshold IS NOT NULL AND NOT locked
           AND num_nonnulls(mode, on_error, level, notify, spotlight) = 0;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', true);
END
$$;

DROP FUNCTION answers_with_limits(TEXT, JSONB, JSONB, REAL);

-- migration-lint: allow drop_column, a limit is of each answer
ALTER TABLE detectors DROP COLUMN counts;
-- migration-lint: allow drop_column, a limit is of each answer
ALTER TABLE detectors DROP COLUMN flag_from;
-- migration-lint: allow cross_migration, what each kind of detector has
ALTER TABLE detectors ADD CONSTRAINT detectors_whole CHECK (
    CASE kind
        WHEN 'classifier' THEN protocol IS NOT NULL AND url IS NOT NULL
             AND num_nonnulls(type, instructions, criteria) = 0
        ELSE type IS NOT NULL AND instructions IS NOT NULL AND criteria IS NOT NULL
             AND num_nonnulls(protocol, url, encrypted_credential, problem_from) = 0
    END);
-- migration-lint: allow drop_column, a limit is of each answer
ALTER TABLE expert_questions DROP COLUMN counts;
-- migration-lint: allow drop_column, a limit is of each answer
ALTER TABLE expert_questions DROP COLUMN flag_from;
-- migration-lint: allow set_not_null, every question has answers
ALTER TABLE expert_questions ALTER COLUMN criteria SET NOT NULL;
-- migration-lint: allow drop_column, the limit is the classifier's
ALTER TABLE guardrail_checks DROP COLUMN threshold;
