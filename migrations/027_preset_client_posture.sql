-- A preset states which tuning parameters the client may set. Every parameter
-- of a request then resolves by one rule: the client may not set it and the
-- preset states it → the preset's value; the client may not set it and the
-- preset is silent → removed; the client may set it → the client's value, the
-- preset's (if any) only as a default.
--
--   client_posture  'enforced' (none), 'listed' (client_params), 'all' (every
--                   parameter, present and future)
--   client_params   the parameter names, read only under 'listed'
--
-- Existing rows: a preset that states no tuning parameter — the model's empty
-- default (the bare alias), or one holding only a provider's own fields —
-- lets the client set everything, as it did. A preset that states a parameter
-- now enforces it and removes the client's other parameters; one that states
-- no output cap lets the client set it (the Anthropic protocol requires one on
-- every request), one that states a cap keeps it enforced. The parameter
-- fields are those of this release's table (every protocol's).
--
-- The previous release ignores both columns and merges `settings` as before
-- (stated values forced, everything else the client's): looser, never broken.
-- Not a rollback barrier.

SET LOCAL lock_timeout = '15s';

-- migration-lint: allow cross_migration, adding the client posture to model_presets (001) — additive columns with defaults the previous release never reads
ALTER TABLE model_presets
    ADD COLUMN client_posture TEXT NOT NULL DEFAULT 'all'
        CHECK (client_posture IN ('enforced', 'listed', 'all')),
    ADD COLUMN client_params TEXT[] NOT NULL DEFAULT '{}';

-- model_presets is FORCE RLS: on a managed PostgreSQL the migrator is not a
-- superuser, so the backfill runs per tenant under its GUC and fails loudly
-- if a row is left unconverted.
DO $$
DECLARE
    t UUID;
    left_over BIGINT;
BEGIN
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);

        UPDATE model_presets
           SET client_posture = CASE
                   WHEN settings ? 'max_tokens'
                     OR settings ? 'max_completion_tokens'
                     OR settings ? 'max_output_tokens'
                     OR (settings -> 'generationConfig') ? 'maxOutputTokens'
                   THEN 'enforced'
                   ELSE 'listed'
               END,
               client_params = CASE
                   WHEN settings ? 'max_tokens'
                     OR settings ? 'max_completion_tokens'
                     OR settings ? 'max_output_tokens'
                     OR (settings -> 'generationConfig') ? 'maxOutputTokens'
                   THEN '{}'::text[]
                   ELSE '{max_output}'::text[]
               END
         WHERE tenant_id = t
           AND (settings ?| ARRAY['reasoning_effort', 'temperature', 'top_p', 'top_k', 'min_p',
                                  'frequency_penalty', 'presence_penalty', 'max_tokens',
                                  'max_completion_tokens', 'max_output_tokens', 'seed',
                                  'verbosity', 'service_tier']
                OR settings #> '{thinking,type}' IS NOT NULL
                OR settings #> '{thinking,budget_tokens}' IS NOT NULL
                OR settings #> '{thinking,display}' IS NOT NULL
                OR settings #> '{output_config,effort}' IS NOT NULL
                OR settings #> '{reasoning,effort}' IS NOT NULL
                OR settings #> '{reasoning,summary}' IS NOT NULL
                OR settings #> '{text,verbosity}' IS NOT NULL
                OR (settings -> 'generationConfig') ?| ARRAY['temperature', 'topP', 'topK',
                                  'frequencyPenalty', 'presencePenalty', 'maxOutputTokens', 'seed']
                OR settings #> '{generationConfig,thinkingConfig,thinkingLevel}' IS NOT NULL
                OR settings #> '{generationConfig,thinkingConfig,thinkingBudget}' IS NOT NULL
                OR settings #> '{generationConfig,thinkingConfig,includeThoughts}' IS NOT NULL);

        SELECT count(*) FROM model_presets
         WHERE tenant_id = t AND client_posture = 'all'
           AND settings ?| ARRAY['reasoning_effort', 'temperature', 'max_tokens']
          INTO left_over;
        IF left_over > 0 THEN
            RAISE EXCEPTION 'preset posture backfill left % row(s) unconverted in tenant %', left_over, t;
        END IF;
    END LOOP;
END $$;
