<script lang="ts">
  // Everything of a program but its code: what it is, and when it runs.
  import { m } from '#lib/paraglide/messages.js';
  import { PHASES, SCOPES, scopeIn, type ProgramForm } from '#lib/transformProgram.js';
  import { transformScopeLabel } from '#lib/transformScopes.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  /** `supplied`: one of the product's, which is found by its name. */
  let { form = $bindable(), supplied }: { form: ProgramForm; supplied: boolean } = $props();

  const span = $derived(form.match_mode === 'span');
</script>

<div class="grid items-start gap-6 lg:grid-cols-2">
  <section class="card space-y-4 p-5">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.llm_general()}</h2>
    <FormField label={m.common_name()} for="prog-name" help={supplied ? m.transform_name_kept() : undefined}>
      <TextInput id="prog-name" bind:value={form.name} readonly={supplied} />
    </FormField>
    <FormField label={m.common_description()} for="prog-desc">
      <TextArea id="prog-desc" rows={3} bind:value={form.description} placeholder={m.common_optional()} />
    </FormField>
  </section>

  <section class="card space-y-4 p-5">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.transform_when()}</h2>
    <div class="grid gap-4 sm:grid-cols-3">
      <FormField label={m.tool_rule_phase()} for="prog-phase">
        <SelectInput
          id="prog-phase"
          bind:value={() => form.phase, (phase) => { form.phase = phase; form.scope = scopeIn(phase, form.scope); }}
        >
          {#each PHASES as phase (phase)}<option value={phase}>{phase === 'request' ? m.common_request() : m.transform_response()}</option>{/each}
        </SelectInput>
      </FormField>
      <FormField label={m.tool_rule_scope()} for="prog-scope">
        <SelectInput id="prog-scope" bind:value={form.scope}>
          {#each SCOPES[form.phase] as scope (scope)}<option value={scope}>{transformScopeLabel(scope)}</option>{/each}
        </SelectInput>
      </FormField>
      <FormField label={m.common_priority()} for="prog-priority" help={m.transform_priority_help()}>
        <NumberInput id="prog-priority" step={1} bind:value={form.priority} />
      </FormField>
    </div>
    <FormField label={m.transform_execution()} for="prog-match-mode">
      <SelectInput id="prog-match-mode" bind:value={form.match_mode}>
        <option value="full">{m.transform_full()}</option>
        <option value="span">{m.transform_span()}</option>
      </SelectInput>
      {#snippet help()}<RichText text={span ? m.transform_span_long() : m.transform_full_long()} />{/snippet}
    </FormField>
    <FormField
      label={span ? m.transform_match_pattern() : m.transform_trigger_regex()}
      for="prog-trigger-regex"
      help={span ? m.transform_pattern_required() : m.transform_trigger_eg()}
      error={span && !form.trigger_regex.trim() ? m.transform_span_needs() : null}
    >
      <TextInput id="prog-trigger-regex" mono bind:value={form.trigger_regex} />
    </FormField>
    <div class="grid gap-4 sm:grid-cols-2">
      <FormField label={m.transform_model_filter()} for="prog-model-filter" help={m.transform_eg_models()}>
        <TextInput id="prog-model-filter" bind:value={form.model_filter} />
      </FormField>
      <FormField label={m.transform_app_filter()} for="prog-app-filter" help={m.transform_eg_apps()}>
        <TextInput id="prog-app-filter" bind:value={form.app_filter} />
      </FormField>
    </div>
  </section>
</div>
