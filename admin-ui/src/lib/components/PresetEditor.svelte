<script lang="ts">
  // Edits one model preset: its values and which parameters the client may
  // set. The parameter rows come from the gateway (`preset-parameters`, the
  // same table the proxy applies); each row's result and the sample request
  // come from the gateway's preview action. Nothing here decides what a
  // parameter becomes — the badges show the preview's answer.
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { onMount } from 'svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { draftFromSettings, settingsFromDraft, type FieldValues, type PresetParameter } from '#lib/preset-form.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';

  type PresetResponse = components['schemas']['PresetResponse'];
  type PresetParameters = components['schemas']['PresetParameters'];
  type PresetPreview = components['schemas']['PresetPreview'];
  type Knob = components['schemas']['Knob'];
  type Outcome = components['schemas']['Outcome'];
  type Posture = components['schemas']['ClientPostureKind'];

  interface Props {
    modelId: string;
    /** The preset to edit; `null` creates one. */
    preset: PresetResponse | null;
    /** Extra guidance for a vLLM server (its own sampling defaults). */
    vllm?: boolean;
    onsaved: () => void;
    oncancel: () => void;
    /** A choice made with a button, which sends no `input` or `change` event. */
    onedited?: () => void;
  }
  let { modelId, preset, vllm = false, onsaved, oncancel, onedited }: Props = $props();

  const KNOB_LABELS: Record<Knob, string> = {
    reasoning: m.llm_preset_knob_reasoning(),
    reasoning_display: m.llm_preset_knob_reasoning_display(),
    temperature: m.llm_preset_knob_temperature(),
    top_p: m.llm_preset_knob_top_p(),
    top_k: m.llm_preset_knob_top_k(),
    min_p: m.llm_preset_knob_min_p(),
    frequency_penalty: m.llm_preset_knob_frequency_penalty(),
    presence_penalty: m.llm_preset_knob_presence_penalty(),
    max_output: m.llm_preset_knob_max_output(),
    seed: m.llm_preset_knob_seed(),
    verbosity: m.llm_preset_knob_verbosity(),
    service_tier: m.llm_preset_knob_service_tier(),
  };
  const OUTCOME: Record<Outcome, { label: string; color: TagColor }> = {
    enforced: { label: m.llm_preset_outcome_enforced(), color: 'blue' },
    removed: { label: m.llm_preset_outcome_removed(), color: 'amber' },
    default: { label: m.common_default(), color: 'teal' },
    user: { label: m.llm_preset_outcome_user(), color: 'neutral' },
  };
  const POSTURES: { value: Posture; title: string; text: string }[] = [
    { value: 'enforced', title: m.llm_preset_posture_enforced(), text: m.llm_preset_posture_enforced_text() },
    { value: 'listed', title: m.llm_preset_posture_listed(), text: m.llm_preset_posture_listed_text() },
    { value: 'all', title: m.llm_preset_posture_all(), text: m.llm_preset_posture_all_text() },
  ];

  let parameters = $state<PresetParameters | null>(null);
  let loadError = $state('');
  let name = $state('');
  let posture = $state<Posture>('enforced');
  let allowed = $state<Knob[]>([]);
  let values = $state<FieldValues>({});
  let extrasText = $state('');
  let error = $state('');
  let saving = $state(false);
  let preview = $state<PresetPreview | null>(null);
  let previewError = $state('');
  let previewGen = 0;

  let rows = $derived<PresetParameter[]>(parameters?.parameters ?? []);
  let outcomes = $derived(new Map((preview?.parameters ?? []).map((p) => [p.knob, p])));

  onMount(() => {
    name = preset?.name ?? '';
    posture = preset?.client_posture ?? 'enforced';
    allowed = [...(preset?.client_params ?? [])];
    void load();
  });

  async function load() {
    const { data, error: err } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/preset-parameters', {
      params: { path: { model_id: modelId } },
    });
    if (err || !data) {
      loadError = extractError(err);
      return;
    }
    loadError = '';
    parameters = data;
    const draft = draftFromSettings(data.parameters, (preset?.settings ?? {}) as Record<string, unknown>);
    values = draft.values;
    extrasText = Object.keys(draft.extras).length ? JSON.stringify(draft.extras, null, 2) : '';
    void runPreview();
  }

  /** The draft as settings, or an error to show. */
  function draftSettings(): { settings: Record<string, unknown> } | { error: string } {
    let extras: Record<string, unknown> = {};
    const t = extrasText.trim();
    if (t) {
      try {
        const parsed: unknown = JSON.parse(t);
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { error: m.llm_preset_advanced_not_object() };
        extras = parsed as Record<string, unknown>;
      } catch {
        return { error: m.llm_preset_advanced_not_json() };
      }
    }
    return settingsFromDraft(rows, values, extras);
  }

  function clientParams(): Knob[] {
    return posture === 'listed' ? allowed : [];
  }

  async function runPreview() {
    const gen = ++previewGen;
    // A list with nothing ticked is not a preset yet: wait for the first tick
    // rather than ask the gateway to refuse it.
    if (posture === 'listed' && allowed.length === 0) {
      previewError = m.llm_preset_tick_one();
      return;
    }
    const draft = draftSettings();
    if ('error' in draft) {
      previewError = draft.error;
      return;
    }
    const { data, error: err } = await adminApi.POST('/api/v1/admin/upstream-models/{model_id}/presets/actions/preview', {
      params: { path: { model_id: modelId } },
      // The fragment is polymorphic JSON; the generated type is an object placeholder.
      body: { settings: draft.settings as Record<string, never>, client_posture: posture, client_params: clientParams() },
    });
    if (gen !== previewGen) return;
    if (err || !data) {
      previewError = extractError(err, m.llm_preset_preview_failed());
      return;
    }
    previewError = '';
    preview = data;
  }

  function setPosture(p: Posture) {
    if (p === posture) return;
    posture = p;
    onedited?.();
    void runPreview();
  }

  function toggleAllowed(knob: Knob, on: boolean) {
    allowed = on ? [...allowed, knob] : allowed.filter((k) => k !== knob);
    void runPreview();
  }

  async function save() {
    error = '';
    const draft = draftSettings();
    if ('error' in draft) {
      error = draft.error;
      return;
    }
    saving = true;
    const settings = draft.settings as Record<string, never>;
    const { error: err } = preset
      ? await adminApi.PATCH('/api/v1/admin/upstream-models/{model_id}/presets/{preset_id}', {
          params: { path: { model_id: modelId, preset_id: preset.id } },
          body: { name: name.trim() || undefined, settings, client_posture: posture, client_params: clientParams() },
        })
      : await adminApi.POST('/api/v1/admin/upstream-models/{model_id}/presets', {
          params: { path: { model_id: modelId } },
          body: { name: name.trim(), settings, client_posture: posture, client_params: clientParams() },
        });
    saving = false;
    if (err) {
      error = extractError(err, m.llm_preset_save_failed());
      return;
    }
    onsaved();
  }

  const fieldLabel = (path: string) => path.split('.').slice(-1)[0];
  const shown = (o: Record<string, unknown> | undefined) => {
    const entries = Object.entries(o ?? {});
    return entries.length ? entries.map(([, v]) => (typeof v === 'string' ? v : JSON.stringify(v))).join(' · ') : '--';
  };
  const developerNote = $derived(
    preview?.reasoning_control === 'client'
      ? m.llm_preset_dev_client()
      : m.llm_preset_dev_preset(),
  );
</script>

<div class="border border-(--border) rounded-lg p-4 space-y-4" data-testid="preset-editor">
  {#if loadError}
    <ReadFailure title={m.llm_preset_load_failed()} error={loadError} onretry={() => void load()} />
  {:else if !parameters}
    <Skeleton />
  {:else}
    <div class="flex flex-wrap items-end gap-3">
      <FormField label={m.common_name()} for="preset-name" class="flex-1 min-w-60">
        <TextInput id="preset-name" bind:value={name} placeholder={m.llm_preset_name_placeholder()} />
      </FormField>
      <div class="pb-2"><TagBadge color="neutral">{parameters.protocol}</TagBadge></div>
    </div>
    {#if vllm}
      <p class="text-xs text-(--text-secondary)">
        <RichText text={m.llm_preset_vllm_note()} />
      </p>
    {/if}

    <fieldset class="space-y-2">
      <legend class="text-xs font-medium text-(--text-secondary)">{m.llm_preset_what_client_sets()}</legend>
      <div class="grid grid-cols-1 md:grid-cols-3 gap-2">
        {#each POSTURES as p (p.value)}
          <button
            type="button"
            onclick={() => setPosture(p.value)}
            aria-pressed={posture === p.value}
            data-testid="preset-posture-{p.value}"
            class="text-left rounded-lg px-3 py-2.5 border transition-colors {posture === p.value
              ? 'border-(--accent) bg-(--accent)/10'
              : 'border-(--border) bg-(--bg-secondary) hover:border-(--text-tertiary)'}"
          >
            <span class="block text-sm font-semibold text-(--text-primary)">{p.title}</span>
            <span class="block text-xs text-(--text-secondary) mt-1 leading-snug">{p.text}</span>
          </button>
        {/each}
      </div>
    </fieldset>

    <div class="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_320px] gap-4 items-start">
      <div class="border border-(--border) rounded-lg overflow-x-auto">
        <table class="w-full text-sm">
          <thead class="bg-(--bg-secondary) text-xs text-(--text-secondary)">
            <tr>
              <th class="text-left font-medium px-3 py-2">{m.llm_preset_col_parameter()}</th>
              <th class="text-left font-medium px-3 py-2">{m.llm_preset_col_value()}</th>
              <th class="text-left font-medium px-3 py-2">{m.llm_preset_col_user_may_set()}</th>
              <th class="text-left font-medium px-3 py-2">{m.llm_preset_col_result()}</th>
            </tr>
          </thead>
          <tbody>
            {#each rows as row (row.knob)}
              {const result = $derived(outcomes.get(row.knob)?.outcome)}
              <tr class="border-t border-(--border) align-top" data-testid="preset-row-{row.knob}">
                <td class="px-3 py-2.5">
                  <span class="font-medium text-(--text-primary)">{KNOB_LABELS[row.knob]}</span>
                  {#if row.required}<span class="block text-xs text-(--text-tertiary)">{m.llm_preset_required_by_api()}</span>{/if}
                </td>
                <td class="px-3 py-2">
                  <div class="flex flex-wrap gap-2">
                    {#each row.fields as field (field.path)}
                      <label class="flex flex-col gap-1 min-w-32">
                        <span class="text-xs text-(--text-tertiary) font-mono">{fieldLabel(field.path)}</span>
                        {#if field.kind.type === 'choice'}
                          <SelectInput bind:value={values[field.path]} onchange={runPreview} aria-label={field.path}>
                            <option value="">{m.llm_preset_not_stated()}</option>
                            {#each field.kind.options as o (o)}<option value={o}>{o}</option>{/each}
                          </SelectInput>
                        {:else if field.kind.type === 'boolean'}
                          <SelectInput bind:value={values[field.path]} onchange={runPreview} aria-label={field.path}>
                            <option value="">{m.llm_preset_not_stated()}</option>
                            <option value="true">true</option>
                            <option value="false">false</option>
                          </SelectInput>
                        {:else}
                          <TextInput
                            bind:value={values[field.path]}
                            onchange={runPreview}
                            inputmode="decimal"
                            aria-label={field.path}
                            placeholder={field.kind.type === 'number' ? `${field.kind.min} – ${field.kind.max}` : row.knob === 'max_output' && parameters.max_output_ceiling ? `≤ ${parameters.max_output_ceiling}` : m.llm_preset_not_stated()}
                          />
                        {/if}
                      </label>
                    {/each}
                  </div>
                </td>
                <td class="px-3 py-2.5">
                  {#if posture === 'listed'}
                    <label class="flex items-center gap-2 text-xs text-(--text-secondary)">
                      <input
                        type="checkbox"
                        class="accent-(--accent)"
                        checked={allowed.includes(row.knob)}
                        onchange={(e) => toggleAllowed(row.knob, e.currentTarget.checked)}
                        data-testid="preset-allow-{row.knob}"
                      />
                      {m.llm_preset_allowed()}
                    </label>
                  {:else}
                    <span class="text-xs text-(--text-tertiary)">{posture === 'all' ? m.common_yes() : m.common_no()}</span>
                  {/if}
                </td>
                <td class="px-3 py-2.5">
                  {#if result}<TagBadge color={OUTCOME[result].color}>{OUTCOME[result].label}</TagBadge>{:else}<span class="text-xs text-(--text-tertiary)">--</span>{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      <aside class="space-y-3" aria-label={m.llm_preset_preview()}>
        <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-2">
          <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_preset_preview_sample()}</h3>
          {#if previewError}
            <FormError severity="warning" message={previewError} />
          {:else if preview}
            <div class="grid grid-cols-[auto_minmax(0,1fr)_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
              <span class="text-(--text-tertiary)">{m.llm_preset_col_parameter()}</span><span class="text-(--text-tertiary)">{m.llm_preset_client_sends()}</span><span class="text-(--text-tertiary)">{m.llm_preset_upstream_gets()}</span>
              {#each preview.parameters as p (p.knob)}
                <span class="text-(--text-secondary)">{KNOB_LABELS[p.knob]}</span>
                <span class="font-mono text-(--text-secondary) truncate">{shown(p.sent)}</span>
                <span class="font-mono truncate text-(--text-primary)">{shown(p.received)}</span>
              {/each}
            </div>
            {#if preview.changes.length}
              <ul class="pt-2 border-t border-(--border) space-y-1 text-xs text-(--text-secondary)">
                {#each preview.changes as c, i (i)}<li>{c.field}: {c.content}</li>{/each}
              </ul>
            {/if}
          {/if}
        </div>
        {#if preview}
          <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-1">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_preset_dev_title()}</h3>
            <p class="text-xs text-(--text-secondary)">{developerNote}</p>
            <p class="text-xs text-(--text-tertiary)"><RichText text={m.llm_preset_dev_sync()} /></p>
          </div>
        {/if}
      </aside>
    </div>

    <details class="border-t border-(--border) pt-3" open={extrasText !== ''}>
      <summary class="cursor-pointer text-xs text-(--text-secondary) hover:text-(--text-primary) select-none">
        {m.llm_preset_advanced()}
      </summary>
      <div class="mt-2 space-y-1">
        <TextArea bind:value={extrasText} rows={4} mono onchange={runPreview} placeholder={'{\n  "stop": ["###"]\n}'} />
        <span class="text-xs text-(--text-secondary) block">
          {m.llm_preset_advanced_help()}
        </span>
      </div>
    </details>

    <FormError message={error} />
    <div class="flex justify-end gap-2">
      <button type="button" onclick={oncancel} class="btn-secondary">{m.common_cancel()}</button>
      <button type="button" onclick={save} disabled={saving} data-testid="preset-save" class="btn-primary">
        {saving ? m.common_saving() : preset ? m.common_save() : m.llm_preset_add()}
      </button>
    </div>
  {/if}
</div>
