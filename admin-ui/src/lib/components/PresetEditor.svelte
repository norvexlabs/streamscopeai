<script lang="ts">
  // Edits one model preset: its values and which parameters the client may
  // set. The parameter rows come from the gateway (`preset-parameters`, the
  // same table the proxy applies); each row's result and the sample request
  // come from the gateway's preview action. Nothing here decides what a
  // parameter becomes — the badges show the preview's answer.
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { draftFromSettings, settingsFromDraft, type FieldValues, type PresetParameter } from '#lib/preset-form.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';
  import Icon from '#lib/components/Icon.svelte';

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
  }
  let { modelId, preset, vllm = false, onsaved, oncancel }: Props = $props();

  const KNOB_LABELS: Record<Knob, string> = {
    reasoning: 'Reasoning',
    reasoning_display: 'Reasoning display',
    temperature: 'Temperature',
    top_p: 'Top-P',
    top_k: 'Top-K',
    min_p: 'Min-P',
    frequency_penalty: 'Frequency penalty',
    presence_penalty: 'Presence penalty',
    max_output: 'Max output',
    seed: 'Seed',
    verbosity: 'Verbosity',
    service_tier: 'Service tier',
  };
  const OUTCOME: Record<Outcome, { label: string; color: TagColor }> = {
    enforced: { label: 'Enforced', color: 'blue' },
    removed: { label: 'Removed', color: 'amber' },
    default: { label: 'Default', color: 'teal' },
    user: { label: "User's", color: 'neutral' },
  };
  const POSTURES: { value: Posture; title: string; text: string }[] = [
    { value: 'enforced', title: 'All parameters enforced', text: 'The upstream receives only what this preset states. Every other tuning parameter the client sends is removed.' },
    { value: 'listed', title: 'Let users set some', text: 'Tick the parameters the client may set. A value you give becomes a default the client can change.' },
    { value: 'all', title: 'Users set everything', text: 'The client may set every parameter, now and future ones. Values you give are defaults.' },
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

  onMount(async () => {
    name = preset?.name ?? '';
    posture = preset?.client_posture ?? 'enforced';
    allowed = [...(preset?.client_params ?? [])];
    const { data, error: err } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/preset-parameters', {
      params: { path: { model_id: modelId } },
    });
    if (err || !data) {
      loadError = extractError(err, 'Failed to load the model’s parameters');
      return;
    }
    parameters = data;
    const draft = draftFromSettings(data.parameters, (preset?.settings ?? {}) as Record<string, unknown>);
    values = draft.values;
    extrasText = Object.keys(draft.extras).length ? JSON.stringify(draft.extras, null, 2) : '';
    void runPreview();
  });

  /** The draft as settings, or an error to show. */
  function draftSettings(): { settings: Record<string, unknown> } | { error: string } {
    let extras: Record<string, unknown> = {};
    const t = extrasText.trim();
    if (t) {
      try {
        const parsed: unknown = JSON.parse(t);
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { error: 'Advanced must be a JSON object.' };
        extras = parsed as Record<string, unknown>;
      } catch {
        return { error: 'Advanced must be valid JSON.' };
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
      previewError = 'Tick at least one parameter the client may set.';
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
      previewError = extractError(err, 'Preview failed');
      return;
    }
    previewError = '';
    preview = data;
  }

  function setPosture(p: Posture) {
    posture = p;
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
      error = extractError(err, 'Failed to save the preset');
      return;
    }
    onsaved();
  }

  const fieldLabel = (path: string) => path.split('.').slice(-1)[0];
  const shown = (o: Record<string, unknown> | undefined) => {
    const entries = Object.entries(o ?? {});
    return entries.length ? entries.map(([, v]) => (typeof v === 'string' ? v : JSON.stringify(v))).join(' · ') : '—';
  };
  const developerNote = $derived(
    preview?.reasoning_control === 'client'
      ? 'OpenCode and Pi show their reasoning choice, and it reaches the model.'
      : 'OpenCode and Pi show no reasoning choice: this preset decides it. Other clients’ own setting is replaced, and the audit shows it.',
  );
</script>

<div class="border border-(--border) rounded-lg p-4 space-y-4" data-testid="preset-editor">
  {#if loadError}
    <p class="text-sm text-(--error)">{loadError}</p>
  {:else if !parameters}
    <p class="text-sm text-(--text-secondary)">Loading parameters…</p>
  {:else}
    <div class="flex flex-wrap items-end gap-3">
      <FormField label="Name" for="preset-name" class="flex-1 min-w-60">
        <TextInput id="preset-name" bind:value={name} placeholder="e.g. think" />
      </FormField>
      <div class="pb-2"><TagBadge color="neutral">{parameters.protocol}</TagBadge></div>
    </div>
    {#if vllm}
      <p class="text-[11px] text-(--text-secondary)">
        vLLM fills a parameter the request leaves out from the model's own <code>generation_config.json</code>
        unless the server was started with <code>--generation-config vllm</code>. A removed parameter therefore
        takes the model creator's value.
      </p>
    {/if}

    <fieldset class="space-y-2">
      <legend class="text-xs font-medium text-(--text-secondary)">What may the client set?</legend>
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
          <thead class="bg-(--bg-secondary) text-[11px] uppercase tracking-wider text-(--text-tertiary)">
            <tr>
              <th class="text-left font-semibold px-3 py-2">Parameter</th>
              <th class="text-left font-semibold px-3 py-2">Preset value</th>
              <th class="text-left font-semibold px-3 py-2">User may set</th>
              <th class="text-left font-semibold px-3 py-2">Result</th>
            </tr>
          </thead>
          <tbody>
            {#each rows as row (row.knob)}
              {const result = $derived(outcomes.get(row.knob)?.outcome)}
              <tr class="border-t border-(--border) align-top" data-testid="preset-row-{row.knob}">
                <td class="px-3 py-2.5">
                  <span class="font-medium text-(--text-primary)">{KNOB_LABELS[row.knob]}</span>
                  {#if row.required}<span class="block text-[11px] text-(--text-tertiary)">required by the API</span>{/if}
                </td>
                <td class="px-3 py-2">
                  <div class="flex flex-wrap gap-2">
                    {#each row.fields as field (field.path)}
                      <label class="flex flex-col gap-1 min-w-32">
                        <span class="text-[11px] text-(--text-tertiary) font-mono">{fieldLabel(field.path)}</span>
                        {#if field.kind.type === 'choice'}
                          <SelectInput bind:value={values[field.path]} onchange={runPreview} aria-label={field.path}>
                            <option value="">Not stated</option>
                            {#each field.kind.options as o (o)}<option value={o}>{o}</option>{/each}
                          </SelectInput>
                        {:else if field.kind.type === 'boolean'}
                          <SelectInput bind:value={values[field.path]} onchange={runPreview} aria-label={field.path}>
                            <option value="">Not stated</option>
                            <option value="true">true</option>
                            <option value="false">false</option>
                          </SelectInput>
                        {:else}
                          <TextInput
                            bind:value={values[field.path]}
                            onchange={runPreview}
                            inputmode="decimal"
                            aria-label={field.path}
                            placeholder={field.kind.type === 'number' ? `${field.kind.min} – ${field.kind.max}` : row.knob === 'max_output' && parameters.max_output_ceiling ? `≤ ${parameters.max_output_ceiling}` : 'Not stated'}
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
                      Allowed
                    </label>
                  {:else}
                    <span class="text-xs text-(--text-tertiary)">{posture === 'all' ? 'Yes' : 'No'}</span>
                  {/if}
                </td>
                <td class="px-3 py-2.5">
                  {#if result}<TagBadge color={OUTCOME[result].color}>{OUTCOME[result].label}</TagBadge>{:else}<span class="text-xs text-(--text-tertiary)">—</span>{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      <aside class="space-y-3" aria-label="Preview">
        <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-2">
          <h3 class="text-sm font-semibold text-(--text-primary)">Preview on a sample request</h3>
          {#if previewError}
            <p class="text-xs text-(--warning)">{previewError}</p>
          {:else if preview}
            <div class="grid grid-cols-[auto_minmax(0,1fr)_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
              <span class="text-(--text-tertiary)">Parameter</span><span class="text-(--text-tertiary)">Client sends</span><span class="text-(--text-tertiary)">Upstream gets</span>
              {#each preview.parameters as p (p.knob)}
                <span class="text-(--text-secondary)">{KNOB_LABELS[p.knob]}</span>
                <span class="font-mono text-(--text-secondary) truncate">{shown(p.sent)}</span>
                <span class="font-mono truncate text-(--text-primary)">{shown(p.received)}</span>
              {/each}
            </div>
            {#if preview.changes.length}
              <ul class="pt-2 border-t border-(--border) space-y-1 text-[11px] text-(--text-secondary)">
                {#each preview.changes as c, i (i)}<li>{c.field}: {c.content}</li>{/each}
              </ul>
            {/if}
          {/if}
        </div>
        {#if preview}
          <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-1">
            <h3 class="text-sm font-semibold text-(--text-primary)">What developers see</h3>
            <p class="text-xs text-(--text-secondary)">{developerNote}</p>
            <p class="text-[11px] text-(--text-tertiary)">Client configs update on the next <code>ssai sync</code>.</p>
          </div>
        {/if}
      </aside>
    </div>

    <details class="border-t border-(--border) pt-3" open={extrasText !== ''}>
      <summary class="cursor-pointer text-xs text-(--text-secondary) hover:text-(--text-primary) select-none">
        Advanced — vendor fields outside these parameters (raw JSON)
      </summary>
      <div class="mt-2 space-y-1">
        <TextArea bind:value={extrasText} rows={4} mono onchange={runPreview} placeholder={'{\n  "stop": ["###"]\n}'} />
        <span class="text-[10px] text-(--text-secondary) block">
          Always written, in this model's protocol. A field of a parameter above is refused here.
        </span>
      </div>
    </details>

    {#if error}
      <div class="flex items-start gap-2 px-3 py-2 bg-(--error)/10 border border-(--error) rounded-lg">
        <span class="shrink-0 mt-0.5"><Icon name="errorCircle" size="sm" tone="error" /></span>
        <p class="text-sm text-(--error)">{error}</p>
      </div>
    {/if}
    <div class="flex justify-end gap-2">
      <button type="button" onclick={oncancel} class="px-3 py-1.5 border border-(--border) rounded-lg text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors">Cancel</button>
      <button type="button" onclick={save} disabled={saving} data-testid="preset-save" class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-sm font-medium disabled:opacity-50 transition-colors">
        {saving ? 'Saving…' : preset ? 'Update preset' : 'Add preset'}
      </button>
    </div>
  {/if}
</div>
