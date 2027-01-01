<script lang="ts">
  // What the built-in web tools use, as one form over several cards. It is made
  // once the stored values are read, so it holds no defaults of its own.
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AttachmentsEditor from '#lib/components/destinations/AttachmentsEditor.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { outOfRange, type NumberRange } from '#lib/numberRange.js';
  import { toast } from '#lib/toast.svelte.js';
  import { webSettingsPatch, webSettingsValues, type WebSettingsValues } from '#lib/webSettings.js';
  import type { components } from '#lib/generated/api-types.js';
  import { untrack } from 'svelte';

  type SearchResult = components['schemas']['SearchResult'];
  type StaanMarket = components['schemas']['StaanMarket'];

  interface Props {
    stored: components['schemas']['WebSettingsResponse'];
    lists: components['schemas']['DestinationList'][];
  }
  let { stored, lists }: Props = $props();

  /** Staan's markets, as its API lists them; '' sends none (Staan's default). */
  const STAAN_MARKETS: { value: StaanMarket; label: string }[] = [
    { value: 'fr-fr', label: m.mcp_web_market_fr_fr() },
    { value: 'de-de', label: m.mcp_web_market_de_de() },
    { value: 'en-us', label: m.mcp_web_market_en_us() },
    { value: 'en-gb', label: m.mcp_web_market_en_gb() },
    { value: 'en-fr', label: m.mcp_web_market_en_fr() },
    { value: 'en-ca', label: m.mcp_web_market_en_ca() },
    { value: 'en-au', label: m.mcp_web_market_en_au() },
    { value: 'en-in', label: m.mcp_web_market_en_in() },
    { value: 'en-ie', label: m.mcp_web_market_en_ie() },
    { value: 'en-nz', label: m.mcp_web_market_en_nz() },
    { value: 'en-sg', label: m.mcp_web_market_en_sg() },
    { value: 'en-za', label: m.mcp_web_market_en_za() },
  ];

  // The server's limits.
  const RANGES = {
    max_results: { min: 1, max: 50 },
    fetch_max_bytes: { min: 1024 },
    fetch_max_content_chars: { min: 1000 },
    audit_provider_response_max_kb: { min: 1 },
    substitution_max_iterations: { min: 1, max: 20 },
    substitution_max_parallel: { min: 1, max: 64 },
    substitution_round_max_bytes: { min: 64 * 1024 },
    substitution_history_max_bytes: { min: 64 * 1024 },
  } satisfies Partial<Record<keyof WebSettingsValues, NumberRange>>;
  type NumberKey = keyof typeof RANGES;

  const draft = useDraft<WebSettingsValues>(untrack(() => webSettingsValues(stored)));
  let hasKey = $state(untrack(() => stored.has_credential));
  let keyReference = $state(untrack(() => stored.credential_reference));
  let storedBackend = $state(untrack(() => stored.backend ?? ''));
  let replaceKey = $state(false);
  let saving = $state(false);

  // A stored key is Staan's; choosing Staan anew always asks for one.
  const keyKept = $derived(hasKey && storedBackend === 'staan');
  const askKey = $derived(draft.value.backend === 'staan' && (!keyKept || replaceKey));

  /** Why a changed number cannot be stored; one stored so before does not block the rest. */
  const range = (key: NumberKey) => (draft.changed(key) ? outOfRange(draft.value[key], RANGES[key]) : null);
  const problem = $derived(
    (Object.keys(RANGES) as NumberKey[]).some((key) => range(key)) ? m.common_correct_marked()
      : draft.value.backend === 'searxng' && !draft.value.endpoint.trim() ? m.mcp_web_needs_endpoint()
      : draft.value.backend === 'staan' && !keyKept && !draft.value.credential.trim() ? m.mcp_web_needs_key()
      : null,
  );

  function discard() {
    draft.discard();
    replaceKey = false;
  }

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/settings/web', { body: webSettingsPatch(draft.changes(), sent, hasKey) });
    saving = false;
    if (error || !data) {
      toast.error(m.mcp_web_save_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    hasKey = data.has_credential;
    keyReference = data.credential_reference;
    storedBackend = data.backend ?? '';
    replaceKey = false;
    draft.savedChanges(sent, webSettingsValues(data));
    toast.success(m.mcp_web_saved());
  }

  // Test-search panel state
  let testQuery = $state('');
  let testRunning = $state(false);
  let testResult = $state<SearchResult | null>(null);
  let testError = $state('');
  let testRequestId = $state<string | null>(null);

  async function runTestSearch() {
    if (testQuery.trim().length === 0) return;
    testRunning = true;
    testError = '';
    testResult = null;
    testRequestId = null;
    const { data, error: err } = await adminApi.POST(
      '/api/v1/admin/web/actions/test',
      { body: { query: testQuery, max_results: Math.min(draft.value.max_results, 10) } },
    );
    testRunning = false;
    if (err) {
      testError = extractError(err, m.mcp_web_test_failed());
      return;
    }
    if (data) {
      testRequestId = data.request_id;
      testResult = {
        backend: data.backend,
        hits: data.hits,
        total_filtered: data.total_filtered,
      };
    }
  }

</script>

{#snippet number(key: NumberKey, label: string, help: string, unit?: string)}
  <FormField {label} for="web-{key}" help={unit ? `${help} (${unit})` : help} error={range(key)}>
    <NumberInput id="web-{key}" bind:value={draft.value[key]} {...RANGES[key]} step={1} />
  </FormField>
{/snippet}

<div class="space-y-4">
  <div class="card space-y-4 p-5">
    <div>
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_backend_title()}</h3>
      <p class="mt-0.5 text-xs text-(--text-secondary)">
        <RichText text={m.mcp_web_backend_help()} codeClass="font-mono bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
    </div>
    <FormField
      label={m.mcp_web_backend()}
      for="web-backend"
      help={draft.value.backend === 'searxng' ? m.mcp_web_searxng_help() : draft.value.backend === 'staan' ? m.mcp_web_staan_help() : undefined}
    >
      <SelectInput id="web-backend" bind:value={draft.value.backend} onchange={() => { draft.value.credential = ''; replaceKey = false; }}>
        <option value="">{m.mcp_web_backend_none()}</option>
        <option value="searxng">{m.mcp_web_backend_searxng()}</option>
        <option value="staan">{m.mcp_web_backend_staan()}</option>
      </SelectInput>
    </FormField>
    {#if keyKept && draft.value.backend !== 'staan'}
      <FormError severity="warning" message={m.mcp_web_staan_key_removed()} />
    {/if}

    {#if draft.value.backend === 'searxng'}
      <FormField label={m.mcp_web_endpoint()} for="web-endpoint">
        <TextInput id="web-endpoint" type="url" mono bind:value={draft.value.endpoint} placeholder="https://searx.example.com/search" />
      </FormField>
    {:else if draft.value.backend === 'staan'}
      <FormField label={m.mcp_web_market()} for="web-market">
        <SelectInput id="web-market" bind:value={draft.value.market}>
          <option value="">{m.mcp_web_market_default()}</option>
          {#each STAAN_MARKETS as option (option.value)}
            <option value={option.value}>{option.label} · {option.value}</option>
          {/each}
        </SelectInput>
      </FormField>
      {#if askKey}
        <FormField label={keyKept ? m.mcp_web_key_new() : m.mcp_web_key()} for="web-key" help={m.mcp_web_key_help()}>
          <TextInput id="web-key" type="password" mono bind:value={draft.value.credential} placeholder="stn_…" autocomplete="new-password" />
          <SecretReferenceNote typed={draft.value.credential} />
        </FormField>
        {#if keyKept}
          <button type="button" class="text-xs text-(--accent) hover:underline" onclick={() => { replaceKey = false; draft.value.credential = ''; }}>{m.mcp_web_key_keep()}</button>
        {/if}
      {:else}
        <FormField label={m.mcp_web_key()} help={m.mcp_web_key_help()}>
          <p class="text-sm text-(--text-primary)">{m.mcp_web_key_stored()} <button type="button" class="ml-2 text-xs text-(--accent) hover:underline" onclick={() => (replaceKey = true)}>{m.mcp_web_key_replace()}</button></p>
          <SecretReferenceNote reference={keyReference} />
        </FormField>
      {/if}
    {/if}
  </div>

  <div class="card p-5">
    <h3 class="mb-3 text-sm font-semibold text-(--text-primary)">{m.mcp_web_limits_title()}</h3>
    <div class="grid grid-cols-1 gap-5 md:grid-cols-2">
      {@render number('max_results', m.mcp_web_max_results(), m.mcp_web_max_results_help())}
      {@render number('fetch_max_bytes', m.mcp_web_fetch_max_bytes(), m.mcp_web_fetch_max_bytes_help(), m.mcp_unit_bytes())}
      {@render number('fetch_max_content_chars', m.mcp_web_fetch_max_content(), m.mcp_web_fetch_max_content_help(), m.mcp_unit_chars())}
      {@render number('audit_provider_response_max_kb', m.mcp_web_audit_max(), m.mcp_web_audit_max_desc(), m.mcp_unit_kb())}
    </div>
  </div>

  <div class="card p-5">
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_lists_title()}</h3>
    <p class="mb-3 mt-0.5 text-xs text-(--text-secondary)">{m.mcp_web_lists_help()}</p>
    <AttachmentsEditor
      {lists}
      value={draft.value.destination_lists}
      emptyText={m.mcp_web_lists_empty()}
      disabled={saving}
      onchange={(next) => (draft.value.destination_lists = next)}
    />
  </div>

  <div class="card p-5">
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_loop_title()}</h3>
    <p class="mb-3 mt-0.5 text-xs text-(--text-secondary)">{m.mcp_web_loop_help()}</p>
    <div class="grid grid-cols-1 gap-5 md:grid-cols-2">
      {@render number('substitution_max_iterations', m.mcp_web_max_iterations(), m.mcp_web_max_iterations_desc())}
      {@render number('substitution_max_parallel', m.mcp_web_max_parallel(), m.mcp_web_max_parallel_desc())}
      {@render number('substitution_round_max_bytes', m.mcp_web_round_buffer(), m.mcp_web_round_buffer_desc(), m.mcp_unit_bytes())}
      {@render number('substitution_history_max_bytes', m.mcp_web_history(), m.mcp_web_history_desc(), m.mcp_unit_bytes())}
    </div>
  </div>

  <!-- Test panel -->
  <div class="card p-5">
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_test_title()}</h3>
    <p class="text-xs text-(--text-secondary) mb-3">
      <RichText text={m.mcp_web_test_help()} codeClass="font-mono bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
    </p>
    <div class="flex items-center gap-2">
      <TextInput
        bind:value={testQuery}
        placeholder={m.mcp_web_test_placeholder()}
        aria-label={m.mcp_web_test_query()}
        disabled={testRunning || storedBackend === ''}
        onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter') runTestSearch(); }}
      />
      <button
        type="button"
        onclick={runTestSearch}
        disabled={testRunning || storedBackend === '' || testQuery.trim().length === 0}
        class="btn-secondary shrink-0"
      >{testRunning ? m.mcp_web_searching() : m.mcp_web_run_test()}</button>
    </div>

    {#if storedBackend === ''}
      <p class="text-xs text-(--text-secondary) mt-2">{m.mcp_web_test_pick_backend()}</p>
    {/if}

    <FormError message={testError} class="mt-3" />

    {#if testResult}
      <div class="mt-3">
        <div class="flex items-center gap-2 text-xs text-(--text-secondary) mb-2">
          <span>{m.mcp_web_result_backend()} <code class="font-mono text-(--text-primary)">{testResult.backend}</code></span>
          <span>·</span>
          <span>{m.mcp_web_result_hits()} <span class="text-(--text-primary)">{testResult.hits.length}</span></span>
          <span>·</span>
          <span>{m.mcp_web_result_filtered()} <span class="text-(--text-primary)">{testResult.total_filtered}</span></span>
          {#if testRequestId}
            <span>·</span>
            <span>request_id: <code class="font-mono text-(--text-primary)">…{testRequestId.slice(-8)}</code></span>
          {/if}
        </div>
        <ul class="space-y-2">
          {#each testResult.hits as hit, idx (idx)}
            <li class="border border-(--border) rounded-lg p-3 bg-(--bg-primary)">
              <div class="text-sm font-medium text-(--text-primary) truncate">{hit.title}</div>
              <a href={hit.url} target="_blank" rel="noopener noreferrer" class="block text-xs text-(--accent) hover:underline truncate mt-0.5">{hit.url}</a>
              {#if hit.snippet}
                <p class="text-xs text-(--text-secondary) mt-1.5 line-clamp-2">{hit.snippet}</p>
              {/if}
            </li>
          {:else}
            <li class="text-xs text-(--text-secondary)">{m.mcp_web_no_hits()}</li>
          {/each}
        </ul>
      </div>
    {/if}
  </div>

  {#if draft.dirty}
    <SaveBar {saving} {problem} data-testid="settings-save-bar" ondiscard={discard} onsave={save} />
  {/if}
</div>
