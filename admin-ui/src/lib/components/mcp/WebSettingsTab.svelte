<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import NumberSetting from '#lib/components/forms/NumberSetting.svelte';
  import AttachmentsEditor from '#lib/components/destinations/AttachmentsEditor.svelte';
  import type { Attachment } from '#lib/destinationAttachments.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { onMount } from 'svelte';

  type WebSettings = components['schemas']['WebSettings'];
  type SearchResult = components['schemas']['SearchResult'];
  type WebProvider = components['schemas']['WebProvider'];
  type FetchProvider = components['schemas']['FetchProvider'];
  type StaanMarket = components['schemas']['StaanMarket'];
  type DestinationList = components['schemas']['DestinationList'];

  /** Defaults mirror `WebSettings::default()` in core. Used when the
   * tenant has nothing configured yet so the form renders sensible
   * placeholders rather than blank/zero fields. */
  const DEFAULTS: Required<Omit<WebSettings, 'backend' | 'endpoint' | 'market'>> & {
    backend: WebProvider | '';
    endpoint: string;
    market: StaanMarket | '';
  } = {
    backend: '',
    endpoint: '',
    market: '',
    fetch_provider: 'builtin' as FetchProvider,
    max_results: 5,
    fetch_max_bytes: 10 * 1024 * 1024,
    fetch_max_content_chars: 100_000,
    audit_provider_response_max_kb: 1024,
    substitution_max_iterations: 5,
    substitution_max_parallel: 8,
    substitution_round_max_bytes: 8 * 1024 * 1024,
    substitution_history_max_bytes: 32 * 1024 * 1024,
  };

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

  // Form state — `backend`/`endpoint`/`market` are typed strings here
  // (Option<X> on the wire). Empty string = unset, sent as `null` on PATCH,
  // which CLEARS the stored value (an absent field would leave it unchanged).
  let backend = $state<WebProvider | ''>('');
  let endpoint = $state('');
  let market = $state<StaanMarket | ''>('');
  // The backend as stored: selecting Staan when it was not stored needs a new
  // key (a stored one is never reused), so the key field opens for it.
  let storedBackend = $state<WebProvider | ''>('');
  const enteringStaan = $derived(backend === 'staan' && storedBackend !== 'staan');
  let fetchProvider = $state<FetchProvider>('builtin');
  let maxResults = $state(5);
  // The destination lists the Web tool attaches; saved on their own, at once.
  let attachments = $state<Attachment[]>([]);
  let lists = $state<DestinationList[]>([]);
  let fetchMaxBytes = $state(DEFAULTS.fetch_max_bytes);
  let fetchMaxContentChars = $state(DEFAULTS.fetch_max_content_chars);
  let auditProviderResponseMaxKb = $state(1024);
  let substitutionMaxIterations = $state(5);
  let substitutionMaxParallel = $state(8);
  let substitutionRoundMaxBytes = $state(DEFAULTS.substitution_round_max_bytes);
  let substitutionHistoryMaxBytes = $state(DEFAULTS.substitution_history_max_bytes);

  // Credential state — write-only on the wire. `hasCredential` reflects
  // backend storage; `credentialDraft` is the pending rotation value.
  let hasCredential = $state(false);
  let credentialDraft = $state('');
  let rotateCredential = $state(false);

  let loading = $state(true);
  let saving = $state(false);

  // Test-search panel state
  let testQuery = $state('');
  let testRunning = $state(false);
  let testResult = $state<SearchResult | null>(null);
  let testError = $state('');
  let testRequestId = $state<string | null>(null);

  function applySettings(s: WebSettings) {
    backend = s.backend ?? '';
    endpoint = s.endpoint ?? '';
    market = s.market ?? '';
    storedBackend = backend;
    fetchProvider = s.fetch_provider ?? 'builtin';
    maxResults = s.max_results ?? DEFAULTS.max_results;
    fetchMaxBytes = s.fetch_max_bytes ?? DEFAULTS.fetch_max_bytes;
    fetchMaxContentChars = s.fetch_max_content_chars ?? DEFAULTS.fetch_max_content_chars;
    auditProviderResponseMaxKb = s.audit_provider_response_max_kb ?? DEFAULTS.audit_provider_response_max_kb;
    substitutionMaxIterations = s.substitution_max_iterations ?? DEFAULTS.substitution_max_iterations;
    substitutionMaxParallel = s.substitution_max_parallel ?? DEFAULTS.substitution_max_parallel;
    substitutionRoundMaxBytes = s.substitution_round_max_bytes ?? DEFAULTS.substitution_round_max_bytes;
    substitutionHistoryMaxBytes = s.substitution_history_max_bytes ?? DEFAULTS.substitution_history_max_bytes;
  }

  async function load() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/web');
    if (err) {
      toast.error(m.mcp_web_load_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else if (data) {
      applySettings(data);
      hasCredential = data.has_credential;
      attachments = data.destination_lists.map((d) => ({ list_id: d.list_id, mode: d.mode }));
      credentialDraft = '';
      rotateCredential = false;
    }
    const all = await adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { limit: 500 } } });
    lists = all.data?.items ?? [];
    loading = false;
  }

  // The editor is disabled while a save is in flight: the next change is
  // built from the attachments the last save returned.
  let savingAttachments = $state(false);

  async function saveAttachments(next: Attachment[]) {
    savingAttachments = true;
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/settings/web', { body: { destination_lists: next } });
    savingAttachments = false;
    if (err) {
      toast.error(m.mcp_web_lists_save_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    if (data) attachments = data.destination_lists.map((d) => ({ list_id: d.list_id, mode: d.mode }));
    toast.success(m.mcp_web_lists_saved());
  }

  function buildBody(): components['schemas']['UpdateWebSettingsRequest'] {
    return {
      backend: backend === '' ? null : backend,
      // SearXNG's alone: left out (kept as stored) while another backend is chosen.
      endpoint: backend !== 'searxng' ? undefined : endpoint.trim() === '' ? null : endpoint.trim(),
      market: market === '' ? null : market,
      fetch_provider: fetchProvider,
      max_results: maxResults,
      fetch_max_bytes: fetchMaxBytes,
      fetch_max_content_chars: fetchMaxContentChars,
      audit_provider_response_max_kb: auditProviderResponseMaxKb,
      substitution_max_iterations: substitutionMaxIterations,
      substitution_max_parallel: substitutionMaxParallel,
      substitution_round_max_bytes: substitutionRoundMaxBytes,
      substitution_history_max_bytes: substitutionHistoryMaxBytes,
      // The Staan key is write-only; null keeps the stored one. While Staan
      // is selected it is sent only when typed (a blank field keeps the stored
      // key); saving another backend clears a stored one (""), which no
      // backend but Staan ever sends.
      credential: backend !== 'staan'
        ? (hasCredential ? '' : null)
        : (rotateCredential || !hasCredential || enteringStaan) && credentialDraft.trim() !== ''
          ? credentialDraft.trim()
          : null,
    };
  }

  async function save() {
    saving = true;
    const { data, error: err } = await adminApi.PATCH(
      '/api/v1/admin/settings/web',
      { body: buildBody() },
    );
    saving = false;
    if (err) {
      toast.error(m.mcp_web_save_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    if (data) {
      applySettings(data);
      hasCredential = data.has_credential;
      credentialDraft = '';
      rotateCredential = false;
    }
    toast.success(m.mcp_web_saved());
  }

  async function runTestSearch() {
    if (testQuery.trim().length === 0) return;
    testRunning = true;
    testError = '';
    testResult = null;
    testRequestId = null;
    const { data, error: err } = await adminApi.POST(
      '/api/v1/admin/web/actions/test',
      { body: { query: testQuery, max_results: Math.min(maxResults, 10) } },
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

  onMount(load);
</script>

<section class="space-y-4 max-w-4xl">
  {#if loading}
    <div class="card p-5">
      <div class="w-32 h-4 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    </div>
  {:else}
    <!-- Backend selection -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_backend_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        <RichText text={m.mcp_web_backend_help()} codeClass="font-mono bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
      <label class="block">
        <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.mcp_web_backend()}</span>
        <SelectInput
          bind:value={backend}
          class="mt-1"
          onchange={(e) => {
            if (e.currentTarget.value !== 'staan') {
              credentialDraft = '';
              rotateCredential = false;
            }
          }}
        >
          <option value="">{m.mcp_web_backend_none()}</option>
          <option value="searxng">{m.mcp_web_backend_searxng()}</option>
          <option value="staan">{m.mcp_web_backend_staan()}</option>
        </SelectInput>
      </label>

      {#if backend === 'searxng'}
        <p class="text-xs text-(--text-secondary) mt-2">
          {m.mcp_web_searxng_help()}
        </p>
      {/if}

      {#if storedBackend === 'staan' && backend !== 'staan' && hasCredential}
        <p class="text-xs text-(--warning-text) mt-2">
          {m.mcp_web_staan_key_removed()}
        </p>
      {/if}

      {#if backend === 'staan'}
        <p class="text-xs text-(--text-secondary) mt-2">
          {m.mcp_web_staan_help()}
        </p>
        <label class="block mt-3">
          <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.mcp_web_market()}</span>
          <SelectInput bind:value={market} class="mt-1">
            <option value="">{m.mcp_web_market_default()}</option>
            {#each STAAN_MARKETS as option (option.value)}
              <option value={option.value}>{option.label} · {option.value}</option>
            {/each}
          </SelectInput>
        </label>
      {/if}

      {#if backend === 'searxng'}
        <label class="block mt-3">
          <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">
            {m.mcp_web_endpoint_required()}
          </span>
          <input
            type="url"
            bind:value={endpoint}
            placeholder="https://searx.example.com/search"
            class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
          />
        </label>
      {/if}

    </div>

    <!-- Credential -->
    {#if backend && backend !== 'searxng'}
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_credential()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          <RichText text={m.mcp_web_credential_help()} codeClass="" />
        </p>
        {#if hasCredential && !rotateCredential && !enteringStaan}
          <div class="flex items-center gap-3">
            <span class="inline-flex items-center gap-1.5 px-2.5 py-1 bg-(--success-bg) text-(--success-text) border border-(--success-border) rounded-md text-xs font-medium">
              {m.mcp_web_credential_configured()}
            </span>
            <button
              type="button"
              onclick={() => { rotateCredential = true; credentialDraft = ''; }}
              class="px-3 py-1.5 text-xs font-medium text-(--accent) hover:underline"
            >{m.mcp_web_key_replace()}</button>
          </div>
        {:else}
          <label class="block">
            <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">
              {hasCredential ? m.mcp_web_key_new() : m.common_key()}
            </span>
            <input
              type="password"
              bind:value={credentialDraft}
              placeholder="stn_…"
              autocomplete="new-password"
              class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
            />
          </label>
          {#if hasCredential && !enteringStaan}
            <button
              type="button"
              onclick={() => { rotateCredential = false; credentialDraft = ''; }}
              class="mt-2 px-3 py-1.5 text-xs font-medium text-(--text-secondary) hover:underline"
            >{m.mcp_web_key_keep()}</button>
          {/if}
        {/if}
      </div>
    {/if}

    <!-- Result limits -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary) mb-3">{m.mcp_web_limits_title()}</h3>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <NumberSetting
          label={m.mcp_web_max_results()}
          description={m.mcp_web_max_results_help()}
          bind:value={maxResults}
          min={1}
          max={50}
        />
        <NumberSetting
          label={m.mcp_web_fetch_max_bytes()}
          description={m.mcp_web_fetch_max_bytes_help()}
          bind:value={fetchMaxBytes}
          min={1024}
          unit={m.mcp_unit_bytes()}
        />
        <NumberSetting
          label={m.mcp_web_fetch_max_content()}
          description={m.mcp_web_fetch_max_content_help()}
          bind:value={fetchMaxContentChars}
          min={1000}
          unit={m.mcp_unit_chars()}
        />
        <NumberSetting
          label={m.mcp_web_audit_max()}
          description={m.mcp_web_audit_max_desc()}
          help={m.mcp_web_audit_max_help()}
          bind:value={auditProviderResponseMaxKb}
          min={1}
          unit={m.mcp_unit_kb()}
        />
        <label class="block">
          <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.mcp_web_fetch_provider()}</span>
          <span class="block text-xs text-(--text-secondary) mt-0.5 normal-case tracking-normal">{m.mcp_web_fetch_provider_help()}</span>
          <SelectInput bind:value={fetchProvider} class="mt-1.5">
            <option value="builtin">{m.mcp_web_fetch_builtin()}</option>
          </SelectInput>
        </label>
      </div>
    </div>

    <!-- Destination lists -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_lists_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        {m.mcp_web_lists_help()}
      </p>
      <AttachmentsEditor
        {lists}
        value={attachments}
        emptyText={m.mcp_web_lists_empty()}
        disabled={savingAttachments}
        onchange={saveAttachments}
      />
    </div>

    <!-- Substitution agent loop -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_loop_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        {m.mcp_web_loop_help()}
      </p>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <NumberSetting
          label={m.mcp_web_max_iterations()}
          description={m.mcp_web_max_iterations_desc()}
          help={m.mcp_web_max_iterations_help()}
          bind:value={substitutionMaxIterations}
          min={1}
          max={20}
        />
        <NumberSetting
          label={m.mcp_web_max_parallel()}
          description={m.mcp_web_max_parallel_desc()}
          bind:value={substitutionMaxParallel}
          min={1}
          max={64}
        />
        <NumberSetting
          label={m.mcp_web_round_buffer()}
          description={m.mcp_web_round_buffer_desc()}
          bind:value={substitutionRoundMaxBytes}
          min={64 * 1024}
          unit={m.mcp_unit_bytes()}
        />
        <NumberSetting
          label={m.mcp_web_history()}
          description={m.mcp_web_history_desc()}
          bind:value={substitutionHistoryMaxBytes}
          min={64 * 1024}
          unit={m.mcp_unit_bytes()}
        />
      </div>
    </div>

    <!-- Save bar -->
    <div class="flex items-center gap-3">
      <button
        onclick={save}
        disabled={saving}
        class="btn-primary"
      >
        {saving ? m.common_saving() : m.mcp_web_save()}
      </button>
    </div>

    <!-- Test panel -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.mcp_web_test_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        <RichText text={m.mcp_web_test_help()} codeClass="font-mono bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
      <div class="flex items-center gap-2">
        <input
          type="text"
          bind:value={testQuery}
          placeholder={m.mcp_web_test_placeholder()}
          aria-label={m.mcp_web_test_query()}
          disabled={testRunning || backend === ''}
          onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter') runTestSearch(); }}
          class="flex-1 min-w-0 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors disabled:opacity-50"
        />
        <button
          onclick={runTestSearch}
          disabled={testRunning || backend === '' || testQuery.trim().length === 0}
          class="btn-primary"
        >{testRunning ? m.mcp_web_searching() : m.mcp_web_run_test()}</button>
      </div>

      {#if backend === ''}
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
  {/if}
</section>
