<script lang="ts">
  // What the gateway does with a server's traffic under load, and whether it reads the
  // engines' own metrics.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { formatDuration, formatNumber, formatShare } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { isLearned, metricsForced, ownBounds, qosForm, qosPatch, type QosForm } from '#lib/qos-form.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import ScopePicker, { type ScopeOption } from '#lib/components/forms/ScopePicker.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { onMount, untrack } from 'svelte';

  type Endpoint = components['schemas']['EndpointResponse'];
  type Probe = components['schemas']['EngineProbeResponse'];

  interface Props {
    server: components['schemas']['ServerDetailResponse'];
    endpoints: Endpoint[];
    /** What the engines answered: held by the page, so it survives a change of tab. */
    probe: Probe | null;
    onedit: (endpoint: Endpoint, suggested?: number) => void;
    /** With the server as the save answered it. */
    onchanged: (saved?: components['schemas']['ServerResponse']) => Promise<void>;
  }
  let { server, endpoints, probe = $bindable(), onedit, onchanged }: Props = $props();

  const MODES: ScopeOption<QosForm['mode']>[] = [
    { value: 'off', label: m.common_off(), description: m.llm_server_mode_off_text() },
    { value: 'engine_priority', label: m.llm_server_mode_engine(), description: m.llm_server_mode_engine_text() },
    { value: 'gateway', label: m.llm_server_mode_gateway(), description: m.llm_server_mode_gateway_text() },
  ];
  const CAPACITY_MODES: ScopeOption<QosForm['capacity']>[] = [
    { value: 'learned', label: m.llm_server_capacity_learned(), description: m.llm_server_capacity_learned_text() },
    { value: 'fixed', label: m.llm_server_capacity_fixed(), description: m.llm_server_capacity_fixed_text() },
  ];
  const ITL_MODES: ScopeOption<QosForm['itl_mode']>[] = [
    { value: 'auto', label: m.llm_server_itl_auto(), description: m.llm_server_itl_auto_text() },
    { value: 'fixed', label: m.llm_server_itl_fixed(), description: m.llm_server_itl_fixed_text() },
    { value: 'off', label: m.common_off(), description: m.llm_server_itl_off_text() },
  ];

  let error = $state('');
  let saving = $state(false);
  let probing = $state(false);
  let relearning = $state(false);
  let replicasRead = $state<number | null>(null);

  const stored = $derived(qosForm(server));
  const draft = useDraft(untrack(() => stored));
  // One setting, saved whole: what is typed in it keeps all of it.
  const WHOLE = [['mode', 'priority', 'max_in_flight', 'waiting_threshold', 'engine_metrics', 'capacity', 'itl_mode', 'itl_target']] as const;
  $effect.pre(() => {
    const now = stored;
    untrack(() => draft.reread(now, WHOLE));
  });
  const form = $derived(draft.value);
  const learned = $derived(isLearned(form));
  const forced = $derived(metricsForced(form, endpoints));
  const overrides = $derived(ownBounds(endpoints));
  const replicas = $derived(probe?.gateway_replicas ?? replicasRead);
  // An emptied limit is a choice here ("no limit"), not a number left out.
  const clearable = {
    get dirty() {
      return draft.dirty;
    },
    blank: false,
    discard: () => draft.discard(),
  };

  /** Engines seen with a queue, each with a limit suggested for it. */
  const suggestions = $derived((probe?.endpoints ?? []).filter((p) => p.suggested_max_in_flight != null));
  // Another GPU, or other engine settings: one limit for the server would hold the
  // bigger engine to the smaller one's batch, so each gets its own.
  const enginesDiffer = $derived(new Set(suggestions.map((p) => p.suggested_max_in_flight)).size > 1);

  // Only a sentence of the help needs it: without the answer, the help does without it.
  onMount(async () => {
    const { data } = await adminApi.GET('/api/v1/admin/qos-classes/deployment-limits', {});
    replicasRead = data?.gateway_replicas ?? null;
  });

  async function save() {
    const sent = draft.snapshot();
    const patch = qosPatch(sent, endpoints);
    if ('error' in patch) {
      error = patch.error;
      return;
    }
    error = '';
    saving = true;
    const { data, error: refused } = await adminApi.PATCH('/api/v1/admin/servers/{id}', { params: { path: { id: server.id } }, body: patch });
    saving = false;
    if (refused || !data) {
      error = extractError(refused, m.llm_server_qos_save_failed());
      return;
    }
    toast.success(m.llm_server_qos_saved());
    draft.seed(qosForm(data));
    await onchanged(data);
  }

  async function runProbe() {
    probing = true;
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/probe-engine', { params: { path: { id: server.id } } });
    probing = false;
    if (refused || !data) toast.error(m.llm_server_probe_failed(), { body: extractError(refused) });
    else probe = data;
  }

  /** The engines run another model or other settings now: every gateway forgets what it
   *  learned, and the probe reads from now on. */
  async function relearn() {
    relearning = true;
    const { error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/relearn', { params: { path: { id: server.id } } });
    relearning = false;
    if (refused) {
      toast.error(m.llm_server_relearn_failed(), { body: extractError(refused) });
      return;
    }
    probe = null;
    toast.success(m.llm_server_relearn_done());
  }
</script>

<fieldset class="max-w-3xl min-w-0 space-y-4" disabled={saving} data-qos-tab>
  <section class="card space-y-4 p-5">
    <div>
      <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_under_load()}</h2>
      <p class="mt-1 text-xs text-(--text-secondary)">{m.llm_server_under_load_text()}</p>
      <p class="mt-2 text-xs text-(--text-tertiary)"><RichText text={m.llm_server_terms()} /></p>
    </div>
    <ScopePicker label={m.common_mode()} options={MODES} bind:value={form.mode} />

    {#if form.mode === 'engine_priority'}
      <Callout severity="warning" title={m.llm_server_start_engine()}><RichText text={m.llm_server_start_engine_text()} /></Callout>
    {:else if form.mode === 'gateway'}
      <ScopePicker label={m.llm_server_in_flight_limit()} options={CAPACITY_MODES} bind:value={form.capacity} />
      {#if learned}
        <ScopePicker label={m.llm_qos_adaptive_latency_bound()} options={ITL_MODES} bind:value={form.itl_mode} />
        {#if form.itl_mode === 'fixed'}
          <FormField label={m.llm_server_itl_target()} for="sched-itl-target" help={m.llm_server_itl_target_help()}>
            <NumberInput id="sched-itl-target" bind:value={form.itl_target} min={1} max={60000} step={1} placeholder="ms" />
          </FormField>
        {:else if form.itl_mode === 'auto'}
          <p class="text-xs text-(--text-secondary)" data-qos-auto-itl>
            {#if server.auto_itl_target_ms != null}
              <RichText text={m.llm_server_itl_auto_now({ target: formatDuration(server.auto_itl_target_ms) })} />
            {:else}
              {m.llm_server_itl_auto_learning()}
            {/if}
          </p>
        {/if}
        <FormField label={m.llm_server_ceiling()} for="sched-inflight" help={m.llm_server_ceiling_help()}>
          <NumberInput id="sched-inflight" bind:value={form.max_in_flight} min={1} placeholder={m.llm_server_no_ceiling()} />
        </FormField>
      {:else}
        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <FormField
            label={m.llm_server_in_flight_per_engine()}
            for="sched-inflight"
            help={replicas && replicas > 1 && form.max_in_flight
              ? m.llm_server_in_flight_help_replicas({ replicas, total: replicas * form.max_in_flight })
              : m.llm_server_in_flight_help()}
          >
            <NumberInput id="sched-inflight" bind:value={form.max_in_flight} min={1} placeholder={m.llm_server_no_limit()} />
          </FormField>
          <FormField label={m.llm_server_engine_queue_allowed()} for="sched-waiting" help={m.llm_server_engine_queue_help()}>
            <NumberInput id="sched-waiting" bind:value={form.waiting_threshold} min={0} placeholder={m.llm_server_not_read()} />
          </FormField>
        </div>
        {#if enginesDiffer}
          <p class="text-xs text-(--text-secondary)" data-qos-engines-differ>
            {m.llm_server_engines_differ({ counts: suggestions.map((p) => p.observed_peak_running).join(', ') })}
          </p>
        {:else if probe?.suggested_max_in_flight}
          {const suggested = $derived(probe.suggested_max_in_flight)}
          {const running = $derived(probe.observed_peak_running ?? '--')}
          <p class="text-xs text-(--text-secondary)">
            <RichText
              text={probe.gateway_replicas === 1
                ? m.llm_server_suggestion_one({ running, suggested })
                : m.llm_server_suggestion_other({ running, replicas: probe.gateway_replicas, suggested })}
            />
            <button type="button" class="ml-1 font-medium text-(--accent) hover:text-(--accent-hover)" onclick={() => (form.max_in_flight = suggested)} data-qos-use-suggestion
              >{m.llm_server_use_it()}</button
            >
          </p>
        {/if}
      {/if}
      <label class="flex items-start gap-2 text-sm text-(--text-primary)">
        <input type="checkbox" bind:checked={form.priority} class="mt-1 accent-(--accent)" data-qos-engine-priority />
        <span>
          <RichText text={m.llm_server_send_priority()} />
          <span class="block text-xs text-(--text-secondary)">{m.llm_server_send_priority_help()}</span>
        </span>
      </label>
    {/if}

    {#if server.vllm_engine && form.mode !== 'off'}
      <Callout severity="info" title={m.llm_server_vllm_settings()}>
        <ul class="list-disc space-y-1.5 pl-4" data-qos-vllm-settings>
          <li><RichText text={m.llm_server_vllm_num_seqs()} strongClass="font-normal italic" /></li>
          <li><RichText text={m.llm_server_vllm_batched_tokens()} /></li>
          <li><RichText text={m.llm_server_vllm_kv_offload()} /></li>
          <!-- The other mode has a warning of its own for it, above. -->
          {#if form.mode === 'gateway'}<li><RichText text={m.llm_server_vllm_scheduling()} /></li>{/if}
        </ul>
      </Callout>
    {/if}

    <ToggleSetting
      label={m.llm_server_read_metrics()}
      description={forced ? (learned ? m.llm_server_read_metrics_learned() : m.llm_server_read_metrics_queue()) : m.llm_server_read_metrics_help()}
      value={form.engine_metrics || forced}
      disabled={forced}
      onValueChange={(v) => (form.engine_metrics = v)}
    />

    {#if form.mode !== 'gateway' && overrides.length > 0}
      <Callout severity="warning" title={m.llm_server_own_limits()}>
        {overrides.length === 1 ? m.llm_server_own_limits_one() : m.llm_server_own_limits_other({ count: overrides.length })}
      </Callout>
    {/if}
    <FormError message={error} />
    <div data-testid="save-scheduling">
      <SaveRow draft={clearable} {saving} ondiscard={() => (error = '')} onsave={() => void save()} />
    </div>
  </section>

  <section class="card space-y-4 p-5">
    <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_engines()}</h2>
    <div class="flex items-center gap-3">
      <button type="button" onclick={() => void runProbe()} disabled={probing} class="btn-secondary shrink-0" data-qos-probe>
        {probing ? m.llm_server_probing() : m.llm_server_probe()}
      </button>
      <span class="text-xs text-(--text-secondary)">{m.llm_server_probe_help()}</span>
    </div>
    <div class="flex items-center gap-3">
      <button type="button" onclick={() => void relearn()} disabled={relearning} class="btn-secondary shrink-0" data-qos-relearn>
        {relearning ? m.llm_server_relearning() : m.llm_server_relearn()}
      </button>
      <span class="text-xs text-(--text-secondary)">{m.llm_server_relearn_help()}</span>
    </div>
    {#if probe}
      <div class="overflow-x-auto">
        <table class="w-full text-sm" data-qos-probe-result>
          <thead>
            <tr class="border-b border-(--border) text-xs text-(--text-secondary)">
              <th class="px-3 py-2 text-left font-medium">{m.llm_server_col_endpoint()}</th>
              <th class="px-3 py-2 text-left font-medium">{m.llm_server_col_metrics()}</th>
              <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_waiting()}</th>
              <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_running()}</th>
              <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_kv_cache()}</th>
            </tr>
          </thead>
          <tbody>
            {#each probe.endpoints as p (p.endpoint_id)}
              {const used = $derived(p.kv_usage != null ? formatShare(p.kv_usage, 1) : '--')}
              <tr class="border-b border-(--border) last:border-0">
                <td class="px-3 py-2"><Copyable value={p.metrics_url} /></td>
                <td class="px-3 py-2 text-xs">
                  {#if p.answered}
                    <span class="text-(--success-text)">{m.llm_server_vllm_answering()}</span>
                  {:else}
                    <span class="text-(--warning-text)">{p.credential_presented ? m.llm_server_credential_presented({ reason: p.reason ?? '' }) : p.reason}</span>
                  {/if}
                </td>
                <td class="px-3 py-2 text-right font-mono">{p.waiting ?? '--'}</td>
                <td class="px-3 py-2 text-right font-mono">{p.running ?? '--'}</td>
                <td class="px-3 py-2 text-right font-mono text-xs">
                  {p.kv_capacity_tokens ? m.llm_server_kv_share({ share: used, tokens: formatNumber(p.kv_capacity_tokens) }) : used}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  {#if form.mode === 'gateway' && (endpoints.length > 1 || overrides.length > 0 || enginesDiffer)}
    <section class="space-y-3" data-qos-endpoint-overrides>
      <div>
        <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_per_endpoint()}</h2>
        <p class="mt-1 text-xs text-(--text-secondary)">{m.llm_server_per_endpoint_text()}</p>
      </div>
      <ListCard empty={false} emptyTitle="" label={m.llm_server_per_endpoint()}>
        {#each endpoints as e (e.id)}
          {const own = $derived(probe?.endpoints.find((p) => p.endpoint_id === e.id)?.suggested_max_in_flight)}
          <ListRow
            name={e.url}
            onopen={() => onedit(e)}
            off={!e.enabled}
            description={m.llm_server_own_values({
              in_flight: e.max_in_flight ?? m.llm_server_server_value({ value: server.max_in_flight ?? m.llm_server_no_limit() }),
              queue: e.waiting_threshold ?? m.llm_server_server_value({ value: server.waiting_threshold ?? m.llm_server_not_read() }),
            })}
          >
            {#snippet about()}
              {#if own != null && own !== (e.max_in_flight ?? server.max_in_flight)}
                <p class="mt-0.5 text-xs text-(--text-secondary)" data-qos-endpoint-suggestion>
                  {m.llm_server_suggested({ count: own })}
                  <button type="button" class="ml-1 font-medium text-(--accent) hover:text-(--accent-hover)" onclick={() => onedit(e, own)}>{m.llm_server_use_it()}</button>
                </p>
              {/if}
            {/snippet}
            {#snippet actions()}
              <button type="button" onclick={() => onedit(e)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.common_edit()}</button>
            {/snippet}
          </ListRow>
        {/each}
      </ListCard>
    </section>
  {/if}
</fieldset>
