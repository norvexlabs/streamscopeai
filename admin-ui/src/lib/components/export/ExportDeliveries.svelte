<script lang="ts">
  /** What was sent, what waits, and what failed. */
  import FormError from '#lib/components/forms/FormError.svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { usePagination, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { formatDateTime, formatTimeAgo } from '#lib/formatters.js';
  import { LEVELS, TRIGGERS } from '#lib/exportRules.js';
  import Pagination from '#lib/components/Pagination.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Delivery = components['schemas']['ExportDelivery'];
  type State = components['schemas']['ExportState'];

  const slug = $derived(page.params.slug ?? '');
  const pager = usePagination({ limit: 50 });
  let list = $state<Delivery[]>([]);
  let state_ = $state<State | ''>('');
  let loading = $state(true);
  let error = $state('');
  let loadGen = 0;

  async function load() {
    const gen = ++loadGen;
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/export/deliveries', {
      params: { query: { state: state_ || undefined, limit: pager.limit, offset: pager.offset } },
    });
    if (gen !== loadGen) return;
    loading = false;
    error = err ? extractError(err, 'Failed to load the deliveries') : '';
    if (data) {
      list = data.items;
      pager.absorbOffset(data);
    }
  }
  usePeriodicLoad(load);

  function filter() {
    pager.reset();
    void load();
  }

  async function retry(d: Delivery) {
    const { error: err } = await adminApi.POST('/api/v1/admin/export/deliveries/{id}/actions/retry', { params: { path: { id: d.id } } });
    if (err) toast.error('Failed to retry', { body: extractError(err) });
    else toast.success('Waiting again');
    await load();
  }

  const colour: Record<State, string> = {
    waiting: 'bg-(--info-bg) text-(--info-text) border-(--info-border)',
    sent: 'bg-(--success-bg) text-(--tag-teal-text) border-(--success-border)',
    failed: 'bg-(--error-bg) text-(--error-text) border-(--error-border)',
  };
  const what = (d: Delivery) =>
    d.event_trigger ? `Security event: ${TRIGGERS.find((t) => t.value === d.event_trigger)?.label.toLowerCase() ?? d.event_trigger}` : 'Session';
</script>

<div class="mb-4">
  <SelectInput bind:value={state_} onchange={filter} fluid={false} aria-label="State">
    <option value="">Every state</option>
    <option value="waiting">Waiting</option>
    <option value="sent">Sent</option>
    <option value="failed">Failed</option>
  </SelectInput>
</div>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading && list.length === 0}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if error}
    <FormError message={error} class="mx-4 my-3" />
  {:else if list.length === 0}
    <EmptyState title="Nothing here" body="A session appears once a rule or an administrator asks for it to be sent." />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each list as d (d.id)}
        <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="export-delivery-row">
          <div class="min-w-0 text-xs text-(--text-secondary)">
            <p class="text-sm text-(--text-primary)">
              <span class="px-1.5 py-0.5 mr-1 text-[10px] rounded-sm border {colour[d.state]}">{d.state}</span>
              {what(d)} → {d.destination_name}
            </p>
            <p>
              <a href={thref(slug, `/sessions/${d.session_id}`)} class="text-(--accent) hover:underline font-mono">{d.session_id.slice(0, 8)}</a>
              {#if d.sent_at}· sent {formatTimeAgo(d.sent_at)}{#if d.sent_level}, {LEVELS.find((l) => l.value === d.sent_level)?.label.toLowerCase()}{/if}{/if}
              {#if d.state === 'waiting' && d.due_at}· {d.attempts ? 'next try' : d.sent_at ? 'the rest follows' : 'goes out'} {formatDateTime(d.due_at)}{/if}
            </p>
            {#if d.last_error}<p class="text-(--error)">{d.last_error}{#if d.attempts > 1}&nbsp;({d.attempts} tries){/if}</p>{/if}
          </div>
          {#if d.state === 'failed'}
            <button onclick={() => retry(d)} class="text-xs text-(--accent) hover:underline shrink-0">Retry</button>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>
<Pagination state={pager} onchange={load} itemsShown={list.length} />
