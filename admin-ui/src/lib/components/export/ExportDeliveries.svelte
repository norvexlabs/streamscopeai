<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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
    error = err ? extractError(err, m.export_deliveries_failed()) : '';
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
    if (err) toast.error(m.export_retry_failed_error(), { body: extractError(err) });
    else toast.success(m.export_waiting_again_one());
    await load();
  }

  const colour: Record<State, string> = {
    waiting: 'bg-(--info-bg) text-(--info-text) border-(--info-border)',
    sent: 'bg-(--success-bg) text-(--tag-teal-text) border-(--success-border)',
    failed: 'bg-(--error-bg) text-(--error-text) border-(--error-border)',
  };
  const STATE_TEXT: Record<State, () => string> = {
    waiting: m.export_state_waiting,
    sent: m.export_state_sent,
    failed: m.export_state_failed,
  };
  function sentText(d: Delivery): string {
    const when = formatTimeAgo(d.sent_at);
    const level = LEVELS.find((l) => l.value === d.sent_level)?.label.toLowerCase();
    return level ? m.export_sent_when_level({ when, level }) : m.export_sent_when({ when });
  }
  function dueText(d: Delivery): string {
    const when = formatDateTime(d.due_at);
    if (d.attempts) return m.export_due_retry({ when });
    return d.sent_at ? m.export_due_rest({ when }) : m.export_due_first({ when });
  }
  const what = (d: Delivery) =>
    d.event_trigger ? m.export_delivery_event({ trigger: TRIGGERS.find((t) => t.value === d.event_trigger)?.label.toLowerCase() ?? d.event_trigger }) : m.common_session();
</script>

<div class="mb-4">
  <SelectInput bind:value={state_} onchange={filter} fluid={false} aria-label={m.export_state()}>
    <option value="">{m.export_state_every()}</option>
    <option value="waiting">{m.export_state_waiting_cap()}</option>
    <option value="sent">{m.export_state_sent_cap()}</option>
    <option value="failed">{m.common_failed()}</option>
  </SelectInput>
</div>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading && list.length === 0}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if error}
    <FormError message={error} class="mx-4 my-3" />
  {:else if list.length === 0}
    <EmptyState title={m.export_deliveries_empty()} body={m.export_deliveries_empty_body()} />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each list as d (d.id)}
        <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="export-delivery-row">
          <div class="min-w-0 text-xs text-(--text-secondary)">
            <p class="text-sm text-(--text-primary)">
              <span class="px-1.5 py-0.5 mr-1 text-[10px] rounded-sm border {colour[d.state]}">{STATE_TEXT[d.state]()}</span>
              {what(d)} → {d.destination_name}
            </p>
            <p>
              <a href={thref(slug, `/sessions/${d.session_id}`)} class="text-(--accent) hover:underline font-mono">{d.session_id.slice(0, 8)}</a>
              {#if d.sent_at}· {sentText(d)}{/if}
              {#if d.state === 'waiting' && d.due_at}· {dueText(d)}{/if}
            </p>
            {#if d.last_error}<p class="text-(--error)">{d.last_error}{#if d.attempts > 1}&nbsp;{m.export_tries({ count: d.attempts })}{/if}</p>{/if}
          </div>
          {#if d.state === 'failed'}
            <button onclick={() => retry(d)} class="text-xs text-(--accent) hover:underline shrink-0">{m.export_retry()}</button>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>
<Pagination state={pager} onchange={load} itemsShown={list.length} />
