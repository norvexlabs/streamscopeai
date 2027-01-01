<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What was sent, what waits, and what failed. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { usePagination, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { formatDateTime, formatTimeAgo } from '#lib/formatters.js';
  import { LEVELS, TRIGGERS } from '#lib/exportRules.js';
  import Pagination from '#lib/components/Pagination.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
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
    const { data, error: err } = await adminApi.GET('/api/v1/admin/export/deliveries', {
      params: { query: { state: state_ || undefined, limit: pager.limit, offset: pager.offset } },
    });
    if (gen !== loadGen) return;
    loading = false;
    error = err ? extractError(err) : '';
    if (data) {
      list = data.items;
      pager.absorbOffset(data);
    }
  }
  usePeriodicLoad(load);

  function filter() {
    pager.reset();
    list = [];
    loading = true;
    error = '';
    void load();
  }

  async function retry(d: Delivery) {
    const { error: err } = await adminApi.POST('/api/v1/admin/export/deliveries/{id}/actions/retry', { params: { path: { id: d.id } } });
    if (err) toast.error(m.export_retry_failed_error(), { body: extractError(err) });
    else toast.success(m.export_waiting_again_one());
    await load();
  }

  const STATE: Record<State, { label: string; icon: IconName; tone: Tone }> = {
    waiting: { label: m.export_state_waiting(), icon: 'clock', tone: 'info' },
    sent: { label: m.export_state_sent(), icon: 'checkCircle', tone: 'success' },
    failed: { label: m.export_state_failed(), icon: 'blocked', tone: 'error' },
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

<FilterBar class="mb-3">
  <FilterField label={m.export_state()} class="min-w-36">
    <SelectInput bind:value={state_} onchange={filter}>
      <option value="">{m.export_state_every()}</option>
      <option value="waiting">{m.export_state_waiting_cap()}</option>
      <option value="sent">{m.export_state_sent_cap()}</option>
      <option value="failed">{m.common_failed()}</option>
    </SelectInput>
  </FilterField>
</FilterBar>

<ListCard
  {loading}
  {error}
  errorTitle={m.export_deliveries_failed()}
  onretry={() => void load()}
  empty={list.length === 0}
  emptyTitle={m.export_deliveries_empty()}
  emptyBody={m.export_deliveries_empty_body()}
>
  {#each list as d (d.id)}
    <ListRow testid="export-delivery-row" name={`${what(d)} → ${d.destination_name}`}>
      {#snippet badges()}<StatusChip {...STATE[d.state]} status={d.state} />{/snippet}
      {#snippet about()}
        <p class="mt-0.5 text-xs text-(--text-secondary)">
          <a href={thref(slug, `/sessions/${d.session_id}`)} class="text-(--accent) hover:underline font-mono">{d.session_id.slice(0, 8)}</a>
          {#if d.sent_at}· {sentText(d)}{/if}
          {#if d.state === 'waiting' && d.due_at}· {dueText(d)}{/if}
        </p>
        {#if d.last_error}<p class="mt-0.5 text-xs wrap-break-word text-(--error-text)">{d.last_error}{#if d.attempts > 1}&nbsp;{m.export_tries({ count: d.attempts })}{/if}</p>{/if}
      {/snippet}
      {#snippet actions()}
        {#if d.state === 'failed'}<button type="button" onclick={() => void retry(d)} class="text-xs text-(--accent) hover:underline">{m.export_retry()}</button>{/if}
      {/snippet}
    </ListRow>
  {/each}
</ListCard>
{#if !error}<Pagination state={pager} onchange={load} itemsShown={list.length} />{/if}
