<script lang="ts">
  /**
   * Portal — what the person asked for in all their workspaces, on My access or
   * with `ssai request`, and the answers. Not there before the first request.
   */
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { REQUEST_STATUS } from '#lib/accessRequests.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatDate, formatTimeAgo } from '#lib/formatters.js';
  import { onRefresh, usePagination } from '#lib/hooks.svelte.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { portalApi } from '#lib/portal-client.js';
  import { askedText, requestsFirst } from '#lib/portalAccess.js';
  import { automationKeySnippet } from '#lib/keySnippets.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Request = components['schemas']['AccessRequest'];

  const pager = usePagination({ limit: 50 });
  let requests = $state<Request[]>([]);
  let all = $state(false);
  let loadError = $state('');
  let withdrawing = $state<string | null>(null);

  const order = $derived(requestsFirst(requests));
  const shown = $derived(all ? order.rows : order.rows.slice(0, order.first));

  const STATUS_LABELS: Record<Request['status'], () => string> = {
    open: m.portal_access_status_open,
    approved: m.portal_access_status_approved,
    declined: m.portal_access_status_declined,
    withdrawn: m.portal_access_status_withdrawn,
  };

  // The answers new on this visit: they keep their place while the page is open,
  // though a later read says they were seen.
  const news = new Set<string>();

  // Only the latest read lands; a refresh that fails keeps the rows shown.
  let reads = 0;
  export async function load(refresh = false) {
    const read = ++reads;
    const { data, error } = await portalApi.GET('/api/v1/portal/access-requests', {
      params: { query: { limit: pager.limit, offset: pager.offset } },
    });
    if (read !== reads) return;
    if (error || !data) {
      const message = extractError(error, m.portal_access_err_load());
      if (refresh) toast.error(message);
      else loadError = message;
      return;
    }
    loadError = '';
    const rows = pager.absorbOffset(data);
    const unseen = rows.filter((r) => r.unseen).map((r) => r.id);
    for (const id of unseen) news.add(id);
    requests = rows.map((r) => ({ ...r, unseen: news.has(r.id) }));
    void markSeen(unseen); // each of them is shown: `requestsFirst`
  }

  // What this card shows is not news any more, on Home and in `ssai`. A mark
  // that fails is made again by the next read.
  async function markSeen(ids: string[]) {
    if (ids.length > 0) await portalApi.POST('/api/v1/portal/access-requests/actions/mark-seen', { body: { ids } });
  }
  onMount(() => void load());
  onRefresh(() => void load(true));

  // ── The key of an approved request, taken once ──
  let taking = $state<{ id: string; days: number } | null>(null);
  let taken = $state<{ key: string; snippet: string } | null>(null);

  async function takeKey() {
    const id = taking?.id;
    taking = null;
    if (!id) return;
    const { data, error } = await portalApi.POST('/api/v1/portal/access-requests/{id}/actions/collect-key', { params: { path: { id } } });
    if (error || !data) toast.error(extractError(error, m.portal_access_err_take_key()));
    else taken = { key: data.key, snippet: automationKeySnippet(data.key, page.params.slug ?? '') };
    await load(true);
  }

  async function withdraw() {
    const id = withdrawing;
    withdrawing = null;
    if (!id) return;
    const { error } = await portalApi.POST('/api/v1/portal/access-requests/{id}/actions/withdraw', { params: { path: { id } } });
    if (error) toast.error(extractError(error, m.portal_access_err_withdraw()));
    else toast.success(m.portal_access_withdrawn_toast());
    await load(true);
  }
</script>

{#if loadError}
  <FormError message={loadError} />
{/if}
{#if requests.length > 0}
  <section class="card" data-testid="my-requests">
    <h2 class="px-6 py-4 border-b border-(--border) text-sm font-semibold text-(--text-primary)">{m.portal_access_title()}</h2>
    <div class="divide-y divide-(--border)">
      {#each shown as r (r.id)}
        <div class="px-6 py-3 flex items-center justify-between gap-4" data-testid="my-access-request">
          <div class="min-w-0">
            <p class="text-sm text-(--text-primary) break-all">{askedText(r.content, accountingCurrency())}</p>
            <p class="text-xs text-(--text-secondary) mt-0.5 wrap-break-word">
              {r.workspace_name} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span> {#if r.reason}· {r.reason}{/if}
            </p>
            {#if r.answer}<p class="text-xs text-(--text-primary) mt-0.5 wrap-break-word">{m.portal_access_answer({ answer: r.answer })}</p>{/if}
            {#if r.status === 'approved' && r.content.kind !== 'automation_key' && r.content.kind !== 'limit'}<p class="text-xs text-(--text-secondary) mt-0.5">{m.portal_access_applies()}</p>{/if}
          </div>
          <div class="flex items-center gap-3 shrink-0">
            <StatusChip {...REQUEST_STATUS[r.status]} label={STATUS_LABELS[r.status]()} />
            {#if r.key_ready && r.content.kind === 'automation_key'}
              {const days = $derived(r.content.days)}
              <button type="button" onclick={() => (taking = { id: r.id, days })} class="text-xs text-(--accent) hover:underline">{m.portal_access_take_key()}</button>
            {/if}
            {#if r.status === 'open'}
              <button type="button" onclick={() => (withdrawing = r.id)} class="text-xs text-(--error) hover:underline">{m.portal_access_withdraw()}</button>
            {/if}
          </div>
        </div>
      {/each}
    </div>
    {#if shown.length < requests.length}
      <button type="button" onclick={() => (all = true)} class="px-6 py-3 text-xs text-(--accent) hover:underline">{m.portal_access_show_all()}</button>
    {/if}
  </section>
  {#if shown.length === requests.length && (pager.offset > 0 || pager.hasMore)}<Pagination state={pager} onchange={() => load()} itemsShown={requests.length} />{/if}
{/if}

<ConfirmDialog
  open={withdrawing !== null}
  title={m.portal_access_withdraw_title()}
  message={m.portal_access_withdraw_body()}
  confirmLabel={m.portal_access_withdraw()}
  onconfirm={withdraw}
  oncancel={() => (withdrawing = null)}
/>

<ConfirmDialog
  open={taking !== null}
  title={m.portal_access_take_key_title()}
  message={m.portal_access_take_key_body({ days: taking?.days ?? 0 })}
  confirmLabel={m.portal_access_take_key()}
  onconfirm={takeKey}
  oncancel={() => (taking = null)}
/>

<RevealKeyModal
  open={taken !== null}
  title={m.portal_access_key_reveal()}
  keyValue={taken?.key ?? null}
  snippet={taken?.snippet ?? ''}
  onclose={() => (taken = null)}
/>
