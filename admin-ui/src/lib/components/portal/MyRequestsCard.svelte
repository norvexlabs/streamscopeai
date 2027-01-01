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
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Request = components['schemas']['AccessRequest'];

  const pager = usePagination({ limit: 50 });
  let requests = $state<Request[]>([]);
  let all = $state(false);
  let loadError = $state('');

  const order = $derived(requestsFirst(requests));
  const shown = $derived(all ? order.rows : order.rows.slice(0, order.first));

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
      const reason = extractError(error);
      if (requests.length > 0 || refresh) toast.error(m.portal_access_err_load(), { body: reason });
      else loadError = reason;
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
  let taken = $state<{ key: string; snippet: string } | null>(null);

  async function takeKey(id: string, days: number) {
    if (!(await ask({
      title: m.portal_access_take_key_title(),
      message: m.portal_access_take_key_body({ days }),
      confirmLabel: m.portal_access_take_key(),
    }))) return;
    const { data, error } = await portalApi.POST('/api/v1/portal/access-requests/{id}/actions/collect-key', { params: { path: { id } } });
    if (error || !data) toast.error(m.portal_access_err_take_key(), { body: extractError(error) });
    else taken = { key: data.key, snippet: automationKeySnippet(data.key, page.params.slug ?? '') };
    await load(true);
  }

  async function withdraw(id: string) {
    if (!(await ask({
      title: m.portal_access_withdraw_title(),
      message: m.portal_access_withdraw_body(),
      confirmLabel: m.portal_access_withdraw(),
    }))) return;
    const { error } = await portalApi.POST('/api/v1/portal/access-requests/{id}/actions/withdraw', { params: { path: { id } } });
    if (error) toast.error(m.portal_access_err_withdraw(), { body: extractError(error) });
    else toast.success(m.portal_access_withdrawn_toast());
    await load(true);
  }
</script>

{#if loadError}
  <ReadFailure title={m.portal_access_err_load()} error={loadError} onretry={() => void load()} />
{/if}
{#if requests.length > 0}
  <section class="space-y-3" data-testid="my-requests">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_access_title()}</h2>
    <ListCard empty={false} emptyTitle="" label={m.portal_access_title()}>
      {#each shown as r (r.id)}
        <ListRow testid="my-access-request" name={askedText(r.content, accountingCurrency())}>
          {#snippet badges()}
            <StatusChip {...REQUEST_STATUS[r.status]} status={r.status} />
          {/snippet}
          {#snippet about()}
            <p class="mt-0.5 text-xs text-(--text-secondary) wrap-break-word">
              {r.workspace_name} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span> {#if r.reason}· {r.reason}{/if}
            </p>
            {#if r.answer}<p class="mt-0.5 text-xs text-(--text-primary) wrap-break-word">{m.portal_access_answer({ answer: r.answer })}</p>{/if}
            {#if r.status === 'approved' && r.content.kind !== 'automation_key' && r.content.kind !== 'limit'}<p class="mt-0.5 text-xs text-(--text-secondary)">{m.portal_access_applies()}</p>{/if}
          {/snippet}
          {#snippet actions()}
            {#if r.key_ready && r.content.kind === 'automation_key'}
              {const days = $derived(r.content.days)}
              <button type="button" onclick={() => void takeKey(r.id, days)} class="btn-secondary">{m.portal_access_take_key()}</button>
            {/if}
            {#if r.status === 'open'}
              <button type="button" onclick={() => void withdraw(r.id)} class="text-xs text-(--accent) hover:underline">{m.portal_access_withdraw()}</button>
            {/if}
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
    {#if shown.length < requests.length}
      <button type="button" onclick={() => (all = true)} class="text-xs text-(--accent) hover:underline">{m.portal_access_show_all()}</button>
    {:else if pager.offset > 0 || pager.hasMore}
      <Pagination state={pager} onchange={() => load()} itemsShown={requests.length} />
    {/if}
  </section>
{/if}

<RevealKeyModal
  open={taken !== null}
  title={m.portal_access_key_reveal()}
  keyValue={taken?.key ?? null}
  snippet={taken?.snippet ?? ''}
  onclose={() => (taken = null)}
/>
