<script lang="ts">
  // What the person asked the administrator for with `ssai request`, and the
  // answers. Asking stays in the CLI: it knows what the run was refused.
  import { onMount } from 'svelte';
  import { REQUEST_STATUS } from '#lib/accessRequests.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatDate, formatTimeAgo } from '#lib/formatters.js';
  import { onRefresh, usePagination } from '#lib/hooks.svelte.js';
  import { portalApi } from '#lib/portal-client.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Request = components['schemas']['AccessRequest'];

  const pager = usePagination({ limit: 50 });
  let requests = $state<Request[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let withdrawing = $state<string | null>(null);

  function asked(content: Request['content']): string {
    if (content.kind === 'network') return content.entries.join(', ');
    if (content.kind === 'other') return m.portal_access_other();
    return content.kind === 'skill' ? m.portal_access_skill({ name: content.name }) : m.portal_access_server({ name: content.name });
  }

  const STATUS_LABELS: Record<Request['status'], () => string> = {
    open: m.portal_access_status_open,
    approved: m.portal_access_status_approved,
    declined: m.portal_access_status_declined,
    withdrawn: m.portal_access_status_withdrawn,
  };

  // Only the latest read lands; a refresh that fails keeps the rows shown.
  let reads = 0;
  async function load(refresh = false) {
    const read = ++reads;
    const { data, error } = await portalApi.GET('/api/v1/portal/access-requests', {
      params: { query: { limit: pager.limit, offset: pager.offset } },
    });
    if (read !== reads) return;
    loading = false;
    if (error || !data) {
      const message = extractError(error, m.portal_access_err_load());
      if (refresh) toast.error(message);
      else loadError = message;
      return;
    }
    loadError = '';
    requests = pager.absorbOffset(data);
    void markSeen(requests.filter((r) => r.unseen).map((r) => r.id));
  }

  // What this page shows is not news any more, on Home and in `ssai`. A mark
  // that fails is made again by the next read.
  async function markSeen(ids: string[]) {
    if (ids.length > 0) await portalApi.POST('/api/v1/portal/access-requests/actions/mark-seen', { body: { ids } });
  }
  onMount(() => void load());
  onRefresh(() => void load(true));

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

<Page title={m.portal_access_title()}>
  {#snippet description()}{m.portal_access_desc()}{/snippet}
  <p class="text-xs text-(--text-secondary) mb-4">
    {m.portal_access_how()} <code class="font-mono text-(--text-primary)">ssai request network git.example.com:22</code>
  </p>
  <div class="card">
    {#if loadError}
      <div class="p-4"><FormError message={loadError} /></div>
    {:else if loading}
      <div class="p-4"><Skeleton variant="row" /></div>
    {:else if requests.length === 0}
      <EmptyState title={m.portal_access_empty_title()} body={m.portal_access_empty_body()} />
    {:else}
      <div class="divide-y divide-(--border)">
        {#each requests as r (r.id)}
          <div class="px-6 py-3 flex items-center justify-between gap-4" data-testid="my-access-request">
            <div class="min-w-0">
              <p class="text-sm text-(--text-primary) break-all">{asked(r.content)}</p>
              <p class="text-xs text-(--text-secondary) mt-0.5 wrap-break-word">
                {r.workspace_name} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span> {#if r.reason}· {r.reason}{/if}
              </p>
              {#if r.answer}<p class="text-xs text-(--text-primary) mt-0.5 wrap-break-word">{m.portal_access_answer({ answer: r.answer })}</p>{/if}
              {#if r.status === 'approved'}<p class="text-xs text-(--text-secondary) mt-0.5">{m.portal_access_applies()}</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              <StatusChip {...REQUEST_STATUS[r.status]} label={STATUS_LABELS[r.status]()} />
              {#if r.status === 'open'}
                <button type="button" onclick={() => (withdrawing = r.id)} class="text-xs text-(--error) hover:underline">{m.portal_access_withdraw()}</button>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
  <Pagination state={pager} onchange={() => load()} itemsShown={requests.length} />
</Page>

<ConfirmDialog
  open={withdrawing !== null}
  title={m.portal_access_withdraw_title()}
  message={m.portal_access_withdraw_body()}
  confirmLabel={m.portal_access_withdraw()}
  onconfirm={withdraw}
  oncancel={() => (withdrawing = null)}
/>
