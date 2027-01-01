<script lang="ts">
  /**
   * Clients that identify themselves by a published metadata URL.
   *
   * They never register, so they are not among the OAuth clients, and deleting
   * one there cannot reach their tokens. This list is built from the issued
   * tokens, the only trace such a client leaves: it shows activity, not
   * configuration.
   */
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDateTime, formatNumber, formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type CimdClientRow = components['schemas']['CimdClientRow'];

  let clients = $state<CimdClientRow[]>([]);
  let loading = $state(true);
  let failure = $state('');

  const reads = new LatestRead();
  export async function reload(): Promise<void> {
    const landed = reads.begin('cimd-clients');
    try {
      const rows = await fetchAllPages<CimdClientRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/cimd-clients', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      clients = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void reload();
  });
  onRefresh(reload);

  async function revoke(row: CimdClientRow) {
    if (!(await ask({
      title: m.mcp_revoke_all_title(),
      message: m.mcp_revoke_all_body({ client: row.client_id, tokens: row.tokens_active, grants: row.grants }),
      confirmLabel: m.mcp_revoke_all(),
      destructive: true,
    }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/mcp/cimd-clients/actions/revoke', { body: { client_id: row.client_id } });
    if (error) {
      toast.error(m.mcp_client_revoke_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_client_revoked());
    await reload();
  }
</script>

<section>
  <div class="mb-3">
    <h3 class="text-base font-semibold text-(--text-primary)">{m.mcp_cimd_title()}</h3>
    <p class="mt-0.5 max-w-3xl text-sm text-(--text-secondary)"><RichText text={m.mcp_cimd_help()} /></p>
  </div>
  <ListCard
    {loading}
    error={failure}
    errorTitle={m.mcp_cimd_load_failed()}
    onretry={() => void reload()}
    empty={clients.length === 0}
    emptyTitle={m.mcp_cimd_empty()}
    label={m.mcp_cimd_title()}
  >
    {#each clients as c (c.client_id)}
      <ListRow testid="cimd-client-row" name={c.client_id} off={c.tokens_active === 0}>
        {#snippet figures()}
          <span>{m.mcp_cimd_grants()} {formatNumber(c.grants)}</span>
          <span>{m.mcp_cimd_live()} {formatNumber(c.tokens_active)} / {formatNumber(c.tokens_issued)}</span>
          <span title={formatDateTime(c.last_issued)}>{m.mcp_cimd_last_issued()} {formatTimeAgo(c.last_issued)}</span>
        {/snippet}
        {#snippet actions()}
          <RowMenu name={c.client_id} actions={[{ label: m.mcp_revoke_all(), run: () => void revoke(c), danger: true, disabled: c.tokens_active === 0 }]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>
