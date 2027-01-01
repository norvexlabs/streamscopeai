<script lang="ts">
  // Who has signed in to an upstream, or entered their own values for it.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type Connection = components['schemas']['McpUpstreamUserConnection'];

  let { upstream }: { upstream: { id: string; name: string } } = $props();

  let people = $state<Connection[]>([]);
  let loading = $state(true);
  let failure = $state('');

  const reads = new LatestRead();
  async function load() {
    const id = upstream.id;
    const landed = reads.begin(id);
    try {
      const rows = await fetchAllPages<Connection>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/upstream-servers/{id}/connections', {
          params: { path: { id }, query: { offset, limit, include_disconnected: false } },
        }));
      if (!landed()) return;
      people = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });

  async function revoke(person: Connection) {
    if (!(await ask({
      title: m.mcp_conn_revoke_title(),
      message: m.mcp_conn_revoke_body({ person: person.email, upstream: upstream.name }),
      confirmLabel: m.common_revoke(),
      destructive: true,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/mcp/upstream-servers/{id}/connections/{user_id}', {
      params: { path: { id: upstream.id, user_id: person.user_id } },
    });
    if (error) {
      toast.error(m.mcp_conn_revoke_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_conn_revoked());
    await load();
  }
</script>

<section class="space-y-2" data-testid="upstream-connections">
  <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_conn_title()}</h4>
  <ListCard
    {loading}
    error={failure}
    errorTitle={m.mcp_conn_load_failed()}
    onretry={() => void load()}
    empty={people.length === 0}
    emptyTitle={m.mcp_conn_none()}
    emptyBody={m.mcp_conn_none_help()}
    label={m.mcp_conn_title()}
  >
    {#each people as p (p.user_id)}
      <ListRow testid="upstream-connection" name={p.email} description={p.display_name}>
        {#snippet badges()}
          {#if !p.connected}
            <StatusChip label={m.mcp_conn_unfinished()} icon="errorCircle" tone="warning" title={m.mcp_conn_unfinished_title()} status="unfinished" />
          {/if}
        {/snippet}
        {#snippet figures()}
          {#if p.connected_at}<span>{m.mcp_conn_since({ when: formatTimeAgo(p.connected_at) })}</span>{/if}
          <span>{p.last_used_at ? m.mcp_conn_used({ when: formatTimeAgo(p.last_used_at) }) : m.mcp_conn_never_used()}</span>
        {/snippet}
        {#snippet actions()}
          <RowMenu name={p.email} actions={[{ label: m.common_revoke(), run: () => void revoke(p), danger: true }]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>
