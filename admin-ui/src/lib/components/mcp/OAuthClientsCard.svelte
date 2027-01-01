<script lang="ts">
  // The apps registered as OAuth clients: by themselves, or here.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDate, formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import OAuthClientEditModal from '#lib/components/mcp/OAuthClientEditModal.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type OauthClientRow = components['schemas']['OauthClientRow'];

  let { ondeleted }: { ondeleted?: () => void } = $props();

  let clients = $state<OauthClientRow[]>([]);
  let loading = $state(true);
  let failure = $state('');

  let formOpen = $state(false);
  let editing = $state<OauthClientRow | null>(null);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('oauth-clients');
    try {
      const rows = await fetchAllPages<OauthClientRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/oauth-clients', { params: { query: { offset, limit } } }));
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
    void load();
  });
  onRefresh(load);

  /** How the client was registered, and what that means. */
  function method(row: OauthClientRow): { label: string; title: string } {
    switch (row.registration_method) {
      case 'manual':
        return { label: m.mcp_client_manual(), title: m.mcp_client_method_manual() };
      case 'dcr':
        return { label: 'DCR', title: m.mcp_client_method_dcr() };
      case 'cimd':
        return { label: 'CIMD', title: m.mcp_client_method_cimd() };
      default:
        return { label: row.registration_method, title: '' };
    }
  }

  function openForm(row: OauthClientRow | null) {
    editing = row;
    formOpen = true;
  }

  async function remove(row: OauthClientRow) {
    if (!(await ask({
      title: m.mcp_client_delete_title(),
      message: m.mcp_client_delete_body({ name: row.name, id: row.client_id }),
      confirmLabel: m.mcp_client_delete(),
      destructive: true,
      requireText: row.name,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/mcp/oauth-clients/{id}', { params: { path: { id: row.id } } });
    if (error) {
      toast.error(m.mcp_client_delete_failed({ name: row.name }), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_client_deleted());
    ondeleted?.();
    await load();
  }
</script>

{#snippet register()}
  <button type="button" class="btn-primary shrink-0" onclick={() => openForm(null)}>{m.mcp_clients_register()}</button>
{/snippet}

<section>
  <div class="mb-3 flex flex-wrap items-start justify-between gap-3">
    <div>
      <h3 class="text-base font-semibold text-(--text-primary)">{m.mcp_clients_title()}</h3>
      <p class="mt-0.5 max-w-3xl text-sm text-(--text-secondary)"><RichText text={m.mcp_clients_help()} /></p>
    </div>
    {@render register()}
  </div>
  <ListCard
    {loading}
    error={failure}
    errorTitle={m.mcp_clients_load_failed()}
    onretry={() => void load()}
    empty={clients.length === 0}
    emptyTitle={m.mcp_clients_empty()}
    emptyBody={m.mcp_clients_empty_help()}
    label={m.mcp_clients_title()}
  >
    {#each clients as c (c.id)}
      {const how = $derived(method(c))}
      <ListRow testid="oauth-client-row" name={c.name} onopen={() => openForm(c)}>
        {#snippet badges()}<TagBadge title={how.title}>{how.label}</TagBadge>{/snippet}
        {#snippet about()}
          <div class="mt-0.5 text-xs"><span class="text-(--text-tertiary)">client_id</span> <Copyable value={c.client_id} /></div>
          {#if c.registration_method === 'cimd'}
            <p class="mt-0.5 text-xs text-(--text-secondary)">{m.mcp_clients_live_from()} <code class="font-mono break-all">{c.client_id_metadata_url}</code></p>
          {:else}
            <!-- An app may register the same address twice: keyed by its place. -->
            <ul class="mt-0.5 text-xs text-(--text-secondary)" aria-label={m.mcp_redirect_uris()}>
              {#each c.redirect_uris as uri, i (i)}<li class="font-mono break-all">{uri}</li>{/each}
            </ul>
          {/if}
        {/snippet}
        {#snippet figures()}<span title={formatDate(c.created_at)}>{m.common_created()} {formatTimeAgo(c.created_at)}</span>{/snippet}
        {#snippet actions()}
          <RowMenu name={c.name} actions={[
            { label: m.common_edit(), run: () => openForm(c) },
            { label: m.common_delete(), run: () => void remove(c), danger: true },
          ]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>

<OAuthClientEditModal open={formOpen} {editing} onclose={() => (formOpen = false)} onsaved={() => void load()} />
