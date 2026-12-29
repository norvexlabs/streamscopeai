<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { formatDate } from '#lib/formatters.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import Copyable from '#lib/components/Copyable.svelte';

  type OauthClientRow = components['schemas']['OauthClientRow'];

  interface Props {
    oauthClients: OauthClientRow[];
    oauthClientsLoading: boolean;
    oauthClientsError: string;
    onOpenNew: () => void;
    onOpenEdit: (row: OauthClientRow) => void;
    onDelete: (row: OauthClientRow) => void;
  }

  let { oauthClients, oauthClientsLoading, oauthClientsError, onOpenNew, onOpenEdit, onDelete }: Props = $props();

  function formatRedirectUris(value: unknown): string[] {
    if (!Array.isArray(value)) return [];
    return value.filter((v): v is string => typeof v === 'string');
  }
  // Plan-defined tooltips per registration_method.
  function methodTooltip(method: string): string {
    switch (method) {
      case 'manual':
        return m.mcp_client_method_manual();
      case 'dcr':
        return m.mcp_client_method_dcr();
      case 'cimd':
        return m.mcp_client_method_cimd();
      default:
        return method;
    }
  }
</script>

<div class="card">
  <!-- Header -->
  <div class="flex items-center justify-between px-6 py-4 border-b border-(--border)">
    <div>
      <h3 class="text-lg font-semibold text-(--text-primary)">{m.mcp_clients_title()}</h3>
      <p class="text-sm text-(--text-secondary) mt-1">
        <RichText text={m.mcp_clients_help()} />
      </p>
    </div>
    <button
      type="button"
      class="btn-primary ml-4 shrink-0"
      onclick={onOpenNew}>{m.mcp_clients_register()}</button>
  </div>

  <!-- Error -->
  <FormError message={oauthClientsError} class="m-4" />

  <!-- Body -->
  {#if oauthClientsLoading}
    <div class="px-6 py-4"><Skeleton /></div>
  {:else if oauthClients.length === 0}
    <!-- Empty state with discoverability copy -->
    <div class="px-6 py-12 text-center">
      <h4 class="text-base font-medium text-(--text-primary) mb-2">{m.mcp_clients_empty()}</h4>
      <p class="text-sm text-(--text-secondary) max-w-md mx-auto mb-2">
        <RichText text={m.mcp_clients_empty_help()} codeClass="bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
      <p class="text-sm text-(--text-secondary) max-w-md mx-auto mb-4">
        <RichText text={m.mcp_clients_empty_manual()} />
      </p>
      <button
        type="button"
        class="btn-primary"
        onclick={onOpenNew}>{m.mcp_clients_register()}</button>
    </div>
  {:else}
    <table class="w-full text-sm">
      <thead>
        <tr class="border-b border-(--border) bg-(--bg-primary)">
          <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_name()}</th>
          <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">client_id</th>
          <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_type()}</th>
          <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.mcp_redirect_uris()}</th>
          <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_created()}</th>
          <th class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
        </tr>
      </thead>
      <tbody>
        {#each oauthClients as c (c.id)}
          <tr class="border-b border-(--border) hover:bg-(--bg-elevated) align-top">
            <td class="px-5 py-2.5 text-(--text-primary) font-medium">{c.name}</td>
            <td class="px-5 py-2.5 font-mono text-xs">
              <Copyable value={c.client_id} />
            </td>
            <td class="px-5 py-2.5">
              <span
                class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-medium bg-(--bg-primary) border border-(--border) text-(--text-secondary)"
                title={methodTooltip(c.registration_method)}>{c.registration_method === 'manual' ? m.mcp_client_manual() : c.registration_method}</span>
            </td>
            <td class="px-5 py-2.5 text-xs">
              {#if c.registration_method === 'cimd'}
                <span class="text-(--text-secondary)">{m.mcp_clients_live_from()}</span>
                <code class="text-xs font-mono break-all">{c.client_id_metadata_url}</code>
              {:else}
                <ul class="space-y-0.5">
                  {#each formatRedirectUris(c.redirect_uris) as uri, i (i)}
                    <li class="font-mono break-all">{uri}</li>
                  {/each}
                </ul>
              {/if}
            </td>
            <td class="px-5 py-2.5 text-xs text-(--text-secondary)">{formatDate(c.created_at)}</td>
            <td class="px-5 py-2.5 text-right whitespace-nowrap">
              <button type="button" class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium mr-3" onclick={() => onOpenEdit(c)}>{m.common_edit()}</button>
              <button type="button" class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium" onclick={() => onDelete(c)}>{m.common_delete()}</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>
