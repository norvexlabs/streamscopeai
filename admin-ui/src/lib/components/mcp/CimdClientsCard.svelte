<script lang="ts">
  /**
   * Clients that identify themselves by a published metadata URL.
   *
   * They never register, so they have no row in the OAuth-clients table above
   * and that table's Delete cannot reach their tokens. This card is built from
   * the issued tokens instead — the only trace such a client leaves — which is
   * why it lists activity rather than configuration.
   */
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { formatDateTime, formatNumber } from '#lib/formatters.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import Copyable from '#lib/components/Copyable.svelte';

  type CimdClientRow = components['schemas']['CimdClientRow'];

  interface Props {
    clients: CimdClientRow[];
    loading: boolean;
    error: string;
    onRevoke: (row: CimdClientRow) => void;
  }

  let { clients, loading, error, onRevoke }: Props = $props();
</script>

<div class="card">
  <div class="px-6 py-4 border-b border-(--border)">
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.mcp_cimd_title()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      <RichText text={m.mcp_cimd_help()} />
    </p>
  </div>

  <FormError message={error} class="m-4" />

  {#if loading}
    <div class="px-6 py-4"><Skeleton /></div>
  {:else if clients.length === 0}
    <div class="px-6 py-8 text-sm text-(--text-secondary)">
      {m.mcp_cimd_empty()}
    </div>
  {:else}
    <table class="w-full text-sm">
      <thead>
        <tr class="border-b border-(--border) bg-(--bg-primary)">
          <th
            class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium"
            >client_id</th>
          <th
            class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium"
            >{m.mcp_cimd_grants()}</th>
          <th
            class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium"
            >{m.mcp_cimd_live()}</th>
          <th
            class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium"
            >{m.mcp_cimd_last_issued()}</th>
          <th
            class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium"
            >{m.common_actions()}</th>
        </tr>
      </thead>
      <tbody>
        {#each clients as c (c.client_id)}
          <tr class="border-b border-(--border) hover:bg-(--bg-elevated) align-top">
            <td class="px-5 py-2.5 font-mono text-xs">
              <Copyable value={c.client_id} />
            </td>
            <td class="px-5 py-2.5 text-right text-(--text-primary)">{formatNumber(c.grants)}</td>
            <td class="px-5 py-2.5 text-right">
              <span
                class={c.tokens_active > 0
                  ? 'text-(--text-primary) font-medium'
                  : 'text-(--text-secondary)'}>{formatNumber(c.tokens_active)}</span>
              <span class="text-(--text-tertiary) text-xs"> / {formatNumber(c.tokens_issued)}</span>
            </td>
            <td class="px-5 py-2.5 text-xs text-(--text-secondary)"
              >{formatDateTime(c.last_issued)}</td>
            <td class="px-5 py-2.5 text-right whitespace-nowrap">
              <button
                type="button"
                class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium disabled:opacity-40 disabled:hover:bg-transparent"
                disabled={c.tokens_active === 0}
                onclick={() => onRevoke(c)}>{m.mcp_revoke_all()}</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>
