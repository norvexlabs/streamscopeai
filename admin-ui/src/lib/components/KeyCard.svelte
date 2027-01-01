<script lang="ts">
  // One key of an owner, on the Keys page: what it is, what it did, and its actions.
  import type { KeyListItem } from '#lib/api-types.js';
  import Icon from '#lib/components/Icon.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import KeyStatusChip from '#lib/components/KeyStatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { formatNumber, formatTimeAgo, formatSpend } from '#lib/formatters.js';
  import { budgetSummary } from '#lib/keyBudget.js';
  import { keyKindLabel, keyOriginLabel, scopeLabel } from '#lib/keyScopes.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    key_data: KeyListItem;
    onRevoke: (key: KeyListItem) => void;
    /** Only offered on a gateway key: an automation key carries no budget. */
    onEditBudget: (key: KeyListItem) => void;
    /** When given, the key can be rotated (a service account's). */
    onRotate?: (key: KeyListItem) => void;
    /** A key of a built-in account, which has a rotate action of its own. */
    builtIn?: boolean;
  }

  let { key_data, onRevoke, onEditBudget, onRotate, builtIn = false }: Props = $props();

  const isGateway = $derived(key_data.kind === 'sk' || key_data.kind === 'vk');
  const prefix = $derived(`${key_data.key_prefix}…`);
  const name = $derived(key_data.name || prefix);

  const revoked = $derived(key_data.status === 'revoked');
  /** Days until it expires, 0 or less once it has; `null` when it never does. */
  const daysLeft = $derived(
    key_data.expires_at ? Math.ceil((new Date(key_data.expires_at).getTime() - Date.now()) / 86_400_000) : null,
  );
  const expired = $derived(key_data.status === 'expired');
  const budget = $derived(budgetSummary(key_data.daily_budget, key_data.monthly_budget));
</script>

<ListRow testid="key-row" {name} code={key_data.name ? prefix : undefined} off={revoked || expired}>
  {#snippet badges()}
    <TagBadge color={isGateway ? 'blue' : 'violet'}>
      {keyKindLabel(key_data.kind)}{key_data.admin_scope ? ` · ${scopeLabel(key_data.admin_scope)}` : ''}
    </TagBadge>
    <KeyStatusChip status={key_data.status} />
    {#if key_data.workspace_name}
      <span class="inline-flex min-w-0 items-center gap-1 text-xs text-(--text-secondary)" title={m.common_workspace()}>
        <Icon name="building" size="xs" tone="neutral" />
        <span class="truncate">{key_data.workspace_name}</span>
      </span>
    {/if}
  {/snippet}
  {#snippet about()}
    <p class="mt-0.5 text-xs text-(--text-tertiary)">
      <span data-testid="key-origin">{keyOriginLabel(key_data.minted_by, key_data.cli_device_name, key_data.minted_by_email)}</span>
      · {key_data.last_used_at ? m.key_last_used({ when: formatTimeAgo(key_data.last_used_at) }) : m.key_never_used()}
      {#if !revoked && !expired}
        · {#if daysLeft === null}{m.key_never_expires()}{:else}<span class={daysLeft < 7 ? 'text-(--warning-text)' : ''}>{m.key_expires_in_days({ days: daysLeft })}</span>{/if}
      {/if}
    </p>
    {#if key_data.maker_left}
      <p class="mt-1 text-xs text-(--warning-text)" data-testid="key-maker-left">
        {m.key_maker_left()}
        {#if builtIn}
          {m.key_maker_left_built_in()}
        {:else if onRotate}
          {m.key_maker_left_rotate()}
        {:else}
          {m.key_maker_left_revoke()}
        {/if}
      </p>
    {/if}
  {/snippet}
  {#snippet figures()}
    {#if budget}
      <span>{budget}{#if key_data.budget_mode === 'alert_only'}{' '}<span class="text-(--warning-text)">({m.budget_alert_only_note()})</span>{/if}</span>
    {/if}
    {#if isGateway && key_data.usage}
      <span>{key_data.usage.requests === 1 ? m.key_requests_one() : m.key_requests_other({ count: formatNumber(key_data.usage.requests) })}</span>
      <span>{formatSpend(key_data.usage.spend)}</span>
    {/if}
  {/snippet}
  {#snippet actions()}
    {#if !revoked}
      <RowMenu
        {name}
        actions={[
          isGateway && { label: m.key_edit_budget(), run: () => onEditBudget(key_data) },
          onRotate && { label: m.svc_acct_rotate_key(), run: () => onRotate?.(key_data) },
          { label: m.common_revoke(), run: () => onRevoke(key_data), danger: true },
        ]}
      />
    {/if}
  {/snippet}
</ListRow>
