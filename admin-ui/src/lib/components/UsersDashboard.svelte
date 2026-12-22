<script lang="ts">
  import { formatCount, formatSpend, formatTimeAgo, formatDate, formatKeyLabel } from '#lib/formatters.js';
  import { amountBeside } from '#lib/spend.js';
  import { drillLink } from '#lib/drillLinks.svelte.js';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import KeyListPanel from '#lib/components/dashboard/KeyListPanel.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import type { UsersKeysDashboardResponse } from '#lib/api-types.js';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  type Dashboard = UsersKeysDashboardResponse;
  type DashboardSummary = Dashboard['summary'];

  interface Props {
    data: Dashboard | null;
    loading: boolean;
    periodDays: number;
    onRevokeDormantKey: (keyId: string) => void;
  }

  let { data, loading, periodDays, onRevokeDormantKey }: Props = $props();

  const dashboard = $derived(data);

  const summary: DashboardSummary = $derived(dashboard?.summary ?? {
    total_users: 0, active_users: 0, disabled_users: 0,
    active_keys: 0, expired_keys: 0, revoked_keys: 0,
    total_requests: 0, spend: null,
  });

  const topUsersByCost = $derived(dashboard?.top_users_by_cost ?? []);
  // The first stated figure sets the denomination the bars are measured in
  // (a leader whose window straddles a currency change states none).
  const costLeader = $derived(topUsersByCost.find((u) => u.spend)?.spend);
  const topKeysByRequests = $derived(dashboard?.top_keys_by_requests ?? []);
  const dormantKeys = $derived(dashboard?.dormant_keys ?? []);
  const expiringSoon = $derived(dashboard?.expiring_soon ?? []);

  // A dormant or expiring key opens under its owner on the Users page, where
  // it is renewed or revoked: its traffic in the window is none (dormant) or no
  // figure here.
  const keyHref = (owner: string) => `/users?${new URLSearchParams({ owner })}`;


  function expiryCountdown(expiresAt: string): { text: string; color: string } {
    const diff = new Date(expiresAt).getTime() - Date.now();
    const days = Math.ceil(diff / (1000 * 60 * 60 * 24));
    if (days <= 0) return { text: 'Expired', color: 'var(--error)' };
    if (days < 7) return { text: `${days}d left`, color: 'var(--error)' };
    if (days < 30) return { text: `${days}d left`, color: 'var(--warning)' };
    return { text: `${days}d left`, color: 'var(--text-secondary)' };
  }

  const metricCards: Array<{
    label: string;
    period?: string;
    value: string;
    subtitle: string;
    icon: IconName;
    iconTone: Tone;
    trendValue: number | undefined;
  }> = $derived([
    {
      label: 'Spend',
      period: `${periodDays}d`,
      value: data ? formatSpend(summary.spend) : '--',
      subtitle: data ? `${formatCount(summary.total_requests)} model requests` : '',
      icon: 'cost',
      iconTone: 'info',
      trendValue: data ? summary.spend?.amount : undefined,
    },
    {
      label: 'Users',
      value: data ? formatCount(summary.total_users) : '--',
      subtitle: data ? `${formatCount(summary.active_users)} enabled · ${formatCount(summary.disabled_users)} disabled` : '',
      icon: 'users',
      iconTone: 'info',
      trendValue: data ? summary.total_users : undefined,
    },
    {
      label: 'Valid keys',
      value: data ? formatCount(summary.active_keys) : '--',
      subtitle: data ? `${formatCount(summary.expired_keys)} expired · ${formatCount(summary.revoked_keys)} revoked` : '',
      icon: 'key',
      iconTone: 'success',
      trendValue: data ? summary.active_keys : undefined,
    },
  ]);

  // Build the rich `meta` chip line shown under each BreakdownRow's bar.
  // Each entry skips itself if its source field is missing — callers can
  // splat the conditional chips without filter().
  function keyMeta(item: Dashboard['top_keys_by_requests'][number]) {
    const out: Array<{ text: string }> = [];
    if (item.user_email) out.push({ text: item.user_email });
    if (item.workspace_name) out.push({ text: item.workspace_name });
    // A key whose window straddles a currency change says so, rather than
    // dropping its spend from the line.
    if (!item.spend || item.spend.amount > 0) out.push({ text: formatSpend(item.spend) });
    return out;
  }
</script>

<!-- Summary metric cards — same MetricCard component every dashboard uses, so
     the four-tile strip keeps the shared ↑/↓ trend chip, sticky-loaded
     skeleton, and category-coloured IconTile chrome. -->
<MetricGrid>
  {#each metricCards as card}
    <MetricCard {...card} {loading} />
  {/each}
</MetricGrid>

<!-- Ranked sections -->
<div class="grid grid-cols-1 md:grid-cols-2 gap-6 mt-6">
  <BreakdownPanel
    title="Top Users by Cost"
    {loading}
    emptyMessage="No usage in this window"
    items={topUsersByCost}
    getKey={(u) => u.user_id}
    getValue={(u) => (u.spend ? amountBeside(u.spend, costLeader) : null)}
    period={periodDays}
    getRow={(item) => ({
      label: item.email ?? item.user_id,
      value: formatSpend(item.spend),
      meta: [{ text: `${formatCount(item.request_count)} req` }],
      // The user's model requests, by id: an email filter matches a fragment.
      href: drillLink(item.drill_down),
      title: item.display_name ?? undefined,
      barColor: 'var(--chart-2)',
    })}
  />

  <BreakdownPanel
    title="Top Keys by Requests"
    action="Manage"
    actionHref="/users"
    {loading}
    emptyMessage="No key usage in this window"
    items={topKeysByRequests}
    getKey={(k) => k.key_id}
    getValue={(k) => k.request_count ?? 0}
    period={periodDays}
    getRow={(item) => ({
      label: formatKeyLabel(item.key_name, item.key_prefix),
      value: formatCount(item.request_count),
      // The key's model requests, which the figure counts.
      href: drillLink(item.drill_down),
      title: `${item.key_prefix}…`,
      meta: keyMeta(item),
      barColor: tagMarkColor('teal'),
    })}
  />

  <KeyListPanel
    title="Dormant Keys"
    {loading}
    subtitle="Over 30 days old, with no request in the period"
    emptyMessage="No dormant keys"
    {periodDays}
    items={dormantKeys}
    getKeyId={(i) => i.key_id}
    getName={(i) => formatKeyLabel(i.key_name, i.key_prefix)}
    getEmail={(i) => i.user_email}
    getProvider={(i) => i.workspace_name ? { name: i.workspace_name } : null}
    getHref={(i) => keyHref(i.user_id)}
  >
    {#snippet metaTail(item)}
      {#if item.last_used_at}
        <span>Last used {formatTimeAgo(item.last_used_at)}</span>
      {:else}
        <span class="text-(--warning)" title="No request in the records this organisation still keeps">No recorded use</span>
      {/if}
    {/snippet}
    {#snippet trailing(item)}
      <button
        onclick={(e) => { e.preventDefault(); e.stopPropagation(); onRevokeDormantKey(item.key_id); }}
        class="text-xs px-2 py-1 rounded-sm text-(--error) hover:bg-(--error-bg) transition-colors shrink-0"
      >Revoke</button>
    {/snippet}
  </KeyListPanel>

  <KeyListPanel
    title="Expiring Soon"
    subtitle="In the next 30 days"
    {loading}
    emptyMessage="No keys expiring soon"
    items={expiringSoon}
    getKeyId={(i) => i.key_id}
    getName={(i) => formatKeyLabel(i.key_name, i.key_prefix)}
    getEmail={(i) => i.user_email}
    getProvider={(i) => i.workspace_name ? { name: i.workspace_name } : null}
    getHref={(i) => keyHref(i.user_id)}
  >
    {#snippet metaTail(item)}
      <span>Expires {formatDate(item.expires_at)}</span>
    {/snippet}
    {#snippet trailing(item)}
      {const countdown = $derived(expiryCountdown(item.expires_at))}
      <span class="text-sm font-mono tabular-nums shrink-0" style="color: {countdown.color}">{countdown.text}</span>
    {/snippet}
  </KeyListPanel>
</div>
