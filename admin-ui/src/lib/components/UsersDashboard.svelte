<script lang="ts">
  import { formatCount, formatSpend, formatTimeAgo, formatDate, formatKeyLabel } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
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
    onRevokeDormantKey: (keyId: string, name: string) => void;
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
    if (days <= 0) return { text: m.portal_comp_expired(), color: 'var(--error)' };
    if (days < 7) return { text: m.portal_keys_status_days_left({ days }), color: 'var(--error)' };
    if (days < 30) return { text: m.portal_keys_status_days_left({ days }), color: 'var(--warning)' };
    return { text: m.portal_keys_status_days_left({ days }), color: 'var(--text-secondary)' };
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
      label: m.dash_spend(),
      period: m.period_days({ days: periodDays }),
      value: data ? formatSpend(summary.spend) : '--',
      subtitle: data ? m.dash_users_model_requests({ count: formatCount(summary.total_requests) }) : '',
      icon: 'cost',
      iconTone: 'info',
      trendValue: data ? summary.spend?.amount : undefined,
    },
    {
      label: m.common_users(),
      value: data ? formatCount(summary.total_users) : '--',
      subtitle: data ? m.dash_users_enabled_disabled({ enabled: formatCount(summary.active_users), disabled: formatCount(summary.disabled_users) }) : '',
      icon: 'users',
      iconTone: 'info',
      trendValue: data ? summary.total_users : undefined,
    },
    {
      label: m.dash_users_valid_keys(),
      value: data ? formatCount(summary.active_keys) : '--',
      subtitle: data ? m.dash_users_expired_revoked({ expired: formatCount(summary.expired_keys), revoked: formatCount(summary.revoked_keys) }) : '',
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
<div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-6">
  <BreakdownPanel
    title={m.dash_top_users_cost()}
    {loading}
    emptyMessage={m.dash_users_no_usage()}
    items={topUsersByCost}
    getKey={(u) => u.user_id}
    getValue={(u) => (u.spend ? amountBeside(u.spend, costLeader) : null)}
    period={periodDays}
    getRow={(item) => ({
      label: item.email ?? item.user_id,
      value: formatSpend(item.spend),
      meta: [{ text: m.dash_req({ count: formatCount(item.request_count) }) }],
      // The user's model requests, by id: an email filter matches a fragment.
      href: drillLink(item.drill_down),
      title: item.display_name ?? undefined,
      barColor: 'var(--chart-2)',
    })}
  />

  <BreakdownPanel
    title={m.dash_users_top_keys()}
    action={m.dash_manage()}
    actionHref="/users"
    {loading}
    emptyMessage={m.dash_users_no_key_usage()}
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
    title={m.dash_users_dormant()}
    {loading}
    subtitle={m.dash_users_dormant_sub()}
    emptyMessage={m.dash_users_dormant_empty()}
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
        <span>{m.dash_users_last_used({ ago: formatTimeAgo(item.last_used_at) })}</span>
      {:else}
        <span class="text-(--warning)" title={m.dash_users_no_use_hint()}>{m.dash_users_no_use()}</span>
      {/if}
    {/snippet}
    {#snippet trailing(item)}
      <button
        onclick={(e) => { e.preventDefault(); e.stopPropagation(); onRevokeDormantKey(item.key_id, formatKeyLabel(item.key_name, item.key_prefix)); }}
        class="text-xs px-2 py-1 rounded-sm text-(--error) hover:bg-(--error-bg) transition-colors shrink-0"
      >{m.common_revoke()}</button>
    {/snippet}
  </KeyListPanel>

  <KeyListPanel
    title={m.dash_users_expiring()}
    subtitle={m.dash_users_expiring_sub()}
    {loading}
    emptyMessage={m.dash_users_expiring_empty()}
    items={expiringSoon}
    getKeyId={(i) => i.key_id}
    getName={(i) => formatKeyLabel(i.key_name, i.key_prefix)}
    getEmail={(i) => i.user_email}
    getProvider={(i) => i.workspace_name ? { name: i.workspace_name } : null}
    getHref={(i) => keyHref(i.user_id)}
  >
    {#snippet metaTail(item)}
      <span>{m.dash_users_expires({ date: formatDate(item.expires_at) })}</span>
    {/snippet}
    {#snippet trailing(item)}
      {const countdown = $derived(expiryCountdown(item.expires_at))}
      <span class="text-sm font-mono tabular-nums shrink-0" style="color: {countdown.color}">{countdown.text}</span>
    {/snippet}
  </KeyListPanel>
</div>
