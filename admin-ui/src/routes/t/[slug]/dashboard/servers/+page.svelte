<script lang="ts">
  // Dashboard → Servers: every LLM upstream server — except a pass-through one
  // that is turned off — whether it can serve now, and what it handled over the
  // period. Health and configuration come from
  // the server resource; traffic, latency, refusals and live load from
  // /analytics/servers, joined by id. A row opens the server's own dashboard.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { thref } from '#lib/tenant.js';
  import { formatCount, formatDuration, formatShare } from '#lib/formatters.js';
  import { trailingIncomplete } from '#lib/chartHelpers.js';
  import { SERVER_HEALTH, fleetOrder, isOffPassthrough, sentOf, serverHealthReason } from '#lib/endpoints.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import Sparkline from '#lib/components/Sparkline.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import LimitMeter from '#lib/components/limits/LimitMeter.svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type Server = components['schemas']['ServerResponse'];
  type Fleet = components['schemas']['ServerFleetResponse'];
  type FleetEntry = components['schemas']['ServerFleetEntry'];

  let slug = $derived(params.slug);
  let servers = $state<Server[]>([]);
  let fleet = $state<Fleet | null>(null);
  let loading = $state(true);
  let error = $state('');

  const reads = new LatestRead();
  async function load() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    try {
      const [all, analytics] = await Promise.all([
        fetchAllPages<Server>((offset, limit) =>
          adminApi.GET('/api/v1/admin/servers', { params: { query: { offset, limit } } }),
        ),
        adminApi.GET('/api/v1/admin/analytics/servers', { params: { query } }),
      ]);
      const read = settled();
      if (!read) return;
      // A pass-through server that is turned off does not exist for the
      // gateways, so it has nothing to show here.
      servers = all.filter((s) => !isOffPassthrough(s));
      fleet = read.settle(analytics.data, fleet, null);
      error = readFailure([analytics], read.kept);
    } catch (e: unknown) {
      // The list of servers failed: the figures may be another period's.
      const read = settled();
      if (!read) return;
      fleet = read.settle(null, fleet, null);
      error = readFailure([{ error: e }], read.kept);
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(load);

  const byId = $derived(new Map((fleet?.servers ?? []).map((e) => [e.server_id, e])));
  const rows = $derived(
    fleetOrder(
      servers.map((s) => {
        const entry: FleetEntry | undefined = byId.get(s.id);
        return { ...s, entry, requests: entry?.traffic.requests ?? 0 };
      }),
    ),
  );
  const partialLast = $derived(trailingIncomplete(fleet?.bucket_starts ?? [], (fleet?.bucket_secs ?? 86_400) / 3600));

  const count = (h: Server['health']) => servers.filter((s) => s.health === h).length;
  const totals = $derived.by(() => {
    // The slots are stated only when every reporting server states its own: a
    // partial sum would read as a limit the fleet does not have.
    const t = { requests: 0, errors: 0, refusals: 0, passedOn: 0, queued: 0, inFlight: 0, capacity: 0 as number | null, held: 0, live: 0 };
    // Summed over the rows shown, so the cards and the table agree: a server
    // deleted since keeps traffic in the window but has no row.
    for (const e of rows.flatMap((r) => (r.entry ? [r.entry] : []))) {
      t.requests += e.traffic.requests;
      t.errors += e.traffic.errors;
      t.refusals += e.traffic.refusals;
      t.passedOn += e.traffic.passed_on;
      t.queued += e.traffic.queued;
      // A server read only for its engine metrics has no count to add.
      if (e.live?.gated) {
        t.live += 1;
        t.inFlight += e.live.in_flight;
        t.capacity = t.capacity != null && e.live.capacity != null ? t.capacity + e.live.capacity : null;
        t.held += e.live.held;
      }
    }
    return t;
  });

  const cards = $derived([
    {
      label: m.common_servers(),
      value: formatCount(servers.length),
      subtitle: m.dash_fleet_down({ down: count('down'), degraded: count('degraded') }),
      subtitle2: m.dash_fleet_healthy({ count: count('healthy') }),
      icon: 'edge' as const,
      valueColor: count('down') > 0 ? 'var(--error)' : count('degraded') > 0 ? 'var(--warning)' : undefined,
    },
    {
      // Attempts: a request that moved on from one server to another counts at
      // both, so this can exceed the requests the LLM page counts.
      label: m.dash_attempts(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: fleet ? formatCount(totals.requests) : '--',
      // Of what was sent: a refusal is not a failure.
      subtitle: fleet ? m.dash_fleet_failed({ pct: formatShare(totals.errors, sentOf(totals)) }) : undefined,
      icon: 'requests' as const,
      trendValue: fleet ? totals.requests : undefined,
    },
    {
      label: m.dash_fleet_refused(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: fleet ? formatCount(totals.refusals) : '--',
      subtitle: !fleet ? undefined : totals.passedOn > 0
        ? m.dash_fleet_passed_on({ count: formatCount(totals.passedOn) })
        : m.dash_fleet_of_attempts({ pct: formatShare(totals.refusals, totals.requests) }),
      icon: 'blocked' as const,
      valueColor: totals.refusals > 0 ? 'var(--warning)' : undefined,
      trendValue: fleet ? totals.refusals : undefined,
    },
    {
      label: m.dash_waited(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: fleet ? formatCount(totals.queued) : '--',
      subtitle: fleet ? m.dash_fleet_of_sent({ pct: formatShare(totals.queued, sentOf(totals)) }) : undefined,
      icon: 'clock' as const,
      trendValue: fleet ? totals.queued : undefined,
    },
    {
      label: m.dash_in_flight_now(),
      value: totals.live > 0 ? formatCount(totals.inFlight) : '--',
      subtitle: totals.live > 0 ? m.dash_fleet_held_gateway({ count: formatCount(totals.held) }) : fleet ? m.dash_fleet_none_gated() : undefined,
      subtitle2: totals.live > 0 && totals.capacity != null ? m.dash_fleet_of_slots({ count: formatCount(totals.capacity) }) : undefined,
      icon: 'bolt' as const,
    },
  ]);

</script>

<DashboardScaffold
  title={m.common_servers()}
  {error}
  subtitle={m.dash_fleet_subtitle()}
>
  <MetricGrid class="mb-4">
    {#each cards as card (card.label)}
      <MetricCard {...card} loading={loading && fleet == null} />
    {/each}
  </MetricGrid>

  <Panel
    title={m.common_servers()}
    subtitle={m.dash_fleet_panel_sub()}
    flush
    {loading}
    empty={!loading && rows.length === 0}
    emptyMessage={m.dash_fleet_none()}
  >
    <div class="overflow-x-auto">
      <table class="w-full text-sm" data-server-fleet>
        <thead>
          <tr class="border-b border-(--border) text-xs text-(--text-secondary) uppercase tracking-wider">
            <th class="px-5 py-2.5 text-left font-medium">{m.dash_server()}</th>
            <th class="px-3 py-2.5 text-left font-medium">{m.dash_fleet_health()}</th>
            <th class="px-3 py-2.5 text-right font-medium" title={m.dash_fleet_attempts_hint()}>{m.dash_attempts()}</th>
            <th class="px-3 py-2.5 text-right font-medium">{m.dash_failed()}</th>
            <th class="px-3 py-2.5 text-right font-medium">{m.dash_refused()}</th>
            <th class="px-3 py-2.5 text-right font-medium">{m.dash_p95_latency()}</th>
            <th class="px-3 py-2.5 text-right font-medium">{m.dash_p95_ttft()}</th>
            <th class="px-3 py-2.5 text-right font-medium">{m.dash_p95_wait()}</th>
            <th class="px-5 py-2.5 text-left font-medium w-48">{m.dash_fleet_live()}</th>
          </tr>
        </thead>
        <tbody>
          {#each rows as s (s.id)}
            {const t = $derived(s.entry?.traffic)}
            <tr class="border-b border-(--border) last:border-0 hover:bg-(--bg-elevated)" data-server-row={s.id}>
              <td class="px-5 py-3">
                <a
                  href={thref(slug, `/dashboard/servers/${s.id}`)}
                  class="inline-flex items-center gap-2 font-medium text-(--text-primary) hover:text-(--accent)"
                >
                  <ProviderIcon name={s.provider} size="md" className="text-(--text-secondary) shrink-0" />
                  <span class="truncate">{s.name}</span>
                </a>
              </td>
              <td class="px-3 py-3">
                <StatusChip {...SERVER_HEALTH[s.health]} status={s.health} title={serverHealthReason(s) ?? undefined} />
              </td>
              <td class="px-3 py-3 text-right">
                <span class="inline-flex items-center gap-2 justify-end">
                  {#if s.entry}
                    <Sparkline values={s.entry.buckets} {partialLast} title={m.dash_fleet_spark({ name: s.name })} />
                  {/if}
                  <span class="tabular-nums">{formatCount(t?.requests ?? 0)}</span>
                </span>
              </td>
              <td class="px-3 py-3 text-right tabular-nums {t && t.errors > 0 ? 'text-(--error-text)' : 'text-(--text-secondary)'}"
                  title={t && t.failed_over > 0 ? m.dash_fleet_failed_over({ count: formatCount(t.failed_over) }) : undefined}>
                {t ? formatShare(t.errors, sentOf(t)) : '--'}
              </td>
              <td class="px-3 py-3 text-right tabular-nums {t && t.refusals > 0 ? 'text-(--warning-text)' : 'text-(--text-secondary)'}"
                  title={t && t.passed_on > 0 ? m.dash_fleet_moved_on({ count: formatCount(t.passed_on) }) : undefined}>
                {formatCount(t?.refusals ?? 0)}
              </td>
              <td class="px-3 py-3 text-right tabular-nums">{t?.latency_p95_ms != null ? formatDuration(t.latency_p95_ms) : '--'}</td>
              <td class="px-3 py-3 text-right tabular-nums">{t?.ttft_p95_ms != null ? formatDuration(t.ttft_p95_ms) : '--'}</td>
              <td class="px-3 py-3 text-right tabular-nums">{t?.queue_wait_p95_ms != null ? formatDuration(t.queue_wait_p95_ms) : '--'}</td>
              <td class="px-5 py-3">
                {#if s.entry?.live?.gated}
                  <LimitMeter label={m.dash_in_flight()} used={s.entry.live.in_flight} cap={s.entry.live.capacity} fmt={formatCount} />
                  {#if s.entry.live.held > 0 || s.entry.live.engines_silent > 0}
                    <p class="text-[10px] mt-0.5 text-(--warning-text)">
                      {#if s.entry.live.held > 0}{m.dash_held({ count: formatCount(s.entry.live.held) })}{/if}
                      {#if s.entry.live.held > 0 && s.entry.live.engines_silent > 0}{' · '}{/if}
                      {#if s.entry.live.engines_silent > 0}{s.entry.live.engines_silent === 1 ? m.dash_fleet_silent_one() : m.dash_fleet_silent_other({ count: s.entry.live.engines_silent })}{/if}
                    </p>
                  {/if}
                {:else if s.gated}
                  <span class="text-xs text-(--text-secondary)" title={m.dash_fleet_no_reading_hint()}>{m.dash_no_reading()}</span>
                {:else}
                  <span class="text-xs text-(--text-tertiary)" title={m.dash_fleet_not_gated_hint()}>{m.dash_not_gated()}</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </Panel>
</DashboardScaffold>
