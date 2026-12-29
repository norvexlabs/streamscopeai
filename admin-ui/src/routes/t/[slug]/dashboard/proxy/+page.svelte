<script lang="ts">
  import type { ProxyDashboardData } from '#lib/api-types.js';
  import { drillLink } from '#lib/drillLinks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { formatCount, formatShare, formatSpend, formatTokens } from '#lib/formatters.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import ProtocolCard from '#lib/components/dashboard/ProtocolCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import type { IconName, Tone } from '#lib/icons.js';

  let data = $state<ProxyDashboardData | null>(null);
  let loading = $state(true);


  function protocolLabel(api_version: string): string {
    switch (api_version) {
      case 'chat_completions':
        return 'Chat Completions'; // i18n-ok: the protocol's name
      case 'responses':
        return 'Responses'; // i18n-ok: the protocol's name
      case 'anthropic_messages':
        return 'Anthropic Messages';
      case 'google_gemini':
        return 'Google Gemini';
      default:
        return api_version;
    }
  }
  // Each protocol gets a distinct glyph + tone so the four-card row reads as
  // four categories at a glance. Tone is category identity (fixed per protocol),
  // not state — the error rate lives in the subtitle.
  function protocolIcon(api_version: string): IconName {
    switch (api_version) {
      case 'chat_completions': return 'chat';
      case 'responses':        return 'document';
      case 'anthropic_messages': return 'bolt';
      case 'google_gemini':    return 'sparkles';
      default:                 return 'arrowRight';
    }
  }
  // Tones double as category identity here — each protocol picks a distinct
  // tone so the 4-card row reads at a glance. We deliberately use only
  // non-status tones (success/info/warning + neutral) and skip `error`,
  // which would misread as "Gemini is broken" rather than "Gemini is its
  // own category".
  function protocolTone(api_version: string): Tone {
    switch (api_version) {
      case 'chat_completions':   return 'success';
      case 'responses':          return 'info';
      case 'anthropic_messages': return 'warning';
      case 'google_gemini':      return 'neutral';
      default:                   return 'neutral';
    }
  }

  const reads = new LatestRead();
  let error = $state('');
  async function loadDashboard() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    const res = await adminApi.GET('/api/v1/admin/analytics/proxy', { params: { query } });
    const read = settled();
    if (!read) return;
    data = read.settle(res.data, data, null);
    error = readFailure([res], read.kept);
    loading = false;
  }

  usePeriodicLoad(loadDashboard);
</script>

<DashboardScaffold {error} title={m.dash_proxy_title()} subtitle={m.dash_proxy_subtitle()}>
  <!-- Per-protocol metric cards -->
  <MetricGrid class="mb-4">
    <!-- Placeholders on the first load only: a refresh keeps the real cards,
         so the grid never re-lays out around a different count. -->
    {#if loading && !data}
      {#each Array(4) as _, i (i)}
        <ProtocolCard loading label="" inbound="" outbound="" icon="chat" />
      {/each}
    {:else if data}
      {#each data.protocol_stats as proto (proto.api_version)}
        <ProtocolCard
          label={protocolLabel(proto.api_version)}
          inbound={formatCount(proto.inbound_count)}
          outbound={formatCount(proto.outbound_count)}
          period={m.period_days({ days: consoleScope.periodDays })}
          subtitle={`${formatSpend(proto.spend)} · ${m.dash_tok({ count: formatTokens(proto.total_tokens) })}`}
          subtitle2={proto.inbound_count > 0 ? m.activity_failed_count({ count: formatShare(proto.error_count, proto.inbound_count) }) : m.dash_proxy_none()}
          icon={protocolIcon(proto.api_version)}
          iconTone={protocolTone(proto.api_version)}
          href={drillLink(proto.drill_down)}
        />
      {/each}
    {/if}
  </MetricGrid>

  {#if data}
    {const translation = $derived(data.translation_stats)}
    <div class="mb-4">
      <BreakdownPanel
        title={m.dash_proxy_translation()}
        emptyMessage={m.dash_proxy_translation_none()}
        items={translation.pairs}
        period={consoleScope.periodDays}
        getKey={(pair) => `${pair.from_protocol}>${pair.to_protocol}`}
        getValue={(pair) => pair.count}
        getRow={(pair) => ({
          label: `${protocolLabel(pair.from_protocol)} → ${protocolLabel(pair.to_protocol)}`,
          value: formatCount(pair.count),
          barColor: 'var(--accent)',
        })}
      >
        {#snippet headerExtra()}
          <span class="text-xs text-(--text-secondary) tabular-nums">
            {m.dash_proxy_translated({ count: formatCount(translation.total_translated) })}
          </span>
        {/snippet}
      </BreakdownPanel>
    </div>
  {/if}

</DashboardScaffold>
