<script lang="ts">
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { adminApi } from '#lib/api-client.js';
  import { drillLink, type DrillDown } from '#lib/drillLinks.svelte.js';

  import { formatDuration, formatCount, formatSpend, type Spend } from '#lib/formatters.js';
  import { amountBeside, sumSpend } from '#lib/spend.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { m } from '#lib/paraglide/messages.js';
  import Icon from '#lib/components/Icon.svelte';
  import Meter from '#lib/components/Meter.svelte';
  import DataTable from '#lib/components/dashboard/DataTable.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import ReadError from '#lib/components/dashboard/ReadError.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import type { IconName } from '#lib/icons.js';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  interface DirectionStat {
    category: string;
    direction: string;
    label: string;
    requests: number;
    units: number;
    spend: Spend | null;
    p95_latency: number | null;
    /** The requests this figure counts. */
    drill_down: DrillDown | null;
  }

  interface MediaUserStat {
    user_id: string;
    user_email: string;
    total_requests: number;
    spend: Spend | null;
    image_requests: number;
    audio_requests: number;
    embedding_requests: number;
    video_requests: number;
    document_requests: number;
    /** The media requests `total_requests` counts. */
    drill_down: DrillDown | null;
  }

  let loading = $state(true);
  // Spinner on the first load and after a scope change only (`#lib/loadView.js`).
  const view = useLoadView(() => loading);
  let directions = $state<DirectionStat[]>([]);
  let userStats = $state<MediaUserStat[]>([]);
  /** The requests with media, each once (a figure below counts a chat request
   *  once per kind of media it carried). */
  let totalRequests = $state(0);


  // `accent` is a mark (the bar of a kind); `text` colours its icon.
  const categoryColors: Record<string, { accent: string; text: string; bg: string; badge: string }> = {
    image:     { accent: tagMarkColor('violet'), text: 'var(--tag-violet-text)', bg: 'var(--tag-violet-bg)',  badge: 'bg-(--tag-violet-bg) text-(--tag-violet-text)' },
    audio:     { accent: 'var(--success)', text: 'var(--success-text)', bg: 'var(--success-bg)',  badge: 'bg-(--tag-teal-bg) text-(--tag-teal-text)' },
    embedding: { accent: 'var(--accent)', text: 'var(--accent)', bg: 'var(--tag-blue-bg)',  badge: 'bg-(--tag-blue-bg) text-(--tag-blue-text)' },
    video:     { accent: tagMarkColor('indigo'), text: 'var(--tag-indigo-text)', bg: 'var(--tag-indigo-bg)',  badge: 'bg-(--tag-indigo-bg) text-(--tag-indigo-text)' },
    unknown:   { accent: 'var(--warning)', text: 'var(--warning)', bg: 'var(--tag-amber-bg)',  badge: 'bg-(--tag-amber-bg) text-(--tag-amber-text)' },
  };

  function getColor(cat: string) {
    return categoryColors[cat] ?? { accent: 'var(--text-secondary)', text: 'var(--text-secondary)', bg: 'var(--bg-elevated)', badge: 'bg-(--bg-elevated) text-(--text-secondary) border-(--border)' };
  }

  function categoryIcon(cat: string): IconName {
    switch (cat) {
      case 'embedding': return 'embedding';
      case 'audio':     return 'audio';
      case 'image':     return 'image';
      case 'video':     return 'video';
      case 'unknown':   return 'triangleAlert';
      default:          return 'book';
    }
  }

  const reads = new LatestRead();
  let error = $state('');
  /** Whether the figures below answer the period and workspace selected. */
  let loaded = $state(false);
  async function loadMediaData() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    const res = await adminApi.GET('/api/v1/admin/analytics/media', { params: { query } });
    const read = settled();
    if (!read) return;
    const { data } = res;
    error = readFailure([res], read.kept);
    loaded = data != null || (read.kept && loaded);
    if (!data && !read.kept) {
      directions = [];
      userStats = [];
      totalRequests = 0;
    } else if (data) {
      totalRequests = data.total_requests;
      directions = (data.directions ?? []).map((d) => ({
        category: d.category,
        direction: d.direction,
        label: d.label,
        requests: d.requests,
        units: d.units,
        spend: d.spend ?? null,
        p95_latency: d.p95_latency ?? null,
        drill_down: d.drill_down ?? null,
      }));
      userStats = (data.users ?? []).map((u) => ({
        user_id: u.user_id,
        user_email: u.user_email,
        total_requests: u.total_requests,
        spend: u.spend ?? null,
        image_requests: u.image_requests,
        audio_requests: u.audio_requests,
        embedding_requests: u.embedding_requests,
        video_requests: u.video_requests,
        document_requests: u.document_requests,
        drill_down: u.drill_down ?? null,
      }));
    }
    loading = false;
  }

  usePeriodicLoad(loadMediaData);

  // `null` when the directions are stated in more than one currency.
  let totalCost = $derived(sumSpend(directions.map((d) => d.spend), accountingCurrency()));
  let categoryGroups = $derived.by(() => {
    const order = ['image', 'audio', 'embedding', 'video'];
    const grouped = new Map<string, DirectionStat[]>();
    for (const cat of order) grouped.set(cat, []);
    for (const d of directions) {
      const list = grouped.get(d.category);
      if (list) list.push(d);
      else grouped.set(d.category, [d]);
    }
    return [...grouped.entries()].filter(([, dirs]) => dirs.length > 0);
  });

  const period = $derived(m.period_days({ days: consoleScope.periodDays }));
  const rows = $derived(categoryGroups.flatMap(([, dirs]) => dirs));
  const most = $derived(Math.max(1, ...rows.map((d) => d.requests)));
  const leader = $derived(userStats.find((u) => u.spend)?.spend);
  /** The kinds of media a user's requests carried; one request can carry several. */
  const kinds = (u: MediaUserStat) =>
    ([
      ['image', u.image_requests, m.dash_media_n_image, m.dash_media_n_images],
      ['audio', u.audio_requests, m.dash_media_n_audio, m.dash_media_n_audio],
      ['embedding', u.embedding_requests, m.dash_media_n_embedding, m.dash_media_n_embeddings],
      ['video', u.video_requests, m.dash_media_n_video, m.dash_media_n_videos],
      ['document', u.document_requests, m.dash_media_n_document, m.dash_media_n_documents],
    ] as const)
      .filter(([, n]) => n > 0)
      .map(([kind, n, one, other]) => ({ text: (n === 1 ? one : other)({ count: formatCount(n) }), accent: getColor(kind).text }));

  /** A kind of media in words; one this console does not know reads as its name. */
  function categoryLabel(category: string): string {
    switch (category) {
      case 'image':     return m.dash_media_kind_image();
      case 'audio':     return m.dash_media_kind_audio();
      case 'embedding': return m.dash_media_kind_embedding();
      case 'video':     return m.dash_media_kind_video();
      case 'document':  return m.dash_media_kind_document();
      case 'unknown':   return m.dash_media_kind_unknown();
      default:          return category;
    }
  }

  function directionLabel(direction: string): string {
    switch (direction) {
      case 'generation':    return m.dash_media_dir_generation();
      case 'vision':        return m.dash_media_dir_vision();
      case 'edit':          return m.dash_media_dir_edit();
      case 'variation':     return m.dash_media_dir_variation();
      case 'translation':   return m.dash_media_dir_translation();
      case 'transcription': return m.dash_media_dir_transcription();
      case 'speech':        return m.dash_media_dir_speech();
      case 'encode':        return m.dash_media_dir_encode();
      case 'input':         return m.dash_media_dir_input();
      case 'output':        return m.dash_media_dir_output();
      case 'unknown':       return m.dash_media_dir_unknown();
      default:              return direction;
    }
  }

  /** What goes in and what comes out, by kind and direction; a pair this
   *  console does not know reads as the API's own label. */
  function flowLabel(d: DirectionStat): string {
    if (d.category === 'unknown') return m.dash_media_flow_unknown();
    switch (`${d.category}:${d.direction}`) {
      case 'image:generation':    return m.dash_media_flow_text_image();
      case 'image:vision':        return m.dash_media_flow_image_text();
      case 'image:edit':          return m.dash_media_flow_image_image();
      case 'image:variation':     return m.dash_media_flow_image_variations();
      case 'image:output':        return m.dash_media_flow_text_image_chat();
      case 'audio:translation':   return m.dash_media_flow_audio_english();
      case 'audio:speech':        return m.dash_media_flow_text_audio();
      case 'audio:transcription':
      case 'audio:input':         return m.dash_media_flow_audio_text();
      case 'video:vision':        return m.dash_media_flow_video_text();
      case 'video:generation':    return m.dash_media_flow_text_video();
      case 'document:input':      return m.dash_media_flow_document_text();
      case 'embedding:encode':    return m.dash_media_flow_text_vector();
      default:                    return d.label;
    }
  }
</script>

<section class="space-y-4">
  <ReadError {error} />
  <MetricGrid>
    <MetricCard {loading} label={m.dash_media_requests()} {period} value={loaded ? formatCount(totalRequests) : '--'} icon="image" trendValue={loaded ? totalRequests : undefined} />
    <!-- A chat request's own media cannot be priced apart from its text, so the
         whole request is counted, and the card says so. -->
    <MetricCard {loading} label={m.common_cost()} {period} value={loaded ? formatSpend(totalCost) : '--'} subtitle={m.dash_media_cost_note()} icon="cost" trendValue={loaded ? totalCost?.amount : undefined} />
  </MetricGrid>

  {#if view.skeleton}
    <Panel title={m.dash_media_by_kind()} flush><div class="p-4"><Skeleton variant="row" count={6} /></div></Panel>
  {:else if !loaded}
    <!-- The banner above says why. -->
  {:else if totalRequests === 0}
    <EmptyState title={m.dash_media_none_window()} body={m.dash_media_none_hint()} />
  {:else}
    <Panel title={m.dash_media_by_kind()} flush>
      <DataTable
        columns={[{ key: 'kind', label: m.browse_filter_kind() }, { key: 'share', label: m.dash_media_share() }, { key: 'requests', label: m.common_requests(), numeric: true }, { key: 'units', label: m.dash_media_units_col(), numeric: true }, { key: 'cost', label: m.common_cost(), numeric: true }, { key: 'p95', label: m.dash_p95_latency(), numeric: true }]}
        items={rows} getKey={(d) => `${d.category}/${d.direction}`} getHref={(d) => drillLink(d.drill_down)}>
        {#snippet cell(d, column)}
          {#if column === 'kind'}
            <span class="inline-flex items-center gap-2.5"><Icon name={categoryIcon(d.category)} size="sm" color={getColor(d.category).text} /><span class="font-medium">{categoryLabel(d.category)}</span><span class="text-(--text-secondary)">{directionLabel(d.direction)}</span><span class="text-xs text-(--text-tertiary)">{flowLabel(d)}</span></span>
          {:else if column === 'share'}
            <div class="w-full min-w-24 max-w-64"><Meter percent={(d.requests / most) * 100} color={getColor(d.category).accent} track="var(--bg-elevated)" /></div>
          {:else if column === 'requests'}<span class="font-medium text-(--text-primary)">{formatCount(d.requests)}</span>
          {:else if column === 'units'}{d.units > 0 ? formatCount(d.units) : '--'}
          {:else if column === 'cost'}<span class="font-medium text-(--text-primary)">{formatSpend(d.spend)}</span>
          {:else}{d.p95_latency ? formatDuration(d.p95_latency) : '--'}{/if}
        {/snippet}
      </DataTable>
    </Panel>

    <BreakdownPanel
      title={m.dash_top_users_cost()}
      {loading}
      emptyMessage={m.dash_media_none()}
      items={userStats}
      period={consoleScope.periodDays}
      getKey={(u) => u.user_id}
      getValue={(u) => (u.spend ? amountBeside(u.spend, leader) : null)}
      getRow={(u) => ({
        label: u.user_email,
        value: formatSpend(u.spend),
        meta: [{ text: m.dash_req({ count: formatCount(u.total_requests) }) }, ...kinds(u)],
        href: drillLink(u.drill_down),
        title: m.dash_media_of({ user: u.user_email }),
        mono: true,
        barColor: 'var(--chart-2)',
      })}
    />
  {/if}
</section>
