<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatNumber } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { gatewayNav, type GatewayHref } from '#lib/nav.js';
  import { thref } from '#lib/tenant.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import { onMount } from 'svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type Summary = components['schemas']['GatewaysSummary'];

  let summary = $state<Summary | null>(null);
  let failure = $state('');

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('summary');
    const { data, error } = await adminApi.GET('/api/v1/admin/gateways/summary');
    if (!landed()) return;
    // A re-read that failed keeps the figures shown, and says so.
    if (data) summary = data;
    failure = error ? extractError(error) : '';
  }
  onMount(() => {
    void load();
  });
  onRefresh(load);

  /** A figure not read is a dash, never 0: an error is not an empty gateway. */
  const figure = (n: number | undefined): string => (n === undefined ? '—' : formatNumber(n));

  type TileContent = {
    title: string;
    tagline: string;
    blurb: string;
    stats: { label: string; value: string }[];
  };

  // Keyed by the nav's own gateway list, so every gateway in the sidebar has
  // a tile here — one missing is a type error, not a hub that omits it.
  const content: Record<GatewayHref, TileContent> = $derived({
    '/gateways/llm': {
      title: m.gateways_llm_title(),
      tagline: m.gateways_llm_tagline(),
      blurb: m.gateways_llm_blurb(),
      stats: [
        { label: m.gateways_downstream_providers(), value: figure(summary?.llm.providers) },
        { label: m.gateways_upstream_servers(), value: figure(summary?.llm.servers) },
        { label: m.gateways_upstream_models(), value: figure(summary?.llm.models) },
        { label: m.gateways_passthrough_on(), value: figure(summary?.llm.passthrough_enabled) },
      ],
    },
    '/gateways/mcp': {
      title: m.gateways_mcp_title(),
      tagline: m.gateways_mcp_tagline(),
      blurb: m.gateways_mcp_blurb(),
      stats: [
        { label: m.gateways_tool_servers(), value: figure(summary?.mcp.upstreams) },
        { label: m.gateways_endpoints(), value: figure(summary?.mcp.endpoints) },
        { label: m.gateways_oauth_clients(), value: figure(summary?.mcp.oauth_clients) },
        {
          label: m.gateways_web_search(),
          value: !summary ? '—' : summary.mcp.web_search ? m.gateways_web_search_on() : m.gateways_web_search_off(),
        },
      ],
    },
    '/gateways/a2a': {
      title: m.gateways_a2a_title(),
      tagline: m.gateways_a2a_tagline(),
      blurb: m.gateways_a2a_blurb(),
      stats: [
        { label: m.gateways_remote_agents(), value: figure(summary?.a2a.agents) },
        { label: m.gateways_agents_enabled(), value: figure(summary?.a2a.enabled) },
      ],
    },
  });

  const tiles = $derived(gatewayNav.map((g) => ({ href: g.href, ...content[g.href] })));
</script>

<div class="max-w-5xl mx-auto py-12 px-6"><!-- page-container-ok: deliberate centered landing/hub, not a standard content page -->
  <header class="mb-8">
    <h1 class="text-xl font-semibold text-(--text-primary) mb-2">{m.gateways_title()}</h1>
    <p class="text-sm text-(--text-secondary) max-w-2xl">
      {m.gateways_intro()}
    </p>
  </header>

  {#if failure}
    <div class="mb-5"><ReadFailure title={m.gateways_load_failed()} error={failure} onretry={() => void load()} /></div>
  {/if}

  <div class="grid grid-cols-1 md:grid-cols-2 gap-5">
    {#each tiles as tile (tile.href)}
      <a
        href={thref(params.slug, tile.href)}
        class="card group block p-6 transition-colors hover:border-(--accent) hover:bg-(--bg-elevated)"
      >
        <div class="flex items-baseline justify-between gap-3 mb-2">
          <h2
            class="text-base font-semibold text-(--text-primary) group-hover:text-(--accent) transition-colors"
          >
            {tile.title}
          </h2>
          <span class="text-xs text-(--text-tertiary)">{tile.tagline}</span>
        </div>

        <p class="text-sm text-(--text-secondary) leading-relaxed">
          {tile.blurb}
        </p>

        <dl class="mt-5 grid grid-cols-2 gap-x-4 gap-y-3">
          {#each tile.stats as stat (stat.label)}
            <div>
              <dt class="text-xs text-(--text-tertiary)">{stat.label}</dt>
              <dd class="mt-0.5 text-base font-medium tabular-nums text-(--text-primary)">{stat.value}</dd>
            </div>
          {/each}
        </dl>
      </a>
    {/each}
  </div>
</div>
