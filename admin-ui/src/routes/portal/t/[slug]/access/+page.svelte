<script lang="ts">
  // Portal — My access: one Ask for everything, the requests already sent, then
  // what the person has in the header workspace and does there on their own.
  // `ssai access` prints the same answer. What the workspace does not have is
  // named only when the gateway names it.
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { itemText, LIMIT_NAMES, limitAmount, type LimitMetric } from '#lib/portalAccess.js';
  import type { AskChoice } from '#lib/portalAsk.js';
  import { portalScope, resolvePortalWorkspace } from '#lib/scope.svelte.js';
  import { pthref } from '#lib/tenant.js';
  import { m } from '#lib/paraglide/messages.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import AskForm from '#lib/components/portal/AskForm.svelte';
  import MyRequestsCard from '#lib/components/portal/MyRequestsCard.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import type { PageProps } from './$types';

  type Access = components['schemas']['PortalAccess'];
  type Items = components['schemas']['AccessItems'];
  type Trusted = components['schemas']['TrustedItems'];

  let { data, params }: PageProps = $props();

  const workspaceId = $derived(resolvePortalWorkspace(data.portalWorkspaces ?? [], portalScope.activeWorkspace));
  let access = $state<Access | null>(null);
  let error = $state('');
  let ask = $state<{ kind: AskChoice; name?: string } | null>(null);
  let requests = $state<MyRequestsCard | null>(null);

  // Only the latest read lands; a refresh that fails keeps what is shown.
  let reads = 0;
  async function load(ws: string | null) {
    const read = ++reads;
    if (!ws) return;
    const { data: body, error: err } = await portalApi.GET('/api/v1/portal/access', { params: { query: { workspace_id: ws } } });
    if (read !== reads) return;
    error = err ? extractError(err) : '';
    if (body) access = body;
  }
  $effect(() => {
    access = null;
    error = '';
    ask = null;
    void load(workspaceId);
  });
  onRefresh(() => void load(workspaceId));

  const limits = $derived.by(() => {
    const own = access?.limits.layers.find((l) => l.bucket === 'member');
    if (!access || !own) return [];
    const currency = access.limits.currency;
    return (Object.keys(LIMIT_NAMES) as LimitMetric[]).flatMap((metric) => {
      const cap = own[metric].cap;
      return cap == null ? [] : [m.portal_access_limit({ limit: LIMIT_NAMES[metric](currency), amount: limitAmount(metric, cap, currency) })];
    });
  });
  const asksFor = $derived(!!access && [access.models, access.mcp_servers, access.clients].some((x) => !!x.missing?.length));
</script>

{#snippet line(label: string, text: string)}
  <p class="text-sm wrap-break-word"><span class="text-(--text-secondary)">{label}</span> <span class="text-(--text-primary)">{text}</span></p>
{/snippet}

{#snippet has(names: string[])}
  <!-- By position: two servers can have one name. -->
  {#each names as name, i (i)}<TagBadge class="min-h-6 px-2 text-xs! wrap-anywhere">{name}</TagBadge>{/each}
  {#if !names.length}<span class="text-sm text-(--text-secondary)">{m.portal_my_access_nothing()}</span>{/if}
{/snippet}

{#snippet offered(title: string, items: Items, id: 'model' | 'mcp_server' | 'client')}
  <section class="row" data-testid="access-{id}">
    <h3 class="text-sm font-medium text-(--text-primary)">{title}</h3>
    <div class="flex flex-wrap items-center gap-1.5">
      {@render has(items.granted.map(itemText))}
      {#each items.missing ?? [] as item, i (i)}
        <button
          type="button"
          aria-label={m.portal_my_access_ask_for({ name: itemText(item) })}
          onclick={() => (ask = { kind: id, name: item.name })}
          class="min-h-6 rounded-sm border border-dashed border-(--text-tertiary) px-2 text-left text-xs text-(--text-secondary) hover:border-(--accent) hover:text-(--accent)">+ {itemText(item)}</button>
      {/each}
    </div>
  </section>
{/snippet}

{#snippet trusted(title: string, items: Trusted, command: 'skills' | 'mcp')}
  <section class="row" data-testid="access-{command}">
    <h3 class="text-sm font-medium text-(--text-primary)">{title}</h3>
    <div class="space-y-1.5">
    <div class="flex flex-wrap gap-1.5">{@render has(items.approved)}</div>
    {#if items.mode === 'open'}
      {@render line(m.portal_my_access_alone(), m.portal_my_access_open())}
    {:else if items.mode === 'guided'}
      <p class="text-sm text-(--text-primary)"><span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_guided()} <code class="font-mono text-xs">ssai {command} trust &lt;name&gt;</code></p>
    {:else}
      <p class="text-xs text-(--text-secondary)">{m.portal_my_access_locked()}</p>
    {/if}
    </div>
  </section>
{/snippet}

<Page title={m.nav_portal_my_access()} subtitle={m.portal_my_access_desc()}>
  {#snippet actions()}
    {#if workspaceId}<button type="button" onclick={() => (ask = { kind: 'model' })} class="btn-primary">{m.portal_ask_title()}</button>{/if}
  {/snippet}
  {#if !workspaceId}
    <EmptyState title={m.nav_portal_my_access()} body={m.portal_my_access_no_ws()} />
  {:else}
    {#if error}<ReadFailure title={m.portal_my_access_err()} {error} onretry={() => void load(workspaceId)} />{/if}
    {#if access}
      <div class="card divide-y divide-(--border)">
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5">
          <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_my_access_in({ workspace: access.workspace_name })}</h2>
          <!-- What the two looks of a name mean. -->
          <p class="ml-auto flex items-center gap-3 text-xs text-(--text-secondary)">
            <span class="inline-flex items-center gap-1.5"><span class="h-3 w-3 rounded-sm bg-(--tag-neutral-bg)"></span>{m.portal_my_access_has()}</span>
            {#if asksFor}<span class="inline-flex items-center gap-1.5"><span class="h-3 w-3 rounded-sm border border-dashed border-(--text-tertiary)"></span>{m.portal_my_access_missing()}</span>{/if}
          </p>
        </div>
        {@render offered(m.portal_my_access_models(), access.models, 'model')}
        {@render offered(m.portal_my_access_mcp(), access.mcp_servers, 'mcp_server')}
        {@render offered(m.portal_my_access_clients(), access.clients, 'client')}
        {@render trusted(m.portal_my_access_skills(), access.skills, 'skills')}
        {@render trusted(m.portal_my_access_local_mcp(), access.local_mcp, 'mcp')}
        <section class="row" data-testid="access-network">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.portal_my_access_network()}</h3>
          <div class="space-y-1.5">
          {@render line(m.portal_my_access_have(), [m.portal_my_access_network_ws(), ...access.network.offered].join(', '))}
          {#if access.network.own_profiles}
            {@render line(m.portal_my_access_alone(), access.network.own_profiles_shown ? m.portal_my_access_network_shown() : m.portal_my_access_network_own())}
          {/if}
          </div>
        </section>
        <section class="row" data-testid="access-keys">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.nav_portal_api_keys()}</h3>
          <div class="space-y-1.5">
          {#if access.personal_keys}
            <p class="text-sm text-(--text-primary)">
              <span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_keys_own()}
              <a href={pthref(params.slug, '/portal/keys')} class="text-xs text-(--accent) hover:underline">{m.portal_my_access_keys_link()}</a>
            </p>
          {:else}
            {@render line(m.portal_my_access_have(), m.portal_my_access_keys_none())}
          {/if}
          </div>
        </section>
        <section class="row" data-testid="access-limits">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.portal_my_access_limits()}</h3>
          <div class="space-y-1.5">
          {@render line(m.portal_my_access_have(), limits.join(' · ') || m.portal_my_access_no_limit())}
          </div>
        </section>
      </div>
    {:else if !error}
      <div class="card p-6"><Skeleton variant="card" /></div>
    {/if}
    <AskForm {ask} {workspaceId} onclose={() => (ask = null)} onsent={() => void requests?.load(true)} />
  {/if}
  <!-- In every workspace of the person, one they have left too. -->
  <MyRequestsCard bind:this={requests} />
</Page>

<style>
  .row { display: grid; grid-template-columns: 11rem minmax(0, 1fr); gap: 0.5rem 1rem; padding: 0.625rem 1rem; align-items: start; }
  @media (max-width: 40rem) { .row { grid-template-columns: 1fr; } }
</style>
